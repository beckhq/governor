use crate::DaemonError;
use crate::auth::{CallerContext, authenticate_bearer};
use crate::paths::expand_tilde;
use crate::server::{
    AcquireParams, BeginAcquireResult, DaemonShared, WaitOutcome, begin_acquire_locked,
    cancel_undelivered_lease_without_promote_locked, dispatch_rpc, promote_and_notify_locked,
    settle_abandoned_subscriber,
};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use governor_core::{CallerRole, GovernorConfig, RpcRequest, RpcResponse};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use std::convert::Infallible;
use std::fs::File;
use std::io::BufReader as StdBufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;

/// Pre-bound TCP listener and optional TLS acceptor for the optional HTTP/HTTPS transport.
pub(crate) struct HttpListenerBinding {
    pub(crate) tcp_listener: TcpListener,
    pub(crate) local_addr: SocketAddr,
    pub(crate) tls_acceptor: Option<TlsAcceptor>,
    pub(crate) is_non_loopback: bool,
}

/// Validates `[daemon.http]` security invariants and binds the TCP listener synchronously
/// during daemon startup.
///
/// Hard security guard: refuses to bind any non-loopback address unless at least one auth
/// token is configured in `[[auth.tokens]]`.
pub(crate) async fn bind_http_listener(
    config: &GovernorConfig,
    has_tokens: bool,
) -> Result<Option<HttpListenerBinding>, DaemonError> {
    let Some(listen) = config.daemon.http.listen.as_deref() else {
        return Ok(None);
    };
    let listen = listen.trim();
    if listen.is_empty() {
        return Ok(None);
    }

    let addrs: Vec<SocketAddr> = match listen.parse::<SocketAddr>() {
        Ok(sa) => vec![sa],
        Err(_) => tokio::net::lookup_host(listen)
            .await
            .map_err(|e| {
                DaemonError::Config(format!("invalid daemon.http.listen `{listen}`: {e}"))
            })?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(DaemonError::Config(format!(
            "daemon.http.listen `{listen}` resolved to zero addresses"
        )));
    }

    let is_non_loopback = addrs.iter().any(|addr| !addr.ip().is_loopback());
    if is_non_loopback && !has_tokens {
        return Err(DaemonError::Config(format!(
            "refusing to bind non-loopback HTTP address `{listen}` without at least one configured [[auth.tokens]] entry"
        )));
    }

    let tls_acceptor = match (
        config.daemon.http.tls_cert.as_deref(),
        config.daemon.http.tls_key.as_deref(),
    ) {
        (Some(cert_path), Some(key_path)) => {
            let cert_exp = expand_tilde(cert_path);
            let key_exp = expand_tilde(key_path);
            Some(build_tls_acceptor(&cert_exp, &key_exp)?)
        }
        (None, None) => None,
        _ => {
            return Err(DaemonError::Config(
                "daemon.http.tls_cert and daemon.http.tls_key must both be set".to_string(),
            ));
        }
    };

    let tcp_listener = TcpListener::bind(&addrs[..]).await.map_err(|e| {
        DaemonError::Config(format!("failed to bind HTTP listener `{listen}`: {e}"))
    })?;
    let local_addr = tcp_listener.local_addr()?;

    Ok(Some(HttpListenerBinding {
        tcp_listener,
        local_addr,
        tls_acceptor,
        is_non_loopback,
    }))
}

fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, DaemonError> {
    let cert_file = File::open(cert_path).map_err(|e| {
        DaemonError::Config(format!(
            "failed to open TLS cert `{}`: {e}",
            cert_path.display()
        ))
    })?;
    let mut cert_reader = StdBufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            DaemonError::Config(format!(
                "failed to parse TLS cert `{}`: {e}",
                cert_path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(DaemonError::Config(format!(
            "TLS cert file `{}` contained no certificates",
            cert_path.display()
        )));
    }

    let key_file = File::open(key_path).map_err(|e| {
        DaemonError::Config(format!(
            "failed to open TLS key `{}`: {e}",
            key_path.display()
        ))
    })?;
    let mut key_reader = StdBufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| {
            DaemonError::Config(format!(
                "failed to parse TLS key `{}`: {e}",
                key_path.display()
            ))
        })?
        .ok_or_else(|| {
            DaemonError::Config(format!(
                "TLS key file `{}` contained no private key",
                key_path.display()
            ))
        })?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DaemonError::Config(format!("TLS protocol error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| DaemonError::Config(format!("invalid TLS cert/key pair: {e}")))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Builds the Axum router serving the Governor v1 HTTP/SSE API and embedded Obsidian Studio web console.
pub(crate) fn build_router(shared: Arc<DaemonShared>) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/rpc", post(handle_rpc))
        .route("/v1/acquire/stream", post(handle_acquire_stream))
        .route("/v1/status", get(handle_status))
        .route("/v1/audit", get(handle_audit))
        .route("/v1/events", get(handle_events))
        .route("/", get(crate::web::serve_index))
        .route("/{*path}", get(crate::web::serve_path))
        .with_state(shared)
}

/// Runs the bound HTTP or HTTPS server until `shutdown_rx` becomes `true`, tracking active
/// connections in `shared.conn_tracker` so daemon shutdown quiesces cleanly.
pub(crate) async fn serve_http(
    binding: HttpListenerBinding,
    shared: Arc<DaemonShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let app = build_router(Arc::clone(&shared));

    if let Some(tls_acceptor) = binding.tls_acceptor {
        loop {
            tokio::select! {
                accept_res = binding.tcp_listener.accept() => {
                    if let Ok((stream, _peer)) = accept_res {
                        let acceptor = tls_acceptor.clone();
                        let app_clone = app.clone();
                        let guard = shared.conn_tracker.enter();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            let Ok(tls_stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let io = TokioIo::new(tls_stream);
                            let service = hyper::service::service_fn(move |req| {
                                app_clone.clone().oneshot(req)
                            });
                            let builder = AutoBuilder::new(TokioExecutor::new());
                            let conn = builder.serve_connection(io, service);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = conn.as_mut() => {}
                                _ = wait_shutdown(&mut conn_shutdown) => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), conn).await;
                                }
                            }
                        });
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    } else {
        let mut graceful_rx = shutdown_rx.clone();
        let _ = axum::serve(binding.tcp_listener, app)
            .with_graceful_shutdown(async move {
                wait_shutdown(&mut graceful_rx).await;
            })
            .await;
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn authenticate_http(
    shared: &DaemonShared,
    headers: &HeaderMap,
) -> Result<CallerContext, Response> {
    let tokens = shared
        .auth_tokens
        .read()
        .expect("auth tokens rwlock poisoned");
    if tokens.is_empty() {
        let require_op = shared.config_snapshot().daemon.require_operator_for_admin;
        return Ok(if require_op {
            CallerContext {
                role: CallerRole::Worker,
                token_id: None,
                is_uds: false,
            }
        } else {
            CallerContext::unauthenticated_http()
        });
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(raw) = auth_header else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(RpcResponse::Error {
                code: "unauthorized".to_string(),
                message: "missing Authorization: Bearer token".to_string(),
            }),
        )
            .into_response());
    };

    let candidate = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim);
    let Some(candidate) = candidate else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(RpcResponse::Error {
                code: "unauthorized".to_string(),
                message: "Authorization header must use Bearer scheme".to_string(),
            }),
        )
            .into_response());
    };

    if let Some((token_id, role)) = authenticate_bearer(&tokens, candidate) {
        Ok(CallerContext::from_token(token_id, role))
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(RpcResponse::Error {
                code: "unauthorized".to_string(),
                message: "invalid bearer token".to_string(),
            }),
        )
            .into_response())
    }
}

async fn handle_health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn handle_rpc(
    State(shared): State<Arc<DaemonShared>>,
    headers: HeaderMap,
    Json(req): Json<RpcRequest>,
) -> Response {
    let caller = match authenticate_http(&shared, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp.into_response(),
    };

    let resp = dispatch_rpc(&shared, req, &caller).await;
    let status = match &resp {
        RpcResponse::Error { code, .. } if code == "unauthorized" => StatusCode::FORBIDDEN,
        _ => StatusCode::OK,
    };
    (status, Json(resp)).into_response()
}

#[derive(Debug, Deserialize)]
struct StatusQuery {
    resource: Option<String>,
}

async fn handle_status(
    State(shared): State<Arc<DaemonShared>>,
    headers: HeaderMap,
    Query(query): Query<StatusQuery>,
) -> Response {
    let caller = match authenticate_http(&shared, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp.into_response(),
    };
    let resp = dispatch_rpc(
        &shared,
        RpcRequest::Status {
            resource: query.resource,
        },
        &caller,
    )
    .await;
    (StatusCode::OK, Json(resp)).into_response()
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    resource: Option<String>,
    limit: Option<usize>,
}

async fn handle_audit(
    State(shared): State<Arc<DaemonShared>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    let caller = match authenticate_http(&shared, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp.into_response(),
    };
    let resp = dispatch_rpc(
        &shared,
        RpcRequest::Audit {
            resource: query.resource,
            limit: query.limit.unwrap_or(50),
        },
        &caller,
    )
    .await;
    (StatusCode::OK, Json(resp)).into_response()
}

async fn handle_acquire_stream(
    State(shared): State<Arc<DaemonShared>>,
    headers: HeaderMap,
    Json(req): Json<RpcRequest>,
) -> Response {
    let caller = match authenticate_http(&shared, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp.into_response(),
    };

    if let Err(err) = crate::auth::authorize_request(&req, &caller) {
        return (
            StatusCode::FORBIDDEN,
            Json(crate::server::domain_error(err)),
        )
            .into_response();
    }

    let RpcRequest::Acquire {
        resource,
        owner,
        mode,
        priority,
        ttl_secs,
        max_shared_readers,
        command,
        invocation_id,
        try_only,
        meta,
        wait,
        wait_timeout_secs,
    } = req
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(RpcResponse::Error {
                code: "invalid_request".to_string(),
                message: "expected `acquire` RPC payload for /v1/acquire/stream".to_string(),
            }),
        )
            .into_response();
    };

    let target_name = resource.clone();
    let params = AcquireParams {
        resource,
        owner,
        mode,
        priority,
        ttl_secs,
        max_shared_readers,
        command,
        invocation_id,
        try_only,
        meta,
        wait: wait && !try_only,
        wait_timeout_secs,
    };

    let begin = begin_acquire_locked(&shared, params, &caller, true).await;
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);

    match begin {
        BeginAcquireResult::Immediate(resp) => {
            let event_name = match &resp {
                RpcResponse::Granted { .. } => "granted",
                RpcResponse::Busy { .. } => "busy",
                RpcResponse::Queued { .. } => "queued",
                _ => "error",
            };
            let data = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
            let _ = tx.try_send(Ok(Event::default().event(event_name).data(data)));
        }
        BeginAcquireResult::QueuedWaiting {
            position,
            waiter,
            waiter_key,
            reg_id,
            mut wait_rx,
        } => {
            let queued_resp = RpcResponse::Queued { position, waiter };
            let queued_json =
                serde_json::to_string(&queued_resp).unwrap_or_else(|_| "{}".to_string());
            let _ = tx.try_send(Ok(Event::default().event("queued").data(queued_json)));

            let task_shared = Arc::clone(&shared);
            let mut shutdown_rx = shared.shutdown_tx.subscribe();
            let guard = shared.conn_tracker.enter();
            tokio::spawn(async move {
                let _guard = guard;
                let timeout_fut = async {
                    match wait_timeout_secs {
                        Some(secs) => tokio::time::sleep(Duration::from_secs(secs)).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::pin!(timeout_fut);

                tokio::select! {
                    res = &mut wait_rx => {
                        match res {
                            Ok(WaitOutcome::Granted(delivery)) => {
                                let resp = RpcResponse::Granted {
                                    lease: delivery.lease.clone(),
                                };
                                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                                if tx.send(Ok(Event::default().event("granted").data(json))).await.is_ok() {
                                    delivery.mark_delivered();
                                } else if delivery.mark_failed() {
                                    let _guards = task_shared.lock_for_target(&delivery.lease.resource).await;
                                    cancel_undelivered_lease_without_promote_locked(
                                        &task_shared,
                                        &delivery.lease.resource,
                                        &delivery.lease.lease_id,
                                        "SSE client disconnected before grant delivery",
                                    ).await;
                                    let _ = promote_and_notify_locked(&task_shared, &delivery.lease.resource).await;
                                }
                            }
                            Ok(WaitOutcome::Cancelled(reason)) => {
                                let resp = RpcResponse::Error {
                                    code: "cancelled".to_string(),
                                    message: reason,
                                };
                                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                                let _ = tx.send(Ok(Event::default().event("error").data(json))).await;
                            }
                            Err(_) => {
                                let resp = RpcResponse::Error {
                                    code: "daemon_shutdown".to_string(),
                                    message: "daemon closed wait channel".to_string(),
                                };
                                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                                let _ = tx.send(Ok(Event::default().event("error").data(json))).await;
                            }
                        }
                    }
                    _ = &mut timeout_fut => {
                        settle_abandoned_subscriber(
                            &task_shared,
                            &waiter_key,
                            reg_id,
                            &mut wait_rx,
                            "SSE blocking acquire timed out",
                        ).await;
                        let resp = RpcResponse::Error {
                            code: "wait_timeout".to_string(),
                            message: format!("timed out waiting for resource `{target_name}`"),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                        let _ = tx.send(Ok(Event::default().event("error").data(json))).await;
                    }
                    _ = tx.closed() => {
                        settle_abandoned_subscriber(
                            &task_shared,
                            &waiter_key,
                            reg_id,
                            &mut wait_rx,
                            "SSE client disconnected while queued",
                        ).await;
                    }
                    _ = wait_shutdown(&mut shutdown_rx) => {
                        settle_abandoned_subscriber(
                            &task_shared,
                            &waiter_key,
                            reg_id,
                            &mut wait_rx,
                            "daemon shutting down",
                        ).await;
                        let resp = RpcResponse::Error {
                            code: "daemon_shutdown".to_string(),
                            message: "daemon shutting down".to_string(),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                        let _ = tx.send(Ok(Event::default().event("error").data(json))).await;
                    }
                }
            });
        }
    }

    let stream = ReceiverStream::new(rx);
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}

async fn handle_events(State(shared): State<Arc<DaemonShared>>, headers: HeaderMap) -> Response {
    if let Err(err_resp) = authenticate_http(&shared, &headers) {
        return err_resp.into_response();
    }

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    let _ = tx.try_send(Ok(Event::default().event("ready").data("{}")));

    let mut ev_rx = shared.event_tx.subscribe();
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let guard = shared.conn_tracker.enter();
    tokio::spawn(async move {
        let _guard = guard;
        loop {
            tokio::select! {
                res = ev_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let json = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                            if tx.send(Ok(Event::default().event("audit").data(json))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if tx.send(Ok(Event::default().event("resync").data("{}"))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = tx.closed() => break,
                _ = wait_shutdown(&mut shutdown_rx) => break,
            }
        }
    });

    let stream = ReceiverStream::new(rx);
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}
