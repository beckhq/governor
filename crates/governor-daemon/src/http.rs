use crate::DaemonError;
use crate::auth::{CallerContext, CallerTransport, authenticate_bearer};
use crate::paths::expand_tilde;
use crate::server::{
    AcquireParams, BeginAcquireResult, DaemonShared, GrantDelivery, WaitOutcome,
    begin_acquire_locked, cancel_undelivered_lease_without_promote_locked, dispatch_rpc,
    promote_and_notify_locked, settle_abandoned_subscriber,
};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::Stream;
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
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;

const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_CONN_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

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
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&shared),
            guard_host_and_origin,
        ))
        .with_state(shared)
}

fn extract_host_without_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &trimmed[..=end + 1];
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => trimmed,
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    )
}

fn parse_origin_authority(origin: &str) -> Option<&str> {
    let trimmed = origin.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(authority)
}

/// Rejects DNS-rebinding `Host` headers on loopback listeners and cross-origin browser `Origin`
/// headers to protect unauthenticated localhost listeners from cross-site drive-by mutations.
async fn guard_host_and_origin(
    State(shared): State<Arc<DaemonShared>>,
    req: Request,
    next: Next,
) -> Response {
    let host_authority = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));

    if !shared.http_non_loopback
        && let Some(authority) = host_authority
        && !is_loopback_host(extract_host_without_port(authority))
    {
        return (
            StatusCode::FORBIDDEN,
            Json(RpcResponse::Error {
                code: "forbidden_host".to_string(),
                message: "non-loopback Host header rejected on loopback listener".to_string(),
            }),
        )
            .into_response();
    }

    if let Some(origin_raw) = req.headers().get(header::ORIGIN) {
        let Ok(origin_str) = origin_raw.to_str() else {
            return (
                StatusCode::FORBIDDEN,
                Json(RpcResponse::Error {
                    code: "forbidden_origin".to_string(),
                    message: "invalid Origin header".to_string(),
                }),
            )
                .into_response();
        };
        let Some(origin_authority) = parse_origin_authority(origin_str) else {
            return (
                StatusCode::FORBIDDEN,
                Json(RpcResponse::Error {
                    code: "forbidden_origin".to_string(),
                    message: "cross-origin request rejected".to_string(),
                }),
            )
                .into_response();
        };

        let origin_host = extract_host_without_port(origin_authority);
        if !shared.http_non_loopback && !is_loopback_host(origin_host) {
            return (
                StatusCode::FORBIDDEN,
                Json(RpcResponse::Error {
                    code: "forbidden_origin".to_string(),
                    message: "non-loopback Origin rejected on loopback listener".to_string(),
                }),
            )
                .into_response();
        }

        if let Some(host_auth) = host_authority
            && !origin_authority.eq_ignore_ascii_case(host_auth)
        {
            return (
                StatusCode::FORBIDDEN,
                Json(RpcResponse::Error {
                    code: "forbidden_origin".to_string(),
                    message: "cross-origin Origin/Host mismatch rejected".to_string(),
                }),
            )
                .into_response();
        }
    }

    next.run(req).await
}

/// Runs the bound HTTP or HTTPS server until `shutdown_rx` becomes `true`, tracking active
/// connections in `shared.conn_tracker` and bounding both TLS handshakes and graceful shutdown
/// so wedged peers can never stall daemon shutdown.
pub(crate) async fn serve_http(
    binding: HttpListenerBinding,
    shared: Arc<DaemonShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let app = build_router(Arc::clone(&shared));
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));

    loop {
        tokio::select! {
            accept_res = binding.tcp_listener.accept() => {
                let Ok((stream, _peer)) = accept_res else {
                    continue;
                };
                if let Some(acceptor) = binding.tls_acceptor.clone() {
                    // Enforce TLS handshake admission BEFORE spawning so unauthenticated floods
                    // cannot accumulate unbounded tasks or FDs waiting on handshake permits.
                    let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let app_clone = app.clone();
                    let guard = shared.conn_tracker.enter();
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _guard = guard;
                        let tls_stream = tokio::select! {
                            res = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => {
                                match res {
                                    Ok(Ok(s)) => s,
                                    _ => return,
                                }
                            }
                            _ = wait_shutdown(&mut conn_shutdown) => return,
                        };
                        drop(permit);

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
                                let _ = tokio::time::timeout(HTTP_CONN_SHUTDOWN_GRACE, conn).await;
                            }
                        }
                    });
                } else {
                    let app_clone = app.clone();
                    let guard = shared.conn_tracker.enter();
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _guard = guard;
                        let io = TokioIo::new(stream);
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
                                let _ = tokio::time::timeout(HTTP_CONN_SHUTDOWN_GRACE, conn).await;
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
                transport: CallerTransport::Http,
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

    // Execute RPC dispatch inside a mutation-tracked spawned task so dropping the HTTP client
    // connection mid-hook never abandons an in-flight state mutation or bypasses shutdown quiesce.
    let task_shared = Arc::clone(&shared);
    let mutation_guard = shared.mutation_tracker.enter();
    let resp = match tokio::spawn(async move {
        let _guard = mutation_guard;
        dispatch_rpc(&task_shared, req, &caller).await
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => RpcResponse::Error {
            code: "internal_error".to_string(),
            message: format!("RPC worker task failed: {err}"),
        },
    };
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

enum AcquireSseItem {
    Event(Event),
    ImmediateGranted {
        event: Event,
    },
    QueuedGranted {
        event: Event,
        delivery: Arc<GrantDelivery>,
    },
}

/// SSE response stream that marks a promoted or immediate/idempotent lease as delivered ONLY
/// when Hyper actually polls the `granted` event out of the stream. Delivery state is shared per
/// `lease_id` across immediate streams, concurrent idempotent retries, and queued waiters so
/// dropping an unpolled stream cancels the lease ONLY when zero subscribers delivered it and
/// zero other subscribers remain pending.
struct AcquireSseStream {
    rx: mpsc::Receiver<AcquireSseItem>,
    shared: Arc<DaemonShared>,
    pending_immediate_delivery: Option<Arc<GrantDelivery>>,
}

impl Stream for AcquireSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(AcquireSseItem::Event(ev))) => Poll::Ready(Some(Ok(ev))),
            Poll::Ready(Some(AcquireSseItem::ImmediateGranted { event })) => {
                if let Some(delivery) = self.pending_immediate_delivery.take() {
                    self.shared.mark_delivery_delivered(&delivery);
                }
                Poll::Ready(Some(Ok(event)))
            }
            Poll::Ready(Some(AcquireSseItem::QueuedGranted { event, delivery })) => {
                self.shared.mark_delivery_delivered(&delivery);
                Poll::Ready(Some(Ok(event)))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AcquireSseStream {
    fn drop(&mut self) {
        self.rx.close();
        let mut undelivered: Vec<(Arc<GrantDelivery>, &'static str)> = Vec::new();
        while let Ok(item) = self.rx.try_recv() {
            if let AcquireSseItem::QueuedGranted { delivery, .. } = item {
                undelivered.push((delivery, "SSE stream dropped before queued grant delivery"));
            }
        }
        if let Some(delivery) = self.pending_immediate_delivery.take() {
            undelivered.push((
                delivery,
                "SSE stream dropped before immediate grant delivery",
            ));
        }

        for (delivery, reason) in undelivered {
            if self.shared.mark_delivery_failed(&delivery) {
                let shared = Arc::clone(&self.shared);
                let guard = shared.mutation_tracker.enter();
                tokio::spawn(async move {
                    let _guard = guard;
                    let _reload_guard = shared.reload_gate.read().await;
                    let _guards = shared.lock_for_target(&delivery.lease.resource).await;
                    cancel_undelivered_lease_without_promote_locked(
                        &shared,
                        &delivery.lease.resource,
                        &delivery.lease.lease_id,
                        reason,
                    )
                    .await;
                    let _ = promote_and_notify_locked(&shared, &delivery.lease.resource).await;
                });
            }
        }
    }
}

async fn send_sse_bounded<T>(
    tx: &mpsc::Sender<T>,
    item: T,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        res = tx.send(item) => res.is_ok(),
        _ = wait_shutdown(shutdown_rx) => false,
    }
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
    let (tx, rx) = mpsc::channel::<AcquireSseItem>(4);
    let mut pending_immediate_delivery: Option<Arc<GrantDelivery>> = None;

    match begin {
        BeginAcquireResult::Immediate {
            response,
            freshly_minted,
        } => {
            let is_granted = matches!(&response, RpcResponse::Granted { .. });
            let event_name = match &response {
                RpcResponse::Granted { .. } => "granted",
                RpcResponse::Busy { .. } => "busy",
                RpcResponse::Queued { .. } => "queued",
                _ => "error",
            };
            let data = serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string());
            let event = Event::default().event(event_name).data(data);
            if is_granted {
                if let RpcResponse::Granted { lease } = &response {
                    pending_immediate_delivery =
                        shared.register_immediate_delivery(lease, freshly_minted);
                }
                let _ = tx.try_send(AcquireSseItem::ImmediateGranted { event });
            } else {
                let _ = tx.try_send(AcquireSseItem::Event(event));
            }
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
            let _ = tx.try_send(AcquireSseItem::Event(
                Event::default().event("queued").data(queued_json),
            ));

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
                                let item = AcquireSseItem::QueuedGranted {
                                    event: Event::default().event("granted").data(json),
                                    delivery: Arc::clone(&delivery),
                                };
                                if !send_sse_bounded(&tx, item, &mut shutdown_rx).await
                                    && task_shared.mark_delivery_failed(&delivery)
                                {
                                    let _reload_guard = task_shared.reload_gate.read().await;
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
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    tx.send(AcquireSseItem::Event(Event::default().event("error").data(json))),
                                )
                                .await;
                            }
                            Err(_) => {
                                let resp = RpcResponse::Error {
                                    code: "daemon_shutdown".to_string(),
                                    message: "daemon closed wait channel".to_string(),
                                };
                                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    tx.send(AcquireSseItem::Event(Event::default().event("error").data(json))),
                                )
                                .await;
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
                        let _ = send_sse_bounded(
                            &tx,
                            AcquireSseItem::Event(Event::default().event("error").data(json)),
                            &mut shutdown_rx,
                        )
                        .await;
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
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            tx.send(AcquireSseItem::Event(Event::default().event("error").data(json))),
                        )
                        .await;
                    }
                }
            });
        }
    }

    let stream = AcquireSseStream {
        rx,
        shared,
        pending_immediate_delivery,
    };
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
                            if !send_sse_bounded(
                                &tx,
                                Ok(Event::default().event("audit").data(json)),
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if !send_sse_bounded(
                                &tx,
                                Ok(Event::default().event("resync").data("{}")),
                                &mut shutdown_rx,
                            )
                            .await
                            {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::resolve_runtime_paths;
    use crate::server::DaemonServer;
    use axum::body::Body;
    use governor_core::LeaseMode;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn sse_drop_before_grant_yield_cancels_undelivered_immediate_lease() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("state").join("sse-drop.sock");
        let paths = resolve_runtime_paths(Some(&sock), &GovernorConfig::default());
        let server = DaemonServer::bind(GovernorConfig::default(), paths)
            .await
            .unwrap();
        let shared = server.shared_for_test();
        let app = build_router(Arc::clone(&shared));

        let acq = RpcRequest::Acquire {
            resource: "sse-res".into(),
            owner: "ghost-client".into(),
            mode: LeaseMode::Exclusive,
            priority: 0,
            ttl_secs: Some(300),
            max_shared_readers: None,
            command: None,
            invocation_id: None,
            try_only: false,
            meta: BTreeMap::new(),
            wait: true,
            wait_timeout_secs: Some(5),
        };
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/acquire/stream")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&acq).unwrap()))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // Drop the SSE response BEFORE polling any event out of the stream!
        drop(resp);

        // Wait deterministically for the Drop-spawned cleanup task to cancel the undelivered lease.
        shared.mutation_tracker.wait_idle().await;

        let engine = shared.engine.lock().expect("engine mutex poisoned");
        let snap = engine.snapshot_for("sse-res").expect("resource exists");
        assert!(
            snap.active_leases.is_empty(),
            "undelivered immediate SSE lease must be cancelled when stream drops before yielding"
        );
    }

    #[tokio::test]
    async fn sse_drop_of_original_stream_does_not_cancel_lease_delivered_to_idempotent_retry() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("state").join("sse-retry.sock");
        let paths = resolve_runtime_paths(Some(&sock), &GovernorConfig::default());
        let server = DaemonServer::bind(GovernorConfig::default(), paths)
            .await
            .unwrap();
        let shared = server.shared_for_test();
        let app = build_router(Arc::clone(&shared));

        let acq = RpcRequest::Acquire {
            resource: "sse-retry-res".into(),
            owner: "retrying-client".into(),
            mode: LeaseMode::Exclusive,
            priority: 0,
            ttl_secs: Some(300),
            max_shared_readers: None,
            command: None,
            invocation_id: Some("inv-1".into()),
            try_only: false,
            meta: BTreeMap::new(),
            wait: true,
            wait_timeout_secs: Some(5),
        };
        let make_req = || {
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/acquire/stream")
                .header("host", "127.0.0.1:7331")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&acq).unwrap()))
                .unwrap()
        };

        // 1. Original SSE request mints lease, stays unpolled.
        let resp1 = app.clone().oneshot(make_req()).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // 2. Concurrent idempotent retry receives the SAME lease and consumes its SSE body!
        let resp2 = app.clone().oneshot(make_req()).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp2.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("event: granted"),
            "expected granted SSE: {text}"
        );

        // 3. Now original unpolled stream drops: MUST NOT cancel the already-delivered lease!
        drop(resp1);
        shared.mutation_tracker.wait_idle().await;

        let engine = shared.engine.lock().expect("engine mutex poisoned");
        let snap = engine
            .snapshot_for("sse-retry-res")
            .expect("resource exists");
        assert_eq!(
            snap.active_leases.len(),
            1,
            "lease delivered to idempotent retry must stay active when original stream drops"
        );
    }
}
