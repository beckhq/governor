use crate::DaemonError;
use crate::hooks::{HookContext, HookEvent, run_hook};
use crate::paths::RuntimePaths;
use crate::reaper::reap_pgids;
use crate::storage::{
    AuditLog, ensure_private_dir, load_engine_state, save_engine_state, write_pid_file,
};
use governor_core::{
    AuditEventKind, FenceToken, GovernorConfig, GovernorError, Lease, LeaseMode, RpcRequest,
    RpcResponse, SystemClock,
};
use governor_engine::{AcquireOutcome, AcquireRequest, Engine};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch};

enum WaitOutcome {
    Granted(Lease),
    Cancelled(String),
}

struct DaemonShared {
    config: GovernorConfig,
    paths: RuntimePaths,
    audit_log: AuditLog,
    started_at: Instant,
    engine: Mutex<Engine<SystemClock>>,
    resource_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    waiter_channels: Mutex<HashMap<(String, String), oneshot::Sender<WaitOutcome>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl DaemonShared {
    fn resource_lock(&self, resource: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .resource_locks
            .lock()
            .expect("resource locks mutex poisoned");
        guard
            .entry(resource.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn persist_locked(&self, engine: &mut Engine<SystemClock>) -> Result<(), DaemonError> {
        save_engine_state(&self.paths.state_path, engine.state())?;
        let events = engine.drain_events();
        self.audit_log.append(&events)?;
        Ok(())
    }

    fn notify_waiter_granted(&self, lease: &Lease) {
        let key = (lease.resource.clone(), lease.owner.clone());
        let sender = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned")
            .remove(&key);
        if let Some(tx) = sender {
            let _ = tx.send(WaitOutcome::Granted(lease.clone()));
        }
    }

    fn notify_waiter_cancelled(&self, resource: &str, owner: &str, reason: String) {
        let key = (resource.to_string(), owner.to_string());
        let sender = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned")
            .remove(&key);
        if let Some(tx) = sender {
            let _ = tx.send(WaitOutcome::Cancelled(reason));
        }
    }
}

/// Handle returned by [`DaemonServer::start_background`] for embedded/in-process tests and benchmarks.
pub struct RunningDaemon {
    pub paths: RuntimePaths,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<Result<(), DaemonError>>,
}

impl RunningDaemon {
    pub async fn shutdown(self) -> Result<(), DaemonError> {
        let _ = self.shutdown_tx.send(true);
        self.join_handle
            .await
            .map_err(|e| DaemonError::Protocol(format!("daemon task join error: {e}")))?
    }
}

/// Local Unix domain socket Governor daemon server.
pub struct DaemonServer {
    listener: UnixListener,
    shared: Arc<DaemonShared>,
    shutdown_rx: watch::Receiver<bool>,
}

impl DaemonServer {
    /// Binds the UDS listener (`0700` dir / `0600` socket), restores persisted engine state,
    /// and applies resource policies from `config`.
    pub async fn bind(config: GovernorConfig, paths: RuntimePaths) -> Result<Self, DaemonError> {
        ensure_private_dir(&paths.state_dir)?;
        if let Some(parent) = paths.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }

        prepare_socket_path(&paths.socket_path).await?;
        let listener = UnixListener::bind(&paths.socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o600))?;
        }

        write_pid_file(&paths.pid_path, std::process::id())?;

        let persisted = load_engine_state(&paths.state_path)?;
        let mut engine = Engine::from_state(SystemClock, persisted);
        engine.apply_config(&config);
        save_engine_state(&paths.state_path, engine.state())?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(DaemonShared {
            config,
            audit_log: AuditLog::new(paths.audit_path.clone()),
            paths,
            started_at: Instant::now(),
            engine: Mutex::new(engine),
            resource_locks: Mutex::new(HashMap::new()),
            waiter_channels: Mutex::new(HashMap::new()),
            shutdown_tx,
        });

        Ok(Self {
            listener,
            shared,
            shutdown_rx,
        })
    }

    /// Runs the daemon accept loop and background expiry sweeper until shutdown or signal.
    pub async fn run(mut self) -> Result<(), DaemonError> {
        let sweep_shared = Arc::clone(&self.shared);
        let mut sweep_shutdown = self.shutdown_rx.clone();
        let sweep_ms = self.shared.config.daemon.sweep_interval_ms.max(25);
        let sweep_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(sweep_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        run_expiry_sweep(Arc::clone(&sweep_shared)).await;
                    }
                    _ = sweep_shutdown.changed() => {
                        if *sweep_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        loop {
            tokio::select! {
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let conn_shared = Arc::clone(&self.shared);
                            let conn_shutdown = self.shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, conn_shared, conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            let _ = err;
                        }
                    }
                }
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // Wake any remaining blocked waiters on shutdown.
        {
            let mut waiters = self
                .shared
                .waiter_channels
                .lock()
                .expect("waiter channels poisoned");
            for (_, tx) in waiters.drain() {
                let _ = tx.send(WaitOutcome::Cancelled("daemon shutting down".into()));
            }
        }

        let _ = sweep_handle.await;
        cleanup_runtime_files(&self.shared.paths);
        Ok(())
    }

    /// Runs the daemon in the foreground with OS `SIGINT` / `SIGTERM` graceful shutdown.
    pub async fn run_with_signals(self) -> Result<(), DaemonError> {
        let shutdown_tx = self.shared.shutdown_tx.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        self.run().await
    }

    /// Binds and spawns the daemon in a background Tokio task (ideal for tests and `governor bench`).
    pub async fn start_background(
        config: GovernorConfig,
        paths: RuntimePaths,
    ) -> Result<RunningDaemon, DaemonError> {
        let server = Self::bind(config, paths.clone()).await?;
        let shutdown_tx = server.shared.shutdown_tx.clone();
        let join_handle = tokio::spawn(async move { server.run().await });
        Ok(RunningDaemon {
            paths,
            shutdown_tx,
            join_handle,
        })
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn prepare_socket_path(socket_path: &Path) -> Result<(), DaemonError> {
    if socket_path.exists() {
        if UnixStream::connect(socket_path).await.is_ok() {
            return Err(DaemonError::AlreadyRunning(socket_path.to_path_buf()));
        }
        let _ = fs::remove_file(socket_path);
    }
    Ok(())
}

fn cleanup_runtime_files(paths: &RuntimePaths) {
    let _ = fs::remove_file(&paths.socket_path);
    let _ = fs::remove_file(&paths.pid_path);
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &RpcResponse,
) -> Result<(), DaemonError> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn handle_connection(
    stream: UnixStream,
    shared: Arc<DaemonShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: RpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                write_response(
                    &mut write_half,
                    &RpcResponse::Error {
                        code: "invalid_request".to_string(),
                        message: err.to_string(),
                    },
                )
                .await?;
                continue;
            }
        };

        match req {
            RpcRequest::Ping => {
                let resp = RpcResponse::Pong {
                    pid: std::process::id(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    socket: shared.paths.socket_path.display().to_string(),
                    state_dir: shared.paths.state_dir.display().to_string(),
                    uptime_secs: shared.started_at.elapsed().as_secs(),
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::Shutdown => {
                write_response(&mut write_half, &RpcResponse::ShuttingDown).await?;
                let _ = shared.shutdown_tx.send(true);
                break;
            }
            RpcRequest::Acquire {
                resource,
                owner,
                mode,
                priority,
                ttl_secs,
                max_shared_readers,
                command,
                meta,
                wait,
                wait_timeout_secs,
            } => {
                handle_acquire(
                    &shared,
                    &mut reader,
                    &mut write_half,
                    &mut shutdown_rx,
                    AcquireParams {
                        resource,
                        owner,
                        mode,
                        priority,
                        ttl_secs,
                        max_shared_readers,
                        command,
                        meta,
                        wait,
                        wait_timeout_secs,
                    },
                )
                .await?;
            }
            RpcRequest::Renew {
                resource,
                lease_id,
                ttl_secs,
            } => {
                let effective_ttl =
                    ttl_secs.unwrap_or_else(|| shared.config.effective_default_ttl_secs(&resource));
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    match engine.renew(&resource, &lease_id, effective_ttl) {
                        Ok(lease) => match shared.persist_locked(&mut engine) {
                            Ok(()) => RpcResponse::Renewed { lease },
                            Err(err) => internal_error(err),
                        },
                        Err(err) => domain_error(err),
                    }
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::Release { resource, lease_id } => {
                let resp = handle_release(&shared, &resource, &lease_id).await;
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::CancelLease {
                resource,
                lease_id,
                owner,
                reason,
            } => {
                let resp = handle_cancel_lease(
                    &shared,
                    &resource,
                    lease_id.as_deref(),
                    owner.as_deref(),
                    reason,
                )
                .await;
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::AttachPgid {
                resource,
                lease_id,
                pgid,
            } => {
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    match engine.attach_pgid(&resource, &lease_id, pgid) {
                        Ok(_) => match shared.persist_locked(&mut engine) {
                            Ok(()) => RpcResponse::PgidAttached {
                                resource,
                                lease_id,
                                pgid,
                            },
                            Err(err) => internal_error(err),
                        },
                        Err(err) => domain_error(err),
                    }
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::Verify { resource, fence } => {
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let valid = engine.verify_fence(&resource, fence);
                    let events = engine.drain_events();
                    let _ = shared.audit_log.append(&events);
                    RpcResponse::Verified {
                        resource,
                        fence,
                        valid,
                    }
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::Status { resource } => {
                let resources = {
                    let engine = shared.engine.lock().expect("engine mutex poisoned");
                    match resource {
                        Some(res) => engine.snapshot_for(&res).into_iter().collect(),
                        None => engine.snapshots(),
                    }
                };
                write_response(&mut write_half, &RpcResponse::Status { resources }).await?;
            }
            RpcRequest::QueueLs { resource } => {
                let waiters = {
                    let engine = shared.engine.lock().expect("engine mutex poisoned");
                    engine.queue_for(&resource)
                };
                write_response(&mut write_half, &RpcResponse::Queue { resource, waiters }).await?;
            }
            RpcRequest::QueueBump { resource, owner } => {
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    match engine.bump(&resource, &owner) {
                        Ok(()) => match shared.persist_locked(&mut engine) {
                            Ok(()) => RpcResponse::Ok {
                                message: format!("bumped `{owner}` to front of `{resource}`"),
                            },
                            Err(err) => internal_error(err),
                        },
                        Err(err) => domain_error(err),
                    }
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::QueueReorder { resource, order } => {
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    match engine.reorder(&resource, &order) {
                        Ok(()) => match shared.persist_locked(&mut engine) {
                            Ok(()) => RpcResponse::Ok {
                                message: format!("reordered queue for `{resource}`"),
                            },
                            Err(err) => internal_error(err),
                        },
                        Err(err) => domain_error(err),
                    }
                };
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::QueueCancel { resource, owner } => {
                let resp = handle_queue_cancel(&shared, &resource, &owner).await;
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::ClearDirty { resource } => {
                let resp = handle_clear_dirty(&shared, &resource).await;
                write_response(&mut write_half, &resp).await?;
            }
            RpcRequest::Audit { resource, limit } => {
                let resp = match shared.audit_log.tail(resource.as_deref(), limit) {
                    Ok(events) => RpcResponse::Audit { events },
                    Err(err) => internal_error(DaemonError::Storage(err)),
                };
                write_response(&mut write_half, &resp).await?;
            }
        }
    }

    Ok(())
}

struct AcquireParams {
    resource: String,
    owner: String,
    mode: LeaseMode,
    priority: i32,
    ttl_secs: Option<u64>,
    max_shared_readers: Option<usize>,
    command: Option<String>,
    meta: std::collections::BTreeMap<String, String>,
    wait: bool,
    wait_timeout_secs: Option<u64>,
}

async fn handle_acquire<R, W>(
    shared: &Arc<DaemonShared>,
    reader: &mut BufReader<R>,
    writer: &mut W,
    shutdown_rx: &mut watch::Receiver<bool>,
    params: AcquireParams,
) -> Result<(), DaemonError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let effective_ttl = params
        .ttl_secs
        .unwrap_or_else(|| shared.config.effective_default_ttl_secs(&params.resource));

    let res_lock = shared.resource_lock(&params.resource);
    let wait_rx = {
        let _guard = res_lock.lock().await;

        // If this would mint a fresh Exclusive lease and the resource has a precondition hook,
        // run the precondition hook before granting.
        if params.mode == LeaseMode::Exclusive
            && let Some(pre_cmd) = shared
                .config
                .hooks_for(&params.resource)
                .and_then(|h| h.precondition.clone())
        {
            let (would_grant, next_fence) = {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                (
                    engine.would_grant_fresh(
                        &params.resource,
                        &params.owner,
                        params.mode,
                        params.priority,
                        params.max_shared_readers,
                    ),
                    engine.next_fence_preview(&params.resource),
                )
            };

            if would_grant {
                let timeout = Duration::from_secs(
                    shared.config.effective_hook_timeout_secs(&params.resource),
                );
                let ctx = HookContext {
                    resource: params.resource.clone(),
                    owner: params.owner.clone(),
                    lease_id: format!("{}-f{}", params.resource, next_fence.0),
                    fence: next_fence,
                    mode: LeaseMode::Exclusive,
                    event: HookEvent::Precondition,
                    meta: params.meta.clone(),
                };
                let outcome = run_hook(&pre_cmd, &ctx, timeout).await;
                if !outcome.success {
                    {
                        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                        engine.mark_dirty(
                            &params.resource,
                            format!("precondition failed: {}", outcome.detail),
                            AuditEventKind::PreconditionFailed,
                            Some(params.owner.clone()),
                            None,
                            None,
                        );
                        let _ = shared.persist_locked(&mut engine);
                    }
                    write_response(
                        writer,
                        &RpcResponse::Error {
                            code: "precondition_failed".to_string(),
                            message: format!(
                                "precondition hook failed for `{}`: {}",
                                params.resource, outcome.detail
                            ),
                        },
                    )
                    .await?;
                    return Ok(());
                }
            }
        }

        let acquire_result = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let fence_before = engine
                .state()
                .resources
                .get(&params.resource)
                .map(|r| r.last_fence)
                .unwrap_or(FenceToken(0));
            match engine.acquire_or_enqueue(AcquireRequest {
                resource: params.resource.clone(),
                owner: params.owner.clone(),
                mode: params.mode,
                priority: params.priority,
                ttl_secs: effective_ttl,
                max_shared_readers: params.max_shared_readers,
                command: params.command.clone(),
                meta: params.meta.clone(),
            }) {
                Ok(out) => match shared.persist_locked(&mut engine) {
                    Ok(()) => {
                        let fresh_grant = matches!(
                            &out,
                            AcquireOutcome::Granted { lease } if lease.fence != fence_before
                        );
                        Ok((out, fresh_grant))
                    }
                    Err(err) => Err(internal_error(err)),
                },
                Err(err) => Err(domain_error(err)),
            }
        };

        let (outcome, fresh_grant) = match acquire_result {
            Ok(pair) => pair,
            Err(err_resp) => {
                write_response(writer, &err_resp).await?;
                return Ok(());
            }
        };

        match outcome {
            AcquireOutcome::Granted { lease } => {
                if fresh_grant {
                    spawn_on_grant_hook(shared, lease.clone());
                }
                write_response(writer, &RpcResponse::Granted { lease }).await?;
                return Ok(());
            }
            AcquireOutcome::Queued { position, waiter } => {
                if !params.wait {
                    write_response(writer, &RpcResponse::Queued { position, waiter }).await?;
                    return Ok(());
                }
                let (tx, rx) = oneshot::channel();
                shared
                    .waiter_channels
                    .lock()
                    .expect("waiter channels poisoned")
                    .insert((params.resource.clone(), params.owner.clone()), tx);

                // Stream immediate Queued notification before waiting for promotion.
                write_response(writer, &RpcResponse::Queued { position, waiter }).await?;
                rx
            }
        }
    };

    // Wait for promotion, cancellation, client disconnect, or wait timeout.
    let mut disconnect_buf = String::new();
    let timeout_fut = async {
        match params.wait_timeout_secs {
            Some(secs) => tokio::time::sleep(Duration::from_secs(secs)).await,
            None => std::future::pending::<()>().await,
        }
    };

    tokio::select! {
        res = wait_rx => {
            match res {
                Ok(WaitOutcome::Granted(lease)) => {
                    write_response(writer, &RpcResponse::Granted { lease }).await?;
                }
                Ok(WaitOutcome::Cancelled(reason)) => {
                    write_response(writer, &RpcResponse::Error {
                        code: "cancelled".to_string(),
                        message: reason,
                    }).await?;
                }
                Err(_) => {
                    write_response(writer, &RpcResponse::Error {
                        code: "daemon_shutdown".to_string(),
                        message: "daemon closed wait channel".to_string(),
                    }).await?;
                }
            }
        }
        _ = timeout_fut => {
            shared
                .waiter_channels
                .lock()
                .expect("waiter channels poisoned")
                .remove(&(params.resource.clone(), params.owner.clone()));
            let _ = cancel_waiter_and_promote(shared, &params.resource, &params.owner).await;
            write_response(writer, &RpcResponse::Error {
                code: "wait_timeout".to_string(),
                message: format!("timed out waiting for resource `{}`", params.resource),
            }).await?;
        }
        _ = reader.read_line(&mut disconnect_buf) => {
            // Blocking client disconnected while queued: remove waiter so it doesn't stall the queue.
            shared
                .waiter_channels
                .lock()
                .expect("waiter channels poisoned")
                .remove(&(params.resource.clone(), params.owner.clone()));
            let _ = cancel_waiter_and_promote(shared, &params.resource, &params.owner).await;
        }
        _ = shutdown_rx.changed() => {
            write_response(writer, &RpcResponse::Error {
                code: "daemon_shutdown".to_string(),
                message: "daemon shutting down".to_string(),
            }).await?;
        }
    }

    Ok(())
}

async fn handle_release(shared: &Arc<DaemonShared>, resource: &str, lease_id: &str) -> RpcResponse {
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    let lease = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        match engine.get_lease(resource, lease_id) {
            Some(l) => l,
            None => {
                return domain_error(GovernorError::LeaseNotFound(
                    lease_id.to_string(),
                    resource.to_string(),
                ));
            }
        }
    };

    if lease.mode == LeaseMode::Exclusive
        && let Some(post_cmd) = shared
            .config
            .hooks_for(resource)
            .and_then(|h| h.postcondition.clone())
    {
        {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.record_event(
                resource,
                AuditEventKind::ReleaseRequested,
                Some(lease.owner.clone()),
                Some(lease.lease_id.clone()),
                Some(lease.fence),
                None,
            );
            let events = engine.drain_events();
            let _ = shared.audit_log.append(&events);
        }

        let timeout = Duration::from_secs(shared.config.effective_hook_timeout_secs(resource));
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::Postcondition,
            meta: lease.meta.clone(),
        };
        let outcome = run_hook(&post_cmd, &ctx, timeout).await;
        if !outcome.success {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let _ =
                engine.release_without_promote(resource, lease_id, Some(outcome.detail.clone()));
            if let Err(err) = shared.persist_locked(&mut engine) {
                return internal_error(err);
            }
            return RpcResponse::Error {
                code: "postcondition_failed".to_string(),
                message: format!(
                    "postcondition hook failed for `{resource}`; resource quarantined as dirty: {}",
                    outcome.detail
                ),
            };
        }
    }

    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        if let Err(err) = engine.release_without_promote(resource, lease_id, None) {
            return domain_error(err);
        }
        if let Err(err) = shared.persist_locked(&mut engine) {
            return internal_error(err);
        }
    }

    let promoted = promote_and_notify_locked(shared, resource).await;
    RpcResponse::Released {
        resource: resource.to_string(),
        lease_id: lease_id.to_string(),
        promoted_count: promoted.len(),
    }
}

async fn handle_cancel_lease(
    shared: &Arc<DaemonShared>,
    resource: &str,
    lease_id: Option<&str>,
    owner: Option<&str>,
    reason: Option<String>,
) -> RpcResponse {
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    let cancel_res = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        match engine.cancel_lease_without_promote(resource, lease_id, owner, reason.clone()) {
            Ok(removed) => match shared.persist_locked(&mut engine) {
                Ok(()) => Ok(removed),
                Err(err) => return internal_error(err),
            },
            Err(err) => Err(err),
        }
    };

    match cancel_res {
        Ok(removed) => {
            let mut reaped_pgids = Vec::new();
            if !removed.pgids.is_empty() {
                let grace = Duration::from_secs(shared.config.effective_reap_grace_secs(resource));
                let results = reap_pgids(&removed.pgids, grace).await;
                for r in results {
                    if !r.rejected_unsafe {
                        reaped_pgids.push(r.pgid);
                    }
                }
                if !reaped_pgids.is_empty() {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    engine.record_event(
                        resource,
                        AuditEventKind::Reaped,
                        Some(removed.owner.clone()),
                        Some(removed.lease_id.clone()),
                        Some(removed.fence),
                        Some(format!("pgids={reaped_pgids:?}")),
                    );
                    let _ = shared.persist_locked(&mut engine);
                }
            }

            let _ = promote_and_notify_locked(shared, resource).await;
            RpcResponse::Cancelled {
                resource: resource.to_string(),
                owner: Some(removed.owner),
                lease_id: Some(removed.lease_id),
                reaped_pgids,
            }
        }
        Err(GovernorError::LeaseNotFound(_, _)) if lease_id.is_none() && owner.is_some() => {
            // Fall back to cancelling a queued waiter for that owner.
            let target_owner = owner.expect("checked is_some");
            let waiter_res = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                match engine.cancel_waiter(resource, target_owner) {
                    Ok((waiter, promoted)) => match shared.persist_locked(&mut engine) {
                        Ok(()) => Ok((waiter, promoted)),
                        Err(err) => return internal_error(err),
                    },
                    Err(err) => Err(err),
                }
            };
            match waiter_res {
                Ok((waiter, promoted)) => {
                    shared.notify_waiter_cancelled(
                        resource,
                        &waiter.owner,
                        reason.unwrap_or_else(|| "cancelled by operator".to_string()),
                    );
                    dispatch_promoted(shared, promoted);
                    RpcResponse::Cancelled {
                        resource: resource.to_string(),
                        owner: Some(waiter.owner),
                        lease_id: None,
                        reaped_pgids: Vec::new(),
                    }
                }
                Err(err) => domain_error(err),
            }
        }
        Err(err) => domain_error(err),
    }
}

async fn handle_queue_cancel(
    shared: &Arc<DaemonShared>,
    resource: &str,
    owner: &str,
) -> RpcResponse {
    match cancel_waiter_and_promote(shared, resource, owner).await {
        None => {
            shared.notify_waiter_cancelled(
                resource,
                owner,
                "removed from queue via queue cancel".to_string(),
            );
            RpcResponse::Ok {
                message: format!("cancelled queued waiter `{owner}` on `{resource}`"),
            }
        }
        Some(resp) => resp,
    }
}

async fn cancel_waiter_and_promote(
    shared: &Arc<DaemonShared>,
    resource: &str,
    owner: &str,
) -> Option<RpcResponse> {
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    let promoted = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        match engine.cancel_waiter(resource, owner) {
            Ok((_waiter, promoted)) => {
                if let Err(err) = shared.persist_locked(&mut engine) {
                    return Some(internal_error(err));
                }
                promoted
            }
            Err(err) => return Some(domain_error(err)),
        }
    };
    dispatch_promoted(shared, promoted);
    None
}

async fn handle_clear_dirty(shared: &Arc<DaemonShared>, resource: &str) -> RpcResponse {
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        engine.clear_dirty_without_promote(resource);
        if let Err(err) = shared.persist_locked(&mut engine) {
            return internal_error(err);
        }
    }

    let promoted = promote_and_notify_locked(shared, resource).await;
    RpcResponse::DirtyCleared {
        resource: resource.to_string(),
        promoted_count: promoted.len(),
    }
}

/// Promotes eligible waiters while holding `resource_lock(resource)`.
/// Runs any configured `precondition` hook before promoting an `Exclusive` waiter.
async fn promote_and_notify_locked(shared: &Arc<DaemonShared>, resource: &str) -> Vec<Lease> {
    let mut all_promoted = Vec::new();
    let pre_cmd = shared
        .config
        .hooks_for(resource)
        .and_then(|h| h.precondition.clone());

    loop {
        let next_waiter = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.peek_promotable_waiter(resource)
        };
        let Some(waiter) = next_waiter else {
            break;
        };

        if waiter.mode == LeaseMode::Exclusive
            && let Some(cmd) = &pre_cmd
        {
            let next_fence = {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                engine.next_fence_preview(resource)
            };
            let timeout = Duration::from_secs(shared.config.effective_hook_timeout_secs(resource));
            let ctx = HookContext {
                resource: resource.to_string(),
                owner: waiter.owner.clone(),
                lease_id: format!("{resource}-f{}", next_fence.0),
                fence: next_fence,
                mode: LeaseMode::Exclusive,
                event: HookEvent::Precondition,
                meta: waiter.meta.clone(),
            };
            let outcome = run_hook(cmd, &ctx, timeout).await;
            if !outcome.success {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                engine.mark_dirty(
                    resource,
                    format!("precondition failed before promotion: {}", outcome.detail),
                    AuditEventKind::PreconditionFailed,
                    Some(waiter.owner.clone()),
                    None,
                    None,
                );
                let _ = shared.persist_locked(&mut engine);
                break;
            }
        }

        let batch = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let promoted = engine.promote_resource(resource);
            if promoted.is_empty() {
                break;
            }
            let _ = shared.persist_locked(&mut engine);
            promoted
        };

        dispatch_promoted(shared, batch.clone());
        all_promoted.extend(batch);
    }

    all_promoted
}

fn dispatch_promoted(shared: &Arc<DaemonShared>, promoted: Vec<Lease>) {
    for lease in promoted {
        shared.notify_waiter_granted(&lease);
        spawn_on_grant_hook(shared, lease);
    }
}

fn spawn_on_grant_hook(shared: &Arc<DaemonShared>, lease: Lease) {
    if let Some(cmd) = shared
        .config
        .hooks_for(&lease.resource)
        .and_then(|h| h.on_grant.clone())
    {
        let hook_shared = Arc::clone(shared);
        let timeout =
            Duration::from_secs(shared.config.effective_hook_timeout_secs(&lease.resource));
        tokio::spawn(async move {
            let ctx = HookContext {
                resource: lease.resource.clone(),
                owner: lease.owner.clone(),
                lease_id: lease.lease_id.clone(),
                fence: lease.fence,
                mode: lease.mode,
                event: HookEvent::OnGrant,
                meta: lease.meta.clone(),
            };
            let outcome = run_hook(&cmd, &ctx, timeout).await;
            if !outcome.success {
                let mut engine = hook_shared.engine.lock().expect("engine mutex poisoned");
                engine.record_event(
                    &lease.resource,
                    AuditEventKind::HookFailed,
                    Some(lease.owner),
                    Some(lease.lease_id),
                    Some(lease.fence),
                    Some(format!("on_grant: {}", outcome.detail)),
                );
                let events = engine.drain_events();
                let _ = hook_shared.audit_log.append(&events);
            }
        });
    }
}

async fn run_expiry_sweep(shared: Arc<DaemonShared>) {
    let expired = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let expired = engine.expire_stale_without_promote();
        if !expired.is_empty() {
            let _ = shared.persist_locked(&mut engine);
        }
        expired
    };

    if expired.is_empty() {
        return;
    }

    let mut affected_resources = BTreeSet::new();
    for lease in expired {
        affected_resources.insert(lease.resource.clone());

        if !lease.pgids.is_empty() {
            let grace =
                Duration::from_secs(shared.config.effective_reap_grace_secs(&lease.resource));
            let results = reap_pgids(&lease.pgids, grace).await;
            let reaped: Vec<i32> = results
                .into_iter()
                .filter(|r| !r.rejected_unsafe)
                .map(|r| r.pgid)
                .collect();
            if !reaped.is_empty() {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                engine.record_event(
                    &lease.resource,
                    AuditEventKind::Reaped,
                    Some(lease.owner.clone()),
                    Some(lease.lease_id.clone()),
                    Some(lease.fence),
                    Some(format!("pgids={reaped:?}")),
                );
                let events = engine.drain_events();
                let _ = shared.audit_log.append(&events);
            }
        }

        if let Some(cmd) = shared
            .config
            .hooks_for(&lease.resource)
            .and_then(|h| h.on_expire.clone())
        {
            let hook_shared = Arc::clone(&shared);
            let timeout =
                Duration::from_secs(shared.config.effective_hook_timeout_secs(&lease.resource));
            tokio::spawn(async move {
                let ctx = HookContext {
                    resource: lease.resource.clone(),
                    owner: lease.owner.clone(),
                    lease_id: lease.lease_id.clone(),
                    fence: lease.fence,
                    mode: lease.mode,
                    event: HookEvent::OnExpire,
                    meta: lease.meta.clone(),
                };
                let outcome = run_hook(&cmd, &ctx, timeout).await;
                if !outcome.success {
                    let mut engine = hook_shared.engine.lock().expect("engine mutex poisoned");
                    engine.record_event(
                        &lease.resource,
                        AuditEventKind::HookFailed,
                        Some(lease.owner),
                        Some(lease.lease_id),
                        Some(lease.fence),
                        Some(format!("on_expire: {}", outcome.detail)),
                    );
                    let events = engine.drain_events();
                    let _ = hook_shared.audit_log.append(&events);
                }
            });
        }
    }

    for resource in affected_resources {
        let res_lock = shared.resource_lock(&resource);
        let _guard = res_lock.lock().await;
        let _ = promote_and_notify_locked(&shared, &resource).await;
    }
}

fn domain_error(err: GovernorError) -> RpcResponse {
    let code = match &err {
        GovernorError::EmptyResourceName => "empty_resource_name",
        GovernorError::EmptyOwner => "empty_owner",
        GovernorError::ResourceDirty(_, _) => "resource_dirty",
        GovernorError::LeaseNotFound(_, _) => "lease_not_found",
        GovernorError::ConflictingMode(_, _) => "conflicting_mode",
        GovernorError::WaiterNotFound(_, _) => "waiter_not_found",
        GovernorError::InvalidTtl(_, _) => "invalid_ttl",
        GovernorError::InvalidMaxShared(_) => "invalid_max_shared",
        GovernorError::InvalidDuration(_) => "invalid_duration",
    };
    RpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

fn internal_error(err: DaemonError) -> RpcResponse {
    RpcResponse::Error {
        code: "internal_error".to_string(),
        message: err.to_string(),
    }
}

// Keep unused imports clean for FenceToken if not referenced directly outside RPC.
const _: fn(FenceToken) -> u64 = FenceToken::as_u64;
