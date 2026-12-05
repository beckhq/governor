use crate::DaemonError;
use crate::hooks::{HookContext, HookEvent, run_hook};
use crate::paths::RuntimePaths;
use crate::reaper::{reap_tracked_pgids, validate_pgid_attachment};
use crate::storage::{
    AuditLog, StateDirLock, ensure_existing_dir, load_engine_state, save_engine_state,
    write_pid_file,
};
use governor_core::{
    AuditEventKind, FenceToken, GovernorConfig, GovernorError, Lease, LeaseMode, RpcRequest,
    RpcResponse, SystemClock, TrackedPgid,
};
use governor_engine::{AcquireOutcome, AcquireRequest, Engine, EngineState, collect_tracked_pgids};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, oneshot, watch};

type WaiterKey = (String, String, Option<String>);
type WaiterChannelMap = HashMap<WaiterKey, Vec<(u64, oneshot::Sender<WaitOutcome>)>>;

static WAITER_REG_SEQ: AtomicU64 = AtomicU64::new(1);

/// Tracks in-flight async tasks (connections or hooks) so shutdown and tests can wait
/// deterministically until all active tasks finish before releasing `StateDirLock`.
struct TaskTracker {
    active: AtomicUsize,
    idle_notify: Notify,
}

impl TaskTracker {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            idle_notify: Notify::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> TaskGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct TaskGuard {
    tracker: Arc<TaskTracker>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.idle_notify.notify_waiters();
        }
    }
}

/// Shared settlement state across all concurrent subscribers awaiting the same `WaiterKey`.
/// Ensures a promoted lease is cancelled ONLY if every subscriber failed to receive it.
struct GrantDelivery {
    lease: Lease,
    state: Mutex<DeliveryState>,
}

struct DeliveryState {
    pending: usize,
    delivered: usize,
}

impl GrantDelivery {
    fn new(lease: Lease, subscriber_count: usize) -> Arc<Self> {
        Arc::new(Self {
            lease,
            state: Mutex::new(DeliveryState {
                pending: subscriber_count,
                delivered: 0,
            }),
        })
    }

    fn mark_delivered(&self) {
        let mut st = self.state.lock().expect("delivery mutex poisoned");
        st.delivered = st.delivered.saturating_add(1);
        st.pending = st.pending.saturating_sub(1);
    }

    /// Marks one subscriber as unable to receive the grant; returns `true` iff no subscriber
    /// succeeded and no other subscriber remains pending (so the lease must be cancelled).
    fn mark_failed(&self) -> bool {
        let mut st = self.state.lock().expect("delivery mutex poisoned");
        st.pending = st.pending.saturating_sub(1);
        st.pending == 0 && st.delivered == 0
    }
}

enum WaitOutcome {
    Granted(Arc<GrantDelivery>),
    Cancelled(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnregisterOutcome {
    StillSubscribed,
    LastRemoved,
    AlreadyDispatched,
}

struct DaemonShared {
    config: GovernorConfig,
    paths: RuntimePaths,
    audit_log: AuditLog,
    started_at: Instant,
    engine: Mutex<Engine<SystemClock>>,
    resource_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    waiter_channels: Mutex<WaiterChannelMap>,
    shutdown_tx: watch::Sender<bool>,
    conn_tracker: Arc<TaskTracker>,
    hook_tracker: Arc<TaskTracker>,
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

    /// Persists engine state atomically; if `save_engine_state` fails, rolls back in-memory
    /// engine state to `(prev_state, prev_events)` so memory and disk never diverge.
    ///
    /// Once `save_engine_state` succeeds, audit events are flushed and cleared only on success
    /// (retaining them for retry on subsequent flushes if the audit append transiently fails).
    fn commit_locked(
        &self,
        engine: &mut Engine<SystemClock>,
        prev_state: EngineState,
        prev_events: usize,
    ) -> Result<(), DaemonError> {
        if let Err(err) = save_engine_state(&self.paths.state_path, engine.state()) {
            engine.restore_state(prev_state, prev_events);
            return Err(DaemonError::Storage(err));
        }
        if self.audit_log.append(engine.pending_events()).is_ok() {
            engine.clear_events();
        }
        Ok(())
    }

    fn register_waiter(&self, key: WaiterKey, tx: oneshot::Sender<WaitOutcome>) -> u64 {
        let reg_id = WAITER_REG_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned");
        guard.entry(key).or_default().push((reg_id, tx));
        reg_id
    }

    /// Removes a specific subscription and distinguishes whether other live subscribers remain
    /// or whether the key was already dispatched by grant/cancel notification.
    fn unregister_waiter(&self, key: &WaiterKey, reg_id: u64) -> UnregisterOutcome {
        let mut guard = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned");
        let Some(list) = guard.get_mut(key) else {
            return UnregisterOutcome::AlreadyDispatched;
        };
        let prev_len = list.len();
        list.retain(|(id, _)| *id != reg_id);
        if list.len() == prev_len {
            return UnregisterOutcome::AlreadyDispatched;
        }
        if list.is_empty() {
            guard.remove(key);
            UnregisterOutcome::LastRemoved
        } else {
            UnregisterOutcome::StillSubscribed
        }
    }

    /// Notifies all registered blocking subscribers for `lease`'s waiter key.
    /// Returns `true` iff there were blocking subscribers AND every single send failed
    /// (meaning all receivers already dropped, so the newly minted lease must be cancelled).
    fn notify_waiter_granted(&self, lease: &Lease) -> bool {
        let key = (
            lease.resource.clone(),
            lease.owner.clone(),
            lease.invocation_id.clone(),
        );
        let senders = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned")
            .remove(&key);
        if let Some(list) = senders
            && !list.is_empty()
        {
            let delivery = GrantDelivery::new(lease.clone(), list.len());
            let mut all_failed = false;
            for (_, tx) in list {
                if tx
                    .send(WaitOutcome::Granted(Arc::clone(&delivery)))
                    .is_err()
                    && delivery.mark_failed()
                {
                    all_failed = true;
                }
            }
            return all_failed;
        }
        false
    }

    fn notify_waiter_cancelled(
        &self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
        reason: String,
    ) {
        let key: WaiterKey = (
            resource.to_string(),
            owner.to_string(),
            invocation_id.map(str::to_string),
        );
        let senders = self
            .waiter_channels
            .lock()
            .expect("waiter channels poisoned")
            .remove(&key);
        if let Some(list) = senders {
            for (_, tx) in list {
                let _ = tx.send(WaitOutcome::Cancelled(reason.clone()));
            }
        }
    }
}

/// Handle returned by [`DaemonServer::start_background`] for embedded/in-process tests and benchmarks.
pub struct RunningDaemon {
    pub paths: RuntimePaths,
    shutdown_tx: watch::Sender<bool>,
    hook_tracker: Arc<TaskTracker>,
    join_handle: tokio::task::JoinHandle<Result<(), DaemonError>>,
}

impl RunningDaemon {
    /// Waits deterministically until all currently spawned background hooks (`on_grant`, `on_expire`)
    /// have completed (useful for sleep-free deterministic tests).
    pub async fn wait_hooks_idle(&self) {
        self.hook_tracker.wait_idle().await;
    }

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
    _state_lock: StateDirLock,
}

impl DaemonServer {
    /// Acquires exclusive ownership of `state_dir`, binds the UDS listener (`0600`), restores
    /// persisted engine state, and applies resource policies from `config`.
    pub async fn bind(config: GovernorConfig, paths: RuntimePaths) -> Result<Self, DaemonError> {
        // Acquire exclusive state-dir lock BEFORE inspecting socket or loading state.
        // StateDirLock::acquire strictly verifies `state_dir` is owned and mode 0700.
        let state_lock = StateDirLock::acquire(&paths.state_dir)?;
        if let Some(parent) = paths.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_existing_dir(parent)?;
        }

        prepare_socket_path(&paths.socket_path).await?;
        let listener = UnixListener::bind(&paths.socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o600))?;
        }

        write_pid_file(&paths.pid_path, std::process::id())?;

        let audit_log = AuditLog::new(paths.audit_path.clone());
        let persisted = load_engine_state(&paths.state_path)?;
        let mut engine = Engine::from_state(SystemClock, persisted);
        engine.apply_config(&config);
        // Discard any crash-restored transient blocking waiters whose sockets disappeared
        // with the previous daemon BEFORE recovery promotion or accepting new connections.
        let _ = engine.remove_transient_waiters();
        save_engine_state(&paths.state_path, engine.state())?;
        if !engine.pending_events().is_empty() && audit_log.append(engine.pending_events()).is_ok()
        {
            engine.clear_events();
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(DaemonShared {
            config,
            audit_log,
            paths,
            started_at: Instant::now(),
            engine: Mutex::new(engine),
            resource_locks: Mutex::new(HashMap::new()),
            waiter_channels: Mutex::new(HashMap::new()),
            shutdown_tx,
            conn_tracker: Arc::new(TaskTracker::new()),
            hook_tracker: Arc::new(TaskTracker::new()),
        });

        Ok(Self {
            listener,
            shared,
            shutdown_rx,
            _state_lock: state_lock,
        })
    }

    /// Runs the daemon accept loop and background expiry sweeper until shutdown or signal.
    pub async fn run(mut self) -> Result<(), DaemonError> {
        // Resume any pending PGID reaps persisted prior to a crash/restart before serving traffic.
        recover_pending_reaps(Arc::clone(&self.shared)).await;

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
                            let guard = self.shared.conn_tracker.enter();
                            tokio::spawn(async move {
                                let _guard = guard;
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

        // Stop accepting new clients immediately.
        drop(self.listener);

        // Wake any blocked waiters so connection handlers exit promptly.
        {
            let mut waiters = self
                .shared
                .waiter_channels
                .lock()
                .expect("waiter channels poisoned");
            for (_, list) in waiters.drain() {
                for (_, tx) in list {
                    let _ = tx.send(WaitOutcome::Cancelled("daemon shutting down".into()));
                }
            }
        }

        // Quiesce sweeper, all in-flight connection handlers, and all background hooks BEFORE
        // performing final durable cleanup and releasing `self._state_lock`.
        let _ = sweep_handle.await;
        self.shared.conn_tracker.wait_idle().await;
        self.shared.hook_tracker.wait_idle().await;

        {
            let mut engine = self.shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            let removed = engine.remove_transient_waiters();
            if !removed.is_empty() {
                let _ = self
                    .shared
                    .commit_locked(&mut engine, prev_state, prev_events);
            }
        }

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
        let hook_tracker = Arc::clone(&server.shared.hook_tracker);
        let join_handle = tokio::spawn(async move { server.run().await });
        Ok(RunningDaemon {
            paths,
            shutdown_tx,
            hook_tracker,
            join_handle,
        })
    }
}

async fn recover_pending_reaps(shared: Arc<DaemonShared>) {
    let pending = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        engine.all_pending_reaps()
    };
    for (resource, pr) in pending {
        let res_lock = shared.resource_lock(&resource);
        let _guard = res_lock.lock().await;
        reap_and_reconcile_locked(
            &shared,
            &resource,
            &pr.lease_id,
            &pr.owner,
            pr.fence,
            &pr.pgids,
            !pr.requires_postcondition,
        )
        .await;
        if pr.requires_postcondition {
            // Daemon crashed mid-release before postcondition succeeded: fail closed and quarantine.
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            engine.fail_reap_quarantine(
                &resource,
                &pr.lease_id,
                "release interrupted by daemon restart before postcondition completed".to_string(),
            );
            engine.complete_reap(&resource, &pr.lease_id);
            let _ = shared.commit_locked(&mut engine, prev_state, prev_events);
        }
        let _ = promote_and_notify_locked(&shared, &resource).await;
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

const WRITE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_NOTICE_TIMEOUT: Duration = Duration::from_millis(500);

async fn wait_until_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &RpcResponse,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    tokio::select! {
        res = tokio::time::timeout(WRITE_RESPONSE_TIMEOUT, async {
            writer.write_all(line.as_bytes()).await?;
            writer.flush().await
        }) => match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(DaemonError::Io(err)),
            Err(_) => Err(DaemonError::Timeout(
                "timed out writing RPC response to client".to_string(),
            )),
        },
        _ = wait_until_shutdown(shutdown_rx) => Err(DaemonError::Protocol(
            "daemon shutting down during response write".to_string(),
        )),
    }
}

/// Best-effort bounded write for final shutdown error frames after `shutdown_rx` is already true,
/// so a wedged/non-reading client can never stall daemon shutdown or retain `StateDirLock`.
async fn write_shutdown_notice<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &RpcResponse,
) -> Result<(), DaemonError> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    match tokio::time::timeout(SHUTDOWN_NOTICE_TIMEOUT, async {
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(DaemonError::Io(err)),
        Err(_) => Err(DaemonError::Timeout(
            "timed out writing shutdown notice to client".to_string(),
        )),
    }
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
        if *shutdown_rx.borrow() {
            break;
        }
        line.clear();
        let n = tokio::select! {
            read_res = reader.read_line(&mut line) => read_res?,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };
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
                    &mut shutdown_rx,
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
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::Shutdown => {
                write_response(
                    &mut write_half,
                    &RpcResponse::ShuttingDown,
                    &mut shutdown_rx,
                )
                .await?;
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
                invocation_id,
                try_only,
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
                        invocation_id,
                        try_only,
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
                let res_lock = shared.resource_lock(&resource);
                let _guard = res_lock.lock().await;
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let (prev_state, prev_events) = engine.snapshot_state();
                    match engine.renew(&resource, &lease_id, effective_ttl) {
                        Ok(lease) => {
                            match shared.commit_locked(&mut engine, prev_state, prev_events) {
                                Ok(()) => RpcResponse::Renewed { lease },
                                Err(err) => internal_error(err),
                            }
                        }
                        Err(err) => domain_error(err),
                    }
                };
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::Release { resource, lease_id } => {
                let resp = handle_release(&shared, &resource, &lease_id).await;
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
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
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::AttachPgid {
                resource,
                lease_id,
                pgid,
                boot_time_secs,
                start_time_us,
            } => {
                let res_lock = shared.resource_lock(&resource);
                let _guard = res_lock.lock().await;
                let resp = match validate_pgid_attachment(pgid, boot_time_secs, start_time_us) {
                    Ok(tracked) => {
                        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                        let (prev_state, prev_events) = engine.snapshot_state();
                        match engine.attach_tracked_pgid(&resource, &lease_id, tracked) {
                            Ok(_) => {
                                match shared.commit_locked(&mut engine, prev_state, prev_events) {
                                    Ok(()) => RpcResponse::PgidAttached {
                                        resource,
                                        lease_id,
                                        pgid,
                                    },
                                    Err(err) => internal_error(err),
                                }
                            }
                            Err(err) => domain_error(err),
                        }
                    }
                    Err(msg) => RpcResponse::Error {
                        code: "invalid_pgid".to_string(),
                        message: msg,
                    },
                };
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::Verify { resource, fence } => {
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let valid = engine.verify_fence(&resource, fence);
                    if shared.audit_log.append(engine.pending_events()).is_ok() {
                        engine.clear_events();
                    }
                    RpcResponse::Verified {
                        resource,
                        fence,
                        valid,
                    }
                };
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::Status { resource } => {
                let resources = {
                    let engine = shared.engine.lock().expect("engine mutex poisoned");
                    match resource {
                        Some(res) => engine.snapshot_for(&res).into_iter().collect(),
                        None => engine.snapshots(),
                    }
                };
                write_response(
                    &mut write_half,
                    &RpcResponse::Status { resources },
                    &mut shutdown_rx,
                )
                .await?;
            }
            RpcRequest::QueueLs { resource } => {
                let waiters = {
                    let engine = shared.engine.lock().expect("engine mutex poisoned");
                    engine.queue_for(&resource)
                };
                write_response(
                    &mut write_half,
                    &RpcResponse::Queue { resource, waiters },
                    &mut shutdown_rx,
                )
                .await?;
            }
            RpcRequest::QueueBump { resource, owner } => {
                let res_lock = shared.resource_lock(&resource);
                let _guard = res_lock.lock().await;
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let (prev_state, prev_events) = engine.snapshot_state();
                    match engine.bump(&resource, &owner) {
                        Ok(()) => {
                            match shared.commit_locked(&mut engine, prev_state, prev_events) {
                                Ok(()) => None,
                                Err(err) => Some(internal_error(err)),
                            }
                        }
                        Err(err) => Some(domain_error(err)),
                    }
                };
                let final_resp = match resp {
                    Some(err_resp) => err_resp,
                    None => match promote_and_notify_locked(&shared, &resource).await {
                        Ok(_) => RpcResponse::Ok {
                            message: format!("bumped `{owner}` to front of `{resource}`"),
                        },
                        Err(err) => internal_error(err),
                    },
                };
                write_response(&mut write_half, &final_resp, &mut shutdown_rx).await?;
            }
            RpcRequest::QueueReorder { resource, order } => {
                let res_lock = shared.resource_lock(&resource);
                let _guard = res_lock.lock().await;
                let resp = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let (prev_state, prev_events) = engine.snapshot_state();
                    match engine.reorder(&resource, &order) {
                        Ok(()) => {
                            match shared.commit_locked(&mut engine, prev_state, prev_events) {
                                Ok(()) => None,
                                Err(err) => Some(internal_error(err)),
                            }
                        }
                        Err(err) => Some(domain_error(err)),
                    }
                };
                let final_resp = match resp {
                    Some(err_resp) => err_resp,
                    None => match promote_and_notify_locked(&shared, &resource).await {
                        Ok(_) => RpcResponse::Ok {
                            message: format!("reordered queue for `{resource}`"),
                        },
                        Err(err) => internal_error(err),
                    },
                };
                write_response(&mut write_half, &final_resp, &mut shutdown_rx).await?;
            }
            RpcRequest::QueueCancel { resource, owner } => {
                let resp = handle_queue_cancel(&shared, &resource, &owner).await;
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::ClearDirty { resource } => {
                let resp = handle_clear_dirty(&shared, &resource).await;
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
            RpcRequest::Audit { resource, limit } => {
                let resp = match shared.audit_log.tail(resource.as_deref(), limit) {
                    Ok(events) => RpcResponse::Audit { events },
                    Err(err) => internal_error(DaemonError::Storage(err)),
                };
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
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
    invocation_id: Option<String>,
    try_only: bool,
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
    let waiter_key: WaiterKey = (
        params.resource.clone(),
        params.owner.clone(),
        params.invocation_id.clone(),
    );
    let acquire_req = AcquireRequest {
        resource: params.resource.clone(),
        owner: params.owner.clone(),
        mode: params.mode,
        priority: params.priority,
        ttl_secs: effective_ttl,
        max_shared_readers: params.max_shared_readers,
        command: params.command.clone(),
        invocation_id: params.invocation_id.clone(),
        try_only: params.try_only,
        transient: params.wait,
        meta: params.meta.clone(),
    };

    let res_lock = shared.resource_lock(&params.resource);
    let (reg_id, mut wait_rx) = {
        let _guard = res_lock.lock().await;

        // Validate acquisition parameters BEFORE running side-effectful hooks so invalid
        // metadata/TTL/owner cannot falsely fail `precondition` and quarantine a healthy resource.
        let validation_err = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.validate_acquire_request(&acquire_req).err()
        };
        if let Some(err) = validation_err {
            write_response(writer, &domain_error(err), shutdown_rx).await?;
            return Ok(());
        }

        if params.mode == LeaseMode::Exclusive
            && let Some(pre_cmd) = shared
                .config
                .hooks_for(&params.resource)
                .and_then(|h| h.precondition.clone())
        {
            let pre_info = {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                if engine.would_grant_fresh(
                    &params.resource,
                    &params.owner,
                    params.invocation_id.as_deref(),
                    params.mode,
                    params.priority,
                    params.max_shared_readers,
                ) {
                    Some(engine.next_fence_preview(&params.resource))
                } else {
                    None
                }
            };

            if let Some(next_fence_res) = pre_info {
                let next_fence = match next_fence_res {
                    Ok(f) => f,
                    Err(err) => {
                        write_response(writer, &domain_error(err), shutdown_rx).await?;
                        return Ok(());
                    }
                };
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
                    let persist_err = {
                        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                        let (prev_state, prev_events) = engine.snapshot_state();
                        engine.mark_dirty(
                            &params.resource,
                            format!("precondition failed: {}", outcome.detail),
                            AuditEventKind::PreconditionFailed,
                            Some(params.owner.clone()),
                            None,
                            None,
                        );
                        shared
                            .commit_locked(&mut engine, prev_state, prev_events)
                            .err()
                    };
                    if let Some(err) = persist_err {
                        write_response(writer, &internal_error(err), shutdown_rx).await?;
                        return Ok(());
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
                        shutdown_rx,
                    )
                    .await?;
                    return Ok(());
                }
            }
        }

        let acquire_result = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            match engine.acquire_or_enqueue(acquire_req) {
                Ok(out) => match shared.commit_locked(&mut engine, prev_state, prev_events) {
                    Ok(()) => Ok(out),
                    Err(err) => Err(internal_error(err)),
                },
                Err(err) => Err(domain_error(err)),
            }
        };

        let outcome = match acquire_result {
            Ok(out) => out,
            Err(err_resp) => {
                write_response(writer, &err_resp, shutdown_rx).await?;
                return Ok(());
            }
        };

        match outcome {
            AcquireOutcome::Granted {
                lease,
                freshly_minted,
            } => {
                if let Err(err) = write_response(
                    writer,
                    &RpcResponse::Granted {
                        lease: lease.clone(),
                    },
                    shutdown_rx,
                )
                .await
                {
                    if freshly_minted {
                        cancel_undelivered_lease_without_promote_locked(
                            shared,
                            &lease.resource,
                            &lease.lease_id,
                            "client disconnected before immediate grant delivery",
                        )
                        .await;
                        let _ = promote_and_notify_locked(shared, &lease.resource).await;
                    }
                    return Err(err);
                }
                if freshly_minted {
                    spawn_on_grant_hook(shared, lease);
                }
                return Ok(());
            }
            AcquireOutcome::Busy { queue_len } => {
                write_response(
                    writer,
                    &RpcResponse::Busy {
                        resource: params.resource,
                        queue_len,
                    },
                    shutdown_rx,
                )
                .await?;
                return Ok(());
            }
            AcquireOutcome::Queued { position, waiter } => {
                if !params.wait {
                    write_response(
                        writer,
                        &RpcResponse::Queued { position, waiter },
                        shutdown_rx,
                    )
                    .await?;
                    return Ok(());
                }
                let (tx, rx) = oneshot::channel();
                let reg_id = shared.register_waiter(waiter_key.clone(), tx);

                // If writing the initial Queued line fails, immediately clean up registration & waiter.
                if let Err(err) = write_response(
                    writer,
                    &RpcResponse::Queued { position, waiter },
                    shutdown_rx,
                )
                .await
                {
                    if shared.unregister_waiter(&waiter_key, reg_id)
                        == UnregisterOutcome::LastRemoved
                    {
                        let _ = cancel_abandoned_waiter_locked(
                            shared,
                            &params.resource,
                            &params.owner,
                            params.invocation_id.as_deref(),
                        )
                        .await;
                    }
                    return Err(err);
                }
                (reg_id, rx)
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
        res = &mut wait_rx => {
            match res {
                Ok(WaitOutcome::Granted(delivery)) => {
                    match write_response(
                        writer,
                        &RpcResponse::Granted { lease: delivery.lease.clone() },
                        shutdown_rx,
                    ).await {
                        Ok(()) => {
                            delivery.mark_delivered();
                        }
                        Err(err) => {
                            // Cancel ONLY if no other subscriber succeeded or remains pending.
                            if delivery.mark_failed() {
                                let _ = handle_cancel_lease(
                                    shared,
                                    &delivery.lease.resource,
                                    Some(&delivery.lease.lease_id),
                                    None,
                                    Some("blocking client disconnected before grant delivery".into()),
                                ).await;
                            }
                            return Err(err);
                        }
                    }
                }
                Ok(WaitOutcome::Cancelled(reason)) => {
                    if *shutdown_rx.borrow() {
                        let _ = write_shutdown_notice(writer, &RpcResponse::Error {
                            code: "cancelled".to_string(),
                            message: reason,
                        }).await;
                    } else {
                        write_response(writer, &RpcResponse::Error {
                            code: "cancelled".to_string(),
                            message: reason,
                        }, shutdown_rx).await?;
                    }
                }
                Err(_) => {
                    let _ = write_shutdown_notice(writer, &RpcResponse::Error {
                        code: "daemon_shutdown".to_string(),
                        message: "daemon closed wait channel".to_string(),
                    }).await;
                }
            }
        }
        _ = timeout_fut => {
            settle_abandoned_subscriber(
                shared,
                &waiter_key,
                reg_id,
                &mut wait_rx,
                "blocking acquire timed out",
            ).await;
            write_response(writer, &RpcResponse::Error {
                code: "wait_timeout".to_string(),
                message: format!("timed out waiting for resource `{}`", params.resource),
            }, shutdown_rx).await?;
        }
        _ = reader.read_line(&mut disconnect_buf) => {
            settle_abandoned_subscriber(
                shared,
                &waiter_key,
                reg_id,
                &mut wait_rx,
                "blocking client disconnected while queued",
            ).await;
        }
        _ = shutdown_rx.changed() => {
            settle_abandoned_subscriber(
                shared,
                &waiter_key,
                reg_id,
                &mut wait_rx,
                "daemon shutting down",
            ).await;
            let _ = write_shutdown_notice(writer, &RpcResponse::Error {
                code: "daemon_shutdown".to_string(),
                message: "daemon shutting down".to_string(),
            }).await;
        }
    }

    Ok(())
}

/// Settles a blocking subscriber exiting via timeout, EOF, or shutdown.
///
/// Acquires `resource_lock` BEFORE unregistering so settlement is strictly serialized with
/// `promote_and_notify_locked` (preventing a concurrent promotion from minting a lease after
/// the last subscriber unregistered), and cancels a promoted lease ONLY if every subscriber failed.
async fn settle_abandoned_subscriber(
    shared: &Arc<DaemonShared>,
    waiter_key: &WaiterKey,
    reg_id: u64,
    wait_rx: &mut oneshot::Receiver<WaitOutcome>,
    reason: &str,
) {
    let res_lock = shared.resource_lock(&waiter_key.0);
    let _guard = res_lock.lock().await;
    match shared.unregister_waiter(waiter_key, reg_id) {
        UnregisterOutcome::StillSubscribed => {}
        UnregisterOutcome::LastRemoved => {
            let _ = cancel_abandoned_waiter_locked(
                shared,
                &waiter_key.0,
                &waiter_key.1,
                waiter_key.2.as_deref(),
            )
            .await;
        }
        UnregisterOutcome::AlreadyDispatched => {
            if let Ok(WaitOutcome::Granted(delivery)) = wait_rx.try_recv()
                && delivery.mark_failed()
            {
                cancel_undelivered_lease_without_promote_locked(
                    shared,
                    &delivery.lease.resource,
                    &delivery.lease.lease_id,
                    reason,
                )
                .await;
                let _ = promote_and_notify_locked(shared, &delivery.lease.resource).await;
            }
        }
    }
}

/// Cancels a freshly minted lease that could not be delivered to its caller while `resource_lock`
/// is held, without recursively invoking `promote_and_notify_locked`.
async fn cancel_undelivered_lease_without_promote_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
    lease_id: &str,
    reason: &str,
) {
    let removed_res = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let (prev_state, prev_events) = engine.snapshot_state();
        match engine.cancel_lease_without_promote(
            resource,
            Some(lease_id),
            None,
            Some(reason.to_string()),
        ) {
            Ok(removed) => shared
                .commit_locked(&mut engine, prev_state, prev_events)
                .map(|()| removed),
            Err(_) => return,
        }
    };
    if let Ok(removed) = removed_res {
        let tracked = collect_tracked_pgids(&removed);
        if !tracked.is_empty() {
            let _ = reap_and_reconcile_locked(
                shared,
                resource,
                &removed.lease_id,
                &removed.owner,
                removed.fence,
                &tracked,
                true,
            )
            .await;
        }
    }
}

async fn cancel_abandoned_waiter_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
    owner: &str,
    invocation_id: Option<&str>,
) -> Result<(), GovernorError> {
    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let (prev_state, prev_events) = engine.snapshot_state();
        let _ = engine.cancel_waiter_without_promote(resource, owner, invocation_id)?;
        let _ = shared.commit_locked(&mut engine, prev_state, prev_events);
    }
    let _ = promote_and_notify_locked(shared, resource).await;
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

    let tracked_pgids = collect_tracked_pgids(&lease);
    let post_cmd = if lease.mode == LeaseMode::Exclusive {
        shared
            .config
            .hooks_for(resource)
            .and_then(|h| h.postcondition.clone())
    } else {
        None
    };

    if !tracked_pgids.is_empty() {
        let requires_postcondition = post_cmd.is_some();
        // Enforce a durable daemon-side reap (and postcondition) barrier before clean release or
        // promotion so neither surviving processes nor a crash mid-release can bypass postconditions.
        let (removed, reap_targets) = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            match engine.begin_release_reap(resource, lease_id, requires_postcondition) {
                Ok(pair) => {
                    if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
                        return internal_error(err);
                    }
                    pair
                }
                Err(err) => return domain_error(err),
            }
        };

        let reap_outcome = reap_and_reconcile_locked(
            shared,
            resource,
            &removed.lease_id,
            &removed.owner,
            removed.fence,
            &reap_targets,
            !requires_postcondition,
        )
        .await;

        if let Some(reason) = reap_outcome.failure_reason {
            return RpcResponse::Error {
                code: "reap_failed".to_string(),
                message: format!(
                    "tracked process group cleanup failed for `{resource}`; resource quarantined as dirty: {reason}"
                ),
            };
        }

        if let Some(post_cmd) = post_cmd {
            let timeout = Duration::from_secs(shared.config.effective_hook_timeout_secs(resource));
            let ctx = HookContext {
                resource: removed.resource.clone(),
                owner: removed.owner.clone(),
                lease_id: removed.lease_id.clone(),
                fence: removed.fence,
                mode: removed.mode,
                event: HookEvent::Postcondition,
                meta: removed.meta.clone(),
            };
            let outcome = run_hook(&post_cmd, &ctx, timeout).await;
            if !outcome.success {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let (prev_state, prev_events) = engine.snapshot_state();
                engine.mark_dirty(
                    resource,
                    outcome.detail.clone(),
                    AuditEventKind::PostconditionFailed,
                    Some(removed.owner.clone()),
                    Some(removed.lease_id.clone()),
                    Some(removed.fence),
                );
                engine.complete_reap(resource, &removed.lease_id);
                if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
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
            let (prev_state, prev_events) = engine.snapshot_state();
            if requires_postcondition {
                engine.complete_reap(resource, &removed.lease_id);
            }
            engine.record_event(
                resource,
                AuditEventKind::Released,
                Some(removed.owner.clone()),
                Some(removed.lease_id.clone()),
                Some(removed.fence),
                None,
            );
            if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
                return internal_error(err);
            }
        }

        return match promote_and_notify_locked(shared, resource).await {
            Ok(promoted) => RpcResponse::Released {
                resource: resource.to_string(),
                lease_id: lease_id.to_string(),
                promoted_count: promoted.len(),
            },
            Err(err) => internal_error(err),
        };
    }

    if let Some(post_cmd) = post_cmd {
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
            if shared.audit_log.append(engine.pending_events()).is_ok() {
                engine.clear_events();
            }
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
            let (prev_state, prev_events) = engine.snapshot_state();
            let _ =
                engine.release_without_promote(resource, lease_id, Some(outcome.detail.clone()));
            if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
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
        let (prev_state, prev_events) = engine.snapshot_state();
        if let Err(err) = engine.release_without_promote(resource, lease_id, None) {
            return domain_error(err);
        }
        if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
            return internal_error(err);
        }
    }

    match promote_and_notify_locked(shared, resource).await {
        Ok(promoted) => RpcResponse::Released {
            resource: resource.to_string(),
            lease_id: lease_id.to_string(),
            promoted_count: promoted.len(),
        },
        Err(err) => internal_error(err),
    }
}

struct ReapBatchOutcome {
    reaped_pgids: Vec<i32>,
    failure_reason: Option<String>,
}

/// Reaps tracked PGIDs under `resource_lock` and reconciles the persisted `PendingReap` entry.
/// Quarantines the resource `Dirty` if any PGID reports `still_alive`, `rejected_unverifiable_identity`,
/// or `rejected_unsafe`.
///
/// When `clear_barrier` is `false` (for a release awaiting a `postcondition` hook), clears the
/// already-reaped PGID list while keeping the `PendingReap` barrier persisted until postcondition finishes.
async fn reap_and_reconcile_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
    lease_id: &str,
    owner: &str,
    fence: FenceToken,
    tracked: &[TrackedPgid],
    clear_barrier: bool,
) -> ReapBatchOutcome {
    if tracked.is_empty() {
        if clear_barrier {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            engine.complete_reap(resource, lease_id);
            let _ = shared.commit_locked(&mut engine, prev_state, prev_events);
        }
        return ReapBatchOutcome {
            reaped_pgids: Vec::new(),
            failure_reason: None,
        };
    }
    let grace = Duration::from_secs(shared.config.effective_reap_grace_secs(resource));
    let results = reap_tracked_pgids(tracked, grace).await;

    let mut reaped_pgids = Vec::new();
    let mut still_alive_pgids = Vec::new();
    let mut unverifiable_pgids = Vec::new();
    let mut unsafe_pgids = Vec::new();
    for r in results {
        if r.still_alive {
            still_alive_pgids.push(r.pgid);
        } else if r.rejected_unverifiable_identity {
            unverifiable_pgids.push(r.pgid);
        } else if r.rejected_unsafe {
            unsafe_pgids.push(r.pgid);
        } else if !r.rejected_stale_identity && (r.sent_sigterm || r.sent_sigkill) {
            reaped_pgids.push(r.pgid);
        }
    }

    let failure_reason = if !still_alive_pgids.is_empty() {
        Some(format!(
            "PGIDs refused to terminate after SIGKILL: {still_alive_pgids:?}"
        ))
    } else if !unverifiable_pgids.is_empty() {
        Some(format!(
            "live PGIDs lacked verifiable boot/start-time identity and were not signalled: {unverifiable_pgids:?}"
        ))
    } else if !unsafe_pgids.is_empty() {
        Some(format!("unsafe target PGIDs rejected: {unsafe_pgids:?}"))
    } else {
        None
    };

    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
    let (prev_state, prev_events) = engine.snapshot_state();
    if let Some(reason) = &failure_reason {
        engine.fail_reap_quarantine(resource, lease_id, reason.clone());
    } else {
        if clear_barrier {
            engine.complete_reap(resource, lease_id);
        } else {
            engine.clear_pending_reap_pgids(resource, lease_id);
        }
        if !reaped_pgids.is_empty() {
            engine.record_event(
                resource,
                AuditEventKind::Reaped,
                Some(owner.to_string()),
                Some(lease_id.to_string()),
                Some(fence),
                Some(format!("pgids={reaped_pgids:?}")),
            );
        }
    }
    let _ = shared.commit_locked(&mut engine, prev_state, prev_events);
    ReapBatchOutcome {
        reaped_pgids,
        failure_reason,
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
        let (prev_state, prev_events) = engine.snapshot_state();
        match engine.cancel_lease_without_promote(resource, lease_id, owner, reason.clone()) {
            Ok(removed) => match shared.commit_locked(&mut engine, prev_state, prev_events) {
                Ok(()) => Ok(removed),
                Err(err) => return internal_error(err),
            },
            Err(err) => Err(err),
        }
    };

    match cancel_res {
        Ok(removed) => {
            let tracked = collect_tracked_pgids(&removed);
            let reap_outcome = reap_and_reconcile_locked(
                shared,
                resource,
                &removed.lease_id,
                &removed.owner,
                removed.fence,
                &tracked,
                true,
            )
            .await;

            if let Err(err) = promote_and_notify_locked(shared, resource).await {
                return internal_error(err);
            }
            RpcResponse::Cancelled {
                resource: resource.to_string(),
                owner: Some(removed.owner),
                lease_id: Some(removed.lease_id),
                reaped_pgids: reap_outcome.reaped_pgids,
            }
        }
        Err(GovernorError::LeaseNotFound(_, _)) if lease_id.is_none() && owner.is_some() => {
            let target_owner = owner.expect("checked is_some");
            let waiter_res = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let (prev_state, prev_events) = engine.snapshot_state();
                match engine.cancel_waiter_without_promote(resource, target_owner, None) {
                    Ok(waiter) => {
                        match shared.commit_locked(&mut engine, prev_state, prev_events) {
                            Ok(()) => Ok(waiter),
                            Err(err) => return internal_error(err),
                        }
                    }
                    Err(err) => Err(err),
                }
            };
            match waiter_res {
                Ok(waiter) => {
                    shared.notify_waiter_cancelled(
                        resource,
                        &waiter.owner,
                        waiter.invocation_id.as_deref(),
                        reason.unwrap_or_else(|| "cancelled by operator".to_string()),
                    );
                    if let Err(err) = promote_and_notify_locked(shared, resource).await {
                        return internal_error(err);
                    }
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
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    let removed_waiter = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let (prev_state, prev_events) = engine.snapshot_state();
        match engine.cancel_waiter_without_promote(resource, owner, None) {
            Ok(waiter) => match shared.commit_locked(&mut engine, prev_state, prev_events) {
                Ok(()) => Ok(waiter),
                Err(err) => Err(internal_error(err)),
            },
            Err(err) => Err(domain_error(err)),
        }
    };
    let waiter = match removed_waiter {
        Ok(w) => w,
        Err(err_resp) => return err_resp,
    };

    shared.notify_waiter_cancelled(
        resource,
        &waiter.owner,
        waiter.invocation_id.as_deref(),
        "removed from queue via queue cancel".to_string(),
    );

    match promote_and_notify_locked(shared, resource).await {
        Ok(_) => RpcResponse::Ok {
            message: format!("cancelled queued waiter `{owner}` on `{resource}`"),
        },
        Err(err) => internal_error(err),
    }
}

async fn handle_clear_dirty(shared: &Arc<DaemonShared>, resource: &str) -> RpcResponse {
    let res_lock = shared.resource_lock(resource);
    let _guard = res_lock.lock().await;

    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let (prev_state, prev_events) = engine.snapshot_state();
        engine.clear_dirty_without_promote(resource);
        if let Err(err) = shared.commit_locked(&mut engine, prev_state, prev_events) {
            return internal_error(err);
        }
    }

    match promote_and_notify_locked(shared, resource).await {
        Ok(promoted) => RpcResponse::DirtyCleared {
            resource: resource.to_string(),
            promoted_count: promoted.len(),
        },
        Err(err) => internal_error(err),
    }
}

/// Promotes eligible waiters while holding `resource_lock(resource)`.
///
/// Binds any `precondition` hook to the exact waiter subsequently granted, and rolls back
/// in-memory state if durable persistence fails so no undispatched lease is ever stranded.
async fn promote_and_notify_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
) -> Result<Vec<Lease>, DaemonError> {
    if *shared.shutdown_tx.borrow() {
        return Ok(Vec::new());
    }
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
                match engine.next_fence_preview(resource) {
                    Ok(f) => f,
                    Err(_) => break,
                }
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
                let (prev_state, prev_events) = engine.snapshot_state();
                engine.mark_dirty(
                    resource,
                    format!("precondition failed before promotion: {}", outcome.detail),
                    AuditEventKind::PreconditionFailed,
                    Some(waiter.owner.clone()),
                    None,
                    None,
                );
                shared.commit_locked(&mut engine, prev_state, prev_events)?;
                break;
            }

            // Promote ONLY the exact waiter whose precondition passed!
            let maybe_lease = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let (prev_state, prev_events) = engine.snapshot_state();
                let promoted = match engine.promote_specific_waiter(
                    resource,
                    &waiter.owner,
                    waiter.invocation_id.as_deref(),
                ) {
                    Ok(opt) => opt,
                    Err(_) => break,
                };
                if promoted.is_some() {
                    shared.commit_locked(&mut engine, prev_state, prev_events)?;
                }
                promoted
            };
            if let Some(lease) = maybe_lease {
                let delivered = dispatch_promoted_locked(shared, vec![lease]).await;
                if delivered.is_empty() {
                    // Blocking subscriber had already dropped before delivery; continue promoting next waiter.
                    continue;
                }
                all_promoted.extend(delivered);
            }
            break;
        }

        let batch = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            let promoted = match engine.promote_resource(resource) {
                Ok(p) => p,
                Err(_) => break,
            };
            if promoted.is_empty() {
                break;
            }
            shared.commit_locked(&mut engine, prev_state, prev_events)?;
            promoted
        };

        let delivered = dispatch_promoted_locked(shared, batch).await;
        all_promoted.extend(delivered);
    }

    Ok(all_promoted)
}

/// Dispatches promoted leases to blocking subscribers and `on_grant` hooks while holding
/// `resource_lock`. If every blocking subscriber for a promoted lease already disconnected,
/// cancels that undelivered lease immediately instead of stranding it.
async fn dispatch_promoted_locked(shared: &Arc<DaemonShared>, promoted: Vec<Lease>) -> Vec<Lease> {
    let mut live_grants = Vec::with_capacity(promoted.len());
    for lease in promoted {
        if shared.notify_waiter_granted(&lease) {
            cancel_undelivered_lease_without_promote_locked(
                shared,
                &lease.resource,
                &lease.lease_id,
                "all blocking subscribers disconnected before grant delivery",
            )
            .await;
            continue;
        }
        spawn_on_grant_hook(shared, lease.clone());
        live_grants.push(lease);
    }
    live_grants
}

fn spawn_on_grant_hook(shared: &Arc<DaemonShared>, lease: Lease) {
    if let Some(cmd) = shared
        .config
        .hooks_for(&lease.resource)
        .and_then(|h| h.on_grant.clone())
    {
        let hook_shared = Arc::clone(shared);
        let guard = shared.hook_tracker.enter();
        let timeout =
            Duration::from_secs(shared.config.effective_hook_timeout_secs(&lease.resource));
        tokio::spawn(async move {
            let _guard = guard;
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
                if hook_shared
                    .audit_log
                    .append(engine.pending_events())
                    .is_ok()
                {
                    engine.clear_events();
                }
            }
        });
    }
}

async fn run_expiry_sweep(shared: Arc<DaemonShared>) {
    let candidate_resources: BTreeSet<String> = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        let mut set: BTreeSet<String> =
            engine.resources_with_expired_leases().into_iter().collect();
        set.extend(engine.resources_with_pending_reaps());
        set.extend(engine.resources_with_promotable_waiters());
        set
    };

    for resource in candidate_resources {
        let res_lock = shared.resource_lock(&resource);
        let _guard = res_lock.lock().await;

        let expired = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let (prev_state, prev_events) = engine.snapshot_state();
            let expired = engine.expire_resource_without_promote(&resource);
            if !expired.is_empty()
                && shared
                    .commit_locked(&mut engine, prev_state, prev_events)
                    .is_err()
            {
                // State was rolled back cleanly; next sweep will retry expiring these leases.
                continue;
            }
            expired
        };

        // Reconcile any persisted pending reaps on this resource (including newly expired ones
        // or any retries from an earlier transient reap/persist failure).
        let pending_reaps = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.pending_reaps_for(&resource)
        };
        let mut did_reap = false;
        for pr in pending_reaps {
            did_reap = true;
            let _ = reap_and_reconcile_locked(
                &shared,
                &resource,
                &pr.lease_id,
                &pr.owner,
                pr.fence,
                &pr.pgids,
                !pr.requires_postcondition,
            )
            .await;
            if pr.requires_postcondition {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let (prev_state, prev_events) = engine.snapshot_state();
                engine.fail_reap_quarantine(
                    &resource,
                    &pr.lease_id,
                    "release interrupted before postcondition completed".to_string(),
                );
                engine.complete_reap(&resource, &pr.lease_id);
                let _ = shared.commit_locked(&mut engine, prev_state, prev_events);
            }
        }

        let has_promotable = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.peek_promotable_waiter(&resource).is_some()
        };

        if expired.is_empty() && !did_reap && !has_promotable {
            continue;
        }

        for lease in expired {
            if let Some(cmd) = shared
                .config
                .hooks_for(&lease.resource)
                .and_then(|h| h.on_expire.clone())
            {
                let hook_shared = Arc::clone(&shared);
                let guard = shared.hook_tracker.enter();
                let timeout =
                    Duration::from_secs(shared.config.effective_hook_timeout_secs(&lease.resource));
                tokio::spawn(async move {
                    let _guard = guard;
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
                        if hook_shared
                            .audit_log
                            .append(engine.pending_events())
                            .is_ok()
                        {
                            engine.clear_events();
                        }
                    }
                });
            }
        }

        let _ = promote_and_notify_locked(&shared, &resource).await;
    }
}

fn domain_error(err: GovernorError) -> RpcResponse {
    let code = match &err {
        GovernorError::EmptyResourceName => "empty_resource_name",
        GovernorError::EmptyOwner => "empty_owner",
        GovernorError::ResourceDirty(_, _) => "resource_dirty",
        GovernorError::LeaseNotFound(_, _) => "lease_not_found",
        GovernorError::LeaseExpired(_, _) => "lease_expired",
        GovernorError::ConflictingMode(_, _) => "conflicting_mode",
        GovernorError::WaiterNotFound(_, _) => "waiter_not_found",
        GovernorError::InvalidTtl(_, _) => "invalid_ttl",
        GovernorError::InvalidMaxShared(_) => "invalid_max_shared",
        GovernorError::InvalidDuration(_) => "invalid_duration",
        GovernorError::InvalidMetaKey(_) => "invalid_meta_key",
        GovernorError::DuplicateMetaKey(_) => "duplicate_meta_key",
        GovernorError::FenceExhausted(_) => "fence_exhausted",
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

const _: fn(FenceToken) -> u64 = FenceToken::as_u64;
