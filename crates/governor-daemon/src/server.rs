use crate::DaemonError;
use crate::auth::{CallerContext, ResolvedAuthToken, authorize_request, resolve_auth_tokens};
use crate::hooks::{HookContext, HookEvent, run_hook_cancellable};
use crate::http::{HttpListenerBinding, bind_http_listener, serve_http};
use crate::paths::{RuntimePaths, load_config, resolve_host_id};
use crate::reaper::{reap_tracked_pgids_for_host, validate_pgid_attachment_for_transport};
use crate::storage::{
    AuditLog, StateDirLock, ensure_existing_dir, load_engine_state, save_engine_state,
    write_pid_file,
};
use governor_core::{
    AuditEvent, AuditEventKind, CallerRole, Clock, FenceToken, GovernorConfig, GovernorError,
    Lease, LeaseMode, RpcRequest, RpcResponse, SystemClock, TrackedPgid,
};
use governor_engine::{
    AcquireOutcome, AcquireRequest, Engine, EngineRollbackSnapshot, WaiterSource,
    collect_tracked_pgids,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, broadcast, oneshot, watch};

pub(crate) type WaiterKey = (String, String, Option<String>, Option<String>);
type WaiterChannelMap = HashMap<WaiterKey, Vec<(u64, oneshot::Sender<WaitOutcome>)>>;

static WAITER_REG_SEQ: AtomicU64 = AtomicU64::new(1);

/// Tracks in-flight async tasks (connections or hooks) so shutdown and tests can wait
/// deterministically until all active tasks finish before releasing `StateDirLock`.
pub(crate) struct TaskTracker {
    active: AtomicUsize,
    idle_notify: Notify,
}

impl TaskTracker {
    pub(crate) fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            idle_notify: Notify::new(),
        }
    }

    pub(crate) fn enter(self: &Arc<Self>) -> TaskGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) async fn wait_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub(crate) struct TaskGuard {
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
pub(crate) struct GrantDelivery {
    pub(crate) lease: Lease,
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

    pub(crate) fn add_subscriber(&self) -> bool {
        let mut st = self.state.lock().expect("delivery mutex poisoned");
        if st.delivered > 0 {
            return false;
        }
        st.pending = st.pending.saturating_add(1);
        true
    }

    pub(crate) fn mark_delivered(&self) {
        let mut st = self.state.lock().expect("delivery mutex poisoned");
        st.delivered = st.delivered.saturating_add(1);
        st.pending = st.pending.saturating_sub(1);
    }

    /// Marks one subscriber as unable to receive the grant; returns `true` iff no subscriber
    /// succeeded and no other subscriber remains pending (so the lease must be cancelled).
    pub(crate) fn mark_failed(&self) -> bool {
        let mut st = self.state.lock().expect("delivery mutex poisoned");
        st.pending = st.pending.saturating_sub(1);
        st.pending == 0 && st.delivered == 0
    }

    pub(crate) fn is_settled(&self) -> bool {
        let st = self.state.lock().expect("delivery mutex poisoned");
        st.pending == 0 || st.delivered > 0
    }
}

pub(crate) enum WaitOutcome {
    Granted(Arc<GrantDelivery>),
    Cancelled(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnregisterOutcome {
    StillSubscribed,
    LastRemoved,
    AlreadyDispatched,
}

pub(crate) struct DaemonShared {
    pub(crate) config: RwLock<GovernorConfig>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) auth_tokens: RwLock<Vec<ResolvedAuthToken>>,
    pub(crate) host_id: String,
    pub(crate) http_bound_addr: Option<SocketAddr>,
    pub(crate) http_tls_enabled: bool,
    pub(crate) http_non_loopback: bool,
    pub(crate) paths: RuntimePaths,
    pub(crate) audit_log: AuditLog,
    pub(crate) started_at: Instant,
    pub(crate) engine: Mutex<Engine<Arc<dyn Clock>>>,
    /// Serializes live config reloads (write lock) against active RPC/sweep transactions (read lock)
    /// so pool membership, hook snapshots, and canonical target lock sets never diverge mid-transaction.
    pub(crate) reload_gate: tokio::sync::RwLock<()>,
    resource_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    waiter_channels: Mutex<WaiterChannelMap>,
    /// Shared per-`lease_id` grant delivery state across immediate responses, idempotent retries,
    /// and promoted waiters so an unpolled stream only cancels when zero other subscribers delivered it.
    lease_deliveries: Mutex<HashMap<String, Arc<GrantDelivery>>>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) event_tx: broadcast::Sender<AuditEvent>,
    pub(crate) conn_tracker: Arc<TaskTracker>,
    pub(crate) mutation_tracker: Arc<TaskTracker>,
    pub(crate) hook_tracker: Arc<TaskTracker>,
}

impl DaemonShared {
    pub(crate) fn config_snapshot(&self) -> GovernorConfig {
        self.config.read().expect("config rwlock poisoned").clone()
    }

    fn named_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .resource_locks
            .lock()
            .expect("resource locks mutex poisoned");
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Acquires locks in strict canonical order: all `pool:<name>` locks (sorted lexicographically)
    /// BEFORE all `resource:<name>` locks (sorted lexicographically), preventing AB-BA deadlocks
    /// between pool-level operations and direct member operations.
    pub(crate) async fn lock_targets(
        &self,
        pools: &BTreeSet<String>,
        resources: &BTreeSet<String>,
    ) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
        let mut guards = Vec::with_capacity(pools.len() + resources.len());
        for pool in pools {
            let lock = self.named_lock(&format!("pool:{pool}"));
            guards.push(lock.lock_owned().await);
        }
        for res in resources {
            let lock = self.named_lock(&format!("resource:{res}"));
            guards.push(lock.lock_owned().await);
        }
        guards
    }

    /// Resolves and acquires canonical locks for `target` (whether a direct resource or a pool),
    /// including any containing pools (for a resource) or member resources + overlapping pools (for a pool).
    pub(crate) async fn lock_for_target(
        &self,
        target: &str,
    ) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
        let (pools, resources) = {
            let cfg = self.config.read().expect("config rwlock poisoned");
            let engine = self.engine.lock().expect("engine mutex poisoned");
            let mut pools = BTreeSet::new();
            let mut resources = BTreeSet::new();

            let is_pool = cfg.is_pool(target) || engine.is_pool(target);
            if is_pool {
                pools.insert(target.to_string());
                if let Some(pcfg) = cfg.pools.get(target) {
                    for m in &pcfg.members {
                        resources.insert(m.clone());
                    }
                }
                for m in engine.pool_members(target) {
                    resources.insert(m);
                }
                // Include any other pools overlapping these members so lock order stays total.
                let member_snapshot: Vec<String> = resources.iter().cloned().collect();
                for m in member_snapshot {
                    for p in cfg.pools_for_member(&m) {
                        pools.insert(p);
                    }
                    for p in engine.pools_for_member(&m) {
                        pools.insert(p);
                    }
                }
            } else {
                resources.insert(target.to_string());
                for p in cfg.pools_for_member(target) {
                    pools.insert(p);
                }
                for p in engine.pools_for_member(target) {
                    pools.insert(p);
                }
            }
            (pools, resources)
        };
        self.lock_targets(&pools, &resources).await
    }

    /// Persists engine state atomically; if `save_engine_state` fails, rolls back in-memory
    /// engine state (including `default_policy` and pending audit events) to `prev_snapshot`
    /// so memory and disk never diverge.
    ///
    /// Once `save_engine_state` succeeds, audit events are broadcast to live SSE subscribers,
    /// flushed to `audit.jsonl`, and cleared only on success.
    pub(crate) fn commit_locked(
        &self,
        engine: &mut Engine<Arc<dyn Clock>>,
        prev_snapshot: EngineRollbackSnapshot,
        actor_token_id: Option<&str>,
    ) -> Result<(), DaemonError> {
        let prev_events = prev_snapshot.events_len;
        engine.tag_pending_events_actor(prev_events, actor_token_id);
        if let Err(err) = save_engine_state(&self.paths.state_path, engine.state()) {
            engine.restore_state(prev_snapshot);
            return Err(DaemonError::Storage(err));
        }
        let newly_committed: Vec<AuditEvent> = engine.pending_events()[prev_events..].to_vec();
        if self.audit_log.append(engine.pending_events()).is_ok() {
            engine.clear_events();
        }
        for ev in newly_committed {
            let _ = self.event_tx.send(ev);
        }
        Ok(())
    }

    pub(crate) fn register_waiter(&self, key: WaiterKey, tx: oneshot::Sender<WaitOutcome>) -> u64 {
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
    pub(crate) fn unregister_waiter(&self, key: &WaiterKey, reg_id: u64) -> UnregisterOutcome {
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

    /// Registers or joins shared grant delivery tracking for an immediate or idempotent retry grant.
    ///
    /// When `freshly_minted` is true, creates a new `GrantDelivery` tracked under `lease.lease_id`.
    /// When `freshly_minted` is false (idempotent retry), joins any still-unsettled `GrantDelivery`
    /// for that `lease_id` so delivering the retry prevents an earlier unpolled stream from
    /// cancelling the lease on drop.
    pub(crate) fn register_immediate_delivery(
        &self,
        lease: &Lease,
        freshly_minted: bool,
    ) -> Option<Arc<GrantDelivery>> {
        let mut map = self
            .lease_deliveries
            .lock()
            .expect("lease deliveries mutex poisoned");
        if let Some(existing) = map.get(&lease.lease_id) {
            if existing.add_subscriber() {
                return Some(Arc::clone(existing));
            }
            map.remove(&lease.lease_id);
            return None;
        }
        if freshly_minted {
            let delivery = GrantDelivery::new(lease.clone(), 1);
            map.insert(lease.lease_id.clone(), Arc::clone(&delivery));
            Some(delivery)
        } else {
            None
        }
    }

    /// Marks an unsettled lease as delivered by a non-streaming RPC (e.g., `/v1/rpc` idempotent retry).
    pub(crate) fn mark_lease_delivered_externally(&self, lease_id: &str) {
        let delivery = self
            .lease_deliveries
            .lock()
            .expect("lease deliveries mutex poisoned")
            .remove(lease_id);
        if let Some(d) = delivery {
            d.mark_delivered();
        }
    }

    /// Marks a tracked subscriber as having delivered the grant and cleans up map state.
    pub(crate) fn mark_delivery_delivered(&self, delivery: &Arc<GrantDelivery>) {
        delivery.mark_delivered();
        let mut map = self
            .lease_deliveries
            .lock()
            .expect("lease deliveries mutex poisoned");
        if map
            .get(&delivery.lease.lease_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, delivery))
        {
            map.remove(&delivery.lease.lease_id);
        }
    }

    /// Marks a tracked subscriber as failed; returns `true` iff ZERO subscribers delivered the
    /// lease and ZERO other subscribers remain pending (so the lease must be cancelled).
    pub(crate) fn mark_delivery_failed(&self, delivery: &Arc<GrantDelivery>) -> bool {
        let should_cancel = delivery.mark_failed();
        if delivery.is_settled() {
            let mut map = self
                .lease_deliveries
                .lock()
                .expect("lease deliveries mutex poisoned");
            if map
                .get(&delivery.lease.lease_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, delivery))
            {
                map.remove(&delivery.lease.lease_id);
            }
        }
        should_cancel
    }

    /// Notifies all registered blocking subscribers for `lease`'s waiter key (pool name when
    /// granted via pool, else direct resource name).
    /// Returns `true` iff there were blocking subscribers AND every single send failed.
    fn notify_waiter_granted(&self, lease: &Lease) -> bool {
        let queue_target = lease.pool.clone().unwrap_or_else(|| lease.resource.clone());
        let key = (
            queue_target,
            lease.owner.clone(),
            lease.invocation_id.clone(),
            lease.actor_token_id.clone(),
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
            self.lease_deliveries
                .lock()
                .expect("lease deliveries mutex poisoned")
                .insert(lease.lease_id.clone(), Arc::clone(&delivery));
            let mut all_failed = false;
            for (_, tx) in list {
                if tx
                    .send(WaitOutcome::Granted(Arc::clone(&delivery)))
                    .is_err()
                    && self.mark_delivery_failed(&delivery)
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
        target: &str,
        owner: &str,
        invocation_id: Option<&str>,
        actor_token_id: Option<&str>,
        reason: String,
    ) {
        let key: WaiterKey = (
            target.to_string(),
            owner.to_string(),
            invocation_id.map(str::to_string),
            actor_token_id.map(str::to_string),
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
    pub http_addr: Option<SocketAddr>,
    shared: Arc<DaemonShared>,
    join_handle: tokio::task::JoinHandle<Result<(), DaemonError>>,
}

impl RunningDaemon {
    /// Waits deterministically until all currently spawned background hooks have completed
    /// (useful for sleep-free deterministic tests).
    pub async fn wait_hooks_idle(&self) {
        self.shared.hook_tracker.wait_idle().await;
    }

    /// Triggers one expiry + watchdog stall sweep immediately (for sleep-free deterministic tests).
    pub async fn trigger_sweep_now(&self) {
        run_expiry_sweep(Arc::clone(&self.shared)).await;
    }

    pub async fn shutdown(self) -> Result<(), DaemonError> {
        let _ = self.shared.shutdown_tx.send(true);
        self.join_handle
            .await
            .map_err(|e| DaemonError::Protocol(format!("daemon task join error: {e}")))?
    }
}

/// Local Unix domain socket + optional HTTP/HTTPS Governor daemon server.
pub struct DaemonServer {
    listener: UnixListener,
    http_binding: Option<HttpListenerBinding>,
    shared: Arc<DaemonShared>,
    shutdown_rx: watch::Receiver<bool>,
    _state_lock: StateDirLock,
}

impl DaemonServer {
    #[cfg(test)]
    pub(crate) fn shared_for_test(&self) -> Arc<DaemonShared> {
        Arc::clone(&self.shared)
    }

    /// Acquires exclusive ownership of `state_dir`, binds the UDS listener (`0600`), restores
    /// persisted engine state, and applies resource/pool policies from `config`.
    pub async fn bind(config: GovernorConfig, paths: RuntimePaths) -> Result<Self, DaemonError> {
        Self::bind_with_config_path(config, None, paths).await
    }

    /// Variant of [`DaemonServer::bind`] that retains `config_path` for live `daemon reload` / `SIGHUP`.
    pub async fn bind_with_config_path(
        config: GovernorConfig,
        config_path: Option<PathBuf>,
        paths: RuntimePaths,
    ) -> Result<Self, DaemonError> {
        Self::bind_with_config_path_and_clock(config, config_path, paths, Arc::new(SystemClock))
            .await
    }

    /// Variant of [`DaemonServer::bind_with_config_path`] with an injectable deterministic [`Clock`].
    pub async fn bind_with_config_path_and_clock(
        config: GovernorConfig,
        config_path: Option<PathBuf>,
        paths: RuntimePaths,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DaemonError> {
        config
            .validate()
            .map_err(|e| DaemonError::Config(e.to_string()))?;
        let auth_tokens = resolve_auth_tokens(&config)?;
        let host_id = resolve_host_id(&config);
        let http_binding = bind_http_listener(&config, !auth_tokens.is_empty()).await?;
        let http_bound_addr = http_binding.as_ref().map(|b| b.local_addr);
        let http_tls_enabled = http_binding
            .as_ref()
            .is_some_and(|b| b.tls_acceptor.is_some());
        let http_non_loopback = http_binding.as_ref().is_some_and(|b| b.is_non_loopback);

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
        let mut engine = Engine::from_state(clock, persisted);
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
        let (event_tx, _) = broadcast::channel(256);
        let shared = Arc::new(DaemonShared {
            config: RwLock::new(config),
            config_path,
            auth_tokens: RwLock::new(auth_tokens),
            host_id,
            http_bound_addr,
            http_tls_enabled,
            http_non_loopback,
            audit_log,
            paths,
            started_at: Instant::now(),
            engine: Mutex::new(engine),
            reload_gate: tokio::sync::RwLock::new(()),
            resource_locks: Mutex::new(HashMap::new()),
            waiter_channels: Mutex::new(HashMap::new()),
            lease_deliveries: Mutex::new(HashMap::new()),
            shutdown_tx,
            event_tx,
            conn_tracker: Arc::new(TaskTracker::new()),
            mutation_tracker: Arc::new(TaskTracker::new()),
            hook_tracker: Arc::new(TaskTracker::new()),
        });

        Ok(Self {
            listener,
            http_binding,
            shared,
            shutdown_rx,
            _state_lock: state_lock,
        })
    }

    /// Runs the daemon accept loop and background expiry/stall sweeper until shutdown.
    pub async fn run(self) -> Result<(), DaemonError> {
        self.run_inner(false).await
    }

    async fn run_inner(mut self, enable_sighup: bool) -> Result<(), DaemonError> {
        // Resume any pending PGID reaps persisted prior to a crash/restart before serving traffic.
        recover_pending_reaps(Arc::clone(&self.shared)).await;

        let http_handle = self.http_binding.take().map(|binding| {
            let http_shared = Arc::clone(&self.shared);
            let http_shutdown = self.shutdown_rx.clone();
            tokio::spawn(async move {
                serve_http(binding, http_shared, http_shutdown).await;
            })
        });

        #[cfg(unix)]
        let sighup_handle = if enable_sighup {
            let sighup_shared = Arc::clone(&self.shared);
            let mut sighup_shutdown = self.shutdown_rx.clone();
            Some(tokio::spawn(async move {
                use tokio::signal::unix::{SignalKind, signal};
                let Ok(mut hup) = signal(SignalKind::hangup()) else {
                    return;
                };
                loop {
                    tokio::select! {
                        res = hup.recv() => {
                            if res.is_none() {
                                break;
                            }
                            let _ = handle_reload_config(&sighup_shared, None).await;
                        }
                        _ = sighup_shutdown.changed() => {
                            if *sighup_shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };
        #[cfg(not(unix))]
        let _ = enable_sighup;

        let sweep_shared = Arc::clone(&self.shared);
        let mut sweep_shutdown = self.shutdown_rx.clone();
        let sweep_ms = self
            .shared
            .config_snapshot()
            .daemon
            .sweep_interval_ms
            .max(25);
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

        // Quiesce HTTP server, SIGHUP reloader, sweeper, all connection handlers, all detached
        // HTTP mutations/cleanup tasks, and all inline/background hooks BEFORE final durable
        // cleanup and releasing `self._state_lock`.
        if let Some(handle) = http_handle {
            let _ = handle.await;
        }
        #[cfg(unix)]
        if let Some(handle) = sighup_handle {
            let _ = handle.await;
        }
        let _ = sweep_handle.await;
        self.shared.conn_tracker.wait_idle().await;
        self.shared.mutation_tracker.wait_idle().await;
        self.shared.hook_tracker.wait_idle().await;

        {
            let mut engine = self.shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            let removed = engine.remove_transient_waiters();
            if !removed.is_empty() {
                let _ = self.shared.commit_locked(&mut engine, prev_snapshot, None);
            }
        }

        cleanup_runtime_files(&self.shared.paths);
        drop(self._state_lock);
        Ok(())
    }

    /// Runs the daemon in the foreground with OS `SIGINT` / `SIGTERM` graceful shutdown and
    /// `SIGHUP` live configuration reload on Unix.
    pub async fn run_with_signals(self) -> Result<(), DaemonError> {
        let shutdown_tx = self.shared.shutdown_tx.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });

        self.run_inner(true).await
    }

    /// Binds and spawns the daemon in a background Tokio task (ideal for tests and `governor bench`).
    pub async fn start_background(
        config: GovernorConfig,
        paths: RuntimePaths,
    ) -> Result<RunningDaemon, DaemonError> {
        Self::start_background_with_config_path(config, None, paths).await
    }

    /// Binds and spawns the daemon in a background Tokio task while retaining `config_path` for live reload.
    pub async fn start_background_with_config_path(
        config: GovernorConfig,
        config_path: Option<PathBuf>,
        paths: RuntimePaths,
    ) -> Result<RunningDaemon, DaemonError> {
        Self::start_background_with_clock(config, config_path, paths, Arc::new(SystemClock)).await
    }

    /// Binds and spawns the daemon in a background Tokio task with an injectable deterministic [`Clock`].
    pub async fn start_background_with_clock(
        config: GovernorConfig,
        config_path: Option<PathBuf>,
        paths: RuntimePaths,
        clock: Arc<dyn Clock>,
    ) -> Result<RunningDaemon, DaemonError> {
        let server =
            Self::bind_with_config_path_and_clock(config, config_path, paths.clone(), clock)
                .await?;
        let http_addr = server.shared.http_bound_addr;
        let shared = Arc::clone(&server.shared);
        let join_handle = tokio::spawn(async move { server.run().await });
        Ok(RunningDaemon {
            paths,
            http_addr,
            shared,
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
        let _reload_guard = shared.reload_gate.read().await;
        let _guards = shared.lock_for_target(&resource).await;
        reap_and_reconcile_locked(
            &shared,
            ReapContext {
                resource: &resource,
                lease_id: &pr.lease_id,
                owner: &pr.owner,
                fence: pr.fence,
                pool: pr.pool.as_deref(),
                mode: pr.mode,
                meta: &pr.meta,
                tracked: &pr.pgids,
                clear_barrier: !pr.requires_postcondition,
                allow_remote_clean_release: false,
            },
        )
        .await;
        if pr.requires_postcondition {
            // Daemon crashed mid-release before postcondition succeeded: fail closed and quarantine.
            let reason =
                "release interrupted by daemon restart before postcondition completed".to_string();
            {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                engine.fail_reap_quarantine(&resource, &pr.lease_id, reason.clone());
                engine.complete_reap(&resource, &pr.lease_id);
                let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
            }
            spawn_on_dirty_hook(
                &shared,
                &resource,
                pr.pool.clone(),
                &pr.owner,
                &pr.lease_id,
                pr.fence,
                pr.mode,
                pr.meta.clone(),
                reason,
            );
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

/// Best-effort bounded write for final shutdown error notices after `shutdown_rx` is already true,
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

        let caller =
            CallerContext::local_uds(shared.config_snapshot().daemon.require_operator_for_admin);

        if let Err(err) = authorize_request(&req, &caller) {
            write_response(&mut write_half, &domain_error(err), &mut shutdown_rx).await?;
            continue;
        }

        match req {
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
                    &caller,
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
            other => {
                let resp = dispatch_rpc(&shared, other, &caller).await;
                write_response(&mut write_half, &resp, &mut shutdown_rx).await?;
            }
        }
    }

    Ok(())
}

/// Dispatches any single-request/single-response RPC with full role enforcement.
/// Shared cleanly between UDS connections and HTTP `/v1/rpc`.
pub(crate) async fn dispatch_rpc(
    shared: &Arc<DaemonShared>,
    req: RpcRequest,
    caller: &CallerContext,
) -> RpcResponse {
    if let Err(err) = authorize_request(&req, caller) {
        return domain_error(err);
    }
    let actor = caller.token_id.as_deref();

    match req {
        RpcRequest::Ping => {
            let cfg = shared.config_snapshot();
            let http_listen = shared
                .http_bound_addr
                .map(|addr| {
                    let scheme = if shared.http_tls_enabled {
                        "https"
                    } else {
                        "http"
                    };
                    format!("{scheme}://{addr}")
                })
                .or(cfg.daemon.http.listen);
            RpcResponse::Pong {
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                socket: shared.paths.socket_path.display().to_string(),
                state_dir: shared.paths.state_dir.display().to_string(),
                uptime_secs: shared.started_at.elapsed().as_secs(),
                http_listen,
            }
        }
        RpcRequest::Shutdown => {
            let _ = shared.shutdown_tx.send(true);
            RpcResponse::ShuttingDown
        }
        RpcRequest::ReloadConfig => handle_reload_config(shared, actor).await,
        RpcRequest::NextCounter { name, count } => {
            let _reload_guard = shared.reload_gate.read().await;
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            match engine.next_counter(&name, count) {
                Ok((start, end)) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                    Ok(()) => RpcResponse::CounterAllocated {
                        name,
                        start,
                        end,
                        count,
                    },
                    Err(err) => internal_error(err),
                },
                Err(err) => domain_error(err),
            }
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
            wait: _,
            wait_timeout_secs: _,
        } => {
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
                wait: false,
                wait_timeout_secs: None,
            };
            match begin_acquire_locked(shared, params, caller, false).await {
                BeginAcquireResult::Immediate { response, .. } => {
                    if let RpcResponse::Granted { lease } = &response {
                        shared.mark_lease_delivered_externally(&lease.lease_id);
                    }
                    response
                }
                BeginAcquireResult::QueuedWaiting {
                    position, waiter, ..
                } => RpcResponse::Queued { position, waiter },
            }
        }
        RpcRequest::Renew {
            resource,
            lease_id,
            ttl_secs,
        } => {
            let _reload_guard = shared.reload_gate.read().await;
            let effective_ttl = ttl_secs.unwrap_or_else(|| {
                shared
                    .config_snapshot()
                    .effective_default_ttl_secs(&resource)
            });
            let _guards = shared.lock_for_target(&resource).await;
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            if caller.role < CallerRole::Operator
                && let Some(existing) = engine.get_lease(&resource, &lease_id)
                && existing.actor_token_id.as_deref() != caller.token_id.as_deref()
            {
                return domain_error(GovernorError::Unauthorized(
                    "worker role may only renew its own leases".to_string(),
                ));
            }
            let prev_snapshot = engine.snapshot_state();
            match engine.renew(&resource, &lease_id, effective_ttl) {
                Ok(lease) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                    Ok(()) => RpcResponse::Renewed { lease },
                    Err(err) => internal_error(err),
                },
                Err(err) => domain_error(err),
            }
        }
        RpcRequest::Release { resource, lease_id } => {
            handle_release(shared, &resource, &lease_id, caller).await
        }
        RpcRequest::CancelLease {
            resource,
            lease_id,
            owner,
            reason,
        } => {
            handle_cancel_lease(
                shared,
                &resource,
                lease_id.as_deref(),
                owner.as_deref(),
                reason,
                caller,
            )
            .await
        }
        RpcRequest::AttachPgid {
            resource,
            lease_id,
            pgid,
            boot_time_secs,
            start_time_us,
            host_id,
        } => {
            let _reload_guard = shared.reload_gate.read().await;
            let _guards = shared.lock_for_target(&resource).await;
            if caller.role < CallerRole::Operator {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                if let Some(existing) = engine.get_lease(&resource, &lease_id)
                    && existing.actor_token_id.as_deref() != caller.token_id.as_deref()
                {
                    return domain_error(GovernorError::Unauthorized(
                        "worker role may only attach PGIDs to its own leases".to_string(),
                    ));
                }
            }
            match validate_pgid_attachment_for_transport(
                pgid,
                boot_time_secs,
                start_time_us,
                host_id,
                Some(&shared.host_id),
                caller.transport,
                caller.token_id.as_deref(),
            ) {
                Ok(tracked) => {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    match engine.attach_tracked_pgid(&resource, &lease_id, tracked) {
                        Ok(_) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                            Ok(()) => RpcResponse::PgidAttached {
                                resource,
                                lease_id,
                                pgid,
                            },
                            Err(err) => internal_error(err),
                        },
                        Err(err) => domain_error(err),
                    }
                }
                Err(msg) => RpcResponse::Error {
                    code: "invalid_pgid".to_string(),
                    message: msg,
                },
            }
        }
        RpcRequest::Verify { resource, fence } => {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_events = engine.pending_events().len();
            let valid = engine.verify_fence(&resource, fence);
            engine.tag_pending_events_actor(prev_events, actor);
            if shared.audit_log.append(engine.pending_events()).is_ok() {
                engine.clear_events();
            }
            RpcResponse::Verified {
                resource,
                fence,
                valid,
            }
        }
        RpcRequest::Status { resource } => {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            match resource {
                Some(target) => {
                    if let Some(pool_snap) = engine.pool_snapshot_for(&target) {
                        let member_snaps = pool_snap
                            .members
                            .iter()
                            .filter_map(|m| engine.snapshot_for(m))
                            .collect();
                        RpcResponse::Status {
                            resources: member_snaps,
                            pools: vec![pool_snap],
                        }
                    } else {
                        RpcResponse::Status {
                            resources: engine.snapshot_for(&target).into_iter().collect(),
                            pools: Vec::new(),
                        }
                    }
                }
                None => RpcResponse::Status {
                    resources: engine.snapshots(),
                    pools: engine.pool_snapshots(),
                },
            }
        }
        RpcRequest::QueueLs { resource } => {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            let waiters = engine.queue_for(&resource);
            RpcResponse::Queue { resource, waiters }
        }
        RpcRequest::QueueBump { resource, owner } => {
            let _reload_guard = shared.reload_gate.read().await;
            let _guards = shared.lock_for_target(&resource).await;
            let (err_resp, promote_targets) = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                match engine.bump(&resource, &owner) {
                    Ok(()) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                        Ok(()) => {
                            let targets = if engine.is_pool(&resource) {
                                engine.pool_ordered_members(&resource)
                            } else {
                                vec![resource.clone()]
                            };
                            (None, targets)
                        }
                        Err(err) => (Some(internal_error(err)), Vec::new()),
                    },
                    Err(err) => (Some(domain_error(err)), Vec::new()),
                }
            };
            if let Some(err) = err_resp {
                return err;
            }
            for target_res in promote_targets {
                if let Err(err) = promote_and_notify_locked(shared, &target_res).await {
                    return internal_error(err);
                }
            }
            RpcResponse::Ok {
                message: format!("bumped `{owner}` to front of `{resource}`"),
            }
        }
        RpcRequest::QueueReorder { resource, order } => {
            let _reload_guard = shared.reload_gate.read().await;
            let _guards = shared.lock_for_target(&resource).await;
            let (err_resp, promote_targets) = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                match engine.reorder(&resource, &order) {
                    Ok(()) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                        Ok(()) => {
                            let targets = if engine.is_pool(&resource) {
                                engine.pool_ordered_members(&resource)
                            } else {
                                vec![resource.clone()]
                            };
                            (None, targets)
                        }
                        Err(err) => (Some(internal_error(err)), Vec::new()),
                    },
                    Err(err) => (Some(domain_error(err)), Vec::new()),
                }
            };
            if let Some(err) = err_resp {
                return err;
            }
            for target_res in promote_targets {
                if let Err(err) = promote_and_notify_locked(shared, &target_res).await {
                    return internal_error(err);
                }
            }
            RpcResponse::Ok {
                message: format!("reordered queue for `{resource}`"),
            }
        }
        RpcRequest::QueueCancel { resource, owner } => {
            handle_queue_cancel(shared, &resource, &owner, actor).await
        }
        RpcRequest::ClearDirty { resource } => handle_clear_dirty(shared, &resource, actor).await,
        RpcRequest::Audit { resource, limit } => {
            match shared.audit_log.tail(resource.as_deref(), limit) {
                Ok(events) => RpcResponse::Audit { events },
                Err(err) => internal_error(DaemonError::Storage(err)),
            }
        }
    }
}

pub(crate) struct AcquireParams {
    pub(crate) resource: String,
    pub(crate) owner: String,
    pub(crate) mode: LeaseMode,
    pub(crate) priority: i32,
    pub(crate) ttl_secs: Option<u64>,
    pub(crate) max_shared_readers: Option<usize>,
    pub(crate) command: Option<String>,
    pub(crate) invocation_id: Option<String>,
    pub(crate) try_only: bool,
    pub(crate) meta: BTreeMap<String, String>,
    pub(crate) wait: bool,
    pub(crate) wait_timeout_secs: Option<u64>,
}

pub(crate) enum BeginAcquireResult {
    Immediate {
        response: RpcResponse,
        freshly_minted: bool,
    },
    QueuedWaiting {
        position: usize,
        waiter: governor_core::Waiter,
        waiter_key: WaiterKey,
        reg_id: u64,
        wait_rx: oneshot::Receiver<WaitOutcome>,
    },
}

/// Performs validation, precondition hooks (with pool member fallback), durable acquire/enqueue,
/// and (when `register_waiter && wait`) waiter channel registration under canonical lock order.
pub(crate) async fn begin_acquire_locked(
    shared: &Arc<DaemonShared>,
    params: AcquireParams,
    caller: &CallerContext,
    register_waiter: bool,
) -> BeginAcquireResult {
    let _reload_guard = shared.reload_gate.read().await;
    let cfg = shared.config_snapshot();
    let effective_ttl = params
        .ttl_secs
        .unwrap_or_else(|| cfg.effective_default_ttl_secs(&params.resource));
    let waiter_key: WaiterKey = (
        params.resource.clone(),
        params.owner.clone(),
        params.invocation_id.clone(),
        caller.token_id.clone(),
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
        actor_token_id: caller.token_id.clone(),
    };
    let actor = caller.token_id.as_deref();

    let _guards = shared.lock_for_target(&params.resource).await;

    // Validate acquisition parameters BEFORE running side-effectful hooks so invalid
    // metadata/TTL/owner cannot falsely fail `precondition` and quarantine a healthy resource.
    let (validation_err, is_pool) = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        (
            engine.validate_acquire_request(&acquire_req).err(),
            engine.is_pool(&params.resource),
        )
    };
    if let Some(err) = validation_err {
        return BeginAcquireResult::Immediate {
            response: domain_error(err),
            freshly_minted: false,
        };
    }

    // Pool acquisition with per-member precondition fallback.
    if is_pool {
        let candidates_res = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.pool_candidate_members_for_fresh_grant(&acquire_req)
        };
        let candidates = match candidates_res {
            Ok(c) => c,
            Err(err) => {
                return BeginAcquireResult::Immediate {
                    response: domain_error(err),
                    freshly_minted: false,
                };
            }
        };

        let mut chosen_member: Option<String> = None;
        for candidate in candidates {
            if params.mode == LeaseMode::Exclusive {
                let hooks = cfg.effective_hooks(&candidate, Some(&params.resource));
                if let Some(pre_cmd) = hooks.precondition {
                    let next_fence = {
                        let engine = shared.engine.lock().expect("engine mutex poisoned");
                        match engine.next_fence_preview(&candidate) {
                            Ok(f) => f,
                            Err(err) => {
                                return BeginAcquireResult::Immediate {
                                    response: domain_error(err),
                                    freshly_minted: false,
                                };
                            }
                        }
                    };
                    let timeout =
                        Duration::from_secs(cfg.effective_hook_timeout_secs_with_pool(
                            &candidate,
                            Some(&params.resource),
                        ));
                    let resource_meta = cfg.resource_meta(&candidate);
                    let ctx = HookContext {
                        resource: candidate.clone(),
                        owner: params.owner.clone(),
                        lease_id: format!("{candidate}-f{}", next_fence.0),
                        fence: next_fence,
                        mode: LeaseMode::Exclusive,
                        event: HookEvent::Precondition,
                        meta: params.meta.clone(),
                        pool: Some(params.resource.clone()),
                        resource_meta: resource_meta.clone(),
                        dirty_reason: None,
                    };
                    let outcome = {
                        let _hook_guard = shared.hook_tracker.enter();
                        run_hook_cancellable(
                            &pre_cmd,
                            &ctx,
                            timeout,
                            Some(shared.shutdown_tx.subscribe()),
                        )
                        .await
                    };
                    if !outcome.success {
                        let dirty_reason = format!("precondition failed: {}", outcome.detail);
                        let persist_err = {
                            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                            let prev_snapshot = engine.snapshot_state();
                            engine.mark_dirty(
                                &candidate,
                                dirty_reason.clone(),
                                AuditEventKind::PreconditionFailed,
                                Some(params.owner.clone()),
                                None,
                                None,
                            );
                            shared
                                .commit_locked(&mut engine, prev_snapshot, actor)
                                .err()
                        };
                        if let Some(err) = persist_err {
                            return BeginAcquireResult::Immediate {
                                response: internal_error(err),
                                freshly_minted: false,
                            };
                        }
                        spawn_on_dirty_hook(
                            shared,
                            &candidate,
                            Some(params.resource.clone()),
                            &params.owner,
                            &format!("{candidate}-f{}", next_fence.0),
                            next_fence,
                            LeaseMode::Exclusive,
                            params.meta.clone(),
                            dirty_reason,
                        );
                        // Fall through to the next healthy member in the pool!
                        continue;
                    }
                }
            }
            chosen_member = Some(candidate);
            break;
        }

        let acquire_result = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            let res = if let Some(member) = chosen_member.as_deref() {
                engine.acquire_on_pool_member(acquire_req, member)
            } else {
                engine.acquire_or_enqueue(acquire_req)
            };
            match res {
                Ok(out) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                    Ok(()) => Ok(out),
                    Err(err) => Err(internal_error(err)),
                },
                Err(err) => Err(domain_error(err)),
            }
        };

        return finish_begin_acquire(
            shared,
            acquire_result,
            &params.resource,
            waiter_key,
            register_waiter && params.wait,
        );
    }

    // Direct resource acquisition.
    if params.mode == LeaseMode::Exclusive
        && let Some(pre_cmd) = cfg.effective_hooks(&params.resource, None).precondition
    {
        let pre_info = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            if engine.would_grant_fresh(
                &params.resource,
                &params.owner,
                params.invocation_id.as_deref(),
                actor,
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
                    return BeginAcquireResult::Immediate {
                        response: domain_error(err),
                        freshly_minted: false,
                    };
                }
            };
            let timeout = Duration::from_secs(cfg.effective_hook_timeout_secs(&params.resource));
            let ctx = HookContext {
                resource: params.resource.clone(),
                owner: params.owner.clone(),
                lease_id: format!("{}-f{}", params.resource, next_fence.0),
                fence: next_fence,
                mode: LeaseMode::Exclusive,
                event: HookEvent::Precondition,
                meta: params.meta.clone(),
                pool: None,
                resource_meta: cfg.resource_meta(&params.resource),
                dirty_reason: None,
            };
            let outcome = {
                let _hook_guard = shared.hook_tracker.enter();
                run_hook_cancellable(
                    &pre_cmd,
                    &ctx,
                    timeout,
                    Some(shared.shutdown_tx.subscribe()),
                )
                .await
            };
            if !outcome.success {
                let dirty_reason = format!("precondition failed: {}", outcome.detail);
                let persist_err = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    engine.mark_dirty(
                        &params.resource,
                        dirty_reason.clone(),
                        AuditEventKind::PreconditionFailed,
                        Some(params.owner.clone()),
                        None,
                        None,
                    );
                    shared
                        .commit_locked(&mut engine, prev_snapshot, actor)
                        .err()
                };
                if let Some(err) = persist_err {
                    return BeginAcquireResult::Immediate {
                        response: internal_error(err),
                        freshly_minted: false,
                    };
                }
                spawn_on_dirty_hook(
                    shared,
                    &params.resource,
                    None,
                    &params.owner,
                    &format!("{}-f{}", params.resource, next_fence.0),
                    next_fence,
                    LeaseMode::Exclusive,
                    params.meta.clone(),
                    dirty_reason,
                );
                return BeginAcquireResult::Immediate {
                    response: RpcResponse::Error {
                        code: "precondition_failed".to_string(),
                        message: format!(
                            "precondition hook failed for `{}`: {}",
                            params.resource, outcome.detail
                        ),
                    },
                    freshly_minted: false,
                };
            }
        }
    }

    let acquire_result = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        match engine.acquire_or_enqueue(acquire_req) {
            Ok(out) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                Ok(()) => Ok(out),
                Err(err) => Err(internal_error(err)),
            },
            Err(err) => Err(domain_error(err)),
        }
    };

    finish_begin_acquire(
        shared,
        acquire_result,
        &params.resource,
        waiter_key,
        register_waiter && params.wait,
    )
}

fn finish_begin_acquire(
    shared: &Arc<DaemonShared>,
    acquire_result: Result<AcquireOutcome, RpcResponse>,
    resource: &str,
    waiter_key: WaiterKey,
    should_register_waiter: bool,
) -> BeginAcquireResult {
    let outcome = match acquire_result {
        Ok(out) => out,
        Err(err_resp) => {
            return BeginAcquireResult::Immediate {
                response: err_resp,
                freshly_minted: false,
            };
        }
    };
    match outcome {
        AcquireOutcome::Granted {
            lease,
            freshly_minted,
        } => {
            if freshly_minted {
                spawn_on_grant_hook(shared, lease.clone());
            }
            BeginAcquireResult::Immediate {
                response: RpcResponse::Granted { lease },
                freshly_minted,
            }
        }
        AcquireOutcome::Busy { queue_len } => BeginAcquireResult::Immediate {
            response: RpcResponse::Busy {
                resource: resource.to_string(),
                queue_len,
            },
            freshly_minted: false,
        },
        AcquireOutcome::Queued { position, waiter } => {
            if !should_register_waiter {
                return BeginAcquireResult::Immediate {
                    response: RpcResponse::Queued { position, waiter },
                    freshly_minted: false,
                };
            }
            let (tx, rx) = oneshot::channel();
            let reg_id = shared.register_waiter(waiter_key.clone(), tx);
            BeginAcquireResult::QueuedWaiting {
                position,
                waiter,
                waiter_key,
                reg_id,
                wait_rx: rx,
            }
        }
    }
}

async fn handle_acquire<R, W>(
    shared: &Arc<DaemonShared>,
    reader: &mut BufReader<R>,
    writer: &mut W,
    shutdown_rx: &mut watch::Receiver<bool>,
    caller: &CallerContext,
    params: AcquireParams,
) -> Result<(), DaemonError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let target_name = params.resource.clone();
    let wait_timeout_secs = params.wait_timeout_secs;
    let begin = begin_acquire_locked(shared, params, caller, true).await;

    let (waiter_key, reg_id, mut wait_rx) = match begin {
        BeginAcquireResult::Immediate {
            response,
            freshly_minted,
        } => {
            let delivery = match &response {
                RpcResponse::Granted { lease } => {
                    shared.register_immediate_delivery(lease, freshly_minted)
                }
                _ => None,
            };
            if let Err(err) = write_response(writer, &response, shutdown_rx).await {
                if let Some(d) = delivery
                    && shared.mark_delivery_failed(&d)
                {
                    let _reload_guard = shared.reload_gate.read().await;
                    let _guards = shared.lock_for_target(&d.lease.resource).await;
                    cancel_undelivered_lease_without_promote_locked(
                        shared,
                        &d.lease.resource,
                        &d.lease.lease_id,
                        "client disconnected before immediate grant delivery",
                    )
                    .await;
                    let _ = promote_and_notify_locked(shared, &d.lease.resource).await;
                }
                return Err(err);
            }
            if let Some(d) = delivery {
                shared.mark_delivery_delivered(&d);
            }
            return Ok(());
        }
        BeginAcquireResult::QueuedWaiting {
            position,
            waiter,
            waiter_key,
            reg_id,
            mut wait_rx,
        } => {
            if let Err(err) = write_response(
                writer,
                &RpcResponse::Queued { position, waiter },
                shutdown_rx,
            )
            .await
            {
                settle_abandoned_subscriber(
                    shared,
                    &waiter_key,
                    reg_id,
                    &mut wait_rx,
                    "client disconnected before queued ack delivery",
                )
                .await;
                return Err(err);
            }
            (waiter_key, reg_id, wait_rx)
        }
    };

    // Wait for promotion, cancellation, client disconnect, or wait timeout.
    let mut disconnect_buf = String::new();
    let timeout_fut = async {
        match wait_timeout_secs {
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
                            shared.mark_delivery_delivered(&delivery);
                        }
                        Err(err) => {
                            if shared.mark_delivery_failed(&delivery) {
                                let _reload_guard = shared.reload_gate.read().await;
                                let _guards = shared.lock_for_target(&delivery.lease.resource).await;
                                cancel_undelivered_lease_without_promote_locked(
                                    shared,
                                    &delivery.lease.resource,
                                    &delivery.lease.lease_id,
                                    "blocking client disconnected before grant delivery",
                                ).await;
                                let _ = promote_and_notify_locked(shared, &delivery.lease.resource).await;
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
                message: format!("timed out waiting for resource `{target_name}`"),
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

/// Settles a blocking subscriber exiting via timeout, EOF, HTTP disconnect, or shutdown.
///
/// Acquires reload read lock + canonical locks BEFORE unregistering so settlement is strictly
/// serialized with `promote_and_notify_locked` and live config reload, and cancels a promoted
/// lease ONLY if every subscriber failed.
pub(crate) async fn settle_abandoned_subscriber(
    shared: &Arc<DaemonShared>,
    waiter_key: &WaiterKey,
    reg_id: u64,
    wait_rx: &mut oneshot::Receiver<WaitOutcome>,
    reason: &str,
) {
    let _reload_guard = shared.reload_gate.read().await;
    let _guards = shared.lock_for_target(&waiter_key.0).await;
    match shared.unregister_waiter(waiter_key, reg_id) {
        UnregisterOutcome::StillSubscribed => {}
        UnregisterOutcome::LastRemoved => {
            let _ = cancel_abandoned_waiter_locked(
                shared,
                &waiter_key.0,
                &waiter_key.1,
                waiter_key.2.as_deref(),
                waiter_key.3.as_deref(),
            )
            .await;
        }
        UnregisterOutcome::AlreadyDispatched => {
            if let Ok(WaitOutcome::Granted(delivery)) = wait_rx.try_recv()
                && shared.mark_delivery_failed(&delivery)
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

/// Cancels a freshly minted lease that could not be delivered to its caller while canonical locks
/// are held, without recursively invoking `promote_and_notify_locked`.
pub(crate) async fn cancel_undelivered_lease_without_promote_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
    lease_id: &str,
    reason: &str,
) {
    let removed_res = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        match engine.cancel_lease_without_promote(
            resource,
            Some(lease_id),
            None,
            Some(reason.to_string()),
        ) {
            Ok(removed) => shared
                .commit_locked(&mut engine, prev_snapshot, None)
                .map(|()| removed),
            Err(_) => return,
        }
    };
    if let Ok(removed) = removed_res {
        let tracked = collect_tracked_pgids(&removed);
        if !tracked.is_empty() {
            let _ = reap_and_reconcile_locked(
                shared,
                ReapContext {
                    resource,
                    lease_id: &removed.lease_id,
                    owner: &removed.owner,
                    fence: removed.fence,
                    pool: removed.pool.as_deref(),
                    mode: removed.mode,
                    meta: &removed.meta,
                    tracked: &tracked,
                    clear_barrier: true,
                    allow_remote_clean_release: false,
                },
            )
            .await;
        }
    }
}

async fn cancel_abandoned_waiter_locked(
    shared: &Arc<DaemonShared>,
    target: &str,
    owner: &str,
    invocation_id: Option<&str>,
    actor_token_id: Option<&str>,
) -> Result<(), GovernorError> {
    let promote_targets = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        let _ = engine.cancel_waiter_by_key_without_promote(
            target,
            owner,
            invocation_id,
            actor_token_id,
        )?;
        let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
        if engine.is_pool(target) {
            engine.pool_ordered_members(target)
        } else {
            vec![target.to_string()]
        }
    };
    for res in promote_targets {
        let _ = promote_and_notify_locked(shared, &res).await;
    }
    Ok(())
}

async fn handle_reload_config(
    shared: &Arc<DaemonShared>,
    actor_token_id: Option<&str>,
) -> RpcResponse {
    let (new_config, loaded_path) = match load_config(shared.config_path.as_deref()) {
        Ok(pair) => pair,
        Err(err) => {
            return RpcResponse::Error {
                code: "config_reload_failed".to_string(),
                message: err.to_string(),
            };
        }
    };
    let new_tokens = match resolve_auth_tokens(&new_config) {
        Ok(t) => t,
        Err(err) => {
            return RpcResponse::Error {
                code: "config_reload_failed".to_string(),
                message: err.to_string(),
            };
        }
    };
    if shared.http_non_loopback && new_tokens.is_empty() {
        return RpcResponse::Error {
            code: "config_reload_failed".to_string(),
            message: "refusing reload that removes all [[auth.tokens]] while bound to a non-loopback HTTP listener".to_string(),
        };
    }

    let resources_count = new_config.resources.len();
    let pools_count = new_config.pools.len();
    let config_path_str = loaded_path
        .as_ref()
        .or(shared.config_path.as_ref())
        .map(|p| p.display().to_string());

    // Acquire exclusive reload write lock so all in-flight RPC/sweep transactions drain before
    // engine policies, pool membership, hook configs, and auth tokens swap atomically.
    let (warnings, promotable_resources) = {
        let _reload_write = shared.reload_gate.write().await;

        let old_config = shared.config_snapshot();
        let mut warnings = Vec::new();
        if old_config.daemon.socket != new_config.daemon.socket {
            warnings.push("`daemon.socket` changed; restart daemon to apply".to_string());
        }
        if old_config.daemon.state_dir != new_config.daemon.state_dir {
            warnings.push("`daemon.state_dir` changed; restart daemon to apply".to_string());
        }
        if old_config.daemon.http.listen != new_config.daemon.http.listen {
            warnings.push("`daemon.http.listen` changed; restart daemon to apply".to_string());
        }
        if old_config.daemon.http.tls_cert != new_config.daemon.http.tls_cert
            || old_config.daemon.http.tls_key != new_config.daemon.http.tls_key
        {
            warnings.push("`daemon.http.tls_*` changed; restart daemon to apply".to_string());
        }
        if old_config.daemon.sweep_interval_ms != new_config.daemon.sweep_interval_ms {
            warnings
                .push("`daemon.sweep_interval_ms` changed; restart daemon to apply".to_string());
        }
        if loaded_path.is_none() && shared.config_path.is_none() {
            warnings.push("no governor.toml found; applied default configuration".to_string());
        }

        // Apply engine config and persist atomically; roll back full engine snapshot (including
        // `default_policy`) if persistence fails, leaving `config` and `auth_tokens` untouched.
        let persist_res = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            engine.apply_config(&new_config);
            engine.record_event(
                "_daemon",
                AuditEventKind::ConfigReloaded,
                None,
                None,
                None,
                Some(format!(
                    "resources={resources_count},pools={pools_count},warnings={}",
                    warnings.len()
                )),
            );
            shared.commit_locked(&mut engine, prev_snapshot, actor_token_id)
        };
        if let Err(err) = persist_res {
            return internal_error(err);
        }

        {
            let mut cfg_guard = shared.config.write().expect("config rwlock poisoned");
            *cfg_guard = new_config;
        }
        {
            let mut tok_guard = shared.auth_tokens.write().expect("auth rwlock poisoned");
            *tok_guard = new_tokens;
        }

        let promotable = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.resources_with_promotable_waiters()
        };
        (warnings, promotable)
    };

    // Trigger promotions on any resources that now have promotable waiters (e.g. capacity grew
    // or new members were added to an existing pool).
    for res in promotable_resources {
        let _reload_guard = shared.reload_gate.read().await;
        let _guards = shared.lock_for_target(&res).await;
        let _ = promote_and_notify_locked(shared, &res).await;
    }

    RpcResponse::ConfigReloaded {
        config_path: config_path_str,
        resources_count,
        pools_count,
        warnings,
    }
}

async fn handle_release(
    shared: &Arc<DaemonShared>,
    resource: &str,
    lease_id: &str,
    caller: &CallerContext,
) -> RpcResponse {
    let _reload_guard = shared.reload_gate.read().await;
    let _guards = shared.lock_for_target(resource).await;
    let actor_token_id = caller.token_id.as_deref();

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

    if caller.role < CallerRole::Operator
        && lease.actor_token_id.as_deref() != caller.token_id.as_deref()
    {
        return domain_error(GovernorError::Unauthorized(
            "worker role may only release its own leases".to_string(),
        ));
    }

    let cfg = shared.config_snapshot();
    let tracked_pgids = collect_tracked_pgids(&lease);
    let post_cmd = if lease.mode == LeaseMode::Exclusive {
        cfg.effective_hooks(resource, lease.pool.as_deref())
            .postcondition
    } else {
        None
    };

    if !tracked_pgids.is_empty() {
        let requires_postcondition = post_cmd.is_some();
        let (removed, reap_targets) = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            match engine.begin_release_reap(resource, lease_id, requires_postcondition) {
                Ok(pair) => {
                    if let Err(err) =
                        shared.commit_locked(&mut engine, prev_snapshot, actor_token_id)
                    {
                        return internal_error(err);
                    }
                    pair
                }
                Err(err) => return domain_error(err),
            }
        };

        let reap_outcome = reap_and_reconcile_locked(
            shared,
            ReapContext {
                resource,
                lease_id: &removed.lease_id,
                owner: &removed.owner,
                fence: removed.fence,
                pool: removed.pool.as_deref(),
                mode: removed.mode,
                meta: &removed.meta,
                tracked: &reap_targets,
                clear_barrier: !requires_postcondition,
                allow_remote_clean_release: true,
            },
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
            let timeout = Duration::from_secs(
                cfg.effective_hook_timeout_secs_with_pool(resource, removed.pool.as_deref()),
            );
            let ctx = HookContext {
                resource: removed.resource.clone(),
                owner: removed.owner.clone(),
                lease_id: removed.lease_id.clone(),
                fence: removed.fence,
                mode: removed.mode,
                event: HookEvent::Postcondition,
                meta: removed.meta.clone(),
                pool: removed.pool.clone(),
                resource_meta: removed.resource_meta.clone(),
                dirty_reason: None,
            };
            let outcome = {
                let _hook_guard = shared.hook_tracker.enter();
                run_hook_cancellable(
                    &post_cmd,
                    &ctx,
                    timeout,
                    Some(shared.shutdown_tx.subscribe()),
                )
                .await
            };
            if !outcome.success {
                {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    engine.mark_dirty(
                        resource,
                        outcome.detail.clone(),
                        AuditEventKind::PostconditionFailed,
                        Some(removed.owner.clone()),
                        Some(removed.lease_id.clone()),
                        Some(removed.fence),
                    );
                    engine.complete_reap(resource, &removed.lease_id);
                    if let Err(err) =
                        shared.commit_locked(&mut engine, prev_snapshot, actor_token_id)
                    {
                        return internal_error(err);
                    }
                }
                spawn_on_postcondition_fail_hook(shared, removed.clone(), outcome.detail.clone());
                spawn_on_dirty_hook(
                    shared,
                    &removed.resource,
                    removed.pool.clone(),
                    &removed.owner,
                    &removed.lease_id,
                    removed.fence,
                    removed.mode,
                    removed.meta.clone(),
                    outcome.detail.clone(),
                );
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
            let prev_snapshot = engine.snapshot_state();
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
            if let Err(err) = shared.commit_locked(&mut engine, prev_snapshot, actor_token_id) {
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
            let prev_events = engine.pending_events().len();
            engine.record_event(
                resource,
                AuditEventKind::ReleaseRequested,
                Some(lease.owner.clone()),
                Some(lease.lease_id.clone()),
                Some(lease.fence),
                None,
            );
            engine.tag_pending_events_actor(prev_events, actor_token_id);
            if shared.audit_log.append(engine.pending_events()).is_ok() {
                engine.clear_events();
            }
        }

        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(resource, lease.pool.as_deref()),
        );
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::Postcondition,
            meta: lease.meta.clone(),
            pool: lease.pool.clone(),
            resource_meta: lease.resource_meta.clone(),
            dirty_reason: None,
        };
        let outcome = {
            let _hook_guard = shared.hook_tracker.enter();
            run_hook_cancellable(
                &post_cmd,
                &ctx,
                timeout,
                Some(shared.shutdown_tx.subscribe()),
            )
            .await
        };
        if !outcome.success {
            {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                let _ = engine.release_without_promote(
                    resource,
                    lease_id,
                    Some(outcome.detail.clone()),
                );
                if let Err(err) = shared.commit_locked(&mut engine, prev_snapshot, actor_token_id) {
                    return internal_error(err);
                }
            }
            spawn_on_postcondition_fail_hook(shared, lease.clone(), outcome.detail.clone());
            spawn_on_dirty_hook(
                shared,
                &lease.resource,
                lease.pool.clone(),
                &lease.owner,
                &lease.lease_id,
                lease.fence,
                lease.mode,
                lease.meta.clone(),
                outcome.detail.clone(),
            );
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
        let prev_snapshot = engine.snapshot_state();
        if let Err(err) = engine.release_without_promote(resource, lease_id, None) {
            return domain_error(err);
        }
        if let Err(err) = shared.commit_locked(&mut engine, prev_snapshot, actor_token_id) {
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

struct ReapContext<'a> {
    resource: &'a str,
    lease_id: &'a str,
    owner: &'a str,
    fence: FenceToken,
    pool: Option<&'a str>,
    mode: LeaseMode,
    meta: &'a BTreeMap<String, String>,
    tracked: &'a [TrackedPgid],
    clear_barrier: bool,
    allow_remote_clean_release: bool,
}

/// Reaps tracked PGIDs under canonical locks and reconciles the persisted `PendingReap` entry.
///
/// Remote-host PGIDs are NEVER signalled locally. On cooperative clean `release`
/// (`allow_remote_clean_release = true`), skipped remote PGIDs are accepted because the
/// authenticated remote runner has already reaped its own child locally. On forced expiry,
/// cancellation, or crash recovery (`allow_remote_clean_release = false`), un-reapable remote
/// PGIDs fail closed and quarantine the resource as `Dirty` so a still-running remote job can
/// never overlap with the next promoted lease.
async fn reap_and_reconcile_locked(
    shared: &Arc<DaemonShared>,
    ctx: ReapContext<'_>,
) -> ReapBatchOutcome {
    if ctx.tracked.is_empty() {
        if ctx.clear_barrier {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            engine.complete_reap(ctx.resource, ctx.lease_id);
            let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
        }
        return ReapBatchOutcome {
            reaped_pgids: Vec::new(),
            failure_reason: None,
        };
    }
    let grace = Duration::from_secs(
        shared
            .config_snapshot()
            .effective_reap_grace_secs(ctx.resource),
    );
    let results = reap_tracked_pgids_for_host(ctx.tracked, grace, Some(&shared.host_id)).await;

    let mut reaped_pgids = Vec::new();
    let mut still_alive_pgids = Vec::new();
    let mut unverifiable_pgids = Vec::new();
    let mut unsafe_pgids = Vec::new();
    let mut remote_hosts = Vec::new();
    for (t, r) in ctx.tracked.iter().zip(results) {
        if r.skipped_remote_host {
            let host_label = t.host_id.clone().unwrap_or_else(|| "remote".to_string());
            if !remote_hosts.contains(&host_label) {
                remote_hosts.push(host_label);
            }
            continue;
        }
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
    } else if !ctx.allow_remote_clean_release && !remote_hosts.is_empty() {
        Some(format!(
            "remote PGIDs on host(s) {remote_hosts:?} cannot be reaped locally after forced expiry/cancellation; verify remote process exited and run clear-dirty"
        ))
    } else {
        None
    };

    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        if let Some(reason) = &failure_reason {
            engine.fail_reap_quarantine(ctx.resource, ctx.lease_id, reason.clone());
        } else {
            if ctx.clear_barrier {
                engine.complete_reap(ctx.resource, ctx.lease_id);
            } else {
                engine.clear_pending_reap_pgids(ctx.resource, ctx.lease_id);
            }
            if !reaped_pgids.is_empty() {
                engine.record_event(
                    ctx.resource,
                    AuditEventKind::Reaped,
                    Some(ctx.owner.to_string()),
                    Some(ctx.lease_id.to_string()),
                    Some(ctx.fence),
                    Some(format!("pgids={reaped_pgids:?}")),
                );
            }
        }
        let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
    }

    if let Some(reason) = &failure_reason {
        spawn_on_dirty_hook(
            shared,
            ctx.resource,
            ctx.pool.map(str::to_string),
            ctx.owner,
            ctx.lease_id,
            ctx.fence,
            ctx.mode,
            ctx.meta.clone(),
            reason.clone(),
        );
    }

    ReapBatchOutcome {
        reaped_pgids,
        failure_reason,
    }
}

async fn handle_cancel_lease(
    shared: &Arc<DaemonShared>,
    target: &str,
    lease_id: Option<&str>,
    owner: Option<&str>,
    reason: Option<String>,
    caller: &CallerContext,
) -> RpcResponse {
    let _reload_guard = shared.reload_gate.read().await;
    let _guards = shared.lock_for_target(target).await;
    let actor = caller.token_id.as_deref();
    let is_worker = caller.role < CallerRole::Operator;

    // Resolve actual resource and lease (actor-scoped for Worker so shared-owner collisions
    // never target another worker's lease).
    let (actual_resource, matched_lease, foreign_lease_exists, is_pool) = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        let is_pool = engine.is_pool(target);
        if is_pool {
            if is_worker {
                match engine.find_active_lease_in_pool_for_actor(target, lease_id, owner, actor) {
                    Some((member, lease)) => (member, Some(lease), false, true),
                    None => {
                        let foreign = engine
                            .find_active_lease_in_pool(target, lease_id, owner)
                            .is_some();
                        (target.to_string(), None, foreign, true)
                    }
                }
            } else {
                match engine.find_active_lease_in_pool(target, lease_id, owner) {
                    Some((member, lease)) => (member, Some(lease), false, true),
                    None => (target.to_string(), None, false, true),
                }
            }
        } else if is_worker {
            let own_match = match (lease_id, owner) {
                (Some(lid), Some(own)) => engine
                    .get_lease(target, lid)
                    .filter(|l| l.owner == own && l.actor_token_id.as_deref() == actor),
                (Some(lid), None) => engine
                    .get_lease(target, lid)
                    .filter(|l| l.actor_token_id.as_deref() == actor),
                (None, Some(own)) => engine.find_lease_by_owner_for_actor(target, own, actor),
                (None, None) => None,
            };
            let foreign = if own_match.is_none() {
                match (lease_id, owner) {
                    (Some(lid), Some(own)) => engine
                        .get_lease(target, lid)
                        .is_some_and(|l| l.owner == own),
                    (Some(lid), None) => engine.get_lease(target, lid).is_some(),
                    (None, Some(own)) => engine.find_lease_by_owner(target, own).is_some(),
                    (None, None) => false,
                }
            } else {
                false
            };
            (target.to_string(), own_match, foreign, false)
        } else {
            let found = match (lease_id, owner) {
                (Some(lid), Some(own)) => engine.get_lease(target, lid).filter(|l| l.owner == own),
                (Some(lid), None) => engine.get_lease(target, lid),
                (None, Some(own)) => engine.find_lease_by_owner(target, own),
                (None, None) => None,
            };
            (target.to_string(), found, false, false)
        }
    };

    // Enforce Worker own-cancel scoping (Operator can cancel any lease/waiter).
    if is_worker && matched_lease.is_none() {
        if lease_id.is_none()
            && let Some(own) = owner
        {
            let (own_waiter, foreign_waiter) = {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                let own_w = engine.find_waiter_by_owner_for_actor(target, own, actor);
                let foreign_w =
                    own_w.is_none() && engine.find_waiter_by_owner(target, own).is_some();
                (own_w, foreign_w)
            };
            if own_waiter.is_none() {
                if foreign_lease_exists {
                    return domain_error(GovernorError::Unauthorized(
                        "worker role may only cancel its own leases".to_string(),
                    ));
                }
                if foreign_waiter {
                    return domain_error(GovernorError::Unauthorized(
                        "worker role may only cancel its own waiters".to_string(),
                    ));
                }
            }
        } else if foreign_lease_exists {
            return domain_error(GovernorError::Unauthorized(
                "worker role may only cancel its own leases".to_string(),
            ));
        }
    }

    let cancel_res = if let Some(lease) = &matched_lease {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        match engine.cancel_lease_without_promote(
            &actual_resource,
            Some(&lease.lease_id),
            None,
            reason.clone(),
        ) {
            Ok(removed) => {
                let became_dirty = engine
                    .snapshot_for(&actual_resource)
                    .and_then(|s| s.dirty_reason);
                match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                    Ok(()) => Ok((removed, became_dirty)),
                    Err(err) => return internal_error(err),
                }
            }
            Err(err) => Err(err),
        }
    } else if !is_pool && !is_worker {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        match engine.cancel_lease_without_promote(&actual_resource, lease_id, owner, reason.clone())
        {
            Ok(removed) => {
                let became_dirty = engine
                    .snapshot_for(&actual_resource)
                    .and_then(|s| s.dirty_reason);
                match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                    Ok(()) => Ok((removed, became_dirty)),
                    Err(err) => return internal_error(err),
                }
            }
            Err(err) => Err(err),
        }
    } else {
        Err(GovernorError::LeaseNotFound(
            lease_id.or(owner).unwrap_or("<unspecified>").to_string(),
            target.to_string(),
        ))
    };

    match cancel_res {
        Ok((removed, became_dirty)) => {
            if let Some(dirty_reason) = became_dirty {
                spawn_on_dirty_hook(
                    shared,
                    &actual_resource,
                    removed.pool.clone(),
                    &removed.owner,
                    &removed.lease_id,
                    removed.fence,
                    removed.mode,
                    removed.meta.clone(),
                    dirty_reason,
                );
            }
            let tracked = collect_tracked_pgids(&removed);
            let reap_outcome = reap_and_reconcile_locked(
                shared,
                ReapContext {
                    resource: &actual_resource,
                    lease_id: &removed.lease_id,
                    owner: &removed.owner,
                    fence: removed.fence,
                    pool: removed.pool.as_deref(),
                    mode: removed.mode,
                    meta: &removed.meta,
                    tracked: &tracked,
                    clear_barrier: true,
                    allow_remote_clean_release: false,
                },
            )
            .await;

            if let Err(err) = promote_and_notify_locked(shared, &actual_resource).await {
                return internal_error(err);
            }
            RpcResponse::Cancelled {
                resource: actual_resource,
                owner: Some(removed.owner),
                lease_id: Some(removed.lease_id),
                reaped_pgids: reap_outcome.reaped_pgids,
            }
        }
        Err(GovernorError::LeaseNotFound(_, _)) if lease_id.is_none() && owner.is_some() => {
            let target_owner = owner.expect("checked is_some");
            let (waiter_res, promote_targets) = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                let res = if is_worker {
                    engine.cancel_waiter_by_owner_for_actor_without_promote(
                        target,
                        target_owner,
                        actor,
                    )
                } else {
                    engine.cancel_waiter_without_promote(target, target_owner, None)
                };
                match res {
                    Ok(waiter) => match shared.commit_locked(&mut engine, prev_snapshot, actor) {
                        Ok(()) => {
                            let targets = if engine.is_pool(target) {
                                engine.pool_ordered_members(target)
                            } else {
                                vec![target.to_string()]
                            };
                            (Ok(waiter), targets)
                        }
                        Err(err) => return internal_error(err),
                    },
                    Err(err) => (Err(err), Vec::new()),
                }
            };
            match waiter_res {
                Ok(waiter) => {
                    shared.notify_waiter_cancelled(
                        target,
                        &waiter.owner,
                        waiter.invocation_id.as_deref(),
                        waiter.actor_token_id.as_deref(),
                        reason.unwrap_or_else(|| "cancelled by operator".to_string()),
                    );
                    for res in promote_targets {
                        if let Err(err) = promote_and_notify_locked(shared, &res).await {
                            return internal_error(err);
                        }
                    }
                    RpcResponse::Cancelled {
                        resource: target.to_string(),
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
    target: &str,
    owner: &str,
    actor_token_id: Option<&str>,
) -> RpcResponse {
    let _reload_guard = shared.reload_gate.read().await;
    let _guards = shared.lock_for_target(target).await;

    let (removed_waiter, promote_targets) = {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        match engine.cancel_waiter_without_promote(target, owner, None) {
            Ok(waiter) => match shared.commit_locked(&mut engine, prev_snapshot, actor_token_id) {
                Ok(()) => {
                    let targets = if engine.is_pool(target) {
                        engine.pool_ordered_members(target)
                    } else {
                        vec![target.to_string()]
                    };
                    (Ok(waiter), targets)
                }
                Err(err) => (Err(internal_error(err)), Vec::new()),
            },
            Err(err) => (Err(domain_error(err)), Vec::new()),
        }
    };
    let waiter = match removed_waiter {
        Ok(w) => w,
        Err(err_resp) => return err_resp,
    };

    shared.notify_waiter_cancelled(
        target,
        &waiter.owner,
        waiter.invocation_id.as_deref(),
        waiter.actor_token_id.as_deref(),
        "removed from queue via queue cancel".to_string(),
    );

    for res in promote_targets {
        if let Err(err) = promote_and_notify_locked(shared, &res).await {
            return internal_error(err);
        }
    }
    RpcResponse::Ok {
        message: format!("cancelled queued waiter `{owner}` on `{target}`"),
    }
}

async fn handle_clear_dirty(
    shared: &Arc<DaemonShared>,
    resource: &str,
    actor_token_id: Option<&str>,
) -> RpcResponse {
    let _reload_guard = shared.reload_gate.read().await;
    let _guards = shared.lock_for_target(resource).await;

    {
        let mut engine = shared.engine.lock().expect("engine mutex poisoned");
        let prev_snapshot = engine.snapshot_state();
        engine.clear_dirty_without_promote(resource);
        if let Err(err) = shared.commit_locked(&mut engine, prev_snapshot, actor_token_id) {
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

/// Promotes eligible waiters while holding canonical locks for `resource` and any containing pools.
///
/// Arbitrates strictly by `(priority DESC, enqueued_at ASC)` between `resource`'s direct queue
/// and containing pool queues, binds any `precondition` hook to the exact waiter subsequently
/// granted, and rolls back in-memory state if durable persistence fails.
pub(crate) async fn promote_and_notify_locked(
    shared: &Arc<DaemonShared>,
    resource: &str,
) -> Result<Vec<Lease>, DaemonError> {
    if *shared.shutdown_tx.borrow() {
        return Ok(Vec::new());
    }
    let mut all_promoted = Vec::new();
    let cfg = shared.config_snapshot();

    loop {
        let next_cand = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.peek_promotable_candidate(resource)
        };
        let Some(cand) = next_cand else {
            break;
        };

        let pool_opt = match &cand.source {
            WaiterSource::Direct => None,
            WaiterSource::Pool(p) => Some(p.as_str()),
        };
        let pre_cmd = cfg.effective_hooks(resource, pool_opt).precondition;

        if cand.waiter.mode == LeaseMode::Exclusive
            && let Some(cmd) = pre_cmd
        {
            let next_fence = {
                let engine = shared.engine.lock().expect("engine mutex poisoned");
                match engine.next_fence_preview(resource) {
                    Ok(f) => f,
                    Err(_) => break,
                }
            };
            let timeout =
                Duration::from_secs(cfg.effective_hook_timeout_secs_with_pool(resource, pool_opt));
            let ctx = HookContext {
                resource: resource.to_string(),
                owner: cand.waiter.owner.clone(),
                lease_id: format!("{resource}-f{}", next_fence.0),
                fence: next_fence,
                mode: LeaseMode::Exclusive,
                event: HookEvent::Precondition,
                meta: cand.waiter.meta.clone(),
                pool: pool_opt.map(str::to_string),
                resource_meta: cfg.resource_meta(resource),
                dirty_reason: None,
            };
            let outcome = {
                let _hook_guard = shared.hook_tracker.enter();
                run_hook_cancellable(&cmd, &ctx, timeout, Some(shared.shutdown_tx.subscribe()))
                    .await
            };
            if !outcome.success {
                let dirty_reason =
                    format!("precondition failed before promotion: {}", outcome.detail);
                {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    engine.mark_dirty(
                        resource,
                        dirty_reason.clone(),
                        AuditEventKind::PreconditionFailed,
                        Some(cand.waiter.owner.clone()),
                        None,
                        None,
                    );
                    shared.commit_locked(&mut engine, prev_snapshot, None)?;
                }
                spawn_on_dirty_hook(
                    shared,
                    resource,
                    pool_opt.map(str::to_string),
                    &cand.waiter.owner,
                    &format!("{resource}-f{}", next_fence.0),
                    next_fence,
                    LeaseMode::Exclusive,
                    cand.waiter.meta.clone(),
                    dirty_reason,
                );
                break;
            }

            let maybe_lease = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                let promoted = match engine.promote_specific_candidate(
                    resource,
                    &cand.source,
                    &cand.waiter.owner,
                    cand.waiter.invocation_id.as_deref(),
                    cand.waiter.actor_token_id.as_deref(),
                ) {
                    Ok(opt) => opt,
                    Err(_) => break,
                };
                if promoted.is_some() {
                    shared.commit_locked(&mut engine, prev_snapshot, None)?;
                }
                promoted
            };
            if let Some(lease) = maybe_lease {
                let delivered = dispatch_promoted_locked(shared, vec![lease]).await;
                if delivered.is_empty() {
                    continue;
                }
                all_promoted.extend(delivered);
            }
            break;
        }

        // No precondition needed (Shared waiter or no exclusive precondition hook configured):
        // promote the exact winning candidate (or batch of shared waiters).
        let maybe_lease = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let prev_snapshot = engine.snapshot_state();
            let promoted = match engine.promote_specific_candidate(
                resource,
                &cand.source,
                &cand.waiter.owner,
                cand.waiter.invocation_id.as_deref(),
                cand.waiter.actor_token_id.as_deref(),
            ) {
                Ok(opt) => opt,
                Err(_) => break,
            };
            if promoted.is_some() {
                shared.commit_locked(&mut engine, prev_snapshot, None)?;
            }
            promoted
        };
        let Some(lease) = maybe_lease else {
            break;
        };
        let mode = lease.mode;
        let delivered = dispatch_promoted_locked(shared, vec![lease]).await;
        if delivered.is_empty() {
            continue;
        }
        all_promoted.extend(delivered);
        if mode == LeaseMode::Exclusive {
            break;
        }
    }

    Ok(all_promoted)
}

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

fn spawn_lifecycle_hook(
    shared: &Arc<DaemonShared>,
    cmd: String,
    ctx: HookContext,
    timeout: Duration,
    label: &'static str,
) {
    let hook_shared = Arc::clone(shared);
    let guard = shared.hook_tracker.enter();
    let shutdown_rx = shared.shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _guard = guard;
        let outcome = run_hook_cancellable(&cmd, &ctx, timeout, Some(shutdown_rx)).await;
        if !outcome.success {
            let mut engine = hook_shared.engine.lock().expect("engine mutex poisoned");
            engine.record_event(
                &ctx.resource,
                AuditEventKind::HookFailed,
                Some(ctx.owner),
                Some(ctx.lease_id),
                Some(ctx.fence),
                Some(format!("{label}: {}", outcome.detail)),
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

fn spawn_on_grant_hook(shared: &Arc<DaemonShared>, lease: Lease) {
    let cfg = shared.config_snapshot();
    if let Some(cmd) = cfg
        .effective_hooks(&lease.resource, lease.pool.as_deref())
        .on_grant
    {
        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(&lease.resource, lease.pool.as_deref()),
        );
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::OnGrant,
            meta: lease.meta.clone(),
            pool: lease.pool.clone(),
            resource_meta: lease.resource_meta.clone(),
            dirty_reason: None,
        };
        spawn_lifecycle_hook(shared, cmd, ctx, timeout, "on_grant");
    }
}

fn spawn_on_expire_hook(shared: &Arc<DaemonShared>, lease: Lease) {
    let cfg = shared.config_snapshot();
    if let Some(cmd) = cfg
        .effective_hooks(&lease.resource, lease.pool.as_deref())
        .on_expire
    {
        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(&lease.resource, lease.pool.as_deref()),
        );
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::OnExpire,
            meta: lease.meta.clone(),
            pool: lease.pool.clone(),
            resource_meta: lease.resource_meta.clone(),
            dirty_reason: None,
        };
        spawn_lifecycle_hook(shared, cmd, ctx, timeout, "on_expire");
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_on_dirty_hook(
    shared: &Arc<DaemonShared>,
    resource: &str,
    pool: Option<String>,
    owner: &str,
    lease_id: &str,
    fence: FenceToken,
    mode: LeaseMode,
    meta: BTreeMap<String, String>,
    dirty_reason: String,
) {
    let cfg = shared.config_snapshot();
    if let Some(cmd) = cfg.effective_hooks(resource, pool.as_deref()).on_dirty {
        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(resource, pool.as_deref()),
        );
        let ctx = HookContext {
            resource: resource.to_string(),
            owner: owner.to_string(),
            lease_id: lease_id.to_string(),
            fence,
            mode,
            event: HookEvent::OnDirty,
            meta,
            pool,
            resource_meta: cfg.resource_meta(resource),
            dirty_reason: Some(dirty_reason),
        };
        spawn_lifecycle_hook(shared, cmd, ctx, timeout, "on_dirty");
    }
}

fn spawn_on_postcondition_fail_hook(shared: &Arc<DaemonShared>, lease: Lease, reason: String) {
    let cfg = shared.config_snapshot();
    if let Some(cmd) = cfg
        .effective_hooks(&lease.resource, lease.pool.as_deref())
        .on_postcondition_fail
    {
        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(&lease.resource, lease.pool.as_deref()),
        );
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::OnPostconditionFail,
            meta: lease.meta.clone(),
            pool: lease.pool.clone(),
            resource_meta: lease.resource_meta.clone(),
            dirty_reason: Some(reason),
        };
        spawn_lifecycle_hook(shared, cmd, ctx, timeout, "on_postcondition_fail");
    }
}

fn spawn_on_stall_hook(shared: &Arc<DaemonShared>, lease: Lease, reason: String) {
    let cfg = shared.config_snapshot();
    if let Some(cmd) = cfg
        .effective_hooks(&lease.resource, lease.pool.as_deref())
        .on_stall
    {
        let timeout = Duration::from_secs(
            cfg.effective_hook_timeout_secs_with_pool(&lease.resource, lease.pool.as_deref()),
        );
        let ctx = HookContext {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            mode: lease.mode,
            event: HookEvent::OnStall,
            meta: lease.meta.clone(),
            pool: lease.pool.clone(),
            resource_meta: lease.resource_meta.clone(),
            dirty_reason: Some(reason),
        };
        spawn_lifecycle_hook(shared, cmd, ctx, timeout, "on_stall");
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
        let _reload_guard = shared.reload_gate.read().await;
        let _guards = shared.lock_for_target(&resource).await;

        let (expired, became_dirty_reason) = {
            let mut engine = shared.engine.lock().expect("engine mutex poisoned");
            let was_dirty = engine
                .snapshot_for(&resource)
                .is_some_and(|s| s.dirty_reason.is_some());
            let prev_snapshot = engine.snapshot_state();
            let expired = engine.expire_resource_without_promote(&resource);
            let now_dirty = if !was_dirty {
                engine.snapshot_for(&resource).and_then(|s| s.dirty_reason)
            } else {
                None
            };
            if !expired.is_empty()
                && shared
                    .commit_locked(&mut engine, prev_snapshot, None)
                    .is_err()
            {
                continue;
            }
            (expired, now_dirty)
        };

        if let Some(dirty_reason) = became_dirty_reason
            && let Some(exp_lease) = expired.iter().find(|l| l.mode == LeaseMode::Exclusive)
        {
            spawn_on_dirty_hook(
                &shared,
                &resource,
                exp_lease.pool.clone(),
                &exp_lease.owner,
                &exp_lease.lease_id,
                exp_lease.fence,
                exp_lease.mode,
                exp_lease.meta.clone(),
                dirty_reason,
            );
        }

        let pending_reaps = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.pending_reaps_for(&resource)
        };
        let mut did_reap = false;
        for pr in pending_reaps {
            did_reap = true;
            let _ = reap_and_reconcile_locked(
                &shared,
                ReapContext {
                    resource: &resource,
                    lease_id: &pr.lease_id,
                    owner: &pr.owner,
                    fence: pr.fence,
                    pool: pr.pool.as_deref(),
                    mode: pr.mode,
                    meta: &pr.meta,
                    tracked: &pr.pgids,
                    clear_barrier: !pr.requires_postcondition,
                    allow_remote_clean_release: false,
                },
            )
            .await;
            if pr.requires_postcondition {
                let reason = "release interrupted before postcondition completed".to_string();
                {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    engine.fail_reap_quarantine(&resource, &pr.lease_id, reason.clone());
                    engine.complete_reap(&resource, &pr.lease_id);
                    let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
                }
                spawn_on_dirty_hook(
                    &shared,
                    &resource,
                    pr.pool.clone(),
                    &pr.owner,
                    &pr.lease_id,
                    pr.fence,
                    pr.mode,
                    pr.meta.clone(),
                    reason,
                );
            }
        }

        let has_promotable = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine.peek_promotable_candidate(&resource).is_some()
        };

        if expired.is_empty() && !did_reap && !has_promotable {
            continue;
        }

        for lease in expired {
            spawn_on_expire_hook(&shared, lease);
        }

        let _ = promote_and_notify_locked(&shared, &resource).await;
    }

    // Watchdog stall sweep: check active leases exceeding `idle_warn_after`.
    let stall_candidates = {
        let engine = shared.engine.lock().expect("engine mutex poisoned");
        engine.stall_candidates()
    };
    for (resource, lease) in stall_candidates {
        if *shared.shutdown_tx.borrow() {
            break;
        }
        let _reload_guard = shared.reload_gate.read().await;
        let _guards = shared.lock_for_target(&resource).await;
        // Re-verify lease is still active and not yet warned under lock.
        let still_candidate = {
            let engine = shared.engine.lock().expect("engine mutex poisoned");
            engine
                .get_lease(&resource, &lease.lease_id)
                .is_some_and(|l| !l.stall_warned)
        };
        if !still_candidate {
            continue;
        }

        let cfg = shared.config_snapshot();
        let hooks = cfg.effective_hooks(&resource, lease.pool.as_deref());
        if let Some(check_cmd) = hooks.stall_check {
            let timeout = Duration::from_secs(
                cfg.effective_hook_timeout_secs_with_pool(&resource, lease.pool.as_deref()),
            );
            let ctx = HookContext {
                resource: lease.resource.clone(),
                owner: lease.owner.clone(),
                lease_id: lease.lease_id.clone(),
                fence: lease.fence,
                mode: lease.mode,
                event: HookEvent::StallCheck,
                meta: lease.meta.clone(),
                pool: lease.pool.clone(),
                resource_meta: lease.resource_meta.clone(),
                dirty_reason: None,
            };
            let outcome = {
                let _hook_guard = shared.hook_tracker.enter();
                run_hook_cancellable(
                    &check_cmd,
                    &ctx,
                    timeout,
                    Some(shared.shutdown_tx.subscribe()),
                )
                .await
            };
            if outcome.success {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                if engine.touch_lease_activity(&resource, &lease.lease_id) {
                    let _ = shared.commit_locked(&mut engine, prev_snapshot, None);
                }
            } else {
                let transitioned = {
                    let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                    let prev_snapshot = engine.snapshot_state();
                    let changed = engine.mark_lease_stalled(
                        &resource,
                        &lease.lease_id,
                        Some(outcome.detail.clone()),
                    );
                    if changed {
                        shared
                            .commit_locked(&mut engine, prev_snapshot, None)
                            .is_ok()
                    } else {
                        false
                    }
                };
                if transitioned {
                    spawn_on_stall_hook(&shared, lease, outcome.detail);
                }
            }
        } else {
            let reason = "idle_warn_after exceeded".to_string();
            let transitioned = {
                let mut engine = shared.engine.lock().expect("engine mutex poisoned");
                let prev_snapshot = engine.snapshot_state();
                let changed =
                    engine.mark_lease_stalled(&resource, &lease.lease_id, Some(reason.clone()));
                if changed {
                    shared
                        .commit_locked(&mut engine, prev_snapshot, None)
                        .is_ok()
                } else {
                    false
                }
            };
            if transitioned {
                spawn_on_stall_hook(&shared, lease, reason);
            }
        }
    }
}

pub(crate) fn domain_error(err: GovernorError) -> RpcResponse {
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
        GovernorError::PoolAllMembersDirty(_) => "pool_all_members_dirty",
        GovernorError::InvalidConfig(_) => "invalid_config",
        GovernorError::EmptyCounterName => "empty_counter_name",
        GovernorError::InvalidCounterCount(_) => "invalid_counter_count",
        GovernorError::CounterOverflow(_) => "counter_overflow",
        GovernorError::Unauthorized(_) => "unauthorized",
    };
    RpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

pub(crate) fn internal_error(err: DaemonError) -> RpcResponse {
    RpcResponse::Error {
        code: "internal_error".to_string(),
        message: err.to_string(),
    }
}

const _: fn(FenceToken) -> u64 = FenceToken::as_u64;
