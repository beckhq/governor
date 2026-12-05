use chrono::Duration;
use governor_core::{
    AuditEvent, AuditEventKind, Clock, FenceToken, GovernorConfig, GovernorError, Lease, LeaseMode,
    MAX_SUPPORTED_TTL_SECS, ResourceSnapshot, ResourceStatusKind, TrackedPgid, Waiter,
    validate_meta_keys,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Request parameters for acquiring or enqueueing a resource lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquireRequest {
    pub resource: String,
    pub owner: String,
    pub mode: LeaseMode,
    pub priority: i32,
    pub ttl_secs: u64,
    pub max_shared_readers: Option<usize>,
    pub command: Option<String>,
    /// Optional per-invocation discriminator (used by `governor run` so two concurrent `run`
    /// commands with the same `--owner` serialize instead of sharing one exclusive lease).
    pub invocation_id: Option<String>,
    /// When true (`--no-wait`), return `AcquireOutcome::Busy` instead of enqueueing.
    pub try_only: bool,
    /// When true (blocking `wait: true` client), waiter is removed durably on daemon shutdown.
    pub transient: bool,
    pub meta: BTreeMap<String, String>,
}

/// Result of an `acquire_or_enqueue` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AcquireOutcome {
    Granted { lease: Lease, freshly_minted: bool },
    Queued { position: usize, waiter: Waiter },
    Busy { queue_len: usize },
}

/// Persisted PGID cleanup obligation for an expired or cancelled lease.
///
/// While non-empty on a resource, no new grants or waiter promotions are permitted until
/// reaping is confirmed complete (or the operator explicitly clears `Dirty`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReap {
    pub owner: String,
    pub lease_id: String,
    pub fence: FenceToken,
    pub pgids: Vec<TrackedPgid>,
    /// When true, this release still requires a `postcondition` hook to succeed before promotion.
    /// If the daemon crashes before finalizing the postcondition, recovery quarantines `Dirty`.
    #[serde(default)]
    pub requires_postcondition: bool,
}

/// Serializable resource policy enforced by the pure engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePolicy {
    pub max_ttl_secs: u64,
    pub max_shared_readers: Option<usize>,
    /// When true (e.g., resource has a `postcondition` hook), an expired `Exclusive` lease
    /// quarantines the resource as `Dirty` instead of promoting the next waiter onto an
    /// unverified dirty state.
    #[serde(default)]
    pub quarantine_on_expire: bool,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_ttl_secs: 3600,
            max_shared_readers: None,
            quarantine_on_expire: false,
        }
    }
}

/// Durable snapshot of a single resource state (serialized atomically by the daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedResource {
    pub last_fence: FenceToken,
    pub dirty_reason: Option<String>,
    pub active_leases: Vec<Lease>,
    pub queue: VecDeque<Waiter>,
    #[serde(default)]
    pub pending_reap: Vec<PendingReap>,
    pub policy: ResourcePolicy,
}

impl Default for PersistedResource {
    fn default() -> Self {
        Self {
            last_fence: FenceToken(0),
            dirty_reason: None,
            active_leases: Vec::new(),
            queue: VecDeque::new(),
            pending_reap: Vec::new(),
            policy: ResourcePolicy::default(),
        }
    }
}

/// Durable snapshot of the entire engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineState {
    pub resources: BTreeMap<String, PersistedResource>,
}

/// Pure, deterministic RW-lock queue, TTL lease, and monotonic fencing engine.
///
/// Performs zero I/O; callers persist `EngineState` and dispatch hooks/reaping externally.
pub struct Engine<C: Clock> {
    clock: C,
    state: EngineState,
    default_max_ttl_secs: u64,
    events: Vec<AuditEvent>,
}

impl<C: Clock> Engine<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            state: EngineState::default(),
            default_max_ttl_secs: 3600,
            events: Vec::new(),
        }
    }

    pub fn from_state(clock: C, state: EngineState) -> Self {
        Self {
            clock,
            state,
            default_max_ttl_secs: 3600,
            events: Vec::new(),
        }
    }

    pub fn state(&self) -> &EngineState {
        &self.state
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Returns buffered audit events without removing them (allows peek-then-clear after durable append).
    pub fn pending_events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Clears buffered audit events after durable persistence succeeds.
    pub fn clear_events(&mut self) {
        self.events.clear();
    }

    pub fn drain_events(&mut self) -> Vec<AuditEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn set_policy(&mut self, resource: impl Into<String>, policy: ResourcePolicy) {
        let entry = self.state.resources.entry(resource.into()).or_default();
        entry.policy = policy;
    }

    /// Recomputes effective resource policies for EVERY persisted and configured resource
    /// from `config`, while preserving persisted fence counters, active leases, queues,
    /// pending reap obligations, and dirty states.
    pub fn apply_config(&mut self, config: &GovernorConfig) {
        let global_max = config.daemon.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        self.default_max_ttl_secs = global_max;

        // First update every already-persisted resource (including implicit or removed entries).
        for (name, entry) in &mut self.state.resources {
            if let Some(rcfg) = config.resources.get(name) {
                entry.policy = ResourcePolicy {
                    max_ttl_secs: rcfg
                        .max_ttl_secs
                        .unwrap_or(global_max)
                        .min(MAX_SUPPORTED_TTL_SECS),
                    max_shared_readers: rcfg.max_shared_readers,
                    quarantine_on_expire: rcfg.effective_quarantine_on_expire(),
                };
            } else {
                entry.policy = ResourcePolicy {
                    max_ttl_secs: global_max,
                    max_shared_readers: None,
                    quarantine_on_expire: false,
                };
            }
        }

        // Then ensure every configured resource exists in state.
        for (name, rcfg) in &config.resources {
            let policy = ResourcePolicy {
                max_ttl_secs: rcfg
                    .max_ttl_secs
                    .unwrap_or(global_max)
                    .min(MAX_SUPPORTED_TTL_SECS),
                max_shared_readers: rcfg.max_shared_readers,
                quarantine_on_expire: rcfg.effective_quarantine_on_expire(),
            };
            self.set_policy(name.clone(), policy);
        }
    }

    /// Returns whether an incoming request would mint a fresh lease immediately (rather than
    /// queueing, failing busy, or returning an idempotent existing lease/waiter).
    pub fn would_grant_fresh(
        &self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
        mode: LeaseMode,
        priority: i32,
        max_shared_readers: Option<usize>,
    ) -> bool {
        let Some(entry) = self.state.resources.get(resource) else {
            return true;
        };
        if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
            return false;
        }
        if entry
            .active_leases
            .iter()
            .any(|l| same_caller(&l.owner, l.invocation_id.as_deref(), owner, invocation_id))
        {
            return false;
        }
        if entry
            .queue
            .iter()
            .any(|w| same_caller(&w.owner, w.invocation_id.as_deref(), owner, invocation_id))
        {
            return false;
        }
        can_grant_immediately(entry, mode, priority, max_shared_readers)
    }

    /// Previews the next fencing token that will be minted on `resource` (for precondition env vars).
    pub fn next_fence_preview(&self, resource: &str) -> Result<FenceToken, GovernorError> {
        let last = self
            .state
            .resources
            .get(resource)
            .map(|r| r.last_fence.0)
            .unwrap_or(0);
        last.checked_add(1)
            .map(FenceToken)
            .ok_or_else(|| GovernorError::FenceExhausted(resource.to_string()))
    }

    /// Peeks at the waiter currently at the front of `resource`'s queue if it is eligible for promotion.
    pub fn peek_promotable_waiter(&self, resource: &str) -> Option<Waiter> {
        let entry = self.state.resources.get(resource)?;
        if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
            return None;
        }
        let front = entry.queue.front()?;
        if is_waiter_promotable(entry, front) {
            Some(front.clone())
        } else {
            None
        }
    }

    /// Looks up an active lease by `(resource, lease_id)`.
    pub fn get_lease(&self, resource: &str, lease_id: &str) -> Option<Lease> {
        self.state
            .resources
            .get(resource)?
            .active_leases
            .iter()
            .find(|l| l.lease_id == lease_id)
            .cloned()
    }

    /// Looks up an active lease by `(resource, owner)`.
    pub fn find_lease_by_owner(&self, resource: &str, owner: &str) -> Option<Lease> {
        self.state
            .resources
            .get(resource)?
            .active_leases
            .iter()
            .find(|l| l.owner == owner)
            .cloned()
    }

    /// Returns the current waiter queue for a resource.
    pub fn queue_for(&self, resource: &str) -> Vec<Waiter> {
        self.state
            .resources
            .get(resource)
            .map(|entry| entry.queue.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Captures a rollback snapshot of engine state and current pending-event watermark.
    pub fn snapshot_state(&self) -> (EngineState, usize) {
        (self.state.clone(), self.events.len())
    }

    /// Restores engine state and truncates uncommitted audit events after a persistence failure.
    pub fn restore_state(&mut self, state: EngineState, events_len: usize) {
        self.state = state;
        self.events.truncate(events_len);
    }

    /// Returns all resource names that currently have at least one expired active lease.
    pub fn resources_with_expired_leases(&self) -> Vec<String> {
        let now = self.clock.now();
        self.state
            .resources
            .iter()
            .filter(|(_, entry)| entry.active_leases.iter().any(|l| l.expires_at <= now))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns all resource names that currently have persisted pending PGID reap obligations.
    pub fn resources_with_pending_reaps(&self) -> Vec<String> {
        self.state
            .resources
            .iter()
            .filter(|(_, entry)| !entry.pending_reap.is_empty())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns all resource names that currently have an immediately promotable head waiter.
    pub fn resources_with_promotable_waiters(&self) -> Vec<String> {
        self.state
            .resources
            .iter()
            .filter(|(name, _)| self.peek_promotable_waiter(name).is_some())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns all persisted pending PGID reap obligations for a single resource.
    pub fn pending_reaps_for(&self, resource: &str) -> Vec<PendingReap> {
        self.state
            .resources
            .get(resource)
            .map(|entry| entry.pending_reap.clone())
            .unwrap_or_default()
    }

    /// Returns all persisted pending PGID reap obligations across all resources (for crash recovery).
    pub fn all_pending_reaps(&self) -> Vec<(String, PendingReap)> {
        let mut out = Vec::new();
        for (name, entry) in &self.state.resources {
            for pr in &entry.pending_reap {
                out.push((name.clone(), pr.clone()));
            }
        }
        out
    }

    /// Validates an incoming acquire request BEFORE running side-effectful hooks (such as `precondition`).
    pub fn validate_acquire_request(&self, req: &AcquireRequest) -> Result<(), GovernorError> {
        if req.resource.trim().is_empty() {
            return Err(GovernorError::EmptyResourceName);
        }
        if req.owner.trim().is_empty() {
            return Err(GovernorError::EmptyOwner);
        }
        if let Some(0) = req.max_shared_readers {
            return Err(GovernorError::InvalidMaxShared(0));
        }
        validate_meta_keys(&req.meta)?;

        let max_ttl = self
            .state
            .resources
            .get(&req.resource)
            .map(|entry| entry.policy.max_ttl_secs)
            .unwrap_or(self.default_max_ttl_secs)
            .min(MAX_SUPPORTED_TTL_SECS);
        if req.ttl_secs == 0 || req.ttl_secs > max_ttl {
            return Err(GovernorError::InvalidTtl(req.ttl_secs, max_ttl));
        }

        if let Some(entry) = self.state.resources.get(&req.resource)
            && let Some(reason) = &entry.dirty_reason
        {
            return Err(GovernorError::ResourceDirty(
                req.resource.clone(),
                reason.clone(),
            ));
        }

        Ok(())
    }

    /// Marks a persisted pending PGID reap as completed and removes it from the resource.
    pub fn complete_reap(&mut self, resource: &str, lease_id: &str) {
        if let Some(entry) = self.state.resources.get_mut(resource) {
            entry.pending_reap.retain(|pr| pr.lease_id != lease_id);
        }
    }

    /// Marks the PGIDs of a pending release reap as cleanly reaped while retaining the
    /// durable `PendingReap` barrier until the release's `postcondition` hook succeeds.
    pub fn clear_pending_reap_pgids(&mut self, resource: &str, lease_id: &str) {
        if let Some(entry) = self.state.resources.get_mut(resource) {
            for pr in &mut entry.pending_reap {
                if pr.lease_id == lease_id {
                    pr.pgids.clear();
                }
            }
        }
    }

    /// Quarantines a resource as `Dirty` when tracked PGIDs refused to exit or a postcondition
    /// release was interrupted, removing the reconciled `PendingReap` entry so the sweeper does
    /// not spin on an already-quarantined resource.
    pub fn fail_reap_quarantine(&mut self, resource: &str, lease_id: &str, reason: String) {
        let now = self.clock.now();
        if let Some(entry) = self.state.resources.get_mut(resource) {
            let meta = entry
                .pending_reap
                .iter()
                .find(|pr| pr.lease_id == lease_id)
                .map(|pr| (pr.owner.clone(), pr.fence));
            entry.pending_reap.retain(|pr| pr.lease_id != lease_id);
            entry.dirty_reason = Some(reason.clone());
            self.events.push(AuditEvent {
                timestamp: now,
                resource: resource.to_string(),
                kind: AuditEventKind::Reaped,
                owner: meta.as_ref().map(|(o, _)| o.clone()),
                lease_id: Some(lease_id.to_string()),
                fence: meta.map(|(_, f)| f),
                detail: Some(format!("reap_failed_quarantined: {reason}")),
            });
        }
    }

    /// Acquires a lease immediately when eligible, returns `Busy` when `try_only` is set,
    /// or inserts the caller into the priority-FIFO queue.
    pub fn acquire_or_enqueue(
        &mut self,
        req: AcquireRequest,
    ) -> Result<AcquireOutcome, GovernorError> {
        self.validate_acquire_request(&req)?;

        let now = self.clock.now();
        let default_max_ttl = self.default_max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        let entry = self
            .state
            .resources
            .entry(req.resource.clone())
            .or_insert_with(|| PersistedResource {
                policy: ResourcePolicy {
                    max_ttl_secs: default_max_ttl,
                    ..ResourcePolicy::default()
                },
                ..PersistedResource::default()
            });

        let max_ttl = entry.policy.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        if req.ttl_secs == 0 || req.ttl_secs > max_ttl {
            return Err(GovernorError::InvalidTtl(req.ttl_secs, max_ttl));
        }

        if let Some(reason) = &entry.dirty_reason {
            return Err(GovernorError::ResourceDirty(req.resource, reason.clone()));
        }

        // Named-lane idempotency: matches same owner AND same invocation_id (None for Tier 2).
        // Two concurrent `governor run` calls carry distinct invocation_ids, so they serialize.
        if let Some(existing) = entry.active_leases.iter().find(|l| {
            same_caller(
                &l.owner,
                l.invocation_id.as_deref(),
                &req.owner,
                req.invocation_id.as_deref(),
            )
        }) {
            if existing.expires_at <= now {
                return Err(GovernorError::LeaseExpired(
                    existing.lease_id.clone(),
                    req.resource,
                ));
            }
            if existing.mode != req.mode {
                return Err(GovernorError::ConflictingMode(req.owner, req.resource));
            }
            return Ok(AcquireOutcome::Granted {
                lease: existing.clone(),
                freshly_minted: false,
            });
        }

        // Named-lane idempotency for already queued waiter.
        if let Some((idx, existing)) = entry.queue.iter().enumerate().find(|(_, w)| {
            same_caller(
                &w.owner,
                w.invocation_id.as_deref(),
                &req.owner,
                req.invocation_id.as_deref(),
            )
        }) {
            if existing.mode != req.mode {
                return Err(GovernorError::ConflictingMode(req.owner, req.resource));
            }
            return Ok(AcquireOutcome::Queued {
                position: idx,
                waiter: existing.clone(),
            });
        }

        // Determine if this request can be granted immediately without starving higher-priority waiters.
        let can_grant_now =
            can_grant_immediately(entry, req.mode, req.priority, req.max_shared_readers);
        if can_grant_now {
            let lease = mint_lease(
                entry,
                &req.resource,
                req.owner,
                req.mode,
                req.ttl_secs,
                false,
                req.command,
                req.max_shared_readers,
                req.invocation_id,
                req.meta,
                now,
            )?;
            self.events.push(AuditEvent {
                timestamp: now,
                resource: req.resource,
                kind: AuditEventKind::Granted,
                owner: Some(lease.owner.clone()),
                lease_id: Some(lease.lease_id.clone()),
                fence: Some(lease.fence),
                detail: Some(format!("mode={}", lease.mode)),
            });
            return Ok(AcquireOutcome::Granted {
                lease,
                freshly_minted: true,
            });
        }

        if req.try_only {
            return Ok(AcquireOutcome::Busy {
                queue_len: entry.queue.len(),
            });
        }

        let waiter = Waiter {
            resource: req.resource.clone(),
            owner: req.owner.clone(),
            mode: req.mode,
            priority: req.priority,
            ttl_secs: req.ttl_secs,
            enqueued_at: now,
            command: req.command,
            max_shared_readers: req.max_shared_readers,
            invocation_id: req.invocation_id,
            transient: req.transient,
            meta: req.meta,
        };
        let pos = insert_by_priority(&mut entry.queue, waiter.clone());
        self.events.push(AuditEvent {
            timestamp: now,
            resource: req.resource,
            kind: AuditEventKind::Enqueued,
            owner: Some(req.owner),
            lease_id: None,
            fence: None,
            detail: Some(format!("mode={},position={pos}", req.mode)),
        });
        Ok(AcquireOutcome::Queued {
            position: pos,
            waiter,
        })
    }

    /// Registers a POSIX process group ID (`PGID`) against an active, unexpired lease.
    pub fn attach_pgid(
        &mut self,
        resource: &str,
        lease_id: &str,
        pgid: i32,
    ) -> Result<Lease, GovernorError> {
        self.attach_tracked_pgid(
            resource,
            lease_id,
            TrackedPgid {
                pgid,
                boot_time_secs: None,
                start_time_us: None,
            },
        )
    }

    /// Registers a boot/start-time anchored PGID against an active, unexpired lease.
    pub fn attach_tracked_pgid(
        &mut self,
        resource: &str,
        lease_id: &str,
        tracked: TrackedPgid,
    ) -> Result<Lease, GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let lease = entry
            .active_leases
            .iter_mut()
            .find(|l| l.lease_id == lease_id)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        if lease.expires_at <= now {
            return Err(GovernorError::LeaseExpired(
                lease_id.into(),
                resource.into(),
            ));
        }

        if tracked.pgid > 1 {
            if !lease.pgids.contains(&tracked.pgid) {
                lease.pgids.push(tracked.pgid);
            }
            if let Some(existing) = lease
                .tracked_pgids
                .iter_mut()
                .find(|t| t.pgid == tracked.pgid)
            {
                *existing = tracked;
            } else {
                lease.tracked_pgids.push(tracked);
            }
        }
        Ok(lease.clone())
    }

    /// Renews an active, unexpired lease's TTL.
    pub fn renew(
        &mut self,
        resource: &str,
        lease_id: &str,
        ttl_secs: u64,
    ) -> Result<Lease, GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let max_ttl = entry.policy.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        if ttl_secs == 0 || ttl_secs > max_ttl {
            return Err(GovernorError::InvalidTtl(ttl_secs, max_ttl));
        }

        let lease = entry
            .active_leases
            .iter_mut()
            .find(|l| l.lease_id == lease_id)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        if lease.expires_at <= now {
            return Err(GovernorError::LeaseExpired(
                lease_id.into(),
                resource.into(),
            ));
        }

        lease.expires_at = checked_deadline(now, ttl_secs, max_ttl)?;
        let updated = lease.clone();
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Renewed,
            owner: Some(updated.owner.clone()),
            lease_id: Some(updated.lease_id.clone()),
            fence: Some(updated.fence),
            detail: Some(format!("ttl_secs={ttl_secs}")),
        });
        Ok(updated)
    }

    /// Verifies that a fencing token matches a currently active, unexpired lease on `resource`.
    pub fn verify_fence(&mut self, resource: &str, fence: FenceToken) -> bool {
        let now = self.clock.now();
        let valid = self.state.resources.get(resource).is_some_and(|entry| {
            entry
                .active_leases
                .iter()
                .any(|l| l.fence == fence && l.expires_at > now)
        });

        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: if valid {
                AuditEventKind::Verified
            } else {
                AuditEventKind::VerifyFailed
            },
            owner: None,
            lease_id: None,
            fence: Some(fence),
            detail: None,
        });
        valid
    }

    /// Releases an active lease and promotes any newly eligible queued waiters.
    pub fn release(
        &mut self,
        resource: &str,
        lease_id: &str,
        postcondition_error: Option<String>,
    ) -> Result<Vec<Lease>, GovernorError> {
        let _removed = self.release_without_promote(resource, lease_id, postcondition_error)?;
        self.promote_resource(resource)
    }

    /// Releases an active lease without immediately promoting queued waiters.
    ///
    /// If the lease still has tracked PGIDs, a durable `PendingReap` barrier is recorded so
    /// no subsequent waiter can be promoted until the daemon verifies/reaps those PGIDs.
    pub fn release_without_promote(
        &mut self,
        resource: &str,
        lease_id: &str,
        postcondition_error: Option<String>,
    ) -> Result<Lease, GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let idx = entry
            .active_leases
            .iter()
            .position(|l| l.lease_id == lease_id)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let removed = entry.active_leases.remove(idx);
        let reap_targets = collect_tracked_pgids(&removed);
        if !reap_targets.is_empty() {
            entry.pending_reap.push(PendingReap {
                owner: removed.owner.clone(),
                lease_id: removed.lease_id.clone(),
                fence: removed.fence,
                pgids: reap_targets,
                requires_postcondition: false,
            });
        }

        if let Some(reason) = postcondition_error {
            entry.dirty_reason = Some(reason.clone());
            self.events.push(AuditEvent {
                timestamp: now,
                resource: resource.to_string(),
                kind: AuditEventKind::PostconditionFailed,
                owner: Some(removed.owner.clone()),
                lease_id: Some(removed.lease_id.clone()),
                fence: Some(removed.fence),
                detail: Some(reason),
            });
            return Ok(removed);
        }

        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Released,
            owner: Some(removed.owner.clone()),
            lease_id: Some(removed.lease_id.clone()),
            fence: Some(removed.fence),
            detail: None,
        });

        Ok(removed)
    }

    /// Removes an active lease with tracked PGIDs into a durable `PendingReap` barrier before
    /// clean release finalization, postcondition hooks, or waiter promotion.
    ///
    /// When `requires_postcondition` is true, the barrier remains persisted across reaping until
    /// the postcondition hook succeeds (or crash recovery quarantines the resource `Dirty`).
    pub fn begin_release_reap(
        &mut self,
        resource: &str,
        lease_id: &str,
        requires_postcondition: bool,
    ) -> Result<(Lease, Vec<TrackedPgid>), GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let idx = entry
            .active_leases
            .iter()
            .position(|l| l.lease_id == lease_id)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        let removed = entry.active_leases.remove(idx);
        let reap_targets = collect_tracked_pgids(&removed);
        if !reap_targets.is_empty() || requires_postcondition {
            entry.pending_reap.push(PendingReap {
                owner: removed.owner.clone(),
                lease_id: removed.lease_id.clone(),
                fence: removed.fence,
                pgids: reap_targets.clone(),
                requires_postcondition,
            });
        }
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::ReleaseRequested,
            owner: Some(removed.owner.clone()),
            lease_id: Some(removed.lease_id.clone()),
            fence: Some(removed.fence),
            detail: None,
        });
        Ok((removed, reap_targets))
    }

    /// Promotes the front waiter of `resource` ONLY if it still matches `(owner, invocation_id)`
    /// and is eligible, binding a checked `precondition` hook to the exact waiter subsequently granted.
    ///
    /// Transactional: if minting fails (for example, `FenceExhausted`), the waiter remains queued.
    pub fn promote_specific_waiter(
        &mut self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
    ) -> Result<Option<Lease>, GovernorError> {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return Ok(None);
        };
        if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
            return Ok(None);
        }
        let Some(front) = entry.queue.front() else {
            return Ok(None);
        };
        if front.owner != owner || front.invocation_id.as_deref() != invocation_id {
            return Ok(None);
        }
        if !is_waiter_promotable(entry, front) {
            return Ok(None);
        }

        let mut next_entry = entry.clone();
        let waiter = next_entry.queue.pop_front().expect("front verified");
        let mode = waiter.mode;
        let lease = mint_lease(
            &mut next_entry,
            resource,
            waiter.owner,
            waiter.mode,
            waiter.ttl_secs,
            true,
            waiter.command,
            waiter.max_shared_readers,
            waiter.invocation_id,
            waiter.meta,
            now,
        )?;
        *entry = next_entry;
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Granted,
            owner: Some(lease.owner.clone()),
            lease_id: Some(lease.lease_id.clone()),
            fence: Some(lease.fence),
            detail: Some(format!("promoted={mode}")),
        });
        Ok(Some(lease))
    }

    /// Promotes any currently eligible waiters at the head of `resource`'s queue.
    pub fn promote_resource(&mut self, resource: &str) -> Result<Vec<Lease>, GovernorError> {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return Ok(Vec::new());
        };
        promote_waiters(entry, resource, now, &mut self.events)
    }

    /// Removes a queued waiter by `(resource, owner)` and promotes any waiters unblocked by its removal.
    pub fn cancel_waiter(
        &mut self,
        resource: &str,
        owner: &str,
    ) -> Result<(Waiter, Vec<Lease>), GovernorError> {
        let removed = self.cancel_waiter_without_promote(resource, owner, None)?;
        let promoted = self.promote_resource(resource)?;
        Ok((removed, promoted))
    }

    /// Removes a queued waiter matching `(resource, owner, invocation_id)` without promoting yet.
    pub fn cancel_waiter_without_promote(
        &mut self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
    ) -> Result<Waiter, GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), resource.into()))?;

        let idx = entry
            .queue
            .iter()
            .position(|w| match invocation_id {
                Some(inv) => w.owner == owner && w.invocation_id.as_deref() == Some(inv),
                None => w.owner == owner,
            })
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), resource.into()))?;

        let removed = entry.queue.remove(idx).expect("index verified above");
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Cancelled,
            owner: Some(removed.owner.clone()),
            lease_id: None,
            fence: None,
            detail: Some("scope=waiter".to_string()),
        });
        Ok(removed)
    }

    /// Removes all transient blocking waiters across all resources (used during graceful daemon shutdown
    /// so departed blocking clients are never granted leases after restart).
    pub fn remove_transient_waiters(&mut self) -> Vec<Waiter> {
        let now = self.clock.now();
        let mut removed = Vec::new();
        for (resource, entry) in &mut self.state.resources {
            let mut kept = VecDeque::with_capacity(entry.queue.len());
            for w in entry.queue.drain(..) {
                if w.transient {
                    self.events.push(AuditEvent {
                        timestamp: now,
                        resource: resource.clone(),
                        kind: AuditEventKind::Cancelled,
                        owner: Some(w.owner.clone()),
                        lease_id: None,
                        fence: None,
                        detail: Some("scope=transient_shutdown".to_string()),
                    });
                    removed.push(w);
                } else {
                    kept.push_back(w);
                }
            }
            entry.queue = kept;
        }
        removed
    }

    /// Cancels an active lease by `lease_id` or `owner`, returning the removed lease and newly promoted leases.
    pub fn cancel_lease(
        &mut self,
        resource: &str,
        lease_id: Option<&str>,
        owner: Option<&str>,
        reason: Option<String>,
    ) -> Result<(Lease, Vec<Lease>), GovernorError> {
        let removed = self.cancel_lease_without_promote(resource, lease_id, owner, reason)?;
        let promoted = self.promote_resource(resource)?;
        Ok((removed, promoted))
    }

    /// Cancels an active lease without immediately promoting queued waiters.
    ///
    /// If the removed lease had tracked PGIDs, a `PendingReap` record is persisted on the resource
    /// so no waiter can be promoted until the daemon confirms reaping succeeded.
    pub fn cancel_lease_without_promote(
        &mut self,
        resource: &str,
        lease_id: Option<&str>,
        owner: Option<&str>,
        reason: Option<String>,
    ) -> Result<Lease, GovernorError> {
        let now = self.clock.now();
        let label = lease_id.or(owner).unwrap_or("<unspecified>").to_string();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::LeaseNotFound(label.clone(), resource.into()))?;

        let idx = entry
            .active_leases
            .iter()
            .position(|l| match (lease_id, owner) {
                (Some(lid), Some(own)) => l.lease_id == lid && l.owner == own,
                (Some(lid), None) => l.lease_id == lid,
                (None, Some(own)) => l.owner == own,
                (None, None) => false,
            })
            .ok_or_else(|| GovernorError::LeaseNotFound(label, resource.into()))?;

        let removed = entry.active_leases.remove(idx);

        let reap_targets = collect_tracked_pgids(&removed);
        if !reap_targets.is_empty() {
            entry.pending_reap.push(PendingReap {
                owner: removed.owner.clone(),
                lease_id: removed.lease_id.clone(),
                fence: removed.fence,
                pgids: reap_targets,
                requires_postcondition: false,
            });
        }

        if removed.mode == LeaseMode::Exclusive && entry.policy.quarantine_on_expire {
            entry.dirty_reason = Some(
                reason
                    .clone()
                    .unwrap_or_else(|| "exclusive lease cancelled without clean release".into()),
            );
        }

        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Cancelled,
            owner: Some(removed.owner.clone()),
            lease_id: Some(removed.lease_id.clone()),
            fence: Some(removed.fence),
            detail: reason.or_else(|| Some("scope=lease".to_string())),
        });

        Ok(removed)
    }

    /// Marks a resource `Dirty` (for example, when a `precondition` hook fails) and records an audit event.
    pub fn mark_dirty(
        &mut self,
        resource: &str,
        reason: String,
        kind: AuditEventKind,
        owner: Option<String>,
        lease_id: Option<String>,
        fence: Option<FenceToken>,
    ) {
        let now = self.clock.now();
        let default_max_ttl = self.default_max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        let entry = self
            .state
            .resources
            .entry(resource.to_string())
            .or_insert_with(|| PersistedResource {
                policy: ResourcePolicy {
                    max_ttl_secs: default_max_ttl,
                    ..ResourcePolicy::default()
                },
                ..PersistedResource::default()
            });
        entry.dirty_reason = Some(reason.clone());
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind,
            owner,
            lease_id,
            fence,
            detail: Some(reason),
        });
    }

    /// Records an external daemon audit event (such as `Reaped`, `ReleaseRequested`, or `HookFailed`).
    pub fn record_event(
        &mut self,
        resource: &str,
        kind: AuditEventKind,
        owner: Option<String>,
        lease_id: Option<String>,
        fence: Option<FenceToken>,
        detail: Option<String>,
    ) {
        self.events.push(AuditEvent {
            timestamp: self.clock.now(),
            resource: resource.to_string(),
            kind,
            owner,
            lease_id,
            fence,
            detail,
        });
    }

    /// Sweeps expired leases on a single resource without promoting waiters yet.
    ///
    /// Persists `PendingReap` records for any expired leases with tracked PGIDs so no new caller
    /// can acquire or be promoted until reaping completes.
    pub fn expire_resource_without_promote(&mut self, resource: &str) -> Vec<Lease> {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return Vec::new();
        };

        let mut still_active = Vec::with_capacity(entry.active_leases.len());
        let mut expired_here = Vec::new();

        for lease in entry.active_leases.drain(..) {
            if lease.expires_at <= now {
                expired_here.push(lease);
            } else {
                still_active.push(lease);
            }
        }
        entry.active_leases = still_active;

        if !expired_here.is_empty() {
            let mut expired_exclusive = false;
            for lease in &expired_here {
                if lease.mode == LeaseMode::Exclusive {
                    expired_exclusive = true;
                }
                let reap_targets = collect_tracked_pgids(lease);
                if !reap_targets.is_empty() {
                    entry.pending_reap.push(PendingReap {
                        owner: lease.owner.clone(),
                        lease_id: lease.lease_id.clone(),
                        fence: lease.fence,
                        pgids: reap_targets,
                        requires_postcondition: false,
                    });
                }
                self.events.push(AuditEvent {
                    timestamp: now,
                    resource: resource.to_string(),
                    kind: AuditEventKind::Expired,
                    owner: Some(lease.owner.clone()),
                    lease_id: Some(lease.lease_id.clone()),
                    fence: Some(lease.fence),
                    detail: None,
                });
            }
            if expired_exclusive && entry.policy.quarantine_on_expire {
                entry.dirty_reason =
                    Some("exclusive lease expired without passing postcondition".to_string());
            }
        }

        expired_here
    }

    /// Sweeps all expired leases across all resources, returning `(expired_leases, newly_promoted)`.
    pub fn expire_stale(&mut self) -> (Vec<Lease>, Vec<Lease>) {
        let expired_resources = self.resources_with_expired_leases();
        let mut expired_all = Vec::new();
        let mut promoted_all = Vec::new();

        for resource in expired_resources {
            let expired = self.expire_resource_without_promote(&resource);
            if !expired.is_empty() {
                expired_all.extend(expired);
                if let Ok(promoted) = self.promote_resource(&resource) {
                    promoted_all.extend(promoted);
                }
            }
        }

        (expired_all, promoted_all)
    }

    /// Moves a queued waiter to the front of the queue (coordinator policy override).
    pub fn bump(&mut self, resource: &str, owner: &str) -> Result<(), GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), resource.into()))?;

        let idx = entry
            .queue
            .iter()
            .position(|w| w.owner == owner)
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), resource.into()))?;

        let mut waiter = entry.queue.remove(idx).expect("index verified above");
        if let Some(front) = entry.queue.front() {
            waiter.priority = waiter.priority.max(front.priority);
        }
        entry.queue.push_front(waiter);
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Reordered,
            owner: Some(owner.to_string()),
            lease_id: None,
            fence: None,
            detail: Some("action=bump".to_string()),
        });
        Ok(())
    }

    /// Reorders queued waiters to match the provided owner sequence (unlisted waiters stay behind in FIFO order).
    pub fn reorder(
        &mut self,
        resource: &str,
        ordered_owners: &[String],
    ) -> Result<(), GovernorError> {
        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get_mut(resource)
            .ok_or_else(|| GovernorError::WaiterNotFound(String::new(), resource.into()))?;

        let mut remaining: Vec<Waiter> = entry.queue.drain(..).collect();
        let mut next_queue = VecDeque::with_capacity(remaining.len());

        for owner in ordered_owners {
            if let Some(pos) = remaining.iter().position(|w| &w.owner == owner) {
                next_queue.push_back(remaining.remove(pos));
            }
        }
        for leftover in remaining {
            next_queue.push_back(leftover);
        }
        entry.queue = next_queue;

        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Reordered,
            owner: None,
            lease_id: None,
            fence: None,
            detail: Some(format!("order={}", ordered_owners.join(","))),
        });
        Ok(())
    }

    /// Clears a resource's `Dirty` quarantine state (and any failed reap quarantine) and promotes eligible waiters.
    pub fn clear_dirty(&mut self, resource: &str) -> Vec<Lease> {
        self.clear_dirty_without_promote(resource);
        self.promote_resource(resource).unwrap_or_default()
    }

    /// Clears `Dirty` quarantine state without promoting yet (allows daemon to run `precondition`).
    pub fn clear_dirty_without_promote(&mut self, resource: &str) {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return;
        };
        entry.dirty_reason = None;
        entry.pending_reap.clear();
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::DirtyCleared,
            owner: None,
            lease_id: None,
            fence: None,
            detail: None,
        });
    }

    /// Returns a point-in-time snapshot of a single resource, if known.
    pub fn snapshot_for(&self, resource: &str) -> Option<ResourceSnapshot> {
        let entry = self.state.resources.get(resource)?;
        Some(build_snapshot(resource, entry))
    }

    /// Returns a point-in-time snapshot of all known resources.
    pub fn snapshots(&self) -> Vec<ResourceSnapshot> {
        self.state
            .resources
            .iter()
            .map(|(name, entry)| build_snapshot(name, entry))
            .collect()
    }
}

fn same_caller(
    existing_owner: &str,
    existing_inv: Option<&str>,
    req_owner: &str,
    req_inv: Option<&str>,
) -> bool {
    existing_owner == req_owner && existing_inv == req_inv
}

pub fn collect_tracked_pgids(lease: &Lease) -> Vec<TrackedPgid> {
    if !lease.tracked_pgids.is_empty() {
        return lease.tracked_pgids.clone();
    }
    lease
        .pgids
        .iter()
        .copied()
        .filter(|&p| p > 1)
        .map(|pgid| TrackedPgid {
            pgid,
            boot_time_secs: None,
            start_time_us: None,
        })
        .collect()
}

fn checked_deadline(
    now: chrono::DateTime<chrono::Utc>,
    ttl_secs: u64,
    max_ttl: u64,
) -> Result<chrono::DateTime<chrono::Utc>, GovernorError> {
    let delta = Duration::try_seconds(ttl_secs as i64)
        .ok_or(GovernorError::InvalidTtl(ttl_secs, max_ttl))?;
    now.checked_add_signed(delta)
        .ok_or(GovernorError::InvalidTtl(ttl_secs, max_ttl))
}

fn build_snapshot(name: &str, entry: &PersistedResource) -> ResourceSnapshot {
    let status = if entry.dirty_reason.is_some() {
        ResourceStatusKind::Dirty
    } else if !entry.pending_reap.is_empty() {
        ResourceStatusKind::Reaping
    } else if entry
        .active_leases
        .iter()
        .any(|l| l.mode == LeaseMode::Exclusive)
    {
        ResourceStatusKind::HeldExclusive
    } else if !entry.active_leases.is_empty() {
        ResourceStatusKind::HeldShared
    } else {
        ResourceStatusKind::Idle
    };
    ResourceSnapshot {
        resource: name.to_string(),
        status,
        last_fence: entry.last_fence,
        dirty_reason: entry.dirty_reason.clone(),
        active_leases: entry.active_leases.clone(),
        queue: entry.queue.iter().cloned().collect(),
    }
}

/// Computes the strictest active shared-reader concurrency cap across configured policy,
/// currently active shared leases (zero-config `--max N`), and the incoming request/waiter.
fn effective_shared_limit(
    entry: &PersistedResource,
    requested_cap: Option<usize>,
) -> Option<usize> {
    let mut cap = entry.policy.max_shared_readers;
    for lease in &entry.active_leases {
        if let Some(lcap) = lease.max_shared_readers {
            cap = Some(cap.map_or(lcap, |cur| cur.min(lcap)));
        }
    }
    if let Some(rcap) = requested_cap {
        cap = Some(cap.map_or(rcap, |cur| cur.min(rcap)));
    }
    cap
}

fn can_grant_immediately(
    entry: &PersistedResource,
    mode: LeaseMode,
    priority: i32,
    max_shared_readers: Option<usize>,
) -> bool {
    if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
        return false;
    }
    match mode {
        LeaseMode::Exclusive => {
            entry.active_leases.is_empty()
                && entry
                    .queue
                    .front()
                    .is_none_or(|front| priority > front.priority)
        }
        LeaseMode::Shared => {
            let has_exclusive_holder = entry
                .active_leases
                .iter()
                .any(|l| l.mode == LeaseMode::Exclusive);
            if has_exclusive_holder {
                return false;
            }
            if let Some(limit) = effective_shared_limit(entry, max_shared_readers)
                && entry.active_leases.len() >= limit
            {
                return false;
            }
            // Prevent starvation of queued writers AND higher/equal-priority blocked shared waiters
            // (for example, a queued shared reader requesting a stricter `--max` cap).
            let blocked_by_queued = entry.queue.iter().any(|w| match w.mode {
                LeaseMode::Exclusive => w.priority >= priority,
                LeaseMode::Shared => w.priority >= priority,
            });
            !blocked_by_queued
        }
    }
}

fn is_waiter_promotable(entry: &PersistedResource, front: &Waiter) -> bool {
    if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
        return false;
    }
    match front.mode {
        LeaseMode::Exclusive => entry.active_leases.is_empty(),
        LeaseMode::Shared => {
            let has_exclusive = entry
                .active_leases
                .iter()
                .any(|l| l.mode == LeaseMode::Exclusive);
            if has_exclusive {
                return false;
            }
            if let Some(limit) = effective_shared_limit(entry, front.max_shared_readers)
                && entry.active_leases.len() >= limit
            {
                return false;
            }
            true
        }
    }
}

fn insert_by_priority(queue: &mut VecDeque<Waiter>, waiter: Waiter) -> usize {
    let idx = queue
        .iter()
        .position(|existing| waiter.priority > existing.priority)
        .unwrap_or(queue.len());
    queue.insert(idx, waiter);
    idx
}

#[allow(clippy::too_many_arguments)]
fn mint_lease(
    entry: &mut PersistedResource,
    resource: &str,
    owner: String,
    mode: LeaseMode,
    ttl_secs: u64,
    clamp_ttl_to_policy: bool,
    command: Option<String>,
    max_shared_readers: Option<usize>,
    invocation_id: Option<String>,
    meta: BTreeMap<String, String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Lease, GovernorError> {
    let next_fence = entry
        .last_fence
        .0
        .checked_add(1)
        .ok_or_else(|| GovernorError::FenceExhausted(resource.to_string()))?;
    let max_ttl = entry.policy.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
    if max_ttl == 0 || ttl_secs == 0 {
        return Err(GovernorError::InvalidTtl(ttl_secs, max_ttl));
    }
    let effective_ttl = if clamp_ttl_to_policy {
        ttl_secs.min(max_ttl)
    } else if ttl_secs > max_ttl {
        return Err(GovernorError::InvalidTtl(ttl_secs, max_ttl));
    } else {
        ttl_secs
    };
    let expires_at = checked_deadline(now, effective_ttl, max_ttl)?;
    entry.last_fence = FenceToken(next_fence);
    let fence = entry.last_fence;
    let lease = Lease {
        lease_id: format!("{resource}-f{}", fence.0),
        resource: resource.to_string(),
        owner,
        mode,
        fence,
        granted_at: now,
        expires_at,
        pgids: Vec::new(),
        tracked_pgids: Vec::new(),
        command,
        max_shared_readers,
        invocation_id,
        meta,
    };
    entry.active_leases.push(lease.clone());
    Ok(lease)
}

fn promote_waiters(
    entry: &mut PersistedResource,
    resource: &str,
    now: chrono::DateTime<chrono::Utc>,
    events: &mut Vec<AuditEvent>,
) -> Result<Vec<Lease>, GovernorError> {
    if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
        return Ok(Vec::new());
    }

    // Clone into a staging copy so a mid-batch failure (e.g. FenceExhausted) leaves
    // the queue, active leases, fence counter, and audit buffer completely untouched.
    let mut next_entry = entry.clone();
    let mut next_events = Vec::new();
    let mut promoted = Vec::new();

    while let Some(front) = next_entry.queue.front() {
        if !is_waiter_promotable(&next_entry, front) {
            break;
        }
        let waiter = next_entry.queue.pop_front().expect("front verified");
        let mode = waiter.mode;
        let lease = mint_lease(
            &mut next_entry,
            resource,
            waiter.owner,
            waiter.mode,
            waiter.ttl_secs,
            true,
            waiter.command,
            waiter.max_shared_readers,
            waiter.invocation_id,
            waiter.meta,
            now,
        )?;
        next_events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Granted,
            owner: Some(lease.owner.clone()),
            lease_id: Some(lease.lease_id.clone()),
            fence: Some(lease.fence),
            detail: Some(format!("promoted={mode}")),
        });
        promoted.push(lease);
        if mode == LeaseMode::Exclusive {
            break;
        }
    }

    *entry = next_entry;
    events.extend(next_events);
    Ok(promoted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use governor_core::FakeClock;

    fn req(resource: &str, owner: &str, mode: LeaseMode) -> AcquireRequest {
        AcquireRequest {
            resource: resource.to_string(),
            owner: owner.to_string(),
            mode,
            priority: 0,
            ttl_secs: 300,
            max_shared_readers: None,
            command: None,
            invocation_id: None,
            try_only: false,
            transient: false,
            meta: BTreeMap::new(),
        }
    }

    fn clock() -> FakeClock {
        FakeClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap())
    }

    #[test]
    fn exclusive_mutual_exclusion_and_monotonic_fencing() {
        let mut engine = Engine::new(clock());

        let (first, fresh) = match engine
            .acquire_or_enqueue(req("build-tree", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted {
                lease,
                freshly_minted,
            } => (lease, freshly_minted),
            other => panic!("expected grant, got {other:?}"),
        };
        assert!(fresh);
        assert_eq!(first.fence, FenceToken(1));
        assert!(engine.verify_fence("build-tree", FenceToken(1)));

        let queued = engine
            .acquire_or_enqueue(req("build-tree", "lane-b", LeaseMode::Exclusive))
            .unwrap();
        assert!(matches!(queued, AcquireOutcome::Queued { position: 0, .. }));

        let promoted = engine.release("build-tree", &first.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "lane-b");
        assert_eq!(promoted[0].fence, FenceToken(2));
        assert!(!engine.verify_fence("build-tree", FenceToken(1)));
        assert!(engine.verify_fence("build-tree", FenceToken(2)));
    }

    #[test]
    fn shared_readers_run_concurrently_without_starving_exclusive_or_higher_priority_readers() {
        let mut engine = Engine::new(clock());

        let r1 = match engine
            .acquire_or_enqueue(req("db", "reader-1", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let r2 = match engine
            .acquire_or_enqueue(req("db", "reader-2", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected concurrent shared grant, got {other:?}"),
        };
        assert_eq!(r1.fence, FenceToken(1));
        assert_eq!(r2.fence, FenceToken(2));

        // High-priority shared reader with --max 1 must queue while 2 readers are active.
        let mut strict_hi = req("db", "reader-strict", LeaseMode::Shared);
        strict_hi.priority = 10;
        strict_hi.max_shared_readers = Some(1);
        assert!(matches!(
            engine.acquire_or_enqueue(strict_hi).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        // Lower-priority --max 4 reader MUST NOT bypass queued higher-priority reader!
        let mut loose_lo = req("db", "reader-loose", LeaseMode::Shared);
        loose_lo.max_shared_readers = Some(4);
        assert!(matches!(
            engine.acquire_or_enqueue(loose_lo).unwrap(),
            AcquireOutcome::Queued { position: 1, .. }
        ));

        // Exclusive writer queues behind high-priority reader.
        let w1 = engine
            .acquire_or_enqueue(req("db", "writer-1", LeaseMode::Exclusive))
            .unwrap();
        assert!(matches!(w1, AcquireOutcome::Queued { position: 2, .. }));

        assert!(engine.release("db", &r1.lease_id, None).unwrap().is_empty());
        let promoted = engine.release("db", &r2.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "reader-strict");
    }

    #[test]
    fn concurrent_run_invocations_with_same_owner_serialize_and_try_only_does_not_enqueue() {
        let mut engine = Engine::new(clock());

        let mut run1 = req("display", "lane:wsm", LeaseMode::Exclusive);
        run1.invocation_id = Some("inv-1".into());
        let l1 = match engine.acquire_or_enqueue(run1).unwrap() {
            AcquireOutcome::Granted {
                lease,
                freshly_minted: true,
            } => lease,
            other => panic!("expected fresh grant, got {other:?}"),
        };

        // Second `run` with same owner but distinct invocation_id must queue, NOT share lease!
        let mut run2 = req("display", "lane:wsm", LeaseMode::Exclusive);
        run2.invocation_id = Some("inv-2".into());
        assert!(matches!(
            engine.acquire_or_enqueue(run2).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        // `try_only` (`--no-wait`) returns Busy without enqueueing a ghost waiter!
        let mut run3 = req("display", "lane:wsm", LeaseMode::Exclusive);
        run3.invocation_id = Some("inv-3".into());
        run3.try_only = true;
        assert_eq!(
            engine.acquire_or_enqueue(run3).unwrap(),
            AcquireOutcome::Busy { queue_len: 1 }
        );
        assert_eq!(engine.queue_for("display").len(), 1);

        let promoted = engine.release("display", &l1.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].invocation_id.as_deref(), Some("inv-2"));
    }

    #[test]
    fn expired_lease_cannot_be_renewed_or_idempotently_resurrected() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());

        let lease = match engine
            .acquire_or_enqueue(req("slot", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        clk.advance(Duration::seconds(301));

        // Renewal must reject expired lease even before sweeper runs!
        assert!(matches!(
            engine.renew("slot", &lease.lease_id, 300).unwrap_err(),
            GovernorError::LeaseExpired(_, _)
        ));
        // Idempotent re-acquire must also reject expired lease!
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("slot", "lane-1", LeaseMode::Exclusive))
                .unwrap_err(),
            GovernorError::LeaseExpired(_, _)
        ));
        // PGID attachment must also reject expired lease!
        assert!(matches!(
            engine
                .attach_pgid("slot", &lease.lease_id, 9999)
                .unwrap_err(),
            GovernorError::LeaseExpired(_, _)
        ));
    }

    #[test]
    fn pending_reap_blocks_promotion_until_reap_completed() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());

        let l1 = match engine
            .acquire_or_enqueue(req("slot", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        engine.attach_pgid("slot", &l1.lease_id, 4242).unwrap();
        engine
            .acquire_or_enqueue(req("slot", "lane-2", LeaseMode::Exclusive))
            .unwrap();

        clk.advance(Duration::seconds(301));
        let expired = engine.expire_resource_without_promote("slot");
        assert_eq!(expired.len(), 1);
        assert_eq!(
            engine.snapshot_for("slot").unwrap().status,
            ResourceStatusKind::Reaping
        );
        // Promotion MUST be blocked while pending_reap is present!
        assert!(engine.promote_resource("slot").unwrap().is_empty());

        // Completing reap unblocks promotion of lane-2.
        engine.complete_reap("slot", &l1.lease_id);
        let promoted = engine.promote_resource("slot").unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "lane-2");
    }

    #[test]
    fn apply_config_recomputes_policies_for_implicit_and_removed_resources() {
        let mut engine = Engine::new(clock());
        let cfg1 = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            max_ttl = "60m"
            [resources.old-slot]
            max_ttl = "120m"
            quarantine_on_expire = true
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg1);
        engine
            .acquire_or_enqueue(req("implicit", "w1", LeaseMode::Exclusive))
            .unwrap();

        // Reload config with lower global max_ttl and old-slot removed.
        let cfg2 = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            max_ttl = "10m"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg2);

        assert_eq!(
            engine.state().resources["implicit"].policy.max_ttl_secs,
            600
        );
        assert_eq!(
            engine.state().resources["old-slot"].policy.max_ttl_secs,
            600
        );
        assert!(
            !engine.state().resources["old-slot"]
                .policy
                .quarantine_on_expire
        );
    }

    #[test]
    fn zero_config_max_counting_semaphore_bounds_shared_pool() {
        let mut engine = Engine::new(clock());

        let mut r1_req = req("cpu-heavy", "w1", LeaseMode::Shared);
        r1_req.max_shared_readers = Some(2);
        r1_req.command = Some("cargo".to_string());
        let l1 = match engine.acquire_or_enqueue(r1_req).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.command.as_deref(), Some("cargo"));

        let mut r2_req = req("cpu-heavy", "w2", LeaseMode::Shared);
        r2_req.max_shared_readers = Some(2);
        let l2 = match engine.acquire_or_enqueue(r2_req).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Re-acquiring w1 idempotently reports freshly_minted = false even though fence 2 exists!
        let mut r1_again = req("cpu-heavy", "w1", LeaseMode::Shared);
        r1_again.max_shared_readers = Some(2);
        match engine.acquire_or_enqueue(r1_again).unwrap() {
            AcquireOutcome::Granted {
                lease,
                freshly_minted,
            } => {
                assert_eq!(lease.fence, FenceToken(1));
                assert!(!freshly_minted);
            }
            other => panic!("expected idempotent grant, got {other:?}"),
        }

        let mut r3_req = req("cpu-heavy", "w3", LeaseMode::Shared);
        r3_req.max_shared_readers = Some(2);
        assert!(matches!(
            engine.acquire_or_enqueue(r3_req).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        let promoted = engine.release("cpu-heavy", &l1.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "w3");
        let _ = engine.release("cpu-heavy", &l2.lease_id, None).unwrap();
    }

    #[test]
    fn checked_ttl_and_fence_exhaustion_do_not_panic() {
        let mut engine = Engine::new(clock());
        let mut huge = req("slot", "lane-1", LeaseMode::Exclusive);
        huge.ttl_secs = u64::MAX;
        assert!(matches!(
            engine.acquire_or_enqueue(huge).unwrap_err(),
            GovernorError::InvalidTtl(_, _)
        ));

        // Simulate exhausted fence counter.
        engine
            .state
            .resources
            .entry("slot".into())
            .or_default()
            .last_fence = FenceToken(u64::MAX);
        assert_eq!(
            engine
                .acquire_or_enqueue(req("slot", "lane-1", LeaseMode::Exclusive))
                .unwrap_err(),
            GovernorError::FenceExhausted("slot".into())
        );
    }

    #[test]
    fn remove_transient_waiters_preserves_async_enqueued_waiters() {
        let mut engine = Engine::new(clock());
        let _ = engine
            .acquire_or_enqueue(req("slot", "holder", LeaseMode::Exclusive))
            .unwrap();

        let mut blocking = req("slot", "blocking-waiter", LeaseMode::Exclusive);
        blocking.transient = true;
        engine.acquire_or_enqueue(blocking).unwrap();

        let async_waiter = req("slot", "async-waiter", LeaseMode::Exclusive);
        engine.acquire_or_enqueue(async_waiter).unwrap();

        let removed = engine.remove_transient_waiters();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].owner, "blocking-waiter");
        assert_eq!(engine.queue_for("slot").len(), 1);
        assert_eq!(engine.queue_for("slot")[0].owner, "async-waiter");
    }

    #[test]
    fn failed_postcondition_and_exclusive_expiry_quarantine_dirty() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        engine.set_policy(
            "checkout",
            ResourcePolicy {
                quarantine_on_expire: true,
                ..ResourcePolicy::default()
            },
        );

        let l1 = match engine
            .acquire_or_enqueue(req("checkout", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        engine
            .acquire_or_enqueue(req("checkout", "lane-b", LeaseMode::Exclusive))
            .unwrap();

        let promoted = engine
            .release("checkout", &l1.lease_id, Some("dirty".into()))
            .unwrap();
        assert!(promoted.is_empty());
        assert_eq!(
            engine.snapshot_for("checkout").unwrap().status,
            ResourceStatusKind::Dirty
        );

        let p2 = engine.clear_dirty("checkout");
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].owner, "lane-b");

        // Now expire lane-b -> must quarantine Dirty.
        clk.advance(Duration::seconds(301));
        let (expired, promoted_after_exp) = engine.expire_stale();
        assert_eq!(expired.len(), 1);
        assert!(promoted_after_exp.is_empty());
        assert_eq!(
            engine.snapshot_for("checkout").unwrap().status,
            ResourceStatusKind::Dirty
        );
    }

    #[test]
    fn coordinator_bump_and_reorder() {
        let mut engine = Engine::new(clock());
        let holder = match engine
            .acquire_or_enqueue(req("slot", "holder", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        for owner in ["lane-1", "lane-2", "lane-3"] {
            engine
                .acquire_or_enqueue(req("slot", owner, LeaseMode::Exclusive))
                .unwrap();
        }

        engine.bump("slot", "lane-3").unwrap();
        let owners: Vec<String> = engine
            .queue_for("slot")
            .into_iter()
            .map(|w| w.owner)
            .collect();
        assert_eq!(owners, vec!["lane-3", "lane-1", "lane-2"]);

        engine
            .reorder("slot", &["lane-2".to_string(), "lane-3".to_string()])
            .unwrap();
        let promoted = engine.release("slot", &holder.lease_id, None).unwrap();
        assert_eq!(promoted[0].owner, "lane-2");
    }

    #[test]
    fn queued_waiter_ttl_is_clamped_after_max_ttl_lowered_and_fence_exhaustion_is_transactional() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());

        let l1 = match engine
            .acquire_or_enqueue(req("slot", "holder", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let mut long_waiter = req("slot", "waiter", LeaseMode::Exclusive);
        long_waiter.ttl_secs = 600;
        engine.acquire_or_enqueue(long_waiter).unwrap();

        // Lower max_ttl to 60s before promotion.
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [resources.slot]
            max_ttl = "60s"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        let promoted = engine.release("slot", &l1.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(
            (promoted[0].expires_at - promoted[0].granted_at).num_seconds(),
            60
        );

        // Verify fence exhaustion during promotion keeps queued waiter intact.
        let mut state = engine.state().clone();
        state.resources.get_mut("slot").unwrap().last_fence = FenceToken(u64::MAX);
        let mut exhausted = Engine::from_state(clk, state);
        exhausted
            .acquire_or_enqueue(AcquireRequest {
                ttl_secs: 30,
                ..req("slot", "queued-next", LeaseMode::Exclusive)
            })
            .unwrap();
        exhausted
            .release_without_promote("slot", &promoted[0].lease_id, None)
            .unwrap();
        assert!(matches!(
            exhausted.promote_resource("slot").unwrap_err(),
            GovernorError::FenceExhausted(_)
        ));
        assert_eq!(exhausted.queue_for("slot").len(), 1);
        assert_eq!(exhausted.queue_for("slot")[0].owner, "queued-next");
    }

    #[test]
    fn release_with_tracked_pgids_creates_pending_reap_barrier() {
        let mut engine = Engine::new(clock());
        let l1 = match engine
            .acquire_or_enqueue(req("slot", "holder", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        engine.attach_pgid("slot", &l1.lease_id, 4242).unwrap();
        engine
            .acquire_or_enqueue(req("slot", "next", LeaseMode::Exclusive))
            .unwrap();

        // Direct release must NOT promote while tracked PGIDs remain unreaped!
        let promoted = engine.release("slot", &l1.lease_id, None).unwrap();
        assert!(promoted.is_empty());
        assert_eq!(
            engine.snapshot_for("slot").unwrap().status,
            ResourceStatusKind::Reaping
        );

        engine.complete_reap("slot", &l1.lease_id);
        let promoted_after = engine.promote_resource("slot").unwrap();
        assert_eq!(promoted_after.len(), 1);
        assert_eq!(promoted_after[0].owner, "next");
    }
}
