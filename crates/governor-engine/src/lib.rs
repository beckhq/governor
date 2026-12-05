use chrono::Duration;
use governor_core::{
    AuditEvent, AuditEventKind, Clock, FenceToken, GovernorConfig, GovernorError, Lease, LeaseMode,
    ResourceSnapshot, ResourceStatusKind, Waiter,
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
    pub meta: BTreeMap<String, String>,
}

/// Result of an `acquire_or_enqueue` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AcquireOutcome {
    Granted { lease: Lease },
    Queued { position: usize, waiter: Waiter },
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
    pub policy: ResourcePolicy,
}

impl Default for PersistedResource {
    fn default() -> Self {
        Self {
            last_fence: FenceToken(0),
            dirty_reason: None,
            active_leases: Vec::new(),
            queue: VecDeque::new(),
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

    pub fn drain_events(&mut self) -> Vec<AuditEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn set_policy(&mut self, resource: impl Into<String>, policy: ResourcePolicy) {
        let entry = self.state.resources.entry(resource.into()).or_default();
        entry.policy = policy;
    }

    /// Applies resource policies from a loaded `GovernorConfig` while preserving persisted
    /// fence counters, active leases, waiter queues, and dirty states.
    pub fn apply_config(&mut self, config: &GovernorConfig) {
        self.default_max_ttl_secs = config.daemon.max_ttl_secs;
        for (name, rcfg) in &config.resources {
            let policy = ResourcePolicy {
                max_ttl_secs: rcfg.max_ttl_secs.unwrap_or(config.daemon.max_ttl_secs),
                max_shared_readers: rcfg.max_shared_readers,
                quarantine_on_expire: rcfg.effective_quarantine_on_expire(),
            };
            self.set_policy(name.clone(), policy);
        }
    }

    /// Returns whether an incoming request would be granted immediately (rather than queued or
    /// returning an existing idempotent lease/waiter). Used by the daemon to decide whether to
    /// run a `precondition` hook before granting a new `Exclusive` lease.
    pub fn would_grant_fresh(
        &self,
        resource: &str,
        owner: &str,
        mode: LeaseMode,
        priority: i32,
        max_shared_readers: Option<usize>,
    ) -> bool {
        let Some(entry) = self.state.resources.get(resource) else {
            return true;
        };
        if entry.dirty_reason.is_some() {
            return false;
        }
        if entry.active_leases.iter().any(|l| l.owner == owner) {
            return false;
        }
        if entry.queue.iter().any(|w| w.owner == owner) {
            return false;
        }
        can_grant_immediately(entry, mode, priority, max_shared_readers)
    }

    /// Previews the next fencing token that will be minted on `resource` (for precondition env vars).
    pub fn next_fence_preview(&self, resource: &str) -> FenceToken {
        let last = self
            .state
            .resources
            .get(resource)
            .map(|r| r.last_fence.0)
            .unwrap_or(0);
        FenceToken(last + 1)
    }

    /// Peeks at the waiter currently at the front of `resource`'s queue if it is eligible for promotion.
    pub fn peek_promotable_waiter(&self, resource: &str) -> Option<Waiter> {
        let entry = self.state.resources.get(resource)?;
        if entry.dirty_reason.is_some() {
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

    /// Acquires a lease immediately when eligible, or inserts the owner into the priority-FIFO queue.
    pub fn acquire_or_enqueue(
        &mut self,
        req: AcquireRequest,
    ) -> Result<AcquireOutcome, GovernorError> {
        if req.resource.trim().is_empty() {
            return Err(GovernorError::EmptyResourceName);
        }
        if req.owner.trim().is_empty() {
            return Err(GovernorError::EmptyOwner);
        }
        if let Some(0) = req.max_shared_readers {
            return Err(GovernorError::InvalidMaxShared(0));
        }

        let now = self.clock.now();
        let default_max_ttl = self.default_max_ttl_secs;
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

        if req.ttl_secs == 0 || req.ttl_secs > entry.policy.max_ttl_secs {
            return Err(GovernorError::InvalidTtl(
                req.ttl_secs,
                entry.policy.max_ttl_secs,
            ));
        }

        if let Some(reason) = &entry.dirty_reason {
            return Err(GovernorError::ResourceDirty(req.resource, reason.clone()));
        }

        // Named-lane idempotency: if the owner already holds this resource, return the existing lease.
        if let Some(existing) = entry.active_leases.iter().find(|l| l.owner == req.owner) {
            if existing.mode != req.mode {
                return Err(GovernorError::ConflictingMode(req.owner, req.resource));
            }
            return Ok(AcquireOutcome::Granted {
                lease: existing.clone(),
            });
        }

        // Named-lane idempotency: if already queued, return current queue position.
        if let Some((idx, existing)) = entry
            .queue
            .iter()
            .enumerate()
            .find(|(_, w)| w.owner == req.owner)
        {
            if existing.mode != req.mode {
                return Err(GovernorError::ConflictingMode(req.owner, req.resource));
            }
            return Ok(AcquireOutcome::Queued {
                position: idx,
                waiter: existing.clone(),
            });
        }

        // Determine if this request can be granted immediately without starving an exclusive waiter.
        let can_grant_now =
            can_grant_immediately(entry, req.mode, req.priority, req.max_shared_readers);
        if can_grant_now {
            let lease = mint_lease(
                entry,
                &req.resource,
                req.owner,
                req.mode,
                req.ttl_secs,
                req.command,
                req.max_shared_readers,
                req.meta,
                now,
            );
            self.events.push(AuditEvent {
                timestamp: now,
                resource: req.resource,
                kind: AuditEventKind::Granted,
                owner: Some(lease.owner.clone()),
                lease_id: Some(lease.lease_id.clone()),
                fence: Some(lease.fence),
                detail: Some(format!("mode={}", lease.mode)),
            });
            return Ok(AcquireOutcome::Granted { lease });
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

    /// Registers a POSIX process group ID (`PGID`) against an active lease for strict PGID-only reaping.
    pub fn attach_pgid(
        &mut self,
        resource: &str,
        lease_id: &str,
        pgid: i32,
    ) -> Result<Lease, GovernorError> {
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

        if pgid > 1 && !lease.pgids.contains(&pgid) {
            lease.pgids.push(pgid);
        }
        Ok(lease.clone())
    }

    /// Renews an active lease's TTL.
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

        if ttl_secs == 0 || ttl_secs > entry.policy.max_ttl_secs {
            return Err(GovernorError::InvalidTtl(
                ttl_secs,
                entry.policy.max_ttl_secs,
            ));
        }

        let lease = entry
            .active_leases
            .iter_mut()
            .find(|l| l.lease_id == lease_id)
            .ok_or_else(|| GovernorError::LeaseNotFound(lease_id.into(), resource.into()))?;

        lease.expires_at = now + Duration::seconds(ttl_secs as i64);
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
    ///
    /// If `postcondition_error` is `Some(reason)`, the lease is removed, the resource is marked
    /// `Dirty`, and no queued waiters are promoted until `clear_dirty` is invoked.
    pub fn release(
        &mut self,
        resource: &str,
        lease_id: &str,
        postcondition_error: Option<String>,
    ) -> Result<Vec<Lease>, GovernorError> {
        let _removed = self.release_without_promote(resource, lease_id, postcondition_error)?;
        Ok(self.promote_resource(resource))
    }

    /// Releases an active lease without immediately promoting queued waiters.
    ///
    /// Allows the daemon to run an external `precondition` hook before promoting the next
    /// `Exclusive` waiter via [`Self::promote_resource`].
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

    /// Promotes any currently eligible waiters at the head of `resource`'s queue.
    pub fn promote_resource(&mut self, resource: &str) -> Vec<Lease> {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return Vec::new();
        };
        promote_waiters(entry, resource, now, &mut self.events)
    }

    /// Removes a queued waiter by `(resource, owner)` and promotes any waiters unblocked by its removal.
    pub fn cancel_waiter(
        &mut self,
        resource: &str,
        owner: &str,
    ) -> Result<(Waiter, Vec<Lease>), GovernorError> {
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

        let promoted = promote_waiters(entry, resource, now, &mut self.events);
        Ok((removed, promoted))
    }

    /// Cancels an active lease by `lease_id` or `owner`, returning the removed lease (including
    /// tracked `pgids` for daemon reaping) and any newly promoted leases.
    ///
    /// If `quarantine_on_expire` is enabled on the resource and the cancelled lease was `Exclusive`,
    /// the resource transitions to `Dirty` instead of promoting onto an unverified state.
    pub fn cancel_lease(
        &mut self,
        resource: &str,
        lease_id: Option<&str>,
        owner: Option<&str>,
        reason: Option<String>,
    ) -> Result<(Lease, Vec<Lease>), GovernorError> {
        let removed = self.cancel_lease_without_promote(resource, lease_id, owner, reason)?;
        let promoted = self.promote_resource(resource);
        Ok((removed, promoted))
    }

    /// Cancels an active lease without immediately promoting queued waiters.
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
        let default_max_ttl = self.default_max_ttl_secs;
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

    /// Sweeps all expired leases across all resources, returning `(expired_leases, newly_promoted)`.
    pub fn expire_stale(&mut self) -> (Vec<Lease>, Vec<Lease>) {
        let expired_all = self.expire_stale_without_promote();
        let mut promoted_all = Vec::new();
        let affected_resources: Vec<String> = expired_all
            .iter()
            .map(|l| l.resource.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        for resource in affected_resources {
            promoted_all.extend(self.promote_resource(&resource));
        }
        (expired_all, promoted_all)
    }

    /// Sweeps expired leases without promoting waiters yet (allows daemon to run `precondition` hooks
    /// before promoting the next `Exclusive` waiter).
    pub fn expire_stale_without_promote(&mut self) -> Vec<Lease> {
        let now = self.clock.now();
        let mut expired_all = Vec::new();

        for (resource, entry) in &mut self.state.resources {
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
                    self.events.push(AuditEvent {
                        timestamp: now,
                        resource: resource.clone(),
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
                expired_all.extend(expired_here);
            }
        }

        expired_all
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

    /// Clears a resource's `Dirty` quarantine state and promotes eligible waiters.
    pub fn clear_dirty(&mut self, resource: &str) -> Vec<Lease> {
        self.clear_dirty_without_promote(resource);
        self.promote_resource(resource)
    }

    /// Clears `Dirty` quarantine state without promoting yet (allows daemon to run `precondition`).
    pub fn clear_dirty_without_promote(&mut self, resource: &str) {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return;
        };
        entry.dirty_reason = None;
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

fn build_snapshot(name: &str, entry: &PersistedResource) -> ResourceSnapshot {
    let status = if entry.dirty_reason.is_some() {
        ResourceStatusKind::Dirty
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
    if entry.dirty_reason.is_some() {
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
            // Prevent writer starvation: if an exclusive waiter is queued with >= priority, wait behind it.
            let blocked_by_exclusive_waiter = entry
                .queue
                .iter()
                .any(|w| w.mode == LeaseMode::Exclusive && w.priority >= priority);
            !blocked_by_exclusive_waiter
        }
    }
}

fn is_waiter_promotable(entry: &PersistedResource, front: &Waiter) -> bool {
    if entry.dirty_reason.is_some() {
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
    command: Option<String>,
    max_shared_readers: Option<usize>,
    meta: BTreeMap<String, String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Lease {
    entry.last_fence = FenceToken(entry.last_fence.0 + 1);
    let fence = entry.last_fence;
    let lease = Lease {
        lease_id: format!("{resource}-f{}", fence.0),
        resource: resource.to_string(),
        owner,
        mode,
        fence,
        granted_at: now,
        expires_at: now + Duration::seconds(ttl_secs as i64),
        pgids: Vec::new(),
        command,
        max_shared_readers,
        meta,
    };
    entry.active_leases.push(lease.clone());
    lease
}

fn promote_waiters(
    entry: &mut PersistedResource,
    resource: &str,
    now: chrono::DateTime<chrono::Utc>,
    events: &mut Vec<AuditEvent>,
) -> Vec<Lease> {
    if entry.dirty_reason.is_some() {
        return Vec::new();
    }

    let mut promoted = Vec::new();
    while let Some(front) = entry.queue.front() {
        if !is_waiter_promotable(entry, front) {
            break;
        }
        let waiter = entry.queue.pop_front().expect("front verified");
        let mode = waiter.mode;
        let lease = mint_lease(
            entry,
            resource,
            waiter.owner,
            waiter.mode,
            waiter.ttl_secs,
            waiter.command,
            waiter.max_shared_readers,
            waiter.meta,
            now,
        );
        events.push(AuditEvent {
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

    promoted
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
            meta: BTreeMap::new(),
        }
    }

    fn clock() -> FakeClock {
        FakeClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap())
    }

    #[test]
    fn exclusive_mutual_exclusion_and_monotonic_fencing() {
        let mut engine = Engine::new(clock());

        let first = match engine
            .acquire_or_enqueue(req("build-tree", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(first.fence, FenceToken(1));
        assert!(engine.verify_fence("build-tree", FenceToken(1)));

        // Second exclusive caller queues at position 0.
        let queued = engine
            .acquire_or_enqueue(req("build-tree", "lane-b", LeaseMode::Exclusive))
            .unwrap();
        assert!(matches!(queued, AcquireOutcome::Queued { position: 0, .. }));

        // Release first lease promotes lane-b with fence 2; fence 1 becomes invalid.
        let promoted = engine.release("build-tree", &first.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "lane-b");
        assert_eq!(promoted[0].fence, FenceToken(2));
        assert!(!engine.verify_fence("build-tree", FenceToken(1)));
        assert!(engine.verify_fence("build-tree", FenceToken(2)));
    }

    #[test]
    fn shared_readers_run_concurrently_without_starving_exclusive_writer() {
        let mut engine = Engine::new(clock());

        let r1 = match engine
            .acquire_or_enqueue(req("db", "reader-1", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let r2 = match engine
            .acquire_or_enqueue(req("db", "reader-2", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected concurrent shared grant, got {other:?}"),
        };
        assert_eq!(r1.fence, FenceToken(1));
        assert_eq!(r2.fence, FenceToken(2));

        // Exclusive writer queues behind active readers.
        let w1 = engine
            .acquire_or_enqueue(req("db", "writer-1", LeaseMode::Exclusive))
            .unwrap();
        assert!(matches!(w1, AcquireOutcome::Queued { position: 0, .. }));

        // New shared reader must queue behind waiting exclusive writer (no writer starvation).
        let r3 = engine
            .acquire_or_enqueue(req("db", "reader-3", LeaseMode::Shared))
            .unwrap();
        assert!(matches!(r3, AcquireOutcome::Queued { position: 1, .. }));

        // Releasing r1 does not promote writer-1 while r2 is still active.
        assert!(engine.release("db", &r1.lease_id, None).unwrap().is_empty());

        // Releasing r2 promotes writer-1 (exclusively).
        let promoted = engine.release("db", &r2.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "writer-1");
        assert_eq!(promoted[0].fence, FenceToken(3));

        // Releasing writer-1 promotes reader-3.
        let promoted2 = engine.release("db", &promoted[0].lease_id, None).unwrap();
        assert_eq!(promoted2.len(), 1);
        assert_eq!(promoted2[0].owner, "reader-3");
        assert_eq!(promoted2[0].fence, FenceToken(4));
    }

    #[test]
    fn zero_config_max_counting_semaphore_bounds_shared_pool() {
        let mut engine = Engine::new(clock());

        let mut r1_req = req("cpu-heavy", "w1", LeaseMode::Shared);
        r1_req.max_shared_readers = Some(2);
        r1_req.command = Some("cargo test".to_string());
        let l1 = match engine.acquire_or_enqueue(r1_req).unwrap() {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.command.as_deref(), Some("cargo test"));

        let mut r2_req = req("cpu-heavy", "w2", LeaseMode::Shared);
        r2_req.max_shared_readers = Some(2);
        let l2 = match engine.acquire_or_enqueue(r2_req).unwrap() {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Third worker must queue because --max 2 is saturated.
        let mut r3_req = req("cpu-heavy", "w3", LeaseMode::Shared);
        r3_req.max_shared_readers = Some(2);
        let q3 = engine.acquire_or_enqueue(r3_req).unwrap();
        assert!(matches!(q3, AcquireOutcome::Queued { position: 0, .. }));

        // Fourth worker queues behind third.
        let mut r4_req = req("cpu-heavy", "w4", LeaseMode::Shared);
        r4_req.max_shared_readers = Some(2);
        let q4 = engine.acquire_or_enqueue(r4_req).unwrap();
        assert!(matches!(q4, AcquireOutcome::Queued { position: 1, .. }));

        // Releasing l1 promotes w3 (still capped at 2 active: l2 + w3).
        let promoted = engine.release("cpu-heavy", &l1.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "w3");
        assert_eq!(
            engine
                .snapshot_for("cpu-heavy")
                .unwrap()
                .active_leases
                .len(),
            2
        );
        assert_eq!(engine.queue_for("cpu-heavy").len(), 1);

        // Releasing l2 promotes w4.
        let promoted2 = engine.release("cpu-heavy", &l2.lease_id, None).unwrap();
        assert_eq!(promoted2.len(), 1);
        assert_eq!(promoted2[0].owner, "w4");

        // Reject --max 0.
        let mut bad = req("cpu-heavy", "w5", LeaseMode::Shared);
        bad.max_shared_readers = Some(0);
        assert_eq!(
            engine.acquire_or_enqueue(bad).unwrap_err(),
            GovernorError::InvalidMaxShared(0)
        );
    }

    #[test]
    fn attach_pgid_and_cancel_lease_and_cancel_waiter() {
        let mut engine = Engine::new(clock());

        let r1 = match engine
            .acquire_or_enqueue(req("pool", "reader-1", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let attached = engine.attach_pgid("pool", &r1.lease_id, 4242).unwrap();
        assert_eq!(attached.pgids, vec![4242]);
        // Duplicate attach is idempotent.
        let attached2 = engine.attach_pgid("pool", &r1.lease_id, 4242).unwrap();
        assert_eq!(attached2.pgids, vec![4242]);

        // Exclusive waiter blocks subsequent shared reader.
        engine
            .acquire_or_enqueue(req("pool", "writer-1", LeaseMode::Exclusive))
            .unwrap();
        engine
            .acquire_or_enqueue(req("pool", "reader-2", LeaseMode::Shared))
            .unwrap();

        // Cancelling the blocking exclusive waiter immediately unblocks and promotes reader-2!
        let (cancelled_waiter, promoted) = engine.cancel_waiter("pool", "writer-1").unwrap();
        assert_eq!(cancelled_waiter.owner, "writer-1");
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "reader-2");

        // Cancel active lease by owner returns tracked PGIDs for reaping.
        let (cancelled_lease, _) = engine
            .cancel_lease("pool", None, Some("reader-1"), Some("superseded".into()))
            .unwrap();
        assert_eq!(cancelled_lease.pgids, vec![4242]);
        assert!(!engine.verify_fence("pool", cancelled_lease.fence));
    }

    #[test]
    fn cancel_exclusive_lease_quarantines_when_policy_enabled() {
        let mut engine = Engine::new(clock());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [resources.checkout.hooks]
            postcondition = "./restore.sh"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        let lease = match engine
            .acquire_or_enqueue(req("checkout", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        engine
            .acquire_or_enqueue(req("checkout", "lane-2", LeaseMode::Exclusive))
            .unwrap();

        let (removed, promoted) = engine
            .cancel_lease(
                "checkout",
                Some(&lease.lease_id),
                None,
                Some("aborted".into()),
            )
            .unwrap();
        assert_eq!(removed.lease_id, lease.lease_id);
        assert!(promoted.is_empty());
        assert_eq!(
            engine.snapshot_for("checkout").unwrap().status,
            ResourceStatusKind::Dirty
        );
    }

    #[test]
    fn ttl_expiry_and_renewal_with_deterministic_clock() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());

        let lease = match engine
            .acquire_or_enqueue(req("sim", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let _ = engine
            .acquire_or_enqueue(req("sim", "lane-2", LeaseMode::Exclusive))
            .unwrap();

        clk.advance(Duration::seconds(200));
        let renewed = engine.renew("sim", &lease.lease_id, 300).unwrap();
        assert!(renewed.expires_at > clk.now());

        clk.advance(Duration::seconds(250));
        let (expired, promoted) = engine.expire_stale();
        assert!(expired.is_empty());
        assert!(promoted.is_empty());

        clk.advance(Duration::seconds(60));
        let (expired, promoted) = engine.expire_stale();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].owner, "lane-1");
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "lane-2");
        assert_eq!(promoted[0].fence, FenceToken(2));
    }

    #[test]
    fn failed_postcondition_marks_resource_dirty_until_cleared() {
        let mut engine = Engine::new(clock());

        let lease = match engine
            .acquire_or_enqueue(req("checkout", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let _ = engine
            .acquire_or_enqueue(req("checkout", "lane-b", LeaseMode::Exclusive))
            .unwrap();

        let promoted = engine
            .release(
                "checkout",
                &lease.lease_id,
                Some("working tree not clean".to_string()),
            )
            .unwrap();
        assert!(promoted.is_empty());

        let err = engine
            .acquire_or_enqueue(req("checkout", "lane-c", LeaseMode::Exclusive))
            .unwrap_err();
        assert!(matches!(err, GovernorError::ResourceDirty(_, _)));

        let promoted_after_clear = engine.clear_dirty("checkout");
        assert_eq!(promoted_after_clear.len(), 1);
        assert_eq!(promoted_after_clear[0].owner, "lane-b");
    }

    #[test]
    fn expired_exclusive_lease_quarantines_dirty_when_policy_enabled() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        engine.set_policy(
            "checkout",
            ResourcePolicy {
                quarantine_on_expire: true,
                ..ResourcePolicy::default()
            },
        );

        let _ = engine
            .acquire_or_enqueue(req("checkout", "lane-a", LeaseMode::Exclusive))
            .unwrap();
        let _ = engine
            .acquire_or_enqueue(req("checkout", "lane-b", LeaseMode::Exclusive))
            .unwrap();

        clk.advance(Duration::seconds(301));
        let (expired, promoted) = engine.expire_stale();
        assert_eq!(expired.len(), 1);
        assert!(
            promoted.is_empty(),
            "must not promote onto unverified dirty tree"
        );
        assert_eq!(engine.snapshots()[0].status, ResourceStatusKind::Dirty);

        let promoted_after_clear = engine.clear_dirty("checkout");
        assert_eq!(promoted_after_clear.len(), 1);
        assert_eq!(promoted_after_clear[0].owner, "lane-b");
    }

    #[test]
    fn expired_shared_lease_never_quarantines_even_with_policy_enabled() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        engine.set_policy(
            "checkout",
            ResourcePolicy {
                quarantine_on_expire: true,
                ..ResourcePolicy::default()
            },
        );

        let _ = engine
            .acquire_or_enqueue(req("checkout", "reader-1", LeaseMode::Shared))
            .unwrap();
        let _ = engine
            .acquire_or_enqueue(req("checkout", "writer-1", LeaseMode::Exclusive))
            .unwrap();

        clk.advance(Duration::seconds(301));
        let (expired, promoted) = engine.expire_stale();
        assert_eq!(expired.len(), 1);
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "writer-1");
        assert_eq!(
            engine.snapshot_for("checkout").unwrap().status,
            ResourceStatusKind::HeldExclusive
        );
    }

    #[test]
    fn named_lane_idempotency_and_conflicting_mode_rejection() {
        let mut engine = Engine::new(clock());

        let l1 = match engine
            .acquire_or_enqueue(req("slot", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Re-acquiring with same owner & mode returns identical lease without advancing fence.
        let l1_again = match engine
            .acquire_or_enqueue(req("slot", "lane-a", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected idempotent grant, got {other:?}"),
        };
        assert_eq!(l1_again.lease_id, l1.lease_id);
        assert_eq!(l1_again.fence, FenceToken(1));

        // Conflicting mode for active holder is rejected.
        assert_eq!(
            engine
                .acquire_or_enqueue(req("slot", "lane-a", LeaseMode::Shared))
                .unwrap_err(),
            GovernorError::ConflictingMode("lane-a".into(), "slot".into())
        );
    }

    #[test]
    fn coordinator_bump_and_reorder() {
        let mut engine = Engine::new(clock());
        let holder = match engine
            .acquire_or_enqueue(req("slot", "holder", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        for owner in ["lane-1", "lane-2", "lane-3"] {
            engine
                .acquire_or_enqueue(req("slot", owner, LeaseMode::Exclusive))
                .unwrap();
        }

        engine.bump("slot", "lane-3").unwrap();
        let snap = engine.snapshots();
        let owners: Vec<&str> = snap[0].queue.iter().map(|w| w.owner.as_str()).collect();
        assert_eq!(owners, vec!["lane-3", "lane-1", "lane-2"]);

        engine
            .reorder("slot", &["lane-2".to_string(), "lane-3".to_string()])
            .unwrap();
        let promoted = engine.release("slot", &holder.lease_id, None).unwrap();
        assert_eq!(promoted[0].owner, "lane-2");
    }

    #[test]
    fn fence_monotonicity_survives_simulated_restart() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());

        let l1 = match engine
            .acquire_or_enqueue(req("db", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.fence, FenceToken(1));
        engine.release("db", &l1.lease_id, None).unwrap();

        let saved_state = engine.state().clone();
        let mut restarted = Engine::from_state(clk, saved_state);

        let l2 = match restarted
            .acquire_or_enqueue(req("db", "lane-2", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l2.fence, FenceToken(2));
        assert!(!restarted.verify_fence("db", FenceToken(1)));
        assert!(restarted.verify_fence("db", FenceToken(2)));
    }
}
