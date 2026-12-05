use chrono::Duration;
use governor_core::{
    AuditEvent, AuditEventKind, Clock, FenceToken, GovernorError, Lease, LeaseMode,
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
    events: Vec<AuditEvent>,
}

impl<C: Clock> Engine<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            state: EngineState::default(),
            events: Vec::new(),
        }
    }

    pub fn from_state(clock: C, state: EngineState) -> Self {
        Self {
            clock,
            state,
            events: Vec::new(),
        }
    }

    pub fn state(&self) -> &EngineState {
        &self.state
    }

    pub fn drain_events(&mut self) -> Vec<AuditEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn set_policy(&mut self, resource: impl Into<String>, policy: ResourcePolicy) {
        let entry = self.state.resources.entry(resource.into()).or_default();
        entry.policy = policy;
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

        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .entry(req.resource.clone())
            .or_default();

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
        let can_grant_now = can_grant_immediately(entry, req.mode, req.priority);
        if can_grant_now {
            let lease = mint_lease(
                entry,
                &req.resource,
                req.owner,
                req.mode,
                req.ttl_secs,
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
                owner: Some(removed.owner),
                lease_id: Some(removed.lease_id),
                fence: Some(removed.fence),
                detail: Some(reason),
            });
            return Ok(Vec::new());
        }

        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Released,
            owner: Some(removed.owner),
            lease_id: Some(removed.lease_id),
            fence: Some(removed.fence),
            detail: None,
        });

        let promoted = promote_waiters(entry, resource, now, &mut self.events);
        Ok(promoted)
    }

    /// Sweeps all expired leases across all resources, returning `(expired_leases, newly_promoted)`.
    pub fn expire_stale(&mut self) -> (Vec<Lease>, Vec<Lease>) {
        let now = self.clock.now();
        let mut expired_all = Vec::new();
        let mut promoted_all = Vec::new();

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
                let promoted = promote_waiters(entry, resource, now, &mut self.events);
                promoted_all.extend(promoted);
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

    /// Clears a resource's `Dirty` quarantine state and promotes eligible waiters.
    pub fn clear_dirty(&mut self, resource: &str) -> Vec<Lease> {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return Vec::new();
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
        promote_waiters(entry, resource, now, &mut self.events)
    }

    /// Returns a point-in-time snapshot of all known resources.
    pub fn snapshots(&self) -> Vec<ResourceSnapshot> {
        self.state
            .resources
            .iter()
            .map(|(name, entry)| {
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
                    resource: name.clone(),
                    status,
                    last_fence: entry.last_fence,
                    dirty_reason: entry.dirty_reason.clone(),
                    active_leases: entry.active_leases.clone(),
                    queue: entry.queue.iter().cloned().collect(),
                }
            })
            .collect()
    }
}

fn can_grant_immediately(entry: &PersistedResource, mode: LeaseMode, priority: i32) -> bool {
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
            if let Some(max_readers) = entry.policy.max_shared_readers
                && entry.active_leases.len() >= max_readers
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

fn insert_by_priority(queue: &mut VecDeque<Waiter>, waiter: Waiter) -> usize {
    let idx = queue
        .iter()
        .position(|existing| waiter.priority > existing.priority)
        .unwrap_or(queue.len());
    queue.insert(idx, waiter);
    idx
}

fn mint_lease(
    entry: &mut PersistedResource,
    resource: &str,
    owner: String,
    mode: LeaseMode,
    ttl_secs: u64,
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
        match front.mode {
            LeaseMode::Exclusive => {
                if !entry.active_leases.is_empty() {
                    break;
                }
                let waiter = entry.queue.pop_front().expect("front verified");
                let lease = mint_lease(
                    entry,
                    resource,
                    waiter.owner,
                    waiter.mode,
                    waiter.ttl_secs,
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
                    detail: Some("promoted=exclusive".to_string()),
                });
                promoted.push(lease);
                break;
            }
            LeaseMode::Shared => {
                let has_exclusive = entry
                    .active_leases
                    .iter()
                    .any(|l| l.mode == LeaseMode::Exclusive);
                if has_exclusive {
                    break;
                }
                if let Some(max_readers) = entry.policy.max_shared_readers
                    && entry.active_leases.len() >= max_readers
                {
                    break;
                }
                let waiter = entry.queue.pop_front().expect("front verified");
                let lease = mint_lease(
                    entry,
                    resource,
                    waiter.owner,
                    waiter.mode,
                    waiter.ttl_secs,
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
                    detail: Some("promoted=shared".to_string()),
                });
                promoted.push(lease);
            }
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
}
