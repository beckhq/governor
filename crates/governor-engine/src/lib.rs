use chrono::{DateTime, Duration, Utc};
use governor_core::{
    AuditEvent, AuditEventKind, Clock, FenceToken, GovernorConfig, GovernorError, Lease, LeaseMode,
    MAX_SUPPORTED_TTL_SECS, PoolSnapshot, PoolStrategy, ResourceSnapshot, ResourceStatusKind,
    TrackedPgid, Waiter, validate_meta_keys,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

/// Request parameters for acquiring or enqueueing a resource or pool lease.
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
    /// Optional authenticated caller token ID (for audit attribution and Worker own-cancel checks).
    pub actor_token_id: Option<String>,
}

/// Result of an `acquire_or_enqueue` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AcquireOutcome {
    Granted { lease: Lease, freshly_minted: bool },
    Queued { position: usize, waiter: Waiter },
    Busy { queue_len: usize },
}

/// Origin queue of a promotable waiter on a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiterSource {
    Direct,
    Pool(String),
}

/// Next eligible waiter selected by strict `(priority DESC, enqueued_at ASC)` arbitration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotableCandidate {
    pub source: WaiterSource,
    pub waiter: Waiter,
}

/// Persisted PGID cleanup obligation for an expired or cancelled lease.
///
/// While non-empty on a resource, no new grants or waiter promotions are permitted until
/// reaping is confirmed complete (or the operator explicitly clears `Dirty`).
fn default_pending_reap_mode() -> LeaseMode {
    LeaseMode::Exclusive
}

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
    /// Originating pool (if acquired through a named pool) for `on_dirty` hook propagation.
    #[serde(default)]
    pub pool: Option<String>,
    /// Originating lease mode for `on_dirty` hook propagation.
    #[serde(default = "default_pending_reap_mode")]
    pub mode: LeaseMode,
    /// Originating caller metadata for `on_dirty` hook propagation.
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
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
    /// Explicit per-resource `quarantine_on_expire` override from `[resources.<name>]`.
    /// When `Some(false)`, prevents a containing pool's `postcondition` from silently overriding
    /// the resource's explicit opt-out.
    #[serde(default)]
    pub quarantine_on_expire_override: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    #[serde(default)]
    pub idle_warn_after_secs: Option<u64>,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_ttl_secs: 3600,
            max_shared_readers: None,
            quarantine_on_expire: false,
            quarantine_on_expire_override: None,
            description: None,
            meta: BTreeMap::new(),
            idle_warn_after_secs: None,
        }
    }
}

/// Serializable pool policy derived from `[pools.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolPolicy {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub strategy: PoolStrategy,
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u64,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(default)]
    pub quarantine_on_expire: bool,
}

fn default_max_ttl() -> u64 {
    3600
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            description: None,
            members: Vec::new(),
            strategy: PoolStrategy::Order,
            max_ttl_secs: default_max_ttl(),
            max_shared_readers: None,
            quarantine_on_expire: false,
        }
    }
}

/// Durable snapshot of a single named resource pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedPool {
    pub queue: VecDeque<Waiter>,
    #[serde(default)]
    pub rr_cursor: usize,
    #[serde(default)]
    pub last_granted_member_at: BTreeMap<String, DateTime<Utc>>,
    #[serde(default)]
    pub policy: PoolPolicy,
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
    #[serde(default)]
    pub pools: BTreeMap<String, PersistedPool>,
    #[serde(default)]
    pub counters: BTreeMap<String, u64>,
}

/// Rollback snapshot capturing all mutable engine state so failed durable persists
/// restore state, pending audit events, and default policy identically.
#[derive(Debug, Clone)]
pub struct EngineRollbackSnapshot {
    pub state: EngineState,
    pub events_len: usize,
    pub default_policy: ResourcePolicy,
}

/// Pure, deterministic RW-lock queue, TTL lease, pool arbitration, stall tracking,
/// monotonic counter, and monotonic fencing engine.
///
/// Performs zero I/O; callers persist `EngineState` and dispatch hooks/reaping externally.
pub struct Engine<C: Clock> {
    clock: C,
    state: EngineState,
    default_policy: ResourcePolicy,
    events: Vec<AuditEvent>,
}

impl<C: Clock> Engine<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            state: EngineState::default(),
            default_policy: ResourcePolicy::default(),
            events: Vec::new(),
        }
    }

    pub fn from_state(clock: C, state: EngineState) -> Self {
        Self {
            clock,
            state,
            default_policy: ResourcePolicy::default(),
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

    /// Stamps `actor_token_id` on all buffered audit events created since `from_index`.
    pub fn tag_pending_events_actor(&mut self, from_index: usize, token_id: Option<&str>) {
        let Some(tid) = token_id else {
            return;
        };
        for ev in self.events.iter_mut().skip(from_index) {
            if ev.actor_token_id.is_none() {
                ev.actor_token_id = Some(tid.to_string());
            }
        }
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

    /// Recomputes effective resource and pool policies for EVERY persisted and configured
    /// resource/pool from `config`, while preserving persisted fence counters, active leases,
    /// queues, pool cursors/LRU timestamps, counters, pending reap obligations, and dirty states.
    pub fn apply_config(&mut self, config: &GovernorConfig) {
        let global_max = config.daemon.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        self.default_policy = ResourcePolicy {
            max_ttl_secs: global_max,
            max_shared_readers: None,
            quarantine_on_expire: config.daemon.hooks.postcondition.is_some(),
            quarantine_on_expire_override: None,
            description: None,
            meta: BTreeMap::new(),
            idle_warn_after_secs: config.daemon.idle_warn_after_secs,
        };

        // Collect all known resource names: persisted + configured + declared pool members.
        let mut all_resources: std::collections::BTreeSet<String> =
            self.state.resources.keys().cloned().collect();
        all_resources.extend(config.resources.keys().cloned());
        for pool in config.pools.values() {
            all_resources.extend(pool.members.iter().cloned());
        }

        for name in all_resources {
            let explicit_quarantine = config
                .resources
                .get(&name)
                .and_then(|r| r.quarantine_on_expire);
            let policy = ResourcePolicy {
                max_ttl_secs: config
                    .effective_max_ttl_secs(&name)
                    .min(MAX_SUPPORTED_TTL_SECS),
                max_shared_readers: config.effective_max_shared_readers(&name),
                quarantine_on_expire: config.effective_quarantine_on_expire(&name),
                quarantine_on_expire_override: explicit_quarantine,
                description: config
                    .resources
                    .get(&name)
                    .and_then(|r| r.description.clone()),
                meta: config.resource_meta(&name),
                idle_warn_after_secs: config.effective_idle_warn_after_secs(&name),
            };
            self.set_policy(name, policy);
        }

        // Update configured pools while preserving queue/cursor/LRU history.
        for (pool_name, pcfg) in &config.pools {
            let entry = self.state.pools.entry(pool_name.clone()).or_default();
            entry.policy = PoolPolicy {
                description: pcfg.description.clone(),
                members: pcfg.members.clone(),
                strategy: pcfg.strategy,
                max_ttl_secs: pcfg
                    .max_ttl_secs
                    .unwrap_or(global_max)
                    .min(MAX_SUPPORTED_TTL_SECS),
                max_shared_readers: pcfg.max_shared_readers,
                quarantine_on_expire: config.pool_quarantine_on_expire(pool_name),
            };
            if !entry.policy.members.is_empty() {
                entry.rr_cursor %= entry.policy.members.len();
            } else {
                entry.rr_cursor = 0;
            }
        }

        // Handle pools removed from config: drop empty ones, clear members on any with queued waiters.
        let removed_pools: Vec<String> = self
            .state
            .pools
            .keys()
            .filter(|name| !config.pools.contains_key(*name))
            .cloned()
            .collect();
        for name in removed_pools {
            if self
                .state
                .pools
                .get(&name)
                .is_some_and(|p| p.queue.is_empty())
            {
                self.state.pools.remove(&name);
            } else if let Some(p) = self.state.pools.get_mut(&name) {
                p.policy.members.clear();
                p.rr_cursor = 0;
            }
        }
    }

    /// Returns true if `name` is an active configured pool.
    pub fn is_pool(&self, name: &str) -> bool {
        self.state
            .pools
            .get(name)
            .is_some_and(|p| !p.policy.members.is_empty())
    }

    /// Returns declared members of `pool` in declaration order.
    pub fn pool_members(&self, pool: &str) -> Vec<String> {
        self.state
            .pools
            .get(pool)
            .map(|p| p.policy.members.clone())
            .unwrap_or_default()
    }

    /// Returns all pool names containing `resource` in canonical sorted order.
    pub fn pools_for_member(&self, resource: &str) -> Vec<String> {
        self.state
            .pools
            .iter()
            .filter(|(_, p)| p.policy.members.iter().any(|m| m == resource))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns the members of `pool` ordered according to its configured `PoolStrategy`.
    pub fn pool_ordered_members(&self, pool: &str) -> Vec<String> {
        let Some(p) = self.state.pools.get(pool) else {
            return Vec::new();
        };
        let members = &p.policy.members;
        if members.is_empty() {
            return Vec::new();
        }
        match p.policy.strategy {
            PoolStrategy::Order => members.clone(),
            PoolStrategy::RoundRobin => {
                let start = p.rr_cursor % members.len();
                let mut out = Vec::with_capacity(members.len());
                out.extend_from_slice(&members[start..]);
                out.extend_from_slice(&members[..start]);
                out
            }
            PoolStrategy::LeastRecentlyUsed => {
                let mut indexed: Vec<(usize, &String)> = members.iter().enumerate().collect();
                indexed.sort_by(|(idx_a, a), (idx_b, b)| {
                    let ta = p.last_granted_member_at.get(*a);
                    let tb = p.last_granted_member_at.get(*b);
                    match (ta, tb) {
                        (None, None) => idx_a.cmp(idx_b),
                        (None, Some(_)) => Ordering::Less,
                        (Some(_), None) => Ordering::Greater,
                        (Some(a_ts), Some(b_ts)) => a_ts.cmp(b_ts).then_with(|| idx_a.cmp(idx_b)),
                    }
                });
                indexed.into_iter().map(|(_, m)| m.clone()).collect()
            }
        }
    }

    /// Returns whether an incoming request for a direct resource would mint a fresh lease immediately
    /// (rather than queueing, failing busy, or returning an idempotent existing lease/waiter).
    #[allow(clippy::too_many_arguments)]
    pub fn would_grant_fresh(
        &self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
        actor_token_id: Option<&str>,
        mode: LeaseMode,
        priority: i32,
        max_shared_readers: Option<usize>,
    ) -> bool {
        if self.is_pool(resource) {
            return false;
        }
        let Some(entry) = self.state.resources.get(resource) else {
            return !self.blocked_by_containing_pools(resource, priority);
        };
        if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
            return false;
        }
        if entry.active_leases.iter().any(|l| {
            same_caller(
                &l.owner,
                l.invocation_id.as_deref(),
                l.actor_token_id.as_deref(),
                owner,
                invocation_id,
                actor_token_id,
            )
        }) {
            return false;
        }
        if entry.queue.iter().any(|w| {
            same_caller(
                &w.owner,
                w.invocation_id.as_deref(),
                w.actor_token_id.as_deref(),
                owner,
                invocation_id,
                actor_token_id,
            )
        }) {
            return false;
        }
        if self.blocked_by_containing_pools(resource, priority) {
            return false;
        }
        can_grant_immediately(entry, mode, priority, max_shared_readers)
    }

    /// Returns ordered healthy candidate members of `pool` that can immediately mint a fresh lease
    /// for `req`. Returns `Ok(Vec::new())` if caller is already idempotently active/queued or if
    /// all healthy members are currently busy. Returns `Err(PoolAllMembersDirty)` if every member
    /// is `Dirty`.
    pub fn pool_candidate_members_for_fresh_grant(
        &self,
        req: &AcquireRequest,
    ) -> Result<Vec<String>, GovernorError> {
        self.validate_acquire_request(req)?;
        let Some(pool) = self.state.pools.get(&req.resource) else {
            return Ok(Vec::new());
        };
        if pool.policy.members.is_empty() {
            return Ok(Vec::new());
        }

        // Pool-wide idempotency: existing active lease on any member or queued waiter in pool
        // scoped by (owner, invocation_id, actor_token_id).
        for member in &pool.policy.members {
            if let Some(entry) = self.state.resources.get(member)
                && entry.active_leases.iter().any(|l| {
                    same_caller(
                        &l.owner,
                        l.invocation_id.as_deref(),
                        l.actor_token_id.as_deref(),
                        &req.owner,
                        req.invocation_id.as_deref(),
                        req.actor_token_id.as_deref(),
                    )
                })
            {
                return Ok(Vec::new());
            }
        }
        if pool.queue.iter().any(|w| {
            same_caller(
                &w.owner,
                w.invocation_id.as_deref(),
                w.actor_token_id.as_deref(),
                &req.owner,
                req.invocation_id.as_deref(),
                req.actor_token_id.as_deref(),
            )
        }) {
            return Ok(Vec::new());
        }

        let ordered = self.pool_ordered_members(&req.resource);
        let all_dirty = ordered.iter().all(|m| {
            self.state
                .resources
                .get(m)
                .is_some_and(|e| e.dirty_reason.is_some())
        });
        if all_dirty {
            return Err(GovernorError::PoolAllMembersDirty(req.resource.clone()));
        }

        // Do not let a new arrival bypass higher/equal-priority pool waiters.
        let blocked_by_pool_queue = match req.mode {
            LeaseMode::Exclusive => pool
                .queue
                .front()
                .is_some_and(|f| req.priority <= f.priority),
            LeaseMode::Shared => pool.queue.iter().any(|w| w.priority >= req.priority),
        };
        if blocked_by_pool_queue {
            return Ok(Vec::new());
        }

        let effective_max_shared =
            merge_optional_min(req.max_shared_readers, pool.policy.max_shared_readers);
        let mut candidates = Vec::new();
        for member in ordered {
            // Also ensure a fresh arrival cannot bypass queued waiters in ANY overlapping pool
            // containing `member` (writer-starvation prevention across overlapping pools).
            if self.blocked_by_containing_pools(&member, req.priority) {
                continue;
            }
            let member_ok = match self.state.resources.get(&member) {
                Some(entry) => {
                    can_grant_immediately(entry, req.mode, req.priority, effective_max_shared)
                }
                None => true,
            };
            if member_ok {
                candidates.push(member);
            }
        }
        Ok(candidates)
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

    /// Peeks at the highest-priority / earliest-enqueued promotable waiter for `resource`,
    /// arbitrating strictly by `(priority DESC, enqueued_at ASC)` across `resource`'s direct queue
    /// and every pool queue whose member list contains `resource`.
    ///
    /// Compares ALL competing queue heads BEFORE filtering by grantability so a blocked higher-priority
    /// or earlier `Exclusive` writer in one queue is NEVER starved by a newer `Shared` waiter in another.
    pub fn peek_promotable_candidate(&self, resource: &str) -> Option<PromotableCandidate> {
        let entry = self.state.resources.get(resource)?;
        if entry.dirty_reason.is_some() || !entry.pending_reap.is_empty() {
            return None;
        }

        let mut best: Option<PromotableCandidate> = None;

        if let Some(front) = entry.queue.front() {
            best = Some(PromotableCandidate {
                source: WaiterSource::Direct,
                waiter: front.clone(),
            });
        }

        for (pool_name, pool) in &self.state.pools {
            if !pool.policy.members.iter().any(|m| m == resource) {
                continue;
            }
            let Some(front) = pool.queue.front() else {
                continue;
            };
            let cand = PromotableCandidate {
                source: WaiterSource::Pool(pool_name.clone()),
                waiter: front.clone(),
            };
            if best
                .as_ref()
                .is_none_or(|cur| compare_candidates(&cand, cur) == Ordering::Less)
            {
                best = Some(cand);
            }
        }

        let winner = best?;
        if is_waiter_promotable(entry, &winner.waiter) {
            Some(winner)
        } else {
            None
        }
    }

    /// Peeks at the waiter currently eligible for promotion on `resource` (direct or via pool).
    pub fn peek_promotable_waiter(&self, resource: &str) -> Option<Waiter> {
        self.peek_promotable_candidate(resource).map(|c| c.waiter)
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

    /// Looks up an active lease by `(resource, owner, actor_token_id)`.
    pub fn find_lease_by_owner_for_actor(
        &self,
        resource: &str,
        owner: &str,
        actor_token_id: Option<&str>,
    ) -> Option<Lease> {
        self.state
            .resources
            .get(resource)?
            .active_leases
            .iter()
            .find(|l| l.owner == owner && l.actor_token_id.as_deref() == actor_token_id)
            .cloned()
    }

    /// Finds an active lease across all members of `pool` matching `lease_id` and/or `owner`.
    pub fn find_active_lease_in_pool(
        &self,
        pool: &str,
        lease_id: Option<&str>,
        owner: Option<&str>,
    ) -> Option<(String, Lease)> {
        let p = self.state.pools.get(pool)?;
        for member in &p.policy.members {
            if let Some(entry) = self.state.resources.get(member)
                && let Some(lease) = entry
                    .active_leases
                    .iter()
                    .find(|l| match (lease_id, owner) {
                        (Some(lid), Some(own)) => l.lease_id == lid && l.owner == own,
                        (Some(lid), None) => l.lease_id == lid,
                        (None, Some(own)) => l.owner == own,
                        (None, None) => false,
                    })
            {
                return Some((member.clone(), lease.clone()));
            }
        }
        None
    }

    /// Finds an active lease across all members of `pool` matching `lease_id`/`owner` AND `actor_token_id`.
    pub fn find_active_lease_in_pool_for_actor(
        &self,
        pool: &str,
        lease_id: Option<&str>,
        owner: Option<&str>,
        actor_token_id: Option<&str>,
    ) -> Option<(String, Lease)> {
        let p = self.state.pools.get(pool)?;
        for member in &p.policy.members {
            if let Some(entry) = self.state.resources.get(member)
                && let Some(lease) = entry.active_leases.iter().find(|l| {
                    l.actor_token_id.as_deref() == actor_token_id
                        && match (lease_id, owner) {
                            (Some(lid), Some(own)) => l.lease_id == lid && l.owner == own,
                            (Some(lid), None) => l.lease_id == lid,
                            (None, Some(own)) => l.owner == own,
                            (None, None) => false,
                        }
                })
            {
                return Some((member.clone(), lease.clone()));
            }
        }
        None
    }

    /// Finds a queued waiter matching `owner` on either a pool or direct resource.
    pub fn find_waiter_by_owner(&self, target: &str, owner: &str) -> Option<Waiter> {
        if let Some(pool) = self.state.pools.get(target) {
            return pool.queue.iter().find(|w| w.owner == owner).cloned();
        }
        self.state
            .resources
            .get(target)?
            .queue
            .iter()
            .find(|w| w.owner == owner)
            .cloned()
    }

    /// Finds a queued waiter matching `(owner, actor_token_id)` on either a pool or direct resource.
    pub fn find_waiter_by_owner_for_actor(
        &self,
        target: &str,
        owner: &str,
        actor_token_id: Option<&str>,
    ) -> Option<Waiter> {
        if let Some(pool) = self.state.pools.get(target) {
            return pool
                .queue
                .iter()
                .find(|w| w.owner == owner && w.actor_token_id.as_deref() == actor_token_id)
                .cloned();
        }
        self.state
            .resources
            .get(target)?
            .queue
            .iter()
            .find(|w| w.owner == owner && w.actor_token_id.as_deref() == actor_token_id)
            .cloned()
    }

    /// Returns the current waiter queue for a resource or pool.
    pub fn queue_for(&self, target: &str) -> Vec<Waiter> {
        if let Some(pool) = self.state.pools.get(target) {
            return pool.queue.iter().cloned().collect();
        }
        self.state
            .resources
            .get(target)
            .map(|entry| entry.queue.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Captures a complete rollback snapshot of engine state, pending-event watermark, and default policy.
    pub fn snapshot_state(&self) -> EngineRollbackSnapshot {
        EngineRollbackSnapshot {
            state: self.state.clone(),
            events_len: self.events.len(),
            default_policy: self.default_policy.clone(),
        }
    }

    /// Restores engine state, default policy, and pending audit buffer after a persistence failure.
    pub fn restore_state(&mut self, snapshot: EngineRollbackSnapshot) {
        self.state = snapshot.state;
        self.default_policy = snapshot.default_policy;
        self.events.truncate(snapshot.events_len);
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

    /// Returns all resource names that currently have an immediately promotable waiter (direct or pool).
    pub fn resources_with_promotable_waiters(&self) -> Vec<String> {
        self.state
            .resources
            .iter()
            .filter(|(name, _)| self.peek_promotable_candidate(name).is_some())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns all active, unexpired leases whose `last_activity_at` has exceeded `idle_warn_after_secs`
    /// and have not yet fired a stall alert for their current fence.
    pub fn stall_candidates(&self) -> Vec<(String, Lease)> {
        let now = self.clock.now();
        let mut out = Vec::new();
        for (resource, entry) in &self.state.resources {
            let Some(threshold_secs) = entry.policy.idle_warn_after_secs else {
                continue;
            };
            if threshold_secs == 0 {
                continue;
            }
            for lease in &entry.active_leases {
                if lease.stall_warned || lease.expires_at <= now {
                    continue;
                }
                let last_act = lease.last_activity_at.unwrap_or(lease.granted_at);
                if (now - last_act).num_seconds() >= threshold_secs as i64 {
                    out.push((resource.clone(), lease.clone()));
                }
            }
        }
        out
    }

    /// Resets `last_activity_at` to `now` for an active lease (e.g. when `stall_check` exits `0`).
    pub fn touch_lease_activity(&mut self, resource: &str, lease_id: &str) -> bool {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return false;
        };
        let Some(lease) = entry
            .active_leases
            .iter_mut()
            .find(|l| l.lease_id == lease_id)
        else {
            return false;
        };
        if lease.expires_at <= now {
            return false;
        }
        lease.last_activity_at = Some(now);
        true
    }

    /// Marks an active lease as `stall_warned = true` (at most once per fence) and appends a
    /// `StallDetected` audit event. Returns `true` iff this call transitioned `stall_warned`
    /// from `false` to `true`.
    pub fn mark_lease_stalled(
        &mut self,
        resource: &str,
        lease_id: &str,
        detail: Option<String>,
    ) -> bool {
        let now = self.clock.now();
        let Some(entry) = self.state.resources.get_mut(resource) else {
            return false;
        };
        let Some(lease) = entry
            .active_leases
            .iter_mut()
            .find(|l| l.lease_id == lease_id)
        else {
            return false;
        };
        if lease.stall_warned || lease.expires_at <= now {
            return false;
        }
        lease.stall_warned = true;
        let owner = lease.owner.clone();
        let lid = lease.lease_id.clone();
        let fence = lease.fence;
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::StallDetected,
            owner: Some(owner),
            lease_id: Some(lid),
            fence: Some(fence),
            detail,
            actor_token_id: None,
        });
        true
    }

    /// Atomically allocates `count` strictly monotonic IDs from named counter `name`,
    /// returning `(start, end)` inclusive.
    pub fn next_counter(&mut self, name: &str, count: u64) -> Result<(u64, u64), GovernorError> {
        if name.trim().is_empty() {
            return Err(GovernorError::EmptyCounterName);
        }
        if count == 0 {
            return Err(GovernorError::InvalidCounterCount(0));
        }
        let prev = *self.state.counters.get(name).unwrap_or(&0);
        let start = prev
            .checked_add(1)
            .ok_or_else(|| GovernorError::CounterOverflow(name.to_string()))?;
        let end = prev
            .checked_add(count)
            .ok_or_else(|| GovernorError::CounterOverflow(name.to_string()))?;
        self.state.counters.insert(name.to_string(), end);
        self.events.push(AuditEvent {
            timestamp: self.clock.now(),
            resource: name.to_string(),
            kind: AuditEventKind::CounterAllocated,
            owner: None,
            lease_id: None,
            fence: None,
            detail: Some(format!("start={start},end={end},count={count}")),
            actor_token_id: None,
        });
        Ok((start, end))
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

        if let Some(pool) = self.state.pools.get(&req.resource)
            && !pool.policy.members.is_empty()
        {
            let max_ttl = pool.policy.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
            if req.ttl_secs == 0 || req.ttl_secs > max_ttl {
                return Err(GovernorError::InvalidTtl(req.ttl_secs, max_ttl));
            }
            return Ok(());
        }

        let max_ttl = self
            .state
            .resources
            .get(&req.resource)
            .map(|entry| entry.policy.max_ttl_secs)
            .unwrap_or(self.default_policy.max_ttl_secs)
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
                actor_token_id: None,
            });
        }
    }

    /// Mints a lease for a pool `req` directly onto a pre-selected `member` (used by the daemon
    /// after verifying that member's `precondition` hook).
    pub fn acquire_on_pool_member(
        &mut self,
        req: AcquireRequest,
        member: &str,
    ) -> Result<AcquireOutcome, GovernorError> {
        self.validate_acquire_request(&req)?;
        let now = self.clock.now();
        let pool_name = req.resource.clone();

        let (member_idx, pool_len, effective_max_shared, pool_quarantine) = {
            let pool = self.state.pools.get(&pool_name).ok_or_else(|| {
                GovernorError::InvalidConfig(format!("unknown pool `{pool_name}`"))
            })?;
            let idx = pool
                .policy
                .members
                .iter()
                .position(|m| m == member)
                .ok_or_else(|| {
                    GovernorError::InvalidConfig(format!(
                        "resource `{member}` is not a member of pool `{pool_name}`"
                    ))
                })?;
            let eff_max =
                merge_optional_min(req.max_shared_readers, pool.policy.max_shared_readers);
            (
                idx,
                pool.policy.members.len(),
                eff_max,
                pool.policy.quarantine_on_expire,
            )
        };

        let blocked_by_other_pools = self.blocked_by_containing_pools(member, req.priority);
        let default_policy = self.default_policy.clone();
        let entry = self
            .state
            .resources
            .entry(member.to_string())
            .or_insert_with(|| PersistedResource {
                policy: default_policy,
                ..PersistedResource::default()
            });

        if blocked_by_other_pools
            || !can_grant_immediately(entry, req.mode, req.priority, effective_max_shared)
        {
            return self.acquire_or_enqueue(req);
        }

        let effective_quarantine = entry
            .policy
            .quarantine_on_expire_override
            .unwrap_or(entry.policy.quarantine_on_expire || pool_quarantine);
        let lease = mint_lease(
            entry,
            member,
            Some(pool_name.clone()),
            req.owner,
            req.mode,
            req.ttl_secs,
            true,
            req.command,
            effective_max_shared,
            req.invocation_id,
            req.meta,
            req.actor_token_id.clone(),
            effective_quarantine,
            now,
        )?;

        if let Some(pool) = self.state.pools.get_mut(&pool_name) {
            if pool_len > 0 {
                pool.rr_cursor = (member_idx + 1) % pool_len;
            }
            pool.last_granted_member_at.insert(member.to_string(), now);
        }

        self.events.push(AuditEvent {
            timestamp: now,
            resource: member.to_string(),
            kind: AuditEventKind::Granted,
            owner: Some(lease.owner.clone()),
            lease_id: Some(lease.lease_id.clone()),
            fence: Some(lease.fence),
            detail: Some(format!("mode={},pool={pool_name}", lease.mode)),
            actor_token_id: req.actor_token_id,
        });

        Ok(AcquireOutcome::Granted {
            lease,
            freshly_minted: true,
        })
    }

    /// Acquires a lease immediately when eligible, returns `Busy` when `try_only` is set,
    /// or inserts the caller into the priority-FIFO queue (resource or pool).
    pub fn acquire_or_enqueue(
        &mut self,
        req: AcquireRequest,
    ) -> Result<AcquireOutcome, GovernorError> {
        self.validate_acquire_request(&req)?;

        if self.is_pool(&req.resource) {
            return self.acquire_or_enqueue_pool(req);
        }

        let now = self.clock.now();
        let blocked_by_pools = self.blocked_by_containing_pools(&req.resource, req.priority);
        let default_policy = self.default_policy.clone();
        let entry = self
            .state
            .resources
            .entry(req.resource.clone())
            .or_insert_with(|| PersistedResource {
                policy: default_policy,
                ..PersistedResource::default()
            });

        let max_ttl = entry.policy.max_ttl_secs.min(MAX_SUPPORTED_TTL_SECS);
        if req.ttl_secs == 0 || req.ttl_secs > max_ttl {
            return Err(GovernorError::InvalidTtl(req.ttl_secs, max_ttl));
        }

        if let Some(reason) = &entry.dirty_reason {
            return Err(GovernorError::ResourceDirty(req.resource, reason.clone()));
        }

        // Named-lane idempotency: matches same (owner, invocation_id, actor_token_id).
        // Distinct Worker tokens never collide or share an exclusive lease or waiter.
        if let Some(existing) = entry.active_leases.iter().find(|l| {
            same_caller(
                &l.owner,
                l.invocation_id.as_deref(),
                l.actor_token_id.as_deref(),
                &req.owner,
                req.invocation_id.as_deref(),
                req.actor_token_id.as_deref(),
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
                w.actor_token_id.as_deref(),
                &req.owner,
                req.invocation_id.as_deref(),
                req.actor_token_id.as_deref(),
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
        let can_grant_now = !blocked_by_pools
            && can_grant_immediately(entry, req.mode, req.priority, req.max_shared_readers);
        if can_grant_now {
            let effective_quarantine = entry.policy.quarantine_on_expire;
            let lease = mint_lease(
                entry,
                &req.resource,
                None,
                req.owner,
                req.mode,
                req.ttl_secs,
                false,
                req.command,
                req.max_shared_readers,
                req.invocation_id,
                req.meta,
                req.actor_token_id.clone(),
                effective_quarantine,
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
                actor_token_id: req.actor_token_id,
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
            actor_token_id: req.actor_token_id.clone(),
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
            actor_token_id: req.actor_token_id,
        });
        Ok(AcquireOutcome::Queued {
            position: pos,
            waiter,
        })
    }

    fn acquire_or_enqueue_pool(
        &mut self,
        req: AcquireRequest,
    ) -> Result<AcquireOutcome, GovernorError> {
        let now = self.clock.now();
        let pool_name = req.resource.clone();
        let ordered_members = self.pool_ordered_members(&pool_name);

        // Pool-wide idempotency: check active leases across all members first.
        for member in &ordered_members {
            if let Some(entry) = self.state.resources.get(member)
                && let Some(existing) = entry.active_leases.iter().find(|l| {
                    same_caller(
                        &l.owner,
                        l.invocation_id.as_deref(),
                        l.actor_token_id.as_deref(),
                        &req.owner,
                        req.invocation_id.as_deref(),
                        req.actor_token_id.as_deref(),
                    )
                })
            {
                if existing.expires_at <= now {
                    return Err(GovernorError::LeaseExpired(
                        existing.lease_id.clone(),
                        member.clone(),
                    ));
                }
                if existing.mode != req.mode {
                    return Err(GovernorError::ConflictingMode(req.owner, pool_name));
                }
                return Ok(AcquireOutcome::Granted {
                    lease: existing.clone(),
                    freshly_minted: false,
                });
            }
        }

        // Pool-wide idempotency: check pool queue.
        if let Some(pool) = self.state.pools.get(&pool_name)
            && let Some((idx, existing)) = pool.queue.iter().enumerate().find(|(_, w)| {
                same_caller(
                    &w.owner,
                    w.invocation_id.as_deref(),
                    w.actor_token_id.as_deref(),
                    &req.owner,
                    req.invocation_id.as_deref(),
                    req.actor_token_id.as_deref(),
                )
            })
        {
            if existing.mode != req.mode {
                return Err(GovernorError::ConflictingMode(req.owner, pool_name));
            }
            return Ok(AcquireOutcome::Queued {
                position: idx,
                waiter: existing.clone(),
            });
        }

        // Fail closed if ALL members of the pool are Dirty.
        let all_dirty = ordered_members.iter().all(|m| {
            self.state
                .resources
                .get(m)
                .is_some_and(|e| e.dirty_reason.is_some())
        });
        if all_dirty {
            return Err(GovernorError::PoolAllMembersDirty(pool_name));
        }

        // Check whether an immediate grant is eligible on any healthy member.
        let candidates = self.pool_candidate_members_for_fresh_grant(&req)?;
        if let Some(chosen_member) = candidates.first() {
            return self.acquire_on_pool_member(req, chosen_member);
        }

        let pool = self
            .state
            .pools
            .get_mut(&pool_name)
            .expect("pool verified above");

        if req.try_only {
            return Ok(AcquireOutcome::Busy {
                queue_len: pool.queue.len(),
            });
        }

        let effective_max_shared =
            merge_optional_min(req.max_shared_readers, pool.policy.max_shared_readers);
        let waiter = Waiter {
            resource: pool_name.clone(),
            owner: req.owner.clone(),
            mode: req.mode,
            priority: req.priority,
            ttl_secs: req.ttl_secs,
            enqueued_at: now,
            command: req.command,
            max_shared_readers: effective_max_shared,
            invocation_id: req.invocation_id,
            transient: req.transient,
            meta: req.meta,
            actor_token_id: req.actor_token_id.clone(),
        };
        let pos = insert_by_priority(&mut pool.queue, waiter.clone());
        self.events.push(AuditEvent {
            timestamp: now,
            resource: pool_name,
            kind: AuditEventKind::Enqueued,
            owner: Some(req.owner),
            lease_id: None,
            fence: None,
            detail: Some(format!("mode={},position={pos},scope=pool", req.mode)),
            actor_token_id: req.actor_token_id,
        });
        Ok(AcquireOutcome::Queued {
            position: pos,
            waiter,
        })
    }

    fn blocked_by_containing_pools(&self, resource: &str, priority: i32) -> bool {
        self.state.pools.values().any(|pool| {
            pool.policy.members.iter().any(|m| m == resource)
                && pool.queue.front().is_some_and(|f| f.priority >= priority)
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
                host_id: None,
                is_remote: false,
            },
        )
    }

    /// Registers a boot/start-time/host anchored PGID against an active, unexpired lease.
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
                .find(|t| t.pgid == tracked.pgid && t.host_id == tracked.host_id)
            {
                *existing = tracked;
            } else {
                lease.tracked_pgids.push(tracked);
            }
        }
        Ok(lease.clone())
    }

    /// Renews an active, unexpired lease's TTL and updates `last_activity_at`.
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
        lease.last_activity_at = Some(now);
        let updated = lease.clone();
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Renewed,
            owner: Some(updated.owner.clone()),
            lease_id: Some(updated.lease_id.clone()),
            fence: Some(updated.fence),
            detail: Some(format!("ttl_secs={ttl_secs}")),
            actor_token_id: None,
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
            actor_token_id: None,
        });
        valid
    }

    /// Releases an active lease and promotes any newly eligible queued waiters (direct or pool).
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
                pool: removed.pool.clone(),
                mode: removed.mode,
                meta: removed.meta.clone(),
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
                actor_token_id: None,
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
            actor_token_id: None,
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
                pool: removed.pool.clone(),
                mode: removed.mode,
                meta: removed.meta.clone(),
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
            actor_token_id: None,
        });
        Ok((removed, reap_targets))
    }

    /// Promotes the next candidate on `resource` ONLY if it still matches `(source, owner, invocation_id, actor_token_id)`
    /// and is eligible, binding a checked `precondition` hook to the exact waiter subsequently granted.
    ///
    /// Transactional: if minting fails (for example, `FenceExhausted`), queues and state remain untouched.
    pub fn promote_specific_candidate(
        &mut self,
        resource: &str,
        source: &WaiterSource,
        owner: &str,
        invocation_id: Option<&str>,
        actor_token_id: Option<&str>,
    ) -> Result<Option<Lease>, GovernorError> {
        let Some(cand) = self.peek_promotable_candidate(resource) else {
            return Ok(None);
        };
        if &cand.source != source
            || !same_caller(
                &cand.waiter.owner,
                cand.waiter.invocation_id.as_deref(),
                cand.waiter.actor_token_id.as_deref(),
                owner,
                invocation_id,
                actor_token_id,
            )
        {
            return Ok(None);
        }

        let now = self.clock.now();
        let entry = self
            .state
            .resources
            .get(resource)
            .expect("resource verified by peek");
        let mut next_entry = entry.clone();

        let (waiter, pool_opt, pool_quarantine) = match source {
            WaiterSource::Direct => {
                let w = next_entry.queue.pop_front().expect("direct front verified");
                (w, None, false)
            }
            WaiterSource::Pool(pool_name) => {
                let pool = self
                    .state
                    .pools
                    .get(pool_name)
                    .expect("pool verified by peek");
                let w = pool.queue.front().cloned().expect("pool front verified");
                (w, Some(pool_name.clone()), pool.policy.quarantine_on_expire)
            }
        };

        let mode = waiter.mode;
        let waiter_actor = waiter.actor_token_id.clone();
        let effective_quarantine = next_entry
            .policy
            .quarantine_on_expire_override
            .unwrap_or(next_entry.policy.quarantine_on_expire || pool_quarantine);
        let lease = mint_lease(
            &mut next_entry,
            resource,
            pool_opt.clone(),
            waiter.owner,
            waiter.mode,
            waiter.ttl_secs,
            true,
            waiter.command,
            waiter.max_shared_readers,
            waiter.invocation_id,
            waiter.meta,
            waiter_actor.clone(),
            effective_quarantine,
            now,
        )?;

        // Commit staged resource + pool mutation now that mint_lease succeeded.
        *self
            .state
            .resources
            .get_mut(resource)
            .expect("resource exists") = next_entry;
        if let Some(pool_name) = &pool_opt
            && let Some(pool) = self.state.pools.get_mut(pool_name)
        {
            let _ = pool.queue.pop_front();
            if let Some(idx) = pool.policy.members.iter().position(|m| m == resource)
                && !pool.policy.members.is_empty()
            {
                pool.rr_cursor = (idx + 1) % pool.policy.members.len();
            }
            pool.last_granted_member_at
                .insert(resource.to_string(), now);
        }

        let detail = match &pool_opt {
            Some(p) => format!("promoted={mode},pool={p}"),
            None => format!("promoted={mode}"),
        };
        self.events.push(AuditEvent {
            timestamp: now,
            resource: resource.to_string(),
            kind: AuditEventKind::Granted,
            owner: Some(lease.owner.clone()),
            lease_id: Some(lease.lease_id.clone()),
            fence: Some(lease.fence),
            detail: Some(detail),
            actor_token_id: waiter_actor,
        });
        Ok(Some(lease))
    }

    /// Promotes the front waiter of `resource`'s direct queue ONLY if it still matches `(owner, invocation_id)`.
    pub fn promote_specific_waiter(
        &mut self,
        resource: &str,
        owner: &str,
        invocation_id: Option<&str>,
    ) -> Result<Option<Lease>, GovernorError> {
        self.promote_specific_candidate(resource, &WaiterSource::Direct, owner, invocation_id, None)
    }

    /// Promotes all currently eligible waiters for `resource`, arbitrating across `resource`'s
    /// direct queue and any containing pool queues. Transactional on error (e.g. `FenceExhausted`).
    pub fn promote_resource(&mut self, resource: &str) -> Result<Vec<Lease>, GovernorError> {
        let prev = self.snapshot_state();
        let mut promoted = Vec::new();
        while let Some(cand) = self.peek_promotable_candidate(resource) {
            let mode = cand.waiter.mode;
            match self.promote_specific_candidate(
                resource,
                &cand.source,
                &cand.waiter.owner,
                cand.waiter.invocation_id.as_deref(),
                cand.waiter.actor_token_id.as_deref(),
            ) {
                Ok(Some(lease)) => {
                    promoted.push(lease);
                    if mode == LeaseMode::Exclusive {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    self.restore_state(prev);
                    return Err(err);
                }
            }
        }
        Ok(promoted)
    }

    /// Removes a queued waiter by `(target, owner)` (direct resource or pool) and promotes any
    /// waiters unblocked by its removal.
    pub fn cancel_waiter(
        &mut self,
        target: &str,
        owner: &str,
    ) -> Result<(Waiter, Vec<Lease>), GovernorError> {
        let removed = self.cancel_waiter_without_promote(target, owner, None)?;
        let promoted = if self.is_pool(target) {
            let mut all = Vec::new();
            for member in self.pool_ordered_members(target) {
                all.extend(self.promote_resource(&member)?);
            }
            all
        } else {
            self.promote_resource(target)?
        };
        Ok((removed, promoted))
    }

    /// Removes a queued waiter matching `(target, owner, invocation_id)` (direct resource or pool)
    /// without promoting yet.
    pub fn cancel_waiter_without_promote(
        &mut self,
        target: &str,
        owner: &str,
        invocation_id: Option<&str>,
    ) -> Result<Waiter, GovernorError> {
        self.cancel_waiter_filtered_without_promote(
            target,
            owner,
            invocation_id,
            false,
            None,
            false,
        )
    }

    /// Removes a queued waiter matching exact `(target, owner, invocation_id, actor_token_id)`.
    pub fn cancel_waiter_by_key_without_promote(
        &mut self,
        target: &str,
        owner: &str,
        invocation_id: Option<&str>,
        actor_token_id: Option<&str>,
    ) -> Result<Waiter, GovernorError> {
        self.cancel_waiter_filtered_without_promote(
            target,
            owner,
            invocation_id,
            true,
            actor_token_id,
            true,
        )
    }

    /// Removes a queued waiter matching `(target, owner, actor_token_id)` regardless of `invocation_id`.
    pub fn cancel_waiter_by_owner_for_actor_without_promote(
        &mut self,
        target: &str,
        owner: &str,
        actor_token_id: Option<&str>,
    ) -> Result<Waiter, GovernorError> {
        self.cancel_waiter_filtered_without_promote(
            target,
            owner,
            None,
            false,
            actor_token_id,
            true,
        )
    }

    fn cancel_waiter_filtered_without_promote(
        &mut self,
        target: &str,
        owner: &str,
        invocation_id: Option<&str>,
        exact_invocation: bool,
        actor_token_id: Option<&str>,
        match_actor: bool,
    ) -> Result<Waiter, GovernorError> {
        let now = self.clock.now();
        let queue = if let Some(pool) = self.state.pools.get_mut(target) {
            &mut pool.queue
        } else {
            let entry = self
                .state
                .resources
                .get_mut(target)
                .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), target.into()))?;
            &mut entry.queue
        };

        let idx = queue
            .iter()
            .position(|w| {
                let owner_match = if exact_invocation {
                    w.owner == owner && w.invocation_id.as_deref() == invocation_id
                } else {
                    match invocation_id {
                        Some(inv) => w.owner == owner && w.invocation_id.as_deref() == Some(inv),
                        None => w.owner == owner,
                    }
                };
                if !owner_match {
                    return false;
                }
                if match_actor {
                    w.actor_token_id.as_deref() == actor_token_id
                } else {
                    true
                }
            })
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), target.into()))?;

        let removed = queue.remove(idx).expect("index verified above");
        self.events.push(AuditEvent {
            timestamp: now,
            resource: target.to_string(),
            kind: AuditEventKind::Cancelled,
            owner: Some(removed.owner.clone()),
            lease_id: None,
            fence: None,
            detail: Some("scope=waiter".to_string()),
            actor_token_id: None,
        });
        Ok(removed)
    }

    /// Removes all transient blocking waiters across all resources and pools (used during graceful
    /// daemon shutdown so departed blocking clients are never granted leases after restart).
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
                        actor_token_id: None,
                    });
                    removed.push(w);
                } else {
                    kept.push_back(w);
                }
            }
            entry.queue = kept;
        }
        for (pool_name, pool) in &mut self.state.pools {
            let mut kept = VecDeque::with_capacity(pool.queue.len());
            for w in pool.queue.drain(..) {
                if w.transient {
                    self.events.push(AuditEvent {
                        timestamp: now,
                        resource: pool_name.clone(),
                        kind: AuditEventKind::Cancelled,
                        owner: Some(w.owner.clone()),
                        lease_id: None,
                        fence: None,
                        detail: Some("scope=transient_shutdown".to_string()),
                        actor_token_id: None,
                    });
                    removed.push(w);
                } else {
                    kept.push_back(w);
                }
            }
            pool.queue = kept;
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
                pool: removed.pool.clone(),
                mode: removed.mode,
                meta: removed.meta.clone(),
            });
        }

        if removed.mode == LeaseMode::Exclusive
            && entry
                .policy
                .quarantine_on_expire_override
                .unwrap_or(removed.quarantine_on_expire || entry.policy.quarantine_on_expire)
        {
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
            actor_token_id: None,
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
        let default_policy = self.default_policy.clone();
        let entry = self
            .state
            .resources
            .entry(resource.to_string())
            .or_insert_with(|| PersistedResource {
                policy: default_policy,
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
            actor_token_id: None,
        });
    }

    /// Records an external daemon audit event (such as `Reaped`, `ReleaseRequested`, `ConfigReloaded`, or `HookFailed`).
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
            actor_token_id: None,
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
            let mut should_quarantine = false;
            for lease in &expired_here {
                if lease.mode == LeaseMode::Exclusive
                    && entry
                        .policy
                        .quarantine_on_expire_override
                        .unwrap_or(lease.quarantine_on_expire || entry.policy.quarantine_on_expire)
                {
                    should_quarantine = true;
                }
                let reap_targets = collect_tracked_pgids(lease);
                if !reap_targets.is_empty() {
                    entry.pending_reap.push(PendingReap {
                        owner: lease.owner.clone(),
                        lease_id: lease.lease_id.clone(),
                        fence: lease.fence,
                        pgids: reap_targets,
                        requires_postcondition: false,
                        pool: lease.pool.clone(),
                        mode: lease.mode,
                        meta: lease.meta.clone(),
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
                    actor_token_id: None,
                });
            }
            if should_quarantine {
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

    /// Moves a queued waiter to the front of a resource or pool queue (coordinator policy override).
    pub fn bump(&mut self, target: &str, owner: &str) -> Result<(), GovernorError> {
        let now = self.clock.now();
        let queue = if let Some(pool) = self.state.pools.get_mut(target) {
            &mut pool.queue
        } else {
            let entry = self
                .state
                .resources
                .get_mut(target)
                .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), target.into()))?;
            &mut entry.queue
        };

        let idx = queue
            .iter()
            .position(|w| w.owner == owner)
            .ok_or_else(|| GovernorError::WaiterNotFound(owner.into(), target.into()))?;

        let mut waiter = queue.remove(idx).expect("index verified above");
        if let Some(front) = queue.front() {
            waiter.priority = waiter.priority.max(front.priority);
        }
        queue.push_front(waiter);
        self.events.push(AuditEvent {
            timestamp: now,
            resource: target.to_string(),
            kind: AuditEventKind::Reordered,
            owner: Some(owner.to_string()),
            lease_id: None,
            fence: None,
            detail: Some("action=bump".to_string()),
            actor_token_id: None,
        });
        Ok(())
    }

    /// Reorders queued waiters to match the provided owner sequence (unlisted waiters stay behind in FIFO order).
    pub fn reorder(
        &mut self,
        target: &str,
        ordered_owners: &[String],
    ) -> Result<(), GovernorError> {
        let now = self.clock.now();
        let queue = if let Some(pool) = self.state.pools.get_mut(target) {
            &mut pool.queue
        } else {
            let entry = self
                .state
                .resources
                .get_mut(target)
                .ok_or_else(|| GovernorError::WaiterNotFound(String::new(), target.into()))?;
            &mut entry.queue
        };

        let mut remaining: Vec<Waiter> = queue.drain(..).collect();
        let mut next_queue = VecDeque::with_capacity(remaining.len());

        for owner in ordered_owners {
            if let Some(pos) = remaining.iter().position(|w| &w.owner == owner) {
                next_queue.push_back(remaining.remove(pos));
            }
        }
        for leftover in remaining {
            next_queue.push_back(leftover);
        }
        *queue = next_queue;

        self.events.push(AuditEvent {
            timestamp: now,
            resource: target.to_string(),
            kind: AuditEventKind::Reordered,
            owner: None,
            lease_id: None,
            fence: None,
            detail: Some(format!("order={}", ordered_owners.join(","))),
            actor_token_id: None,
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
            actor_token_id: None,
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

    /// Returns a point-in-time snapshot of a single pool, if configured.
    pub fn pool_snapshot_for(&self, pool: &str) -> Option<PoolSnapshot> {
        let entry = self.state.pools.get(pool)?;
        Some(PoolSnapshot {
            pool: pool.to_string(),
            description: entry.policy.description.clone(),
            strategy: entry.policy.strategy,
            members: entry.policy.members.clone(),
            queue: entry.queue.iter().cloned().collect(),
        })
    }

    /// Returns point-in-time snapshots of all known pools.
    pub fn pool_snapshots(&self) -> Vec<PoolSnapshot> {
        self.state
            .pools
            .iter()
            .map(|(name, entry)| PoolSnapshot {
                pool: name.clone(),
                description: entry.policy.description.clone(),
                strategy: entry.policy.strategy,
                members: entry.policy.members.clone(),
                queue: entry.queue.iter().cloned().collect(),
            })
            .collect()
    }
}

fn compare_candidates(a: &PromotableCandidate, b: &PromotableCandidate) -> Ordering {
    // Higher priority wins (DESC), then earlier enqueued_at wins (ASC), then Direct before Pool.
    b.waiter
        .priority
        .cmp(&a.waiter.priority)
        .then_with(|| a.waiter.enqueued_at.cmp(&b.waiter.enqueued_at))
        .then_with(|| match (&a.source, &b.source) {
            (WaiterSource::Direct, WaiterSource::Direct) => Ordering::Equal,
            (WaiterSource::Direct, WaiterSource::Pool(_)) => Ordering::Less,
            (WaiterSource::Pool(_), WaiterSource::Direct) => Ordering::Greater,
            (WaiterSource::Pool(pa), WaiterSource::Pool(pb)) => pa.cmp(pb),
        })
}

fn merge_optional_min(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn same_caller(
    existing_owner: &str,
    existing_inv: Option<&str>,
    existing_actor: Option<&str>,
    req_owner: &str,
    req_inv: Option<&str>,
    req_actor: Option<&str>,
) -> bool {
    existing_owner == req_owner && existing_inv == req_inv && existing_actor == req_actor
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
            host_id: None,
            is_remote: false,
        })
        .collect()
}

fn checked_deadline(
    now: DateTime<Utc>,
    ttl_secs: u64,
    max_ttl: u64,
) -> Result<DateTime<Utc>, GovernorError> {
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
        description: entry.policy.description.clone(),
        meta: entry.policy.meta.clone(),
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
    pool: Option<String>,
    owner: String,
    mode: LeaseMode,
    ttl_secs: u64,
    clamp_ttl_to_policy: bool,
    command: Option<String>,
    max_shared_readers: Option<usize>,
    invocation_id: Option<String>,
    meta: BTreeMap<String, String>,
    actor_token_id: Option<String>,
    quarantine_on_expire: bool,
    now: DateTime<Utc>,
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
        pool,
        resource_meta: entry.policy.meta.clone(),
        last_activity_at: Some(now),
        stall_warned: false,
        actor_token_id,
        quarantine_on_expire,
    };
    entry.active_leases.push(lease.clone());
    Ok(lease)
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
            actor_token_id: None,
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

        assert!(matches!(
            engine.renew("slot", &lease.lease_id, 300).unwrap_err(),
            GovernorError::LeaseExpired(_, _)
        ));
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("slot", "lane-1", LeaseMode::Exclusive))
                .unwrap_err(),
            GovernorError::LeaseExpired(_, _)
        ));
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
        assert!(engine.promote_resource("slot").unwrap().is_empty());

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

    #[test]
    fn pool_round_robin_lru_dirty_skipping_idempotency_and_direct_vs_pool_arbitration() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [resources.sim-1]
            meta = { udid = "UDID-1", model = "iPhone-16" }

            [resources.sim-2]
            meta = { udid = "UDID-2", model = "iPhone-16" }

            [pools.sims]
            members = ["sim-1", "sim-2"]
            strategy = "round_robin"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        engine.apply_config(&cfg);

        // First acquire gets sim-1 with resource_meta and pool set.
        let l1 = match engine
            .acquire_or_enqueue(req("sims", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted {
                lease,
                freshly_minted: true,
            } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.resource, "sim-1");
        assert_eq!(l1.pool.as_deref(), Some("sims"));
        assert_eq!(
            l1.resource_meta.get("udid").map(String::as_str),
            Some("UDID-1")
        );

        // Pool-wide idempotency: re-acquiring `sims` as `lane-1` returns existing sim-1 lease.
        match engine
            .acquire_or_enqueue(req("sims", "lane-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted {
                lease,
                freshly_minted: false,
            } => assert_eq!(lease.lease_id, l1.lease_id),
            other => panic!("expected idempotent grant, got {other:?}"),
        }

        // Second acquire gets sim-2 via round-robin.
        let l2 = match engine
            .acquire_or_enqueue(req("sims", "lane-2", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l2.resource, "sim-2");

        // Third acquire queues in single pool-level queue (not duplicated on members).
        clk.advance(Duration::seconds(5));
        let mut pool_waiter = req("sims", "lane-pool-wait", LeaseMode::Exclusive);
        pool_waiter.priority = 5;
        assert!(matches!(
            engine.acquire_or_enqueue(pool_waiter).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
        assert!(engine.queue_for("sim-1").is_empty());
        assert!(engine.queue_for("sim-2").is_empty());
        assert_eq!(engine.queue_for("sims").len(), 1);

        // Enqueue a higher-priority direct waiter on sim-1 (priority 10 > 5).
        clk.advance(Duration::seconds(5));
        let mut direct_hi = req("sim-1", "lane-direct-hi", LeaseMode::Exclusive);
        direct_hi.priority = 10;
        assert!(matches!(
            engine.acquire_or_enqueue(direct_hi).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        // Release sim-1 -> strict (priority DESC, enqueued_at ASC) promotes direct_hi over pool_waiter!
        let p_sim1 = engine.release("sim-1", &l1.lease_id, None).unwrap();
        assert_eq!(p_sim1.len(), 1);
        assert_eq!(p_sim1[0].owner, "lane-direct-hi");
        assert_eq!(p_sim1[0].pool, None);

        // Release sim-2 -> promotes pool_waiter onto sim-2!
        let p_sim2 = engine.release("sim-2", &l2.lease_id, None).unwrap();
        assert_eq!(p_sim2.len(), 1);
        assert_eq!(p_sim2[0].owner, "lane-pool-wait");
        assert_eq!(p_sim2[0].resource, "sim-2");
        assert_eq!(p_sim2[0].pool.as_deref(), Some("sims"));

        // Release both, mark sim-1 dirty -> pool acquire skips dirty sim-1 and grants sim-2.
        engine.release("sim-1", &p_sim1[0].lease_id, None).unwrap();
        engine.release("sim-2", &p_sim2[0].lease_id, None).unwrap();
        engine.mark_dirty(
            "sim-1",
            "boot failure".into(),
            AuditEventKind::PreconditionFailed,
            None,
            None,
            None,
        );
        let l3 = match engine
            .acquire_or_enqueue(req("sims", "lane-3", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant on healthy sim-2, got {other:?}"),
        };
        assert_eq!(l3.resource, "sim-2");

        // Mark sim-2 dirty too -> pool acquire fails closed with PoolAllMembersDirty!
        engine
            .release("sim-2", &l3.lease_id, Some("postcondition failed".into()))
            .unwrap();
        assert_eq!(
            engine
                .acquire_or_enqueue(req("sims", "lane-4", LeaseMode::Exclusive))
                .unwrap_err(),
            GovernorError::PoolAllMembersDirty("sims".into())
        );
    }

    #[test]
    fn pool_lru_selects_least_recently_granted_member() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [pools.gpus]
            members = ["gpu-0", "gpu-1", "gpu-2"]
            strategy = "least_recently_used"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        // Acquire + release gpu-0 at t=0, gpu-1 at t=10, gpu-2 at t=20.
        let mut granted = Vec::new();
        for (i, owner) in ["a", "b", "c"].iter().enumerate() {
            let l = match engine
                .acquire_or_enqueue(req("gpus", owner, LeaseMode::Exclusive))
                .unwrap()
            {
                AcquireOutcome::Granted { lease, .. } => lease,
                other => panic!("expected grant, got {other:?}"),
            };
            granted.push(l.resource.clone());
            engine.release(&l.resource, &l.lease_id, None).unwrap();
            clk.advance(Duration::seconds((i as i64 + 1) * 10));
        }
        assert_eq!(granted, vec!["gpu-0", "gpu-1", "gpu-2"]);

        // Next grant must pick gpu-0 (oldest last_granted_member_at).
        let l4 = match engine
            .acquire_or_enqueue(req("gpus", "d", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l4.resource, "gpu-0");
    }

    #[test]
    fn stall_detection_fires_at_most_once_per_fence_and_touch_resets_idle_clock() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [resources.gpu]
            idle_warn_after = "60s"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        let lease = match engine
            .acquire_or_enqueue(req("gpu", "worker-1", LeaseMode::Exclusive))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        clk.advance(Duration::seconds(30));
        assert!(engine.stall_candidates().is_empty());

        clk.advance(Duration::seconds(35));
        assert_eq!(engine.stall_candidates().len(), 1);

        // Touching activity (e.g. stall_check exit 0) resets the idle clock.
        assert!(engine.touch_lease_activity("gpu", &lease.lease_id));
        assert!(engine.stall_candidates().is_empty());

        clk.advance(Duration::seconds(60));
        assert_eq!(engine.stall_candidates().len(), 1);
        assert!(engine.mark_lease_stalled("gpu", &lease.lease_id, Some("stuck".into())));
        // Second call for same fence returns false (at most once per fence).
        assert!(!engine.mark_lease_stalled("gpu", &lease.lease_id, Some("stuck".into())));
        assert!(engine.stall_candidates().is_empty());

        // Even after renewal, stall_warned stays true for the same fence.
        engine.renew("gpu", &lease.lease_id, 300).unwrap();
        clk.advance(Duration::seconds(120));
        assert!(engine.stall_candidates().is_empty());
    }

    #[test]
    fn monotonic_counter_allocates_sequential_ranges_and_guards_overflow() {
        let mut engine = Engine::new(clock());
        assert_eq!(engine.next_counter("port", 1).unwrap(), (1, 1));
        assert_eq!(engine.next_counter("port", 3).unwrap(), (2, 4));
        assert_eq!(engine.next_counter("port", 1).unwrap(), (5, 5));

        assert_eq!(
            engine.next_counter("", 1).unwrap_err(),
            GovernorError::EmptyCounterName
        );
        assert_eq!(
            engine.next_counter("port", 0).unwrap_err(),
            GovernorError::InvalidCounterCount(0)
        );

        engine.state.counters.insert("maxed".into(), u64::MAX - 1);
        assert_eq!(
            engine.next_counter("maxed", 2).unwrap_err(),
            GovernorError::CounterOverflow("maxed".into())
        );
        assert_eq!(
            engine.next_counter("maxed", 1).unwrap(),
            (u64::MAX, u64::MAX)
        );
        assert_eq!(
            engine.next_counter("maxed", 1).unwrap_err(),
            GovernorError::CounterOverflow("maxed".into())
        );
    }

    #[test]
    fn actor_token_isolation_prevents_cross_actor_idempotent_lease_theft() {
        let mut engine = Engine::new(clock());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [pools.gpus]
            members = ["gpu-0"]
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        // Direct resource: worker-a acquires "db" as owner="lane-1".
        let mut r_a = req("db", "lane-1", LeaseMode::Exclusive);
        r_a.actor_token_id = Some("worker-a".into());
        let lease_a = match engine.acquire_or_enqueue(r_a).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant for worker-a, got {other:?}"),
        };

        // worker-b with the EXACT SAME owner="lane-1" must NOT receive worker-a's lease!
        let mut r_b = req("db", "lane-1", LeaseMode::Exclusive);
        r_b.actor_token_id = Some("worker-b".into());
        assert!(matches!(
            engine.acquire_or_enqueue(r_b).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        // Same actor (worker-a) retrying IS still idempotent.
        let mut r_a_retry = req("db", "lane-1", LeaseMode::Exclusive);
        r_a_retry.actor_token_id = Some("worker-a".into());
        assert!(matches!(
            engine.acquire_or_enqueue(r_a_retry).unwrap(),
            AcquireOutcome::Granted {
                lease,
                freshly_minted: false,
            } if lease.lease_id == lease_a.lease_id
        ));

        // Pool resource: worker-a acquires pool "gpus" as owner="lane-1".
        let mut p_a = req("gpus", "lane-1", LeaseMode::Exclusive);
        p_a.actor_token_id = Some("worker-a".into());
        assert!(matches!(
            engine.acquire_or_enqueue(p_a).unwrap(),
            AcquireOutcome::Granted { .. }
        ));

        // worker-b on pool "gpus" with owner="lane-1" must queue instead of stealing!
        let mut p_b = req("gpus", "lane-1", LeaseMode::Exclusive);
        p_b.actor_token_id = Some("worker-b".into());
        assert!(matches!(
            engine.acquire_or_enqueue(p_b).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
    }

    #[test]
    fn global_postcondition_and_overlapping_pools_quarantine_implicit_and_pooled_leases() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            idle_warn_after = "45s"

            [daemon.hooks]
            postcondition = "true"

            [pools.pool-strict]
            members = ["gpu-0"]
            [pools.pool-strict.hooks]
            postcondition = "true"

            [pools.pool-plain]
            members = ["gpu-0"]
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        // Implicit (unconfigured) resource inherits global postcondition quarantine & idle_warn_after.
        let mut r_adhoc = req("adhoc-res", "w1", LeaseMode::Exclusive);
        r_adhoc.ttl_secs = 10;
        let adhoc_lease = match engine.acquire_or_enqueue(r_adhoc).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert!(adhoc_lease.quarantine_on_expire);

        clk.advance(Duration::seconds(11));
        let (expired, _) = engine.expire_stale();
        assert_eq!(expired.len(), 1);
        assert!(
            engine
                .snapshot_for("adhoc-res")
                .unwrap()
                .dirty_reason
                .is_some(),
            "implicit resource with global postcondition must quarantine on expiry"
        );

        // Now test overlapping pools without global postcondition: pool-strict has postcondition,
        // pool-plain does not, both contain gpu-0 -> acquiring gpu-0 via pool-plain STILL quarantines!
        let cfg2 = GovernorConfig::from_toml_str(
            r#"
            [pools.pool-strict]
            members = ["gpu-0"]
            [pools.pool-strict.hooks]
            postcondition = "true"

            [pools.pool-plain]
            members = ["gpu-0"]
            "#,
        )
        .unwrap();
        let mut engine2 = Engine::new(clk.clone());
        engine2.apply_config(&cfg2);
        let mut r_pool = req("pool-plain", "w2", LeaseMode::Exclusive);
        r_pool.ttl_secs = 10;
        let pool_lease = match engine2.acquire_or_enqueue(r_pool).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert!(pool_lease.quarantine_on_expire);
        clk.advance(Duration::seconds(11));
        engine2.expire_stale();
        assert!(
            engine2
                .snapshot_for("gpu-0")
                .unwrap()
                .dirty_reason
                .is_some(),
            "overlapping pool member must quarantine on expiry"
        );
    }

    #[test]
    fn overlapping_direct_and_pool_queues_do_not_starve_exclusive_writer() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [pools.gpus]
            members = ["gpu-0"]
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        // Direction 1: Shared reader holds gpu-0; direct exclusive writer enqueues at t=1;
        // newer pool shared reader at t=2 MUST NOT bypass the direct exclusive writer!
        let reader1 = match engine
            .acquire_or_enqueue(req("gpu-0", "r1", LeaseMode::Shared))
            .unwrap()
        {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected shared grant, got {other:?}"),
        };
        clk.advance(Duration::seconds(1));
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("gpu-0", "direct-writer", LeaseMode::Exclusive))
                .unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
        clk.advance(Duration::seconds(1));
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("gpus", "pool-reader", LeaseMode::Shared))
                .unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
        // peek_promotable_candidate must return None (direct-writer is ahead but blocked by r1;
        // pool-reader must NOT jump ahead!).
        assert!(engine.peek_promotable_candidate("gpu-0").is_none());

        // Releasing r1 must promote direct-writer first, NOT pool-reader!
        let promoted = engine.release("gpu-0", &reader1.lease_id, None).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].owner, "direct-writer");

        // Clean up for Direction 2.
        let promoted2 = engine
            .release("gpu-0", &promoted[0].lease_id, None)
            .unwrap();
        assert_eq!(promoted2.len(), 1);
        assert_eq!(promoted2[0].owner, "pool-reader");

        // Direction 2: pool-reader currently holds gpu-0 (Shared). Pool exclusive writer enqueues
        // at t=3; newer direct shared reader at t=4 MUST NOT bypass the pool exclusive writer!
        clk.advance(Duration::seconds(1));
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("gpus", "pool-writer", LeaseMode::Exclusive))
                .unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
        clk.advance(Duration::seconds(1));
        assert!(matches!(
            engine
                .acquire_or_enqueue(req("gpu-0", "direct-reader", LeaseMode::Shared))
                .unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));
        assert!(engine.peek_promotable_candidate("gpu-0").is_none());

        let promoted3 = engine
            .release("gpu-0", &promoted2[0].lease_id, None)
            .unwrap();
        assert_eq!(promoted3.len(), 1);
        assert_eq!(promoted3[0].owner, "pool-writer");
    }

    #[test]
    fn rollback_snapshot_restores_default_policy() {
        let mut engine = Engine::new(clock());
        let cfg1 = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            max_ttl = "600s"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg1);

        let snap = engine.snapshot_state();
        let cfg2 = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            max_ttl = "120s"
            [daemon.hooks]
            postcondition = "true"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg2);
        engine.restore_state(snap);

        // Implicit resource created after rollback must use cfg1's default_policy (max_ttl=600, no quarantine).
        let mut r = req("brand-new", "w1", LeaseMode::Exclusive);
        r.ttl_secs = 300;
        let lease = match engine.acquire_or_enqueue(r).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant with rolled-back 600s max_ttl, got {other:?}"),
        };
        assert!(!lease.quarantine_on_expire);
    }

    #[test]
    fn pool_grant_and_promotion_preserve_explicit_resource_quarantine_false_override() {
        let clk = clock();
        let mut engine = Engine::new(clk.clone());
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [resources.opt-out]
            quarantine_on_expire = false

            [resources.default-strict]

            [pools.strict-pool]
            members = ["opt-out", "default-strict"]
            [pools.strict-pool.hooks]
            postcondition = "true"
            "#,
        )
        .unwrap();
        engine.apply_config(&cfg);

        // Acquire opt-out via strict-pool: explicit quarantine_on_expire = false must win!
        let mut r1 = req("strict-pool", "w1", LeaseMode::Exclusive);
        r1.ttl_secs = 10;
        let l1 = match engine.acquire_or_enqueue(r1).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.resource, "opt-out");
        assert!(
            !l1.quarantine_on_expire,
            "explicit resource quarantine_on_expire=false must not be overridden by pool postcondition"
        );

        // Acquire default-strict via strict-pool: no override -> conservative fail-closed true!
        let mut r2 = req("strict-pool", "w2", LeaseMode::Exclusive);
        r2.ttl_secs = 10;
        let l2 = match engine.acquire_or_enqueue(r2).unwrap() {
            AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l2.resource, "default-strict");
        assert!(l2.quarantine_on_expire);

        // Enqueue w3 on strict-pool; advance past TTL -> opt-out does NOT quarantine and promotes w3,
        // while default-strict DOES quarantine!
        let mut r3 = req("strict-pool", "w3", LeaseMode::Exclusive);
        r3.ttl_secs = 10;
        assert!(matches!(
            engine.acquire_or_enqueue(r3).unwrap(),
            AcquireOutcome::Queued { position: 0, .. }
        ));

        clk.advance(Duration::seconds(11));
        let (expired, promoted) = engine.expire_stale();
        assert_eq!(expired.len(), 2);
        assert!(
            engine
                .snapshot_for("opt-out")
                .unwrap()
                .dirty_reason
                .is_none()
        );
        assert!(
            engine
                .snapshot_for("default-strict")
                .unwrap()
                .dirty_reason
                .is_some()
        );
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].resource, "opt-out");
        assert_eq!(promoted[0].owner, "w3");
        assert!(
            !promoted[0].quarantine_on_expire,
            "promoted pool lease on opt-out resource must also preserve quarantine_on_expire=false"
        );
    }
}
