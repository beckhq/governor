pub mod clock;
pub mod config;
pub mod duration;
pub mod protocol;
pub mod secret;

pub use clock::{Clock, FakeClock, SystemClock};
pub use config::{
    AuthConfig, AuthTokenConfig, DaemonConfig, GovernorConfig, HooksConfig, HttpConfig, PoolConfig,
    PoolStrategy, ResourceConfig, sanitize_toml_error,
};
pub use duration::{format_duration_compact, parse_duration_secs};
pub use protocol::{RpcRequest, RpcResponse};
pub use secret::SecretString;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;

/// Upper bound on representable lease TTLs (365 days) to prevent Chrono overflow panics.
pub const MAX_SUPPORTED_TTL_SECS: u64 = 365 * 86_400;

/// Lock mode for a resource lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    Shared,
    Exclusive,
}

impl fmt::Display for LeaseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shared => f.write_str("shared"),
            Self::Exclusive => f.write_str("exclusive"),
        }
    }
}

/// Strictly monotonic per-resource fencing token minted on every grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FenceToken(pub u64);

impl FenceToken {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Authorization role for RPC and HTTP callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerRole {
    Read,
    Worker,
    Operator,
}

impl fmt::Display for CallerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => f.write_str("read"),
            Self::Worker => f.write_str("worker"),
            Self::Operator => f.write_str("operator"),
        }
    }
}

/// Recorded POSIX process group identity anchored to host boot time and process start time
/// so stale PGIDs are never reaped after PID reuse or machine reboot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedPgid {
    pub pgid: i32,
    #[serde(default)]
    pub boot_time_secs: Option<u64>,
    #[serde(default)]
    pub start_time_us: Option<u64>,
    #[serde(default)]
    pub host_id: Option<String>,
    /// True when attached over a non-local transport (HTTP/HTTPS); the hub must NEVER
    /// signal a local host PGID for an attachment with `is_remote == true`.
    #[serde(default)]
    pub is_remote: bool,
}

/// An active lease held by a logical owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub resource: String,
    pub owner: String,
    pub mode: LeaseMode,
    pub fence: FenceToken,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub pgids: Vec<i32>,
    #[serde(default)]
    pub tracked_pgids: Vec<TrackedPgid>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(default)]
    pub invocation_id: Option<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub resource_meta: BTreeMap<String, String>,
    #[serde(default)]
    pub last_activity_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub stall_warned: bool,
    #[serde(default)]
    pub actor_token_id: Option<String>,
    /// Effective quarantine-on-expire flag captured at grant time for this lease/pool.
    #[serde(default)]
    pub quarantine_on_expire: bool,
}

/// A queued waiter waiting for a resource lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiter {
    pub resource: String,
    pub owner: String,
    pub mode: LeaseMode,
    pub priority: i32,
    pub ttl_secs: u64,
    pub enqueued_at: DateTime<Utc>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(default)]
    pub invocation_id: Option<String>,
    /// True for blocking `acquire`/`run` waiters that should not survive daemon shutdown.
    #[serde(default)]
    pub transient: bool,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    #[serde(default)]
    pub actor_token_id: Option<String>,
}

/// Lifecycle state of a single arbitrated resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatusKind {
    Idle,
    HeldShared,
    HeldExclusive,
    Reaping,
    Dirty,
}

impl fmt::Display for ResourceStatusKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("idle"),
            Self::HeldShared => f.write_str("held_shared"),
            Self::HeldExclusive => f.write_str("held_exclusive"),
            Self::Reaping => f.write_str("reaping"),
            Self::Dirty => f.write_str("dirty"),
        }
    }
}

/// Serializable point-in-time snapshot of a resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub resource: String,
    pub status: ResourceStatusKind,
    pub last_fence: FenceToken,
    pub dirty_reason: Option<String>,
    pub active_leases: Vec<Lease>,
    pub queue: Vec<Waiter>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
}

/// Serializable point-in-time snapshot of a named resource pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSnapshot {
    pub pool: String,
    #[serde(default)]
    pub description: Option<String>,
    pub strategy: PoolStrategy,
    pub members: Vec<String>,
    pub queue: Vec<Waiter>,
}

/// Append-only audit event kind recorded in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    Enqueued,
    Granted,
    Renewed,
    Verified,
    VerifyFailed,
    ReleaseRequested,
    Released,
    PreconditionFailed,
    PostconditionFailed,
    Expired,
    Cancelled,
    Reaped,
    Reordered,
    DirtyCleared,
    HookFailed,
    ConfigReloaded,
    StallDetected,
    CounterAllocated,
}

/// Structured audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub resource: String,
    pub kind: AuditEventKind,
    pub owner: Option<String>,
    pub lease_id: Option<String>,
    pub fence: Option<FenceToken>,
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_token_id: Option<String>,
}

/// Sanitizes a user metadata key into a valid `GOVERNOR_META_<KEY>` suffix.
///
/// Maps non-ASCII-alphanumeric bytes to `_`, collapses to uppercase, and returns `None` if empty.
pub fn sanitize_meta_key(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Validates metadata keys for empty sanitizations and normalization collisions (e.g. `a-b` vs `a_b`).
pub fn validate_meta_keys(
    meta: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, GovernorError> {
    let mut seen = BTreeSet::new();
    let mut pairs = Vec::with_capacity(meta.len());
    for (k, v) in meta {
        let Some(clean) = sanitize_meta_key(k) else {
            return Err(GovernorError::InvalidMetaKey(k.clone()));
        };
        if !seen.insert(clean.clone()) {
            return Err(GovernorError::DuplicateMetaKey(clean));
        }
        pairs.push((clean, v.clone()));
    }
    Ok(pairs)
}

/// Core errors returned by the Governor domain & engine layers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GovernorError {
    #[error("resource name cannot be empty")]
    EmptyResourceName,
    #[error("owner identifier cannot be empty")]
    EmptyOwner,
    #[error("resource `{0}` is dirty: {1}")]
    ResourceDirty(String, String),
    #[error("lease `{0}` not found on resource `{1}`")]
    LeaseNotFound(String, String),
    #[error("lease `{0}` on resource `{1}` has expired")]
    LeaseExpired(String, String),
    #[error("owner `{0}` already holds or is queued for resource `{1}` with conflicting mode")]
    ConflictingMode(String, String),
    #[error("waiter `{0}` not found in queue for resource `{1}`")]
    WaiterNotFound(String, String),
    #[error("invalid TTL: {0}s (must be > 0 and <= {1}s)")]
    InvalidTtl(u64, u64),
    #[error("invalid --max shared readers limit: {0} (must be >= 1)")]
    InvalidMaxShared(usize),
    #[error("invalid duration `{0}` (expected seconds or units like 30s, 10m, 1h)")]
    InvalidDuration(String),
    #[error("invalid metadata key `{0}` (no ASCII alphanumeric characters)")]
    InvalidMetaKey(String),
    #[error("metadata keys collide after normalization to `GOVERNOR_META_{0}`")]
    DuplicateMetaKey(String),
    #[error("fence token counter exhausted on resource `{0}`")]
    FenceExhausted(String),
    #[error("all members of pool `{0}` are dirty")]
    PoolAllMembersDirty(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("counter name cannot be empty")]
    EmptyCounterName,
    #[error("invalid counter allocation count: {0} (must be >= 1)")]
    InvalidCounterCount(u64),
    #[error("monotonic counter `{0}` overflowed u64::MAX")]
    CounterOverflow(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_key_validation_detects_collisions_and_empty_keys() {
        let ok = BTreeMap::from([
            ("thread-id".into(), "t1".into()),
            ("pr".into(), "42".into()),
        ]);
        let pairs = validate_meta_keys(&ok).unwrap();
        assert_eq!(
            pairs,
            vec![
                ("PR".to_string(), "42".to_string()),
                ("THREAD_ID".to_string(), "t1".to_string())
            ]
        );

        let collide = BTreeMap::from([("a-b".into(), "1".into()), ("a_b".into(), "2".into())]);
        assert_eq!(
            validate_meta_keys(&collide).unwrap_err(),
            GovernorError::DuplicateMetaKey("A_B".to_string())
        );

        let empty = BTreeMap::from([("---".into(), "1".into())]);
        assert_eq!(
            validate_meta_keys(&empty).unwrap_err(),
            GovernorError::InvalidMetaKey("---".to_string())
        );
    }
}
