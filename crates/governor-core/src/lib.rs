pub mod clock;
pub mod config;
pub mod duration;
pub mod protocol;
pub mod secret;

pub use clock::{Clock, FakeClock, SystemClock};
pub use config::{DaemonConfig, GovernorConfig, HooksConfig, ResourceConfig};
pub use duration::{format_duration_compact, parse_duration_secs};
pub use protocol::{RpcRequest, RpcResponse};
pub use secret::SecretString;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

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
    pub command: Option<String>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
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
    pub meta: BTreeMap<String, String>,
}

/// Lifecycle state of a single arbitrated resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatusKind {
    Idle,
    HeldShared,
    HeldExclusive,
    Dirty,
}

impl fmt::Display for ResourceStatusKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("idle"),
            Self::HeldShared => f.write_str("held_shared"),
            Self::HeldExclusive => f.write_str("held_exclusive"),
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
}
