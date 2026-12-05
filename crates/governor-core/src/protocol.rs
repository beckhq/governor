use crate::{AuditEvent, FenceToken, Lease, LeaseMode, ResourceSnapshot, Waiter};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Newline-delimited JSON RPC request sent from CLI/client to the local Governor daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    Shutdown,
    Acquire {
        resource: String,
        owner: String,
        mode: LeaseMode,
        #[serde(default)]
        priority: i32,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        max_shared_readers: Option<usize>,
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        meta: BTreeMap<String, String>,
        #[serde(default)]
        wait: bool,
        #[serde(default)]
        wait_timeout_secs: Option<u64>,
    },
    Renew {
        resource: String,
        lease_id: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    Release {
        resource: String,
        lease_id: String,
    },
    CancelLease {
        resource: String,
        #[serde(default)]
        lease_id: Option<String>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    AttachPgid {
        resource: String,
        lease_id: String,
        pgid: i32,
    },
    Verify {
        resource: String,
        fence: FenceToken,
    },
    Status {
        #[serde(default)]
        resource: Option<String>,
    },
    QueueLs {
        resource: String,
    },
    QueueBump {
        resource: String,
        owner: String,
    },
    QueueReorder {
        resource: String,
        order: Vec<String>,
    },
    QueueCancel {
        resource: String,
        owner: String,
    },
    ClearDirty {
        resource: String,
    },
    Audit {
        #[serde(default)]
        resource: Option<String>,
        #[serde(default = "default_audit_limit")]
        limit: usize,
    },
}

fn default_audit_limit() -> usize {
    50
}

/// Newline-delimited JSON RPC response returned by the local Governor daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RpcResponse {
    Pong {
        pid: u32,
        version: String,
        socket: String,
        state_dir: String,
        uptime_secs: u64,
    },
    ShuttingDown,
    /// Sent immediately when a request is queued (streaming notification for blocking `wait: true`,
    /// or terminal response for non-blocking `wait: false`).
    Queued {
        position: usize,
        waiter: Waiter,
    },
    Granted {
        lease: Lease,
    },
    Renewed {
        lease: Lease,
    },
    Released {
        resource: String,
        lease_id: String,
        promoted_count: usize,
    },
    Cancelled {
        resource: String,
        owner: Option<String>,
        lease_id: Option<String>,
        reaped_pgids: Vec<i32>,
    },
    PgidAttached {
        resource: String,
        lease_id: String,
        pgid: i32,
    },
    Verified {
        resource: String,
        fence: FenceToken,
        valid: bool,
    },
    Status {
        resources: Vec<ResourceSnapshot>,
    },
    Queue {
        resource: String,
        waiters: Vec<Waiter>,
    },
    Ok {
        message: String,
    },
    DirtyCleared {
        resource: String,
        promoted_count: usize,
    },
    Audit {
        events: Vec<AuditEvent>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_request_and_response_roundtrip() {
        let req = RpcRequest::Acquire {
            resource: "local-pg".to_string(),
            owner: "lane:test".to_string(),
            mode: LeaseMode::Shared,
            priority: 5,
            ttl_secs: Some(300),
            max_shared_readers: Some(2),
            command: Some("cargo test".to_string()),
            meta: BTreeMap::from([("pr".to_string(), "42".to_string())]),
            wait: true,
            wait_timeout_secs: Some(60),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RpcRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, req);

        let resp = RpcResponse::Verified {
            resource: "local-pg".to_string(),
            fence: FenceToken(7),
            valid: true,
        };
        let rjson = serde_json::to_string(&resp).unwrap();
        let rparsed: RpcResponse = serde_json::from_str(&rjson).unwrap();
        assert_eq!(rparsed, resp);
    }
}
