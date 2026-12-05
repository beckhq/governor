use crate::{AuditEvent, FenceToken, Lease, LeaseMode, PoolSnapshot, ResourceSnapshot, Waiter};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Newline-delimited JSON RPC request sent from CLI/client to the local Governor daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    Shutdown,
    ReloadConfig,
    NextCounter {
        name: String,
        #[serde(default = "default_counter_count")]
        count: u64,
    },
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
        invocation_id: Option<String>,
        #[serde(default)]
        try_only: bool,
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
        #[serde(default)]
        boot_time_secs: Option<u64>,
        #[serde(default)]
        start_time_us: Option<u64>,
        #[serde(default)]
        host_id: Option<String>,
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

fn default_counter_count() -> u64 {
    1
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_listen: Option<String>,
    },
    ShuttingDown,
    ConfigReloaded {
        config_path: Option<String>,
        resources_count: usize,
        pools_count: usize,
        #[serde(default)]
        warnings: Vec<String>,
    },
    CounterAllocated {
        name: String,
        start: u64,
        end: u64,
        count: u64,
    },
    /// Sent immediately when a request is queued (streaming notification for blocking `wait: true`,
    /// or terminal response for non-blocking `enqueue`).
    Queued {
        position: usize,
        waiter: Waiter,
    },
    /// Returned when `try_only: true` (`--no-wait`) and the resource is currently busy.
    Busy {
        resource: String,
        queue_len: usize,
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
        #[serde(default)]
        pools: Vec<PoolSnapshot>,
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
            command: Some("cargo".to_string()),
            invocation_id: Some("inv-1".to_string()),
            try_only: false,
            meta: BTreeMap::from([("pr".to_string(), "42".to_string())]),
            wait: true,
            wait_timeout_secs: Some(60),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RpcRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, req);

        let resp = RpcResponse::Busy {
            resource: "local-pg".to_string(),
            queue_len: 2,
        };
        let rjson = serde_json::to_string(&resp).unwrap();
        let rparsed: RpcResponse = serde_json::from_str(&rjson).unwrap();
        assert_eq!(rparsed, resp);
    }
}
