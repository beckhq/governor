pub mod auth;
pub mod client;
pub mod hooks;
pub mod http;
pub mod paths;
pub mod reaper;
pub mod server;
pub mod storage;
pub mod web;

pub use auth::{
    CallerContext, ResolvedAuthToken, authenticate_bearer, authorize_request, generate_token,
    load_token_from_file, resolve_auth_tokens,
};
pub use client::{
    DEFAULT_RPC_TIMEOUT, DaemonClient, HOOK_RPC_TIMEOUT, ensure_daemon_running,
    spawn_detached_daemon,
};
pub use hooks::{HookContext, HookEvent, HookOutcome, run_hook, sanitize_hook_meta_key};
pub use paths::{
    RuntimePaths, current_hostname, default_state_dir, default_user_config_path, expand_tilde,
    load_config, resolve_host_id, resolve_runtime_paths, resolve_runtime_paths_with_state_dir,
};
pub use reaper::{
    ReapResult, capture_tracked_pgid, capture_tracked_pgid_with_host, current_boot_time_secs,
    is_pgid_alive, is_safe_target_pgid, process_start_time_us, reap_owned_child_pgid, reap_pgid,
    reap_pgids, reap_tracked_pgid, reap_tracked_pgid_for_host, reap_tracked_pgids,
    reap_tracked_pgids_for_host, validate_pgid_attachment, validate_pgid_attachment_for_host,
};
pub use server::{DaemonServer, RunningDaemon};
pub use storage::{
    AuditLog, StateDirLock, StorageError, ensure_existing_dir, ensure_private_dir,
    load_engine_state, read_pid_file, save_engine_state, write_atomic_private, write_pid_file,
};

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("daemon already running on socket `{0}`")]
    AlreadyRunning(PathBuf),
    #[error("daemon is not running at `{0}`: {1}")]
    NotRunning(PathBuf, String),
    #[error("daemon did not become ready at `{0}` within timeout")]
    StartupTimeout(PathBuf),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use governor_core::{
        FenceToken, GovernorConfig, LeaseMode, ResourceStatusKind, RpcRequest, RpcResponse,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    fn test_paths(dir: &tempfile::TempDir) -> RuntimePaths {
        let sock = dir.path().join("state").join("governor.sock");
        resolve_runtime_paths(Some(&sock), &GovernorConfig::default())
    }

    fn base_acquire(resource: &str, owner: &str, mode: LeaseMode) -> RpcRequest {
        RpcRequest::Acquire {
            resource: resource.into(),
            owner: owner.into(),
            mode,
            priority: 0,
            ttl_secs: Some(300),
            max_shared_readers: None,
            command: None,
            invocation_id: None,
            try_only: false,
            meta: BTreeMap::new(),
            wait: false,
            wait_timeout_secs: None,
        }
    }

    #[tokio::test]
    async fn duplicate_daemon_on_same_state_dir_is_rejected_by_flock() {
        let dir = tempfile::tempdir().unwrap();
        let paths1 = test_paths(&dir);
        let mut paths2 = paths1.clone();
        paths2.socket_path = dir.path().join("second.sock");

        let d1 = DaemonServer::start_background(GovernorConfig::default(), paths1)
            .await
            .unwrap();
        let err = DaemonServer::bind(GovernorConfig::default(), paths2)
            .await
            .err()
            .expect("second daemon sharing state_dir must fail");
        assert!(matches!(
            err,
            DaemonError::Storage(StorageError::StateLocked(_))
        ));

        d1.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn uds_daemon_end_to_end_acquire_stream_verify_release_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&paths.socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(matches!(
            client.ping().await.unwrap(),
            RpcResponse::Pong { .. }
        ));

        let lease1 = match client
            .request(&base_acquire("build-tree", "lane-1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted, got {other:?}"),
        };
        assert_eq!(lease1.fence, FenceToken(1));

        // try_only returns Busy without enqueueing a ghost waiter!
        let busy = client
            .request(&RpcRequest::Acquire {
                resource: "build-tree".into(),
                owner: "try-only-caller".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                invocation_id: Some("inv-try".into()),
                try_only: true,
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(matches!(busy, RpcResponse::Busy { queue_len: 0, .. }));

        assert!(matches!(
            client
                .request(&RpcRequest::Verify {
                    resource: "build-tree".into(),
                    fence: FenceToken(1),
                })
                .await
                .unwrap(),
            RpcResponse::Verified { valid: true, .. }
        ));
        assert!(matches!(
            client
                .request(&RpcRequest::Verify {
                    resource: "build-tree".into(),
                    fence: FenceToken(99),
                })
                .await
                .unwrap(),
            RpcResponse::Verified { valid: false, .. }
        ));

        // Holder 2 blocks waiting via streaming RPC; verify Queued -> Granted on release.
        let client2 = client.clone();
        let (queued_tx, queued_rx) = tokio::sync::oneshot::channel();
        let waiter_task = tokio::spawn(async move {
            let mut tx = Some(queued_tx);
            client2
                .acquire_streaming(
                    &RpcRequest::Acquire {
                        resource: "build-tree".into(),
                        owner: "lane-2".into(),
                        mode: LeaseMode::Exclusive,
                        priority: 0,
                        ttl_secs: Some(300),
                        max_shared_readers: None,
                        command: None,
                        invocation_id: None,
                        try_only: false,
                        meta: BTreeMap::new(),
                        wait: true,
                        wait_timeout_secs: Some(5),
                    },
                    |pos| {
                        if let Some(sender) = tx.take() {
                            let _ = sender.send(pos);
                        }
                    },
                )
                .await
                .unwrap()
        });

        let pos = tokio::time::timeout(Duration::from_secs(2), queued_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pos, 0);

        let rel = client
            .request(&RpcRequest::Release {
                resource: "build-tree".into(),
                lease_id: lease1.lease_id.clone(),
            })
            .await
            .unwrap();
        assert!(matches!(
            rel,
            RpcResponse::Released {
                promoted_count: 1,
                ..
            }
        ));

        let lease2 = match tokio::time::timeout(Duration::from_secs(2), waiter_task)
            .await
            .unwrap()
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted for waiter, got {other:?}"),
        };
        assert_eq!(lease2.owner, "lane-2");
        assert_eq!(lease2.fence, FenceToken(2));

        client
            .request(&RpcRequest::Release {
                resource: "build-tree".into(),
                lease_id: lease2.lease_id.clone(),
            })
            .await
            .unwrap();
        daemon.shutdown().await.unwrap();

        let daemon2 = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let lease3 = match client
            .request(&base_acquire("build-tree", "lane-3", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted after restart, got {other:?}"),
        };
        assert_eq!(lease3.fence, FenceToken(3));

        let audit = client
            .request(&RpcRequest::Audit {
                resource: Some("build-tree".into()),
                limit: 50,
            })
            .await
            .unwrap();
        match audit {
            RpcResponse::Audit { events } => assert!(events.len() >= 5),
            other => panic!("expected audit, got {other:?}"),
        }

        daemon2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn postcondition_failure_quarantines_dirty_and_on_grant_fires_after_clear() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let marker_flag = dir.path().join("clean.ok");
        let grant_log = dir.path().join("grant.log");

        let toml_str = format!(
            r#"
            [daemon]
            sweep_interval_ms = 50

            [resources.checkout.hooks]
            postcondition = "test -f '{}'"
            on_grant = "printf '%s:%s:%s' \"$GOVERNOR_OWNER\" \"$GOVERNOR_FENCE\" \"$GOVERNOR_META_PR\" > '{}'"
            "#,
            marker_flag.display(),
            grant_log.display(),
        );
        let config = GovernorConfig::from_toml_str(&toml_str).unwrap();

        let daemon = DaemonServer::start_background(config, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let l1 = match client
            .request(&base_acquire("checkout", "lane-1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        let q = client
            .request(&RpcRequest::Acquire {
                resource: "checkout".into(),
                owner: "lane-2".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                meta: BTreeMap::from([("pr".into(), "991".into())]),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(matches!(q, RpcResponse::Queued { position: 0, .. }));

        let rel = client
            .request(&RpcRequest::Release {
                resource: "checkout".into(),
                lease_id: l1.lease_id.clone(),
            })
            .await
            .unwrap();
        assert!(matches!(
            rel,
            RpcResponse::Error { ref code, .. } if code == "postcondition_failed"
        ));

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("checkout".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Dirty);
                assert!(resources[0].active_leases.is_empty());
                assert_eq!(resources[0].queue.len(), 1);
            }
            other => panic!("expected status, got {other:?}"),
        }

        let cleared = client
            .request(&RpcRequest::ClearDirty {
                resource: "checkout".into(),
            })
            .await
            .unwrap();
        assert!(matches!(
            cleared,
            RpcResponse::DirtyCleared {
                promoted_count: 1,
                ..
            }
        ));

        // Wait deterministically for spawned `on_grant` hook to complete (no polling sleeps).
        daemon.wait_hooks_idle().await;
        let got = fs::read_to_string(&grant_log).unwrap_or_default();
        assert_eq!(got, "lane-2:2:991");

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn on_grant_fires_on_immediate_fresh_grant_but_not_idempotent_shared_reacquire() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let grant_log = dir.path().join("immediate-grant.log");

        let toml_str = format!(
            r#"
            [resources.slot-b.hooks]
            on_grant = "printf '%s:%s\n' \"$GOVERNOR_OWNER\" \"$GOVERNOR_FENCE\" >> '{}'"
            "#,
            grant_log.display(),
        );
        let config = GovernorConfig::from_toml_str(&toml_str).unwrap();

        let daemon = DaemonServer::start_background(config, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let req1 = base_acquire("slot-b", "reader-1", LeaseMode::Shared);
        let req2 = base_acquire("slot-b", "reader-2", LeaseMode::Shared);

        assert!(matches!(
            client.request(&req1).await.unwrap(),
            RpcResponse::Granted { .. }
        ));
        assert!(matches!(
            client.request(&req2).await.unwrap(),
            RpcResponse::Granted { .. }
        ));

        // Idempotent re-acquire of reader-1 while reader-2 (fence 2) exists must NOT fire on_grant!
        assert!(matches!(
            client.request(&req1).await.unwrap(),
            RpcResponse::Granted { .. }
        ));

        // Wait deterministically for all spawned `on_grant` hooks to complete (no polling sleeps).
        daemon.wait_hooks_idle().await;
        let lines: Vec<String> = fs::read_to_string(&grant_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(lines.len(), 2);

        // Shut down cleanly (drains connections + hooks) and re-check count == 2.
        daemon.shutdown().await.unwrap();
        let final_lines: Vec<String> = fs::read_to_string(&grant_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(final_lines.len(), 2);
    }

    #[tokio::test]
    async fn bump_promotes_newly_eligible_shared_waiter_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        // Reader 1 holds shared, Writer 1 queues, Reader 2 queues behind Writer 1.
        assert!(matches!(
            client
                .request(&base_acquire("pool", "r1", LeaseMode::Shared))
                .await
                .unwrap(),
            RpcResponse::Granted { .. }
        ));
        assert!(matches!(
            client
                .request(&base_acquire("pool", "w1", LeaseMode::Exclusive))
                .await
                .unwrap(),
            RpcResponse::Queued { position: 0, .. }
        ));
        assert!(matches!(
            client
                .request(&base_acquire("pool", "r2", LeaseMode::Shared))
                .await
                .unwrap(),
            RpcResponse::Queued { position: 1, .. }
        ));

        // Bumping r2 ahead of w1 makes r2 immediately eligible alongside r1!
        assert!(matches!(
            client
                .request(&RpcRequest::QueueBump {
                    resource: "pool".into(),
                    owner: "r2".into(),
                })
                .await
                .unwrap(),
            RpcResponse::Ok { .. }
        ));

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("pool".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].active_leases.len(), 2);
                assert_eq!(resources[0].queue.len(), 1);
                assert_eq!(resources[0].queue[0].owner, "w1");
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn precondition_failure_aborts_grant_and_marks_dirty() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let config = GovernorConfig::from_toml_str(
            r#"
            [resources.slot.hooks]
            precondition = "echo 'tree dirty' >&2; exit 2"
            "#,
        )
        .unwrap();

        let daemon = DaemonServer::start_background(config, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let resp = client
            .request(&base_acquire("slot", "lane-1", LeaseMode::Exclusive))
            .await
            .unwrap();
        assert!(matches!(
            resp,
            RpcResponse::Error { ref code, .. } if code == "precondition_failed"
        ));

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("slot".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Dirty);
                assert_eq!(resources[0].last_fence, FenceToken(0));
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn cancel_lease_promotes_queued_waiter() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let l1 = match client
            .request(&base_acquire("cpu", "holder", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted, got {other:?}"),
        };

        let _ = client
            .request(&base_acquire("cpu", "waiter-2", LeaseMode::Exclusive))
            .await
            .unwrap();

        let cancelled = client
            .request(&RpcRequest::CancelLease {
                resource: "cpu".into(),
                lease_id: Some(l1.lease_id),
                owner: None,
                reason: Some("superseded".into()),
            })
            .await
            .unwrap();
        assert!(matches!(cancelled, RpcResponse::Cancelled { .. }));

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("cpu".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].active_leases.len(), 1);
                assert_eq!(resources[0].active_leases[0].owner, "waiter-2");
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_meta_does_not_trigger_precondition_or_quarantine_healthy_resource() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let config = GovernorConfig::from_toml_str(
            r#"
            [resources.slot.hooks]
            precondition = "true"
            "#,
        )
        .unwrap();

        let daemon = DaemonServer::start_background(config, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let resp = client
            .request(&RpcRequest::Acquire {
                resource: "slot".into(),
                owner: "lane-1".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(60),
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                meta: BTreeMap::from([("a-b".into(), "1".into()), ("a_b".into(), "2".into())]),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            resp,
            RpcResponse::Error { ref code, .. } if code == "duplicate_meta_key"
        ));

        // Resource must remain completely healthy (Idle, not Dirty).
        let st = client
            .request(&RpcRequest::Status {
                resource: Some("slot".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Idle);
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn startup_discards_crash_restored_transient_waiters() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        // Simulate state persisted prior to a crash containing both a transient waiter and an async waiter.
        let mut engine = governor_engine::Engine::new(governor_core::SystemClock);
        engine
            .acquire_or_enqueue(governor_engine::AcquireRequest {
                resource: "slot".into(),
                owner: "holder".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: 300,
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                transient: false,
                meta: BTreeMap::new(),
                actor_token_id: None,
            })
            .unwrap();
        engine
            .acquire_or_enqueue(governor_engine::AcquireRequest {
                resource: "slot".into(),
                owner: "dead-blocking-client".into(),
                mode: LeaseMode::Exclusive,
                priority: 10,
                ttl_secs: 300,
                max_shared_readers: None,
                command: None,
                invocation_id: Some("inv-1".into()),
                try_only: false,
                transient: true,
                meta: BTreeMap::new(),
                actor_token_id: None,
            })
            .unwrap();
        engine
            .acquire_or_enqueue(governor_engine::AcquireRequest {
                resource: "slot".into(),
                owner: "durable-async-lane".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: 300,
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                transient: false,
                meta: BTreeMap::new(),
                actor_token_id: None,
            })
            .unwrap();
        save_engine_state(&paths.state_path, engine.state()).unwrap();

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let q = client
            .request(&RpcRequest::QueueLs {
                resource: "slot".into(),
            })
            .await
            .unwrap();
        match q {
            RpcResponse::Queue { waiters, .. } => {
                assert_eq!(waiters.len(), 1);
                assert_eq!(waiters[0].owner, "durable-async-lane");
            }
            other => panic!("expected queue, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn queue_cancel_only_cancels_exact_removed_invocation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        // Hold exclusive lease.
        let holder = match client
            .request(&base_acquire("slot", "holder", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Two blocking invocations sharing the same owner `lane-dup`.
        let c1 = client.clone();
        let (q1_tx, q1_rx) = tokio::sync::oneshot::channel();
        let t1 = tokio::spawn(async move {
            let mut tx = Some(q1_tx);
            c1.acquire_streaming(
                &RpcRequest::Acquire {
                    resource: "slot".into(),
                    owner: "lane-dup".into(),
                    mode: LeaseMode::Exclusive,
                    priority: 0,
                    ttl_secs: Some(60),
                    max_shared_readers: None,
                    command: None,
                    invocation_id: Some("inv-1".into()),
                    try_only: false,
                    meta: BTreeMap::new(),
                    wait: true,
                    wait_timeout_secs: Some(5),
                },
                |pos| {
                    if let Some(s) = tx.take() {
                        let _ = s.send(pos);
                    }
                },
            )
            .await
            .unwrap()
        });
        q1_rx.await.unwrap();

        let c2 = client.clone();
        let (q2_tx, q2_rx) = tokio::sync::oneshot::channel();
        let t2 = tokio::spawn(async move {
            let mut tx = Some(q2_tx);
            c2.acquire_streaming(
                &RpcRequest::Acquire {
                    resource: "slot".into(),
                    owner: "lane-dup".into(),
                    mode: LeaseMode::Exclusive,
                    priority: 0,
                    ttl_secs: Some(60),
                    max_shared_readers: None,
                    command: None,
                    invocation_id: Some("inv-2".into()),
                    try_only: false,
                    meta: BTreeMap::new(),
                    wait: true,
                    wait_timeout_secs: Some(5),
                },
                |pos| {
                    if let Some(s) = tx.take() {
                        let _ = s.send(pos);
                    }
                },
            )
            .await
            .unwrap()
        });
        q2_rx.await.unwrap();

        // Cancel one waiter by owner -> must cancel ONLY inv-1, leaving inv-2 waiting!
        assert!(matches!(
            client
                .request(&RpcRequest::QueueCancel {
                    resource: "slot".into(),
                    owner: "lane-dup".into(),
                })
                .await
                .unwrap(),
            RpcResponse::Ok { .. }
        ));

        let r1 = tokio::time::timeout(Duration::from_secs(2), t1)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            r1,
            RpcResponse::Error { ref code, .. } if code == "cancelled"
        ));

        // Releasing holder must now grant inv-2 cleanly!
        assert!(matches!(
            client
                .request(&RpcRequest::Release {
                    resource: "slot".into(),
                    lease_id: holder.lease_id,
                })
                .await
                .unwrap(),
            RpcResponse::Released {
                promoted_count: 1,
                ..
            }
        ));
        let r2 = tokio::time::timeout(Duration::from_secs(2), t2)
            .await
            .unwrap()
            .unwrap();
        match r2 {
            RpcResponse::Granted { lease } => {
                assert_eq!(lease.invocation_id.as_deref(), Some("inv-2"));
            }
            other => panic!("expected inv-2 to be granted, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn crash_recovery_quarantines_interrupted_postcondition_release_instead_of_promoting() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        // Simulate state persisted mid-release after `begin_release_reap(..., true)` right before crash,
        // with a durable waiter queued behind it.
        let mut engine = governor_engine::Engine::new(governor_core::SystemClock);
        let l1 = match engine
            .acquire_or_enqueue(governor_engine::AcquireRequest {
                resource: "checkout".into(),
                owner: "holder".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: 300,
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                transient: false,
                meta: BTreeMap::new(),
                actor_token_id: None,
            })
            .unwrap()
        {
            governor_engine::AcquireOutcome::Granted { lease, .. } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        engine
            .acquire_or_enqueue(governor_engine::AcquireRequest {
                resource: "checkout".into(),
                owner: "waiting-next".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: 300,
                max_shared_readers: None,
                command: None,
                invocation_id: None,
                try_only: false,
                transient: false,
                meta: BTreeMap::new(),
                actor_token_id: None,
            })
            .unwrap();
        let _ = engine
            .begin_release_reap("checkout", &l1.lease_id, true)
            .unwrap();
        save_engine_state(&paths.state_path, engine.state()).unwrap();

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        // Startup recovery MUST quarantine Dirty and MUST NOT promote `waiting-next`.
        let st = client
            .request(&RpcRequest::Status {
                resource: Some("checkout".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Dirty);
                assert!(resources[0].active_leases.is_empty());
                assert_eq!(resources[0].queue.len(), 1);
                assert_eq!(resources[0].queue[0].owner, "waiting-next");
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn pool_precondition_fallback_marks_bad_member_dirty_fires_on_dirty_and_grants_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let dirty_log = dir.path().join("dirty.log");
        let sim2_ok = dir.path().join("sim2.ok");
        fs::write(&sim2_ok, "ok").unwrap();

        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon.hooks]
            on_dirty = "printf '%s|%s|%s' \"$GOVERNOR_RESOURCE\" \"$GOVERNOR_POOL\" \"$GOVERNOR_DIRTY_REASON\" > '{}'"

            [resources.sim-1]
            meta = {{ udid = "SIM-1" }}
            [resources.sim-1.hooks]
            precondition = "echo 'sim-1 crashed' >&2; exit 1"

            [resources.sim-2]
            meta = {{ udid = "SIM-2" }}
            [resources.sim-2.hooks]
            precondition = "test -f '{}'"

            [pools.ios-sims]
            members = ["sim-1", "sim-2"]
            strategy = "order"
            "#,
            dirty_log.display(),
            sim2_ok.display()
        ))
        .unwrap();

        let daemon = DaemonServer::start_background(cfg, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let lease = match client
            .request(&base_acquire("ios-sims", "lane-1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected fallback grant on sim-2, got {other:?}"),
        };
        assert_eq!(lease.resource, "sim-2");
        assert_eq!(lease.pool.as_deref(), Some("ios-sims"));
        assert_eq!(
            lease.resource_meta.get("udid").map(String::as_str),
            Some("SIM-2")
        );

        daemon.wait_hooks_idle().await;
        let dirty_txt = fs::read_to_string(&dirty_log).unwrap();
        assert!(dirty_txt.starts_with("sim-1|ios-sims|precondition failed:"));

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("sim-1".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Dirty);
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn live_config_reload_adds_pool_member_promotes_waiter_and_rejects_invalid_toml() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cfg_path = dir.path().join("governor.toml");
        fs::write(
            &cfg_path,
            r#"
            [resources.slot-a]
            meta = { slot = "a" }

            [pools.workers]
            members = ["slot-a"]
            "#,
        )
        .unwrap();
        let (cfg, loaded_path) = load_config(Some(&cfg_path)).unwrap();

        let daemon =
            DaemonServer::start_background_with_config_path(cfg, loaded_path, paths.clone())
                .await
                .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let l1 = match client
            .request(&base_acquire("workers", "lane-1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(l1.resource, "slot-a");

        // Second waiter queues in pool `workers`.
        assert!(matches!(
            client
                .request(&base_acquire("workers", "lane-2", LeaseMode::Exclusive))
                .await
                .unwrap(),
            RpcResponse::Queued { position: 0, .. }
        ));

        // Write invalid config (pool/resource name collision) -> reload must fail without disturbing active lease!
        fs::write(
            &cfg_path,
            r#"
            [resources.workers]
            [pools.workers]
            members = ["slot-a"]
            "#,
        )
        .unwrap();
        let bad_reload = client.request(&RpcRequest::ReloadConfig).await.unwrap();
        assert!(matches!(
            bad_reload,
            RpcResponse::Error { ref code, .. } if code == "config_reload_failed"
        ));
        assert!(matches!(
            client
                .request(&RpcRequest::Verify {
                    resource: "slot-a".into(),
                    fence: l1.fence,
                })
                .await
                .unwrap(),
            RpcResponse::Verified { valid: true, .. }
        ));

        // Now add `slot-b` to pool `workers` + change restart-only `socket` -> reload succeeds with warning and promotes `lane-2`!
        fs::write(
            &cfg_path,
            r#"
            [daemon]
            socket = "/tmp/other-socket.sock"

            [resources.slot-a]
            meta = { slot = "a" }

            [resources.slot-b]
            meta = { slot = "b" }

            [pools.workers]
            members = ["slot-a", "slot-b"]
            "#,
        )
        .unwrap();
        let ok_reload = client.request(&RpcRequest::ReloadConfig).await.unwrap();
        match ok_reload {
            RpcResponse::ConfigReloaded {
                resources_count,
                pools_count,
                warnings,
                ..
            } => {
                assert_eq!(resources_count, 2);
                assert_eq!(pools_count, 1);
                assert!(!warnings.is_empty());
            }
            other => panic!("expected ConfigReloaded, got {other:?}"),
        }

        let st = client
            .request(&RpcRequest::Status {
                resource: Some("slot-b".into()),
            })
            .await
            .unwrap();
        match st {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(resources[0].active_leases.len(), 1);
                assert_eq!(resources[0].active_leases[0].owner, "lane-2");
                assert_eq!(
                    resources[0].active_leases[0].pool.as_deref(),
                    Some("workers")
                );
            }
            other => panic!("expected slot-b promoted, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn watchdog_on_postcondition_fail_stall_hooks_next_counter_and_operator_guard() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let post_fail_log = dir.path().join("postfail.log");
        let stall_log = dir.path().join("stall.log");

        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon]
            sweep_interval_ms = 50
            require_operator_for_admin = true

            [resources.db.hooks]
            postcondition = "echo 'dirty db' >&2; exit 1"
            on_postcondition_fail = "printf '%s:%s' \"$GOVERNOR_EVENT\" \"$GOVERNOR_DIRTY_REASON\" > '{}'"

            [resources.gpu]
            idle_warn_after = "1s"
            [resources.gpu.hooks]
            stall_check = "echo 'gpu idle 0%' >&2; exit 1"
            on_stall = "printf '%s:%s\n' \"$GOVERNOR_FENCE\" \"$GOVERNOR_DIRTY_REASON\" >> '{}'"
            "#,
            post_fail_log.display(),
            stall_log.display()
        ))
        .unwrap();

        let clk = Arc::new(governor_core::FakeClock::new(chrono::Utc::now()));
        let daemon = DaemonServer::start_background_with_clock(
            cfg,
            None,
            paths.clone(),
            Arc::clone(&clk) as Arc<dyn governor_core::Clock>,
        )
        .await
        .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        // NextCounter works for Worker role and is monotonic across calls.
        assert!(matches!(
            client
                .request(&RpcRequest::NextCounter {
                    name: "ports".into(),
                    count: 3,
                })
                .await
                .unwrap(),
            RpcResponse::CounterAllocated {
                start: 1,
                end: 3,
                count: 3,
                ..
            }
        ));

        // require_operator_for_admin = true blocks ClearDirty over UDS!
        assert!(matches!(
            client
                .request(&RpcRequest::ClearDirty {
                    resource: "db".into(),
                })
                .await
                .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        // Postcondition failure fires on_postcondition_fail hook.
        let db_lease = match client
            .request(&base_acquire("db", "w1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        let rel = client
            .request(&RpcRequest::Release {
                resource: "db".into(),
                lease_id: db_lease.lease_id,
            })
            .await
            .unwrap();
        assert!(matches!(
            rel,
            RpcResponse::Error { ref code, .. } if code == "postcondition_failed"
        ));
        daemon.wait_hooks_idle().await;
        let pf = fs::read_to_string(&post_fail_log).unwrap();
        assert!(pf.starts_with("on_postcondition_fail:dirty db"));

        // Acquire gpu and advance FakeClock deterministically past 1s idle_warn_after (zero wall-clock sleep!).
        let _gpu_lease = match client
            .request(&base_acquire("gpu", "w2", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        clk.advance(chrono::Duration::seconds(2));
        daemon.trigger_sweep_now().await;
        daemon.wait_hooks_idle().await;
        let stall_lines: Vec<String> = fs::read_to_string(&stall_log)
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(stall_lines.len(), 1);
        assert!(stall_lines[0].contains("1:gpu idle 0%"));

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn http_refuses_non_loopback_bind_without_auth_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon.http]
            listen = "0.0.0.0:0"
            "#,
        )
        .unwrap();

        let err = DaemonServer::bind(cfg, paths)
            .await
            .err()
            .expect("non-loopback bind without auth tokens must be rejected");
        assert!(matches!(err, DaemonError::Config(msg) if msg.contains("non-loopback")));
    }

    #[tokio::test]
    async fn http_bearer_auth_role_scoping_sse_acquire_disconnect_and_remote_pgid_safety() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let read_tok = generate_token().unwrap();
        let worker_a = generate_token().unwrap();
        let worker_b = generate_token().unwrap();
        let op_tok = generate_token().unwrap();

        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon]
            host_id = "hub-host-a"

            [daemon.http]
            listen = "127.0.0.1:0"

            [[auth.tokens]]
            id = "reader-1"
            role = "read"
            token = "{}"

            [[auth.tokens]]
            id = "worker-a"
            role = "worker"
            token = "{}"

            [[auth.tokens]]
            id = "worker-b"
            role = "worker"
            token = "{}"

            [[auth.tokens]]
            id = "ops-1"
            role = "operator"
            token = "{}"
            "#,
            read_tok.expose(),
            worker_a.expose(),
            worker_b.expose(),
            op_tok.expose(),
        ))
        .unwrap();

        let daemon = DaemonServer::start_background(cfg, paths.clone())
            .await
            .unwrap();
        let addr = daemon.http_addr.expect("http listener bound");
        let base_url = format!("http://{addr}");

        // 1. /v1/health is accessible without auth and contains minimal fields only.
        let health: serde_json::Value = reqwest::get(format!("{base_url}/v1/health"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "ok");
        assert!(health.get("resources").is_none());

        // 2. Unauthenticated client is rejected with unauthorized.
        let unauth = DaemonClient::new_http(&base_url, None).unwrap();
        assert!(matches!(
            unauth.request(&RpcRequest::Ping).await.unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        // 3. Read token can query status/verify/audit, cannot acquire or clear-dirty.
        let c_read = DaemonClient::new_http(&base_url, Some(read_tok)).unwrap();
        assert!(matches!(
            c_read
                .request(&RpcRequest::Status { resource: None })
                .await
                .unwrap(),
            RpcResponse::Status { .. }
        ));
        assert!(matches!(
            c_read
                .request(&base_acquire("gpu", "r1", LeaseMode::Exclusive))
                .await
                .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        // 4. Worker A acquires lease, attaches remote-host PGID; Worker B cannot cancel Worker A's lease.
        let c_wa = DaemonClient::new_http(&base_url, Some(worker_a)).unwrap();
        let c_wb = DaemonClient::new_http(&base_url, Some(worker_b)).unwrap();
        let c_op = DaemonClient::new_http(&base_url, Some(op_tok)).unwrap();

        let lease_a = match c_wa
            .request(&base_acquire("gpu", "lane-a", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(lease_a.actor_token_id.as_deref(), Some("worker-a"));

        // Attach a PGID from a DIFFERENT host_id ("worker-host-b") -> accepted without probing hub /proc.
        assert!(matches!(
            c_wa.request(&RpcRequest::AttachPgid {
                resource: "gpu".into(),
                lease_id: lease_a.lease_id.clone(),
                pgid: 42424,
                boot_time_secs: Some(999999),
                start_time_us: Some(123456),
                host_id: Some("worker-host-b".into()),
            })
            .await
            .unwrap(),
            RpcResponse::PgidAttached { pgid: 42424, .. }
        ));

        // Worker B cannot cancel Worker A's lease (cross-owner cancel requires operator).
        assert!(matches!(
            c_wb.request(&RpcRequest::CancelLease {
                resource: "gpu".into(),
                lease_id: Some(lease_a.lease_id.clone()),
                owner: None,
                reason: Some("hijack".into()),
            })
            .await
            .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        // 5. SSE streaming acquire: Worker B waits over HTTP SSE, then receives Granted when Worker A releases!
        let c_wb_stream = c_wb.clone();
        let (q_tx, q_rx) = tokio::sync::oneshot::channel();
        let sse_task = tokio::spawn(async move {
            let mut tx = Some(q_tx);
            c_wb_stream
                .acquire_streaming(
                    &RpcRequest::Acquire {
                        resource: "gpu".into(),
                        owner: "lane-b".into(),
                        mode: LeaseMode::Exclusive,
                        priority: 0,
                        ttl_secs: Some(300),
                        max_shared_readers: None,
                        command: None,
                        invocation_id: None,
                        try_only: false,
                        meta: BTreeMap::new(),
                        wait: true,
                        wait_timeout_secs: Some(5),
                    },
                    |pos| {
                        if let Some(s) = tx.take() {
                            let _ = s.send(pos);
                        }
                    },
                )
                .await
                .unwrap()
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), q_rx)
                .await
                .unwrap()
                .unwrap(),
            0
        );

        // Also start a second SSE waiter that drops mid-wait -> must clean up its waiter!
        let c_wb_drop = c_wb.clone();
        let (drop_q_tx, drop_q_rx) = tokio::sync::oneshot::channel();
        let drop_task = tokio::spawn(async move {
            let mut tx = Some(drop_q_tx);
            let _ = c_wb_drop
                .acquire_streaming(
                    &RpcRequest::Acquire {
                        resource: "gpu".into(),
                        owner: "lane-drop".into(),
                        mode: LeaseMode::Exclusive,
                        priority: 0,
                        ttl_secs: Some(300),
                        max_shared_readers: None,
                        command: None,
                        invocation_id: Some("drop-inv".into()),
                        try_only: false,
                        meta: BTreeMap::new(),
                        wait: true,
                        wait_timeout_secs: Some(10),
                    },
                    |pos| {
                        if let Some(s) = tx.take() {
                            let _ = s.send(pos);
                        }
                    },
                )
                .await;
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), drop_q_rx)
                .await
                .unwrap()
                .unwrap(),
            1
        );
        drop_task.abort();
        let _ = drop_task.await;

        // Release Worker A's lease -> hub skips remote PGID (no killpg, no dirty quarantine) and promotes Worker B!
        let rel = c_wa
            .request(&RpcRequest::Release {
                resource: "gpu".into(),
                lease_id: lease_a.lease_id.clone(),
            })
            .await
            .unwrap();
        assert!(matches!(
            rel,
            RpcResponse::Released {
                promoted_count: 1,
                ..
            }
        ));

        let lease_b = match tokio::time::timeout(Duration::from_secs(2), sse_task)
            .await
            .unwrap()
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected SSE grant for worker-b, got {other:?}"),
        };
        assert_eq!(lease_b.owner, "lane-b");

        // Operator CAN cancel Worker B's lease and clear dirty.
        assert!(matches!(
            c_op.request(&RpcRequest::CancelLease {
                resource: "gpu".into(),
                lease_id: Some(lease_b.lease_id),
                owner: None,
                reason: Some("operator override".into()),
            })
            .await
            .unwrap(),
            RpcResponse::Cancelled { .. }
        ));

        // Verify audit recorded actor_token_id without leaking raw tokens.
        let audit = c_read
            .request(&RpcRequest::Audit {
                resource: Some("gpu".into()),
                limit: 50,
            })
            .await
            .unwrap();
        let audit_json = serde_json::to_string(&audit).unwrap();
        assert!(audit_json.contains("\"actor_token_id\":\"worker-a\""));
        assert!(audit_json.contains("\"actor_token_id\":\"ops-1\""));

        // Verify embedded Obsidian Studio web console is served at / with strict CSP.
        let ui_resp = reqwest::get(format!("{base_url}/")).await.unwrap();
        assert_eq!(ui_resp.status(), 200);
        let csp = ui_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'self'"));
        let html = ui_resp.text().await.unwrap();
        assert!(html.contains("GOVERNOR"));
        assert!(html.contains("/app.js"));

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn worker_ownership_blocks_cross_actor_renew_release_attach_pgid_and_steal() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let tok_a = generate_token().unwrap();
        let tok_b = generate_token().unwrap();
        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon.http]
            listen = "127.0.0.1:0"

            [[auth.tokens]]
            id = "worker-a"
            role = "worker"
            token = "{}"

            [[auth.tokens]]
            id = "worker-b"
            role = "worker"
            token = "{}"
            "#,
            tok_a.expose(),
            tok_b.expose(),
        ))
        .unwrap();

        let daemon = DaemonServer::start_background(cfg, paths).await.unwrap();
        let base_url = format!("http://{}", daemon.http_addr.unwrap());
        let c_a = DaemonClient::new_http(&base_url, Some(tok_a)).unwrap();
        let c_b = DaemonClient::new_http(&base_url, Some(tok_b)).unwrap();

        let lease_a = match c_a
            .request(&base_acquire(
                "shared-db",
                "same-owner",
                LeaseMode::Exclusive,
            ))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Cross-actor Acquire with same owner + try_only MUST return Busy (no idempotent hijack).
        let mut hijack_acq = base_acquire("shared-db", "same-owner", LeaseMode::Exclusive);
        if let RpcRequest::Acquire { try_only, .. } = &mut hijack_acq {
            *try_only = true;
        }
        assert!(matches!(
            c_b.request(&hijack_acq).await.unwrap(),
            RpcResponse::Busy { .. }
        ));

        // Cross-actor Renew, Release, AttachPgid, CancelLease MUST all be rejected as unauthorized.
        assert!(matches!(
            c_b.request(&RpcRequest::Renew {
                resource: "shared-db".into(),
                lease_id: lease_a.lease_id.clone(),
                ttl_secs: Some(300),
            })
            .await
            .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));
        assert!(matches!(
            c_b.request(&RpcRequest::Release {
                resource: "shared-db".into(),
                lease_id: lease_a.lease_id.clone(),
            })
            .await
            .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));
        assert!(matches!(
            c_b.request(&RpcRequest::AttachPgid {
                resource: "shared-db".into(),
                lease_id: lease_a.lease_id.clone(),
                pgid: 4242,
                boot_time_secs: None,
                start_time_us: None,
                host_id: None,
            })
            .await
            .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));
        assert!(matches!(
            c_b.request(&RpcRequest::CancelLease {
                resource: "shared-db".into(),
                lease_id: None,
                owner: Some("same-owner".into()),
                reason: None,
            })
            .await
            .unwrap(),
            RpcResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        // Original owner worker-a CAN still renew and release cleanly.
        assert!(matches!(
            c_a.request(&RpcRequest::Renew {
                resource: "shared-db".into(),
                lease_id: lease_a.lease_id.clone(),
                ttl_secs: Some(300),
            })
            .await
            .unwrap(),
            RpcResponse::Renewed { .. }
        ));
        assert!(matches!(
            c_a.request(&RpcRequest::Release {
                resource: "shared-db".into(),
                lease_id: lease_a.lease_id,
            })
            .await
            .unwrap(),
            RpcResponse::Released { .. }
        ));

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn forced_cancel_or_expiry_with_remote_pgid_quarantines_dirty_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let worker_tok = generate_token().unwrap();
        let op_tok = generate_token().unwrap();
        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon]
            host_id = "hub-local"

            [daemon.http]
            listen = "127.0.0.1:0"

            [[auth.tokens]]
            id = "worker-1"
            role = "worker"
            token = "{}"

            [[auth.tokens]]
            id = "ops-1"
            role = "operator"
            token = "{}"
            "#,
            worker_tok.expose(),
            op_tok.expose(),
        ))
        .unwrap();

        let clk = Arc::new(governor_core::FakeClock::new(chrono::Utc::now()));
        let daemon = DaemonServer::start_background_with_clock(
            cfg,
            None,
            paths,
            Arc::clone(&clk) as Arc<dyn governor_core::Clock>,
        )
        .await
        .unwrap();
        let base_url = format!("http://{}", daemon.http_addr.unwrap());
        let c_w = DaemonClient::new_http(&base_url, Some(worker_tok)).unwrap();
        let c_op = DaemonClient::new_http(&base_url, Some(op_tok)).unwrap();

        // Case 1: Forced operator cancel with HTTP-attached PGID (even omitting host_id) quarantines Dirty!
        let lease1 = match c_w
            .request(&base_acquire("gpu-cancel", "w1", LeaseMode::Exclusive))
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert!(matches!(
            c_w.request(&RpcRequest::AttachPgid {
                resource: "gpu-cancel".into(),
                lease_id: lease1.lease_id.clone(),
                pgid: 55555,
                boot_time_secs: None,
                start_time_us: None,
                host_id: None,
            })
            .await
            .unwrap(),
            RpcResponse::PgidAttached { pgid: 55555, .. }
        ));
        // Enqueue waiter w2 behind w1.
        assert!(matches!(
            c_w.request(&base_acquire("gpu-cancel", "w2", LeaseMode::Exclusive))
                .await
                .unwrap(),
            RpcResponse::Queued { position: 0, .. }
        ));
        // Operator cancels w1 -> remote PGID cannot be reaped locally -> resource MUST be Dirty, w2 NOT promoted!
        assert!(matches!(
            c_op.request(&RpcRequest::CancelLease {
                resource: "gpu-cancel".into(),
                lease_id: Some(lease1.lease_id),
                owner: None,
                reason: Some("forced".into()),
            })
            .await
            .unwrap(),
            RpcResponse::Cancelled { .. }
        ));
        let st1 = c_op
            .request(&RpcRequest::Status {
                resource: Some("gpu-cancel".into()),
            })
            .await
            .unwrap();
        match st1 {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(
                    resources[0].status,
                    governor_core::ResourceStatusKind::Dirty
                );
                assert!(resources[0].active_leases.is_empty());
                assert_eq!(resources[0].queue.len(), 1);
            }
            other => panic!("expected status, got {other:?}"),
        }

        // Case 2: TTL expiry with HTTP-attached PGID also quarantines Dirty fail-closed!
        let mut short_acq = base_acquire("gpu-expire", "w1", LeaseMode::Exclusive);
        if let RpcRequest::Acquire { ttl_secs, .. } = &mut short_acq {
            *ttl_secs = Some(10);
        }
        let lease2 = match c_w.request(&short_acq).await.unwrap() {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert!(matches!(
            c_w.request(&RpcRequest::AttachPgid {
                resource: "gpu-expire".into(),
                lease_id: lease2.lease_id,
                pgid: 66666,
                boot_time_secs: None,
                start_time_us: None,
                host_id: Some("hub-local".into()), // spoofed hub host_id still forced remote over HTTP!
            })
            .await
            .unwrap(),
            RpcResponse::PgidAttached { pgid: 66666, .. }
        ));
        assert!(matches!(
            c_w.request(&base_acquire("gpu-expire", "w2", LeaseMode::Exclusive))
                .await
                .unwrap(),
            RpcResponse::Queued { position: 0, .. }
        ));
        clk.advance(chrono::Duration::seconds(11));
        daemon.trigger_sweep_now().await;

        let st2 = c_op
            .request(&RpcRequest::Status {
                resource: Some("gpu-expire".into()),
            })
            .await
            .unwrap();
        match st2 {
            RpcResponse::Status { resources, .. } => {
                assert_eq!(
                    resources[0].status,
                    governor_core::ResourceStatusKind::Dirty
                );
                assert!(resources[0].active_leases.is_empty());
                assert_eq!(resources[0].queue.len(), 1);
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn http_host_origin_and_body_limit_guards_protect_loopback_listener() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon.http]
            listen = "127.0.0.1:0"
            "#,
        )
        .unwrap();

        let daemon = DaemonServer::start_background(cfg, paths).await.unwrap();
        let addr = daemon.http_addr.unwrap();
        let base_url = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. Forged non-loopback Host header (DNS rebinding) -> 403 Forbidden.
        let rebind = http
            .post(format!("{base_url}/v1/rpc"))
            .header("host", "evil.example:7331")
            .json(&RpcRequest::Ping)
            .send()
            .await
            .unwrap();
        assert_eq!(rebind.status(), 403);

        // 2. Cross-origin Origin header (browser CSRF) -> 403 Forbidden.
        let csrf = http
            .post(format!("{base_url}/v1/rpc"))
            .header("origin", "https://evil.example")
            .json(&RpcRequest::Ping)
            .send()
            .await
            .unwrap();
        assert_eq!(csrf.status(), 403);

        // 3. Same-origin loopback Origin -> 200 OK.
        let ok = http
            .post(format!("{base_url}/v1/rpc"))
            .header("origin", &base_url)
            .json(&RpcRequest::Ping)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);

        // 4. Oversized >1 MiB body -> 413 Payload Too Large.
        let huge = vec![b'a'; 1024 * 1024 + 64];
        let too_big = http
            .post(format!("{base_url}/v1/rpc"))
            .header("content-type", "application/json")
            .body(huge)
            .send()
            .await
            .unwrap();
        assert_eq!(too_big.status(), 413);

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_reload_serializes_cleanly_with_active_acquires() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cfg_path = dir.path().join("governor.toml");
        fs::write(
            &cfg_path,
            r#"
            [resources.slot-1]
            [pools.p]
            members = ["slot-1"]
            "#,
        )
        .unwrap();
        let (cfg, loaded) = load_config(Some(&cfg_path)).unwrap();
        let daemon = DaemonServer::start_background_with_config_path(cfg, loaded, paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let c_reload = client.clone();
        let reload_task = tokio::spawn(async move {
            for _ in 0..8 {
                let resp = c_reload.request(&RpcRequest::ReloadConfig).await.unwrap();
                assert!(matches!(resp, RpcResponse::ConfigReloaded { .. }));
            }
        });

        let c_work = client.clone();
        let work_task = tokio::spawn(async move {
            let mut last_fence = 0u64;
            for i in 0..10 {
                let lease = match c_work
                    .request(&base_acquire("p", &format!("w-{i}"), LeaseMode::Exclusive))
                    .await
                    .unwrap()
                {
                    RpcResponse::Granted { lease } => lease,
                    other => panic!("expected grant, got {other:?}"),
                };
                assert!(lease.fence.0 > last_fence);
                last_fence = lease.fence.0;
                assert!(matches!(
                    c_work
                        .request(&RpcRequest::Release {
                            resource: lease.resource,
                            lease_id: lease.lease_id,
                        })
                        .await
                        .unwrap(),
                    RpcResponse::Released { .. }
                ));
            }
        });

        reload_task.await.unwrap();
        work_task.await.unwrap();
        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn remote_quarantine_propagates_pool_mode_and_metadata_to_on_dirty_hook() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let dirty_log = dir.path().join("remote-dirty.log");
        let worker_tok = generate_token().unwrap();
        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [daemon]
            host_id = "hub-local"

            [daemon.http]
            listen = "127.0.0.1:0"

            [[auth.tokens]]
            id = "worker-1"
            role = "worker"
            token = "{}"

            [resources.sim-0]

            [pools.sims]
            members = ["sim-0"]
            [pools.sims.hooks]
            on_dirty = "printf '%s|%s|%s' \"$GOVERNOR_POOL\" \"$GOVERNOR_MODE\" \"$GOVERNOR_META_JOB_ID\" > '{}'"
            "#,
            worker_tok.expose(),
            dirty_log.display(),
        ))
        .unwrap();

        let clk = Arc::new(governor_core::FakeClock::new(chrono::Utc::now()));
        let daemon = DaemonServer::start_background_with_clock(
            cfg,
            None,
            paths,
            Arc::clone(&clk) as Arc<dyn governor_core::Clock>,
        )
        .await
        .unwrap();
        let base_url = format!("http://{}", daemon.http_addr.unwrap());
        let c_w = DaemonClient::new_http(&base_url, Some(worker_tok)).unwrap();

        let mut req = base_acquire("sims", "w1", LeaseMode::Shared);
        if let RpcRequest::Acquire { ttl_secs, meta, .. } = &mut req {
            *ttl_secs = Some(10);
            meta.insert("job-id".into(), "build-99".into());
        }
        let lease = match c_w.request(&req).await.unwrap() {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };
        assert_eq!(lease.pool.as_deref(), Some("sims"));

        assert!(matches!(
            c_w.request(&RpcRequest::AttachPgid {
                resource: lease.resource.clone(),
                lease_id: lease.lease_id.clone(),
                pgid: 77777,
                boot_time_secs: None,
                start_time_us: None,
                host_id: Some("remote-worker-1".into()),
            })
            .await
            .unwrap(),
            RpcResponse::PgidAttached { pgid: 77777, .. }
        ));

        // Expire the lease -> PendingReap carries pool/mode/meta -> remote quarantine fires pool's on_dirty!
        clk.advance(chrono::Duration::seconds(11));
        daemon.trigger_sweep_now().await;
        daemon.wait_hooks_idle().await;

        let captured = fs::read_to_string(&dirty_log).expect("pool on_dirty hook should have run");
        assert_eq!(captured, "sims|shared|build-99");

        daemon.shutdown().await.unwrap();
    }
}
