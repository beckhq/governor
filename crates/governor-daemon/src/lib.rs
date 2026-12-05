pub mod client;
pub mod hooks;
pub mod paths;
pub mod reaper;
pub mod server;
pub mod storage;

pub use client::{
    DEFAULT_RPC_TIMEOUT, DaemonClient, HOOK_RPC_TIMEOUT, ensure_daemon_running,
    spawn_detached_daemon,
};
pub use hooks::{HookContext, HookEvent, HookOutcome, run_hook, sanitize_hook_meta_key};
pub use paths::{
    RuntimePaths, default_state_dir, default_user_config_path, expand_tilde, load_config,
    resolve_runtime_paths, resolve_runtime_paths_with_state_dir,
};
pub use reaper::{
    ReapResult, capture_tracked_pgid, current_boot_time_secs, is_pgid_alive, is_safe_target_pgid,
    process_start_time_us, reap_pgid, reap_pgids, reap_tracked_pgid, reap_tracked_pgids,
    validate_pgid_attachment,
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
            RpcResponse::Status { resources } => {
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
            RpcResponse::Status { resources } => {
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
            RpcResponse::Status { resources } => {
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
            RpcResponse::Status { resources } => {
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
            RpcResponse::Status { resources } => {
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
            RpcResponse::Status { resources } => {
                assert_eq!(resources[0].status, ResourceStatusKind::Dirty);
                assert!(resources[0].active_leases.is_empty());
                assert_eq!(resources[0].queue.len(), 1);
                assert_eq!(resources[0].queue[0].owner, "waiting-next");
            }
            other => panic!("expected status, got {other:?}"),
        }

        daemon.shutdown().await.unwrap();
    }
}
