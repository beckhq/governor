pub mod client;
pub mod hooks;
pub mod paths;
pub mod reaper;
pub mod server;
pub mod storage;

pub use client::{DaemonClient, ensure_daemon_running, spawn_detached_daemon};
pub use hooks::{HookContext, HookEvent, HookOutcome, run_hook, sanitize_meta_key};
pub use paths::{
    RuntimePaths, default_state_dir, default_user_config_path, expand_tilde, load_config,
    resolve_runtime_paths,
};
pub use reaper::{ReapResult, is_pgid_alive, is_safe_target_pgid, reap_pgid, reap_pgids};
pub use server::{DaemonServer, RunningDaemon};
pub use storage::{
    AuditLog, StorageError, ensure_private_dir, load_engine_state, read_pid_file,
    save_engine_state, write_atomic_private, write_pid_file,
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
        let sock = dir.path().join("governor.sock");
        resolve_runtime_paths(Some(&sock), &GovernorConfig::default())
    }

    #[tokio::test]
    async fn uds_daemon_end_to_end_acquire_stream_verify_release_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        // Socket must be 0600 on Unix.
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

        // Ping succeeds.
        assert!(matches!(
            client.ping().await.unwrap(),
            RpcResponse::Pong { .. }
        ));

        // Holder 1 acquires exclusive lease.
        let lease1 = match client
            .request(&RpcRequest::Acquire {
                resource: "build-tree".into(),
                owner: "lane-1".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: Some("cargo build".into()),
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted, got {other:?}"),
        };
        assert_eq!(lease1.fence, FenceToken(1));

        // Verify valid fence 1, invalid fence 99.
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

        // Holder 2 blocks waiting via streaming RPC; verify it receives Queued then Granted on release!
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

        // Release holder 1 -> wakes holder 2 with fence 2.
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

        // Release holder 2, shut down daemon, restart it, and verify fence continues at 3!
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
            .request(&RpcRequest::Acquire {
                resource: "build-tree".into(),
                owner: "lane-3".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted after restart, got {other:?}"),
        };
        assert_eq!(lease3.fence, FenceToken(3));

        // Audit log contains persisted events across restart.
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
            .request(&RpcRequest::Acquire {
                resource: "checkout".into(),
                owner: "lane-1".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected grant, got {other:?}"),
        };

        // Enqueue lane-2 with metadata.
        let q = client
            .request(&RpcRequest::Acquire {
                resource: "checkout".into(),
                owner: "lane-2".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::from([("pr".into(), "991".into())]),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(matches!(q, RpcResponse::Queued { position: 0, .. }));

        // Release lane-1 while marker_flag is missing -> postcondition fails, resource quarantined Dirty!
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

        // Status shows Dirty and lane-2 was NOT promoted onto dirty state.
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

        // Clear dirty -> promotes lane-2 and fires on_grant hook with sanitized meta!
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

        // Poll briefly for async on_grant hook file write for promoted lane-2.
        let mut got = String::new();
        for _ in 0..40 {
            if let Ok(content) = fs::read_to_string(&grant_log)
                && content == "lane-2:2:991"
            {
                got = content;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(got, "lane-2:2:991");

        daemon.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn on_grant_fires_on_immediate_fresh_grant_but_not_idempotent_reacquire() {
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

        let req = RpcRequest::Acquire {
            resource: "slot-b".into(),
            owner: "lane-1".into(),
            mode: LeaseMode::Exclusive,
            priority: 0,
            ttl_secs: Some(300),
            max_shared_readers: None,
            command: None,
            meta: BTreeMap::new(),
            wait: false,
            wait_timeout_secs: None,
        };

        // First call grants immediately -> on_grant must fire once.
        assert!(matches!(
            client.request(&req).await.unwrap(),
            RpcResponse::Granted { .. }
        ));

        let mut lines = Vec::new();
        for _ in 0..40 {
            if let Ok(content) = fs::read_to_string(&grant_log) {
                lines = content.lines().map(String::from).collect();
                if !lines.is_empty() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(lines, vec!["lane-1:1"]);

        // Second idempotent call returns same lease -> must NOT fire on_grant a second time.
        assert!(matches!(
            client.request(&req).await.unwrap(),
            RpcResponse::Granted { .. }
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let content_after = fs::read_to_string(&grant_log).unwrap();
        let lines_after: Vec<&str> = content_after.lines().collect();
        assert_eq!(lines_after, vec!["lane-1:1"]);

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
            .request(&RpcRequest::Acquire {
                resource: "slot".into(),
                owner: "lane-1".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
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
    async fn cancel_lease_and_waiter_disconnect_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);

        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let l1 = match client
            .request(&RpcRequest::Acquire {
                resource: "cpu".into(),
                owner: "holder".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: Some("sleep 10".into()),
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
            .await
            .unwrap()
        {
            RpcResponse::Granted { lease } => lease,
            other => panic!("expected granted, got {other:?}"),
        };

        // Enqueue waiter-2 asynchronously, then cancel active holder -> waiter-2 gets promoted!
        let _ = client
            .request(&RpcRequest::Acquire {
                resource: "cpu".into(),
                owner: "waiter-2".into(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: Some(300),
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::new(),
                wait: false,
                wait_timeout_secs: None,
            })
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
}
