use governor_core::{GovernorConfig, LeaseMode, RpcRequest, RpcResponse};
use governor_daemon::{DaemonClient, reap_pgid};
use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Duration;
use tokio::process::Command;

pub struct RunOptions {
    pub resource: String,
    pub mode: LeaseMode,
    pub max_shared_readers: Option<usize>,
    pub owner: String,
    pub ttl_secs: Option<u64>,
    pub priority: i32,
    pub no_wait: bool,
    pub wait_timeout_secs: Option<u64>,
    pub meta: BTreeMap<String, String>,
    pub cmd: Vec<String>,
    pub json: bool,
}

/// Executes a wrapped child command under a Governor lease with automatic heartbeating,
/// `GOVERNOR_*` environment export, POSIX process-group isolation (`setpgid`), strict PGID-only
/// signal/cancel reaping, and fail-closed `postcondition` release.
pub async fn execute_run(
    client: &DaemonClient,
    config: &GovernorConfig,
    opts: RunOptions,
) -> ExitCode {
    let command_summary = opts.cmd.join(" ");
    let req = RpcRequest::Acquire {
        resource: opts.resource.clone(),
        owner: opts.owner.clone(),
        mode: opts.mode,
        priority: opts.priority,
        ttl_secs: opts.ttl_secs,
        max_shared_readers: opts.max_shared_readers,
        command: Some(command_summary),
        meta: opts.meta.clone(),
        wait: !opts.no_wait,
        wait_timeout_secs: opts.wait_timeout_secs,
    };

    let acquire_resp = if opts.no_wait {
        client.request(&req).await
    } else {
        let res_name = opts.resource.clone();
        let quiet_json = opts.json;
        client
            .acquire_streaming(&req, move |pos| {
                if !quiet_json {
                    eprintln!(
                        "governor: queued for `{res_name}` (position {pos}), waiting for slot..."
                    );
                }
            })
            .await
    };

    let lease = match acquire_resp {
        Ok(RpcResponse::Granted { lease }) => lease,
        Ok(RpcResponse::Queued { position, waiter }) => {
            if opts.json {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "status": "queued",
                        "position": position,
                        "waiter": waiter,
                    })
                );
            } else {
                eprintln!(
                    "governor: resource `{}` is busy (queued at position {position}; --no-wait set)",
                    opts.resource
                );
            }
            return ExitCode::from(75);
        }
        Ok(RpcResponse::Error { code, message }) => {
            emit_error(opts.json, &code, &message);
            return ExitCode::from(1);
        }
        Ok(other) => {
            emit_error(
                opts.json,
                "unexpected_response",
                &format!("unexpected daemon response: {other:?}"),
            );
            return ExitCode::from(1);
        }
        Err(err) => {
            emit_error(opts.json, "daemon_error", &err.to_string());
            return ExitCode::from(1);
        }
    };

    let effective_ttl_secs = (lease.expires_at - lease.granted_at).num_seconds().max(3) as u64;
    let renew_every = Duration::from_secs((effective_ttl_secs / 3).max(1));

    let (program, args) = match opts.cmd.split_first() {
        Some(pair) => pair,
        None => {
            let _ = client
                .request(&RpcRequest::Release {
                    resource: lease.resource.clone(),
                    lease_id: lease.lease_id.clone(),
                })
                .await;
            emit_error(opts.json, "empty_command", "no command provided after `--`");
            return ExitCode::from(2);
        }
    };

    let mut child_cmd = Command::new(program);
    child_cmd
        .args(args)
        .env("GOVERNOR_RESOURCE", &lease.resource)
        .env("GOVERNOR_LEASE_ID", &lease.lease_id)
        .env("GOVERNOR_FENCE", lease.fence.to_string())
        .env("GOVERNOR_OWNER", &lease.owner)
        .env("GOVERNOR_MODE", lease.mode.to_string());

    #[cfg(unix)]
    {
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the child command tree
        // in its own POSIX process group so reaping affects ONLY this invocation.
        unsafe {
            child_cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = match child_cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let _ = client
                .request(&RpcRequest::Release {
                    resource: lease.resource.clone(),
                    lease_id: lease.lease_id.clone(),
                })
                .await;
            emit_error(
                opts.json,
                "spawn_failed",
                &format!("failed to spawn `{program}`: {err}"),
            );
            return ExitCode::from(127);
        }
    };

    let child_pgid = child.id().map(|pid| pid as i32);
    if let Some(pgid) = child_pgid {
        let _ = client
            .request(&RpcRequest::AttachPgid {
                resource: lease.resource.clone(),
                lease_id: lease.lease_id.clone(),
                pgid,
            })
            .await;
    }

    // Background heartbeat renewal task while child runs.
    let (hb_stop_tx, mut hb_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hb_client = client.clone();
    let hb_resource = lease.resource.clone();
    let hb_lease_id = lease.lease_id.clone();
    let hb_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(renew_every);
        interval.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let resp = hb_client.request(&RpcRequest::Renew {
                        resource: hb_resource.clone(),
                        lease_id: hb_lease_id.clone(),
                        ttl_secs: Some(effective_ttl_secs),
                    }).await;
                    if matches!(resp, Ok(RpcResponse::Error { .. })) {
                        break;
                    }
                }
                _ = &mut hb_stop_rx => break,
            }
        }
    });

    let grace = Duration::from_secs(config.effective_reap_grace_secs(&lease.resource));

    let exit_code = tokio::select! {
        status_res = child.wait() => {
            let _ = hb_stop_tx.send(());
            let _ = hb_task.await;

            // Ensure any stray background grandchildren inside this child's PGID are cleanly reaped
            // if the lease holder spawned detached sub-processes in the same PGID.
            if let Some(pgid) = child_pgid {
                let _ = reap_pgid(pgid, grace).await;
            }

            let release_resp = client.request(&RpcRequest::Release {
                resource: lease.resource.clone(),
                lease_id: lease.lease_id.clone(),
            }).await;

            if let Ok(RpcResponse::Error { code, message }) = release_resp {
                emit_error(opts.json, &code, &message);
                return ExitCode::from(1);
            }

            match status_res {
                Ok(status) => status.code().unwrap_or(1) as u8,
                Err(err) => {
                    emit_error(opts.json, "wait_failed", &err.to_string());
                    1
                }
            }
        }
        sig = wait_for_termination_signal() => {
            let _ = hb_stop_tx.send(());
            let _ = hb_task.await;

            if let Some(pgid) = child_pgid {
                let _ = reap_pgid(pgid, grace).await;
            }
            let _ = child.wait().await;
            let _ = client.request(&RpcRequest::CancelLease {
                resource: lease.resource.clone(),
                lease_id: Some(lease.lease_id.clone()),
                owner: None,
                reason: Some(format!("interrupted by signal {sig}")),
            }).await;

            128u8.saturating_add(sig)
        }
    };

    ExitCode::from(exit_code)
}

async fn wait_for_termination_signal() -> u8 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => 2,
                    _ = term.recv() => 15,
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
                2
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        2
    }
}

fn emit_error(json: bool, code: &str, message: &str) {
    if json {
        eprintln!(
            "{}",
            serde_json::json!({
                "status": "error",
                "code": code,
                "message": message,
            })
        );
    } else {
        eprintln!("governor: {message}");
    }
}
