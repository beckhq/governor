use chrono::Utc;
use governor_core::{
    GovernorConfig, LeaseMode, RpcRequest, RpcResponse, TrackedPgid, validate_meta_keys,
};
use governor_daemon::{
    DaemonClient, ReapResult, capture_tracked_pgid_with_host, reap_owned_child_pgid,
    resolve_host_id,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::process::Command;

static INVOCATION_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct RunOptions {
    pub resource: String,
    pub mode: LeaseMode,
    pub max_shared_readers: Option<usize>,
    pub owner: String,
    pub ttl_secs: Option<u64>,
    pub priority: i32,
    pub no_wait: bool,
    pub wait_timeout_secs: Option<u64>,
    pub max_runtime_secs: Option<u64>,
    pub label: Option<String>,
    pub meta: BTreeMap<String, String>,
    pub cmd: Vec<String>,
    pub json: bool,
}

/// Executes a wrapped child command under a Governor lease with per-invocation serialization,
/// automatic heartbeating + local deadline enforcement, `GOVERNOR_*` environment export,
/// POSIX process-group isolation (`setpgid`), checked durable PGID attachment, strict PGID-only
/// signal/cancel/lease-loss reaping, and fail-closed `Release` confirmation.
pub async fn execute_run(
    client: &DaemonClient,
    config: &GovernorConfig,
    opts: RunOptions,
) -> ExitCode {
    if opts.max_runtime_secs == Some(0) {
        emit_error(
            opts.json,
            "invalid_arguments",
            "--max-runtime must be greater than 0s",
        );
        return ExitCode::from(2);
    }

    let (program, args) = match opts.cmd.split_first() {
        Some(pair) => pair,
        None => {
            emit_error(opts.json, "empty_command", "no command provided after `--`");
            return ExitCode::from(2);
        }
    };

    // Record only the executable basename by default so CLI arguments containing secrets
    // never persist in `engine.json` or `status --json`.
    let command_summary = opts.label.clone().unwrap_or_else(|| {
        Path::new(program)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(program)
            .to_string()
    });

    let invocation_id = format!(
        "run-{}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        INVOCATION_SEQ.fetch_add(1, Ordering::Relaxed)
    );

    let req = RpcRequest::Acquire {
        resource: opts.resource.clone(),
        owner: opts.owner.clone(),
        mode: opts.mode,
        priority: opts.priority,
        ttl_secs: opts.ttl_secs,
        max_shared_readers: opts.max_shared_readers,
        command: Some(command_summary),
        invocation_id: Some(invocation_id),
        try_only: opts.no_wait,
        meta: opts.meta.clone(),
        wait: !opts.no_wait,
        wait_timeout_secs: opts.wait_timeout_secs,
    };

    let acq_sent_at = tokio::time::Instant::now();
    let saw_queued = Arc::new(AtomicBool::new(false));
    let acquire_resp = if opts.no_wait {
        client.request(&req).await
    } else {
        let res_name = opts.resource.clone();
        let quiet_json = opts.json;
        let queued_flag = Arc::clone(&saw_queued);
        client
            .acquire_streaming(&req, move |pos| {
                queued_flag.store(true, Ordering::Relaxed);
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
        Ok(RpcResponse::Busy {
            resource,
            queue_len,
        }) => {
            if opts.json {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "status": "busy",
                        "resource": resource,
                        "queue_len": queue_len,
                    })
                );
            } else {
                eprintln!(
                    "governor: resource `{resource}` is busy (queue_len={queue_len}; --no-wait set)"
                );
            }
            return ExitCode::from(75);
        }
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

    // Derive TTL strictly from the hub's own `(expires_at - granted_at)` delta and anchor
    // enforcement on local monotonic `tokio::time::Instant` so worker/hub wall-clock skew
    // never causes false immediate expiry or missed local deadlines.
    let granted_duration = (lease.expires_at - lease.granted_at)
        .to_std()
        .unwrap_or(Duration::ZERO);
    let granted_ttl_secs = (lease.expires_at - lease.granted_at).num_seconds().max(1) as u64;
    let renew_every = if client.is_remote() {
        // Cap remote HTTP heartbeat cadence at 15s so forced cancellations are detected promptly.
        Duration::from_millis((granted_ttl_secs * 1000 / 3).clamp(250, 15_000))
    } else {
        Duration::from_millis((granted_ttl_secs * 1000 / 3).max(250))
    };
    let grace = Duration::from_secs(config.effective_reap_grace_secs(&lease.resource));
    // For delayed queued grants, the hub minted the lease at an unknown earlier instant before
    // SSE/UDS delivery completed. Renew BEFORE spawning the child so we anchor a strictly
    // conservative local monotonic deadline (`renew_sent_at + renewed_dur`) and fail closed
    // immediately if the lease was already lost or expired in transit.
    let initial_deadline = if saw_queued.load(Ordering::Relaxed) {
        let renew_sent_at = tokio::time::Instant::now();
        let renew_req = RpcRequest::Renew {
            resource: lease.resource.clone(),
            lease_id: lease.lease_id.clone(),
            ttl_secs: Some(granted_ttl_secs),
        };
        match client.request(&renew_req).await {
            Ok(RpcResponse::Renewed { lease: renewed }) => {
                let renewed_dur = renewed
                    .last_activity_at
                    .and_then(|t| (renewed.expires_at - t).to_std().ok())
                    .unwrap_or(granted_duration);
                renew_sent_at + renewed_dur
            }
            Ok(RpcResponse::Error { message, .. }) => {
                let _ = client
                    .request(&RpcRequest::CancelLease {
                        resource: lease.resource.clone(),
                        lease_id: Some(lease.lease_id.clone()),
                        owner: None,
                        reason: Some(format!("pre-spawn renewal rejected: {message}")),
                    })
                    .await;
                emit_error(
                    opts.json,
                    "lease_lost",
                    &format!("pre-spawn renewal after queued grant rejected: {message}"),
                );
                return ExitCode::from(1);
            }
            Ok(other) => {
                let _ = client
                    .request(&RpcRequest::CancelLease {
                        resource: lease.resource.clone(),
                        lease_id: Some(lease.lease_id.clone()),
                        owner: None,
                        reason: Some("unexpected pre-spawn renewal response".into()),
                    })
                    .await;
                emit_error(
                    opts.json,
                    "lease_lost",
                    &format!("unexpected pre-spawn renewal response: {other:?}"),
                );
                return ExitCode::from(1);
            }
            Err(err) => {
                let _ = client
                    .request(&RpcRequest::CancelLease {
                        resource: lease.resource.clone(),
                        lease_id: Some(lease.lease_id.clone()),
                        owner: None,
                        reason: Some(format!("pre-spawn renewal failed: {err}")),
                    })
                    .await;
                emit_error(
                    opts.json,
                    "lease_lost",
                    &format!("pre-spawn renewal after queued grant failed: {err}"),
                );
                return ExitCode::from(1);
            }
        }
    } else {
        acq_sent_at + granted_duration
    };

    // Fail closed immediately if the lease already reached its monotonic deadline before spawning.
    if tokio::time::Instant::now() >= initial_deadline {
        let _ = client
            .request(&RpcRequest::CancelLease {
                resource: lease.resource.clone(),
                lease_id: Some(lease.lease_id.clone()),
                owner: None,
                reason: Some("lease expired before child spawn".into()),
            })
            .await;
        emit_error(
            opts.json,
            "lease_lost",
            "lease reached local deadline before spawning child",
        );
        return ExitCode::from(1);
    }

    // Register signal handlers BEFORE spawning the child so no early signal is missed.
    let mut sig_listener = SignalListener::install();

    let mut child_cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && (s.starts_with("GOVERNOR_RESOURCE_META_") || s == "GOVERNOR_POOL")
        {
            child_cmd.env_remove(s);
        }
    }
    child_cmd
        .args(args)
        .env("GOVERNOR_RESOURCE", &lease.resource)
        .env("GOVERNOR_LEASE_ID", &lease.lease_id)
        .env("GOVERNOR_FENCE", lease.fence.to_string())
        .env("GOVERNOR_OWNER", &lease.owner)
        .env("GOVERNOR_MODE", lease.mode.to_string());
    if let Some(pool) = &lease.pool {
        child_cmd.env("GOVERNOR_POOL", pool);
    }
    if let Ok(pairs) = validate_meta_keys(&lease.resource_meta) {
        for (clean_key, val) in pairs {
            child_cmd.env(format!("GOVERNOR_RESOURCE_META_{clean_key}"), val);
        }
    }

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

    let child_started_at = tokio::time::Instant::now();
    let max_runtime_deadline = opts
        .max_runtime_secs
        .map(|secs| child_started_at + Duration::from_secs(secs));

    let local_host_id = resolve_host_id(config);
    let tracked_pgid: Option<TrackedPgid> = child
        .id()
        .map(|pid| capture_tracked_pgid_with_host(pid as i32, Some(local_host_id.clone())));
    if let Some(tracked) = &tracked_pgid {
        let effective_attach_deadline = match max_runtime_deadline {
            Some(mr) => initial_deadline.min(mr),
            None => initial_deadline,
        };
        let rem = remaining_until(effective_attach_deadline);
        let attach_deadline_sleep = tokio::time::sleep(rem);
        tokio::pin!(attach_deadline_sleep);
        let attach_timeout = Duration::from_secs(5).min(rem.max(Duration::from_millis(1)));
        let attach_req = RpcRequest::AttachPgid {
            resource: lease.resource.clone(),
            lease_id: lease.lease_id.clone(),
            pgid: tracked.pgid,
            boot_time_secs: tracked.boot_time_secs,
            start_time_us: tracked.start_time_us,
            host_id: tracked.host_id.clone(),
        };

        let attach_err = tokio::select! {
            _ = &mut attach_deadline_sleep => {
                if max_runtime_deadline.is_some_and(|mr| tokio::time::Instant::now() >= mr) {
                    let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
                    let _ = client.request(&RpcRequest::CancelLease {
                        resource: lease.resource.clone(),
                        lease_id: Some(lease.lease_id.clone()),
                        owner: None,
                        reason: Some("max-runtime exceeded".into()),
                    }).await;
                    emit_error(
                        opts.json,
                        "max_runtime_exceeded",
                        &format!(
                            "child command exceeded --max-runtime ({}s) and was terminated",
                            opts.max_runtime_secs.unwrap_or(0)
                        ),
                    );
                    return ExitCode::from(124);
                }
                Some("lease reached local expiry deadline during PGID attachment".to_string())
            }
            sig = sig_listener.recv() => {
                let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
                let _ = client.request(&RpcRequest::CancelLease {
                    resource: lease.resource.clone(),
                    lease_id: Some(lease.lease_id.clone()),
                    owner: None,
                    reason: Some(format!("interrupted by signal {sig} during PGID attachment")),
                }).await;
                return ExitCode::from(128u8.saturating_add(sig));
            }
            attach_res = client.request_with_timeout(&attach_req, attach_timeout) => {
                match attach_res {
                    Ok(RpcResponse::PgidAttached { .. }) => None,
                    Ok(RpcResponse::Error { message, .. }) => Some(message),
                    Ok(other) => Some(format!("unexpected attach response: {other:?}")),
                    Err(err) => Some(err.to_string()),
                }
            }
        };

        if let Some(reason) = attach_err {
            let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
            let _ = client
                .request(&RpcRequest::CancelLease {
                    resource: lease.resource.clone(),
                    lease_id: Some(lease.lease_id.clone()),
                    owner: None,
                    reason: Some(format!("PGID attachment failed: {reason}")),
                })
                .await;
            emit_error(
                opts.json,
                "pgid_attach_failed",
                &format!("failed to attach PGID to active lease (child terminated): {reason}"),
            );
            return ExitCode::from(1);
        }
    }

    // Background heartbeat renewal task: enforces last acknowledged deadline locally (including
    // during in-flight renewal RPCs) and signals the main runner immediately on lease loss.
    let (hb_stop_tx, mut hb_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (hb_lost_tx, mut hb_lost_rx) = tokio::sync::oneshot::channel::<String>();
    let hb_client = client.clone();
    let hb_resource = lease.resource.clone();
    let hb_lease_id = lease.lease_id.clone();
    let hb_task = tokio::spawn(async move {
        let mut ack_deadline = initial_deadline;
        let mut interval = tokio::time::interval(renew_every);
        interval.tick().await; // skip immediate tick
        loop {
            let deadline_sleep = tokio::time::sleep(remaining_until(ack_deadline));
            tokio::pin!(deadline_sleep);

            tokio::select! {
                _ = &mut hb_stop_rx => break,
                _ = &mut deadline_sleep => {
                    let _ = hb_lost_tx.send(format!(
                        "lease `{hb_lease_id}` reached local expiry deadline without renewal"
                    ));
                    break;
                }
                _ = interval.tick() => {
                    let rem = remaining_until(ack_deadline);
                    if rem.is_zero() {
                        let _ = hb_lost_tx.send(format!(
                            "lease `{hb_lease_id}` reached local expiry deadline before renewal"
                        ));
                        break;
                    }
                    let rpc_timeout = Duration::from_secs(5).min(rem.max(Duration::from_millis(1)));
                    let req = RpcRequest::Renew {
                        resource: hb_resource.clone(),
                        lease_id: hb_lease_id.clone(),
                        ttl_secs: Some(granted_ttl_secs),
                    };
                    let renew_sent_at = tokio::time::Instant::now();
                    tokio::select! {
                        _ = &mut hb_stop_rx => break,
                        _ = &mut deadline_sleep => {
                            let _ = hb_lost_tx.send(format!(
                                "lease `{hb_lease_id}` reached local expiry deadline during renewal"
                            ));
                            break;
                        }
                        resp = hb_client.request_with_timeout(&req, rpc_timeout) => {
                            match resp {
                                Ok(RpcResponse::Renewed { lease }) => {
                                    let renewed_dur = lease
                                        .last_activity_at
                                        .and_then(|t| (lease.expires_at - t).to_std().ok())
                                        .unwrap_or_else(|| Duration::from_secs(granted_ttl_secs));
                                    ack_deadline = renew_sent_at + renewed_dur;
                                }
                                Ok(RpcResponse::Error { message, .. }) => {
                                    let _ = hb_lost_tx.send(format!(
                                        "lease `{hb_lease_id}` renewal rejected: {message}"
                                    ));
                                    break;
                                }
                                Ok(other) => {
                                    let _ = hb_lost_tx.send(format!(
                                        "unexpected renewal response: {other:?}"
                                    ));
                                    break;
                                }
                                Err(err) => {
                                    if tokio::time::Instant::now() >= ack_deadline {
                                        let _ = hb_lost_tx.send(format!(
                                            "daemon unreachable past lease deadline: {err}"
                                        ));
                                        break;
                                    }
                                    // Retry on next tick before local deadline expires.
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    let max_runtime_fut = async {
        match max_runtime_deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(max_runtime_fut);

    let exit_code = tokio::select! {
        status_res = child.wait() => {
            let _ = hb_stop_tx.send(());
            let _ = hb_task.await;

            if let Some(tracked) = &tracked_pgid {
                let reap_res = reap_owned_child_pgid(tracked, grace).await;
                if reap_res.still_alive
                    || reap_res.rejected_unverifiable_identity
                    || reap_res.rejected_unsafe
                {
                    let reason = if reap_res.still_alive {
                        format!("child PGID {} survived SIGKILL during runner cleanup", tracked.pgid)
                    } else if reap_res.rejected_unverifiable_identity {
                        format!("surviving process group {} lacked verifiable leader identity during runner cleanup", tracked.pgid)
                    } else {
                        format!("unsafe PGID {} rejected during runner cleanup", tracked.pgid)
                    };
                    let _ = client.request(&RpcRequest::CancelLease {
                        resource: lease.resource.clone(),
                        lease_id: Some(lease.lease_id.clone()),
                        owner: None,
                        reason: Some(reason.clone()),
                    }).await;
                    emit_error(opts.json, "reap_failed", &reason);
                    return ExitCode::from(1);
                }
            }

            // Require explicit Release confirmation; transport or protocol failure fails closed.
            let release_resp = client.request(&RpcRequest::Release {
                resource: lease.resource.clone(),
                lease_id: lease.lease_id.clone(),
            }).await;

            match release_resp {
                Ok(RpcResponse::Released { .. }) => {}
                Ok(RpcResponse::Error { code, message }) => {
                    emit_error(opts.json, &code, &message);
                    return ExitCode::from(1);
                }
                Ok(other) => {
                    emit_error(
                        opts.json,
                        "release_failed",
                        &format!("unexpected daemon response on release: {other:?}"),
                    );
                    return ExitCode::from(1);
                }
                Err(err) => {
                    emit_error(
                        opts.json,
                        "release_failed",
                        &format!("failed to confirm lease release with daemon: {err}"),
                    );
                    return ExitCode::from(1);
                }
            }

            match status_res {
                Ok(status) => exit_code_from_status(status),
                Err(err) => {
                    emit_error(opts.json, "wait_failed", &err.to_string());
                    1
                }
            }
        }
        lost = &mut hb_lost_rx => {
            let reason = lost.unwrap_or_else(|_| "heartbeat task terminated unexpectedly".to_string());
            if let Some(tracked) = &tracked_pgid {
                let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
            } else {
                let _ = child.wait().await;
            }
            let _ = hb_task.await;
            emit_error(
                opts.json,
                "lease_lost",
                &format!("stopped child because active lease was lost: {reason}"),
            );
            1
        }
        _ = &mut max_runtime_fut => {
            let _ = hb_stop_tx.send(());
            let _ = hb_task.await;

            if let Some(tracked) = &tracked_pgid {
                let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
            } else {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
            let _ = client.request(&RpcRequest::CancelLease {
                resource: lease.resource.clone(),
                lease_id: Some(lease.lease_id.clone()),
                owner: None,
                reason: Some("max-runtime exceeded".into()),
            }).await;
            emit_error(
                opts.json,
                "max_runtime_exceeded",
                &format!(
                    "child command exceeded --max-runtime ({}s) and was terminated",
                    opts.max_runtime_secs.unwrap_or(0)
                ),
            );
            124
        }
        sig = sig_listener.recv() => {
            let _ = hb_stop_tx.send(());
            let _ = hb_task.await;

            if let Some(tracked) = &tracked_pgid {
                let _ = reap_child_and_pgid(&mut child, tracked, grace).await;
            } else {
                let _ = child.wait().await;
            }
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

/// Reaps a tracked child process group while concurrently awaiting `child.wait()` so the
/// direct child does not linger as a zombie keeping `kill(-pgid, 0)` alive during grace polling.
async fn reap_child_and_pgid(
    child: &mut tokio::process::Child,
    tracked: &TrackedPgid,
    grace: Duration,
) -> ReapResult {
    let reap_fut = reap_owned_child_pgid(tracked, grace);
    tokio::pin!(reap_fut);
    let mut child_reaped = false;
    let reap_res = loop {
        tokio::select! {
            res = &mut reap_fut => break res,
            _ = child.wait(), if !child_reaped => {
                child_reaped = true;
            }
        }
    };
    if !child_reaped
        && !reap_res.still_alive
        && !reap_res.rejected_unsafe
        && !reap_res.rejected_stale_identity
        && !reap_res.rejected_unverifiable_identity
    {
        let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    }
    reap_res
}

fn remaining_until(deadline: tokio::time::Instant) -> Duration {
    deadline.saturating_duration_since(tokio::time::Instant::now())
}

fn exit_code_from_status(status: std::process::ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return code as u8;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128u8.saturating_add(sig as u8);
        }
    }
    1
}

struct SignalListener {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
}

impl SignalListener {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                sigint: signal(SignalKind::interrupt()).ok(),
                sigterm: signal(SignalKind::terminate()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) -> u8 {
        #[cfg(unix)]
        {
            match (self.sigint.as_mut(), self.sigterm.as_mut()) {
                (Some(i), Some(t)) => {
                    tokio::select! {
                        _ = i.recv() => 2,
                        _ = t.recv() => 15,
                    }
                }
                (Some(i), None) => {
                    let _ = i.recv().await;
                    2
                }
                (None, Some(t)) => {
                    let _ = t.recv().await;
                    15
                }
                (None, None) => {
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
