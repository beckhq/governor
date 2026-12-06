use crate::reaper::{is_pgid_alive, is_safe_target_pgid, reap_pgid};
use governor_core::{FenceToken, LeaseMode, sanitize_meta_key, validate_meta_keys};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

const MAX_DETAIL_BYTES: usize = 2048;
/// Maximum bytes retained per stream (stdout/stderr) while continuously draining pipes
/// so noisy hooks can never exhaust daemon memory.
const MAX_STREAM_RETAIN_BYTES: usize = 4096;

/// Hook lifecycle event passed as `GOVERNOR_EVENT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    Precondition,
    Postcondition,
    OnGrant,
    OnExpire,
    OnDirty,
    OnPostconditionFail,
    StallCheck,
    OnStall,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Precondition => "precondition",
            Self::Postcondition => "postcondition",
            Self::OnGrant => "on_grant",
            Self::OnExpire => "on_expire",
            Self::OnDirty => "on_dirty",
            Self::OnPostconditionFail => "on_postcondition_fail",
            Self::StallCheck => "stall_check",
            Self::OnStall => "on_stall",
        }
    }
}

/// Environment variables exported to every shell hook invocation.
#[derive(Debug, Clone)]
pub struct HookContext {
    pub resource: String,
    pub owner: String,
    pub lease_id: String,
    pub fence: FenceToken,
    pub mode: LeaseMode,
    pub event: HookEvent,
    pub meta: BTreeMap<String, String>,
    pub pool: Option<String>,
    pub resource_meta: BTreeMap<String, String>,
    pub dirty_reason: Option<String>,
}

/// Structured outcome of a bounded shell hook execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub detail: String,
}

/// Re-export sanitizer for backwards compatibility.
pub fn sanitize_hook_meta_key(raw: &str) -> Option<String> {
    sanitize_meta_key(raw)
}

/// Executes a configured shell hook inside its own POSIX process group with a strict timeout
/// and bounded stdout/stderr streaming capture.
pub async fn run_hook(command: &str, ctx: &HookContext, timeout: Duration) -> HookOutcome {
    run_hook_cancellable(command, ctx, timeout, None).await
}

/// Executes a configured shell hook with an optional daemon shutdown receiver so graceful shutdown
/// cleanly terminates and reaps the hook's entire isolated PGID before releasing hook tracking.
pub async fn run_hook_cancellable(
    command: &str,
    ctx: &HookContext,
    timeout: Duration,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) -> HookOutcome {
    let validated_meta = match validate_meta_keys(&ctx.meta) {
        Ok(pairs) => pairs,
        Err(err) => {
            return HookOutcome {
                success: false,
                exit_code: None,
                timed_out: false,
                detail: err.to_string(),
            };
        }
    };
    let validated_resource_meta = match validate_meta_keys(&ctx.resource_meta) {
        Ok(pairs) => pairs,
        Err(err) => {
            return HookOutcome {
                success: false,
                exit_code: None,
                timed_out: false,
                detail: err.to_string(),
            };
        }
    };

    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Clear any inherited Governor metadata/pool/dirty variables so stale parent env cannot leak
    // into hooks or allow caller spoofing of operator-configured resource metadata.
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && (s.starts_with("GOVERNOR_META_")
                || s.starts_with("GOVERNOR_RESOURCE_META_")
                || s == "GOVERNOR_POOL"
                || s == "GOVERNOR_DIRTY_REASON")
        {
            cmd.env_remove(s);
        }
    }

    cmd.env("GOVERNOR_RESOURCE", &ctx.resource)
        .env("GOVERNOR_OWNER", &ctx.owner)
        .env("GOVERNOR_LEASE_ID", &ctx.lease_id)
        .env("GOVERNOR_FENCE", ctx.fence.to_string())
        .env("GOVERNOR_MODE", ctx.mode.to_string())
        .env("GOVERNOR_EVENT", ctx.event.as_str());

    if let Some(pool) = &ctx.pool {
        cmd.env("GOVERNOR_POOL", pool);
    }
    if let Some(reason) = &ctx.dirty_reason {
        cmd.env("GOVERNOR_DIRTY_REASON", reason);
    }

    for (clean_key, v) in validated_meta {
        cmd.env(format!("GOVERNOR_META_{clean_key}"), v);
    }
    for (clean_key, v) in validated_resource_meta {
        cmd.env(format!("GOVERNOR_RESOURCE_META_{clean_key}"), v);
    }

    #[cfg(unix)]
    {
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates hook subprocess trees
        // so timed-out hooks can be reaped strictly by PGID.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return HookOutcome {
                success: false,
                exit_code: None,
                timed_out: false,
                detail: format!("failed to spawn hook: {err}"),
            };
        }
    };

    let child_pgid = child.id().map(|pid| pid as i32);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let mut stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(pipe) => drain_bounded(pipe, MAX_STREAM_RETAIN_BYTES).await,
            None => Vec::new(),
        }
    });
    let mut stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(pipe) => drain_bounded(pipe, MAX_STREAM_RETAIN_BYTES).await,
            None => Vec::new(),
        }
    });

    // Cancellation-safety drop guard: if the enclosing future is ever dropped mid-execution
    // (for example on connection abort), immediately abort pipe tasks and kill the isolated PGID
    // so no orphan hook subprocess survives past daemon shutdown or StateDirLock release.
    struct HookCancelGuard {
        pgid: Option<i32>,
        stdout_abort: tokio::task::AbortHandle,
        stderr_abort: tokio::task::AbortHandle,
        armed: bool,
    }
    impl Drop for HookCancelGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.stdout_abort.abort();
            self.stderr_abort.abort();
            #[cfg(unix)]
            if let Some(pgid) = self.pgid
                && is_safe_target_pgid(pgid)
            {
                // SAFETY: `pgid` was isolated via `setpgid(0, 0)` and checked `> 1 && != self`.
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
    let mut cancel_guard = HookCancelGuard {
        pgid: child_pgid,
        stdout_abort: stdout_task.abort_handle(),
        stderr_abort: stderr_task.abort_handle(),
        armed: true,
    };

    // Apply a single unified deadline across BOTH child exit AND pipe draining so a hook that
    // backgrounds a subprocess inheriting stdout/stderr (`sleep 3600 & exit 0`) cannot hang,
    // while also waking immediately if daemon shutdown is signalled.
    let deadline = tokio::time::Instant::now() + timeout;
    enum WaitResult {
        Finished(Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), std::io::Error>),
        TimedOut,
        Shutdown,
    }
    let wait_res = tokio::select! {
        res = tokio::time::timeout_at(deadline, async {
            let status = child.wait().await?;
            let stdout = (&mut stdout_task).await.unwrap_or_default();
            let stderr = (&mut stderr_task).await.unwrap_or_default();
            Ok::<_, std::io::Error>((status, stdout, stderr))
        }) => match res {
            Ok(inner) => WaitResult::Finished(inner),
            Err(_) => WaitResult::TimedOut,
        },
        _ = wait_for_shutdown(&mut shutdown_rx) => WaitResult::Shutdown,
    };

    match wait_res {
        WaitResult::Finished(Ok((status, stdout, stderr))) => {
            // Even when the shell exits cleanly and pipes reach EOF, reap any detached background
            // descendants still alive in `child_pgid` (e.g. `sleep 3600 >/dev/null 2>&1 &`).
            if let Some(pgid) = child_pgid
                && is_pgid_alive(pgid)
            {
                let _ = reap_pgid(pgid, Duration::from_secs(2)).await;
            }
            cancel_guard.armed = false;
            let code = status.code();
            let detail = summarize_output(&stdout, &stderr, code);
            HookOutcome {
                success: status.success(),
                exit_code: code,
                timed_out: false,
                detail,
            }
        }
        WaitResult::Finished(Err(err)) => {
            reap_hook_child_and_pipes(child_pgid, &mut child, &mut stdout_task, &mut stderr_task)
                .await;
            cancel_guard.armed = false;
            HookOutcome {
                success: false,
                exit_code: None,
                timed_out: false,
                detail: format!("hook wait error: {err}"),
            }
        }
        WaitResult::TimedOut => {
            reap_hook_child_and_pipes(child_pgid, &mut child, &mut stdout_task, &mut stderr_task)
                .await;
            cancel_guard.armed = false;
            HookOutcome {
                success: false,
                exit_code: None,
                timed_out: true,
                detail: format!("hook timed out after {}s", timeout.as_secs()),
            }
        }
        WaitResult::Shutdown => {
            reap_hook_child_and_pipes(child_pgid, &mut child, &mut stdout_task, &mut stderr_task)
                .await;
            cancel_guard.armed = false;
            HookOutcome {
                success: false,
                exit_code: None,
                timed_out: false,
                detail: "hook cancelled by daemon shutdown".to_string(),
            }
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = shutdown_rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Reaps the hook's isolated PGID while concurrently reaping the direct child zombie and
/// awaiting completion of aborted pipe reader tasks before returning.
async fn reap_hook_child_and_pipes(
    child_pgid: Option<i32>,
    child: &mut tokio::process::Child,
    stdout_task: &mut tokio::task::JoinHandle<Vec<u8>>,
    stderr_task: &mut tokio::task::JoinHandle<Vec<u8>>,
) {
    if let Some(pgid) = child_pgid {
        let reap_fut = reap_pgid(pgid, Duration::from_secs(2));
        tokio::pin!(reap_fut);
        let mut child_waited = false;
        loop {
            tokio::select! {
                _ = &mut reap_fut => break,
                _ = child.wait(), if !child_waited => {
                    child_waited = true;
                }
            }
        }
        if !child_waited {
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
        }
    } else {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    }
    stdout_task.abort();
    stderr_task.abort();
    let _ = tokio::time::timeout(Duration::from_millis(250), stdout_task).await;
    let _ = tokio::time::timeout(Duration::from_millis(250), stderr_task).await;
}

/// Continuously drains an async reader while keeping at most `cap` bytes in memory.
async fn drain_bounded<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    kept
}

fn summarize_output(stdout: &[u8], stderr: &[u8], code: Option<i32>) -> String {
    let err_txt = String::from_utf8_lossy(stderr).trim().to_string();
    let out_txt = String::from_utf8_lossy(stdout).trim().to_string();
    let combined = match (err_txt.is_empty(), out_txt.is_empty()) {
        (false, false) => format!("{err_txt} | {out_txt}"),
        (false, true) => err_txt,
        (true, false) => out_txt,
        (true, true) => match code {
            Some(c) => format!("exit code {c}"),
            None => "terminated by signal".to_string(),
        },
    };
    if combined.len() > MAX_DETAIL_BYTES {
        let mut end = MAX_DETAIL_BYTES;
        while !combined.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &combined[..end])
    } else {
        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx(event: HookEvent) -> HookContext {
        HookContext {
            resource: "build-checkout".to_string(),
            owner: "lane:pr-42".to_string(),
            lease_id: "build-checkout-f7".to_string(),
            fence: FenceToken(7),
            mode: LeaseMode::Exclusive,
            event,
            meta: BTreeMap::from([("thread-id".to_string(), "t-99".to_string())]),
            pool: None,
            resource_meta: BTreeMap::new(),
            dirty_reason: None,
        }
    }

    #[test]
    fn sanitizes_meta_keys_safely() {
        assert_eq!(sanitize_meta_key("thread_id").as_deref(), Some("THREAD_ID"));
        assert_eq!(sanitize_meta_key("pr-num.1").as_deref(), Some("PR_NUM_1"));
        assert_eq!(sanitize_meta_key("  ---  "), None);
    }

    #[tokio::test]
    async fn hook_exports_standard_pool_resource_meta_dirty_reason_and_caller_meta() {
        let mut ctx = sample_ctx(HookEvent::OnDirty);
        ctx.pool = Some("ios-sims".to_string());
        ctx.resource_meta = BTreeMap::from([("udid".to_string(), "SIM-42".to_string())]);
        ctx.dirty_reason = Some("boot check failed".to_string());

        let out = run_hook(
            r#"printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s' "$GOVERNOR_RESOURCE" "$GOVERNOR_OWNER" "$GOVERNOR_LEASE_ID" "$GOVERNOR_FENCE" "$GOVERNOR_MODE" "$GOVERNOR_EVENT" "$GOVERNOR_META_THREAD_ID" "$GOVERNOR_POOL" "$GOVERNOR_RESOURCE_META_UDID" "$GOVERNOR_DIRTY_REASON""#,
            &ctx,
            Duration::from_secs(5),
        )
        .await;

        assert!(out.success);
        assert_eq!(
            out.detail,
            "build-checkout|lane:pr-42|build-checkout-f7|7|exclusive|on_dirty|t-99|ios-sims|SIM-42|boot check failed"
        );
    }

    #[tokio::test]
    async fn hook_rejects_colliding_meta_keys() {
        let mut ctx = sample_ctx(HookEvent::OnGrant);
        ctx.meta = BTreeMap::from([
            ("a-b".to_string(), "1".to_string()),
            ("a_b".to_string(), "2".to_string()),
        ]);

        let out = run_hook("true", &ctx, Duration::from_secs(5)).await;
        assert!(!out.success);
        assert!(out.detail.contains("GOVERNOR_META_A_B"));
    }

    #[tokio::test]
    async fn hook_failure_returns_nonzero_and_stderr() {
        let mut ctx = sample_ctx(HookEvent::Postcondition);
        ctx.meta.clear();

        let out = run_hook(
            "echo 'dirty tree' >&2; exit 3",
            &ctx,
            Duration::from_secs(5),
        )
        .await;
        assert!(!out.success);
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, Some(3));
        assert!(out.detail.contains("dirty tree"));
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn hook_timeout_bounds_backgrounded_child_holding_pipes_open() {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }
        let mut ctx = sample_ctx(HookEvent::Postcondition);
        ctx.meta.clear();

        let started = std::time::Instant::now();
        let out = run_hook("sleep 30 & exit 0", &ctx, Duration::from_millis(250)).await;
        assert!(!out.success);
        assert!(out.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "hook took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn hook_reaps_detached_descendant_even_after_clean_exit_and_pipe_eof() {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("child.pid");
        let mut ctx = sample_ctx(HookEvent::OnGrant);
        ctx.meta.clear();

        let cmd = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > '{}'; exit 0",
            pid_file.display()
        );
        let out = run_hook(&cmd, &ctx, Duration::from_secs(5)).await;
        assert!(out.success, "expected clean hook exit: {out:?}");
        let child_pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        #[cfg(unix)]
        {
            // Detached descendant in the hook's PGID must already be reaped before `run_hook` returns.
            let rc = unsafe { libc::kill(child_pid, 0) };
            assert_ne!(
                rc, 0,
                "detached hook descendant pid {child_pid} survived run_hook return"
            );
        }
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn hook_shutdown_signal_reaps_pgid_cleanly() {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }
        let mut ctx = sample_ctx(HookEvent::OnGrant);
        ctx.meta.clear();
        let (tx, rx) = watch::channel(false);

        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move {
            run_hook_cancellable("sleep 30", &ctx, Duration::from_secs(30), Some(rx)).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
        let out = handle.await.unwrap();
        assert!(!out.success);
        assert!(out.detail.contains("daemon shutdown"));
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
