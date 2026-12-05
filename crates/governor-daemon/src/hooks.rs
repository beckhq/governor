use crate::reaper::reap_pgid;
use governor_core::{FenceToken, LeaseMode};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_DETAIL_BYTES: usize = 2048;

/// Hook lifecycle event passed as `GOVERNOR_EVENT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    Precondition,
    Postcondition,
    OnGrant,
    OnExpire,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Precondition => "precondition",
            Self::Postcondition => "postcondition",
            Self::OnGrant => "on_grant",
            Self::OnExpire => "on_expire",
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
}

/// Structured outcome of a bounded shell hook execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub detail: String,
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

/// Executes a configured shell hook inside its own POSIX process group with a strict timeout.
pub async fn run_hook(command: &str, ctx: &HookContext, timeout: Duration) -> HookOutcome {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GOVERNOR_RESOURCE", &ctx.resource)
        .env("GOVERNOR_OWNER", &ctx.owner)
        .env("GOVERNOR_LEASE_ID", &ctx.lease_id)
        .env("GOVERNOR_FENCE", ctx.fence.to_string())
        .env("GOVERNOR_MODE", ctx.mode.to_string())
        .env("GOVERNOR_EVENT", ctx.event.as_str());

    for (k, v) in &ctx.meta {
        if let Some(clean_key) = sanitize_meta_key(k) {
            cmd.env(format!("GOVERNOR_META_{clean_key}"), v);
        }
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

    let child = match cmd.spawn() {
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

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let code = output.status.code();
            let detail = summarize_output(&output.stdout, &output.stderr, code);
            HookOutcome {
                success: output.status.success(),
                exit_code: code,
                timed_out: false,
                detail,
            }
        }
        Ok(Err(err)) => HookOutcome {
            success: false,
            exit_code: None,
            timed_out: false,
            detail: format!("hook wait error: {err}"),
        },
        Err(_) => {
            if let Some(pgid) = child_pgid {
                let _ = reap_pgid(pgid, Duration::from_secs(2)).await;
            }
            HookOutcome {
                success: false,
                exit_code: None,
                timed_out: true,
                detail: format!("hook timed out after {}s", timeout.as_secs()),
            }
        }
    }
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

    #[test]
    fn sanitizes_meta_keys_safely() {
        assert_eq!(sanitize_meta_key("thread_id").as_deref(), Some("THREAD_ID"));
        assert_eq!(sanitize_meta_key("pr-num.1").as_deref(), Some("PR_NUM_1"));
        assert_eq!(sanitize_meta_key("  ---  "), None);
    }

    #[tokio::test]
    async fn hook_exports_standard_and_sanitized_meta_env_vars() {
        let ctx = HookContext {
            resource: "build-checkout".to_string(),
            owner: "lane:pr-42".to_string(),
            lease_id: "build-checkout-f7".to_string(),
            fence: FenceToken(7),
            mode: LeaseMode::Exclusive,
            event: HookEvent::Postcondition,
            meta: BTreeMap::from([("thread-id".to_string(), "t-99".to_string())]),
        };

        let out = run_hook(
            r#"printf '%s|%s|%s|%s|%s|%s|%s' "$GOVERNOR_RESOURCE" "$GOVERNOR_OWNER" "$GOVERNOR_LEASE_ID" "$GOVERNOR_FENCE" "$GOVERNOR_MODE" "$GOVERNOR_EVENT" "$GOVERNOR_META_THREAD_ID""#,
            &ctx,
            Duration::from_secs(5),
        )
        .await;

        assert!(out.success);
        assert_eq!(
            out.detail,
            "build-checkout|lane:pr-42|build-checkout-f7|7|exclusive|postcondition|t-99"
        );
    }

    #[tokio::test]
    async fn hook_failure_returns_nonzero_and_stderr() {
        let ctx = HookContext {
            resource: "db".to_string(),
            owner: "lane:1".to_string(),
            lease_id: "db-f1".to_string(),
            fence: FenceToken(1),
            mode: LeaseMode::Exclusive,
            event: HookEvent::Postcondition,
            meta: BTreeMap::new(),
        };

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
}
