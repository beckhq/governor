use std::time::{Duration, Instant};

/// Outcome of attempting to reap a single POSIX process group (`PGID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapResult {
    pub pgid: i32,
    pub rejected_unsafe: bool,
    pub already_exited: bool,
    pub sent_sigterm: bool,
    pub sent_sigkill: bool,
    pub still_alive: bool,
}

/// Validates that a PGID is safe to signal: strictly `> 1` and never the caller's own PGID.
pub fn is_safe_target_pgid(pgid: i32) -> bool {
    if pgid <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: `getpgrp` has no preconditions and returns the current process group ID.
        let self_pgid = unsafe { libc::getpgrp() };
        pgid != self_pgid
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        false
    }
}

/// Returns true if any process in the given POSIX process group is currently alive.
pub fn is_pgid_alive(pgid: i32) -> bool {
    if !is_safe_target_pgid(pgid) {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: Sending signal 0 to `-pgid` performs an existence check on that process group.
        let rc = unsafe { libc::kill(-pgid, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        false
    }
}

/// Reaps a single recorded POSIX process group (`SIGTERM` -> `grace` -> `SIGKILL`).
///
/// Strict safety invariant: ONLY signals the exact numeric `-pgid` (`pgid > 1`, `pgid != self`).
/// Never scans process tables by name and never modifies filesystem state.
pub async fn reap_pgid(pgid: i32, grace: Duration) -> ReapResult {
    if !is_safe_target_pgid(pgid) {
        return ReapResult {
            pgid,
            rejected_unsafe: true,
            already_exited: false,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        };
    }

    if !is_pgid_alive(pgid) {
        return ReapResult {
            pgid,
            rejected_unsafe: false,
            already_exited: true,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        };
    }

    #[cfg(unix)]
    {
        // SAFETY: `pgid` was validated `> 1` and `!= self_pgid`.
        let _ = unsafe { libc::kill(-pgid, libc::SIGTERM) };
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if !is_pgid_alive(pgid) {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    already_exited: false,
                    sent_sigterm: true,
                    sent_sigkill: false,
                    still_alive: false,
                };
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        if !is_pgid_alive(pgid) {
            return ReapResult {
                pgid,
                rejected_unsafe: false,
                already_exited: false,
                sent_sigterm: true,
                sent_sigkill: false,
                still_alive: false,
            };
        }

        // SAFETY: `pgid` was validated `> 1` and `!= self_pgid`.
        let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < kill_deadline {
            if !is_pgid_alive(pgid) {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    already_exited: false,
                    sent_sigterm: true,
                    sent_sigkill: true,
                    still_alive: false,
                };
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        ReapResult {
            pgid,
            rejected_unsafe: false,
            already_exited: false,
            sent_sigterm: true,
            sent_sigkill: true,
            still_alive: is_pgid_alive(pgid),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = grace;
        ReapResult {
            pgid,
            rejected_unsafe: true,
            already_exited: false,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        }
    }
}

/// Reaps every recorded PGID in `pgids` using the configured grace period.
pub async fn reap_pgids(pgids: &[i32], grace: Duration) -> Vec<ReapResult> {
    let mut results = Vec::with_capacity(pgids.len());
    for &pgid in pgids {
        results.push(reap_pgid(pgid, grace).await);
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_unsafe_pgids_zero_one_negative_and_self() {
        for bad in [-10, -1, 0, 1] {
            assert!(!is_safe_target_pgid(bad));
            let res = reap_pgid(bad, Duration::from_millis(10)).await;
            assert!(res.rejected_unsafe);
            assert!(!res.sent_sigterm);
        }

        #[cfg(unix)]
        {
            let self_pgid = unsafe { libc::getpgrp() };
            assert!(!is_safe_target_pgid(self_pgid));
            let res = reap_pgid(self_pgid, Duration::from_millis(10)).await;
            assert!(res.rejected_unsafe);
        }
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn reaps_stubborn_child_process_group_with_sigterm_then_sigkill() {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }

        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg("trap '' TERM; sleep 30 & wait");
        #[cfg(unix)]
        {
            // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the child in its own PGID.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().expect("spawn test process group");
        let pgid = child.id().expect("child pid") as i32;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(is_pgid_alive(pgid));

        let result = reap_pgid(pgid, Duration::from_millis(150)).await;
        let _ = child.wait().await;

        assert!(!result.rejected_unsafe);
        assert!(result.sent_sigterm);
        assert!(result.sent_sigkill);
        assert!(!is_pgid_alive(pgid));
    }
}
