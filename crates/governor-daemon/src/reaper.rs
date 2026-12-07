use governor_core::TrackedPgid;
use std::time::{Duration, Instant};

/// Outcome of attempting to reap a single POSIX process group (`PGID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapResult {
    pub pgid: i32,
    pub rejected_unsafe: bool,
    pub rejected_stale_identity: bool,
    pub rejected_unverifiable_identity: bool,
    pub skipped_remote_host: bool,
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

/// Returns the current host boot timestamp in Unix seconds (used to prevent reaping
/// persisted PGIDs across machine reboots).
pub fn current_boot_time_secs() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
        let mut tv = std::mem::MaybeUninit::<libc::timeval>::zeroed();
        let mut size = std::mem::size_of::<libc::timeval>();
        // SAFETY: `mib` and `tv` are valid pointers matching `size`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                tv.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            let tv = unsafe { tv.assume_init() };
            return (tv.tv_sec >= 0).then_some(tv.tv_sec as u64);
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        for line in stat.lines() {
            if let Some(rest) = line.strip_prefix("btime ") {
                return rest.trim().parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Returns the process start timestamp in microseconds since the Unix epoch (macOS) or
/// microseconds since boot (Linux) to detect PID reuse before signalling a PGID.
pub fn process_start_time_us(pid: i32) -> Option<u64> {
    if pid <= 1 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `proc_pidinfo` writes `proc_bsdinfo` into `info` when `rc == size`.
        let rc = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if rc != size {
            return None;
        }
        let info = unsafe { info.assume_init() };
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Field 2 (comm) may contain spaces/parens; find the final ')' before parsing remaining fields.
        let close_paren = stat.rfind(')')?;
        let after = stat.get(close_paren + 2..)?;
        let fields: Vec<&str> = after.split_whitespace().collect();
        // Field 22 in /proc/<pid>/stat is index 19 after field 2.
        let ticks: u64 = fields.get(19)?.parse().ok()?;
        // SAFETY: `sysconf(_SC_CLK_TCK)` is a standard read-only POSIX query.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if hz <= 0 {
            return None;
        }
        Some(ticks.saturating_mul(1_000_000) / (hz as u64))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Captures a `TrackedPgid` anchored to the host's boot time and the process leader's start time.
pub fn capture_tracked_pgid(pgid: i32) -> TrackedPgid {
    capture_tracked_pgid_with_host(pgid, None)
}

/// Captures a `TrackedPgid` anchored to boot time, leader start time, and optional host ID.
pub fn capture_tracked_pgid_with_host(pgid: i32, host_id: Option<String>) -> TrackedPgid {
    TrackedPgid {
        pgid,
        boot_time_secs: current_boot_time_secs(),
        start_time_us: process_start_time_us(pgid),
        host_id,
        is_remote: false,
    }
}

/// Validates a client-supplied PGID attachment before recording it on a lease.
///
/// Fails closed if host boot time or live leader start time cannot be verified, or if
/// the client's start time does not exactly match the live leader process.
pub fn validate_pgid_attachment(
    pgid: i32,
    boot_time_secs: Option<u64>,
    start_time_us: Option<u64>,
) -> Result<TrackedPgid, String> {
    validate_pgid_attachment_for_host(pgid, boot_time_secs, start_time_us, None, None)
}

/// Validates a client-supplied PGID attachment using the trusted server-side transport:
/// - `CallerTransport::Http`: ALWAYS treated as a remote host (`is_remote = true`). Never probes
///   local `/proc`/sysctl and never allows a remote caller to attach a local-reapable PGID even if
///   they omit `host_id` or forge `local_host_id`.
/// - `CallerTransport::Uds`: ALWAYS treated as the local host (`is_remote = false`, `host_id =
///   local_host_id`) with strict boot-time and exact live leader start-time verification.
pub fn validate_pgid_attachment_for_transport(
    pgid: i32,
    boot_time_secs: Option<u64>,
    start_time_us: Option<u64>,
    client_host_id: Option<String>,
    local_host_id: Option<&str>,
    transport: crate::auth::CallerTransport,
    actor_token_id: Option<&str>,
) -> Result<TrackedPgid, String> {
    match transport {
        crate::auth::CallerTransport::Http => {
            if pgid <= 1 {
                return Err(format!("unsafe target PGID `{pgid}`"));
            }
            let normalized_remote_host = match client_host_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ch) if Some(ch) != local_host_id => ch.to_string(),
                Some(ch) => format!("remote:{ch}"),
                None => match actor_token_id {
                    Some(tid) => format!("remote:token:{tid}"),
                    None => "remote:http".to_string(),
                },
            };
            Ok(TrackedPgid {
                pgid,
                boot_time_secs,
                start_time_us,
                host_id: Some(normalized_remote_host),
                is_remote: true,
            })
        }
        crate::auth::CallerTransport::Uds => validate_local_pgid_attachment(
            pgid,
            boot_time_secs,
            start_time_us,
            local_host_id.map(str::to_string),
        ),
    }
}

/// Validates a client-supplied PGID attachment with host-awareness:
/// - If `client_host_id` is present and differs from `local_host_id`, records the remote host's
///   PGID metadata without probing local `/proc` (the hub will NEVER signal a remote host's PGID).
/// - Otherwise enforces strict local boot-time and exact leader start-time verification.
pub fn validate_pgid_attachment_for_host(
    pgid: i32,
    boot_time_secs: Option<u64>,
    start_time_us: Option<u64>,
    client_host_id: Option<String>,
    local_host_id: Option<&str>,
) -> Result<TrackedPgid, String> {
    let is_remote = match (&client_host_id, local_host_id) {
        (Some(ch), Some(lh)) => ch != lh,
        _ => false,
    };
    if is_remote {
        if pgid <= 1 {
            return Err(format!("unsafe target PGID `{pgid}`"));
        }
        return Ok(TrackedPgid {
            pgid,
            boot_time_secs,
            start_time_us,
            host_id: client_host_id,
            is_remote: true,
        });
    }

    validate_local_pgid_attachment(
        pgid,
        boot_time_secs,
        start_time_us,
        client_host_id.or_else(|| local_host_id.map(str::to_string)),
    )
}

fn validate_local_pgid_attachment(
    pgid: i32,
    boot_time_secs: Option<u64>,
    start_time_us: Option<u64>,
    host_id: Option<String>,
) -> Result<TrackedPgid, String> {
    if !is_safe_target_pgid(pgid) {
        return Err(format!("unsafe target PGID `{pgid}`"));
    }
    let now_boot = current_boot_time_secs()
        .ok_or_else(|| format!("cannot verify host boot time for PGID `{pgid}`"))?;
    if let Some(rec) = boot_time_secs
        && (now_boot as i64 - rec as i64).abs() > 1
    {
        return Err(format!(
            "stale boot timestamp for PGID `{pgid}` (recorded {rec}, current {now_boot})"
        ));
    }
    let live_start = process_start_time_us(pgid)
        .ok_or_else(|| format!("cannot verify live leader start time for PGID `{pgid}`"))?;
    if let Some(rec) = start_time_us
        && live_start != rec
    {
        return Err(format!(
            "process start time mismatch for PGID `{pgid}` (recorded {rec}, live {live_start}; possible PID reuse)"
        ));
    }
    Ok(TrackedPgid {
        pgid,
        boot_time_secs: Some(boot_time_secs.unwrap_or(now_boot)),
        start_time_us: Some(start_time_us.unwrap_or(live_start)),
        host_id,
        is_remote: false,
    })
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityVerdict {
    Verified,
    Stale,
    Unverifiable,
}

/// Fail-closed check whether a persisted `TrackedPgid` still matches the host boot time
/// and exact leader process start time. Missing anchors or mismatched live leader start times
/// never pass; when `allow_reaped_leader` is false (daemon-side reaping), a missing live leader
/// returns `Unverifiable`. When `allow_reaped_leader` is true (direct-parent reaping immediately
/// after `child.wait()`), a missing leader PID (`None`) passes only when boot time matches and
/// an exact spawn-time anchor was captured, allowing surviving grandchildren in that isolated
/// PGID to be reaped while still rejecting any recycled leader PID (`Some(other)` -> `Stale`).
fn verify_tracked_identity_inner(
    tracked: &TrackedPgid,
    allow_reaped_leader: bool,
) -> IdentityVerdict {
    let (Some(rec_boot), Some(rec_start)) = (tracked.boot_time_secs, tracked.start_time_us) else {
        return IdentityVerdict::Unverifiable;
    };
    let Some(cur_boot) = current_boot_time_secs() else {
        return IdentityVerdict::Unverifiable;
    };
    if (cur_boot as i64 - rec_boot as i64).abs() > 1 {
        return IdentityVerdict::Stale;
    }
    match process_start_time_us(tracked.pgid) {
        Some(live_start) if live_start == rec_start => IdentityVerdict::Verified,
        Some(_) => IdentityVerdict::Stale,
        None if allow_reaped_leader => IdentityVerdict::Verified,
        None => IdentityVerdict::Unverifiable,
    }
}

#[cfg(test)]
fn verify_tracked_identity(tracked: &TrackedPgid) -> IdentityVerdict {
    verify_tracked_identity_inner(tracked, false)
}

/// Reaps a boot/start-time anchored PGID (`SIGTERM` -> `grace` -> `SIGKILL`), re-verifying
/// exact identity before both `SIGTERM` and `SIGKILL`.
///
/// Refuses to signal stale post-reboot, PID-reused, or unverifiable (unanchored/leaderless) PGIDs.
pub async fn reap_tracked_pgid(tracked: &TrackedPgid, grace: Duration) -> ReapResult {
    reap_tracked_pgid_inner(tracked, grace, None, false).await
}

/// Direct-parent variant for `governor run`, which owns the `Child` handle and calls `child.wait()`.
///
/// Once the parent reaps its direct child leader via `child.wait()`, any surviving grandchildren
/// remain in the isolated leaderless PGID (`kill(-pgid, 0) == 0`, `process_start_time_us(pgid) == None`).
/// POSIX guarantees the PGID cannot be recycled while any member remains alive; this helper
/// still rejects missing anchors, reboot mismatch, or a recycled leader PID (`Stale`).
pub async fn reap_owned_child_pgid(tracked: &TrackedPgid, grace: Duration) -> ReapResult {
    reap_tracked_pgid_inner(tracked, grace, None, true).await
}

/// Host-aware variant of [`reap_tracked_pgid`]: never signals a remote PGID (`is_remote`,
/// `remote:*` host tag, or different `host_id` than `local_host_id`), marking
/// `skipped_remote_host = true` instead.
pub async fn reap_tracked_pgid_for_host(
    tracked: &TrackedPgid,
    grace: Duration,
    local_host_id: Option<&str>,
) -> ReapResult {
    reap_tracked_pgid_inner(tracked, grace, local_host_id, false).await
}

async fn reap_tracked_pgid_inner(
    tracked: &TrackedPgid,
    grace: Duration,
    local_host_id: Option<&str>,
    allow_reaped_leader: bool,
) -> ReapResult {
    let pgid = tracked.pgid;
    let is_remote = tracked.is_remote
        || tracked
            .host_id
            .as_deref()
            .is_some_and(|h| h.starts_with("remote:"))
        || matches!(
            (tracked.host_id.as_deref(), local_host_id),
            (Some(tracked_host), Some(local_host)) if tracked_host != local_host
        );
    if is_remote {
        return ReapResult {
            pgid,
            rejected_unsafe: false,
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: true,
            already_exited: true,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        };
    }

    if !is_safe_target_pgid(pgid) {
        return ReapResult {
            pgid,
            rejected_unsafe: true,
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
            already_exited: false,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        };
    }

    match verify_tracked_identity_inner(tracked, allow_reaped_leader) {
        IdentityVerdict::Stale => {
            return ReapResult {
                pgid,
                rejected_unsafe: false,
                rejected_stale_identity: true,
                rejected_unverifiable_identity: false,
                skipped_remote_host: false,
                already_exited: true,
                sent_sigterm: false,
                sent_sigkill: false,
                still_alive: false,
            };
        }
        IdentityVerdict::Unverifiable => {
            if !is_pgid_alive(pgid) {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
                    already_exited: true,
                    sent_sigterm: false,
                    sent_sigkill: false,
                    still_alive: false,
                };
            }
            return ReapResult {
                pgid,
                rejected_unsafe: false,
                rejected_stale_identity: false,
                rejected_unverifiable_identity: true,
                skipped_remote_host: false,
                already_exited: false,
                sent_sigterm: false,
                sent_sigkill: false,
                still_alive: false,
            };
        }
        IdentityVerdict::Verified => {}
    }

    if !is_pgid_alive(pgid) {
        return ReapResult {
            pgid,
            rejected_unsafe: false,
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
            already_exited: true,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        };
    }

    #[cfg(unix)]
    {
        // SAFETY: `pgid` passed safety check + exact identity verification immediately above.
        let _ = unsafe { libc::kill(-pgid, libc::SIGTERM) };
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if !is_pgid_alive(pgid) {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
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
                rejected_stale_identity: false,
                rejected_unverifiable_identity: false,
                skipped_remote_host: false,
                already_exited: false,
                sent_sigterm: true,
                sent_sigkill: false,
                still_alive: false,
            };
        }

        // Re-verify exact identity right before escalating to SIGKILL in case the leader
        // exited and the OS recycled its PID during the grace window.
        match verify_tracked_identity_inner(tracked, allow_reaped_leader) {
            IdentityVerdict::Stale => {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    rejected_stale_identity: true,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
                    already_exited: true,
                    sent_sigterm: true,
                    sent_sigkill: false,
                    still_alive: false,
                };
            }
            IdentityVerdict::Unverifiable => {
                if !is_pgid_alive(pgid) {
                    return ReapResult {
                        pgid,
                        rejected_unsafe: false,
                        rejected_stale_identity: false,
                        rejected_unverifiable_identity: false,
                        skipped_remote_host: false,
                        already_exited: false,
                        sent_sigterm: true,
                        sent_sigkill: false,
                        still_alive: false,
                    };
                }
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: true,
                    skipped_remote_host: false,
                    already_exited: false,
                    sent_sigterm: true,
                    sent_sigkill: false,
                    still_alive: false,
                };
            }
            IdentityVerdict::Verified => {}
        }

        // SAFETY: `pgid` was just re-verified against exact boot + start-time identity.
        let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < kill_deadline {
            if !is_pgid_alive(pgid) {
                return ReapResult {
                    pgid,
                    rejected_unsafe: false,
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
            already_exited: false,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        }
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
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
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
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
                rejected_stale_identity: false,
                rejected_unverifiable_identity: false,
                skipped_remote_host: false,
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
                    rejected_stale_identity: false,
                    rejected_unverifiable_identity: false,
                    skipped_remote_host: false,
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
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
            rejected_stale_identity: false,
            rejected_unverifiable_identity: false,
            skipped_remote_host: false,
            already_exited: false,
            sent_sigterm: false,
            sent_sigkill: false,
            still_alive: false,
        }
    }
}

/// Reaps every tracked PGID using the configured grace period.
pub async fn reap_tracked_pgids(pgids: &[TrackedPgid], grace: Duration) -> Vec<ReapResult> {
    reap_tracked_pgids_for_host(pgids, grace, None).await
}

/// Host-aware variant of [`reap_tracked_pgids`]: skips any PGID belonging to a different host.
pub async fn reap_tracked_pgids_for_host(
    pgids: &[TrackedPgid],
    grace: Duration,
    local_host_id: Option<&str>,
) -> Vec<ReapResult> {
    let mut results = Vec::with_capacity(pgids.len());
    for tracked in pgids {
        results.push(reap_tracked_pgid_for_host(tracked, grace, local_host_id).await);
    }
    results
}

/// Reaps every numeric PGID in `pgids` using the configured grace period.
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
    async fn refuses_stale_post_reboot_tracked_pgid() {
        let stale = TrackedPgid {
            pgid: 999_999,
            boot_time_secs: Some(1_000_000), // definitely not current host boot time
            start_time_us: Some(12345),
            host_id: None,
            is_remote: false,
        };
        let res = reap_tracked_pgid(&stale, Duration::from_millis(10)).await;
        assert!(res.rejected_stale_identity);
        assert!(!res.sent_sigterm);
    }

    #[tokio::test]
    async fn skips_remote_host_pgid_without_signalling_or_quarantining() {
        let remote = TrackedPgid {
            pgid: 4242,
            boot_time_secs: Some(12345),
            start_time_us: Some(67890),
            host_id: Some("worker-host-b".to_string()),
            is_remote: true,
        };
        let res =
            reap_tracked_pgid_for_host(&remote, Duration::from_millis(10), Some("hub-host-a"))
                .await;
        assert!(res.skipped_remote_host);
        assert!(!res.sent_sigterm);
        assert!(!res.still_alive);
        assert!(!res.rejected_unverifiable_identity);
        assert!(!res.rejected_unsafe);
    }

    #[tokio::test]
    async fn http_transport_always_marks_pgid_remote_and_never_probes_local_host() {
        // Even if the HTTP caller omits host_id and timestamps or spoofs the hub's own host_id,
        // the hub must NEVER probe local processes or mark it local-reapable.
        let omitted = validate_pgid_attachment_for_transport(
            999_999,
            None,
            None,
            None,
            Some("hub-host-a"),
            crate::auth::CallerTransport::Http,
            Some("worker-1"),
        )
        .expect("HTTP attachment should record remote metadata without local probing");
        assert!(omitted.is_remote);
        assert_eq!(omitted.host_id.as_deref(), Some("remote:token:worker-1"));

        let spoofed = validate_pgid_attachment_for_transport(
            999_999,
            None,
            None,
            Some("hub-host-a".to_string()),
            Some("hub-host-a"),
            crate::auth::CallerTransport::Http,
            Some("worker-1"),
        )
        .expect("HTTP attachment with spoofed local host_id must still be forced remote");
        assert!(spoofed.is_remote);
        assert_eq!(spoofed.host_id.as_deref(), Some("remote:hub-host-a"));

        // Reaping must skip without ever signalling or probing local OS state.
        let reap_res =
            reap_tracked_pgid_for_host(&spoofed, Duration::from_millis(10), Some("hub-host-a"))
                .await;
        assert!(reap_res.skipped_remote_host);
        assert!(!reap_res.sent_sigterm);
        assert!(!reap_res.sent_sigkill);
    }

    #[test]
    fn verify_tracked_identity_rejects_missing_anchors_and_boot_mismatch() {
        let missing = TrackedPgid {
            pgid: 999_999,
            boot_time_secs: None,
            start_time_us: None,
            host_id: None,
            is_remote: false,
        };
        assert_eq!(
            verify_tracked_identity(&missing),
            IdentityVerdict::Unverifiable
        );

        let partial = TrackedPgid {
            pgid: 999_999,
            boot_time_secs: current_boot_time_secs(),
            start_time_us: None,
            host_id: None,
            is_remote: false,
        };
        assert_eq!(
            verify_tracked_identity(&partial),
            IdentityVerdict::Unverifiable
        );

        let wrong_boot = TrackedPgid {
            pgid: 999_999,
            boot_time_secs: Some(1_000_000),
            start_time_us: Some(12345),
            host_id: None,
            is_remote: false,
        };
        assert_eq!(verify_tracked_identity(&wrong_boot), IdentityVerdict::Stale);
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn refuses_unverifiable_and_mismatched_start_time_on_live_pgid() {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }
        let mut cmd = tokio::process::Command::new("sleep");
        cmd.arg("10");
        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn sleep");
        let pgid = child.id().expect("pid") as i32;
        let real = capture_tracked_pgid(pgid);

        // Missing identity anchors must fail closed as unverifiable without signalling.
        let unanchored = TrackedPgid {
            pgid,
            boot_time_secs: None,
            start_time_us: None,
            host_id: None,
            is_remote: false,
        };
        let res_unanchored = reap_tracked_pgid(&unanchored, Duration::from_millis(10)).await;
        assert!(res_unanchored.rejected_unverifiable_identity);
        assert!(!res_unanchored.sent_sigterm);
        assert!(is_pgid_alive(pgid));

        // Even a 1-microsecond start-time drift must be rejected as stale (exact equality).
        let drifted = TrackedPgid {
            pgid,
            boot_time_secs: real.boot_time_secs,
            start_time_us: real.start_time_us.map(|t| t.saturating_add(1)),
            host_id: None,
            is_remote: false,
        };
        let res_drifted = reap_tracked_pgid(&drifted, Duration::from_millis(10)).await;
        assert!(res_drifted.rejected_stale_identity);
        assert!(!res_drifted.sent_sigterm);
        assert!(is_pgid_alive(pgid));

        // Clean up using exact captured identity while concurrently reaping the child zombie.
        let (res_ok, _) = tokio::join!(
            reap_tracked_pgid(&real, Duration::from_millis(200)),
            child.wait()
        );
        assert!(!res_ok.rejected_stale_identity);
        assert!(!res_ok.rejected_unverifiable_identity);
        assert!(res_ok.sent_sigterm);
        assert!(!res_ok.still_alive);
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

        let tracked = capture_tracked_pgid(pgid);
        let (result, _) = tokio::join!(
            reap_tracked_pgid(&tracked, Duration::from_millis(150)),
            child.wait()
        );

        assert!(!result.rejected_unsafe);
        assert!(!result.rejected_stale_identity);
        assert!(!result.rejected_unverifiable_identity);
        assert!(result.sent_sigterm);
        assert!(result.sent_sigkill);
        assert!(!result.still_alive);
        assert!(!is_pgid_alive(pgid));
    }

    #[tokio::test]
    #[ignore = "OS process-reaping test: run with GOVERNOR_INTEGRATION_TESTS=1 cargo test -- --ignored"]
    async fn reap_owned_child_pgid_reaps_surviving_grandchild_after_leader_exit_and_rejects_stale()
    {
        if std::env::var("GOVERNOR_INTEGRATION_TESTS").ok().as_deref() != Some("1") {
            return;
        }

        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c")
            .arg("trap '' TERM; sleep 30 >/dev/null 2>&1 & exit 0");
        #[cfg(unix)]
        {
            // SAFETY: `setpgid(0, 0)` isolates the child and its detached grandchild in one PGID.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().expect("spawn leader with detached grandchild");
        let pgid = child.id().expect("child pid") as i32;
        let tracked = capture_tracked_pgid(pgid);

        // Reap the direct child leader first, leaving only the stubborn grandchild in `pgid`.
        let status = child.wait().await.expect("wait leader");
        assert!(status.success());
        assert!(is_pgid_alive(pgid));
        assert_eq!(process_start_time_us(pgid), None);

        // Daemon-side `reap_tracked_pgid` remains fail-closed when leader is gone.
        let daemon_res = reap_tracked_pgid(&tracked, Duration::from_millis(50)).await;
        assert!(daemon_res.rejected_unverifiable_identity);
        assert!(!daemon_res.sent_sigterm);
        assert!(is_pgid_alive(pgid));

        // Direct-parent `reap_owned_child_pgid` still refuses missing anchors.
        let unanchored = TrackedPgid {
            pgid,
            boot_time_secs: None,
            start_time_us: None,
            host_id: None,
            is_remote: false,
        };
        let unanchored_res = reap_owned_child_pgid(&unanchored, Duration::from_millis(50)).await;
        assert!(unanchored_res.rejected_unverifiable_identity);
        assert!(!unanchored_res.sent_sigterm);

        // With captured spawn anchors, `reap_owned_child_pgid` escalates TERM -> KILL cleanly.
        let res = reap_owned_child_pgid(&tracked, Duration::from_millis(120)).await;
        assert!(!res.rejected_unsafe);
        assert!(!res.rejected_stale_identity);
        assert!(!res.rejected_unverifiable_identity);
        assert!(res.sent_sigterm);
        assert!(res.sent_sigkill);
        assert!(!res.still_alive);
        assert!(!is_pgid_alive(pgid));
    }
}
