use std::path::PathBuf;
use std::process::Command;

struct DaemonGuard {
    bin: String,
    socket: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.bin)
            .arg("--socket")
            .arg(&self.socket)
            .args(["daemon", "stop"])
            .output();
    }
}

fn governor(socket: &PathBuf) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_governor"));
    cmd.arg("--socket").arg(socket);
    cmd
}

#[test]
fn cli_end_to_end_run_exports_env_verifies_fence_and_tier2_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("state").join("e2e.sock");
    let _guard = DaemonGuard {
        bin: env!("CARGO_BIN_EXE_governor").to_string(),
        socket: socket.clone(),
    };

    // 1. Tier 1 `governor run` transparently auto-starts the daemon, exports GOVERNOR_* vars,
    // and passes `governor verify` inside the wrapped command.
    let bin = env!("CARGO_BIN_EXE_governor");
    let script = format!(
        "\"{bin}\" --socket \"{}\" verify -r demo --fence \"$GOVERNOR_FENCE\" && printf '%s:%s:%s' \"$GOVERNOR_RESOURCE\" \"$GOVERNOR_FENCE\" \"$GOVERNOR_MODE\"",
        socket.display()
    );
    let run_out = governor(&socket)
        .args(["run", "-r", "demo", "--", "sh", "-c", &script])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "run failed: stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains("demo:1:exclusive"),
        "unexpected stdout: {stdout}"
    );

    // After `run` completes, fence 1 must fail verification (exit 1).
    let stale_verify = governor(&socket)
        .args(["verify", "-r", "demo", "--fence", "1"])
        .output()
        .unwrap();
    assert!(!stale_verify.status.success());

    // 2. Tier 2 lifecycle: enqueue -> queue bump/reorder -> renew -> status/ls -> release -> audit.
    let acq = governor(&socket)
        .args([
            "--json",
            "acquire",
            "-r",
            "checkout",
            "--owner",
            "lane:a",
            "--ttl",
            "5m",
            "--no-wait",
        ])
        .output()
        .unwrap();
    assert!(acq.status.success());
    let acq_json: serde_json::Value = serde_json::from_slice(&acq.stdout).unwrap();
    let lease_id = acq_json["lease"]["lease_id"].as_str().unwrap().to_string();
    let fence = acq_json["lease"]["fence"].as_u64().unwrap();
    assert_eq!(fence, 1);

    // Enqueue two waiters asynchronously.
    for owner in ["lane:b", "lane:c"] {
        let enq = governor(&socket)
            .args([
                "--json", "enqueue", "-r", "checkout", "--owner", owner, "--async",
            ])
            .output()
            .unwrap();
        assert!(enq.status.success());
        let v: serde_json::Value = serde_json::from_slice(&enq.stdout).unwrap();
        assert_eq!(v["type"], "queued");
    }

    // Bump lane:c to front of queue.
    let bump = governor(&socket)
        .args(["queue", "bump", "-r", "checkout", "--owner", "lane:c"])
        .output()
        .unwrap();
    assert!(bump.status.success());

    let qls = governor(&socket)
        .args(["--json", "queue", "ls", "-r", "checkout"])
        .output()
        .unwrap();
    assert!(qls.status.success());
    let qls_json: serde_json::Value = serde_json::from_slice(&qls.stdout).unwrap();
    assert_eq!(qls_json["waiters"][0]["owner"], "lane:c");
    assert_eq!(qls_json["waiters"][1]["owner"], "lane:b");

    // Renew active lease.
    let renew = governor(&socket)
        .args([
            "--json", "renew", "-r", "checkout", "--lease", &lease_id, "--ttl", "10m",
        ])
        .output()
        .unwrap();
    assert!(renew.status.success());

    // `ls` alias works cleanly.
    let ls = governor(&socket).args(["ls"]).output().unwrap();
    assert!(ls.status.success());
    let ls_txt = String::from_utf8_lossy(&ls.stdout);
    assert!(ls_txt.contains("checkout"));
    assert!(ls_txt.contains("lane:a"));

    // Release lane:a -> promotes lane:c with fence 2.
    let rel = governor(&socket)
        .args(["--json", "release", "-r", "checkout", "--lease", &lease_id])
        .output()
        .unwrap();
    assert!(rel.status.success());
    let rel_json: serde_json::Value = serde_json::from_slice(&rel.stdout).unwrap();
    assert_eq!(rel_json["promoted_count"], 1);

    let verify_c = governor(&socket)
        .args(["verify", "-r", "checkout", "--fence", "2"])
        .output()
        .unwrap();
    assert!(verify_c.status.success());

    // Cancel lane:c by owner -> promotes lane:b with fence 3.
    let cancel_c = governor(&socket)
        .args(["--json", "cancel", "-r", "checkout", "--owner", "lane:c"])
        .output()
        .unwrap();
    assert!(cancel_c.status.success());

    let verify_b = governor(&socket)
        .args(["verify", "-r", "checkout", "--fence", "3"])
        .output()
        .unwrap();
    assert!(verify_b.status.success());

    // Audit returns recorded events.
    let audit = governor(&socket)
        .args(["--json", "audit", "-r", "checkout", "--limit", "20"])
        .output()
        .unwrap();
    assert!(audit.status.success());
    let audit_json: serde_json::Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert!(audit_json["events"].as_array().unwrap().len() >= 6);

    // Daemon status and stop work cleanly.
    let dstat = governor(&socket)
        .args(["--json", "daemon", "status"])
        .output()
        .unwrap();
    assert!(dstat.status.success());

    let dstop = governor(&socket).args(["daemon", "stop"]).output().unwrap();
    assert!(dstop.status.success());
}

#[test]
fn cli_run_no_wait_does_not_enqueue_and_hides_cli_args_from_status() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("state").join("e2e-run.sock");
    let _guard = DaemonGuard {
        bin: env!("CARGO_BIN_EXE_governor").to_string(),
        socket: socket.clone(),
    };

    let acq = governor(&socket)
        .args([
            "--json",
            "acquire",
            "-r",
            "display",
            "--owner",
            "lane:holder",
            "--no-wait",
        ])
        .output()
        .unwrap();
    assert!(acq.status.success());
    let acq_json: serde_json::Value = serde_json::from_slice(&acq.stdout).unwrap();
    let lease_id = acq_json["lease"]["lease_id"].as_str().unwrap().to_string();

    // `governor run --no-wait` must exit 75 and leave queue empty (no ghost waiter!).
    let busy = governor(&socket)
        .args([
            "run",
            "-r",
            "display",
            "--owner",
            "lane:holder",
            "--no-wait",
            "--",
            "echo",
            "should-not-run",
        ])
        .output()
        .unwrap();
    assert_eq!(busy.status.code(), Some(75));

    let qls = governor(&socket)
        .args(["--json", "queue", "ls", "-r", "display"])
        .output()
        .unwrap();
    let qls_json: serde_json::Value = serde_json::from_slice(&qls.stdout).unwrap();
    assert!(qls_json["waiters"].as_array().unwrap().is_empty());

    let rel = governor(&socket)
        .args(["release", "-r", "display", "--lease", &lease_id])
        .output()
        .unwrap();
    assert!(rel.status.success());

    let bin = env!("CARGO_BIN_EXE_governor");
    let check_cmd = format!(
        "\"{bin}\" --socket \"{}\" --json status -r display",
        socket.display()
    );
    let out = governor(&socket)
        .args([
            "run",
            "-r",
            "display",
            "--owner",
            "lane:secret-test",
            "--",
            "sh",
            "-c",
            &check_cmd,
            "--",
            "SUPER_SECRET_TOKEN_12345",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("SUPER_SECRET_TOKEN_12345"));
    assert!(stdout.contains("\"command\": \"sh\""));
}

#[test]
fn cli_v02_pools_env_export_next_counters_token_generate_remote_http_and_ui() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("state").join("v02.sock");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("governor.toml");
    let tok_file = dir.path().join("op.tok");
    let _guard = DaemonGuard {
        bin: env!("CARGO_BIN_EXE_governor").to_string(),
        socket: socket.clone(),
    };

    // 1. Generate a cryptographically random bearer token via CLI.
    let gen_out = Command::new(env!("CARGO_BIN_EXE_governor"))
        .args(["token", "generate"])
        .output()
        .unwrap();
    assert!(gen_out.status.success());
    let token = String::from_utf8_lossy(&gen_out.stdout).trim().to_string();
    assert!(token.starts_with("gov_"));
    assert!(token.len() >= 40);
    std::fs::write(&tok_file, format!("{token}\n")).unwrap();

    // 2. Write v0.2 config with named pool, member metadata, loopback HTTP listener, and bearer token.
    std::fs::write(
        &cfg_path,
        format!(
            r#"
            [daemon.http]
            listen = "127.0.0.1:0"

            [[auth.tokens]]
            id = "cli-ops"
            role = "operator"
            token_file = "{}"

            [resources.sim-1]
            meta = {{ udid = "SIM-1" }}

            [resources.sim-2]
            meta = {{ udid = "SIM-2" }}

            [pools.ios-sims]
            members = ["sim-1", "sim-2"]
            strategy = "order"
            "#,
            tok_file.display()
        ),
    )
    .unwrap();

    // 3. Start daemon with --config, run a command via the pool, and check exported GOVERNOR_POOL + GOVERNOR_RESOURCE_META_*.
    let run_out = Command::new(env!("CARGO_BIN_EXE_governor"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("--socket")
        .arg(&socket)
        .arg("--state-dir")
        .arg(&state_dir)
        .args([
            "run",
            "-r",
            "ios-sims",
            "--",
            "sh",
            "-c",
            r#"printf '%s|%s|%s' "$GOVERNOR_POOL" "$GOVERNOR_RESOURCE" "$GOVERNOR_RESOURCE_META_UDID""#,
        ])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "pool run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout),
        "ios-sims|sim-1|SIM-1"
    );

    // 4. Allocate monotonic counters with zero-padding.
    let next_out = governor(&socket)
        .args(["next", "-r", "build-num", "--count", "2", "--width", "4"])
        .output()
        .unwrap();
    assert!(next_out.status.success());
    let lines: Vec<String> = String::from_utf8_lossy(&next_out.stdout)
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines, vec!["0001", "0002"]);

    // 5. Discover live HTTP console URL via `governor ui`.
    let ui_out = governor(&socket).args(["ui"]).output().unwrap();
    assert!(ui_out.status.success());
    let http_url = String::from_utf8_lossy(&ui_out.stdout).trim().to_string();
    assert!(http_url.starts_with("http://127.0.0.1:"));

    // 6. Use remote --url + --token-file to query status, and verify fail-closed verify on bad token.
    let remote_status = Command::new(env!("CARGO_BIN_EXE_governor"))
        .args([
            "--url",
            &http_url,
            "--token-file",
            &tok_file.to_string_lossy(),
            "--json",
            "status",
            "-r",
            "ios-sims",
        ])
        .output()
        .unwrap();
    assert!(remote_status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&remote_status.stdout).unwrap();
    assert_eq!(status_json["pools"][0]["pool"], "ios-sims");
    assert_eq!(status_json["resources"].as_array().unwrap().len(), 2);

    let bad_verify = Command::new(env!("CARGO_BIN_EXE_governor"))
        .args([
            "--url",
            &http_url,
            "--token",
            "gov_invalid_token",
            "verify",
            "-r",
            "sim-1",
            "--fence",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!bad_verify.status.success());

    // 7. Live config reload over remote HTTP!
    let reload_out = Command::new(env!("CARGO_BIN_EXE_governor"))
        .args([
            "--url",
            &http_url,
            "--token-file",
            &tok_file.to_string_lossy(),
            "--json",
            "daemon",
            "reload",
        ])
        .output()
        .unwrap();
    assert!(reload_out.status.success());
    let reload_json: serde_json::Value = serde_json::from_slice(&reload_out.stdout).unwrap();
    assert_eq!(reload_json["type"], "config_reloaded");
    assert_eq!(reload_json["pools_count"], 1);
}

#[test]
fn cli_run_max_runtime_terminates_child_cancels_lease_and_exits_124() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("state").join("e2e-max-runtime.sock");
    let pid_file = dir.path().join("child.pid");
    let _guard = DaemonGuard {
        bin: env!("CARGO_BIN_EXE_governor").to_string(),
        socket: socket.clone(),
    };

    // Zero duration is rejected cleanly at argument validation time.
    let zero_out = governor(&socket)
        .args([
            "run",
            "-r",
            "build-box",
            "--max-runtime",
            "0s",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(!zero_out.status.success());

    // Long-running child under a 60s TTL lease must be terminated after 1s by --max-runtime.
    let started = std::time::Instant::now();
    let out = governor(&socket)
        .args([
            "--json",
            "run",
            "-r",
            "build-box",
            "--owner",
            "lane:timeout",
            "--ttl",
            "60s",
            "--max-runtime",
            "1s",
            "--",
            "sh",
            "-c",
            &format!("echo $$ > '{}'; sleep 30", pid_file.display()),
        ])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(124));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "max-runtime should terminate well before the 60s lease TTL (elapsed {:?})",
        started.elapsed()
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let err_json: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(err_json["code"], "max_runtime_exceeded");

    // Verify child PID was reaped cleanly.
    #[cfg(unix)]
    if let Ok(pid_raw) = std::fs::read_to_string(&pid_file)
        && let Ok(pid) = pid_raw.trim().parse::<i32>()
    {
        let rc = unsafe { libc::kill(pid, 0) };
        assert_ne!(
            rc, 0,
            "child pid {pid} should be terminated after --max-runtime"
        );
    }

    // Verify the lease was cancelled and the resource slot is no longer held.
    let status_out = governor(&socket)
        .args(["--json", "status", "-r", "build-box"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(
        status_json["resources"][0]["active_leases"]
            .as_array()
            .unwrap()
            .is_empty(),
        "lease must be cancelled after --max-runtime termination"
    );
}

#[cfg(unix)]
#[test]
fn cli_run_reaps_surviving_grandchild_after_clean_leader_exit_and_releases_lease() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("state").join("e2e-grandchild.sock");
    let pid_file = dir.path().join("grandchild.pid");
    let _guard = DaemonGuard {
        bin: env!("CARGO_BIN_EXE_governor").to_string(),
        socket: socket.clone(),
    };

    // Direct child spawns a detached grandchild in the same PGID and exits 0 immediately.
    let out = governor(&socket)
        .args([
            "run",
            "-r",
            "display",
            "--owner",
            "lane:grandchild",
            "--",
            "sh",
            "-c",
            &format!(
                "sleep 30 >/dev/null 2>&1 & echo $! > '{}'; exit 0",
                pid_file.display()
            ),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "governor run should reap surviving grandchild cleanly and release (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );

    let pid: i32 = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid written")
        .trim()
        .parse()
        .expect("valid pid");
    let rc = unsafe { libc::kill(pid, 0) };
    assert_ne!(
        rc, 0,
        "detached grandchild pid {pid} should be reaped before lease release"
    );

    let status_out = governor(&socket)
        .args(["--json", "status", "-r", "display"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["resources"][0]["status"], "idle");

    let audit_out = governor(&socket)
        .args(["--json", "audit", "-r", "display", "--limit", "10"])
        .output()
        .unwrap();
    assert!(audit_out.status.success());
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    let kinds: Vec<&str> = audit_json["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"released"),
        "expected clean release in audit log, got: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"cancelled"),
        "did not expect lease cancellation in audit log, got: {kinds:?}"
    );
}
