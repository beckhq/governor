use governor_core::{GovernorConfig, LeaseMode, RpcRequest, RpcResponse};
use governor_daemon::{DaemonClient, DaemonServer, resolve_runtime_paths};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct PhaseMetrics {
    pub total_ops: usize,
    pub expected_seq: usize,
    pub observed_final_seq: usize,
    pub lost_updates: usize,
    pub torn_reads_or_corruptions: usize,
    pub failed_ops: usize,
    pub collision_rate_pct: f64,
    pub wall_time_ms: u64,
    pub process_peak_rss_kb: u64,
    pub fences_minted: u64,
    pub avg_queue_and_ipc_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedPoolCheck {
    pub workers: usize,
    pub max_cap: usize,
    pub completed_workers: usize,
    pub failed_workers: usize,
    pub peak_observed_concurrency: usize,
    pub cap_respected: bool,
    pub wall_time_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub workers: usize,
    pub iterations_per_worker: usize,
    pub work_ms: u64,
    pub unguarded: PhaseMetrics,
    pub guarded: PhaseMetrics,
    pub shared_pool: SharedPoolCheck,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct FixtureState {
    seq: usize,
    last_writer: String,
    artifact_checksum: u64,
}

/// Runs the built-in reproducible local contention benchmark:
/// `workers` parallel agents hammering a shared mutable multi-file transactional fixture + CPU work
/// without Governor vs. with Governor (through the real UDS daemon + monotonic fencing verification),
/// plus a zero-config `--mode shared --max N` counting semaphore concurrency check.
pub async fn run_bench(
    workers: usize,
    iterations: usize,
    work_ms: u64,
    shared_max: usize,
    json: bool,
) -> ExitCode {
    let workers = workers.max(2);
    let iterations = iterations.max(2);
    let shared_max = shared_max.clamp(1, workers);

    let unguarded = run_unguarded_phase(workers, iterations, work_ms).await;
    let guarded = match run_guarded_phase(workers, iterations, work_ms).await {
        Ok(m) => m,
        Err(err) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({ "status": "error", "message": err })
                );
            } else {
                eprintln!("governor bench: {err}");
            }
            return ExitCode::from(1);
        }
    };
    let shared_pool = match run_shared_pool_phase(workers, shared_max, work_ms).await {
        Ok(m) => m,
        Err(err) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({ "status": "error", "message": err })
                );
            } else {
                eprintln!("governor bench: {err}");
            }
            return ExitCode::from(1);
        }
    };

    let report = BenchReport {
        workers,
        iterations_per_worker: iterations,
        work_ms,
        unguarded,
        guarded,
        shared_pool,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("bench report serializes")
        );
    } else {
        print_table(&report);
    }

    if report.guarded.failed_ops > 0
        || report.guarded.lost_updates > 0
        || report.guarded.torn_reads_or_corruptions > 0
        || !report.shared_pool.cap_respected
    {
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn init_fixture(dir: &Path) {
    let payload = build_artifact_payload(0, "init");
    let checksum = fnv1a64(&payload);
    fs::write(dir.join("artifact.bin"), &payload).expect("write init artifact");
    let state = FixtureState {
        seq: 0,
        last_writer: "init".to_string(),
        artifact_checksum: checksum,
    };
    let state_json = serde_json::to_vec_pretty(&state).expect("serialize init state");
    fs::write(dir.join("state.json"), state_json).expect("write init state");
    fs::write(dir.join("wal.log"), "0:init\n").expect("write init wal");
}

fn execute_fixture_step(
    dir: &Path,
    worker_id: usize,
    iter: usize,
    work_ms: u64,
) -> Result<(), String> {
    let state_path = dir.join("state.json");
    let artifact_path = dir.join("artifact.bin");
    let wal_path = dir.join("wal.log");

    let raw_state = fs::read(&state_path).map_err(|e| format!("read state: {e}"))?;
    let state: FixtureState =
        serde_json::from_slice(&raw_state).map_err(|e| format!("corrupt state json: {e}"))?;
    let artifact = fs::read(&artifact_path).map_err(|e| format!("read artifact: {e}"))?;
    let actual_checksum = fnv1a64(&artifact);
    if actual_checksum != state.artifact_checksum {
        return Err(format!(
            "checksum mismatch: state expected {:016x}, artifact had {:016x}",
            state.artifact_checksum, actual_checksum
        ));
    }

    let spin_digest = burn_cpu_ms(
        work_ms,
        state.seq as u64 ^ (worker_id as u64) ^ (iter as u64),
    );

    let next_seq = state.seq + 1;
    let writer_label = format!("worker-{worker_id}-op-{iter}-{spin_digest:04x}");
    let next_payload = build_artifact_payload(next_seq, &writer_label);
    let next_checksum = fnv1a64(&next_payload);

    fs::write(&artifact_path, &next_payload).map_err(|e| format!("write artifact: {e}"))?;
    std::thread::sleep(Duration::from_millis(2));
    let next_state = FixtureState {
        seq: next_seq,
        last_writer: writer_label.clone(),
        artifact_checksum: next_checksum,
    };
    let next_json = serde_json::to_vec_pretty(&next_state).map_err(|e| e.to_string())?;
    fs::write(&state_path, &next_json).map_err(|e| format!("write state: {e}"))?;

    let mut wal = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&wal_path)
        .map_err(|e| format!("open wal: {e}"))?;
    writeln!(wal, "{next_seq}:{writer_label}").map_err(|e| format!("append wal: {e}"))?;

    Ok(())
}

async fn run_unguarded_phase(workers: usize, iterations: usize, work_ms: u64) -> PhaseMetrics {
    let dir = tempfile::tempdir().expect("create unguarded tempdir");
    init_fixture(dir.path());

    let total_ops = workers * iterations;
    let corruptions = Arc::new(AtomicUsize::new(0));
    let failed_ops = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let dir_path: PathBuf = dir.path().to_path_buf();
        let corruptions = Arc::clone(&corruptions);
        let failed_ops = Arc::clone(&failed_ops);
        handles.push(tokio::task::spawn_blocking(move || {
            for i in 0..iterations {
                if execute_fixture_step(&dir_path, w, i, work_ms).is_err() {
                    corruptions.fetch_add(1, Ordering::Relaxed);
                    failed_ops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let wall_time_ms = start.elapsed().as_millis() as u64;

    let observed_final_seq = fs::read(dir.path().join("state.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<FixtureState>(&b).ok())
        .map(|s| s.seq)
        .unwrap_or(0);
    let lost_updates = total_ops.saturating_sub(observed_final_seq);
    let torn = corruptions.load(Ordering::Relaxed);
    let failed = failed_ops.load(Ordering::Relaxed);
    // Avoid double-counting overlapping failure categories: at least max(lost_updates, failed) ops were compromised.
    let compromised = lost_updates.max(failed).min(total_ops);
    let collision_rate_pct = if total_ops == 0 {
        0.0
    } else {
        (compromised as f64 / total_ops as f64) * 100.0
    };

    PhaseMetrics {
        total_ops,
        expected_seq: total_ops,
        observed_final_seq,
        lost_updates,
        torn_reads_or_corruptions: torn,
        failed_ops: failed,
        collision_rate_pct: round2(collision_rate_pct),
        wall_time_ms,
        process_peak_rss_kb: current_peak_rss_kb(),
        fences_minted: 0,
        avg_queue_and_ipc_ms: 0.0,
    }
}

async fn run_guarded_phase(
    workers: usize,
    iterations: usize,
    work_ms: u64,
) -> Result<PhaseMetrics, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let fixture_dir = dir.path().join("fixture");
    fs::create_dir_all(&fixture_dir).map_err(|e| e.to_string())?;
    init_fixture(&fixture_dir);

    let sock = dir.path().join("state").join("bench.sock");
    let paths = resolve_runtime_paths(Some(&sock), &GovernorConfig::default());
    let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
        .await
        .map_err(|e| e.to_string())?;
    let client = DaemonClient::new(&paths.socket_path);

    let total_ops = workers * iterations;
    let corruptions = Arc::new(AtomicUsize::new(0));
    let failed_ops = Arc::new(AtomicUsize::new(0));
    let overhead_us = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let client = client.clone();
        let fixture_dir = fixture_dir.clone();
        let corruptions = Arc::clone(&corruptions);
        let failed_ops = Arc::clone(&failed_ops);
        let overhead_us = Arc::clone(&overhead_us);
        handles.push(tokio::spawn(async move {
            for i in 0..iterations {
                let owner = format!("bench-worker-{w}-op-{i}");
                let acq_start = Instant::now();
                let resp = client
                    .acquire_streaming(
                        &RpcRequest::Acquire {
                            resource: "bench-fixture".to_string(),
                            owner,
                            mode: LeaseMode::Exclusive,
                            priority: 0,
                            ttl_secs: Some(120),
                            max_shared_readers: None,
                            command: Some("bench-step".to_string()),
                            invocation_id: Some(format!("bench-{w}-{i}")),
                            try_only: false,
                            meta: BTreeMap::new(),
                            wait: true,
                            wait_timeout_secs: Some(120),
                        },
                        |_| {},
                    )
                    .await;

                let lease = match resp {
                    Ok(RpcResponse::Granted { lease }) => lease,
                    _ => {
                        failed_ops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                let verify_ok = matches!(
                    client
                        .request(&RpcRequest::Verify {
                            resource: "bench-fixture".to_string(),
                            fence: lease.fence,
                        })
                        .await,
                    Ok(RpcResponse::Verified { valid: true, .. })
                );
                if !verify_ok {
                    failed_ops.fetch_add(1, Ordering::Relaxed);
                    let _ = client
                        .request(&RpcRequest::Release {
                            resource: "bench-fixture".to_string(),
                            lease_id: lease.lease_id,
                        })
                        .await;
                    continue;
                }

                let work_start = Instant::now();
                let step_dir = fixture_dir.clone();
                let step_res = tokio::task::spawn_blocking(move || {
                    execute_fixture_step(&step_dir, w, i, work_ms)
                })
                .await;
                let work_elapsed = work_start.elapsed();
                match step_res {
                    Ok(Ok(())) => {}
                    _ => {
                        corruptions.fetch_add(1, Ordering::Relaxed);
                        failed_ops.fetch_add(1, Ordering::Relaxed);
                    }
                }

                if !matches!(
                    client
                        .request(&RpcRequest::Release {
                            resource: "bench-fixture".to_string(),
                            lease_id: lease.lease_id,
                        })
                        .await,
                    Ok(RpcResponse::Released { .. })
                ) {
                    failed_ops.fetch_add(1, Ordering::Relaxed);
                }
                let total_step = acq_start.elapsed().saturating_sub(work_elapsed);
                overhead_us.fetch_add(total_step.as_micros() as usize, Ordering::Relaxed);
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let wall_time_ms = start.elapsed().as_millis() as u64;

    let fences_minted = match client
        .request(&RpcRequest::Status {
            resource: Some("bench-fixture".to_string()),
        })
        .await
    {
        Ok(RpcResponse::Status { resources, .. }) => {
            resources.first().map(|r| r.last_fence.0).unwrap_or(0)
        }
        _ => 0,
    };

    daemon.shutdown().await.map_err(|e| e.to_string())?;

    let observed_final_seq = fs::read(fixture_dir.join("state.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<FixtureState>(&b).ok())
        .map(|s| s.seq)
        .unwrap_or(0);
    let lost_updates = total_ops.saturating_sub(observed_final_seq);
    let torn = corruptions.load(Ordering::Relaxed);
    let failed = failed_ops.load(Ordering::Relaxed);
    let compromised = lost_updates.max(failed).max(torn).min(total_ops);
    let collision_rate_pct = if total_ops == 0 {
        0.0
    } else {
        (compromised as f64 / total_ops as f64) * 100.0
    };
    let avg_queue_and_ipc_ms = if total_ops == 0 {
        0.0
    } else {
        (overhead_us.load(Ordering::Relaxed) as f64 / total_ops as f64) / 1000.0
    };

    Ok(PhaseMetrics {
        total_ops,
        expected_seq: total_ops,
        observed_final_seq,
        lost_updates,
        torn_reads_or_corruptions: torn,
        failed_ops: failed,
        collision_rate_pct: round2(collision_rate_pct),
        wall_time_ms,
        process_peak_rss_kb: current_peak_rss_kb(),
        fences_minted,
        avg_queue_and_ipc_ms: round2(avg_queue_and_ipc_ms),
    })
}

async fn run_shared_pool_phase(
    workers: usize,
    max_cap: usize,
    work_ms: u64,
) -> Result<SharedPoolCheck, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let sock = dir.path().join("state").join("pool.sock");
    let paths = resolve_runtime_paths(Some(&sock), &GovernorConfig::default());
    let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
        .await
        .map_err(|e| e.to_string())?;
    let client = DaemonClient::new(&paths.socket_path);

    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let client = client.clone();
        let active_now = Arc::clone(&active_now);
        let peak_active = Arc::clone(&peak_active);
        let completed = Arc::clone(&completed);
        let failed = Arc::clone(&failed);
        handles.push(tokio::spawn(async move {
            let resp = client
                .acquire_streaming(
                    &RpcRequest::Acquire {
                        resource: "cpu-pool".to_string(),
                        owner: format!("reader-{w}"),
                        mode: LeaseMode::Shared,
                        priority: 0,
                        ttl_secs: Some(60),
                        max_shared_readers: Some(max_cap),
                        command: Some("bench-shared".to_string()),
                        invocation_id: Some(format!("pool-{w}")),
                        try_only: false,
                        meta: BTreeMap::new(),
                        wait: true,
                        wait_timeout_secs: Some(60),
                    },
                    |_| {},
                )
                .await;

            match resp {
                Ok(RpcResponse::Granted { lease }) => {
                    let cur = active_now.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_active.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(work_ms.max(10))).await;
                    active_now.fetch_sub(1, Ordering::SeqCst);
                    if matches!(
                        client
                            .request(&RpcRequest::Release {
                                resource: "cpu-pool".to_string(),
                                lease_id: lease.lease_id,
                            })
                            .await,
                        Ok(RpcResponse::Released { .. })
                    ) {
                        completed.fetch_add(1, Ordering::SeqCst);
                    } else {
                        failed.fetch_add(1, Ordering::SeqCst);
                    }
                }
                _ => {
                    failed.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let wall_time_ms = start.elapsed().as_millis() as u64;
    daemon.shutdown().await.map_err(|e| e.to_string())?;

    let peak = peak_active.load(Ordering::SeqCst);
    let done = completed.load(Ordering::SeqCst);
    let errs = failed.load(Ordering::SeqCst);
    Ok(SharedPoolCheck {
        workers,
        max_cap,
        completed_workers: done,
        failed_workers: errs,
        peak_observed_concurrency: peak,
        cap_respected: done == workers && errs == 0 && peak <= max_cap && peak > 0,
        wall_time_ms,
    })
}

fn build_artifact_payload(seq: usize, writer: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4096);
    for chunk in 0..64 {
        let line = format!("seq={seq:06};writer={writer};chunk={chunk:02}\n");
        buf.extend_from_slice(line.as_bytes());
    }
    buf
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn burn_cpu_ms(ms: u64, seed: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_millis(ms);
    let mut acc = seed ^ 0x9e37_79b9_7f4a_7c15;
    while Instant::now() < deadline {
        for _ in 0..512 {
            acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            acc ^= acc >> 17;
        }
    }
    acc & 0xffff
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn current_peak_rss_kb() -> u64 {
    #[cfg(unix)]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `getrusage(RUSAGE_SELF, ...)` writes into the valid `rusage` struct.
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        if rc != 0 {
            return 0;
        }
        let usage = unsafe { usage.assume_init() };
        let raw = usage.ru_maxrss.max(0) as u64;
        #[cfg(target_os = "macos")]
        {
            raw / 1024
        }
        #[cfg(not(target_os = "macos"))]
        {
            raw
        }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn print_table(r: &BenchReport) {
    println!(
        "Governor Local Contention Benchmark ({} parallel workers x {} ops, {}ms work/op)",
        r.workers, r.iterations_per_worker, r.work_ms
    );
    println!("{}", "-".repeat(78));
    println!(
        "{:<28} {:>22} {:>22}",
        "METRIC", "UNGUARDED", "WITH GOVERNOR"
    );
    println!("{}", "-".repeat(78));
    println!(
        "{:<28} {:>22} {:>22}",
        "Total operations", r.unguarded.total_ops, r.guarded.total_ops
    );
    println!(
        "{:<28} {:>22} {:>22}",
        "Observed final seq",
        format!(
            "{}/{}",
            r.unguarded.observed_final_seq, r.unguarded.expected_seq
        ),
        format!(
            "{}/{}",
            r.guarded.observed_final_seq, r.guarded.expected_seq
        )
    );
    println!(
        "{:<28} {:>22} {:>22}",
        "Lost updates", r.unguarded.lost_updates, r.guarded.lost_updates
    );
    println!(
        "{:<28} {:>22} {:>22}",
        "Torn reads / corruptions",
        r.unguarded.torn_reads_or_corruptions,
        r.guarded.torn_reads_or_corruptions
    );
    println!(
        "{:<28} {:>22} {:>22}",
        "Failed operations", r.unguarded.failed_ops, r.guarded.failed_ops
    );
    println!(
        "{:<28} {:>21.2}% {:>21.2}%",
        "Collision / corruption rate", r.unguarded.collision_rate_pct, r.guarded.collision_rate_pct
    );
    println!(
        "{:<28} {:>19} ms {:>19} ms",
        "Wall time", r.unguarded.wall_time_ms, r.guarded.wall_time_ms
    );
    println!(
        "{:<28} {:>19} KB {:>19} KB",
        "Process peak RSS", r.unguarded.process_peak_rss_kb, r.guarded.process_peak_rss_kb
    );
    println!(
        "{:<28} {:>22} {:>22}",
        "Monotonic fences minted", "-", r.guarded.fences_minted
    );
    println!("{}", "-".repeat(78));
    println!(
        "Shared Pool Check (--mode shared --max {}): {}/{} completed, peak concurrency = {}/{} ({}) in {} ms",
        r.shared_pool.max_cap,
        r.shared_pool.completed_workers,
        r.shared_pool.workers,
        r.shared_pool.peak_observed_concurrency,
        r.shared_pool.max_cap,
        if r.shared_pool.cap_respected {
            "PASS"
        } else {
            "FAIL"
        },
        r.shared_pool.wall_time_ms
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bench_guarded_phase_has_zero_collisions_and_monotonic_fences() {
        let guarded = run_guarded_phase(4, 3, 2).await.unwrap();
        assert_eq!(guarded.total_ops, 12);
        assert_eq!(guarded.observed_final_seq, 12);
        assert_eq!(guarded.lost_updates, 0);
        assert_eq!(guarded.torn_reads_or_corruptions, 0);
        assert_eq!(guarded.failed_ops, 0);
        assert_eq!(guarded.fences_minted, 12);

        let pool = run_shared_pool_phase(4, 2, 10).await.unwrap();
        assert!(pool.cap_respected);
        assert_eq!(pool.completed_workers, 4);
        assert_eq!(pool.failed_workers, 0);
        assert!(pool.peak_observed_concurrency <= 2);
    }
}
