use governor_core::AuditEvent;
use governor_engine::EngineState;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Ensures `dir` exists with mode `0700` on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), StorageError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `bytes` (`write temp -> fsync -> rename`) with mode `0600` inside a `0700` dir.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Persists engine state (including monotonic fence counters) atomically to disk.
pub fn save_engine_state(path: &Path, state: &EngineState) -> Result<(), StorageError> {
    let json = serde_json::to_vec_pretty(state)?;
    write_atomic_private(path, &json)
}

/// Loads previously persisted engine state, returning `Default` when the file does not exist yet.
pub fn load_engine_state(path: &Path) -> Result<EngineState, StorageError> {
    if !path.exists() {
        return Ok(EngineState::default());
    }
    let bytes = fs::read(path)?;
    let state = serde_json::from_slice(&bytes)?;
    Ok(state)
}

/// Writes the daemon PID file atomically with `0600` permissions.
pub fn write_pid_file(path: &Path, pid: u32) -> Result<(), StorageError> {
    write_atomic_private(path, format!("{pid}\n").as_bytes())
}

/// Reads the daemon PID file if present and parseable.
pub fn read_pid_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

/// Append-only JSONL audit log with private (`0600`) file permissions.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, events: &[AuditEvent]) -> Result<(), StorageError> {
        if events.is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            ensure_private_dir(parent)?;
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&self.path)?;
        for event in events {
            let line = serde_json::to_string(event)?;
            writeln!(file, "{line}")?;
        }
        file.sync_data()?;
        Ok(())
    }

    /// Reads the most recent `limit` audit events, optionally filtered by `resource`.
    pub fn tail(
        &self,
        resource: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, StorageError> {
        if !self.path.exists() || limit == 0 {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(&self.path)?;
        let mut parsed: Vec<AuditEvent> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
            .filter(|ev| resource.is_none_or(|r| ev.resource == r))
            .collect();

        if parsed.len() > limit {
            parsed = parsed.split_off(parsed.len() - limit);
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use governor_core::{AuditEventKind, FakeClock, FenceToken, LeaseMode};
    use governor_engine::{AcquireRequest, Engine};
    use std::collections::BTreeMap;

    #[test]
    fn atomic_state_roundtrip_preserves_monotonic_fence_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state").join("engine.json");

        let clk = FakeClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap());
        let mut engine = Engine::new(clk.clone());
        let _ = engine
            .acquire_or_enqueue(AcquireRequest {
                resource: "build-tree".to_string(),
                owner: "lane-1".to_string(),
                mode: LeaseMode::Exclusive,
                priority: 0,
                ttl_secs: 600,
                max_shared_readers: None,
                command: None,
                meta: BTreeMap::new(),
            })
            .unwrap();

        save_engine_state(&state_path, engine.state()).unwrap();
        let restored = load_engine_state(&state_path).unwrap();
        assert_eq!(restored, *engine.state());
        assert_eq!(restored.resources["build-tree"].last_fence, FenceToken(1));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(state_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }
    }

    #[test]
    fn audit_log_appends_and_tails_filtered_jsonl_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl"));
        let ts = chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();

        log.append(&[
            AuditEvent {
                timestamp: ts,
                resource: "local-pg".to_string(),
                kind: AuditEventKind::Granted,
                owner: Some("lane-a".to_string()),
                lease_id: Some("local-pg-f1".to_string()),
                fence: Some(FenceToken(1)),
                detail: None,
            },
            AuditEvent {
                timestamp: ts,
                resource: "other".to_string(),
                kind: AuditEventKind::Granted,
                owner: Some("lane-b".to_string()),
                lease_id: Some("other-f1".to_string()),
                fence: Some(FenceToken(1)),
                detail: None,
            },
            AuditEvent {
                timestamp: ts,
                resource: "local-pg".to_string(),
                kind: AuditEventKind::Released,
                owner: Some("lane-a".to_string()),
                lease_id: Some("local-pg-f1".to_string()),
                fence: Some(FenceToken(1)),
                detail: None,
            },
        ])
        .unwrap();

        let filtered = log.tail(Some("local-pg"), 10).unwrap();
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[1].kind, AuditEventKind::Released);

        let limited = log.tail(None, 2).unwrap();
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].resource, "other");
        assert_eq!(limited[1].resource, "local-pg");
    }
}
