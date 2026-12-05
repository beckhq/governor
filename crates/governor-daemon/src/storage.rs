use governor_core::AuditEvent;
use governor_engine::EngineState;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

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
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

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
    fn audit_log_appends_valid_jsonl_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl"));
        let ts = chrono::Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();

        log.append(&[AuditEvent {
            timestamp: ts,
            resource: "local-pg".to_string(),
            kind: AuditEventKind::Granted,
            owner: Some("lane-a".to_string()),
            lease_id: Some("local-pg-f1".to_string()),
            fence: Some(FenceToken(1)),
            detail: None,
        }])
        .unwrap();

        let content = fs::read_to_string(log.path()).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.fence, Some(FenceToken(1)));
    }
}
