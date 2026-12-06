use governor_core::AuditEvent;
use governor_engine::EngineState;
use std::fs::{self, File, OpenOptions};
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
    #[error("unsafe filesystem path `{0}`: {1}")]
    UnsafePath(PathBuf, String),
    #[error("state directory `{0}` is already locked by another daemon")]
    StateLocked(PathBuf),
}

/// Exclusive OS file lock held for the full lifetime of a Governor daemon instance so two
/// daemons can never share a state directory or race on socket replacement.
#[derive(Debug)]
pub struct StateDirLock {
    _file: File,
    path: PathBuf,
}

impl StateDirLock {
    pub fn acquire(state_dir: &Path) -> Result<Self, StorageError> {
        ensure_private_dir(state_dir)?;
        let lock_path = state_dir.join("daemon.lock");
        reject_symlink_if_exists(&lock_path)?;

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        let file = opts.open(&lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file` holds a valid open file descriptor; `LOCK_EX | LOCK_NB` is non-blocking.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(StorageError::StateLocked(state_dir.to_path_buf()));
                }
                return Err(StorageError::Io(err));
            }
        }

        Ok(Self {
            _file: file,
            path: lock_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StateDirLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // Explicitly unlock before closing the FD so a concurrent `fork()` -> `execve()`
            // window in the same process can never keep the `flock` held past `StateDirLock` drop.
            // SAFETY: `self._file` is a valid open file descriptor.
            unsafe {
                let _ = libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(StorageError::UnsafePath(
            path.to_path_buf(),
            "refusing to follow symlink".to_string(),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StorageError::Io(err)),
    }
}

/// Ensures a non-private parent directory (such as a shared socket directory like `/tmp`)
/// exists as a real, non-symlink directory without mutating its existing permissions.
pub fn ensure_existing_dir(dir: &Path) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::UnsafePath(
                    dir.to_path_buf(),
                    "directory path is a symlink".to_string(),
                ));
            }
            if !meta.is_dir() {
                return Err(StorageError::UnsafePath(
                    dir.to_path_buf(),
                    "path exists and is not a directory".to_string(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

/// Ensures `dir` exists as a real, non-symlink private state directory owned by the current
/// user with mode `0700` (no group or world permissions). Rejects shared/writable directories
/// such as `/tmp` rather than silently accepting or chmodding them.
pub fn ensure_private_dir(dir: &Path) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::UnsafePath(
                    dir.to_path_buf(),
                    "directory path is a symlink".to_string(),
                ));
            }
            if !meta.is_dir() {
                return Err(StorageError::UnsafePath(
                    dir.to_path_buf(),
                    "path exists and is not a directory".to_string(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                // SAFETY: `geteuid` has no preconditions and returns the effective UID.
                let euid = unsafe { libc::geteuid() };
                if meta.uid() != euid {
                    return Err(StorageError::UnsafePath(
                        dir.to_path_buf(),
                        format!(
                            "private state directory is owned by uid {}, expected {}",
                            meta.uid(),
                            euid
                        ),
                    ));
                }
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(StorageError::UnsafePath(
                        dir.to_path_buf(),
                        format!(
                            "private state directory has unsafe permissions {:04o} (must be 0700)",
                            mode
                        ),
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

fn sync_parent_dir(parent: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

/// Atomically writes `bytes` (`create_new temp -> write -> fsync -> rename -> fsync parent dir`)
/// with mode `0600` inside a verified private directory, rejecting symlinks.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    reject_symlink_if_exists(path)?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }
    sync_parent_dir(parent)?;
    Ok(())
}

/// Persists engine state (including monotonic fence counters) atomically to disk.
pub fn save_engine_state(path: &Path, state: &EngineState) -> Result<(), StorageError> {
    let json = serde_json::to_vec_pretty(state)?;
    write_atomic_private(path, &json)
}

/// Loads previously persisted engine state, returning `Default` when the file does not exist yet.
pub fn load_engine_state(path: &Path) -> Result<EngineState, StorageError> {
    reject_symlink_if_exists(path)?;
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

/// Append-only JSONL audit log with private (`0600`) file permissions and symlink rejection.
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
        reject_symlink_if_exists(&self.path)?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        let mut file = opts.open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(StorageError::UnsafePath(
                    self.path.clone(),
                    "audit path is not a regular file".to_string(),
                ));
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
            }
        }

        let mut buf = String::new();
        for event in events {
            buf.push_str(&serde_json::to_string(event)?);
            buf.push('\n');
        }
        file.write_all(buf.as_bytes())?;
        file.sync_data()?;
        Ok(())
    }

    /// Reads the most recent `limit` audit events, optionally filtered by `resource`.
    pub fn tail(
        &self,
        resource: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, StorageError> {
        reject_symlink_if_exists(&self.path)?;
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
    fn state_dir_lock_prevents_duplicate_daemon_instances() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");

        let _lock1 = StateDirLock::acquire(&state_dir).unwrap();
        let err = StateDirLock::acquire(&state_dir).unwrap_err();
        assert!(matches!(err, StorageError::StateLocked(_)));
    }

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
                invocation_id: None,
                try_only: false,
                transient: false,
                meta: BTreeMap::new(),
                actor_token_id: None,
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
        let log = AuditLog::new(dir.path().join("state").join("audit.jsonl"));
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
                actor_token_id: None,
            },
            AuditEvent {
                timestamp: ts,
                resource: "other".to_string(),
                kind: AuditEventKind::Granted,
                owner: Some("lane-b".to_string()),
                lease_id: Some("other-f1".to_string()),
                fence: Some(FenceToken(1)),
                detail: None,
                actor_token_id: None,
            },
            AuditEvent {
                timestamp: ts,
                resource: "local-pg".to_string(),
                kind: AuditEventKind::Released,
                owner: Some("lane-a".to_string()),
                lease_id: Some("local-pg-f1".to_string()),
                fence: Some(FenceToken(1)),
                detail: None,
                actor_token_id: None,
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

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_targets_for_state_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        ensure_private_dir(&state_dir).unwrap();
        let target = dir.path().join("real.txt");
        fs::write(&target, "keep").unwrap();
        let link = state_dir.join("state.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_atomic_private(&link, b"{}").unwrap_err();
        assert!(matches!(err, StorageError::UnsafePath(_, _)));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_rejects_world_or_group_accessible_existing_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let unsafe_dir = dir.path().join("shared-state");
        fs::create_dir(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let err = ensure_private_dir(&unsafe_dir).unwrap_err();
        assert!(matches!(err, StorageError::UnsafePath(_, _)));

        // Non-private socket parent check accepts it without mutating mode.
        ensure_existing_dir(&unsafe_dir).unwrap();
        let mode = fs::metadata(&unsafe_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }
}
