use crate::DaemonError;
use governor_core::GovernorConfig;
use std::fs;
use std::path::{Path, PathBuf};

/// Resolved filesystem paths for a Governor daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub state_path: PathBuf,
    pub audit_path: PathBuf,
    pub pid_path: PathBuf,
}

/// Expands a leading `~` or `~/` using `HOME` (pure env lookup, zero external deps).
pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Default state directory (`~/.local/state/governor`).
pub fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("governor");
    }
    expand_tilde("~/.local/state/governor")
}

/// Default config path (`~/.config/governor/governor.toml`).
pub fn default_user_config_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("governor").join("governor.toml");
    }
    expand_tilde("~/.config/governor/governor.toml")
}

/// Loads optional `governor.toml` following precedence:
/// 1. Explicit `--config` / `GOVERNOR_CONFIG` (error if missing)
/// 2. `./governor.toml` (if present)
/// 3. `~/.config/governor/governor.toml` (if present)
/// 4. Zero-config `GovernorConfig::default()`
pub fn load_config(
    explicit: Option<&Path>,
) -> Result<(GovernorConfig, Option<PathBuf>), DaemonError> {
    if let Some(path) = explicit {
        let expanded = expand_tilde(&path.to_string_lossy());
        let raw = fs::read_to_string(&expanded).map_err(|e| {
            DaemonError::Config(format!("failed to read `{}`: {e}", expanded.display()))
        })?;
        let cfg = GovernorConfig::from_toml_str(&raw).map_err(|e| {
            DaemonError::Config(format!(
                "invalid TOML in `{}`: {}",
                expanded.display(),
                governor_core::sanitize_toml_error(&raw, &e)
            ))
        })?;
        cfg.validate().map_err(|e| {
            DaemonError::Config(format!("invalid config in `{}`: {e}", expanded.display()))
        })?;
        return Ok((cfg, Some(expanded)));
    }

    let local = PathBuf::from("governor.toml");
    if local.is_file() {
        let raw = fs::read_to_string(&local).map_err(|e| {
            DaemonError::Config(format!("failed to read `{}`: {e}", local.display()))
        })?;
        let cfg = GovernorConfig::from_toml_str(&raw).map_err(|e| {
            DaemonError::Config(format!(
                "invalid TOML in `{}`: {}",
                local.display(),
                governor_core::sanitize_toml_error(&raw, &e)
            ))
        })?;
        cfg.validate().map_err(|e| {
            DaemonError::Config(format!("invalid config in `{}`: {e}", local.display()))
        })?;
        return Ok((cfg, Some(local)));
    }

    let user_cfg = default_user_config_path();
    if user_cfg.is_file() {
        let raw = fs::read_to_string(&user_cfg).map_err(|e| {
            DaemonError::Config(format!("failed to read `{}`: {e}", user_cfg.display()))
        })?;
        let cfg = GovernorConfig::from_toml_str(&raw).map_err(|e| {
            DaemonError::Config(format!(
                "invalid TOML in `{}`: {}",
                user_cfg.display(),
                governor_core::sanitize_toml_error(&raw, &e)
            ))
        })?;
        cfg.validate().map_err(|e| {
            DaemonError::Config(format!("invalid config in `{}`: {e}", user_cfg.display()))
        })?;
        return Ok((cfg, Some(user_cfg)));
    }

    Ok((GovernorConfig::default(), None))
}

/// Resolves a stable host identifier for tagging local vs. remote tracked PGIDs.
pub fn resolve_host_id(config: &GovernorConfig) -> String {
    if let Some(explicit) = &config.daemon.host_id
        && !explicit.trim().is_empty()
    {
        return explicit.trim().to_string();
    }
    current_hostname().unwrap_or_else(|| "localhost".to_string())
}

/// Returns the local machine's hostname via POSIX `gethostname`.
pub fn current_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is valid writable memory of length `buf.len()`.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc != 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..nul]).trim().to_string();
        if name.is_empty() { None } else { Some(name) }
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Resolves daemon socket and state file paths.
pub fn resolve_runtime_paths(
    socket_override: Option<&Path>,
    config: &GovernorConfig,
) -> RuntimePaths {
    resolve_runtime_paths_with_state_dir(socket_override, None, config)
}

/// Resolves daemon socket and state file paths with an optional explicit `--state-dir` override
/// so foreground and detached daemon startups always share the exact same state directory.
pub fn resolve_runtime_paths_with_state_dir(
    socket_override: Option<&Path>,
    state_dir_override: Option<&Path>,
    config: &GovernorConfig,
) -> RuntimePaths {
    let socket_path = if let Some(sock) = socket_override {
        expand_tilde(&sock.to_string_lossy())
    } else if let Some(cfg_sock) = &config.daemon.socket {
        expand_tilde(cfg_sock)
    } else {
        default_state_dir().join("governor.sock")
    };

    let state_dir = if let Some(dir) = state_dir_override {
        expand_tilde(&dir.to_string_lossy())
    } else if let Some(cfg_dir) = &config.daemon.state_dir {
        expand_tilde(cfg_dir)
    } else if socket_override.is_some() {
        socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(default_state_dir)
    } else {
        default_state_dir()
    };

    RuntimePaths {
        state_path: state_dir.join("engine.json"),
        audit_path: state_dir.join("audit.jsonl"),
        pid_path: state_dir.join("daemon.pid"),
        socket_path,
        state_dir,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_override_colocates_state_dir_when_unconfigured() {
        let cfg = GovernorConfig::default();
        let sock = Path::new("/tmp/governor-test-iso/custom.sock");
        let paths = resolve_runtime_paths(Some(sock), &cfg);
        assert_eq!(paths.socket_path, sock);
        assert_eq!(paths.state_dir, Path::new("/tmp/governor-test-iso"));
        assert_eq!(
            paths.state_path,
            Path::new("/tmp/governor-test-iso/engine.json")
        );
    }

    #[test]
    fn explicit_state_dir_keeps_foreground_and_detached_identical() {
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            socket = "/tmp/custom-sock-dir/governor.sock"
            "#,
        )
        .unwrap();
        let fg = resolve_runtime_paths(None, &cfg);
        let detached =
            resolve_runtime_paths_with_state_dir(Some(&fg.socket_path), Some(&fg.state_dir), &cfg);
        assert_eq!(fg, detached);
    }

    #[test]
    fn explicit_config_file_loads_and_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("governor.toml");
        fs::write(
            &cfg_path,
            r#"
            [daemon]
            default_ttl = "5m"
            "#,
        )
        .unwrap();

        let (cfg, loaded_path) = load_config(Some(&cfg_path)).unwrap();
        assert_eq!(cfg.daemon.default_ttl_secs, 300);
        assert_eq!(loaded_path.as_deref(), Some(cfg_path.as_path()));

        let missing = dir.path().join("missing.toml");
        assert!(load_config(Some(&missing)).is_err());
    }

    #[test]
    fn toml_parse_error_redacts_inline_secret_values() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("governor.toml");
        fs::write(
            &cfg_path,
            r#"
[[auth.tokens]]
id = "ci"
role = "admin"
token = "gov_SECRET_CANARY_123"
bad_field = [1, 2
"#,
        )
        .unwrap();

        let err = load_config(Some(&cfg_path)).unwrap_err();
        let rendered = err.to_string();
        assert!(
            !rendered.contains("gov_SECRET_CANARY_123"),
            "TOML error leaked secret value: {rendered}"
        );
        assert!(
            rendered.contains("line "),
            "TOML error should still report line/col location: {rendered}"
        );

        // Unquoted numeric token value must also never leak via toml type-mismatch error message.
        let cfg_num_path = dir.path().join("governor-num.toml");
        fs::write(
            &cfg_num_path,
            r#"
[[auth.tokens]]
id = "ci"
role = "worker"
token = 123456789123456789
"#,
        )
        .unwrap();
        let num_err = load_config(Some(&cfg_num_path)).unwrap_err().to_string();
        let num_json = serde_json::json!({ "message": num_err }).to_string();
        assert!(
            !num_err.contains("123456789123456789"),
            "TOML type error leaked unquoted numeric token: {num_err}"
        );
        assert!(
            !num_json.contains("123456789123456789"),
            "JSON error leaked unquoted numeric token: {num_json}"
        );
    }
}
