use crate::DaemonError;
use crate::paths::expand_tilde;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use governor_core::{CallerRole, GovernorConfig, GovernorError, RpcRequest, SecretString};
use std::fs;
use std::path::Path;

/// Authenticated bearer token resolved from config (`token`, `token_file`, or `token_env`).
#[derive(Debug, Clone)]
pub struct ResolvedAuthToken {
    pub id: String,
    pub role: CallerRole,
    pub secret: SecretString,
}

/// Trusted transport origin determined by the listener (never caller-supplied).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerTransport {
    Uds,
    Http,
}

/// Identity, role, and trusted transport of an incoming UDS or HTTP caller.
#[derive(Debug, Clone)]
pub struct CallerContext {
    pub role: CallerRole,
    pub token_id: Option<String>,
    pub transport: CallerTransport,
}

impl CallerContext {
    pub fn local_uds(require_operator_for_admin: bool) -> Self {
        Self {
            role: if require_operator_for_admin {
                CallerRole::Worker
            } else {
                CallerRole::Operator
            },
            token_id: None,
            transport: CallerTransport::Uds,
        }
    }

    pub fn from_token(token_id: String, role: CallerRole) -> Self {
        Self {
            role,
            token_id: Some(token_id),
            transport: CallerTransport::Http,
        }
    }

    pub fn unauthenticated_http() -> Self {
        Self {
            role: CallerRole::Operator,
            token_id: None,
            transport: CallerTransport::Http,
        }
    }
}

/// Generates a cryptographically random bearer token (`gov_<base64url>`, 256 bits entropy)
/// using the OS CSPRNG.
pub fn generate_token() -> Result<SecretString, DaemonError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| DaemonError::Protocol(format!("OS CSPRNG failure: {e}")))?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    Ok(SecretString::new(format!("gov_{encoded}")))
}

/// Reads and trims a bearer token from a file on disk (preferred over CLI flags so tokens stay out of `ps`).
pub fn load_token_from_file(path: &Path) -> Result<SecretString, DaemonError> {
    let expanded = expand_tilde(&path.to_string_lossy());
    let raw = fs::read_to_string(&expanded).map_err(|e| {
        DaemonError::Config(format!(
            "failed to read token file `{}`: {e}",
            expanded.display()
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::Config(format!(
            "token file `{}` is empty",
            expanded.display()
        )));
    }
    Ok(SecretString::new(trimmed.to_string()))
}

/// Resolves and validates all configured `[[auth.tokens]]` entries before starting or reloading.
pub fn resolve_auth_tokens(config: &GovernorConfig) -> Result<Vec<ResolvedAuthToken>, DaemonError> {
    config
        .validate()
        .map_err(|e| DaemonError::Config(e.to_string()))?;

    let mut out = Vec::with_capacity(config.auth.tokens.len());
    for entry in &config.auth.tokens {
        let raw = if let Some(inline) = &entry.token {
            inline.expose().trim().to_string()
        } else if let Some(file_path) = &entry.token_file {
            let expanded = expand_tilde(file_path);
            fs::read_to_string(&expanded)
                .map_err(|e| {
                    DaemonError::Config(format!(
                        "failed to read token_file `{}` for token `{}`: {e}",
                        expanded.display(),
                        entry.id
                    ))
                })?
                .trim()
                .to_string()
        } else if let Some(env_var) = &entry.token_env {
            std::env::var(env_var)
                .map_err(|_| {
                    DaemonError::Config(format!(
                        "missing environment variable `{env_var}` for token `{}`",
                        entry.id
                    ))
                })?
                .trim()
                .to_string()
        } else {
            return Err(DaemonError::Config(format!(
                "auth token `{}` has no token source",
                entry.id
            )));
        };

        if raw.is_empty() {
            return Err(DaemonError::Config(format!(
                "auth token `{}` resolved to an empty secret",
                entry.id
            )));
        }

        out.push(ResolvedAuthToken {
            id: entry.id.clone(),
            role: entry.role,
            secret: SecretString::new(raw),
        });
    }
    Ok(out)
}

/// Validates a candidate bearer token using constant-time comparison across all configured tokens.
pub fn authenticate_bearer(
    tokens: &[ResolvedAuthToken],
    candidate: &str,
) -> Option<(String, CallerRole)> {
    let mut matched: Option<(String, CallerRole)> = None;
    for tok in tokens {
        if tok.secret.ct_eq_str(candidate) && matched.is_none() {
            matched = Some((tok.id.clone(), tok.role));
        }
    }
    matched
}

/// Returns the minimum `CallerRole` required for an RPC request.
pub fn required_role(req: &RpcRequest) -> CallerRole {
    match req {
        RpcRequest::Ping
        | RpcRequest::Status { .. }
        | RpcRequest::QueueLs { .. }
        | RpcRequest::Audit { .. }
        | RpcRequest::Verify { .. } => CallerRole::Read,

        RpcRequest::Acquire { .. }
        | RpcRequest::Renew { .. }
        | RpcRequest::Release { .. }
        | RpcRequest::AttachPgid { .. }
        | RpcRequest::NextCounter { .. }
        | RpcRequest::CancelLease { .. } => CallerRole::Worker,

        RpcRequest::ClearDirty { .. }
        | RpcRequest::QueueBump { .. }
        | RpcRequest::QueueReorder { .. }
        | RpcRequest::QueueCancel { .. }
        | RpcRequest::ReloadConfig
        | RpcRequest::Shutdown => CallerRole::Operator,
    }
}

/// Enforces baseline role authorization for an incoming RPC request.
/// Note: `CancelLease` for `Worker` additionally enforces own-lease/own-waiter ownership inside
/// `handle_cancel_lease`.
pub fn authorize_request(req: &RpcRequest, caller: &CallerContext) -> Result<(), GovernorError> {
    let needed = required_role(req);
    if caller.role < needed {
        return Err(GovernorError::Unauthorized(format!(
            "role `{}` cannot perform operation requiring `{needed}` role",
            caller.role
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use governor_core::LeaseMode;
    use std::collections::BTreeMap;

    #[test]
    fn role_authorization_matrix_enforces_read_worker_operator_boundaries() {
        let read = CallerContext::from_token("ro".into(), CallerRole::Read);
        let worker = CallerContext::from_token("wk".into(), CallerRole::Worker);
        let operator = CallerContext::from_token("op".into(), CallerRole::Operator);

        let status = RpcRequest::Status { resource: None };
        let acquire = RpcRequest::Acquire {
            resource: "db".into(),
            owner: "lane-1".into(),
            mode: LeaseMode::Exclusive,
            priority: 0,
            ttl_secs: Some(60),
            max_shared_readers: None,
            command: None,
            invocation_id: None,
            try_only: false,
            meta: BTreeMap::new(),
            wait: false,
            wait_timeout_secs: None,
        };
        let next = RpcRequest::NextCounter {
            name: "ports".into(),
            count: 1,
        };
        let clear = RpcRequest::ClearDirty {
            resource: "db".into(),
        };
        let reload = RpcRequest::ReloadConfig;

        assert!(authorize_request(&status, &read).is_ok());
        assert!(authorize_request(&acquire, &read).is_err());
        assert!(authorize_request(&next, &read).is_err());
        assert!(authorize_request(&clear, &read).is_err());

        assert!(authorize_request(&status, &worker).is_ok());
        assert!(authorize_request(&acquire, &worker).is_ok());
        assert!(authorize_request(&next, &worker).is_ok());
        assert!(authorize_request(&clear, &worker).is_err());
        assert!(authorize_request(&reload, &worker).is_err());

        assert!(authorize_request(&clear, &operator).is_ok());
        assert!(authorize_request(&reload, &operator).is_ok());
    }

    #[test]
    fn resolves_token_from_file_and_authenticates_in_constant_time() {
        let dir = tempfile::tempdir().unwrap();
        let tok_file = dir.path().join("worker.tok");
        fs::write(&tok_file, "gov_secret_worker_token\n").unwrap();

        let cfg = GovernorConfig::from_toml_str(&format!(
            r#"
            [[auth.tokens]]
            id = "worker-1"
            role = "worker"
            token_file = "{}"
            "#,
            tok_file.display()
        ))
        .unwrap();

        let resolved = resolve_auth_tokens(&cfg).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(
            authenticate_bearer(&resolved, "gov_secret_worker_token"),
            Some(("worker-1".to_string(), CallerRole::Worker))
        );
        assert_eq!(authenticate_bearer(&resolved, "wrong"), None);
    }
}
