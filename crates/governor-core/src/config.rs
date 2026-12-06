use crate::duration::{deserialize_duration_secs, deserialize_opt_duration_secs};
use crate::{CallerRole, GovernorError, SecretString, validate_meta_keys};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Optional user configuration loaded from `governor.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovernorConfig {
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub resources: BTreeMap<String, ResourceConfig>,
    #[serde(default)]
    pub pools: BTreeMap<String, PoolConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
}

/// Optional HTTP/HTTPS listener configuration under `[daemon.http]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
}

/// Bearer token authentication configuration under `[auth]` / `[[auth.tokens]]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthConfig {
    #[serde(default)]
    pub tokens: Vec<AuthTokenConfig>,
}

/// Single bearer token entry with a scoped role (`read`, `worker`, or `operator`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthTokenConfig {
    pub id: String,
    pub role: CallerRole,
    #[serde(default)]
    pub token: Option<SecretString>,
    #[serde(default)]
    pub token_file: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
}

/// Global daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonConfig {
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub state_dir: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub require_operator_for_admin: bool,
    #[serde(default = "default_sweep_interval_ms")]
    pub sweep_interval_ms: u64,
    #[serde(
        default = "default_ttl_secs",
        alias = "default_ttl",
        deserialize_with = "deserialize_duration_secs"
    )]
    pub default_ttl_secs: u64,
    #[serde(
        default = "default_max_ttl_secs",
        alias = "max_ttl",
        deserialize_with = "deserialize_duration_secs"
    )]
    pub max_ttl_secs: u64,
    #[serde(
        default = "default_reap_grace_secs",
        alias = "reap_grace",
        deserialize_with = "deserialize_duration_secs"
    )]
    pub reap_grace_secs: u64,
    #[serde(
        default = "default_hook_timeout_secs",
        alias = "hook_timeout",
        deserialize_with = "deserialize_duration_secs"
    )]
    pub hook_timeout_secs: u64,
    #[serde(
        default,
        alias = "idle_warn_after",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub idle_warn_after_secs: Option<u64>,
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub http: HttpConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket: None,
            state_dir: None,
            host_id: None,
            require_operator_for_admin: false,
            sweep_interval_ms: default_sweep_interval_ms(),
            default_ttl_secs: default_ttl_secs(),
            max_ttl_secs: default_max_ttl_secs(),
            reap_grace_secs: default_reap_grace_secs(),
            hook_timeout_secs: default_hook_timeout_secs(),
            idle_warn_after_secs: None,
            hooks: HooksConfig::default(),
            http: HttpConfig::default(),
        }
    }
}

/// Selection strategy for named resource pools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStrategy {
    #[default]
    Order,
    LeastRecentlyUsed,
    RoundRobin,
}

impl fmt::Display for PoolStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Order => f.write_str("order"),
            Self::LeastRecentlyUsed => f.write_str("least_recently_used"),
            Self::RoundRobin => f.write_str("round_robin"),
        }
    }
}

/// Named resource pool definition (`[pools.<name>]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolConfig {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub strategy: PoolStrategy,
    #[serde(
        default,
        alias = "default_ttl",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub default_ttl_secs: Option<u64>,
    #[serde(
        default,
        alias = "max_ttl",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub max_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(
        default,
        alias = "reap_grace",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub reap_grace_secs: Option<u64>,
    #[serde(
        default,
        alias = "hook_timeout",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub hook_timeout_secs: Option<u64>,
    #[serde(
        default,
        alias = "idle_warn_after",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub idle_warn_after_secs: Option<u64>,
    #[serde(default)]
    pub quarantine_on_expire: Option<bool>,
    #[serde(default)]
    pub hooks: HooksConfig,
}

/// Per-resource scheduling policy and optional shell hooks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceConfig {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(
        default,
        alias = "default_ttl",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub default_ttl_secs: Option<u64>,
    #[serde(
        default,
        alias = "max_ttl",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub max_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(
        default,
        alias = "reap_grace",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub reap_grace_secs: Option<u64>,
    #[serde(
        default,
        alias = "hook_timeout",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub hook_timeout_secs: Option<u64>,
    #[serde(
        default,
        alias = "idle_warn_after",
        deserialize_with = "deserialize_opt_duration_secs"
    )]
    pub idle_warn_after_secs: Option<u64>,
    /// Auto-enabled when `hooks.postcondition` is set unless explicitly overridden.
    #[serde(default)]
    pub quarantine_on_expire: Option<bool>,
    /// Arbitrary operator-configured member metadata exported as `GOVERNOR_RESOURCE_META_<KEY>`.
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    #[serde(default)]
    pub hooks: HooksConfig,
}

impl ResourceConfig {
    /// Returns whether an expired exclusive lease should quarantine the resource as `Dirty`.
    /// Automatically enabled whenever a `postcondition` hook is defined.
    pub fn effective_quarantine_on_expire(&self) -> bool {
        self.quarantine_on_expire
            .unwrap_or(self.hooks.postcondition.is_some())
    }
}

/// Pluggable domain-agnostic shell hooks for a resource, pool, or daemon fallback.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HooksConfig {
    #[serde(default)]
    pub precondition: Option<String>,
    #[serde(default)]
    pub postcondition: Option<String>,
    #[serde(default)]
    pub on_grant: Option<String>,
    #[serde(default)]
    pub on_expire: Option<String>,
    #[serde(default)]
    pub on_dirty: Option<String>,
    #[serde(default)]
    pub on_postcondition_fail: Option<String>,
    #[serde(default)]
    pub stall_check: Option<String>,
    #[serde(default)]
    pub on_stall: Option<String>,
}

impl HooksConfig {
    /// Returns a merged `HooksConfig` where `self` takes precedence over `fallback`.
    pub fn with_fallback(&self, fallback: &HooksConfig) -> HooksConfig {
        HooksConfig {
            precondition: self
                .precondition
                .clone()
                .or_else(|| fallback.precondition.clone()),
            postcondition: self
                .postcondition
                .clone()
                .or_else(|| fallback.postcondition.clone()),
            on_grant: self.on_grant.clone().or_else(|| fallback.on_grant.clone()),
            on_expire: self
                .on_expire
                .clone()
                .or_else(|| fallback.on_expire.clone()),
            on_dirty: self.on_dirty.clone().or_else(|| fallback.on_dirty.clone()),
            on_postcondition_fail: self
                .on_postcondition_fail
                .clone()
                .or_else(|| fallback.on_postcondition_fail.clone()),
            stall_check: self
                .stall_check
                .clone()
                .or_else(|| fallback.stall_check.clone()),
            on_stall: self.on_stall.clone().or_else(|| fallback.on_stall.clone()),
        }
    }
}

fn default_sweep_interval_ms() -> u64 {
    500
}

fn default_ttl_secs() -> u64 {
    600
}

fn default_max_ttl_secs() -> u64 {
    3600
}

fn default_reap_grace_secs() -> u64 {
    10
}

fn default_hook_timeout_secs() -> u64 {
    120
}

/// Formats a TOML parse error with 1-based line/column and a sanitized error category only,
/// never echoing raw source snippets or parser fragments (which can contain unquoted secret
/// values such as `token = 123456789123456789`).
pub fn sanitize_toml_error(raw: &str, err: &toml::de::Error) -> String {
    let raw_msg = err.message().to_ascii_lowercase();
    let category = if raw_msg.starts_with("invalid type:") {
        "invalid value type for configuration field"
    } else if raw_msg.starts_with("unknown field") {
        "unknown configuration field"
    } else if raw_msg.starts_with("missing field") {
        "missing required configuration field"
    } else if raw_msg.starts_with("duplicate key") {
        "duplicate configuration key"
    } else if raw_msg.contains("unknown variant") {
        "invalid enum variant for configuration field"
    } else if raw_msg.contains("invalid value") {
        "invalid configuration value"
    } else if raw_msg.contains("unterminated")
        || raw_msg.contains("expected")
        || raw_msg.contains("invalid")
    {
        "TOML syntax error"
    } else {
        "malformed TOML configuration"
    };

    if let Some(span) = err.span() {
        let offset = span.start.min(raw.len());
        let prefix = &raw[..offset];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = prefix
            .rsplit_once('\n')
            .map_or(prefix.chars().count(), |(_, tail)| tail.chars().count())
            + 1;
        format!("line {line}, col {col}: {category}")
    } else {
        category.to_string()
    }
}

impl GovernorConfig {
    /// Parses a `governor.toml` document into a config struct.
    pub fn from_toml_str(input: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(input)
    }

    /// Validates all cross-field invariants (pool/resource disjointness, unique non-empty members,
    /// resource metadata key sanitization, auth token config, TLS pairing, and watchdog durations).
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.daemon.idle_warn_after_secs == Some(0) {
            return Err(GovernorError::InvalidConfig(
                "daemon.idle_warn_after must be > 0".to_string(),
            ));
        }

        if self.daemon.http.tls_cert.is_some() != self.daemon.http.tls_key.is_some() {
            return Err(GovernorError::InvalidConfig(
                "daemon.http.tls_cert and daemon.http.tls_key must both be set or both omitted"
                    .to_string(),
            ));
        }

        for (name, rcfg) in &self.resources {
            if name.trim().is_empty() {
                return Err(GovernorError::InvalidConfig(
                    "resource name cannot be empty".to_string(),
                ));
            }
            if rcfg.idle_warn_after_secs == Some(0) {
                return Err(GovernorError::InvalidConfig(format!(
                    "resources.{name}.idle_warn_after must be > 0"
                )));
            }
            if let Some(0) = rcfg.max_shared_readers {
                return Err(GovernorError::InvalidMaxShared(0));
            }
            validate_meta_keys(&rcfg.meta)?;
        }

        for (pool_name, pcfg) in &self.pools {
            if pool_name.trim().is_empty() {
                return Err(GovernorError::InvalidConfig(
                    "pool name cannot be empty".to_string(),
                ));
            }
            if self.resources.contains_key(pool_name) {
                return Err(GovernorError::InvalidConfig(format!(
                    "name `{pool_name}` cannot appear in both [resources.*] and [pools.*]"
                )));
            }
            if pcfg.members.is_empty() {
                return Err(GovernorError::InvalidConfig(format!(
                    "pool `{pool_name}` must declare at least one member"
                )));
            }
            if pcfg.idle_warn_after_secs == Some(0) {
                return Err(GovernorError::InvalidConfig(format!(
                    "pools.{pool_name}.idle_warn_after must be > 0"
                )));
            }
            if let Some(0) = pcfg.max_shared_readers {
                return Err(GovernorError::InvalidMaxShared(0));
            }
            let mut seen_members = BTreeSet::new();
            for member in &pcfg.members {
                if member.trim().is_empty() {
                    return Err(GovernorError::InvalidConfig(format!(
                        "pool `{pool_name}` contains an empty member name"
                    )));
                }
                if self.pools.contains_key(member) {
                    return Err(GovernorError::InvalidConfig(format!(
                        "pool `{pool_name}` member `{member}` cannot reference another pool"
                    )));
                }
                if !seen_members.insert(member.as_str()) {
                    return Err(GovernorError::InvalidConfig(format!(
                        "pool `{pool_name}` contains duplicate member `{member}`"
                    )));
                }
            }
        }

        let mut seen_token_ids = BTreeSet::new();
        for tok in &self.auth.tokens {
            if tok.id.trim().is_empty() {
                return Err(GovernorError::InvalidConfig(
                    "auth.tokens[].id cannot be empty".to_string(),
                ));
            }
            if !seen_token_ids.insert(tok.id.as_str()) {
                return Err(GovernorError::InvalidConfig(format!(
                    "duplicate auth token id `{}`",
                    tok.id
                )));
            }
            let sources = usize::from(tok.token.is_some())
                + usize::from(tok.token_file.is_some())
                + usize::from(tok.token_env.is_some());
            if sources != 1 {
                return Err(GovernorError::InvalidConfig(format!(
                    "auth token `{}` must specify exactly one of `token`, `token_file`, or `token_env`",
                    tok.id
                )));
            }
        }

        Ok(())
    }

    pub fn is_pool(&self, name: &str) -> bool {
        self.pools.contains_key(name)
    }

    /// Returns all pool names containing `resource` in canonical lexicographical order.
    pub fn pools_for_member(&self, resource: &str) -> Vec<String> {
        self.pools
            .iter()
            .filter(|(_, pool)| pool.members.iter().any(|m| m == resource))
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn first_pool_for_member(&self, resource: &str) -> Option<&PoolConfig> {
        self.pools
            .values()
            .find(|pool| pool.members.iter().any(|m| m == resource))
    }

    pub fn resource_meta(&self, resource: &str) -> BTreeMap<String, String> {
        self.resources
            .get(resource)
            .map(|r| r.meta.clone())
            .unwrap_or_default()
    }

    pub fn effective_default_ttl_secs(&self, target: &str) -> u64 {
        if let Some(pool) = self.pools.get(target) {
            return pool
                .default_ttl_secs
                .unwrap_or(self.daemon.default_ttl_secs);
        }
        self.resources
            .get(target)
            .and_then(|r| r.default_ttl_secs)
            .or_else(|| {
                self.first_pool_for_member(target)
                    .and_then(|p| p.default_ttl_secs)
            })
            .unwrap_or(self.daemon.default_ttl_secs)
    }

    pub fn effective_max_ttl_secs(&self, target: &str) -> u64 {
        if let Some(pool) = self.pools.get(target) {
            return pool.max_ttl_secs.unwrap_or(self.daemon.max_ttl_secs);
        }
        self.resources
            .get(target)
            .and_then(|r| r.max_ttl_secs)
            .or_else(|| {
                self.first_pool_for_member(target)
                    .and_then(|p| p.max_ttl_secs)
            })
            .unwrap_or(self.daemon.max_ttl_secs)
    }

    pub fn effective_reap_grace_secs(&self, resource: &str) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.reap_grace_secs)
            .or_else(|| {
                self.first_pool_for_member(resource)
                    .and_then(|p| p.reap_grace_secs)
            })
            .unwrap_or(self.daemon.reap_grace_secs)
    }

    pub fn effective_hook_timeout_secs(&self, resource: &str) -> u64 {
        self.effective_hook_timeout_secs_with_pool(resource, None)
    }

    pub fn effective_hook_timeout_secs_with_pool(&self, resource: &str, pool: Option<&str>) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.hook_timeout_secs)
            .or_else(|| {
                pool.and_then(|p| self.pools.get(p))
                    .or_else(|| self.first_pool_for_member(resource))
                    .and_then(|p| p.hook_timeout_secs)
            })
            .unwrap_or(self.daemon.hook_timeout_secs)
    }

    pub fn effective_idle_warn_after_secs(&self, resource: &str) -> Option<u64> {
        self.resources
            .get(resource)
            .and_then(|r| r.idle_warn_after_secs)
            .or_else(|| {
                self.first_pool_for_member(resource)
                    .and_then(|p| p.idle_warn_after_secs)
            })
            .or(self.daemon.idle_warn_after_secs)
    }

    pub fn effective_max_shared_readers(&self, resource: &str) -> Option<usize> {
        self.resources
            .get(resource)
            .and_then(|r| r.max_shared_readers)
            .or_else(|| {
                self.first_pool_for_member(resource)
                    .and_then(|p| p.max_shared_readers)
            })
    }

    pub fn effective_quarantine_on_expire(&self, resource: &str) -> bool {
        if let Some(rcfg) = self.resources.get(resource)
            && let Some(explicit) = rcfg.quarantine_on_expire
        {
            return explicit;
        }
        if self.daemon.hooks.postcondition.is_some() {
            return true;
        }
        if self
            .resources
            .get(resource)
            .is_some_and(|r| r.hooks.postcondition.is_some())
        {
            return true;
        }
        // For overlapping pools, fail closed if ANY containing pool configures quarantine or postcondition.
        for pool in self
            .pools
            .values()
            .filter(|p| p.members.iter().any(|m| m == resource))
        {
            if pool.quarantine_on_expire == Some(true) || pool.hooks.postcondition.is_some() {
                return true;
            }
        }
        false
    }

    pub fn effective_quarantine_on_expire_for_pool(
        &self,
        resource: &str,
        pool: Option<&str>,
    ) -> bool {
        if let Some(rcfg) = self.resources.get(resource)
            && let Some(explicit) = rcfg.quarantine_on_expire
        {
            return explicit;
        }
        if let Some(pool_name) = pool
            && let Some(pcfg) = self.pools.get(pool_name)
        {
            if let Some(explicit) = pcfg.quarantine_on_expire {
                return explicit;
            }
            if pcfg.hooks.postcondition.is_some() {
                return true;
            }
        }
        self.effective_hooks(resource, pool).postcondition.is_some()
            || self.effective_quarantine_on_expire(resource)
    }

    pub fn pool_quarantine_on_expire(&self, pool: &str) -> bool {
        let Some(pcfg) = self.pools.get(pool) else {
            return self.daemon.hooks.postcondition.is_some();
        };
        pcfg.quarantine_on_expire.unwrap_or_else(|| {
            pcfg.hooks.postcondition.is_some() || self.daemon.hooks.postcondition.is_some()
        })
    }

    /// Returns merged hooks with precedence: `resource` -> `pool` (explicit or containing) -> `daemon`.
    pub fn effective_hooks(&self, resource: &str, pool: Option<&str>) -> HooksConfig {
        let mut merged = self
            .resources
            .get(resource)
            .map(|r| r.hooks.clone())
            .unwrap_or_default();
        if let Some(pool_cfg) = pool.and_then(|p| self.pools.get(p)) {
            merged = merged.with_fallback(&pool_cfg.hooks);
        } else if let Some(pool_cfg) = self.first_pool_for_member(resource) {
            merged = merged.with_fallback(&pool_cfg.hooks);
        }
        merged.with_fallback(&self.daemon.hooks)
    }

    pub fn hooks_for(&self, resource: &str) -> Option<&HooksConfig> {
        self.resources.get(resource).map(|r| &r.hooks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_generic_governor_toml() {
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            sweep_interval_ms = 250
            default_ttl_secs = 900

            [resources.build-checkout]
            description = "Shared native checkout"
            max_shared_readers = 4

            [resources.build-checkout.hooks]
            postcondition = "./scripts/restore-main.sh"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();

        assert_eq!(cfg.daemon.sweep_interval_ms, 250);
        assert_eq!(cfg.daemon.default_ttl_secs, 900);
        let res = &cfg.resources["build-checkout"];
        assert_eq!(res.max_shared_readers, Some(4));
        assert!(res.effective_quarantine_on_expire());
        assert_eq!(
            res.hooks.postcondition.as_deref(),
            Some("./scripts/restore-main.sh")
        );
    }

    #[test]
    fn parses_human_duration_fields_from_prd_schema() {
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            socket = "~/.local/state/governor/governor.sock"
            state_dir = "~/.local/state/governor"
            sweep_interval_ms = 500
            default_ttl = "10m"
            max_ttl = "60m"
            reap_grace = "10s"

            [resources.build-checkout]
            description = "Shared native C++/Rust build checkout"
            default_ttl = "20m"
            max_ttl = "45m"
            max_shared_readers = 8
            reap_grace = "15s"
            hook_timeout = "120s"

            [resources.build-checkout.hooks]
            precondition = "./scripts/check-clean.sh"
            postcondition = "./scripts/restore-main.sh"
            on_grant = "./scripts/notify-lane.sh"
            on_expire = "./scripts/on-expire.sh"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();

        assert_eq!(cfg.daemon.default_ttl_secs, 600);
        assert_eq!(cfg.daemon.max_ttl_secs, 3600);
        assert_eq!(cfg.daemon.reap_grace_secs, 10);
        assert_eq!(cfg.effective_default_ttl_secs("build-checkout"), 1200);
        assert_eq!(cfg.effective_max_ttl_secs("build-checkout"), 2700);
        assert_eq!(cfg.effective_reap_grace_secs("build-checkout"), 15);
        assert_eq!(cfg.effective_hook_timeout_secs("build-checkout"), 120);
        assert!(cfg.resources["build-checkout"].effective_quarantine_on_expire());
        assert_eq!(cfg.effective_default_ttl_secs("implicit-resource"), 600);
    }

    #[test]
    fn validates_pools_disjointness_member_uniqueness_and_hook_precedence() {
        let cfg = GovernorConfig::from_toml_str(
            r#"
            [daemon]
            idle_warn_after = "5m"

            [daemon.hooks]
            on_dirty = "echo global-dirty"
            on_stall = "echo global-stall"

            [resources.sim-1]
            meta = { udid = "SIM-1", device = "iPhone 16" }

            [resources.sim-2]
            meta = { udid = "SIM-2" }

            [resources.sim-2.hooks]
            on_dirty = "echo sim2-dirty"

            [pools.ios-sims]
            description = "iOS Simulator pool"
            members = ["sim-1", "sim-2"]
            strategy = "round_robin"
            default_ttl = "15m"

            [pools.ios-sims.hooks]
            precondition = "echo pool-pre"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();

        assert_eq!(cfg.pools["ios-sims"].strategy, PoolStrategy::RoundRobin);
        assert_eq!(cfg.effective_default_ttl_secs("ios-sims"), 900);
        assert_eq!(cfg.effective_default_ttl_secs("sim-1"), 900);
        assert_eq!(cfg.effective_idle_warn_after_secs("sim-1"), Some(300));

        let h1 = cfg.effective_hooks("sim-1", Some("ios-sims"));
        assert_eq!(h1.precondition.as_deref(), Some("echo pool-pre"));
        assert_eq!(h1.on_dirty.as_deref(), Some("echo global-dirty"));
        assert_eq!(h1.on_stall.as_deref(), Some("echo global-stall"));

        let h2 = cfg.effective_hooks("sim-2", Some("ios-sims"));
        assert_eq!(h2.on_dirty.as_deref(), Some("echo sim2-dirty"));

        // Disjointness violation
        let bad_overlap = GovernorConfig::from_toml_str(
            r#"
            [resources.shared-name]
            [pools.shared-name]
            members = ["a"]
            "#,
        )
        .unwrap();
        assert!(bad_overlap.validate().is_err());

        // Duplicate member violation
        let bad_dup = GovernorConfig::from_toml_str(
            r#"
            [pools.gpu]
            members = ["gpu-0", "gpu-0"]
            "#,
        )
        .unwrap();
        assert!(bad_dup.validate().is_err());

        // Empty members violation
        let bad_empty = GovernorConfig::from_toml_str(
            r#"
            [pools.gpu]
            members = []
            "#,
        )
        .unwrap();
        assert!(bad_empty.validate().is_err());
    }

    #[test]
    fn sanitize_toml_error_never_echoes_unquoted_numeric_token_values() {
        let raw = r#"
[[auth.tokens]]
id = "ci"
role = "worker"
token = 123456789123456789
"#;
        let err = GovernorConfig::from_toml_str(raw).unwrap_err();
        let sanitized = sanitize_toml_error(raw, &err);
        let json_out = serde_json::json!({ "error": sanitized }).to_string();
        assert!(
            !sanitized.contains("123456789123456789"),
            "sanitized error leaked numeric token value: {sanitized}"
        );
        assert!(
            !json_out.contains("123456789123456789"),
            "JSON error leaked numeric token value: {json_out}"
        );
        assert!(sanitized.contains("line 5"));
        assert!(sanitized.contains("invalid value type"));
    }
}
