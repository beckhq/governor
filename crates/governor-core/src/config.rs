use crate::duration::{deserialize_duration_secs, deserialize_opt_duration_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Optional user configuration loaded from `governor.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovernorConfig {
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub resources: BTreeMap<String, ResourceConfig>,
}

/// Global daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonConfig {
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub state_dir: Option<String>,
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
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket: None,
            state_dir: None,
            sweep_interval_ms: default_sweep_interval_ms(),
            default_ttl_secs: default_ttl_secs(),
            max_ttl_secs: default_max_ttl_secs(),
            reap_grace_secs: default_reap_grace_secs(),
            hook_timeout_secs: default_hook_timeout_secs(),
        }
    }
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
    /// Auto-enabled when `hooks.postcondition` is set unless explicitly overridden.
    #[serde(default)]
    pub quarantine_on_expire: Option<bool>,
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

/// Pluggable domain-agnostic shell hooks for a resource.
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

impl GovernorConfig {
    /// Parses a `governor.toml` document into a validated config struct.
    pub fn from_toml_str(input: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(input)
    }

    pub fn effective_default_ttl_secs(&self, resource: &str) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.default_ttl_secs)
            .unwrap_or(self.daemon.default_ttl_secs)
    }

    pub fn effective_max_ttl_secs(&self, resource: &str) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.max_ttl_secs)
            .unwrap_or(self.daemon.max_ttl_secs)
    }

    pub fn effective_reap_grace_secs(&self, resource: &str) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.reap_grace_secs)
            .unwrap_or(self.daemon.reap_grace_secs)
    }

    pub fn effective_hook_timeout_secs(&self, resource: &str) -> u64 {
        self.resources
            .get(resource)
            .and_then(|r| r.hook_timeout_secs)
            .unwrap_or(self.daemon.hook_timeout_secs)
    }

    pub fn hooks_for(&self, resource: &str) -> Option<&HooksConfig> {
        self.resources.get(resource).map(|r| &r.hooks)
    }
}

#[cfg(test)]
mod tests {
    use super::GovernorConfig;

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
}
