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
    #[serde(default = "default_sweep_interval_ms")]
    pub sweep_interval_ms: u64,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_max_ttl_secs")]
    pub max_ttl_secs: u64,
    #[serde(default = "default_reap_grace_secs")]
    pub reap_grace_secs: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            sweep_interval_ms: default_sweep_interval_ms(),
            default_ttl_secs: default_ttl_secs(),
            max_ttl_secs: default_max_ttl_secs(),
            reap_grace_secs: default_reap_grace_secs(),
        }
    }
}

/// Per-resource scheduling policy and optional shell hooks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceConfig {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub default_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_shared_readers: Option<usize>,
    #[serde(default)]
    pub reap_grace_secs: Option<u64>,
    #[serde(default)]
    pub hook_timeout_secs: Option<u64>,
    #[serde(default)]
    pub hooks: HooksConfig,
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

impl GovernorConfig {
    /// Parses a `governor.toml` document into a validated config struct.
    pub fn from_toml_str(input: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(input)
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
        assert_eq!(
            res.hooks.postcondition.as_deref(),
            Some("./scripts/restore-main.sh")
        );
    }
}
