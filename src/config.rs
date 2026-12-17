//! Strict, versioned configuration shared by future execution backends.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    #[serde(default)]
    pub isolation: Isolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Isolation {
    pub unix_sockets: UnixSockets,
}

/// Selects pathname socket enforcement only. Other IPC isolation is separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnixSockets {
    /// Prefer pathname isolation with Landlock; otherwise require the stricter fallback.
    Auto,
    /// Require pathname isolation with Landlock, without falling back.
    Landlock,
    /// Require the restrictive syscall-filter fallback.
    Seccomp,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            isolation: Isolation::default(),
        }
    }
}

impl Default for Isolation {
    fn default() -> Self {
        Self {
            unix_sockets: UnixSockets::Auto,
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Parse(toml::de::Error),
    UnsupportedVersion(u32),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Parser errors may contain the entire source, including secrets.
            Self::Parse(_) => write!(
                formatter,
                "invalid configuration: check TOML syntax, field names, and supported values"
            ),
            Self::UnsupportedVersion(version) => write!(
                formatter,
                "unsupported configuration version {version}; this build supports version 1"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

pub fn parse(input: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(input).map_err(ConfigError::Parse)?;
    if config.version != 1 {
        return Err(ConfigError::UnsupportedVersion(config.version));
    }
    Ok(config)
}

pub fn template() -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(&Config::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_round_trips() {
        assert_eq!(parse(&template().unwrap()).unwrap(), Config::default());
    }

    #[test]
    fn minimal_config_uses_safe_defaults() {
        assert_eq!(parse("version = 1").unwrap(), Config::default());
    }

    #[test]
    fn accepts_explicit_socket_strategies() {
        for strategy in ["auto", "landlock", "seccomp"] {
            let config = format!("version = 1\n[isolation]\nunix_sockets = '{strategy}'\n");
            assert!(parse(&config).is_ok(), "{strategy}");
        }
    }

    #[test]
    fn rejects_missing_or_unsupported_version() {
        assert!(parse("").is_err());
        assert!(matches!(
            parse("version = 2"),
            Err(ConfigError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn rejects_unknown_fields_and_strategy() {
        assert!(parse("version = 1\nextra = true").is_err());
        assert!(parse("version = 1\n[isolation]\nextra = true").is_err());
        assert!(parse("version = 1\n[isolation]\nunix_sockets = 'none'").is_err());
    }
}
