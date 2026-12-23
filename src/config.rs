// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Strict, versioned configuration shared by future execution backends.

use serde::{Deserialize, Serialize};
use std::{fmt, io, path::Path};

/// Maximum size of a configuration file accepted by the CLI.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

#[cfg(target_os = "linux")]
pub(crate) fn open_regular_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input must be a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn open_regular_file(_: &Path) -> io::Result<std::fs::File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reading input files is currently supported only on Linux",
    ))
}

/// Read a bounded regular file without blocking on FIFOs on Linux.
pub fn read_file(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let file = open_regular_file(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds the 1 MiB size limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "configuration must be UTF-8"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    #[serde(default)]
    pub isolation: Isolation,
    #[serde(default)]
    pub lifecycle: Lifecycle,
}

/// Future transaction handling. These settings are not applied by this build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Lifecycle {
    /// Opt in to rollback after execution; retention is the default.
    pub auto_rollback: bool,
    /// Requested rollback class. The default is every supported class.
    pub rollback: RollbackClass,
    /// Result image request; the destination is generated unless specified.
    pub export: Export,
}

/// Future independent filesystem result export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Export {
    /// Explicit destination; absent means generate a new independent path.
    pub destination: Option<std::path::PathBuf>,
    /// Which filesystem changes to export.
    pub selection: ExportSelection,
}

/// Scope of filesystem changes in the result image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ExportSelection {
    /// Include all changes; narrower selection is future work.
    #[default]
    All,
}

/// The class of transaction-owned state requested for rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RollbackClass {
    /// Roll back every class supported by a future backend.
    #[default]
    All,
    /// Roll back transaction-owned filesystem state only.
    Filesystem,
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
            lifecycle: Lifecycle::default(),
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
    Parse { location: Option<(usize, usize)> },
    UnsupportedVersion(u32),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { location } => {
                write!(formatter, "invalid configuration")?;
                if let Some((line, column)) = location {
                    write!(formatter, " at line {line}, column {column}")?;
                }
                write!(
                    formatter,
                    ": check TOML syntax, field names, and supported values"
                )
            }
            Self::UnsupportedVersion(version) => write!(
                formatter,
                "unsupported configuration version {version}; this build supports version 1"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

pub fn parse(input: &str) -> Result<Config, ConfigError> {
    let config: Config =
        toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::Parse {
            location: error
                .span()
                .and_then(|span| source_location(input, span.start)),
        })?;
    if config.version != 1 {
        return Err(ConfigError::UnsupportedVersion(config.version));
    }
    Ok(config)
}

fn source_location(input: &str, offset: usize) -> Option<(usize, usize)> {
    let prefix = input.get(..offset)?;
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix.rsplit('\n').next()?.chars().count() + 1;
    Some((line, column))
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
    fn source_locations_are_one_based_unicode_and_span_checked() {
        let input = "first\néxample\nlast";
        assert_eq!(source_location(input, 0), Some((1, 1)));
        assert_eq!(source_location(input, 6), Some((2, 1)));
        assert_eq!(source_location(input, 8), Some((2, 2)));
        assert_eq!(source_location(input, 7), None);
        assert_eq!(source_location(input, input.len()), Some((3, 5)));
        assert_eq!(source_location(input, input.len() + 1), None);
    }

    #[test]
    fn parse_error_output_never_contains_parser_input() {
        for input in [
            "version = 1\nsecret_key = 'sensitive-value'\n",
            "version = 1\n[isolation]\nunix_sockets = 'sensitive-value'\n",
            "version = 1\nkey = 'sensitive-value\u{1b}[31m",
            "version = 1\nversion = 1\n# sensitive-value",
            "version = 1\n[isolation]\nsecret_key = 'sensitive-value'\n",
        ] {
            let error = parse(input).unwrap_err();
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(!rendered.contains("secret_key"));
                assert!(!rendered.contains("sensitive-value"));
                assert!(!rendered.contains('\u{1b}'));
                assert!(rendered.len() < 200);
            }
        }
        let large_input = format!(
            "version = 1\nsecret_key = '{}'\n",
            "sensitive-value".repeat(2000)
        );
        let error = parse(&large_input).unwrap_err().to_string();
        assert!(!error.contains("sensitive-value"));
        assert!(error.len() < 200);
        assert_eq!(
            ConfigError::Parse { location: None }.to_string(),
            "invalid configuration: check TOML syntax, field names, and supported values"
        );
    }

    #[test]
    fn rejects_unknown_fields_and_strategy() {
        assert!(parse("version = 1\nextra = true").is_err());
        assert!(parse("version = 1\n[isolation]\nextra = true").is_err());
        assert!(parse("version = 1\n[isolation]\nunix_sockets = 'none'").is_err());
        assert!(parse("version = 1\n[lifecycle]\nunknown = true").is_err());
        assert!(parse("version = 1\n[lifecycle]\nrollback = 'network'").is_err());
        assert!(parse("version = 1\n[lifecycle.export]\nselection = 'unknown'").is_err());
    }

    #[test]
    fn lifecycle_defaults_to_retention_and_accepts_explicit_plan() {
        assert!(!parse("version = 1").unwrap().lifecycle.auto_rollback);
        let config = parse(
            "version = 1\n[lifecycle]\nauto_rollback = true\nrollback = 'filesystem'\n[lifecycle.export]\ndestination = '/tmp/result'\nselection = 'all'\n",
        )
        .unwrap();
        assert!(config.lifecycle.auto_rollback);
        assert_eq!(config.lifecycle.rollback, RollbackClass::Filesystem);
        assert_eq!(
            config.lifecycle.export.destination.unwrap(),
            std::path::Path::new("/tmp/result")
        );
    }
}
