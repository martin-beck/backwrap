// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

use serde::Serialize;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub platform: &'static str,
    pub bubblewrap: Check,
    pub landlock: Check,
    pub execution_available: bool,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub available: bool,
    pub detail: String,
}

pub fn inspect() -> Report {
    Report {
        schema_version: 1,
        platform: std::env::consts::OS,
        bubblewrap: bubblewrap(),
        landlock: landlock(),
        // A probe is not a security guarantee and no execution backend exists yet.
        execution_available: false,
    }
}

fn executable_in_path(name: &OsStr, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(path)
        .filter(|entry| entry.is_absolute())
        .map(|entry| entry.join(name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn bubblewrap() -> Check {
    let Some(path) = executable_in_path(OsStr::new("bwrap"), std::env::var_os("PATH").as_deref())
    else {
        return Check {
            available: false,
            detail: "bubblewrap was not found on an absolute PATH entry".into(),
        };
    };
    Check {
        available: true,
        detail: format!(
            "{} appears executable; identity and isolation not tested",
            path.display()
        ),
    }
}

#[cfg(target_os = "linux")]
fn landlock() -> Check {
    match landlock::RestrictSelf::default()
        .no_new_privs(false)
        .apply()
    {
        Ok(status) => Check {
            available: matches!(status.landlock, landlock::LandlockStatus::Available { .. }),
            detail: format!(
                "kernel support: {:?}; enforcement not tested",
                status.landlock
            ),
        },
        Err(error) => Check {
            available: false,
            detail: format!("Landlock support could not be queried: {error}"),
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn landlock() -> Check {
    Check {
        available: false,
        detail: "Landlock is Linux-only".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_relative_path_entries() {
        assert!(executable_in_path(OsStr::new("sh"), Some(OsStr::new("relative"))).is_none());
    }

    #[test]
    fn missing_path_is_not_available() {
        assert!(executable_in_path(OsStr::new("bwrap"), None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn identifies_executable_without_running_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("bwrap");
        std::fs::write(&executable, b"not an executable program").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            executable_in_path(OsStr::new("bwrap"), Some(dir.path().as_os_str())),
            Some(executable)
        );
    }

    #[cfg(unix)]
    #[test]
    fn ignores_non_executable_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("bwrap");
        std::fs::write(&executable, b"test").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(executable_in_path(OsStr::new("bwrap"), Some(dir.path().as_os_str())).is_none());
    }

    #[test]
    fn report_never_claims_an_execution_backend() {
        let report = inspect();
        assert!(!report.execution_available);
        assert_eq!(report.schema_version, 1);
    }
}
