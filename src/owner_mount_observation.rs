// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Point-in-time kernel observations of a caller-protected owner mount.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;

use crate::pidfd_lifecycle::OwnedChild;
use crate::process_lifecycle::Cgroup;

/// A point-in-time comparison, not a witness of mount construction, ownership,
/// continued liveness, quiescence, or authorization to publish or clean up.
/// Directory identity and cgroup population are sequential, not an atomic
/// snapshot. A descriptor opened through the same owner path is not independent
/// evidence that a manager constructed or authenticated that mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerMountObservation {
    pub matches_expected_root: bool,
    pub payload_cgroup_populated: bool,
}

fn validate_target(target: &Path) -> io::Result<()> {
    if !target.is_absolute()
        || target
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owner target must be absolute without parent traversal",
        ));
    }
    Ok(())
}

fn open_owner_target(owner: &OwnedChild, target: &Path) -> io::Result<std::fs::File> {
    validate_target(target)?;
    let path = Path::new("/proc")
        .join(owner.unreaped_pid()?.to_string())
        .join("root")
        .join(target.strip_prefix("/").expect("absolute path"));
    std::fs::File::open(path)
}

/// Compare an owner-visible directory with a separately retained descriptor.
///
/// # Safety
/// The caller must exclusively own waits for this exact child, prevent PID
/// reuse by excluding external reapers and auto-reaping, protect its namespace
/// and all reachable paths, authenticate the
/// expected descriptor and cgroup, and exclude concurrent mount replacement.
/// `/proc` and descriptor checks do not enforce any of these obligations.
pub unsafe fn observe_owner_mount(
    owner: &mut OwnedChild,
    target: &Path,
    expected_root: &impl AsFd,
    payload_cgroup: &Cgroup,
) -> io::Result<OwnerMountObservation> {
    let observed = open_owner_target(owner, target)?;
    let matches_expected_root =
        crate::overlay_mount::same_live_directory(&observed, expected_root)?;
    let payload_cgroup_populated = payload_cgroup.populated()?;
    Ok(OwnerMountObservation {
        matches_expected_root,
        payload_cgroup_populated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_validation_rejects_relative_and_parent_components() {
        assert!(validate_target(Path::new("/workspace/target")).is_ok());
        assert!(validate_target(Path::new("workspace/target")).is_err());
        assert!(validate_target(Path::new("/workspace/../target")).is_err());
    }

    #[test]
    fn replaced_path_does_not_match_retained_directory() {
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let retained = std::fs::File::open(&target).unwrap();
        std::fs::rename(&target, parent.path().join("original")).unwrap();
        std::fs::create_dir(&target).unwrap();
        let replacement = std::fs::File::open(&target).unwrap();
        assert!(!crate::overlay_mount::same_live_directory(&retained, &replacement).unwrap());
    }

    #[test]
    fn reaped_owner_is_rejected_before_numeric_pid_lookup() {
        let child = std::process::Command::new("/bin/true").spawn().unwrap();
        // SAFETY: this test exclusively owns the child and its wait status.
        let mut owner = match unsafe { OwnedChild::acquire(child) } {
            Ok(owner) => owner,
            Err(_) => panic!("pidfd acquisition failed"),
        };
        owner.wait(std::time::Duration::from_secs(3)).unwrap();
        let error = open_owner_target(&owner, Path::new("/")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "child was reaped; numeric PID is no longer owned"
        );
    }

    #[test]
    fn timed_out_owner_remains_observable_until_reaped() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // SAFETY: this test exclusively owns the child and its wait status.
        let mut owner = match unsafe { OwnedChild::acquire(child) } {
            Ok(owner) => owner,
            Err(_) => panic!("pidfd acquisition failed"),
        };
        assert_eq!(
            owner
                .wait(std::time::Duration::from_millis(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(open_owner_target(&owner, Path::new("/")).is_ok());
        owner.kill().unwrap();
        owner.wait(std::time::Duration::from_secs(3)).unwrap();
        assert!(open_owner_target(&owner, Path::new("/")).is_err());
    }
}
