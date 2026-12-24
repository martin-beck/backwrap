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

/// Compare an owner-visible directory with a separately retained descriptor.
///
/// # Safety
/// The caller must exclusively own waits for this exact child, prevent PID
/// reuse, protect its namespace and all reachable paths, authenticate the
/// expected descriptor and cgroup, and exclude concurrent mount replacement.
/// `/proc` and descriptor checks do not enforce any of these obligations.
pub unsafe fn observe_owner_mount(
    owner: &mut OwnedChild,
    target: &Path,
    expected_root: &impl AsFd,
    payload_cgroup: &Cgroup,
) -> io::Result<OwnerMountObservation> {
    validate_target(target)?;
    let pid = owner.identity().pid();
    let path = Path::new("/proc")
        .join(pid.to_string())
        .join("root")
        .join(target.strip_prefix("/").expect("absolute path"));
    let observed = std::fs::File::open(path)?;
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
}
