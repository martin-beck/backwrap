// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bounded inspection of a trusted, stable workspace, not a security boundary.
//!
//! The caller must prevent modification, mount changes and path replacement from
//! the beginning of inspection through the end of use. This module does not
//! create such a snapshot, validate the underlying filesystem, confine paths,
//! prevent external effects, or establish that a workspace is rollbackable.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};

const MAX_SAFE_DEPTH: usize = 128;

/// Resource limits for inspecting an otherwise trusted, stable tree.
#[derive(Clone, Copy, Debug)]
pub struct InspectionLimits {
    /// Maximum number of entries, excluding the root directory.
    pub max_entries: usize,
    /// Maximum number of edges from the root to an entry.
    pub max_depth: usize,
}

impl Default for InspectionLimits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_depth: MAX_SAFE_DEPTH,
        }
    }
}

/// Counts from one completed inspection. They are not a safety certification.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InspectionSummary {
    pub directories: usize,
    pub files: usize,
    pub symlinks: usize,
}

/// Check a tree for nested mounts and special objects without opening them.
///
/// Symlinks are counted but not followed; the caller must separately ensure
/// their resolution cannot bypass the intended runtime mounts. The kernel's
/// openat2 `NO_XDEV` rejects bind mounts as well as filesystem mount points.
/// The caller must keep the entire tree and its mounts stable during inspection
/// and use; otherwise this point-in-time scan is not an enforcement mechanism.
pub fn inspect_workspace(path: &Path, limits: InspectionLimits) -> io::Result<InspectionSummary> {
    if limits.max_depth > MAX_SAFE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace depth limit exceeds the supported maximum of 128",
        ));
    }
    let root = fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let mut summary = InspectionSummary::default();
    let mut entries = 0;
    inspect_directory(&root, 0, limits, &mut entries, &mut summary)?;
    Ok(summary)
}

fn inspect_directory(
    directory: &impl AsFd,
    depth: usize,
    limits: InspectionLimits,
    count: &mut usize,
    summary: &mut InspectionSummary,
) -> io::Result<()> {
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        *count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("workspace entry count overflow"))?;
        if *count > limits.max_entries || depth >= limits.max_depth {
            return Err(io::Error::other("workspace inspection limit exceeded"));
        }
        let child = fs::openat2(
            directory,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        match FileType::from_raw_mode(fs::fstat(&child)?.st_mode) {
            FileType::RegularFile => summary.files += 1,
            FileType::Symlink => summary.symlinks += 1,
            FileType::Directory => {
                summary.directories += 1;
                let child_directory = fs::openat2(
                    &child,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )?;
                inspect_directory(&child_directory, depth + 1, limits, count, summary)?;
            }
            _ => {
                return Err(io::Error::other(
                    "workspace contains a special filesystem object",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    #[test]
    fn counts_regular_files_directories_and_unfollowed_symlinks() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("dir"))?;
        std::fs::write(root.path().join("dir/file"), "contents")?;
        symlink("/proc", root.path().join("outside"))?;
        assert_eq!(
            inspect_workspace(root.path(), InspectionLimits::default())?,
            InspectionSummary {
                directories: 1,
                files: 1,
                symlinks: 1
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_special_entries_without_connecting() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let _listener = UnixListener::bind(root.path().join("socket"))?;
        let error = inspect_workspace(root.path(), InspectionLimits::default()).unwrap_err();
        assert!(error.to_string().contains("special"));
        Ok(())
    }

    #[test]
    fn bounds_entries_and_depth_and_rejects_root_symlink() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("root");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("nested"))?;
        std::fs::write(root.join("nested/file"), "")?;
        assert!(
            inspect_workspace(
                &root,
                InspectionLimits {
                    max_entries: 1,
                    max_depth: 10
                }
            )
            .is_err()
        );
        assert!(
            inspect_workspace(
                &root,
                InspectionLimits {
                    max_entries: 10,
                    max_depth: 1
                }
            )
            .is_err()
        );
        assert!(
            inspect_workspace(
                &root,
                InspectionLimits {
                    max_entries: 2,
                    max_depth: 2
                }
            )
            .is_ok()
        );
        symlink(&root, parent.path().join("root-link"))?;
        assert!(
            inspect_workspace(
                &parent.path().join("root-link"),
                InspectionLimits::default()
            )
            .is_err()
        );
        assert!(
            inspect_workspace(
                &parent.path().join("root-link/."),
                InspectionLimits::default()
            )
            .is_err()
        );
        assert_eq!(
            inspect_workspace(
                &root,
                InspectionLimits {
                    max_entries: 2,
                    max_depth: MAX_SAFE_DEPTH + 1,
                }
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires user and mount namespaces"]
    fn rejects_nested_bind_mounts() -> io::Result<()> {
        use std::process::Command;

        if std::env::var_os("BACKWRAP_INSPECTION_TEST_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_INSPECTION_TEST_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "workspace_inspection::tests::rejects_nested_bind_mounts",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success(), "isolated mount inspection test failed");
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("root");
        let target = root.join("nested");
        let source = parent.path().join("source");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(&target)?;
        std::fs::create_dir(&source)?;
        rustix::mount::mount_change(
            "/",
            rustix::mount::MountPropagationFlags::PRIVATE
                | rustix::mount::MountPropagationFlags::REC,
        )?;
        assert!(inspect_workspace(&root, InspectionLimits::default()).is_ok());
        rustix::mount::mount_bind(&source, &target)?;
        assert_eq!(
            inspect_workspace(&root, InspectionLimits::default())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EXDEV)
        );
        rustix::mount::unmount(&target, rustix::mount::UnmountFlags::empty())?;
        assert!(inspect_workspace(&root, InspectionLimits::default()).is_ok());
        Ok(())
    }
}
