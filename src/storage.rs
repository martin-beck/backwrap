// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Private OverlayFS layer preparation, not a sandbox or a mounting API.
//!
//! The caller must prevent untrusted access to the layer parent, and must stop
//! all users of the overlay and unmount it before calling `discard`. Cleanup
//! must run in a user namespace able to access the kernel-created work files.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, ResolveFlags};

/// A provider for transaction-owned writable filesystem layers.
pub trait StorageBackend {
    /// Prepare a new private transaction beneath a trusted parent directory.
    fn prepare(&self, parent: &Path) -> io::Result<OverlayTransaction>;
}

/// Creates empty upper and work directories suitable for an OverlayFS mount.
#[derive(Debug, Default)]
pub struct OverlayStorage;

/// Prepared layer paths. The transaction does not mount or unmount anything.
#[derive(Debug)]
pub struct OverlayTransaction {
    directory: PathBuf,
    handle: OwnedFd,
    mounted: bool,
}

impl StorageBackend for OverlayStorage {
    fn prepare(&self, parent: &Path) -> io::Result<OverlayTransaction> {
        // Keep ownership of any partial preparation if a later step fails.
        let temporary = tempfile::Builder::new()
            .prefix("backwrap-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let handle = fs::open(
            temporary.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        fs::fchmod(&handle, Mode::from_bits_truncate(0o700))?;
        for name in ["upper", "work"] {
            fs::mkdirat(&handle, name, Mode::from_bits_truncate(0o700))?;
        }
        Ok(OverlayTransaction {
            directory: temporary.keep(),
            handle,
            mounted: false,
        })
    }
}

impl OverlayTransaction {
    /// Open the prepared upper and work directories relative to the retained
    /// transaction descriptor. The caller must still keep their names and
    /// contents protected against uncooperative mutation.
    pub(crate) fn open_layers(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        use std::os::unix::fs::MetadataExt;
        let current = fs::openat2(
            fs::CWD,
            &self.directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let stored = fs::fstat(&self.handle)?;
        let path = std::fs::metadata(&self.directory)?;
        let opened = fs::fstat(&current)?;
        if opened.st_dev != stored.st_dev
            || opened.st_ino != stored.st_ino
            || path.dev() != opened.st_dev
            || path.ino() != opened.st_ino
        {
            return Err(io::Error::other("transaction directory was replaced"));
        }
        let open = |name| {
            fs::openat2(
                &current,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
        };
        Ok((open("upper")?, open("work")?))
    }

    /// Transaction directory, which the caller must keep inaccessible to the workload.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Writable overlay layer.
    pub fn upper(&self) -> PathBuf {
        self.directory.join("upper")
    }

    /// Overlay work directory, on the same filesystem as the upper layer.
    pub fn work(&self) -> PathBuf {
        self.directory.join("work")
    }

    /// Delete layer contents after all processes have exited and mounts are gone.
    ///
    /// This does not prove quiescence. It refuses to cross mount points or follow
    /// symbolic links, and reports errors rather than silently abandoning data.
    /// Failure may leave partially deleted contents. The handle remains available
    /// so the caller can address the failure and retry.
    pub fn discard(&mut self) -> io::Result<()> {
        if self.mounted {
            return Err(io::Error::other(
                "overlay mount is active; unmount before discard",
            ));
        }
        // The parent must remain trusted; compare identity before removing the name.
        let metadata = std::fs::symlink_metadata(&self.directory)?;
        use std::os::unix::fs::MetadataExt;
        let opened = fs::fstat(&self.handle)?;
        if !metadata.is_dir() || metadata.dev() != opened.st_dev || metadata.ino() != opened.st_ino
        {
            return Err(io::Error::other(
                "transaction directory was replaced; preserving it",
            ));
        }
        clear_directory(&self.handle)?;
        std::fs::remove_dir(&self.directory)
    }

    pub(crate) fn set_mounted(&mut self, mounted: bool) {
        self.mounted = mounted;
    }

    pub(crate) fn is_mounted(&self) -> bool {
        self.mounted
    }
}

fn clear_directory(directory: &impl AsFd) -> io::Result<()> {
    let entries = Dir::read_from(directory)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        match fs::openat2(
            directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(child) => {
                clear_directory(&child)?;
                fs::unlinkat(directory, name, AtFlags::REMOVEDIR)?;
            }
            Err(error)
                if error == rustix::io::Errno::NOTDIR || error == rustix::io::Errno::LOOP =>
            {
                fs::unlinkat(directory, name, AtFlags::empty())?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn layer_open_rejects_replaced_symlink_and_missing_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let upper = transaction.upper();
        let moved = transaction.directory().join("upper-saved");
        std::fs::rename(&upper, &moved)?;
        symlink(&moved, &upper)?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_file(&upper)?;
        assert!(transaction.open_layers().is_err());
        std::fs::rename(&moved, &upper)?;
        assert!(transaction.open_layers().is_ok());
        let work = transaction.work();
        let work_saved = transaction.directory().join("work-saved");
        std::fs::rename(&work, &work_saved)?;
        symlink(&work_saved, &work)?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_file(&work)?;
        assert!(transaction.open_layers().is_err());
        std::fs::rename(&work_saved, &work)?;
        transaction.discard()
    }

    #[test]
    fn layer_open_rejects_replaced_transaction_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let original = transaction.directory().to_owned();
        let moved = parent.path().join("original");
        std::fs::rename(&original, &moved)?;
        std::fs::create_dir(&original)?;
        std::fs::create_dir(original.join("upper"))?;
        std::fs::create_dir(original.join("work"))?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_dir(original.join("upper"))?;
        std::fs::remove_dir(original.join("work"))?;
        std::fs::remove_dir(&original)?;
        std::fs::rename(&moved, &original)?;
        transaction.discard()
    }

    #[test]
    fn prepares_private_layers_and_discards_changes() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let path = transaction.directory().to_owned();
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o700
        );
        std::fs::create_dir(transaction.upper().join("nested"))?;
        std::fs::write(transaction.upper().join("nested/change"), "data")?;
        assert!(transaction.work().is_dir());
        transaction.discard()?;
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn discard_does_not_follow_symlinks() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("keep"), "original")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        symlink(outside.path(), transaction.upper().join("escape"))?;
        transaction.discard()?;
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep"))?,
            "original"
        );
        Ok(())
    }

    #[test]
    fn rejects_replaced_transaction_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let original = transaction.directory().to_owned();
        let moved = parent.path().join("moved");
        std::fs::rename(&original, &moved)?;
        std::fs::create_dir(&original)?;
        std::fs::write(original.join("keep"), "original")?;
        assert!(transaction.discard().is_err());
        assert_eq!(std::fs::read_to_string(original.join("keep"))?, "original");
        Ok(())
    }

    #[test]
    fn missing_parent_is_reported() {
        let parent = tempfile::tempdir().unwrap();
        assert!(
            OverlayStorage
                .prepare(&parent.path().join("missing"))
                .is_err()
        );
    }

    #[test]
    fn a_replaced_layer_symlink_never_traverses_the_target() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("keep"), "original")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        std::fs::remove_dir(transaction.upper())?;
        symlink(outside.path(), transaction.upper())?;
        transaction.discard()?;
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep"))?,
            "original"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires unprivileged user namespaces and OverlayFS"]
    fn overlay_mount_in_isolated_namespace() -> io::Result<()> {
        use std::process::Command;

        if std::env::var_os("BACKWRAP_OVERLAY_TEST_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_OVERLAY_TEST_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "storage::tests::overlay_mount_in_isolated_namespace",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success(), "isolated OverlayFS test failed");
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let lower = parent.path().join("lower");
        let merged = parent.path().join("merged");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(&merged)?;
        std::fs::write(lower.join("original"), "before")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;

        let status = Command::new("sh")
            .arg("-ec")
            .arg("mount -t overlay overlay -o \"lowerdir=$1,upperdir=$2,workdir=$3\" \"$4\"; printf after > \"$4/original\"; test \"$(cat \"$1/original\")\" = before; umount \"$4\"")
            .arg("test-overlay")
            .arg(&lower)
            .arg(transaction.upper())
            .arg(transaction.work())
            .arg(&merged)
            .status()?;
        assert!(status.success(), "isolated OverlayFS mount failed");
        assert_eq!(std::fs::read_to_string(lower.join("original"))?, "before");
        transaction.discard()?;
        assert_eq!(std::fs::read_to_string(lower.join("original"))?, "before");
        Ok(())
    }

    #[test]
    #[ignore = "requires unprivileged user namespaces and bind mounts"]
    fn discard_rejects_nested_mounts() -> io::Result<()> {
        use std::process::Command;

        if std::env::var_os("BACKWRAP_MOUNT_TEST_CHILD").is_some() {
            let parent = tempfile::tempdir()?;
            let source = tempfile::tempdir()?;
            std::fs::write(source.path().join("keep"), "original")?;
            let mut transaction = OverlayStorage.prepare(parent.path())?;
            let nested = transaction.upper().join("nested");
            std::fs::create_dir(&nested)?;
            let status = Command::new("mount")
                .arg("--bind")
                .arg(source.path())
                .arg(&nested)
                .status()?;
            assert!(status.success(), "bind mount failed");
            assert!(transaction.discard().is_err());
            assert_eq!(
                std::fs::read_to_string(source.path().join("keep"))?,
                "original"
            );
            assert!(Command::new("umount").arg(nested).status()?.success());
            transaction.discard()?;
            return Ok(());
        }

        let status = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--fork"])
            .env("BACKWRAP_MOUNT_TEST_CHILD", "1")
            .arg(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::tests::discard_rejects_nested_mounts",
                "--ignored",
            ])
            .status()?;
        assert!(status.success(), "isolated mount-boundary test failed");
        Ok(())
    }
}
