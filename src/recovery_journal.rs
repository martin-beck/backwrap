// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! No-clobber creation of a service-owned journal layout.
//! Creation alone does not establish a recovery authority or exclude writers.

use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// A created layout remains on disk on every outcome; no cleanup is implied.
pub struct CreatedJournal {
    root: PathBuf,
}

impl CreatedJournal {
    pub fn path(&self) -> &Path {
        &self.root
    }
}

/// Create an empty, private journal layout without replacing an existing entry.
/// A successful return includes syncs of the lock, directories and parent,
/// subject to filesystem and hardware guarantees; it is not a power-loss test.
/// Any error can leave an ambiguously durable prefix; retain it for inspection.
/// The process umask may restrict owner permissions; such a failure is reported
/// without relaxing the umask or removing the partially created layout.
///
/// # Safety
/// The service must exclusively control the parent and its ancestors, prevent
/// mounts, renames and all noncooperating access for the entire operation, and
/// authenticate the intended parent. Permissions do not fence same-UID or
/// privileged processes. This function neither authenticates writers nor
/// establishes restart recovery, storage honesty or payload authority.
pub unsafe fn create(parent: &Path, name: &str) -> io::Result<CreatedJournal> {
    create_with(parent, name, &mut |_| Ok(()))
}

#[derive(Clone, Copy)]
enum Stage {
    Root,
    Entries,
    Staging,
    Lock,
    LockSync,
    EntriesSync,
    StagingSync,
    RootSync,
    ParentSync,
}

fn create_with(
    parent: &Path,
    name: &str,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> io::Result<CreatedJournal> {
    if !parent.is_absolute()
        || !matches!(Path::new(name).components().collect::<Vec<_>>().as_slice(), [Component::Normal(component)] if *component == std::ffi::OsStr::new(name))
        || name == "."
        || name == ".."
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected absolute parent and single journal name",
        ));
    }
    let root = parent.join(name);
    std::fs::DirBuilder::new().mode(0o700).create(&root)?;
    inject(Stage::Root)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("entries"))?;
    inject(Stage::Entries)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("staging"))?;
    inject(Stage::Staging)?;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("lock"))?;
    inject(Stage::Lock)?;
    inject(Stage::LockSync)?;
    lock.sync_all()?;
    inject(Stage::EntriesSync)?;
    std::fs::File::open(root.join("entries"))?.sync_all()?;
    inject(Stage::StagingSync)?;
    std::fs::File::open(root.join("staging"))?.sync_all()?;
    inject(Stage::RootSync)?;
    std::fs::File::open(&root)?.sync_all()?;
    inject(Stage::ParentSync)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(CreatedJournal { root })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_private_layout_and_never_replaces_existing_root() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let created = unsafe { create(parent.path(), "transaction") }?;
        assert_eq!(
            std::fs::metadata(created.path())?.permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            std::fs::metadata(created.path().join("lock"))?
                .permissions()
                .mode()
                & 0o077,
            0
        );
        assert!(created.path().join("entries").is_dir());
        assert!(created.path().join("staging").is_dir());
        std::fs::write(created.path().join("lock"), b"evidence")?;
        assert_eq!(
            unsafe { create(parent.path(), "transaction") }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(created.path().join("lock"))?, b"evidence");
        Ok(())
    }

    #[test]
    fn rejects_invalid_names_and_relative_parent() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        for name in ["", ".", "..", "a/b", "a/", "/absolute"] {
            assert_eq!(
                unsafe { create(parent.path(), name) }.err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            unsafe { create(Path::new("relative"), "name") }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }

    #[test]
    fn interrupted_creation_preserves_every_created_artifact_and_rejects_retry() -> io::Result<()> {
        for failed in 0..9 {
            let parent = tempfile::tempdir()?;
            let mut observed = 0;
            let result = create_with(parent.path(), "transaction", &mut |_| {
                let current = observed;
                observed += 1;
                if current == failed {
                    Err(io::Error::other("injected interruption"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            let root = parent.path().join("transaction");
            assert!(root.is_dir());
            assert_eq!(root.join("entries").exists(), failed >= 1);
            assert_eq!(root.join("staging").exists(), failed >= 2);
            assert_eq!(root.join("lock").exists(), failed >= 3);
            assert_eq!(
                unsafe { create(parent.path(), "transaction") }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs guest filesystem"]
    fn btrfs_guest_layout_and_sync_failure_preserve_evidence() -> io::Result<()> {
        let parent = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
            .ok_or_else(|| io::Error::other("missing Btrfs test parent"))?;
        let parent = tempfile::tempdir_in(parent)?;
        let complete = unsafe { create(parent.path(), "complete") }?;
        assert!(complete.path().join("entries").is_dir());
        assert!(complete.path().join("staging").is_dir());
        assert!(complete.path().join("lock").is_file());
        assert_eq!(
            unsafe { create(parent.path(), "complete") }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        for failed in 4..9 {
            let name = format!("sync-failure-{failed}");
            let mut observed = 0;
            let result = create_with(parent.path(), &name, &mut |_| {
                let current = observed;
                observed += 1;
                if current == failed {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            let root = parent.path().join(&name);
            assert!(root.join("entries").is_dir());
            assert!(root.join("staging").is_dir());
            assert!(root.join("lock").is_file());
            assert_eq!(
                unsafe { create(parent.path(), &name) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        println!("BTRFS_JOURNAL_LAYOUT_SYNC_FAILURE=passed");
        Ok(())
    }

    #[test]
    fn restrictive_umask_never_adds_permissions() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        let parent = tempfile::tempdir()?;
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_journal::tests::restrictive_umask_child",
                "--ignored",
            ])
            .env("BACKWRAP_UMASK_TEST_PARENT", parent.path());
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o777);
                Ok(())
            });
        }
        assert!(command.status()?.success());
        let root = parent.path().join("transaction");
        assert_eq!(std::fs::metadata(&root)?.permissions().mode() & 0o777, 0);
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        for entry in ["entries", "staging"] {
            let path = root.join(entry);
            if path.exists() {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "isolated child for restrictive umask test"]
    fn restrictive_umask_child() -> io::Result<()> {
        let parent = std::env::var_os("BACKWRAP_UMASK_TEST_PARENT")
            .ok_or_else(|| io::Error::other("missing test parent"))?;
        let result = unsafe { create(Path::new(&parent), "transaction") };
        match result {
            Ok(layout) => {
                for entry in ["entries", "staging", "lock"] {
                    assert_eq!(
                        std::fs::metadata(layout.path().join(entry))?
                            .permissions()
                            .mode()
                            & 0o777,
                        0
                    );
                }
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}
