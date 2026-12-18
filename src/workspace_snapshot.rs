// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bounded copies of trusted, quiescent workspace trees, not a sandbox.
//!
//! The caller must prevent all source writes and mount changes during copying,
//! and protect the private destination from modification for its entire use.
//! No filesystem, process, network or rollback isolation is provided here.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};

const MAX_DEPTH: usize = 128;
const RESOLVE_CHILD: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Resource ceilings for one copy, excluding the root directory itself.
#[derive(Clone, Copy, Debug)]
pub struct SnapshotLimits {
    pub max_entries: usize,
    pub max_depth: usize,
    /// Maximum total regular-file bytes, including independent hard-link copies.
    pub max_bytes: u64,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_depth: MAX_DEPTH,
            max_bytes: 10 * 1024 * 1024 * 1024,
        }
    }
}

/// An owned private directory; dropping it intentionally does not delete data.
#[must_use]
pub struct WorkspaceSnapshot {
    directory: PathBuf,
}

impl WorkspaceSnapshot {
    /// The copied tree, which must be kept inaccessible to writers and mounts.
    pub fn path(&self) -> &Path {
        &self.directory
    }
}

/// Copy a trusted, stable source into a new private child of `parent`.
///
/// This is not an atomic filesystem snapshot: the caller must prevent source
/// content, metadata, namespace, and mount changes throughout the copy. Source
/// and destination parents must be trusted, disjoint, and outside one another
/// even through bind mounts or other aliases; the inode ancestry check does not
/// detect all aliases. Their ancestors and mounts must stay stable. Other users, inherited writable
/// descriptors and privileged processes must not be able to modify the result.
///
/// Regular files and directories are copied. Symlinks are rejected: Linux can
/// update a link's atime on readlink and O_PATH|O_NOATIME cannot prevent it.
/// Hard links become independent files. Ownership, timestamps, ACLs, xattrs,
/// capabilities, sparse layout and other metadata are not preserved. File modes
/// retain only ordinary rwx bits; set-id and sticky bits are stripped. Nested
/// mounts, symlinks, special files, and sizes exceeding limits fail. Source
/// file and directory opens require `O_NOATIME`, including permission to use it;
/// inability to open with it fails rather than falling back. Filesystems that
/// ignore `O_NOATIME` or have other read side effects are not supported.
/// Remote or effectful
/// filesystems are not identified; use only a trusted local source and parent.
///
/// Failures may leave a partially copied directory in `parent`, including on a
/// crash. The operation does not enforce immutability, validate consistency,
/// provide cleanup, or establish rollback. Size checks detect only some races;
/// even a successful copy cannot detect all concurrent same-size writes.
/// Callers must never use failed copies.
///
/// # Safety
/// The caller must enforce source quiescence, mount/path stability, no aliased
/// overlap, and destination protection as described above; these are not verified.
pub unsafe fn copy_workspace(
    source: &Path,
    parent: &Path,
    limits: SnapshotLimits,
) -> io::Result<WorkspaceSnapshot> {
    if limits.max_depth > MAX_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace depth limit exceeds 128",
        ));
    }
    let open_dir = |path: &Path, noatime: bool| {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        fs::openat2(
            fs::CWD,
            path,
            if noatime {
                flags | OFlags::NOATIME
            } else {
                flags
            },
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
    };
    let root = open_dir(source, true)?;
    let parent_fd = open_dir(parent, false)?;
    // Detect ordinary ancestry; alternate mount aliases remain a caller duty.
    reject_nested(&root, &parent_fd)?;
    reject_nested(&parent_fd, &root)?;
    let directory = tempfile::Builder::new()
        .prefix("backwrap-snapshot-")
        .tempdir_in(parent)?
        .keep();
    let target = open_dir(&directory, false)?;
    let mut budget = Budget {
        entries: 0,
        bytes: 0,
        limits,
    };
    copy_directory(&root, &target, 0, &mut budget)?;
    Ok(WorkspaceSnapshot { directory })
}

struct Budget {
    entries: usize,
    bytes: u64,
    limits: SnapshotLimits,
}

fn copy_directory(
    source: &impl AsFd,
    target: &impl AsFd,
    depth: usize,
    budget: &mut Budget,
) -> io::Result<()> {
    for entry in Dir::read_from(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        budget.entries = budget
            .entries
            .checked_add(1)
            .ok_or_else(|| io::Error::other("workspace entry count overflow"))?;
        if budget.entries > budget.limits.max_entries || depth >= budget.limits.max_depth {
            return Err(io::Error::other(
                "workspace copy entry or depth limit exceeded",
            ));
        }
        let node = fs::openat2(
            source,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CHILD,
        )?;
        let stat = fs::fstat(&node)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                let size = u64::try_from(stat.st_size)
                    .map_err(|_| io::Error::other("invalid file size"))?;
                budget.bytes = budget
                    .bytes
                    .checked_add(size)
                    .ok_or_else(|| io::Error::other("workspace byte count overflow"))?;
                if budget.bytes > budget.limits.max_bytes {
                    return Err(io::Error::other("workspace copy byte limit exceeded"));
                }
                let input = open_source_file(source, name)?;
                let current = fs::fstat(&input)?;
                if FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
                    || current.st_dev != stat.st_dev
                    || current.st_ino != stat.st_ino
                    || current.st_size != stat.st_size
                {
                    return Err(io::Error::other("source file changed during copy"));
                }
                let output = fs::openat(
                    target,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_bits_truncate(0o600),
                )?;
                let mut input = std::fs::File::from(input);
                let mut output = std::fs::File::from(output);
                let mut buffer = [0; 65536];
                copy_bytes(&mut input, &mut output, size, &mut buffer)?;
                if fs::fstat(&input)?.st_size != stat.st_size {
                    return Err(io::Error::other("source file changed size during copy"));
                }
                fs::fchmod(
                    &output,
                    Mode::from_bits_truncate(stat.st_mode as u32 & 0o777),
                )?;
            }
            FileType::Directory => {
                fs::mkdirat(target, name, Mode::from_bits_truncate(0o700))?;
                let from = fs::openat2(
                    &node,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOATIME,
                    Mode::empty(),
                    RESOLVE_CHILD,
                )?;
                let to = fs::openat2(
                    target,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                    RESOLVE_CHILD,
                )?;
                copy_directory(&from, &to, depth + 1, budget)?;
                fs::fchmod(&to, Mode::from_bits_truncate(stat.st_mode as u32 & 0o777))?;
            }
            FileType::Symlink => {
                return Err(io::Error::other(
                    "workspace contains a symlink; copying its target can change source atime",
                ));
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

fn copy_bytes(
    input: &mut impl Read,
    output: &mut impl Write,
    size: u64,
    buffer: &mut [u8],
) -> io::Result<()> {
    let mut copied = 0u64;
    while copied < size {
        let remaining = (size - copied).min(buffer.len() as u64) as usize;
        let n = input.read(&mut buffer[..remaining])?;
        if n == 0 {
            return Err(io::Error::other("source file changed size during copy"));
        }
        copied = copied
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("workspace byte count overflow"))?;
        output.write_all(&buffer[..n])?;
    }
    Ok(())
}

fn open_source_file(source: &impl AsFd, name: &std::ffi::CStr) -> io::Result<std::os::fd::OwnedFd> {
    Ok(fs::openat2(
        source,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOATIME,
        Mode::empty(),
        RESOLVE_CHILD,
    )?)
}

fn reject_nested(ancestor: &impl AsFd, candidate: &impl AsFd) -> io::Result<()> {
    let root = fs::fstat(ancestor)?;
    let mut current = fs::openat(
        candidate,
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for _ in 0..4096 {
        let here = fs::fstat(&current)?;
        if here.st_dev == root.st_dev && here.st_ino == root.st_ino {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source and snapshot parent must be disjoint",
            ));
        }
        let above = fs::openat(
            &current,
            "..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let parent = fs::fstat(&above)?;
        if here.st_dev == parent.st_dev && here.st_ino == parent.st_ino {
            return Ok(());
        }
        current = above;
    }
    Err(io::Error::other("ancestor chain exceeds supported depth"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    fn copy_workspace(
        source: &Path,
        parent: &Path,
        limits: SnapshotLimits,
    ) -> io::Result<WorkspaceSnapshot> {
        // SAFETY: tests own and quiesce their disjoint directories.
        unsafe { super::copy_workspace(source, parent, limits) }
    }

    #[test]
    fn same_size_mutations_cannot_be_detected_by_copy_length() -> io::Result<()> {
        struct ChangingReader(usize);
        impl Read for ChangingReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.0 == 4 {
                    return Ok(0);
                }
                let part = if self.0 == 0 { b"aa" } else { b"bb" };
                buffer[..2].copy_from_slice(part);
                self.0 += 2;
                Ok(2)
            }
        }
        let mut output = Vec::new();
        copy_bytes(&mut ChangingReader(0), &mut output, 4, &mut [0u8; 2])?;
        assert_eq!(
            output, b"aabb",
            "equal-size concurrent changes are not a consistent snapshot"
        );
        Ok(())
    }

    #[test]
    fn copies_hardlinks_and_modes_without_sharing_source() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        std::fs::create_dir(source.path().join("dir"))?;
        std::fs::write(source.path().join("dir/file"), b"before")?;
        std::fs::set_permissions(
            source.path().join("dir/file"),
            std::fs::Permissions::from_mode(0o6751),
        )?;
        std::fs::hard_link(
            source.path().join("dir/file"),
            source.path().join("hardlink"),
        )?;
        let snapshot = copy_workspace(source.path(), parent.path(), SnapshotLimits::default())?;
        assert_eq!(std::fs::read(snapshot.path().join("dir/file"))?, b"before");
        assert_eq!(
            std::fs::metadata(snapshot.path().join("dir/file"))?.mode() & 0o7777,
            0o751
        );
        assert_ne!(
            std::fs::metadata(snapshot.path().join("dir/file"))?.ino(),
            std::fs::metadata(snapshot.path().join("hardlink"))?.ino()
        );
        std::fs::write(source.path().join("dir/file"), b"after")?;
        assert_eq!(std::fs::read(snapshot.path().join("dir/file"))?, b"before");
        let retained = snapshot.path().to_owned();
        drop(snapshot);
        assert!(retained.exists());
        Ok(())
    }

    #[test]
    fn rejects_symlinks_without_reading_their_targets() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        let link = source.path().join("escape");
        symlink("../../outside", &link)?;
        let before = std::fs::symlink_metadata(&link)?;
        let error = copy_workspace(source.path(), parent.path(), SnapshotLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("symlink"));
        let after = std::fs::symlink_metadata(&link)?;
        assert_eq!(
            (before.atime(), before.atime_nsec()),
            (after.atime(), after.atime_nsec())
        );
        Ok(())
    }

    #[test]
    fn source_regular_files_and_directories_keep_access_times() -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        let directory = source.path().join("dir");
        let file = directory.join("file");
        std::fs::create_dir(&directory)?;
        std::fs::write(&file, b"content")?;
        for path in [source.path(), directory.as_path(), file.as_path()] {
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            let times = [libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            }; 2];
            // SAFETY: path and the two timespecs remain valid for this syscall.
            if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let before: Vec<_> = [source.path(), directory.as_path(), file.as_path()]
            .into_iter()
            .map(|path| {
                std::fs::metadata(path).map(|metadata| (metadata.atime(), metadata.atime_nsec()))
            })
            .collect::<io::Result<_>>()?;
        let _snapshot = copy_workspace(source.path(), parent.path(), SnapshotLimits::default())?;
        let after: Vec<_> = [source.path(), directory.as_path(), file.as_path()]
            .into_iter()
            .map(|path| {
                std::fs::metadata(path).map(|metadata| (metadata.atime(), metadata.atime_nsec()))
            })
            .collect::<io::Result<_>>()?;
        assert_eq!(before, after);
        Ok(())
    }

    #[test]
    #[ignore = "requires user namespaces and mapped ownership"]
    fn noatime_permission_failure_does_not_fall_back() -> io::Result<()> {
        use std::process::Command;
        if std::env::var_os("BACKWRAP_COPY_NOATIME_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--fork"])
                .env("BACKWRAP_COPY_NOATIME_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "workspace_snapshot::tests::noatime_permission_failure_does_not_fall_back",
                    "--ignored",
                    "--nocapture",
                ])
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        std::fs::write(source.path().join("foreign"), b"readable")?;
        let nobody = std::path::Path::new("/proc");
        let ordinary = fs::openat2(
            fs::CWD,
            nobody,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let file_error = open_source_file(&ordinary, c"version").unwrap_err();
        assert_eq!(file_error.raw_os_error(), Some(libc::EPERM));
        drop(ordinary);
        // A non-dumpable user namespace root lacks CAP_FOWNER over host /proc.
        // Using this readable foreign root must fail instead of reading it.
        let error = copy_workspace(nobody, parent.path(), SnapshotLimits::default())
            .err()
            .unwrap();
        assert!(matches!(
            error.raw_os_error(),
            Some(libc::EPERM) | Some(libc::EACCES)
        ));
        Ok(())
    }

    #[test]
    #[ignore = "requires user and mount namespaces"]
    fn documents_alias_ancestry_limitation_in_mount_namespace() -> io::Result<()> {
        if std::env::var_os("BACKWRAP_COPY_ALIAS_CHILD").is_none() {
            let status = std::process::Command::new("unshare").args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_COPY_ALIAS_CHILD", "1").arg(std::env::current_exe()?)
                .args(["--exact", "workspace_snapshot::tests::documents_alias_ancestry_limitation_in_mount_namespace", "--ignored"]).status()?;
            assert!(status.success());
            return Ok(());
        }
        let source = tempfile::tempdir()?;
        let external = tempfile::tempdir()?;
        let nested = source.path().join("nested");
        let alias = external.path().join("alias");
        std::fs::create_dir(&nested)?;
        std::fs::create_dir(&alias)?;
        rustix::mount::mount_change(
            "/",
            rustix::mount::MountPropagationFlags::PRIVATE
                | rustix::mount::MountPropagationFlags::REC,
        )?;
        rustix::mount::mount_bind(&nested, &alias)?;
        let root = fs::open(
            source.path(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let aliased = fs::open(&alias, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?;
        assert!(
            reject_nested(&root, &aliased).is_ok(),
            "bind aliases are a caller precondition, not proved by ancestry"
        );
        drop(aliased);
        rustix::mount::unmount(&alias, rustix::mount::UnmountFlags::empty())?;
        Ok(())
    }

    #[test]
    fn rejects_special_entries_and_retains_failed_copy() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        let _socket = UnixListener::bind(source.path().join("socket"))?;
        let error = copy_workspace(source.path(), parent.path(), SnapshotLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("special"));
        assert_eq!(std::fs::read_dir(parent.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn rejects_limits_overlaps_and_source_symlinks() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        std::fs::create_dir(source.path().join("nested"))?;
        std::fs::write(source.path().join("nested/file"), b"1234")?;
        for limits in [
            SnapshotLimits {
                max_entries: 1,
                max_depth: 2,
                max_bytes: 10,
            },
            SnapshotLimits {
                max_entries: 2,
                max_depth: 1,
                max_bytes: 10,
            },
            SnapshotLimits {
                max_entries: 2,
                max_depth: 2,
                max_bytes: 3,
            },
            SnapshotLimits {
                max_entries: 2,
                max_depth: MAX_DEPTH + 1,
                max_bytes: 10,
            },
        ] {
            assert!(copy_workspace(source.path(), parent.path(), limits).is_err());
        }
        assert!(copy_workspace(source.path(), source.path(), SnapshotLimits::default()).is_err());
        assert!(
            copy_workspace(
                source.path(),
                &source.path().join("nested"),
                SnapshotLimits::default()
            )
            .is_err()
        );
        assert!(
            copy_workspace(
                &source.path().join("nested"),
                source.path(),
                SnapshotLimits::default()
            )
            .is_err()
        );
        symlink(source.path(), parent.path().join("source-link"))?;
        assert!(
            copy_workspace(
                &parent.path().join("source-link/."),
                parent.path(),
                SnapshotLimits::default()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires user and mount namespaces"]
    fn rejects_nested_bind_mounts() -> io::Result<()> {
        if std::env::var_os("BACKWRAP_COPY_MOUNT_CHILD").is_none() {
            let status = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_COPY_MOUNT_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "workspace_snapshot::tests::rejects_nested_bind_mounts",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let mount = source.path().join("mount");
        std::fs::create_dir(&mount)?;
        rustix::mount::mount_change(
            "/",
            rustix::mount::MountPropagationFlags::PRIVATE
                | rustix::mount::MountPropagationFlags::REC,
        )?;
        rustix::mount::mount_bind(outside.path(), &mount)?;
        let error = copy_workspace(source.path(), parent.path(), SnapshotLimits::default())
            .err()
            .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EXDEV));
        rustix::mount::unmount(&mount, rustix::mount::UnmountFlags::empty())?;
        assert!(copy_workspace(source.path(), parent.path(), SnapshotLimits::default()).is_ok());
        Ok(())
    }
}
