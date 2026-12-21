// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Stable-tree snapshot backend. This module does not establish quiescence.
//!
//! A Btrfs snapshot is atomic for one subvolume, but does not include nested
//! subvolumes or mount points. The caller must prevent all writers and mount or
//! namespace changes during validation and snapshot creation, and keep the
//! destination parent private and stable. No result or rollback is implied.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::pidfd_lifecycle::ChildIdentity;
use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};
use std::time::{Duration, Instant};

const MAX_DEPTH: usize = 128;
const MAX_ENTRIES: usize = 1_000_000;

/// Verify that an otherwise trusted and quiescent subvolume has no nested
/// mounts, nested Btrfs subvolumes, or special filesystem objects.
///
/// Symlinks are not followed. This inspection is not a security boundary: the
/// caller must prevent concurrent path, mount and tree modifications.
pub fn inspect_subvolume(source: &Path) -> io::Result<()> {
    let root = fs::openat2(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    inspect_open_subvolume(&root)
}

fn inspect_open_subvolume(root: &impl AsFd) -> io::Result<()> {
    let stat = fs::fstat(root)?;
    let filesystem = fs::fstatfs(root)?;
    if filesystem.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 || stat.st_ino != 256 {
        return Err(io::Error::other(
            "source must be the root of a Btrfs subvolume",
        ));
    }
    let mut count = 0;
    inspect_children(root, 0, &mut count)
}

fn inspect_children(directory: &impl AsFd, depth: usize, count: &mut usize) -> io::Result<()> {
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        *count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("entry count overflow"))?;
        if *count > MAX_ENTRIES || depth >= MAX_DEPTH {
            return Err(io::Error::other("snapshot inspection limit exceeded"));
        }
        let child = fs::openat2(
            directory,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        let stat = fs::fstat(&child)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile | FileType::Symlink => {}
            FileType::Directory => {
                if stat.st_ino == 256 {
                    return Err(io::Error::other(
                        "nested Btrfs subvolumes are not supported",
                    ));
                }
                let opened = fs::openat2(
                    &child,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOATIME,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )?;
                inspect_children(&opened, depth + 1, count)?;
            }
            _ => {
                return Err(io::Error::other(
                    "special filesystem objects are not supported",
                ));
            }
        }
    }
    Ok(())
}

/// Create a read-only Btrfs snapshot for a caller-stabilized subvolume.
///
/// The destination must be a nonexisting single child of a trusted private
/// parent on the same Btrfs filesystem. The executable must be the trusted
/// system or project installation of `btrfs`, not workload-controlled. The
/// caller must protect all ancestors and prevent concurrent writers and mount
/// changes before inspection and until snapshot creation finishes. A failed
/// command may leave a snapshot; never delete it blindly.
///
/// # Safety
/// The caller must enforce source quiescence, trusted executable and path
/// stability, disjoint destination including bind aliases, and parent ownership
/// as described above. The supervisor must run with a usable `/proc` and allow
/// the snapshot utility to reopen its directory descriptors. The caller must
/// exclusively own the child wait and prevent SIGCHLD auto-reaping from before
/// spawn through pidfd acquisition. Directory inspection requires permission to
/// use `O_NOATIME` on every source directory.
pub unsafe fn create_baseline(btrfs: &Path, source: &Path, destination: &Path) -> io::Result<()> {
    if !btrfs.is_absolute() || !source.is_absolute() || !destination.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot paths must be absolute",
        ));
    }
    let source = fs::openat2(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let parent_path = destination.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination needs a parent",
        )
    })?;
    let name = destination.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination needs a name",
        )
    })?;
    let parent = fs::openat2(
        fs::CWD,
        parent_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let parent_fs = fs::fstatfs(&parent)?;
    if parent_fs.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must be on Btrfs",
        ));
    }
    inspect_open_subvolume(&source)?;
    if btrfs_filesystem_id(&source)? != btrfs_filesystem_id(&parent)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must share the source Btrfs filesystem",
        ));
    }
    if is_ancestor(&source, &parent)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must be outside the source",
        ));
    }
    // The utility interprets an existing directory as a parent and creates a
    // nested snapshot there. Reject every existing target before invoking it.
    match fs::statat(&parent, name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "snapshot destination already exists",
            ));
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    let source_fd = std::fs::File::from(source);
    let parent_fd = std::fs::File::from(parent);
    let child = Command::new(btrfs)
        .env_clear()
        .args(["subvolume", "snapshot", "-r"])
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            source_fd.as_raw_fd()
        ))
        .arg(
            std::path::PathBuf::from(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                parent_fd.as_raw_fd()
            ))
            .join(name),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // SAFETY: exclusive wait ownership and no auto-reaping are caller obligations.
    let identity = match unsafe { ChildIdentity::open(&child) } {
        Ok(identity) => identity,
        Err(error) => {
            // Without a stable identity, never signal a potentially reused PID.
            std::thread::spawn(move || {
                let mut child = child;
                let _ = child.wait();
            });
            return Err(io::Error::other(format!(
                "could not retain snapshot child identity ({error}); preserve destination"
            )));
        }
    };
    let status = wait_bounded(child, &identity, Duration::from_secs(60))?;
    if !status.success() {
        return Err(io::Error::other(
            "Btrfs snapshot failed; preserve any partial destination and verify prerequisites",
        ));
    }
    Ok(())
}

fn wait_bounded(
    mut child: std::process::Child,
    identity: &ChildIdentity,
    timeout: Duration,
) -> io::Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                return match stop_and_reap(child, identity, Duration::from_secs(2)) {
                    Ok(_) => Err(error),
                    Err(termination_error) => Err(io::Error::other(format!(
                        "snapshot observation failed ({error}) and child termination was not confirmed ({termination_error}); preserve destination"
                    ))),
                };
            }
        }
        if Instant::now() >= deadline {
            stop_and_reap(child, identity, Duration::from_secs(2)).map_err(|error| io::Error::other(format!(
                "snapshot timed out and child termination was not confirmed: {error}; preserve destination"
            )))?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Btrfs snapshot timed out; preserve and inspect the destination",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    Ok(status)
}

fn stop_and_reap(
    mut child: std::process::Child,
    identity: &ChildIdentity,
    timeout: Duration,
) -> io::Result<()> {
    let kill = identity.kill();
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Err(io::Error::other(format!(
                    "child remains owned by reaper thread; kill result: {kill:?}"
                )));
            }
            Err(error) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Err(io::Error::other(format!(
                    "child observation failed: {error}; child retained by reaper thread"
                )));
            }
        }
    }
}

fn is_ancestor(ancestor: &impl AsFd, candidate: &impl AsFd) -> io::Result<bool> {
    let root = fs::fstat(ancestor)?;
    let root_tree = btrfs_tree_id(ancestor)?;
    let root_filesystem = btrfs_filesystem_id(ancestor)?;
    let mut current = fs::openat(
        candidate,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for _ in 0..4096 {
        let here = fs::fstat(&current)?;
        if btrfs_filesystem_id(&current)? == root_filesystem
            && here.st_ino == root.st_ino
            && btrfs_tree_id(&current)? == root_tree
        {
            return Ok(true);
        }
        let above = fs::openat(
            &current,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let parent = fs::fstat(&above)?;
        if fs::fstatfs(&above)?.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64
            || btrfs_filesystem_id(&above)? != root_filesystem
        {
            return Ok(false);
        }
        if btrfs_filesystem_id(&current)? == btrfs_filesystem_id(&above)?
            && here.st_ino == parent.st_ino
            && btrfs_tree_id(&current)? == btrfs_tree_id(&above)?
        {
            return Ok(false);
        }
        current = above;
    }
    Err(io::Error::other("ancestor chain exceeds supported depth"))
}

fn btrfs_tree_id(fd: &impl AsFd) -> io::Result<u64> {
    #[repr(C)]
    struct Lookup {
        tree_id: u64,
        object_id: u64,
        name: [u8; 4080],
    }
    let mut lookup = Lookup {
        tree_id: 0,
        object_id: 256,
        name: [0; 4080],
    };
    // Linux UAPI _IOWR(0x94, 18, struct btrfs_ioctl_ino_lookup_args).
    // SAFETY: BTRFS_IOC_INO_LOOKUP writes exactly this kernel ABI structure.
    let result = unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            0xd000_9412_u64 as libc::c_ulong,
            &mut lookup,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lookup.tree_id)
}

fn btrfs_filesystem_id(fd: &impl AsFd) -> io::Result<[u8; 16]> {
    #[repr(C)]
    struct Info {
        max_id: u64,
        devices: u64,
        fsid: [u8; 16],
        rest: [u8; 992],
    }
    let mut info = Info {
        max_id: 0,
        devices: 0,
        fsid: [0; 16],
        rest: [0; 992],
    };
    // Linux UAPI _IOR(0x94, 31, struct btrfs_ioctl_fs_info_args).
    // SAFETY: BTRFS_IOC_FS_INFO writes this fixed 1024-byte kernel ABI buffer.
    if unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            0x8400_941f_u64 as libc::c_ulong,
            &mut info,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.fsid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn refuses_ordinary_directories_and_existing_destinations() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        assert!(inspect_subvolume(source.path()).is_err());
        // SAFETY: this test owns both trees and never reaches the executable.
        let error =
            unsafe { create_baseline(Path::new("/usr/bin/false"), source.path(), parent.path()) }
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn rejects_relative_arguments_before_running_a_command() {
        // SAFETY: validation rejects the paths before any command runs.
        let result =
            unsafe { create_baseline(Path::new("btrfs"), Path::new("source"), Path::new("dest")) };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn snapshot_command_timeout_kills_and_reaps_direct_child() -> io::Result<()> {
        let child = Command::new("/usr/bin/sleep").arg("30").spawn()?;
        // SAFETY: the test exclusively owns the child and does not auto-reap.
        let identity = unsafe { ChildIdentity::open(&child) }?;
        let error = wait_bounded(child, &identity, Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }

    #[test]
    fn unreaped_child_does_not_make_stop_unbounded() -> io::Result<()> {
        let child = Command::new("/usr/bin/sleep").arg("30").spawn()?;
        // SAFETY: the test exclusively owns the child and does not auto-reap.
        let identity = unsafe { ChildIdentity::open(&child) }?;
        let start = Instant::now();
        let _result = stop_and_reap(child, &identity, Duration::ZERO);
        assert!(start.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn cleanup_does_not_signal_other_child_after_competing_wait() -> io::Result<()> {
        let mut child = Command::new("/usr/bin/true").spawn()?;
        // SAFETY: this test owns the child until the identity has been opened.
        let identity = unsafe { ChildIdentity::open(&child) }?;
        child.wait()?;
        let mut other = Command::new("/usr/bin/sleep").arg("30").spawn()?;
        let _ = stop_and_reap(child, &identity, Duration::ZERO);
        assert!(other.try_wait()?.is_none());
        other.kill()?;
        other.wait()?;
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem and privilege to create subvolumes"]
    fn btrfs_snapshot_retains_tree_and_rejects_nested_subvolume() -> io::Result<()> {
        let parent = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| io::Error::other("BACKWRAP_BTRFS_TEST_PARENT is required"))?;
        let source = parent.join("source");
        let baseline = parent.join("baseline");
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&source)
            .status()?;
        assert!(status.success());
        let sibling = parent.join("sibling");
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&sibling)
            .status()?;
        assert!(status.success());
        std::fs::create_dir(sibling.join("child"))?;
        // SAFETY: this test owns and quiesces its disposable filesystem.
        unsafe {
            create_baseline(
                Path::new("/usr/bin/btrfs"),
                &source,
                &sibling.join("child/snapshot"),
            )?;
        }
        // SAFETY: this test owns and quiesces the disposable source and parent.
        let failed = unsafe { create_baseline(Path::new("/usr/bin/false"), &source, &baseline) };
        assert!(failed.unwrap_err().to_string().contains("snapshot failed"));
        assert!(!baseline.exists());
        // SAFETY: this test owns and quiesces its disposable filesystem.
        let nested_destination = unsafe {
            create_baseline(
                Path::new("/usr/bin/btrfs"),
                &source,
                &source.join("invalid"),
            )
        };
        assert_eq!(
            nested_destination.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        std::fs::write(source.join("file"), b"baseline")?;
        std::fs::create_dir(source.join("directory"))?;
        std::fs::hard_link(source.join("file"), source.join("hard"))?;
        symlink("file", source.join("link"))?;
        let file = std::fs::File::open(source.join("file"))?;
        fs::fsetxattr(
            &file,
            "user.backwrap",
            b"attribute",
            fs::XattrFlags::empty(),
        )?;
        drop(file);
        for path in [&source, &source.join("directory")] {
            let file = std::fs::File::open(path)?;
            let times = [
                rustix::fs::Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                },
                rustix::fs::Timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                },
            ];
            rustix::fs::futimens(
                &file,
                &rustix::fs::Timestamps {
                    last_access: times[0],
                    last_modification: times[1],
                },
            )?;
        }
        // SAFETY: this test owns and quiesces its disposable filesystem.
        unsafe {
            create_baseline(Path::new("/usr/bin/btrfs"), &source, &baseline)?;
        }
        for path in [&source, &source.join("directory")] {
            let metadata = std::fs::metadata(path)?;
            assert_eq!((metadata.atime(), metadata.atime_nsec()), (1, 0));
        }
        std::fs::write(source.join("file"), b"changed")?;
        assert_eq!(std::fs::read(baseline.join("file"))?, b"baseline");
        assert_eq!(
            std::fs::read_link(baseline.join("link"))?,
            Path::new("file")
        );
        assert_eq!(
            std::fs::metadata(baseline.join("file"))?.ino(),
            std::fs::metadata(baseline.join("hard"))?.ino()
        );
        assert!(std::fs::write(baseline.join("file"), b"no").is_err());
        // SAFETY: this test owns and quiesces its disposable filesystem.
        let error = unsafe { create_baseline(Path::new("/usr/bin/btrfs"), &source, &baseline) }
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let file = std::fs::File::open(baseline.join("file"))?;
        let mut value = [0; 32];
        let length = fs::fgetxattr(&file, "user.backwrap", &mut value[..])?;
        assert_eq!(&value[..length], b"attribute");
        let nested = source.join("nested");
        let mount_target = source.join("mount");
        std::fs::create_dir(&mount_target)?;
        rustix::mount::mount_bind(&parent, &mount_target)?;
        assert!(inspect_subvolume(&source).is_err());
        rustix::mount::unmount(&mount_target, rustix::mount::UnmountFlags::empty())?;
        std::fs::remove_dir(&mount_target)?;
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&nested)
            .status()?;
        assert!(status.success());
        assert!(
            inspect_subvolume(&source)
                .unwrap_err()
                .to_string()
                .contains("nested")
        );
        Ok(())
    }
}
