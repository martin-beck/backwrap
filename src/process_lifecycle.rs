// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Kernel-observed cgroup-v2 teardown, not a process launcher or sandbox.
//!
//! The caller must establish and retain exclusive ownership of a dedicated
//! cgroup before starting untrusted processes. This primitive does not prevent
//! migration, reap children, or protect the cgroup hierarchy.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::{self, Mode, OFlags};

use crate::pidfd_lifecycle::ChildIdentity;

/// A trusted, already established cgroup-v2 ownership boundary.
pub struct Cgroup {
    directory: OwnedFd,
}

/// A point-in-time identity for a retained cgroup within one kernel boot.
/// These values can be reused after deletion and do not establish ownership.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupObservation {
    pub boot_id: String,
    pub device: u64,
    pub inode: u64,
}

impl Cgroup {
    /// Observe the boot and kernel directory identity. The caller must retain
    /// and protect this live cgroup; a persisted observation is not authority.
    pub fn observe_identity(&self) -> io::Result<CgroupObservation> {
        let mut boot_id = String::new();
        std::fs::File::open("/proc/sys/kernel/random/boot_id")?
            .take(64)
            .read_to_string(&mut boot_id)?;
        let boot_id = boot_id.trim();
        if boot_id.len() != 36
            || !boot_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid kernel boot ID",
            ));
        }
        let stat = fs::fstat(&self.directory)?;
        Ok(CgroupObservation {
            boot_id: boot_id.to_ascii_lowercase(),
            device: stat.st_dev,
            inode: stat.st_ino,
        })
    }

    /// Borrow the retained directory for transfer to a trusted recovery owner.
    /// The caller must protect the descriptor and coordinate exclusive authority.
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }

    /// Observe whether a directory path names this retained cgroup.
    /// This point-in-time comparison does not protect the path or hierarchy.
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        let opened = fs::open(
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        crate::overlay_mount::same_live_directory(&self.directory, &opened)
    }

    /// Duplicate the held directory descriptor for an independent owner.
    ///
    /// The caller must coordinate exclusive lifecycle authority between owners;
    /// duplicating a handle does not establish a safe ownership protocol.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            directory: self.directory.try_clone()?,
        })
    }

    /// Open a dedicated cgroup directory.
    ///
    /// The caller must ensure this is a cgroup-v2 directory exclusively owned
    /// by the transaction, that all descendants are placed inside before they
    /// can run, and that no process can migrate in or out or modify the cgroup.
    /// Its hierarchy must remain stable and contain no threaded cgroups.
    /// Never pass a shared or ancestor cgroup: termination kills all its tasks.
    /// A bind-mounted subtree or cgroup namespace can obscure the true root;
    /// the root check below is only a guard, not proof of ownership.
    ///
    /// # Safety
    /// The caller must establish the exclusive ownership and migration
    /// guarantees above before calling `terminate_and_wait`.
    pub unsafe fn open(path: &Path) -> io::Result<Self> {
        let directory = fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        // SAFETY: the caller accepts the same exclusive ownership obligations.
        unsafe { Self::from_owned_fd(directory) }
    }

    /// Retain an already-open cgroup directory across a trusted process handoff.
    ///
    /// # Safety
    /// The caller must authenticate the descriptor source and establish the
    /// dedicated protected cgroup and migration guarantees required by `open`.
    /// Type and root checks cannot prove identity, ownership, or exclusivity.
    pub unsafe fn from_owned_fd(directory: OwnedFd) -> io::Result<Self> {
        // SAFETY: zero is a valid initialization and fstatfs fills this struct.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: directory is an open fd and stat is writable for the syscall.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut stat) } == -1 {
            return Err(io::Error::last_os_error());
        }
        if stat.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a cgroup-v2 filesystem",
            ));
        }
        // The global root includes unrelated workloads and must never be killed.
        let parent = fs::openat(
            &directory,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let here = fs::fstat(&directory)?;
        let above = fs::fstat(&parent)?;
        if here.st_dev == above.st_dev && here.st_ino == above.st_ino {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing the cgroup filesystem root",
            ));
        }
        Ok(Self { directory })
    }

    /// Place a gated direct child in this cgroup and verify its membership.
    ///
    /// Failure can occur after placement; the caller must retain and clean up
    /// both the child and cgroup even when this method returns an error.
    ///
    /// # Safety
    /// The caller must keep the matching child alive, unreaped and exclusively
    /// owned throughout this operation, prevent it from running untrusted code
    /// or forking, and ensure no other actor can move it between cgroups. A
    /// pidfd alone does not prevent PID reuse after reaping. The cgroup must be
    /// exclusively owned and protected as required by `open`.
    pub unsafe fn attach_gated_child(
        &self,
        identity: &ChildIdentity,
        child: &std::process::Child,
    ) -> io::Result<()> {
        if identity.pid() != child.id() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child does not match pidfd",
            ));
        }
        let fd = fs::openat(
            &self.directory,
            "cgroup.procs",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        write!(std::fs::File::from(fd), "{}", identity.pid())?;
        self.verify_process_membership(identity.pid())
    }

    /// Verify that a live, exclusively owned process belongs to this cgroup.
    ///
    /// # Safety
    /// The caller must prevent the process from being reaped or moved for the
    /// entire check. A retained pidfd alone does not prevent numeric PID reuse.
    /// This check does not authenticate the process or protect the hierarchy.
    pub unsafe fn verify_gated_process(&self, pid: u32) -> io::Result<()> {
        self.verify_process_membership(pid)
    }

    fn verify_process_membership(&self, pid: u32) -> io::Result<()> {
        let fd = fs::openat(
            &self.directory,
            "cgroup.procs",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut content = String::new();
        std::fs::File::from(fd)
            .take(65537)
            .read_to_string(&mut content)?;
        if content.len() > 65536 {
            return Err(io::Error::other("cgroup.procs exceeds expected size"));
        }
        if !contains_process(&content, pid)? {
            return Err(io::Error::other("gated child not found in cgroup.procs"));
        }
        Ok(())
    }

    /// Kill the cgroup subtree and wait for the kernel to report no live tasks.
    ///
    /// An error or timeout is not proof of quiescence. The owner must retain the
    /// cgroup and must not discard storage until it can confirm termination.
    /// This does not reap the launcher's children; the launcher must separately
    /// wait for its owned children and account for all reparented descendants.
    /// The timeout bounds polling only; kernel file I/O can itself block.
    pub fn terminate_and_wait(&self, timeout: Duration) -> io::Result<()> {
        let fd = fs::openat(
            &self.directory,
            "cgroup.kill",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        std::fs::File::from(fd).write_all(b"1")?;
        wait_until_empty(timeout, || self.populated())
    }

    /// Observe the kernel population flag without terminating any process.
    ///
    /// This is a point-in-time observation only: it does not prevent migration
    /// or later arrivals, reap children, establish mount quiescence, or grant
    /// permission to discard storage. The caller must protect the hierarchy
    /// and independently establish the required lifecycle conditions.
    pub fn populated(&self) -> io::Result<bool> {
        let fd = fs::openat(
            &self.directory,
            "cgroup.events",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut content = String::new();
        std::fs::File::from(fd)
            .take(4097)
            .read_to_string(&mut content)?;
        if content.len() > 4096 {
            return Err(io::Error::other("cgroup.events exceeds expected size"));
        }
        parse_populated(&content)
    }
}

fn contains_process(content: &str, pid: u32) -> io::Result<bool> {
    let mut found = false;
    for line in content.lines() {
        let candidate: u32 = line
            .parse()
            .map_err(|_| io::Error::other("invalid PID in cgroup.procs"))?;
        found |= candidate == pid;
    }
    Ok(found)
}

fn wait_until_empty(
    timeout: Duration,
    mut populated: impl FnMut() -> io::Result<bool>,
) -> io::Result<()> {
    let start = Instant::now();
    loop {
        if !populated()? {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "cgroup remains populated after termination",
            ));
        }
        std::thread::sleep(Duration::from_millis(10).min(timeout.saturating_sub(start.elapsed())));
    }
}

fn parse_populated(content: &str) -> io::Result<bool> {
    let mut result = None;
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("populated") {
            continue;
        }
        if result.is_some() {
            return Err(io::Error::other("duplicate populated field"));
        }
        result = match (fields.next(), fields.next()) {
            (Some("0"), None) => Some(false),
            (Some("1"), None) => Some(true),
            _ => return Err(io::Error::other("invalid populated field")),
        };
    }
    result.ok_or_else(|| io::Error::other("missing populated field"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn retained_descriptor_rejects_non_cgroup_filesystems() {
        use std::os::fd::OwnedFd;
        let directory: OwnedFd = std::fs::File::open("/tmp").unwrap().into();
        // SAFETY: an invalid test descriptor cannot identify a protected cgroup.
        assert!(unsafe { super::Cgroup::from_owned_fd(directory) }.is_err());
    }

    use super::*;

    #[test]
    fn membership_requires_a_complete_valid_pid() {
        assert!(contains_process("12\n123\n", 12).unwrap());
        assert!(!contains_process("123\n", 12).unwrap());
        assert!(!contains_process("", 12).unwrap());
        assert!(contains_process("12\ninvalid\n", 12).is_err());
    }

    #[test]
    fn parses_only_unambiguous_kernel_population_values() {
        assert!(!parse_populated("populated 0\nfrozen 0\n").unwrap());
        assert!(parse_populated("frozen 0\npopulated 1\n").unwrap());
        for invalid in [
            "",
            "populated 2",
            "populated 0 extra",
            "populated 0\npopulated 1",
        ] {
            assert!(parse_populated(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn polling_never_reports_success_on_timeout_or_read_error() {
        assert_eq!(
            wait_until_empty(Duration::ZERO, || Ok(true))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            wait_until_empty(Duration::ZERO, || Err(io::Error::other("read failed")))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
        let mut calls = 0;
        wait_until_empty(Duration::from_secs(1), || {
            calls += 1;
            Ok(calls == 1)
        })
        .unwrap();
        assert_eq!(calls, 2);
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn empty_cgroup_is_confirmed() {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .expect("set a delegated disposable cgroup parent");
        let directory = tempfile::Builder::new()
            .prefix("backwrap-empty-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the newly created child cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        assert!(!cgroup.populated().unwrap());
        cgroup.terminate_and_wait(Duration::ZERO).unwrap();
    }

    #[test]
    fn rejects_non_cgroup_filesystems() {
        let directory = tempfile::tempdir().unwrap();
        assert!(unsafe { Cgroup::open(directory.path()) }.is_err());
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn places_and_verifies_a_gated_child() {
        use std::process::{Command, Stdio};

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .expect("set a delegated disposable cgroup parent");
        let directory = tempfile::Builder::new()
            .prefix("backwrap-place-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the newly created child cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = ChildGuard(
            Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        // SAFETY: this test owns the child and does not permit another reaper.
        let identity = unsafe { ChildIdentity::open(&child.0) }.unwrap();
        // SAFETY: sleep does not fork or migrate itself and is exclusively owned.
        let result = unsafe { cgroup.attach_gated_child(&identity, &child.0) };
        let cleanup = cgroup.terminate_and_wait(Duration::from_secs(3));
        let reap = identity.wait(&mut child.0, Duration::from_secs(3));
        result.unwrap();
        cleanup.unwrap();
        reap.unwrap();
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn kills_descendants_in_a_disposable_cgroup() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .expect("set a delegated disposable cgroup parent");
        let directory = tempfile::Builder::new()
            .prefix("backwrap-test-")
            .tempdir_in(parent)
            .unwrap();
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let (mut owner, child_channel) = UnixStream::pair().unwrap();
        owner
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let fd = child_channel.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "process_lifecycle::tests::owned_child",
                "--nocapture",
            ])
            .env("BACKWRAP_OWNED_CHILD", "1")
            .env("BACKWRAP_CHILD_CHANNEL", fd.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: this modifies only the child's descriptor flags before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = ChildGuard(command.spawn().unwrap());
        drop(child_channel);
        std::fs::write(
            directory.path().join("cgroup.procs"),
            child.0.id().to_string(),
        )
        .unwrap();
        owner.write_all(b"g").unwrap();
        let mut ready = [0];
        owner.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"r");
        // The detached grandchild survives its original parent and is adopted
        // elsewhere before the cgroup owner attempts teardown.
        assert!(child.0.wait().unwrap().success());
        assert!(cgroup.populated().unwrap());
        assert!(
            cgroup.populated().unwrap(),
            "observation terminated the descendant"
        );
        cgroup.terminate_and_wait(Duration::from_secs(5)).unwrap();
        assert!(!cgroup.populated().unwrap());
        assert_eq!(
            owner.read(&mut ready).unwrap(),
            0,
            "descendant survived cgroup termination"
        );
    }

    #[test]
    fn owned_child() {
        if std::env::var_os("BACKWRAP_OWNED_CHILD").is_none() {
            return;
        }
        use std::os::fd::FromRawFd;
        let fd: i32 = std::env::var("BACKWRAP_CHILD_CHANNEL")
            .unwrap()
            .parse()
            .unwrap();
        // SAFETY: the test parent intentionally passes ownership of this fd.
        let mut channel = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        let mut go = [0];
        channel.read_exact(&mut go).unwrap();
        assert_eq!(go, *b"g");
        // SAFETY: this is a dedicated test subprocess and has no sibling threads.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) },
            0
        );
        // SAFETY: fork is used in this disposable test child; the descendant
        // only calls async-signal-safe syscalls before exiting.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::setsid();
                libc::write(fd, b"r".as_ptr().cast(), 1);
                libc::sleep(10);
                libc::_exit(0);
            }
        }
    }
}
