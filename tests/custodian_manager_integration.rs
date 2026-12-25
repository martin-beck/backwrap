// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use backwrap::manager_process::{ManagerPaths, ManagerProcess, StartError};
use backwrap::pidfd_lifecycle::ChildIdentity;
use backwrap::process_lifecycle::Cgroup;
use backwrap::recovery_custodian::{
    CustodianProcess, MonitoredIdentities, StartError as CustodianStartError,
};
use backwrap::supervisor_recovery::ManagerGuardianProcess;
use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State};

struct ChildCleanup(Child);
impl Drop for ChildCleanup {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !matches!(self.0.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            eprintln!("fixture child cleanup unresolved");
        }
    }
}

struct ManagerCleanup(ManagerProcess);
impl Drop for ManagerCleanup {
    fn drop(&mut self) {
        let _ = self.0.child_mut().kill();
        let _ = self.0.child_mut().wait(Duration::from_secs(3));
    }
}

struct GuardianCleanup(ManagerGuardianProcess);
impl Drop for GuardianCleanup {
    fn drop(&mut self) {
        let child = self.0.child_mut();
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            eprintln!("guardian cleanup unresolved");
        }
    }
}

#[test]
#[ignore = "requires disposable Btrfs and cgroup-v2 guest"]
fn custodian_fences_real_manager_after_real_guardian_exit() -> io::Result<()> {
    let btrfs = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?;
    let cgroups = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
        .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
    let root = tempfile::Builder::new()
        .prefix("custodian-real-")
        .tempdir_in(btrfs)?;
    let group_dir = tempfile::Builder::new()
        .prefix("custodian-real-")
        .tempdir_in(cgroups)?;
    let group = unsafe { Cgroup::open(group_dir.path()) }?;
    let mut payload = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    std::fs::write(
        group_dir.path().join("cgroup.procs"),
        payload.0.id().to_string(),
    )?;
    assert!(group.populated()?);
    let journal_path = root.path().join("journal");
    std::fs::create_dir(&journal_path)?;
    std::fs::create_dir(journal_path.join("entries"))?;
    std::fs::create_dir(journal_path.join("staging"))?;
    std::fs::write(journal_path.join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
    let initial = Record {
        version: 1,
        transaction_id: "custodian-real".into(),
        backend: Backend::BtrfsOverlay,
        state: State::Preparing,
    };
    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
    unsafe { journal.publish_cgroup_identity("custodian-real", &group) }
        .map_err(io::Error::other)?;
    let source = root.path().join("source");
    let target = root.path().join("target");
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&target)?;
    let paths = ManagerPaths {
        journal: &journal_path,
        source: &source,
        parent: root.path(),
        target: &target,
        transaction: "custodian-real",
    };
    let manager = unsafe {
        ManagerProcess::spawn_initialized(
            Path::new("/backwrap-storage-manager"),
            &paths,
            Duration::from_secs(3),
        )
    };
    let mut manager = match manager {
        Ok(manager) => ManagerCleanup(manager),
        Err(StartError::Identity { error, child }) => {
            let _cleanup = ChildCleanup(child);
            return Err(error);
        }
        Err(StartError::BeforeSpawn(error)) => return Err(error),
    };
    let manager_fd = manager
        .0
        .child_mut()
        .identity()
        .as_fd()
        .try_clone_to_owned()?;
    let guardian = unsafe {
        ManagerGuardianProcess::spawn(
            Path::new("/backwrap-transaction-guardian"),
            &group,
            &journal,
            manager_fd.as_fd(),
            Duration::from_secs(3),
        )
    }?;
    let mut guardian = GuardianCleanup(guardian);
    guardian.0.readiness_once()?;
    let guardian_identity = unsafe { ChildIdentity::open(guardian.0.child_mut()) }?;
    let guardian_fd = guardian_identity.as_fd().try_clone_to_owned()?;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let launcher_fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let owner = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let watchdog = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let owner_id = unsafe { ChildIdentity::open(&owner.0) }?;
    let watchdog_id = unsafe { ChildIdentity::open(&watchdog.0) }?;
    let owner_fd = owner_id.as_fd().try_clone_to_owned()?;
    let watchdog_fd = watchdog_id.as_fd().try_clone_to_owned()?;
    let identities = MonitoredIdentities {
        manager: &manager_fd,
        guardian: &guardian_fd,
        launcher: &launcher_fd,
        owner: &owner_fd,
        watchdog: &watchdog_fd,
    };
    let bad_group_dir = tempfile::Builder::new()
        .prefix("custodian-bad-")
        .tempdir_in(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
        )?;
    let bad_group = unsafe { Cgroup::open(bad_group_dir.path()) }?;
    let mut bad_manager = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let mut bad_member = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let mut bad_guardian =
        ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let mut bad_owner = ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    let mut bad_watchdog =
        ChildCleanup(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
    std::fs::write(
        bad_group_dir.path().join("cgroup.procs"),
        bad_member.0.id().to_string(),
    )?;
    assert!(bad_group.populated()?);
    let bad_manager_id = unsafe { ChildIdentity::open(&bad_manager.0) }?;
    let bad_guardian_id = unsafe { ChildIdentity::open(&bad_guardian.0) }?;
    let bad_owner_id = unsafe { ChildIdentity::open(&bad_owner.0) }?;
    let bad_watchdog_id = unsafe { ChildIdentity::open(&bad_watchdog.0) }?;
    let bad_lock = std::fs::File::open("/dev/null")?;
    let (mut parent, child) = UnixStream::pair()?;
    parent.set_read_timeout(Some(Duration::from_millis(100)))?;
    let fds = [
        child.as_fd().as_raw_fd(),
        bad_group.as_fd().as_raw_fd(),
        bad_manager_id.as_fd().as_raw_fd(),
        bad_guardian_id.as_fd().as_raw_fd(),
        launcher_fd.as_raw_fd(),
        bad_owner_id.as_fd().as_raw_fd(),
        bad_watchdog_id.as_fd().as_raw_fd(),
        bad_lock.as_raw_fd(),
    ];
    let mut invalid_command = Command::new("/backwrap-recovery-custodian");
    invalid_command.args(fds.map(|fd| fd.to_string()));
    unsafe {
        invalid_command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut invalid_custodian = ChildCleanup(invalid_command.spawn()?);
    drop(child);
    let mut unexpected = [0];
    assert!(
        matches!(parent.read(&mut unexpected), Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
    );
    assert!(invalid_custodian.0.try_wait()?.is_none());
    let deadline = Instant::now() + Duration::from_secs(3);
    for process in [
        &mut bad_manager.0,
        &mut bad_member.0,
        &mut bad_guardian.0,
        &mut bad_owner.0,
        &mut bad_watchdog.0,
    ] {
        loop {
            if let Some(status) = process.try_wait()? {
                assert_eq!(status.signal(), Some(libc::SIGKILL));
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "bad setup not fenced",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(!bad_group.populated()?);
    invalid_custodian.0.kill()?;
    let invalid_deadline = Instant::now() + Duration::from_secs(3);
    while invalid_custodian.0.try_wait()?.is_none() {
        if Instant::now() >= invalid_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "invalid custodian not reaped",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("CUSTODIAN_WRONG_LOCK_REJECTED=passed");
    let custodian = unsafe {
        CustodianProcess::spawn_with_journal(
            Path::new("/backwrap-recovery-custodian"),
            &group,
            &identities,
            &journal,
            Duration::from_secs(3),
        )
    };
    let custodian = match custodian {
        Ok(process) => process,
        Err(error) => match *error {
            CustodianStartError::BeforeSpawn(error) => return Err(error),
            CustodianStartError::AfterSpawn { error, process } => {
                let (child, _channel) = process.into_parts();
                let _cleanup = ChildCleanup(child);
                return Err(error);
            }
        },
    };
    let (child, control) = custodian.into_parts();
    let mut control = control.ok_or_else(|| io::Error::other("custodian control absent"))?;
    let mut custodian = ChildCleanup(child);
    unsafe { manager.0.handoff_journal_once(&journal) }?;
    assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
    assert!(payload.0.try_wait()?.is_none());
    assert!(group.populated()?);
    guardian_identity.kill()?;
    guardian_identity.wait(guardian.0.child_mut(), Duration::from_secs(3))?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut status = [0];
    control.read_exact(&mut status)?;
    assert_eq!(status, *b"F");
    manager.0.child_mut().wait(Duration::from_secs(3))?;
    assert!(!group.populated()?);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = payload.0.try_wait()? {
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "payload not reaped",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(journal.head()?.unwrap(), initial);
    assert!(journal.pending_transition()?.is_none());
    assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
    drop(journal);
    assert!(custodian.0.try_wait()?.is_none());
    assert_eq!(
        unsafe { libc::kill(custodian.0.id() as libc::pid_t, libc::SIGSTOP) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let mut status = 0;
        let observed = unsafe {
            libc::waitpid(
                custodian.0.id() as libc::pid_t,
                &mut status,
                libc::WUNTRACED | libc::WNOHANG,
            )
        };
        if observed == custodian.0.id() as libc::pid_t && libc::WIFSTOPPED(status) {
            break;
        }
        if observed < 0 {
            return Err(io::Error::last_os_error());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "custodian not stopped",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
    custodian.0.kill()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if custodian.0.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "custodian not reaped",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_ok());
    eprintln!("CUSTODIAN_INDEPENDENT_JOURNAL_LOCK=passed");
    eprintln!("CUSTODIAN_REAL_MANAGER_GUARDIAN_FENCE=passed");
    Ok(())
}
