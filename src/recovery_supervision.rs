// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Fail-closed fencing after loss of an independently supervised custodian.
//! This module never claims journal authority or authorizes payload execution.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;
use crate::supervisor_recovery::validate_owner_pidfd;

/// Retained exact identities, including the process supervising the transaction.
pub struct RetainedCustodianSet {
    custodian: OwnedFd,
    manager: OwnedFd,
    guardian: OwnedFd,
    owner: OwnedFd,
    watchdog: OwnedFd,
    group: Cgroup,
}

impl RetainedCustodianSet {
    /// Retain the handles needed for independent failure handling.
    ///
    /// # Safety
    /// Authenticate all identities, ensure they represent distinct processes,
    /// protect the cgroup from migration and retain independent recovery if the
    /// supervising process itself fails.
    pub unsafe fn new(
        custodian: OwnedFd,
        manager: OwnedFd,
        guardian: OwnedFd,
        owner: OwnedFd,
        watchdog: OwnedFd,
        group: Cgroup,
    ) -> Self {
        Self {
            custodian,
            manager,
            guardian,
            owner,
            watchdog,
            group,
        }
    }

    /// Fence every retained process and the cgroup after custodian loss.
    /// Every outcome remains unresolved and retains all descriptors in self.
    ///
    /// # Safety
    /// The constructor contract must remain true throughout observation and
    /// fencing. This is diagnostic only and never permits journal reconciliation.
    pub unsafe fn fence_after_custodian_loss(&self, timeout: Duration) -> io::Result<()> {
        if timeout.is_zero() {
            return Err(io::Error::other("zero custodian fence timeout"));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::other("custodian fence deadline overflow"))?;
        let observed = wait_exited(&self.custodian, Duration::ZERO);
        let mut failure = observed.err();
        for id in [
            &self.custodian,
            &self.manager,
            &self.guardian,
            &self.owner,
            &self.watchdog,
        ] {
            if let Err(error) = send_kill(id) {
                failure.get_or_insert(error);
            }
        }
        // Attempt group cleanup even if every retained process id is invalid.
        if let Err(error) = self.group.terminate_and_wait(remaining(deadline)) {
            failure.get_or_insert(error);
        }
        for id in [
            &self.custodian,
            &self.manager,
            &self.guardian,
            &self.owner,
            &self.watchdog,
        ] {
            if let Err(error) = wait_exited(id, remaining(deadline)) {
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure {
            Err(error)
        } else {
            Ok(())
        }
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn send_kill(id: &OwnedFd) -> io::Result<()> {
    validate_owner_pidfd(id)?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            id.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

fn wait_exited(id: &OwnedFd, timeout: Duration) -> io::Result<()> {
    validate_owner_pidfd(id)?;
    let start = Instant::now();
    loop {
        let mut fd = libc::pollfd {
            fd: id.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let left = timeout.saturating_sub(start.elapsed());
        let result =
            unsafe { libc::poll(&mut fd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted && start.elapsed() < timeout {
                continue;
            }
            return Err(error);
        }
        if fd.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::other("invalid custodian pidfd"));
        }
        if fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "custodian identity still alive",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pidfd_lifecycle::ChildIdentity;
    use std::process::{Child, Command};

    struct Process(Child);
    impl Drop for Process {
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
            }
        }
    }

    fn child() -> (Process, OwnedFd) {
        let process = Process(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let id = unsafe { ChildIdentity::open(&process.0) }.unwrap();
        let fd = id.as_fd().try_clone_to_owned().unwrap();
        (process, fd)
    }

    #[test]
    fn zero_time_observation_distinguishes_live_and_dead() {
        let (mut process, id) = child();
        assert_eq!(
            wait_exited(&id, Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        process.0.kill().unwrap();
        assert!(wait_exited(&id, Duration::from_secs(3)).is_ok());
        assert!(wait_exited(&id, Duration::ZERO).is_ok());
    }

    #[test]
    fn invalid_identity_fails_without_signal() {
        let id: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        assert!(send_kill(&id).is_err());
        assert!(wait_exited(&id, Duration::ZERO).is_err());
    }

    #[test]
    fn waits_share_one_deadline_for_multiple_live_processes() {
        let (_first, first) = child();
        let (_second, second) = child();
        let budget = Duration::from_millis(150);
        let start = Instant::now();
        let deadline = start + budget;
        assert!(wait_exited(&first, remaining(deadline)).is_err());
        assert!(wait_exited(&second, remaining(deadline)).is_err());
        assert!(start.elapsed() < Duration::from_millis(280));
    }

    #[test]
    #[ignore = "requires dedicated disposable cgroup"]
    fn custodian_death_fences_all_retained_processes_and_group() -> io::Result<()> {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
        for scenario in ["dead", "live", "invalid-guardian", "invalid-manager"] {
            let group_dir = tempfile::Builder::new()
                .prefix("custodian-supervision-")
                .tempdir_in(&parent)?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let (mut custodian, custodian_fd) = child();
            let (mut manager, manager_fd) = child();
            let (mut guardian, guardian_fd) = child();
            let (mut owner, owner_fd) = child();
            let (mut watchdog, watchdog_fd) = child();
            let (mut member, _member_fd) = child();
            std::fs::write(
                group_dir.path().join("cgroup.procs"),
                member.0.id().to_string(),
            )?;
            assert!(group.populated()?);
            if scenario != "live" {
                custodian.0.kill()?;
                wait_exited(&custodian_fd, Duration::from_secs(3))?;
            }
            let guardian_fd = if scenario == "invalid-guardian" {
                std::fs::File::open("/dev/null")?.into()
            } else {
                guardian_fd
            };
            let manager_fd = if scenario == "invalid-manager" {
                std::fs::File::open("/dev/null")?.into()
            } else {
                manager_fd
            };
            let retained = unsafe {
                RetainedCustodianSet::new(
                    custodian_fd,
                    manager_fd,
                    guardian_fd,
                    owner_fd,
                    watchdog_fd,
                    group,
                )
            };
            let started = Instant::now();
            let outcome = unsafe { retained.fence_after_custodian_loss(Duration::from_secs(3)) };
            assert_eq!(outcome.is_ok(), scenario == "dead");
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(!retained.group.populated()?);
            for process in [&mut custodian, &mut owner, &mut watchdog, &mut member] {
                assert!(process.0.try_wait()?.is_some());
            }
            if scenario != "invalid-manager" {
                assert!(manager.0.try_wait()?.is_some());
            }
            if scenario != "invalid-guardian" {
                assert!(guardian.0.try_wait()?.is_some());
            }
            eprintln!("CUSTODIAN_SUPERVISION_SCENARIO={scenario}");
        }
        Ok(())
    }
}
