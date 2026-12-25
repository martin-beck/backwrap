// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Independent, diagnostic manager-fencing monitor. It never writes a journal.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;
use crate::supervisor_recovery::{fence_guardian_owner, validate_owner_pidfd};

/// Observe guardian installation or a protected process exit, then fence.
/// The returned error is unresolved even if the best-effort fence succeeds.
///
/// # Safety
/// Authenticate the preconnected channel, manager and launcher pidfds and the
/// protected dedicated cgroup. The caller must retain all handles on every
/// outcome and independently recover if this monitor dies. This does not
/// authorize journal publication, payload execution or destructive cleanup.
pub unsafe fn monitor_and_fence(
    channel: &UnixDatagram,
    group: &Cgroup,
    manager: &OwnedFd,
    launcher: &OwnedFd,
    timeout: Duration,
) -> io::Result<()> {
    let observed = observe(channel, manager, launcher, timeout);
    // SAFETY: the caller authenticates manager and group and keeps them held.
    let fenced = unsafe { fence_guardian_owner(group, manager, timeout) };
    observed.and(fenced)
}

fn observe(
    channel: &UnixDatagram,
    manager: &OwnedFd,
    launcher: &OwnedFd,
    timeout: Duration,
) -> io::Result<()> {
    validate_owner_pidfd(manager)?;
    validate_owner_pidfd(launcher)?;
    if timeout.as_millis() == 0 || timeout.as_millis() > u64::MAX as u128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid watchdog timeout",
        ));
    }
    channel.set_read_timeout(Some(timeout))?;
    channel.set_write_timeout(Some(timeout))?;
    check_live(manager)?;
    check_live(launcher)?;
    if channel.send(b"W")? != 1 {
        return Err(io::Error::other("watchdog startup acknowledgement failed"));
    }
    let started = Instant::now();
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "guardian transfer timed out",
            ));
        }
        let mut fds = [
            pollfd(launcher.as_raw_fd()),
            pollfd(manager.as_raw_fd()),
            pollfd(channel.as_raw_fd()),
        ];
        poll(&mut fds, remaining)?;
        if signalled(&fds[0]) || signalled(&fds[1]) {
            return Err(io::Error::other(
                "launcher or manager exited before guardian transfer",
            ));
        }
        if signalled(&fds[2]) {
            break;
        }
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "guardian transfer timed out",
        ));
    }
    channel.set_read_timeout(Some(remaining))?;
    let guardian = crate::supervisor_transfer::receive_descriptor(channel)?;
    validate_owner_pidfd(&guardian)?;
    check_live(launcher)?;
    check_live(manager)?;
    check_live(&guardian)?;
    if channel.send(b"G")? != 1 {
        return Err(io::Error::other("guardian transfer acknowledgement failed"));
    }
    loop {
        let mut fds = [
            pollfd(launcher.as_raw_fd()),
            pollfd(guardian.as_raw_fd()),
            pollfd(manager.as_raw_fd()),
        ];
        poll(&mut fds, Duration::from_secs(1))?;
        if fds.iter().any(signalled) {
            return Ok(());
        }
    }
}

fn pollfd(fd: i32) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn signalled(fd: &libc::pollfd) -> bool {
    fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
}

fn poll(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    // SAFETY: the poll slice is valid for the duration of the system call.
    let result = unsafe {
        libc::poll(
            fds.as_mut_ptr(),
            fds.len() as libc::nfds_t,
            timeout.as_millis().clamp(1, i32::MAX as u128) as i32,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
        return Err(io::Error::other("invalid watchdog descriptor"));
    }
    Ok(())
}

fn check_live(pidfd: &OwnedFd) -> io::Result<()> {
    let mut fds = [pollfd(pidfd.as_raw_fd())];
    poll(&mut fds, Duration::from_millis(1))?;
    if signalled(&fds[0]) {
        return Err(io::Error::other("watchdog identity already exited"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pidfd_lifecycle::ChildIdentity;
    use std::os::fd::AsFd;
    use std::process::{Child, Command};

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn child() -> (KillOnDrop, OwnedFd) {
        let process = KillOnDrop(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let identity = unsafe { ChildIdentity::open(&process.0) }.unwrap();
        (process, identity.as_fd().try_clone_to_owned().unwrap())
    }

    #[test]
    fn guardian_exit_after_transfer_is_observed() {
        let (_manager, manager) = child();
        let (_launcher, launcher) = child();
        let (mut guardian, guardian_fd) = child();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || {
            observe(&observer, &manager, &launcher, Duration::from_secs(3))
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"W");
        crate::supervisor_transfer::send_descriptor(&sender, guardian_fd.as_fd()).unwrap();
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"G");
        guardian.0.kill().unwrap();
        guardian.0.wait().unwrap();
        thread.join().unwrap().unwrap();
    }

    #[test]
    fn manager_exit_after_transfer_is_observed() {
        let (mut manager, manager_fd) = child();
        let (_launcher, launcher) = child();
        let (_guardian, guardian_fd) = child();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || {
            observe(&observer, &manager_fd, &launcher, Duration::from_secs(3))
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"W");
        crate::supervisor_transfer::send_descriptor(&sender, guardian_fd.as_fd()).unwrap();
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"G");
        manager.0.kill().unwrap();
        manager.0.wait().unwrap();
        thread.join().unwrap().unwrap();
    }

    #[test]
    fn launcher_exit_before_transfer_is_unresolved() {
        let (_manager, manager) = child();
        let (mut launcher, launcher_fd) = child();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || {
            observe(&observer, &manager, &launcher_fd, Duration::from_secs(3))
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        launcher.0.kill().unwrap();
        launcher.0.wait().unwrap();
        assert!(thread.join().unwrap().is_err());
    }

    #[test]
    fn malformed_guardian_transfer_is_unresolved() {
        let (_manager, manager) = child();
        let (_launcher, launcher) = child();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || {
            observe(&observer, &manager, &launcher, Duration::from_secs(3))
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        sender.send(b"bad").unwrap();
        assert!(thread.join().unwrap().is_err());
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn guardian_exit_fences_manager_and_populated_group() {
        use std::os::unix::process::ExitStatusExt;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("recovery-watchdog-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let (mut manager, manager_fd) = child();
        let (_launcher, launcher_fd) = child();
        let (mut guardian, guardian_fd) = child();
        let (mut payload, _) = child();
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )
        .unwrap();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || unsafe {
            monitor_and_fence(
                &observer,
                &group,
                &manager_fd,
                &launcher_fd,
                Duration::from_secs(3),
            )
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"W");
        crate::supervisor_transfer::send_descriptor(&sender, guardian_fd.as_fd()).unwrap();
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"G");
        guardian.0.kill().unwrap();
        guardian.0.wait().unwrap();
        thread.join().unwrap().unwrap();
        assert_eq!(manager.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(payload.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn manager_exit_fences_populated_group() {
        use std::os::unix::process::ExitStatusExt;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("recovery-watchdog-manager-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let (mut manager, manager_fd) = child();
        let (_launcher, launcher_fd) = child();
        let (_guardian, guardian_fd) = child();
        let (mut payload, _) = child();
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )
        .unwrap();
        let (observer, sender) = UnixDatagram::pair().unwrap();
        let thread = std::thread::spawn(move || unsafe {
            monitor_and_fence(
                &observer,
                &group,
                &manager_fd,
                &launcher_fd,
                Duration::from_secs(3),
            )
        });
        let mut byte = [0];
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"W");
        crate::supervisor_transfer::send_descriptor(&sender, guardian_fd.as_fd()).unwrap();
        assert_eq!(sender.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"G");
        manager.0.kill().unwrap();
        manager.0.wait().unwrap();
        thread.join().unwrap().unwrap();
        assert_eq!(payload.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}
