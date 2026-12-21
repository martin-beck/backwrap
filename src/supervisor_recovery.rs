// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Recovery primitives for a dedicated ancestor subreaper process.
//!
//! These primitives do not create the ancestor relationship or watchdog. A
//! caller must create a dedicated process before spawning the worker, retain
//! its cgroup independently, and call cleanup after worker failure.

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::Child;
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;

/// A dedicated process that owns all children and becomes their subreaper.
pub struct Subreaper {
    _private: (),
}

impl Subreaper {
    /// Set process-wide subreaper state before creating transaction children.
    ///
    /// # Safety
    /// This must run in a dedicated single-threaded process with no unrelated
    /// children. No signal handler or other thread may wait for its children,
    /// ignore SIGCHLD, or enable automatic reaping until cleanup completes.
    pub unsafe fn enable() -> io::Result<Self> {
        // SAFETY: this changes only the current process subreaper flag.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _private: () })
    }

    /// Kill the transaction cgroup, then reap every adopted/direct child.
    ///
    /// A timeout or error is not proof of quiescence. Keep the cgroup and
    /// transaction state for recovery, including after this method fails.
    pub fn terminate_and_reap(&self, cgroup: &Cgroup, timeout: Duration) -> io::Result<()> {
        let started = Instant::now();
        let tree = cgroup.terminate_and_wait(timeout);
        let reaped = self.reap_all(timeout.saturating_sub(started.elapsed()));
        tree.and(reaped)
    }

    /// Process a gated release request and then monitor the worker for loss.
    /// This is not a self-contained launcher: the caller must establish the
    /// separate watchdog process, child identity transfer, cgroup placement and
    /// tracing before calling it, and retain a recovery owner if this process dies.
    ///
    /// # Safety
    /// The caller must exclusively own the live worker and its wait state,
    /// enforce sole gate-writer ownership, and satisfy `Subreaper::enable`.
    /// Every declared prerequisite must be independently established; a false
    /// declaration can release uncontained code.
    pub unsafe fn release_and_monitor<W: std::io::Write>(
        &self,
        cgroup: &Cgroup,
        worker: &mut Child,
        channel: &mut std::os::unix::net::UnixStream,
        gate: &mut crate::supervisor_gate::Gate<W>,
        prerequisites: crate::supervisor_gate::ReleasePrerequisites,
        timeout: Duration,
    ) -> io::Result<()> {
        let release = crate::supervisor_gate::decide_release(gate, channel, prerequisites, timeout);
        if release.is_err() {
            // SAFETY: caller provides exclusive direct-child ownership.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(worker) };
            let signal = match identity {
                Ok(identity) => match identity.kill() {
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                    result => result,
                },
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                Err(error) => Err(error),
            };
            let cleanup = self.terminate_and_reap(cgroup, timeout);
            return release.and(signal).and(cleanup);
        }
        // SAFETY: caller provides the required dedicated-process ownership.
        unsafe { self.monitor_worker(cgroup, worker, channel, timeout) }
    }

    /// Watch an exclusively owned worker and clean its cgroup on EOF or death.
    ///
    /// Any input is a protocol failure. This is a recovery monitor, not a
    /// release-authorization protocol: it must not be used to authorize exec.
    /// The caller must ensure the worker and all transaction descendants are
    /// already placed in the cgroup before they can execute untrusted code.
    /// A separate retained recovery authority is needed if this monitor dies.
    ///
    /// # Safety
    /// The caller must exclusively own the live, unreaped direct worker from
    /// before spawn, prevent SIGCHLD auto-reaping and competing waiters, and
    /// satisfy the process-wide constraints of `Subreaper::enable`.
    pub unsafe fn monitor_worker(
        &self,
        cgroup: &Cgroup,
        worker: &mut Child,
        channel: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
    ) -> io::Result<()> {
        let started = Instant::now();
        let channel_setup = channel.set_nonblocking(true);
        // SAFETY: this dedicated process exclusively owns this live child and
        // prevents automatic or competing reaping before pidfd acquisition.
        let direct = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(worker) };
        let monitoring = if let Err(error) = channel_setup {
            Err(error)
        } else {
            loop {
                match worker.try_wait() {
                    Ok(Some(_)) => break Ok(()),
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    break Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "worker monitor timed out",
                    ));
                }
                let mut fd = libc::pollfd {
                    fd: channel.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: fd points to one valid poll entry.
                let result =
                    unsafe { libc::poll(&mut fd, 1, remaining.as_millis().min(50) as i32) };
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break Err(error);
                }
                if result > 0 && fd.revents & libc::POLLNVAL != 0 {
                    break Err(io::Error::other("invalid watchdog channel"));
                }
                if result > 0 && fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    let mut byte = [0];
                    match channel.read(&mut byte) {
                        Ok(0) => break Ok(()),
                        Ok(_) => break Err(io::Error::other("unexpected watchdog input")),
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                            ) =>
                        {
                            continue;
                        }
                        Err(error) => break Err(error),
                    }
                }
            }
        };
        // The worker is a direct child and may not yet be in the cgroup when
        // setup fails. A pidfd acquired under exclusive wait ownership gives a
        // stable signal target even if placement never succeeded.
        let signal = match direct {
            Ok(identity) => match identity.kill() {
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                result => result,
            },
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            Err(error) => Err(error),
        };
        let cleanup = self.terminate_and_reap(cgroup, timeout);
        monitoring.and(signal).and(cleanup)
    }

    fn reap_all(&self, timeout: Duration) -> io::Result<()> {
        let started = Instant::now();
        loop {
            let mut status = 0;
            // SAFETY: this dedicated process exclusively owns all its children.
            let result = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if result > 0 {
                continue;
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    return Ok(());
                }
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "subreaper still has live children",
                ));
            }
            std::thread::sleep(
                Duration::from_millis(10).min(timeout.saturating_sub(started.elapsed())),
            );
        }
    }
}

/// Monitor a worker using a separately retained pidfd and cgroup handle.
/// The caller must place the payload in the cgroup before any release and
/// retain another recovery authority for death of this watchdog itself.
/// This function does not reap processes that are not its children.
pub fn monitor_owner_pidfd(
    cgroup: &Cgroup,
    owner_pidfd: &std::os::fd::OwnedFd,
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    let monitored = loop {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner monitoring timed out",
            ));
        }
        let mut fd = libc::pollfd {
            fd: owner_pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd is an initialized poll entry for the retained descriptor.
        let result = unsafe { libc::poll(&mut fd, 1, left.as_millis().clamp(1, 50) as i32) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Err(error);
        }
        if fd.revents & libc::POLLNVAL != 0 {
            break Err(io::Error::other("invalid owner pidfd"));
        }
        if fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            break Ok(());
        }
    };
    let cleanup = cgroup.terminate_and_wait(timeout);
    monitored.and(cleanup)
}

/// A separate watchdog process and independently retained recovery cgroup.
///
/// This wrapper only supervises an already implemented watchdog executable; it
/// does not make an arbitrary command into a watchdog or authorize execution.
#[must_use = "wait for the watchdog and retain recovery state on failure"]
pub struct WatchdogProcess {
    child: Child,
    cgroup: Cgroup,
}

impl WatchdogProcess {
    /// Spawn a trusted watchdog executable as a separate process.
    ///
    /// # Safety
    /// The caller must exclusively own the cgroup, watchdog child and all wait
    /// state, and ensure the watchdog itself stays outside the target cgroup.
    /// The watchdog must not release a payload until independently established
    /// containment and recovery authority are available. This wrapper cannot
    /// reap descendants that are not its own children.
    pub unsafe fn spawn(command: &mut std::process::Command, cgroup: Cgroup) -> io::Result<Self> {
        Ok(Self {
            child: command.spawn()?,
            cgroup,
        })
    }

    /// Wait for watchdog termination and always attempt cgroup cleanup.
    /// A failed cleanup is returned and is never evidence of quiescence.
    pub fn wait_and_recover(&mut self, timeout: Duration) -> io::Result<std::process::ExitStatus> {
        // SAFETY: the constructor requires exclusive child ownership and waits.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&self.child) }?;
        let status = identity.wait(&mut self.child, timeout);
        if status.is_err() {
            let _ = identity.kill();
            let _ = identity.wait(&mut self.child, timeout);
        }
        let cleanup = self.cgroup.terminate_and_wait(timeout);
        match (status, cleanup) {
            (Ok(status), Ok(())) => Ok(status),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn real_helper_identity_transfer_to_separate_process() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;
        const RECEIVER: &str = "BACKWRAP_WATCHDOG_RECEIVER_FD";
        if let Ok(value) = std::env::var(RECEIVER) {
            use std::os::fd::FromRawFd;
            let fd: i32 = value.parse().unwrap();
            // SAFETY: this dedicated subprocess inherited the sole receiver fd.
            let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let pidfd = crate::supervisor_transfer::receive_and_ack(&socket).unwrap();
            std::io::stderr().write_all(b"A").unwrap();
            std::thread::sleep(Duration::from_secs(1));
            drop(pidfd);
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-real-helper-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        // SAFETY: this test exclusively owns child waits and prevents competing reapers.
        let helper = match unsafe {
            crate::supervisor::spawn_helper(
                std::path::Path::new(&helper_path),
                "offline-seccomp",
                std::path::Path::new("/bin/sleep"),
                &["30".into()],
                Duration::from_secs(3),
            )
        } {
            Ok(helper) => helper,
            Err(_) => panic!("helper readiness failed"),
        };
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let fd = receiver.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::real_helper_identity_transfer_to_separate_process",
                "--ignored",
                "--nocapture",
            ])
            .env(RECEIVER, fd.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: only the intended child descriptor flag is changed before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let mut watchdog = command.spawn().unwrap();
        drop(receiver);
        // SAFETY: this test owns helper, gate, cgroup and transfer channel.
        let result = unsafe {
            crate::supervisor::Supervised::start_with_identity_transfer(
                cgroup,
                helper,
                &sender,
                Duration::from_secs(3),
            )
        };
        let mut owner = match result {
            Ok((owner, crate::exec_observation::StartEvidence::KernelExecTransition)) => owner,
            Err(_) => panic!("real helper transferred start failed"),
        };
        let mut acknowledgment = [0];
        watchdog
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut acknowledgment)
            .unwrap();
        assert_eq!(acknowledgment, *b"A");
        watchdog.kill().unwrap();
        watchdog.wait().unwrap();
        owner.terminate_and_reap(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn separate_watchdog_cleans_real_helper_after_owner_death() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        const WATCHDOG: &str = "BACKWRAP_OWNER_PIDFD";
        const OWNER: &str = "BACKWRAP_TEST_OWNER";
        if let Ok(value) = std::env::var(WATCHDOG) {
            let fd: i32 = value.parse().unwrap();
            // SAFETY: this dedicated subprocess inherited the sole pidfd.
            let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            // SAFETY: the test exclusively owns the target cgroup.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
            std::io::stderr().write_all(b"W").unwrap();
            monitor_owner_pidfd(&cgroup, &pidfd, Duration::from_secs(5)).unwrap();
            return;
        }
        if std::env::var_os(OWNER).is_some() {
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            // SAFETY: the test exclusively owns the target cgroup.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
            // SAFETY: this dedicated process exclusively owns its helper and waits.
            let helper = match unsafe {
                crate::supervisor::spawn_helper(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/sleep"),
                    &["30".into()],
                    Duration::from_secs(3),
                )
            } {
                Ok(helper) => helper,
                Err(_) => panic!("helper readiness failed"),
            };
            // SAFETY: this dedicated process owns the unreaped child.
            let identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
            // SAFETY: the real helper is gated and cannot execute the payload.
            unsafe { cgroup.attach_gated_child(&identity, &helper.child) }.unwrap();
            std::io::stderr().write_all(b"H").unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-owner-death-")
            .tempdir_in(parent)
            .unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "supervisor_recovery::tests::separate_watchdog_cleans_real_helper_after_owner_death", "--ignored", "--nocapture"])
            .env(OWNER, "1").env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        // SAFETY: this test exclusively owns the unreaped owner child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let mut marker = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"H");
        let fd = identity.as_fd().as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "supervisor_recovery::tests::separate_watchdog_cleans_real_helper_after_owner_death", "--ignored", "--nocapture"])
            .env(WATCHDOG, fd.to_string()).env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null()).stderr(Stdio::piped());
        // SAFETY: only the intended child descriptor flag is changed before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let mut watchdog = command.spawn().unwrap();
        watchdog
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"W");
        identity.kill().unwrap();
        owner.wait().unwrap();
        assert!(watchdog.wait().unwrap().success());
        // SAFETY: this test retains ownership of the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        cgroup.terminate_and_wait(Duration::ZERO).unwrap();
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn reaps_adopted_descendant_after_worker_death() {
        const CHILD: &str = "BACKWRAP_SUBREAPER_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            run_dedicated_process();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::reaps_adopted_descendant_after_worker_death",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subreaper subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn monitor_cleans_worker_on_channel_loss() {
        const CHILD: &str = "BACKWRAP_MONITOR_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-monitor-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this dedicated subprocess owns all children and waits.
            let reaper = unsafe { Subreaper::enable() }.unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut worker = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            // SAFETY: this process exclusively owns worker and its wait status.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
            // SAFETY: sleep does not fork, migrate, or run untrusted code.
            unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
            let (mut owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            drop(peer);
            // SAFETY: this dedicated process exclusively owns worker and waits.
            unsafe {
                reaper.monitor_worker(&cgroup, &mut worker, &mut owner, Duration::from_secs(3))
            }
            .unwrap();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::monitor_cleans_worker_on_channel_loss",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "monitor subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn watchdog_death_triggers_independent_cgroup_cleanup() {
        use std::io::{Read, Write};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-watchdog-death-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut payload = Command::new("/bin/sh")
            .args(["-c", "printf r >&2; read x; exec /bin/sleep 30"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        payload
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(ready, *b"r");
        // SAFETY: this test owns the direct payload child and its wait status.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&payload) }.unwrap();
        // SAFETY: payload is blocked before forking or untrusted execution.
        unsafe { cgroup.attach_gated_child(&identity, &payload) }.unwrap();
        payload.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "kill -KILL $$"]);
        // SAFETY: watchdog is outside the exclusively owned target cgroup.
        let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let status = watchdog.wait_and_recover(Duration::from_secs(3)).unwrap();
        assert!(!status.success());
        assert!(!payload.wait().unwrap().success());
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn release_then_peer_loss_kills_worker_and_tree() {
        const CHILD: &str = "BACKWRAP_RELEASE_MONITOR_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            use std::io::Write;
            use std::os::unix::net::UnixStream;
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-release-monitor-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this dedicated subprocess owns all children and waits.
            let reaper = unsafe { Subreaper::enable() }.unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut worker = Command::new("/bin/sh")
                .args(["-c", "read x; /bin/sleep 30 & wait"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let writer = worker.stdin.take().unwrap();
            // SAFETY: this process exclusively owns worker and its wait status.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
            // SAFETY: worker is blocked reading stdin and cannot yet fork.
            unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
            let (mut owner, mut peer) = UnixStream::pair().unwrap();
            let thread = std::thread::spawn(move || {
                peer.write_all(b"R").unwrap();
                std::thread::sleep(Duration::from_millis(100));
                drop(peer);
            });
            let mut gate = crate::supervisor_gate::Gate::new(writer);
            let ready = crate::supervisor_gate::ReleasePrerequisites {
                identity_retained: true,
                placement_verified: true,
                observer_attached: true,
            };
            // SAFETY: this dedicated process exclusively owns worker and gate.
            unsafe {
                reaper.release_and_monitor(
                    &cgroup,
                    &mut worker,
                    &mut owner,
                    &mut gate,
                    ready,
                    Duration::from_secs(3),
                )
            }
            .unwrap();
            thread.join().unwrap();
            assert_eq!(
                gate.decision(),
                crate::supervisor_gate::GateDecision::Released
            );
            let mut status = 0;
            // SAFETY: this dedicated process owns all child waits.
            assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::release_then_peer_loss_kills_worker_and_tree",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "release monitor subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn run_dedicated_process() {
        use std::io::Read;

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-subreaper-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test process has no unrelated children or reapers.
        let reaper = unsafe { Subreaper::enable() }.unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut worker = Command::new("/bin/sh")
            .args(["-c", "read x; /bin/sleep 30 & printf ready >&2; wait"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // SAFETY: this process exclusively owns worker and its wait status.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
        // SAFETY: worker is blocked reading stdin, cannot fork before release.
        unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
        use std::io::Write;
        worker.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut ready = [0; 5];
        worker
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready");
        // SAFETY: this test owns the live direct worker.
        assert_eq!(unsafe { libc::kill(worker.id() as i32, libc::SIGKILL) }, 0);
        assert!(!worker.wait().unwrap().success());
        reaper
            .terminate_and_reap(&cgroup, Duration::from_secs(3))
            .unwrap();
        let mut status = 0;
        // SAFETY: this dedicated test process exclusively owns child waits.
        assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}
