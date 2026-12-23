// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Same-thread gated execution and explicit cleanup of an owned process tree.
//!
//! This is an integration primitive, not crash-safe supervision: its owner must
//! retain independent recovery authority if the supervising process can die.

use std::io::{self, Write};
use std::process::Child;
use std::time::Duration;

use crate::exec_observation::{ArmedExec, ObservationError, RecoveryChild, StartEvidence};
use crate::pidfd_lifecycle::ChildIdentity;
use crate::process_lifecycle::Cgroup;
use crate::supervisor_gate::{Gate, ReleasePrerequisites};

/// Direct-child ownership retained across every start failure.
pub enum ChildOwner {
    Untraced(Child),
    Traced(RecoveryChild),
    Reaped,
}

/// An owned cgroup and its direct child, including partial-start failures.
#[must_use = "explicitly clean up or transfer the retained process ownership"]
pub struct Supervised {
    cgroup: Cgroup,
    identity: ChildIdentity,
    child: ChildOwner,
}

/// A failed start retains the cleanup authority; dropping it is not cleanup.
#[must_use = "recover or retain the supervisor after a start failure"]
pub struct StartFailure {
    pub error: io::Error,
    pub supervisor: Supervised,
}

#[must_use = "recover the retained child and cgroup"]
pub enum TransferredStartFailure {
    Identity {
        error: io::Error,
        cgroup: Cgroup,
        child: Child,
    },
    Started(StartFailure),
}

/// A helper whose policy reported readiness and whose gate remains closed.
/// Dropping this value does not reap the child or prove tree quiescence.
#[must_use = "retain and explicitly clean up the child"]
pub struct GatedHelper {
    pub child: Child,
    pub gate: std::fs::File,
}

/// A helper readiness failure that still owns the child until cleanup.
#[must_use = "terminate and reap the retained child or transfer ownership"]
pub struct HelperFailure {
    pub error: io::Error,
    pub child: Child,
}

/// Create a close-on-exec gate before starting the worker or helper. The
/// ancestor must retain the only writer and pass only the reader to the worker.
pub fn create_gate() -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0; 2];
    // SAFETY: fds contains two writable slots.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 returned distinct owned descriptors.
    Ok(unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    })
}

/// Spawn the actual helper with separate close-on-exec status and gate pipes.
/// The returned child has only reported policy setup; no exec is implied.
/// The caller must retain independent cleanup authority before releasing it.
///
/// # Safety
/// The caller must exclusively own child waits and prevent SIGCHLD auto-reaping
/// before spawning, and must retain the child returned on readiness failure.
pub unsafe fn spawn_helper(
    helper: &std::path::Path,
    policy: &str,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<GatedHelper, HelperSpawnError> {
    let (reader, writer) = create_gate().map_err(HelperSpawnError::BeforeSpawn)?;
    // SAFETY: the caller supplies the same child ownership guarantees.
    match unsafe { spawn_helper_with_gate(helper, policy, executable, args, reader, timeout) } {
        Ok(child) => Ok(GatedHelper {
            child,
            gate: writer,
        }),
        Err(error) => Err(error),
    }
}

/// Spawn a helper using a gate reader created by its ancestor. The worker
/// never needs a copy of the gate writer.
/// Helper and payload standard streams are connected to the null device and
/// their environment is empty. This does not sanitize the worker launch.
///
/// # Safety
/// The caller must exclusively own child waits and prevent SIGCHLD auto-reaping
/// before spawning, retain the child on readiness failure, and ensure the
/// ancestor retains sole ownership of the matching gate writer.
pub unsafe fn spawn_helper_with_gate(
    helper: &std::path::Path,
    policy: &str,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    gate_reader: std::fs::File,
    timeout: Duration,
) -> Result<Child, HelperSpawnError> {
    // SAFETY: the caller supplies the same ownership guarantees.
    unsafe {
        spawn_helper_with_options(
            helper,
            policy,
            executable,
            args,
            gate_reader,
            timeout,
            (false, &[]),
        )
    }
}

/// Spawn a gated helper with explicit capability reduction before policy setup.
///
/// # Safety
/// The caller must meet `spawn_helper_with_gate` requirements. This opts into
/// an irreversible capability change only in the dedicated helper process.
pub unsafe fn spawn_restricted_helper_with_gate(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    gate_reader: std::fs::File,
    timeout: Duration,
) -> Result<Child, HelperSpawnError> {
    // SAFETY: the caller supplies the same ownership guarantees.
    unsafe {
        spawn_helper_with_options(
            helper,
            "offline-restricted",
            executable,
            args,
            gate_reader,
            timeout,
            (true, &[]),
        )
    }
}

/// Spawn a trusted copy helper with two explicitly inherited directory handles.
///
/// # Safety
/// The caller must meet `spawn_helper_with_gate` requirements and keep both
/// directory descriptors stable and open until the child has spawned.
pub unsafe fn spawn_copy_helper_with_directories(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    gate_reader: std::fs::File,
    timeout: Duration,
    directories: [std::os::fd::RawFd; 2],
) -> Result<Child, HelperSpawnError> {
    // SAFETY: the caller accepts the same ownership and descriptor contract.
    unsafe {
        spawn_helper_with_options(
            helper,
            "trusted-copy",
            executable,
            args,
            gate_reader,
            timeout,
            (false, &directories),
        )
    }
}

unsafe fn spawn_helper_with_options(
    helper: &std::path::Path,
    policy: &str,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    gate_reader: std::fs::File,
    timeout: Duration,
    options: (bool, &[std::os::fd::RawFd]),
) -> Result<Child, HelperSpawnError> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    let (reduce_capabilities, directories) = options;
    fn pipe() -> io::Result<(std::fs::File, std::fs::File)> {
        let mut fds = [0; 2];
        // SAFETY: fds contains two writable slots.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 returned distinct owned descriptors.
        Ok(unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        })
    }
    let (mut status_reader, status_writer) = pipe().map_err(HelperSpawnError::BeforeSpawn)?;
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    if !directories.is_empty()
        && (directories.len() != 2
            || directories[0] == directories[1]
            || directories.iter().any(|fd| {
                *fd < 3 || *fd == status_reader.as_raw_fd() || *fd == status_fd || *fd == gate_fd
            }))
    {
        return Err(HelperSpawnError::BeforeSpawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid copy directory descriptors",
        )));
    }
    if [status_reader.as_raw_fd(), status_fd, gate_fd]
        .iter()
        .any(|fd| *fd < 3)
    {
        return Err(HelperSpawnError::BeforeSpawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "standard descriptors must remain open during helper channel setup",
        )));
    }
    let mut command = Command::new(helper);
    command
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if reduce_capabilities {
        command.arg("--drop-capabilities");
    }
    if !directories.is_empty() {
        command.args([
            "--copy-directory-fds",
            &directories[0].to_string(),
            &directories[1].to_string(),
        ]);
    }
    command
        .args([
            "--gate-fd",
            &gate_fd.to_string(),
            policy,
            &status_fd.to_string(),
        ])
        .arg(executable)
        .args(args);
    // SAFETY: the child changes only flags on the two intended descriptors.
    let directories = directories.to_vec();
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(gate_fd, libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in &directories {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(HelperSpawnError::BeforeSpawn)?;
    drop((status_writer, gate_reader));
    let started = std::time::Instant::now();
    let mut ready = [0; 6];
    let mut offset = 0;
    let result = loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper readiness timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: status_reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll is an initialized entry and reader remains open.
        let count = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().clamp(1, 50) as i32) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Err(error);
        }
        if poll.revents & libc::POLLIN != 0 {
            match status_reader.read(&mut ready[offset..]) {
                Ok(0) => {
                    break Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "helper closed readiness channel",
                    ));
                }
                Ok(count) => {
                    offset += count;
                    if offset == ready.len() {
                        break if &ready == b"READY\n" {
                            Ok(())
                        } else {
                            Err(io::Error::other("helper policy setup failed"))
                        };
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        } else if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper readiness channel failed",
            ));
        }
    };
    if let Err(error) = result {
        return Err(HelperSpawnError::AfterSpawn(HelperFailure { error, child }));
    }
    Ok(child)
}

#[must_use = "recover any child retained in the failure"]
pub enum HelperSpawnError {
    BeforeSpawn(io::Error),
    AfterSpawn(HelperFailure),
}

impl Supervised {
    /// Begin observing an actual gated helper only after its pidfd has been
    /// acknowledged by an independent receiver. This is not a complete
    /// watchdog protocol: the caller still owns the gate and must retain an
    /// independent process to perform cleanup on owner death.
    ///
    /// # Safety
    /// The caller must exclusively own child waits and tracing, the cgroup and
    /// gate, and must ensure the transfer channel is private to the intended
    /// independently running receiver. All `start` safety requirements apply.
    pub unsafe fn start_with_identity_transfer(
        cgroup: Cgroup,
        helper: GatedHelper,
        transfer: &std::os::unix::net::UnixDatagram,
        timeout: Duration,
    ) -> Result<(Self, StartEvidence), TransferredStartFailure> {
        // SAFETY: caller provides exclusive live-child ownership.
        let identity = match unsafe { ChildIdentity::open(&helper.child) } {
            Ok(identity) => identity,
            Err(error) => {
                // Without a pidfd there is no safe numeric-PID recovery if the
                // ownership contract was violated. Keep the child unexecuted.
                drop(helper.gate);
                return Err(TransferredStartFailure::Identity {
                    error,
                    cgroup,
                    child: helper.child,
                });
            }
        };
        let transfer_result = transfer
            .set_nonblocking(false)
            .and_then(|_| transfer.set_read_timeout(Some(timeout)))
            .and_then(|_| transfer.set_write_timeout(Some(timeout)))
            .and_then(|_| crate::supervisor_transfer::send_and_wait(transfer, identity.as_fd()));
        if let Err(error) = transfer_result {
            drop(helper.gate);
            return Err(TransferredStartFailure::Started(StartFailure {
                error,
                supervisor: Self {
                    cgroup,
                    identity,
                    child: ChildOwner::Untraced(helper.child),
                },
            }));
        }
        // SAFETY: caller provides the required gated-child ownership contract.
        unsafe {
            Self::start(
                cgroup,
                identity,
                helper.child,
                Gate::new(helper.gate),
                timeout,
            )
        }
        .map_err(TransferredStartFailure::Started)
    }
    /// Integrate cgroup placement, ptrace observation and gate release.
    ///
    /// The gate must be the only writer to the already gated helper. A failure
    /// can happen after release: always use the returned owner for cleanup.
    ///
    /// # Safety
    /// The caller must exclusively own the live child and its wait status from
    /// before spawning, prevent SIGCHLD auto-reaping, prevent other tracers,
    /// cgroup migration, and gate writers, and satisfy `Cgroup::open` and
    /// `ChildIdentity::open`. The child must be blocked before executing any
    /// untrusted code or creating descendants. Independent crash recovery is
    /// not provided by this function.
    pub unsafe fn start<W: Write>(
        cgroup: Cgroup,
        identity: ChildIdentity,
        child: Child,
        mut gate: Gate<W>,
        timeout: Duration,
    ) -> Result<(Self, StartEvidence), StartFailure> {
        let mut supervisor = Self {
            cgroup,
            identity,
            child: ChildOwner::Untraced(child),
        };
        let ChildOwner::Untraced(child) = &supervisor.child else {
            unreachable!()
        };
        // SAFETY: the caller provides exclusive ownership and a gated child.
        if let Err(error) = unsafe {
            supervisor
                .cgroup
                .attach_gated_child(&supervisor.identity, child)
        } {
            return Err(StartFailure { error, supervisor });
        }
        let ChildOwner::Untraced(child) =
            std::mem::replace(&mut supervisor.child, ChildOwner::Reaped)
        else {
            unreachable!()
        };
        // SAFETY: the caller retains exclusive tracing and wait ownership.
        let observer = match unsafe { ArmedExec::attach(child, timeout) } {
            Ok(observer) => observer,
            Err(failure) => {
                supervisor.child = failure.child.map_or(ChildOwner::Reaped, ChildOwner::Traced);
                return Err(StartFailure {
                    error: observation_error(failure.error),
                    supervisor,
                });
            }
        };
        // These assertions describe only this in-process owner. There is no
        // independent crash-recovery owner in this partial implementation.
        if let Err(error) = gate.release(ReleasePrerequisites {
            identity_retained: true,
            placement_verified: true,
            observer_attached: true,
        }) {
            supervisor.child = observer
                .abort()
                .map_or(ChildOwner::Reaped, ChildOwner::Traced);
            return Err(StartFailure { error, supervisor });
        }
        let event = match observer.wait_for_exec(timeout) {
            Ok(event) => event,
            Err(failure) => {
                supervisor.child = failure.child.map_or(ChildOwner::Reaped, ChildOwner::Traced);
                return Err(StartFailure {
                    error: observation_error(failure.error),
                    supervisor,
                });
            }
        };
        match event.resume() {
            Ok((evidence, child)) => {
                supervisor.child = ChildOwner::Untraced(child);
                Ok((supervisor, evidence))
            }
            Err(failure) => {
                supervisor.child = failure.child.map_or(ChildOwner::Reaped, ChildOwner::Traced);
                Err(StartFailure {
                    error: observation_error(failure.error),
                    supervisor,
                })
            }
        }
    }

    /// Kill the cgroup and reap the direct child; errors retain this owner.
    /// Descendant reaping requires a separate subreaper and is not provided.
    pub fn terminate_and_reap(&mut self, timeout: Duration) -> io::Result<()> {
        let tree_result = self.cgroup.terminate_and_wait(timeout);
        let child_result = match &mut self.child {
            ChildOwner::Untraced(child) => {
                let signal = match self.identity.kill() {
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                    result => result,
                };
                match signal {
                    Ok(()) => self.identity.wait(child, timeout).map(|_| ()),
                    Err(error) => Err(error),
                }
            }
            ChildOwner::Traced(child) => child.terminate_and_reap(timeout).map(|_| ()),
            ChildOwner::Reaped => Ok(()),
        };
        if child_result.is_ok() {
            self.child = ChildOwner::Reaped;
        }
        tree_result.and(child_result)
    }
}

fn observation_error(error: ObservationError) -> io::Error {
    match error {
        ObservationError::Failed(error) => error,
        ObservationError::Exited(status) => {
            io::Error::other(format!("child exited before exec: {status}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    #[test]
    fn closed_standard_descriptor_fails_before_helper_spawn() {
        const CHILD: &str = "BACKWRAP_HELPER_CLOSED_STANDARD_TEST";
        if std::env::var_os(CHILD).is_some() {
            let closed: libc::c_int = std::env::var("BACKWRAP_CLOSED_STANDARD_FD")
                .unwrap()
                .parse()
                .unwrap();
            let (gate, _writer) = create_gate().unwrap();
            // SAFETY: this dedicated subprocess does not use this stream again.
            assert_eq!(unsafe { libc::close(closed) }, 0);
            // SAFETY: the invalid helper path must not be executed.
            match unsafe {
                spawn_helper_with_gate(
                    std::path::Path::new("/does-not-exist"),
                    "offline-seccomp",
                    std::path::Path::new("/does-not-exist"),
                    &[],
                    gate,
                    Duration::from_secs(1),
                )
            } {
                Err(HelperSpawnError::BeforeSpawn(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput)
                }
                _ => panic!("expected a pre-spawn descriptor error"),
            }
            return;
        }
        for fd in 0..=2 {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor::tests::closed_standard_descriptor_fails_before_helper_spawn",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("BACKWRAP_CLOSED_STANDARD_FD", fd.to_string())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "fd {fd}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn integrated_start_and_failed_release_cleanup() {
        for release_fails in [false, true] {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-supervisor-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut child = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf r >&2; IFS= read -r -n 1 token; exec /bin/sleep 30",
                ])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut ready = [0];
            child
                .stderr
                .as_mut()
                .unwrap()
                .read_exact(&mut ready)
                .unwrap();
            assert_eq!(ready, *b"r");
            let writer = child.stdin.take().unwrap();
            // SAFETY: this test owns the child and does not permit another reaper.
            let identity = unsafe { ChildIdentity::open(&child) }.unwrap();
            struct TestWriter {
                inner: std::process::ChildStdin,
                fail: bool,
            }
            impl Write for TestWriter {
                fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                    if self.fail {
                        Err(io::Error::other("injected release failure"))
                    } else {
                        self.inner.write(data)
                    }
                }
                fn flush(&mut self) -> io::Result<()> {
                    self.inner.flush()
                }
            }
            // SAFETY: child is gated; test exclusively owns tracing, waits and cgroup.
            let result = unsafe {
                Supervised::start(
                    cgroup,
                    identity,
                    child,
                    Gate::new(TestWriter {
                        inner: writer,
                        fail: release_fails,
                    }),
                    Duration::from_secs(3),
                )
            };
            let mut owner = match result {
                Ok((owner, StartEvidence::KernelExecTransition)) if !release_fails => owner,
                Err(failure) if release_fails => failure.supervisor,
                Ok(_) => panic!("release unexpectedly succeeded"),
                Err(failure) => {
                    let mut owner = failure.supervisor;
                    let cleanup = owner.terminate_and_reap(Duration::from_secs(3));
                    panic!("start failed: {}; cleanup: {cleanup:?}", failure.error);
                }
            };
            owner.terminate_and_reap(Duration::from_secs(3)).unwrap();
        }
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn identity_transfer_precedes_cgroup_and_exec_observation() {
        use std::os::unix::net::UnixDatagram;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-transfer-start-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf r >&2; IFS= read -r -n 1 token; exec /bin/sleep 30",
            ])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        child
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(ready, *b"r");
        let writer = child.stdin.take().unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let target = child.id();
        let thread = std::thread::spawn(move || {
            // SAFETY: these getters have no preconditions.
            let (peer, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
            crate::supervisor_transfer::receive_verified_and_ack(&receiver, peer, uid, target)
                .unwrap()
        });
        // SAFETY: this test owns child, gate, cgroup and the private channel.
        let result = unsafe {
            Supervised::start_with_identity_transfer(
                cgroup,
                GatedHelper {
                    child,
                    gate: std::fs::File::from(std::os::fd::OwnedFd::from(writer)),
                },
                &sender,
                Duration::from_secs(3),
            )
        };
        let retained = thread.join().unwrap();
        let mut owner = match result {
            Ok((owner, StartEvidence::KernelExecTransition)) => owner,
            Err(_) => panic!("transferred gated start failed"),
        };
        assert!(crate::supervisor_transfer::verify_pidfd_target(&retained, target).is_ok());
        owner.terminate_and_reap(Duration::from_secs(3)).unwrap();
    }
}
