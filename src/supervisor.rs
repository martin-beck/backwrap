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

impl Supervised {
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
}
