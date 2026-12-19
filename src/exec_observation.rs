// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Kernel exec-transition observation for a trusted, gated child.
//! This is not a launcher, sandbox, liveness probe, or proof of policy setup.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Owns the child until a successful detach. Drop attempts to kill and wait.
#[must_use]
pub struct ArmedExec {
    child: Option<Child>,
    active: bool,
    _same_tracer_thread: std::marker::PhantomData<Rc<()>>,
}

/// A successful exec transition; the tracee remains stopped.
/// This does not establish executable identity, policy, or payload initialization.
#[must_use]
pub struct ExecEvent {
    armed: ArmedExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartEvidence {
    /// Kernel observed an exec; payload initialization is not established.
    KernelExecTransition,
}

#[derive(Debug)]
pub enum ObservationError {
    /// Terminal status has been consumed; no stale child handle is returned.
    Exited(ExitStatus),
    /// Observation failed; caller must still perform transaction teardown.
    Failed(io::Error),
}

impl From<io::Error> for ObservationError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

impl ArmedExec {
    /// Attach to a supervisor-owned child gated before its intended next exec.
    ///
    /// No other thread or signal handler may wait for, signal, or change the
    /// tracing state of the child. The child must be its single-threaded group
    /// leader, and the next exec must be the intended operation. The event does
    /// not identify the executable. Tracing may change privileged exec behavior.
    /// On failure the observer attempts termination and waits; errors from that
    /// cleanup cannot be reported by Drop. The caller must independently verify
    /// process-tree quiescence before transaction teardown and treat ambiguity as
    /// failure. The wait can block if the kernel cannot complete termination.
    ///
    /// # Safety
    /// The caller must enforce the exclusive ownership, wait, signal, and gate
    /// requirements throughout observation.
    pub unsafe fn attach(child: Child, timeout: Duration) -> Result<Self, ObservationError> {
        let pid = pid(&child)?;
        let mut armed = Self {
            child: Some(child),
            active: true,
            _same_tracer_thread: std::marker::PhantomData,
        };
        ptrace(libc::PTRACE_SEIZE, pid, libc::PTRACE_O_TRACEEXEC as usize)?;
        ptrace(libc::PTRACE_INTERRUPT, pid, 0)?;
        let status = wait_event(pid, timeout)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            armed.reaped();
            return Err(ObservationError::Exited(ExitStatus::from_raw(status)));
        }
        if !is_event(status, libc::PTRACE_EVENT_STOP) {
            return Err(
                io::Error::other(format!("unexpected initial trace status: {status:#x}")).into(),
            );
        }
        Ok(armed)
    }

    /// Resume the child and wait for its next kernel-reported exec transition.
    /// The caller must separately release the gate. Unexpected events fail closed.
    pub fn wait_for_exec(mut self, timeout: Duration) -> Result<ExecEvent, ObservationError> {
        let pid = pid(self.child.as_ref().expect("active observer owns child"))?;
        ptrace(libc::PTRACE_CONT, pid, 0)?;
        let status = wait_event(pid, timeout)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.reaped();
            return Err(ObservationError::Exited(ExitStatus::from_raw(status)));
        }
        if !is_event(status, libc::PTRACE_EVENT_EXEC) {
            return Err(io::Error::other(format!(
                "unexpected trace status before exec: {status:#x}"
            ))
            .into());
        }
        Ok(ExecEvent { armed: self })
    }

    fn reaped(&mut self) {
        self.active = false;
        self.child.take();
    }
}

impl Drop for ArmedExec {
    fn drop(&mut self) {
        if self.active {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.active = false;
        }
    }
}

impl ExecEvent {
    /// Detach and return the still-owned child to its caller.
    pub fn resume(mut self) -> io::Result<(StartEvidence, Child)> {
        let pid = pid(self.armed.child.as_ref().expect("event owns child"))?;
        ptrace(libc::PTRACE_DETACH, pid, 0)?;
        self.armed.active = false;
        Ok((
            StartEvidence::KernelExecTransition,
            self.armed.child.take().expect("event owns child"),
        ))
    }
}

fn pid(child: &Child) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child PID is out of range"))
}

fn ptrace(request: libc::c_uint, pid: libc::pid_t, data: usize) -> io::Result<()> {
    // SAFETY: these requests pass scalar options and no dereferenced pointer.
    if unsafe { libc::ptrace(request, pid, std::ptr::null_mut::<libc::c_void>(), data) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wait_event(pid: libc::pid_t, timeout: Duration) -> io::Result<libc::c_int> {
    let start = Instant::now();
    loop {
        let mut status = 0;
        // SAFETY: status points to writable memory and pid is a caller-owned child.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if result == pid {
            return Ok(status);
        }
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for exec trace event",
            ));
        }
        std::thread::sleep(Duration::from_millis(5).min(timeout.saturating_sub(start.elapsed())));
    }
}

fn is_event(status: libc::c_int, event: libc::c_int) -> bool {
    libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP && status >> 16 == event
}
