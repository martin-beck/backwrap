//! Kernel exec-transition observation for a trusted, stopped child.
//!
//! This is not a process launcher, sandbox, liveness probe, or proof that the
//! new image initialized. It must not be used as evidence of policy setup.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// A tracee that was gated by its trusted supervisor before its next exec.
///
/// This object exclusively borrows the child so that its PID cannot be reaped
/// and reused while the observer is alive. Dropping it requests `SIGKILL`;
/// the owner must still wait for the child and perform transaction teardown.
#[must_use]
pub struct ArmedExec<'a> {
    child: &'a mut Child,
    active: bool,
    _same_tracer_thread: std::marker::PhantomData<Rc<()>>,
}

/// The kernel observed a successful exec transition; the tracee is still stopped.
///
/// This does not prove which object was executed, that a dynamic loader or the
/// payload initialized, that any work occurred, or that restrictions are intact.
#[must_use]
pub struct ExecEvent<'a> {
    armed: ArmedExec<'a>,
}

/// A separate fact from observing an exec transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartEvidence {
    /// The kernel observed an exec; payload initialization is not established.
    KernelExecTransition,
}

/// A terminal status consumed by the observer or an observation failure.
#[derive(Debug)]
pub enum ObservationError {
    /// `waitpid` consumed this terminal status; do not wait for it again.
    Exited(ExitStatus),
    /// Observation failed; terminate, wait for the child, and tear down.
    Failed(io::Error),
}

impl From<io::Error> for ObservationError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

impl<'a> ArmedExec<'a> {
    /// Attach to a supervisor-owned child gated *before* the relevant exec.
    ///
    /// The caller must exclusively own the child, gate it before this call, and
    /// ensure no other thread or signal handler waits for it or changes its
    /// tracing state. It must ensure the next exec belongs to the intended
    /// helper operation, rather than a helper, interpreter, or unrelated exec.
    /// `PTRACE_EVENT_EXEC` observes a transition, not executable identity.
    ///
    /// On any failure or timeout, kill, wait, and tear down the child; never
    /// treat missing or ambiguous observation as successful execution. The child
    /// must be the process thread-group leader and single threaded. The owner
    /// must keep the `Child` handle valid, not signal it concurrently, and never
    /// manipulate its PID or wait status outside this observer. Yama,
    /// seccomp, dumpability, PID namespaces and privilege changes can prevent
    /// observation. Tracing itself can change security-sensitive exec behavior.
    ///
    /// # Safety
    /// The caller must satisfy all the exclusive-child, wait, signal, and
    /// pre-exec gating requirements above for the observer's entire lifetime.
    pub unsafe fn attach(
        child: &'a mut Child,
        timeout: Duration,
    ) -> Result<Self, ObservationError> {
        let pid = pid(child)?;
        let mut armed = Self {
            child,
            active: true,
            _same_tracer_thread: std::marker::PhantomData,
        };
        // SAFETY: ptrace targets a caller-owned child; no pointers are passed.
        ptrace(libc::PTRACE_SEIZE, pid, libc::PTRACE_O_TRACEEXEC as usize)?;
        if let Err(error) = ptrace(libc::PTRACE_INTERRUPT, pid, 0) {
            armed.kill();
            return Err(error.into());
        }
        let status = match wait_event(pid, timeout) {
            Ok(status) => status,
            Err(error) => {
                armed.kill();
                return Err(error.into());
            }
        };
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            armed.active = false;
            return Err(ObservationError::Exited(ExitStatus::from_raw(status)));
        }
        if !is_event(status, libc::PTRACE_EVENT_STOP) {
            armed.kill();
            return Err(
                io::Error::other(format!("unexpected initial trace status: {status:#x}")).into(),
            );
        }
        Ok(armed)
    }

    /// Resume the child and wait for its next kernel-reported exec transition.
    ///
    /// The caller must separately release whatever pre-exec gate it established.
    /// Any exit, signal stop, unexpected event, timeout, or observation failure
    /// is an error and requests termination rather than guessing success.
    pub fn wait_for_exec(mut self, timeout: Duration) -> Result<ExecEvent<'a>, ObservationError> {
        let pid = pid(self.child)?;
        ptrace(libc::PTRACE_CONT, pid, 0)?;
        let status = wait_event(pid, timeout)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.active = false;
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

    fn kill(&mut self) {
        if self.active {
            let _ = self.child.kill();
            self.active = false;
        }
    }
}

impl Drop for ArmedExec<'_> {
    fn drop(&mut self) {
        self.kill();
    }
}

impl ExecEvent<'_> {
    /// Detach and allow the observed image to run. The caller retains the child.
    /// Failure requests child termination and must be treated as startup failure.
    pub fn resume(mut self) -> io::Result<StartEvidence> {
        let pid = pid(self.armed.child)?;
        ptrace(libc::PTRACE_DETACH, pid, 0)?;
        self.armed.active = false;
        Ok(StartEvidence::KernelExecTransition)
    }
}

fn pid(child: &Child) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child PID is out of range"))
}

fn ptrace(request: libc::c_uint, pid: libc::pid_t, data: usize) -> io::Result<()> {
    // SAFETY: these ptrace requests pass scalar options and no dereferenced pointer.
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
