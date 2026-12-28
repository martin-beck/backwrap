// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Kernel exec-transition observation for a trusted, gated child.
//! This is not a launcher, sandbox, liveness probe, or proof of policy setup.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Owns the child until detach or explicit recovery. Drop does not signal or
/// wait; callers must retain recovery authority and reap explicitly.
/// Dropping is not proof of termination or descendant quiescence.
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

/// Same-thread trace ownership for a gated helper that is not a direct child.
/// The retained pidfd is not parenthood or authority over the process tree.
/// Drop neither detaches nor signals; independent recovery must remain held.
///
/// ```compile_fail
/// fn cannot_move_nested(owner: backwrap::exec_observation::NestedTracee) {
///     std::thread::spawn(move || drop(owner));
/// }
/// ```
#[must_use = "retain independent recovery authority while tracing"]
pub struct NestedTracee {
    identity: crate::supervisor_transfer::RetainedHelper,
    state: NestedState,
    _same_tracer_thread: std::marker::PhantomData<Rc<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NestedState {
    Unattached,
    Attached,
    Stopped,
    GateStopped,
    RejectedStop,
    ExecStopped,
    Finished,
}

impl NestedState {
    fn is_observed_gate(self) -> bool {
        self == Self::GateStopped
    }
}

fn rejected_nested_stop(state: &mut NestedState, status: libc::c_int) {
    if libc::WIFSTOPPED(status) {
        *state = NestedState::RejectedStop;
    }
}

impl NestedTracee {
    /// Retain the identity without attaching or authorizing gate release.
    ///
    /// # Safety
    /// The caller must ensure the helper is the authenticated, single-threaded
    /// process identified by the private channel and that its numeric PID is
    /// interpreted in the callers PID namespace. It must remain alive and
    /// unreaped through attachment, with its gate and original parent retained.
    /// Until a terminal status is consumed or detachment succeeds, the caller
    /// must maintain exclusive same-thread tracing and wait ownership, prevent
    /// competing reaping, PID substitution and cgroup migration, and retain
    /// independent cleanup authority. The pidfd alone does not prevent numeric
    /// PID reuse. Autoreaping and competing SIGCHLD handlers violate this contract.
    pub unsafe fn new(identity: crate::supervisor_transfer::RetainedHelper) -> Self {
        Self {
            identity,
            state: NestedState::Unattached,
            _same_tracer_thread: std::marker::PhantomData,
        }
    }

    fn active_pid(&self) -> io::Result<libc::pid_t> {
        if self.state == NestedState::Finished {
            return Err(io::Error::other("nested tracee ownership has ended"));
        }
        libc::pid_t::try_from(self.identity.outer_pid())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "tracee PID is out of range"))
    }

    /// Borrow the retained pidfd for independent, identity-safe recovery.
    pub fn identity(&self) -> std::os::fd::BorrowedFd<'_> {
        self.identity.as_fd()
    }

    /// Check that this exact retained tracee is stopped at its observed gate.
    /// This is a local state check, not an authorization or liveness proof.
    pub(crate) fn require_observed_gate(&self) -> io::Result<()> {
        if !self.state.is_observed_gate() {
            return Err(io::Error::other("nested tracee is not stopped at its gate"));
        }
        Ok(())
    }

    /// Seize and interrupt the gated tracee. Errors retain this owner, possibly
    /// with a tracee still attached or stopped; they do not prove termination.
    /// Linux kills the tracee if this tracer thread exits while the attachment
    /// remains. Dropping this value while the tracer lives does not trigger that
    /// behavior. This does not fence descendants or protect after detachment.
    pub fn attach(&mut self, timeout: Duration) -> io::Result<()> {
        self.attach_with_options(timeout, libc::PTRACE_O_TRACEEXEC | libc::PTRACE_O_EXITKILL)
    }

    fn attach_with_options(&mut self, timeout: Duration, options: libc::c_int) -> io::Result<()> {
        self.attach_with_options_and_check(timeout, options, &mut || Ok(()))
    }

    fn attach_with_options_and_check(
        &mut self,
        timeout: Duration,
        options: libc::c_int,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.state != NestedState::Unattached {
            return Err(io::Error::other(
                "nested tracee is already attached or resolved",
            ));
        }
        let pid = self.active_pid()?;
        ptrace(libc::PTRACE_SEIZE, pid, options as usize)?;
        self.state = NestedState::Attached;
        ptrace(libc::PTRACE_INTERRUPT, pid, 0)?;
        let status = wait_event_with_check(pid, timeout, check)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.state = NestedState::Finished;
            return Err(io::Error::other("nested tracee exited during attachment"));
        }
        if !is_event(status, libc::PTRACE_EVENT_STOP) {
            rejected_nested_stop(&mut self.state, status);
            return Err(io::Error::other(
                "unexpected nested trace stop during attachment",
            ));
        }
        self.state = NestedState::Stopped;
        Ok(())
    }

    /// Attach to the gated nested helper and verify its next syscall is the
    /// expected one-byte gate read. Errors retain tracing ownership.
    /// This does not authenticate the pipe or authorize gate release.
    ///
    /// # Safety
    /// The caller must meet `NestedTracee::new` requirements and ensure the
    /// trusted helper is poised immediately before its gate read, with a
    /// stable descriptor table and an exclusively held gate writer.
    pub unsafe fn attach_at_gate(&mut self, gate_fd: i32, timeout: Duration) -> io::Result<()> {
        // SAFETY: this wrapper retains the same caller obligations.
        unsafe { self.attach_at_gate_with_check(gate_fd, timeout, &mut || Ok(())) }
    }

    /// Like `attach_at_gate`, also checking a caller-owned liveness source
    /// while waiting. Errors leave the tracee owned for explicit recovery.
    ///
    /// # Safety
    /// The caller must meet all `attach_at_gate` obligations. The callback
    /// must be bounded and must not alter tracing, wait state or the gate.
    pub(crate) unsafe fn attach_at_gate_with_check(
        &mut self,
        gate_fd: i32,
        timeout: Duration,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.attach_with_options_and_check(
            timeout,
            libc::PTRACE_O_TRACEEXEC | libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL,
            check,
        )?;
        let pid = self.active_pid()?;
        ptrace(libc::PTRACE_SYSCALL, pid, 0)?;
        self.state = NestedState::Attached;
        let status = wait_event_with_check(pid, timeout, check)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.state = NestedState::Finished;
            return Err(io::Error::other("nested tracee exited before gate read"));
        }
        if libc::WIFSTOPPED(status) {
            self.state = NestedState::RejectedStop;
        }
        validate_gate_stop(pid, status, gate_fd)?;
        self.state = NestedState::GateStopped;
        Ok(())
    }

    /// Continue a stopped tracee and observe an exec event. The caller must
    /// separately control the gate. Errors retain unresolved tracing state.
    pub fn wait_for_exec(&mut self, timeout: Duration) -> io::Result<StartEvidence> {
        self.wait_for_exec_with_check(timeout, &mut || Ok(()))
    }

    /// Observe exec while checking a bounded caller-owned liveness source.
    /// Errors retain unresolved tracing state for independent recovery.
    pub(crate) fn wait_for_exec_with_check(
        &mut self,
        timeout: Duration,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<StartEvidence> {
        if !matches!(self.state, NestedState::Stopped | NestedState::GateStopped) {
            return Err(io::Error::other("nested tracee is not stopped for exec"));
        }
        let pid = self.active_pid()?;
        ptrace(libc::PTRACE_CONT, pid, 0)?;
        self.state = NestedState::Attached;
        let status = wait_event_with_check(pid, timeout, check)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.state = NestedState::Finished;
            return Err(io::Error::other("nested tracee exited before exec"));
        }
        if !is_event(status, libc::PTRACE_EVENT_EXEC) {
            rejected_nested_stop(&mut self.state, status);
            return Err(io::Error::other(
                "unexpected nested trace status before exec",
            ));
        }
        self.state = NestedState::ExecStopped;
        Ok(StartEvidence::KernelExecTransition)
    }

    /// Detach only from an observed exec stop. Failure retains this owner.
    pub fn detach_after_exec(&mut self) -> io::Result<()> {
        if self.state != NestedState::ExecStopped {
            return Err(io::Error::other("nested tracee has no observed exec stop"));
        }
        ptrace(libc::PTRACE_DETACH, self.active_pid()?, 0)?;
        self.state = NestedState::Finished;
        Ok(())
    }

    /// Terminate the identity-safe tracee and consume its terminal trace status.
    /// This does not reap its real parent or establish descendant quiescence.
    /// Failure preserves this owner and requires independent recovery.
    pub fn terminate_and_wait(&mut self, timeout: Duration) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if !matches!(
            self.state,
            NestedState::Attached
                | NestedState::Stopped
                | NestedState::GateStopped
                | NestedState::RejectedStop
                | NestedState::ExecStopped
        ) {
            return Err(io::Error::other("nested tracee is not attached"));
        }
        let pid = self.active_pid()?;
        // SAFETY: the retained pidfd identifies the original helper and carries no pointer arguments.
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.identity.as_fd().as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        let started = Instant::now();
        loop {
            let status = wait_event(pid, timeout.saturating_sub(started.elapsed()))?;
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.state = NestedState::Finished;
                return Ok(());
            }
            if libc::WIFSTOPPED(status) {
                ptrace(libc::PTRACE_CONT, pid, libc::SIGKILL as usize)?;
            }
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "nested tracee termination timed out",
                ));
            }
        }
    }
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

/// A failed observation with the still-owned child, if not already reaped.
#[derive(Debug)]
#[must_use = "recover or terminate and reap the returned child"]
pub struct RecoverableError {
    pub error: ObservationError,
    pub child: Option<RecoveryChild>,
}

/// Same-thread ownership of a child that may still be ptrace-attached or stopped.
/// Dropping this handle does not signal or reap the child.
///
/// ```compile_fail
/// fn cannot_move_to_another_thread(child: backwrap::exec_observation::RecoveryChild) {
///     std::thread::spawn(move || drop(child));
/// }
/// ```
#[derive(Debug)]
#[must_use = "terminate and reap the child or retain independent cleanup authority"]
pub struct RecoveryChild {
    child: Option<Child>,
    _same_tracer_thread: std::marker::PhantomData<Rc<()>>,
}

impl RecoveryChild {
    /// Return the direct child PID; this is not a process-tree identity.
    pub fn id(&self) -> u32 {
        self.child
            .as_ref()
            .expect("recovery handle already reaped")
            .id()
    }

    /// Request termination through a pidfd and wait up to the supplied duration
    /// for terminal status. Unsupported pidfds or lost wait ownership fail closed.
    /// On failure, this handle remains owned by the caller and can be retried.
    /// This does not terminate or establish quiescence of descendants.
    pub fn terminate_and_reap(&mut self, timeout: Duration) -> io::Result<ExitStatus> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("child already reaped"))?;
        let pid = pid(child)?;
        // Check wait ownership before opening the pidfd. The safety contract
        // excludes concurrent reaping; a violated contract must not signal.
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: info points to writable memory and WNOWAIT preserves status.
        if unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // A pidfd cannot be redirected to a later process even if wait ownership
        // is lost after it is opened. The attachment contract protects the open.
        // SAFETY: pid is a direct child PID; pidfd_open takes only scalar arguments.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned as an owned descriptor by pidfd_open.
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
        match pidfd_signal(&pidfd) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
        self.reap_with_timeout(timeout)
    }

    fn reap_with_timeout(&mut self, timeout: Duration) -> io::Result<ExitStatus> {
        let child = self
            .child
            .as_ref()
            .ok_or_else(|| io::Error::other("child already reaped"))?;
        let pid = pid(child)?;
        let start = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            let status = wait_event(pid, remaining)?;
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.child.take();
                return Ok(ExitStatus::from_raw(status));
            }
            if start.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out reaping traced child",
                ));
            }
        }
    }
}

impl From<io::Error> for ObservationError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

impl ArmedExec {
    /// Return same-thread recovery ownership without requiring an exec event.
    /// The caller remains responsible for terminating and reaping the child.
    pub fn abort(self) -> Option<RecoveryChild> {
        self.into_child()
    }

    /// Attach to a supervisor-owned child gated before its intended next exec.
    ///
    /// No other thread or signal handler may wait for, signal, or change the
    /// tracing state of the child. The child must be its single-threaded group
    /// leader, and the next exec must be the intended operation. The event does
    /// not identify the executable. Tracing may change privileged exec behavior.
    /// On failure ownership is returned unless terminal status was consumed.
    /// A returned child can still be traced or stopped. The caller must perform
    /// bounded termination, reaping and process-tree quiescence checks. Dropping
    /// an observer neither signals nor waits and does not prove termination.
    ///
    /// # Safety
    /// The caller must prevent SIGCHLD auto-reaping from before the child is
    /// spawned until successful detach or terminal status is consumed, including
    /// the entire lifetime of any recovery handle. No other thread or handler
    /// may wait for, reap, signal, or change tracing state during this period.
    /// Passing an already reaped child is forbidden.
    /// A supervisor must independently retain identity and cleanup authority.
    pub unsafe fn attach(child: Child, timeout: Duration) -> Result<Self, RecoverableError> {
        let mut armed = Self {
            child: Some(child),
            active: true,
            _same_tracer_thread: std::marker::PhantomData,
        };
        match armed.attach_inner(timeout) {
            Ok(()) => Ok(armed),
            Err(error) => Err(armed.recover(error)),
        }
    }

    /// Attach and stop on the expected one-byte gate read before it executes.
    /// This requires a trusted helper and stable unshared descriptor table.
    /// The caller must satisfy all safety requirements of `attach`.
    ///
    /// # Safety
    /// The child must be a dedicated helper whose next syscall is its gate
    /// read, with exclusive wait and tracing ownership throughout.
    pub unsafe fn attach_at_gate(
        child: Child,
        gate_fd: i32,
        timeout: Duration,
    ) -> Result<Self, RecoverableError> {
        let mut armed = Self {
            child: Some(child),
            active: true,
            _same_tracer_thread: std::marker::PhantomData,
        };
        let result = armed
            .attach_inner_with_options(
                timeout,
                libc::PTRACE_O_TRACEEXEC | libc::PTRACE_O_TRACESYSGOOD,
            )
            .and_then(|_| armed.wait_gate_read(gate_fd, timeout));
        match result {
            Ok(()) => Ok(armed),
            Err(error) => Err(armed.recover(error)),
        }
    }

    fn attach_inner(&mut self, timeout: Duration) -> Result<(), ObservationError> {
        self.attach_inner_with_options(timeout, libc::PTRACE_O_TRACEEXEC)
    }

    fn attach_inner_with_options(
        &mut self,
        timeout: Duration,
        options: libc::c_int,
    ) -> Result<(), ObservationError> {
        let child = self.child.as_ref().expect("observer owns child");
        let pid = pid(child)?;
        ptrace(libc::PTRACE_SEIZE, pid, options as usize)?;
        ptrace(libc::PTRACE_INTERRUPT, pid, 0)?;
        let status = wait_event(pid, timeout)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.reaped();
            return Err(ObservationError::Exited(ExitStatus::from_raw(status)));
        }
        if !is_event(status, libc::PTRACE_EVENT_STOP) {
            return Err(
                io::Error::other(format!("unexpected initial trace status: {status:#x}")).into(),
            );
        }
        Ok(())
    }

    fn wait_gate_read(&mut self, gate_fd: i32, timeout: Duration) -> Result<(), ObservationError> {
        if gate_fd < 3 {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "invalid gate descriptor").into(),
            );
        }
        let pid = pid(self.child.as_ref().expect("observer owns child"))?;
        ptrace(libc::PTRACE_SYSCALL, pid, 0)?;
        let status = wait_event(pid, timeout)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.reaped();
            return Err(ObservationError::Exited(ExitStatus::from_raw(status)));
        }
        validate_gate_stop(pid, status, gate_fd).map_err(Into::into)
    }

    /// Resume the child and wait for its next kernel-reported exec transition.
    /// The caller must separately release the gate. Unexpected events fail closed.
    pub fn wait_for_exec(mut self, timeout: Duration) -> Result<ExecEvent, RecoverableError> {
        match self.wait_inner(timeout) {
            Ok(()) => Ok(ExecEvent { armed: self }),
            Err(error) => Err(self.recover(error)),
        }
    }

    fn wait_inner(&mut self, timeout: Duration) -> Result<(), ObservationError> {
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
        Ok(())
    }

    /// Return same-thread recovery ownership without detaching the tracee.
    pub fn into_child(mut self) -> Option<RecoveryChild> {
        self.active = false;
        self.child.take().map(|child| RecoveryChild {
            child: Some(child),
            _same_tracer_thread: std::marker::PhantomData,
        })
    }

    fn recover(self, error: ObservationError) -> RecoverableError {
        RecoverableError {
            error,
            child: self.into_child(),
        }
    }

    fn reaped(&mut self) {
        self.active = false;
        self.child.take();
    }
}

fn validate_gate_stop(pid: libc::pid_t, status: libc::c_int, gate_fd: i32) -> io::Result<()> {
    if gate_fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid gate descriptor",
        ));
    }
    if !libc::WIFSTOPPED(status)
        || libc::WSTOPSIG(status) != (libc::SIGTRAP | 0x80)
        || status >> 16 != 0
    {
        return Err(io::Error::other("unexpected stop before gate read"));
    }
    let mut info = std::mem::MaybeUninit::<libc::ptrace_syscall_info>::zeroed();
    // SAFETY: the tracee is stopped and the kernel writes at most the provided buffer size.
    let size = unsafe {
        libc::ptrace(
            libc::PTRACE_GET_SYSCALL_INFO,
            pid,
            std::mem::size_of::<libc::ptrace_syscall_info>(),
            info.as_mut_ptr(),
        )
    };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    if (size as usize)
        < std::mem::offset_of!(libc::ptrace_syscall_info, u)
            + std::mem::size_of::<libc::__c_anonymous_ptrace_syscall_info_entry>()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short syscall observation",
        ));
    }
    // SAFETY: the returned byte count covers the entry variant; op selects it.
    let info = unsafe { info.assume_init() };
    if info.op != libc::PTRACE_SYSCALL_INFO_ENTRY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a syscall entry stop",
        ));
    }
    #[cfg(target_arch = "x86_64")]
    let expected_arch = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    let expected_arch = 0xc00000b7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(io::Error::other("unsupported gate syscall architecture"));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if info.arch != expected_arch {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected gate syscall architecture",
        ));
    }
    // SAFETY: the kernel identified the entry variant above.
    let entry = unsafe { info.u.entry };
    if entry.nr != libc::SYS_read as u64 || entry.args[0] != gate_fd as u64 || entry.args[2] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "next syscall is not the expected gate read",
        ));
    }
    Ok(())
}

impl Drop for ArmedExec {
    fn drop(&mut self) {
        self.active = false;
    }
}

fn pidfd_signal(fd: &std::os::fd::OwnedFd) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the owned pidfd is valid and the optional siginfo pointer is null.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } < 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl ExecEvent {
    /// Detach and return the still-owned child to its caller.
    pub fn resume(mut self) -> Result<(StartEvidence, Child), RecoverableError> {
        let result = pid(self.armed.child.as_ref().expect("event owns child"))
            .and_then(|pid| ptrace(libc::PTRACE_DETACH, pid, 0));
        if let Err(error) = result {
            return Err(self.armed.recover(error.into()));
        }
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
    wait_event_with_check(pid, timeout, &mut || Ok(()))
}

fn wait_event_with_check(
    pid: libc::pid_t,
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<libc::c_int> {
    let start = Instant::now();
    loop {
        check()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn trace_wait_checks_owner_before_consuming_events() {
        let start = Instant::now();
        let error = wait_event_with_check(
            std::process::id() as i32,
            Duration::from_secs(5),
            &mut || {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "owner disconnected",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn trace_wait_interrupts_when_owner_dies_while_waiting() {
        use std::os::unix::net::UnixStream;
        let mut child = Command::new("sleep").arg("5").spawn().unwrap();
        let (owner, peer) = UnixStream::pair().unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            peer.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let start = Instant::now();
        let result = wait_event_with_check(child.id() as i32, Duration::from_secs(5), &mut || {
            let mut poll = libc::pollfd {
                fd: std::os::fd::AsRawFd::as_raw_fd(&owner),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if poll.revents != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "owner disconnected",
                ));
            }
            Ok(())
        });
        child.kill().unwrap();
        child.wait().unwrap();
        closer.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn unexpected_initial_or_exec_stops_are_recovery_only() {
        let signal_stop = (libc::SIGUSR1 << 8) | 0x7f;
        for state in [NestedState::Attached, NestedState::Stopped] {
            let mut observed = state;
            rejected_nested_stop(&mut observed, signal_stop);
            assert!(matches!(observed, NestedState::RejectedStop));
        }
        let mut observed = NestedState::Attached;
        rejected_nested_stop(&mut observed, 0);
        assert!(matches!(observed, NestedState::Attached));
    }

    #[test]
    fn only_a_validated_gate_stop_is_release_eligible() {
        assert!(NestedState::GateStopped.is_observed_gate());
        for state in [
            NestedState::Unattached,
            NestedState::Attached,
            NestedState::Stopped,
            NestedState::RejectedStop,
            NestedState::ExecStopped,
            NestedState::Finished,
        ] {
            assert!(!state.is_observed_gate());
        }
    }

    #[test]
    fn reap_timeout_preserves_child_for_termination_and_retry() {
        let child = Command::new("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut recovery = RecoveryChild {
            child: Some(child),
            _same_tracer_thread: std::marker::PhantomData,
        };
        let error = recovery.reap_with_timeout(Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(recovery.id(), pid);
        assert_eq!(
            recovery
                .terminate_and_reap(Duration::from_secs(5))
                .unwrap()
                .signal(),
            Some(libc::SIGKILL)
        );
        assert!(recovery.terminate_and_reap(Duration::ZERO).is_err());
    }
}
