// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Recovery primitives for a dedicated ancestor subreaper process.
//!
//! The caller creates a dedicated watchdog process before spawning the worker
//! and retains an independent cgroup recovery authority outside that process.

use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::process::Child;
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;

fn status_number(status: &str, name: &str) -> io::Result<u32> {
    let mut found = None;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix(name) {
            if found.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate process status field",
                ));
            }
            found = Some(value.trim().parse::<u32>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid process status field")
            })?);
        }
    }
    found.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing process status field"))
}

fn read_status(pid: u32) -> io::Result<String> {
    let file = std::fs::File::open(format!("/proc/{pid}/status"))?;
    let mut status = String::new();
    file.take(65537).read_to_string(&mut status)?;
    if status.len() > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "process status exceeds limit",
        ));
    }
    Ok(status)
}

/// Observe a tracer relationship while the caller retains exclusive ownership.
/// This uses numeric procfs paths and is not stable after a process is reaped.
unsafe fn verify_worker_tracer(helper_pid: u32, worker_pid: u32) -> io::Result<()> {
    let tracer = status_number(&read_status(helper_pid)?, "TracerPid:")?;
    if tracer == 0 || status_number(&read_status(tracer)?, "Tgid:")? != worker_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper is not traced by worker",
        ));
    }
    Ok(())
}

/// Observe pipe identity and access mode through trusted procfs. The helper
/// must remain unreaped and its descriptor table must not be changed concurrently.
pub(crate) unsafe fn verify_helper_gate(
    helper_pid: u32,
    gate_fd: i32,
    expected: &std::fs::Metadata,
) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if gate_fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper gate descriptor",
        ));
    }
    let actual = std::fs::metadata(format!("/proc/{helper_pid}/fd/{gate_fd}"))?;
    let flags_file = std::fs::File::open(format!("/proc/{helper_pid}/fdinfo/{gate_fd}"))?;
    let mut info = String::new();
    flags_file.take(4097).read_to_string(&mut info)?;
    if info.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gate fdinfo exceeds limit",
        ));
    }
    let mut flags = None;
    for line in info.lines() {
        if let Some(value) = line.strip_prefix("flags:") {
            if flags.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate gate flags",
                ));
            }
            flags =
                Some(u32::from_str_radix(value.trim(), 8).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid gate flags")
                })?);
        }
    }
    let flags =
        flags.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing gate flags"))?;
    if !expected.file_type().is_fifo()
        || !actual.file_type().is_fifo()
        || expected.dev() != actual.dev()
        || expected.ino() != actual.ino()
        || flags & (libc::O_ACCMODE | libc::O_NONBLOCK | libc::O_PATH) as u32
            != libc::O_RDONLY as u32
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper gate does not match watchdog pipe",
        ));
    }
    Ok(())
}

/// Verify nested helper placement and its gate pipe, then observe the helper
/// stopped at the expected gate read. This does not release the gate or
/// authenticate the launcher, and does not establish process quiescence.
/// On every failure the caller retains the observer and recovery authority.
///
/// # Safety
/// The caller must meet `NestedTracee::new` and `attach_at_gate` obligations,
/// exclusively own the pipe writer and cgroup, protect procfs observations,
/// prevent helper reaping, descriptor mutation and cgroup migration, and
/// independently retain cgroup cleanup and transaction recovery handles.
pub unsafe fn observe_nested_gate(
    cgroup: &Cgroup,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate_writer: &std::fs::File,
    timeout: Duration,
) -> io::Result<()> {
    // SAFETY: this wrapper retains the same caller obligations.
    unsafe {
        observe_nested_gate_with_check(
            cgroup,
            observer,
            helper_pid,
            gate_fd,
            gate_writer,
            timeout,
            &mut || Ok(()),
        )
    }
}

/// A same-thread, one-shot composition of a retained stopped helper, its sole
/// gate writer and the protected journal. This is not a recovery service.
/// Every error requires the caller to consider the attempt consumed and retain
/// the trace and journal for independent fencing and reconciliation. The API
/// cannot enforce nonretry across other release paths or after process death.
///
/// # Safety
/// The caller must exclusively own the authenticated helper, trace, gate,
/// journal and cgroup; protect all paths and descriptor aliases; enforce the
/// intended confinement before release; and retain independent recovery for
/// process death, escaped descendants, mounts and ambiguous publication.
/// The caller must ensure this tracing thread cannot die independently while
/// another thread retains journal authority. This function does not establish
/// any of these obligations or authorize production execution.
#[allow(clippy::too_many_arguments)]
pub unsafe fn release_nested_with_durable_intent(
    cgroup: &Cgroup,
    journal: &crate::transaction_record::ProtectedJournal,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    mut gate_writer: std::fs::File,
    attempt_nonce: [u8; 16],
    timeout: Duration,
) -> io::Result<crate::exec_observation::StartEvidence> {
    use std::io::Write;
    unsafe {
        persist_nested_release_intent(
            cgroup,
            journal,
            observer,
            helper_pid,
            gate_fd,
            &gate_writer,
            attempt_nonce,
        )
    }?;
    gate_writer.write_all(b"G")?;
    drop(gate_writer);
    observer.wait_for_exec(timeout)
}

/// Bind a release intent to the observed helper and its retained gate.
/// The caller retains the writer and must treat every failure as unresolved.
/// This does not authorize or perform release.
///
/// # Safety
/// The caller must satisfy the identity, exclusivity, confinement and
/// independent recovery obligations of `release_nested_with_durable_intent`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn persist_nested_release_intent(
    cgroup: &Cgroup,
    journal: &crate::transaction_record::ProtectedJournal,
    observer: &crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate_writer: &std::fs::File,
    attempt_nonce: [u8; 16],
) -> io::Result<()> {
    unsafe {
        persist_nested_release_intent_with(
            cgroup,
            journal,
            observer,
            helper_pid,
            gate_fd,
            gate_writer,
            attempt_nonce,
            &mut |_| Ok(()),
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn persist_nested_release_intent_with(
    cgroup: &Cgroup,
    journal: &crate::transaction_record::ProtectedJournal,
    observer: &crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate_writer: &std::fs::File,
    attempt_nonce: [u8; 16],
    inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    observer.require_observed_gate()?;
    crate::supervisor_transfer::verify_pidfd_target(&observer.identity(), helper_pid)?;
    // SAFETY: the caller protects the live process and cgroup membership.
    unsafe { cgroup.verify_gated_process(helper_pid) }?;
    let gate = gate_writer.metadata()?;
    let flags = unsafe { libc::fcntl(gate_writer.as_raw_fd(), libc::F_GETFL) };
    if !gate.file_type().is_fifo()
        || flags < 0
        || flags & (libc::O_ACCMODE | libc::O_NONBLOCK | libc::O_PATH) != libc::O_WRONLY
    {
        return Err(io::Error::other("invalid sole gate writer"));
    }
    // SAFETY: the caller protects the helper descriptor table and procfs view.
    unsafe { verify_helper_gate(helper_pid, gate_fd, &gate) }?;
    let position = journal
        .head_position()?
        .ok_or_else(|| io::Error::other("journal has no active head"))?;
    let intent = crate::transaction_record::ExecutionReleaseIntent {
        version: 1,
        position,
        attempt_nonce,
        boot_id: cgroup.observe_identity()?.boot_id,
        helper_pid,
        helper_gate_fd: gate_fd,
        gate_device: gate.dev(),
        gate_inode: gate.ino(),
    };
    // SAFETY: the caller supplies journal and identity protection.
    unsafe { journal.persist_execution_release_intent_with(&intent, inject) }
        .map_err(io::Error::other)?;
    if journal.execution_release_intent()?.as_ref() != Some(&intent) {
        return Err(io::Error::other("release intent did not revalidate"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn persist_nested_release_intent_faulted(
    cgroup: &Cgroup,
    journal: &crate::transaction_record::ProtectedJournal,
    observer: &crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate_writer: &std::fs::File,
    attempt_nonce: [u8; 16],
    fault: Option<crate::transaction_record::Stage>,
) -> io::Result<()> {
    unsafe {
        persist_nested_release_intent_with(
            cgroup,
            journal,
            observer,
            helper_pid,
            gate_fd,
            gate_writer,
            attempt_nonce,
            &mut |stage| {
                if fault == Some(stage) {
                    Err(io::Error::other(
                        "injected release intent publication failure",
                    ))
                } else {
                    Ok(())
                }
            },
        )
    }
}

pub(crate) unsafe fn observe_nested_gate_with_check(
    cgroup: &Cgroup,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate_writer: &std::fs::File,
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    crate::supervisor_transfer::verify_pidfd_target(&observer.identity(), helper_pid)?;
    // SAFETY: the caller keeps the gated helper unreaped and membership stable.
    unsafe { cgroup.verify_gated_process(helper_pid) }?;
    let expected = gate_writer.metadata()?;
    // SAFETY: the caller protects the helper and its descriptor table.
    unsafe { verify_helper_gate(helper_pid, gate_fd, &expected) }?;
    // SAFETY: the caller supplies the trusted helper and tracing guarantees.
    unsafe { observer.attach_at_gate_with_check(gate_fd, timeout, check) }
}

/// Verify nested gate prerequisites and make the sole-writer release decision.
/// Any pre-release failure revokes the gate; a failed write is ambiguous.
/// The caller retains the observer, cgroup and independent transaction recovery.
/// This is not a watchdog process, peer-liveness protocol or crash recovery.
/// A late preparation cannot release the gate, but timeout cannot interrupt a
/// blocked preparation or guarantee that the release write itself is bounded.
/// If preparation unwinds, revocation is attempted before resuming the panic.
///
/// # Safety
/// The caller must meet `observe_nested_gate` obligations, serialize all
/// release and owner-death decisions, and retain an independent recovery
/// process and transaction state on every failure, including post-release.
pub unsafe fn release_nested_gate(
    cgroup: &Cgroup,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate: &mut crate::supervisor_gate::Gate<std::fs::File>,
    timeout: Duration,
) -> io::Result<()> {
    prepare_and_release_nested_gate(gate, timeout, |writer, remaining| {
        // SAFETY: the caller retains exclusive gate and recovery ownership.
        unsafe { observe_nested_gate(cgroup, observer, helper_pid, gate_fd, writer, remaining) }
    })
}

/// Verify the nested helper while retaining the owner channel, then recheck
/// owner liveness immediately before the sole gate write. Death can still
/// race that write; independent recovery must cover the ambiguous outcome.
/// The timeout covers preparation through the pre-write check, but cannot
/// interrupt a blocked operation or bound the subsequent release write.
///
/// # Safety
/// The caller must meet `release_nested_gate` obligations, exclusively own
/// the private authenticated owner channel and serialize release decisions.
pub unsafe fn release_nested_gate_with_owner(
    cgroup: &Cgroup,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate_fd: i32,
    gate: &mut crate::supervisor_gate::Gate<std::fs::File>,
    owner: &std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    prepare_and_release_nested_gate(gate, timeout, |writer, remaining| {
        // SAFETY: the caller retains exclusive tracing and gate ownership.
        unsafe {
            observe_nested_gate_with_check(
                cgroup,
                observer,
                helper_pid,
                gate_fd,
                writer,
                remaining,
                &mut || ensure_nested_owner_live(owner),
            )
        }
        .and_then(|_| ensure_nested_owner_live(owner))
    })
}

fn prepare_and_release_nested_gate(
    gate: &mut crate::supervisor_gate::Gate<std::fs::File>,
    timeout: Duration,
    prepare: impl FnOnce(&std::fs::File, Duration) -> io::Result<()>,
) -> io::Result<()> {
    let started = Instant::now();
    let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let writer = gate
            .writer()
            .ok_or_else(|| io::Error::other("nested gate has no pending writer"))?;
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "nested gate timed out",
            ));
        }
        prepare(writer, remaining)?;
        if started.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "nested gate verification timed out",
            ));
        }
        Ok(())
    }));
    match prepared {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            if gate.decision() == crate::supervisor_gate::GateDecision::Pending {
                gate.revoke()?;
            }
            return Err(error);
        }
        Err(panic) => {
            if gate.decision() == crate::supervisor_gate::GateDecision::Pending {
                let _ = gate.revoke();
            }
            std::panic::resume_unwind(panic);
        }
    }
    gate.release(crate::supervisor_gate::ReleasePrerequisites {
        identity_retained: true,
        placement_verified: true,
        observer_attached: true,
    })
}

/// Decide a nested gate release against a private live peer after verifying
/// helper identity, placement, pipe identity and the gate-read stop.
/// Errors retain the observer and independent transaction recovery authority.
/// A peer death racing the write remains ambiguous and requires cleanup.
/// The timeout applies separately to the peer request and trace observations;
/// it is not an end-to-end deadline.
///
/// # Safety
/// The caller must meet `observe_nested_gate` obligations, exclusively own
/// the gate and peer channel, authenticate the peer, serialize owner death,
/// and retain independent cgroup and transaction recovery on every outcome.
/// Abort-mode panic or process death cannot be handled by this function.
pub unsafe fn decide_nested_gate_release(
    cgroup: &Cgroup,
    observer: &mut crate::exec_observation::NestedTracee,
    helper_pid: u32,
    gate: &mut crate::supervisor_gate::Gate<std::fs::File>,
    peer: &std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    crate::supervisor_gate::decide_release_with_writer(
        gate,
        peer,
        crate::supervisor_gate::ReleasePrerequisites {
            identity_retained: true,
            placement_verified: true,
            observer_attached: true,
        },
        helper_pid,
        timeout,
        |gate_fd, writer| {
            // SAFETY: the caller retains exclusive tracing and recovery ownership.
            unsafe { observe_nested_gate(cgroup, observer, helper_pid, gate_fd, writer, timeout) }
        },
    )
}

/// A worker blocked before it can create a helper. The ancestor retains the
/// only execution-gate writer and must explicitly resolve the worker launch.
#[must_use = "retain the worker and clean it up before discarding recovery state"]
pub struct GatedWorker {
    pub child: Child,
    pub gate: Option<std::fs::File>,
    pub channel: std::os::unix::net::UnixStream,
    pub transfer: std::os::unix::net::UnixDatagram,
    identity: Option<crate::pidfd_lifecycle::ChildIdentity>,
}

impl GatedWorker {
    /// Borrow the retained pidfd without transferring wait ownership.
    pub(crate) fn identity(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.identity.as_ref().map(|identity| identity.as_fd())
    }
}

/// A launch failure which retains a spawned worker and its gate when present.
#[must_use = "terminate and reap any retained worker"]
pub enum WorkerLaunchError {
    BeforeSpawn(io::Error),
    AfterSpawn {
        error: io::Error,
        worker: GatedWorker,
    },
}

/// Owned launch inputs for a trusted worker, without caller-supplied hooks.
///
/// Explicit environment values are trusted inputs, not an isolation policy.
/// The executable and its dependencies must be trusted and stable.
pub struct WorkerLaunchSpec {
    executable: std::path::PathBuf,
    args: Vec<std::ffi::OsString>,
    environment: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    retained_directories: Vec<std::fs::File>,
    retained_manager_mount: Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
}

impl WorkerLaunchSpec {
    /// Create a specification for an absolute, trusted worker executable.
    pub fn new(executable: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let executable = executable.into();
        if !executable.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker executable must be absolute",
            ));
        }
        Ok(Self {
            executable,
            args: Vec::new(),
            environment: Vec::new(),
            retained_directories: Vec::new(),
            retained_manager_mount: None,
        })
    }

    /// Retain the exact manager mount namespace and root for a trusted worker.
    /// The worker must validate their binding and close them before payload exec.
    pub(crate) fn retain_manager_mount(
        &mut self,
        namespace: std::os::fd::BorrowedFd<'_>,
        root: std::os::fd::BorrowedFd<'_>,
    ) -> io::Result<&mut Self> {
        if self.retained_manager_mount.is_some() || !self.retained_directories.is_empty() {
            return Err(io::Error::other(
                "worker mount descriptors already configured",
            ));
        }
        self.retained_manager_mount =
            Some((namespace.try_clone_to_owned()?, root.try_clone_to_owned()?));
        Ok(self)
    }

    pub(crate) fn manager_mount_fds(&self) -> Option<(i32, i32)> {
        self.retained_manager_mount
            .as_ref()
            .map(|(namespace, root)| (namespace.as_raw_fd(), root.as_raw_fd()))
    }

    /// Retain two explicitly trusted directory descriptors for a copy worker.
    /// Their actual use is the responsibility of the trusted worker protocol.
    pub fn retain_copy_directories(
        &mut self,
        source: &std::fs::File,
        destination: &std::fs::File,
    ) -> io::Result<&mut Self> {
        if !self.retained_directories.is_empty()
            || self.retained_manager_mount.is_some()
            || !source.metadata()?.is_dir()
            || !destination.metadata()?.is_dir()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected two retained copy directories",
            ));
        }
        // Avoid leaking a partial inheritance set when duplicating the second handle fails.
        self.retained_directories = vec![source.try_clone()?, destination.try_clone()?];
        Ok(self)
    }

    /// Return the descriptor numbers reserved for the trusted copy worker.
    pub fn copy_directory_fds(&self) -> Option<(i32, i32)> {
        match self.retained_directories.as_slice() {
            [source, destination] => Some((source.as_raw_fd(), destination.as_raw_fd())),
            _ => None,
        }
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Add one explicitly trusted environment entry. Loader and coordinator
    /// channel variables are reserved and cannot be supplied by callers.
    pub fn env(
        &mut self,
        key: impl Into<std::ffi::OsString>,
        value: impl Into<std::ffi::OsString>,
    ) -> io::Result<&mut Self> {
        use std::os::unix::ffi::OsStrExt;
        let key = key.into();
        let value = value.into();
        let bytes = key.as_bytes();
        if bytes.is_empty()
            || bytes.contains(&61)
            || bytes.contains(&0)
            || value.as_bytes().contains(&0)
            || matches!(
                bytes,
                b"BACKWRAP_WORKER_GATE_FD"
                    | b"BACKWRAP_WORKER_CONTROL_FD"
                    | b"BACKWRAP_WORKER_TRANSFER_FD"
            )
            || bytes.starts_with(b"LD_")
            || bytes.starts_with(b"GLIBC_TUNABLES")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or reserved worker environment entry",
            ));
        }
        if self
            .environment
            .iter()
            .any(|(existing, _)| existing == &key)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate worker environment entry",
            ));
        }
        self.environment.push((key, value));
        Ok(self)
    }

    fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.executable);
        command
            .args(&self.args)
            .env_clear()
            .envs(self.environment.iter().map(|(key, value)| (key, value)))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
    }
}

/// Spawn a trusted worker with a gate reader and a private control channel.
/// Before returning from this function the worker is placed in the cgroup;
/// the worker must wait for the control byte before creating any helper.
/// The returned gate writer is never inherited across the worker exec.
/// The caller must keep descriptors 0, 1 and 2 open during channel creation;
/// the launcher rejects any private channel allocated as a standard descriptor.
///
/// # Safety
/// The caller must exclusively own the worker and its wait state and use a
/// trusted worker executable which waits for the control byte before forking
/// or executing payloads. The cgroup must satisfy `Cgroup::open`; independent
/// recovery authority must remain available if this ancestor dies.
pub unsafe fn spawn_gated_worker(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
) -> Result<GatedWorker, WorkerLaunchError> {
    unsafe { spawn_gated_worker_with(cgroup, spec, |_| Ok(())) }
}

unsafe fn spawn_gated_worker_with(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    after_spawn: impl FnOnce(&mut GatedWorker) -> io::Result<()>,
) -> Result<GatedWorker, WorkerLaunchError> {
    use std::os::unix::process::CommandExt;
    let mut command = spec.command();
    let (reader, writer) =
        crate::supervisor::create_gate().map_err(WorkerLaunchError::BeforeSpawn)?;
    let (parent, child_channel) =
        std::os::unix::net::UnixStream::pair().map_err(WorkerLaunchError::BeforeSpawn)?;
    let (transfer, child_transfer) =
        std::os::unix::net::UnixDatagram::pair().map_err(WorkerLaunchError::BeforeSpawn)?;
    let reader_fd = reader.as_raw_fd();
    let channel_fd = child_channel.as_raw_fd();
    let transfer_fd = child_transfer.as_raw_fd();
    let mut retained: Vec<i32> = spec
        .retained_directories
        .iter()
        .map(AsRawFd::as_raw_fd)
        .collect();
    if let Some((namespace, root)) = spec.manager_mount_fds() {
        retained.extend([namespace, root]);
    }
    if retained.iter().any(|fd| {
        *fd < 3
            || [
                reader_fd,
                writer.as_raw_fd(),
                parent.as_raw_fd(),
                channel_fd,
                transfer.as_raw_fd(),
                transfer_fd,
            ]
            .contains(fd)
    }) {
        return Err(WorkerLaunchError::BeforeSpawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid retained copy descriptor",
        )));
    }
    if [
        reader_fd,
        writer.as_raw_fd(),
        parent.as_raw_fd(),
        channel_fd,
        transfer.as_raw_fd(),
        transfer_fd,
    ]
    .iter()
    .any(|fd| *fd < 3)
    {
        return Err(WorkerLaunchError::BeforeSpawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "standard descriptors must be open before creating worker channels",
        )));
    }
    command
        .env("BACKWRAP_WORKER_GATE_FD", reader_fd.to_string())
        .env("BACKWRAP_WORKER_CONTROL_FD", channel_fd.to_string())
        .env("BACKWRAP_WORKER_TRANSFER_FD", transfer_fd.to_string());
    // SAFETY: the child changes descriptor flags before exec, without closing
    // descriptors owned by Command or interfering with its exec-error pipe.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(reader_fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(channel_fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(transfer_fd, libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in &retained {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(WorkerLaunchError::BeforeSpawn)?;
    drop((reader, child_channel, child_transfer));
    let mut worker = GatedWorker {
        child,
        gate: Some(writer),
        channel: parent,
        transfer,
        identity: None,
    };
    if let Err(error) = after_spawn(&mut worker) {
        return Err(WorkerLaunchError::AfterSpawn { error, worker });
    }
    // SAFETY: this caller owns the unreaped child and the worker is gated.
    let identity = match unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker.child) } {
        Ok(identity) => identity,
        Err(error) => return Err(WorkerLaunchError::AfterSpawn { error, worker }),
    };
    worker.identity = Some(identity);
    // SAFETY: the worker is blocked before creating any children.
    if let Err(error) =
        unsafe { cgroup.attach_gated_child(worker.identity.as_ref().unwrap(), &worker.child) }
    {
        return Err(WorkerLaunchError::AfterSpawn { error, worker });
    }
    Ok(worker)
}

#[cfg(test)]
pub(crate) unsafe fn spawn_gated_worker_before_placement_fault(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
) -> Result<GatedWorker, WorkerLaunchError> {
    unsafe {
        spawn_gated_worker_with(cgroup, spec, |_| {
            Err(io::Error::other("injected before placement"))
        })
    }
}

/// Send the worker setup authorization after placement has been verified.
/// This does not release the helper execution gate.
pub fn authorize_worker_setup(worker: &mut GatedWorker) -> io::Result<()> {
    use std::io::Write;
    worker.channel.write_all(b"S")
}

fn read_helper_pid(
    channel: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<u32> {
    let started = Instant::now();
    let mut bytes = [0; 4];
    let mut received = 0;
    while received < bytes.len() {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper identity timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining))?;
        match channel.read(&mut bytes[received..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete helper identity",
                ));
            }
            Ok(count) => received += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let pid = u32::from_be_bytes(bytes);
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid helper pid",
        ));
    }
    Ok(pid)
}

fn receive_worker_authorization(
    control: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    let mut byte = [0];
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "worker setup authorization timed out",
            ));
        }
        control.set_read_timeout(Some(remaining))?;
        match control.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "worker setup authorization channel closed",
                ));
            }
            Ok(_) if byte == *b"S" => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "worker setup not authorized",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Take the descriptors passed to the trusted worker and wait for placement.
/// The timeout bounds this authorization read, not the complete launch or
/// ancestor recovery. On failure the ancestor retains cleanup responsibility.
///
/// # Safety
/// These environment variables must be supplied only by the trusted launcher
/// and name uniquely owned, live descriptors of the expected types. Invoke
/// this once in the dedicated worker before spawning any descendants.
pub unsafe fn receive_worker_setup(
    timeout: Duration,
) -> io::Result<(
    std::fs::File,
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixDatagram,
)> {
    unsafe { receive_worker_setup_inner(timeout, |_| Ok(())) }
}

unsafe fn receive_worker_setup_inner(
    timeout: Duration,
    before_wait: impl FnOnce(&mut std::os::unix::net::UnixStream) -> io::Result<()>,
) -> io::Result<(
    std::fs::File,
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixDatagram,
)> {
    use std::os::fd::FromRawFd;
    fn descriptor(name: &str) -> io::Result<i32> {
        std::env::var(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "missing worker descriptor"))?
            .parse::<i32>()
            .ok()
            .filter(|fd| *fd >= 3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid worker descriptor"))
    }
    let gate_fd = descriptor("BACKWRAP_WORKER_GATE_FD")?;
    let control_fd = descriptor("BACKWRAP_WORKER_CONTROL_FD")?;
    let transfer_fd = descriptor("BACKWRAP_WORKER_TRANSFER_FD")?;
    if gate_fd == control_fd || gate_fd == transfer_fd || control_fd == transfer_fd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate worker descriptor",
        ));
    }
    // SAFETY: the caller guarantees these are unique inherited descriptors.
    let gate = unsafe { std::fs::File::from_raw_fd(gate_fd) };
    // SAFETY: the caller guarantees this is the owned worker control socket.
    let mut control = unsafe { std::os::unix::net::UnixStream::from_raw_fd(control_fd) };
    // SAFETY: the caller guarantees this is the owned transfer socket.
    let transfer = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(transfer_fd) };
    // Keep private channels out of subsequently execed helpers and payloads.
    for fd in [gate_fd, control_fd, transfer_fd] {
        // SAFETY: fd names an open descriptor owned by this worker.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    before_wait(&mut control)?;
    receive_worker_authorization(&mut control, timeout)?;
    Ok((gate, control, transfer))
}

/// Receive and retain the helper identity before accepting a release request.
/// The trusted worker sends its helper PID on the control channel before
/// transferring its pidfd, then attaches the observer before requesting release.
/// Membership is checked before acknowledging the descriptor; this does not
/// authenticate the sender or prove that the claimed helper owns the gate.
///
/// # Safety
/// The worker and its channels must be exclusively controlled by this
/// ancestor. The worker must retain its live unreaped helper and the cgroup
/// must be protected against migration throughout this check. The tracing
/// prerequisite and binding between helper and gate remain caller obligations.
pub unsafe fn receive_helper_identity(
    cgroup: &Cgroup,
    worker: &mut GatedWorker,
    timeout: Duration,
) -> io::Result<(std::os::fd::OwnedFd, u32)> {
    let started = Instant::now();
    worker.transfer.set_read_timeout(Some(timeout))?;
    worker.transfer.set_write_timeout(Some(timeout))?;
    let target = read_helper_pid(&mut worker.channel, timeout)?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper identity timed out",
        ));
    }
    worker.transfer.set_read_timeout(Some(remaining))?;
    let identity = crate::supervisor_transfer::receive(&worker.transfer)?;
    crate::supervisor_transfer::verify_pidfd_target(&identity, target)?;
    // SAFETY: the caller keeps the helper unreaped and its membership stable.
    unsafe { cgroup.verify_gated_process(target) }?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper identity timed out",
        ));
    }
    worker.transfer.set_write_timeout(Some(remaining))?;
    if worker.transfer.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "helper identity acknowledgement failed",
        ));
    }
    Ok((identity, target))
}

/// Receive a helper descriptor without dropping it on a later validation or
/// acknowledgement failure. This operation never opens the execution gate.
///
/// # Safety
/// The caller must meet `receive_helper_identity` ownership requirements and
/// retain all returned descriptors until independent recovery is complete.
pub(crate) unsafe fn receive_helper_identity_retaining(
    cgroup: &Cgroup,
    worker: &mut GatedWorker,
    timeout: Duration,
    retained: &mut Vec<std::os::fd::OwnedFd>,
) -> io::Result<u32> {
    let started = Instant::now();
    worker.transfer.set_read_timeout(Some(timeout))?;
    worker.transfer.set_write_timeout(Some(timeout))?;
    let target = read_helper_pid(&mut worker.channel, timeout)?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper identity timed out",
        ));
    }
    worker.transfer.set_read_timeout(Some(remaining))?;
    let identity = match crate::supervisor_transfer::receive_descriptor_retaining(&worker.transfer)
    {
        Ok(identity) => identity,
        Err(failure) => {
            retained.extend(failure.descriptors);
            return Err(failure.error);
        }
    };
    retained.push(identity);
    let identity = retained.last().expect("descriptor retained");
    validate_live_helper_pidfd(identity, target)?;
    unsafe { cgroup.verify_gated_process(target) }?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper identity timed out",
        ));
    }
    worker.transfer.set_write_timeout(Some(remaining))?;
    if worker.transfer.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "helper identity acknowledgement failed",
        ));
    }
    Ok(target)
}

/// Retain and verify the pidfd sent by a nested helper before acknowledging it.
/// The caller controls the private sender, keeps the helper unreaped and its
/// cgroup membership stable, and retains independent recovery on every error.
/// Receipt alone does not establish a trusted sender or authorize execution.
pub(crate) unsafe fn receive_nested_helper_identity_retaining(
    cgroup: &Cgroup,
    worker: &mut GatedWorker,
    timeout: Duration,
    retained: &mut Vec<std::os::fd::OwnedFd>,
) -> io::Result<u32> {
    let started = Instant::now();
    worker.transfer.set_read_timeout(Some(timeout))?;
    worker.transfer.set_write_timeout(Some(timeout))?;
    let identity = match crate::supervisor_transfer::receive_descriptor_retaining(&worker.transfer)
    {
        Ok(identity) => identity,
        Err(failure) => {
            retained.extend(failure.descriptors);
            return Err(failure.error);
        }
    };
    retained.push(identity);
    let target = validate_nested_transfer(worker.child.id(), retained, |target| unsafe {
        cgroup.verify_gated_process(target)
    })?;
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper identity timed out",
        ));
    }
    worker.transfer.set_write_timeout(Some(remaining))?;
    if worker.transfer.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "helper acknowledgement failed",
        ));
    }
    Ok(target)
}

fn validate_nested_transfer(
    worker_pid: u32,
    retained: &[std::os::fd::OwnedFd],
    verify_placement: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<u32> {
    let identity = retained.last().expect("descriptor retained");
    let target = crate::supervisor_transfer::pidfd_target(identity)?;
    validate_live_helper_pidfd(identity, target)?;
    if target == worker_pid {
        return Err(io::Error::other("nested helper identifies its worker"));
    }
    verify_placement(target)?;
    Ok(target)
}

/// Check a nested helper readiness frame and pipe identity without releasing it.
/// The caller must protect the live, unreaped helper, its descriptors and cgroup.
pub(crate) unsafe fn observe_nested_helper_ready(
    worker: &mut GatedWorker,
    expected_pid: u32,
    timeout: Duration,
) -> io::Result<i32> {
    let started = Instant::now();
    let mut frame = [0u8; 10];
    let mut offset = 0;
    while offset < frame.len() {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "nested readiness timed out",
            ));
        }
        worker.channel.set_read_timeout(Some(left))?;
        match worker.channel.read(&mut frame[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete nested readiness",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let gate_fd = i32::from_be_bytes(frame[..4].try_into().unwrap());
    if &frame[4..] != b"READY\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid nested readiness",
        ));
    }
    let expected = worker
        .gate
        .as_ref()
        .ok_or_else(|| io::Error::other("gate transferred"))?
        .metadata()?;
    unsafe { verify_helper_gate(expected_pid, gate_fd, &expected) }?;
    Ok(gate_fd)
}

fn validate_live_helper_pidfd(identity: &std::os::fd::OwnedFd, target: u32) -> io::Result<()> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            identity.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut poll = libc::pollfd {
        fd: identity.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut poll, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result != 0 {
        return Err(io::Error::other("helper exited or pidfd unavailable"));
    }
    crate::supervisor_transfer::verify_pidfd_target(identity, target)
}

/// Verify the worker-reported helper gate and tracer without releasing it.
///
/// # Safety
/// The caller must exclusively own the live worker and helper, protect their
/// descriptor tables and cgroup membership, and retain independent recovery.
pub(crate) unsafe fn observe_helper_ready(
    worker: &mut GatedWorker,
    expected_pid: u32,
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    let mut frame = [0u8; 12];
    let mut offset = 0;
    while offset < frame.len() {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper readiness timed out",
            ));
        }
        worker.channel.set_read_timeout(Some(left))?;
        match worker.channel.read(&mut frame[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete helper readiness",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let gate_fd = i32::from_be_bytes(frame[8..].try_into().unwrap());
    if &frame[..4] != b"BWR2"
        || u32::from_be_bytes(frame[4..8].try_into().unwrap()) != expected_pid
        || gate_fd < 3
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid helper readiness",
        ));
    }
    let expected = worker
        .gate
        .as_ref()
        .ok_or_else(|| io::Error::other("gate transferred"))?
        .metadata()?;
    unsafe { verify_worker_tracer(expected_pid, worker.child.id())? };
    unsafe { verify_helper_gate(expected_pid, gate_fd, &expected) }
}

/// A worker failure retains any unreaped direct child, including tracing state.
#[must_use = "recover the retained child or exit for ancestor recovery"]
#[derive(Debug)]
pub enum WorkerFailure {
    BeforeOrReaped(io::Error),
    Untraced {
        error: io::Error,
        child: Child,
    },
    Traced {
        error: io::Error,
        child: crate::exec_observation::RecoveryChild,
    },
}

impl WorkerFailure {
    fn observation(failure: crate::exec_observation::RecoverableError) -> Self {
        let error = io::Error::other(format!("worker observation failed: {:?}", failure.error));
        match failure.child {
            Some(child) => Self::Traced { error, child },
            None => Self::BeforeOrReaped(error),
        }
    }
}

/// Execute the trusted worker half of the ancestor-gated start protocol.
/// The independent ancestor remains responsible for the complete tree.
///
/// # Safety
/// The caller must be a dedicated worker with exclusive helper wait and
/// tracing ownership and descriptors supplied by `spawn_gated_worker`. On
/// failure it must recover the returned child or immediately exit for ancestor
/// recovery; returning an error does not terminate or reap the helper.
pub unsafe fn run_gated_worker(
    helper: &std::path::Path,
    policy: &str,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    // SAFETY: this caller owns the worker and helper wait state.
    unsafe { run_gated_worker_inner(helper, policy, executable, args, timeout, false, None) }
}

/// Execute a gated, trusted copy tool without applying an isolation policy.
/// The dedicated ancestor owns placement, timeout and process-tree cleanup.
/// This does not establish a mount binding, sandbox or crash recovery.
///
/// # Safety
/// The caller must satisfy `run_gated_worker`, use a trusted stable tool and
/// arguments, protect its paths, and prevent cgroup migration. The tool may
/// fork; direct-child exit alone does not establish tree quiescence.
pub unsafe fn run_trusted_copy_worker(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    // SAFETY: the caller supplies the same dedicated worker ownership contract.
    unsafe {
        run_gated_worker_inner(
            helper,
            "trusted-copy",
            executable,
            args,
            timeout,
            false,
            None,
        )
    }
}

/// Execute a gated copy while retaining the two supplied directory descriptors.
///
/// # Safety
/// The caller must meet `run_trusted_copy_worker` requirements and keep both
/// descriptors uniquely owned, open and stable until the helper has spawned.
pub unsafe fn run_trusted_copy_worker_with_directories(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    directories: [std::os::fd::RawFd; 2],
) -> Result<std::process::ExitStatus, WorkerFailure> {
    // SAFETY: the caller accepts the same lifecycle and descriptor contract.
    unsafe {
        run_gated_worker_inner(
            helper,
            "trusted-copy",
            executable,
            args,
            timeout,
            false,
            Some(directories),
        )
    }
}

/// Run a gated restricted helper with mandatory capability reduction.
///
/// # Safety
/// The caller must satisfy all requirements of `run_gated_worker`.
pub unsafe fn run_restricted_gated_worker(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    // SAFETY: this caller owns the worker and helper wait state.
    unsafe {
        run_gated_worker_inner(
            helper,
            "offline-restricted",
            executable,
            args,
            timeout,
            true,
            None,
        )
    }
}

/// Internal worker which remains blocked until its ancestor approves setup.
/// It validates and enters the retained manager mount before creating a helper.
///
/// # Safety
/// The caller must exclusively own the supplied descriptors and worker waits,
/// authenticate their manager binding, and retain independent recovery.
pub unsafe fn run_manager_gated_worker(
    helper: &std::path::Path,
    executable: &std::path::Path,
    timeout: Duration,
    namespace: std::os::fd::OwnedFd,
    root: std::os::fd::OwnedFd,
    target: &std::path::Path,
) -> io::Result<()> {
    unsafe {
        run_manager_gated_worker_with_args(
            helper,
            executable,
            &[],
            timeout,
            namespace,
            root,
            target,
        )
    }
}

/// Prepare the restricted helper with the exact supplied payload arguments.
/// The caller still retains the execution gate; this cannot authorize a run.
///
/// # Safety
/// All obligations of `run_manager_gated_worker` apply.
pub unsafe fn run_manager_gated_worker_with_args(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    namespace: std::os::fd::OwnedFd,
    root: std::os::fd::OwnedFd,
    target: &std::path::Path,
) -> io::Result<()> {
    unsafe {
        run_manager_gated_worker_inner(
            helper, executable, args, timeout, namespace, root, target, false, None,
        )
    }
}

/// Fixture-only variant that stops after setup authorization and before any
/// namespace check. It cannot acknowledge mount verification.
///
/// # Safety
/// All obligations of `run_manager_gated_worker` apply. The caller must
/// retain independent authority to kill and reap the stopped worker.
#[doc(hidden)]
pub unsafe fn run_manager_gated_worker_stopped_fixture(
    helper: &std::path::Path,
    executable: &std::path::Path,
    timeout: Duration,
    namespace: std::os::fd::OwnedFd,
    root: std::os::fd::OwnedFd,
    target: &std::path::Path,
) -> io::Result<()> {
    unsafe {
        run_manager_gated_worker_inner(
            helper,
            executable,
            &[],
            timeout,
            namespace,
            root,
            target,
            true,
            None,
        )
    }
}

/// Prepare the experimental nested layout with an explicitly selected bwrap.
/// The caller authenticates and protects the executable and all dependencies.
///
/// # Safety
/// All obligations of `run_manager_gated_worker` apply.
#[allow(clippy::too_many_arguments)]
pub unsafe fn run_manager_nested_gated_worker_with_args(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    namespace: std::os::fd::OwnedFd,
    root: std::os::fd::OwnedFd,
    target: &std::path::Path,
    bwrap: &std::path::Path,
) -> io::Result<()> {
    unsafe {
        run_manager_gated_worker_inner(
            helper,
            executable,
            args,
            timeout,
            namespace,
            root,
            target,
            false,
            Some(bwrap),
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn run_manager_gated_worker_inner(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    namespace: std::os::fd::OwnedFd,
    root: std::os::fd::OwnedFd,
    target: &std::path::Path,
    stop_fixture: bool,
    bwrap: Option<&std::path::Path>,
) -> io::Result<()> {
    use std::io::Write;
    if !helper.is_absolute()
        || !executable.is_absolute()
        || !target.is_absolute()
        || timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid manager worker input",
        ));
    }
    let (gate, mut control, transfer) = unsafe {
        receive_worker_setup_inner(timeout, |control| {
            control.write_all(b"R")?;
            Ok(())
        })
    }?;
    if stop_fixture {
        control.write_all(b"P")?;
        if unsafe { libc::raise(libc::SIGSTOP) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Err(io::Error::other("stopped fixture cannot verify mount"));
    }
    let kind = unsafe { libc::ioctl(namespace.as_raw_fd(), 0xb703 as libc::c_ulong) };
    if kind != libc::CLONE_NEWNS {
        control.write_all(b"N")?;
        return Err(io::Error::other("invalid manager mount namespace"));
    }
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let observed = std::fs::File::open(target)?;
    if !crate::overlay_mount::same_live_directory(&root, &observed)? {
        control.write_all(b"M")?;
        return Err(io::Error::other("manager root mismatch"));
    }
    control.write_all(b"V")?;
    // Namespace verification alone is never permission to execute a payload.
    let mut command = [0];
    control.read_exact(&mut command)?;
    if command == *b"B" {
        drop((namespace, root, observed));
        return unsafe {
            run_manager_nested_helper(
                helper,
                executable,
                args,
                timeout,
                target,
                bwrap.ok_or_else(|| io::Error::other("nested executable not configured"))?,
                gate,
                control,
                transfer,
            )
        };
    }
    if command != *b"H" || bwrap.is_some() {
        return Err(io::Error::other("unexpected worker command"));
    }
    drop((namespace, root, observed));
    let gate_fd = gate.as_raw_fd();
    control.set_write_timeout(Some(timeout))?;
    transfer.set_read_timeout(Some(timeout))?;
    transfer.set_write_timeout(Some(timeout))?;
    let child = match unsafe {
        crate::supervisor::spawn_restricted_helper_with_gate(
            helper, executable, args, gate, timeout,
        )
    } {
        Ok(child) => child,
        Err(crate::supervisor::HelperSpawnError::BeforeSpawn(_)) => {
            return Err(io::Error::other(
                "gated helper spawn failed; ancestor must recover",
            ));
        }
        Err(crate::supervisor::HelperSpawnError::AfterSpawn(failure)) => {
            let _ = control.write_all(&failure.child.id().to_be_bytes());
            if let Ok(identity) =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&failure.child) }
            {
                let _ = crate::supervisor_transfer::send_descriptor(&transfer, identity.as_fd());
            }
            std::hint::black_box(&failure.child);
            return Err(io::Error::other(
                "gated helper startup failed after spawn; ancestor must recover",
            ));
        }
    };
    // This trusted worker exits on every error; the ancestor retains the
    // protected cgroup and must fence/reap descendants independently.
    unsafe { continue_gated_worker(child, &mut control, &transfer, gate_fd, timeout) }
        .map(|_| ())
        .map_err(|_| io::Error::other("gated helper observation unresolved; ancestor must recover"))
}

/// Prepare the existing offline bubblewrap layout in the manager mount. The
/// helper gate stays closed; this does not authenticate custody or authorize
/// execution. The ancestor retains the cgroup and must fence on every error.
#[allow(clippy::too_many_arguments)]
unsafe fn run_manager_nested_helper(
    helper: &std::path::Path,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    target: &std::path::Path,
    bwrap: &std::path::Path,
    gate: std::fs::File,
    mut control: std::os::unix::net::UnixStream,
    transfer: std::os::unix::net::UnixDatagram,
) -> io::Result<()> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    let started = Instant::now();
    validate_nested_layout(bwrap, std::path::Path::new("/"))?;
    transfer.set_read_timeout(Some(timeout))?;
    transfer.set_write_timeout(Some(timeout))?;
    control.set_write_timeout(Some(timeout))?;
    let mut pipe = [0; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut reader, writer) = unsafe {
        (
            std::fs::File::from_raw_fd(pipe[0]),
            std::fs::File::from_raw_fd(pipe[1]),
        )
    };
    let gate_fd = gate.as_raw_fd();
    let transfer_fd = transfer.as_raw_fd();
    let status_fd = writer.as_raw_fd();
    let mut command = std::process::Command::new(bwrap);
    command
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--bind",
        ])
        .arg(target)
        .arg("/work")
        .args(["--chdir", "/work", "--ro-bind"])
        .arg(helper)
        .arg("/backwrap-helper")
        .args([
            "--",
            "/backwrap-helper",
            "--drop-capabilities",
            "--identity-fd",
            &transfer_fd.to_string(),
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-restricted",
            &status_fd.to_string(),
        ])
        .arg(executable)
        .args(args);
    unsafe {
        command.pre_exec(move || {
            for fd in [gate_fd, transfer_fd, status_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut wrapper = command.spawn()?;
    drop((gate, transfer, writer));
    control.set_write_timeout(Some(nested_setup_remaining(started, timeout)?))?;
    control.write_all(&gate_fd.to_be_bytes())?;
    let mut ready = [0u8; 6];
    read_nested_status(
        &mut reader,
        &mut ready,
        nested_setup_remaining(started, timeout)?,
    )?;
    if &ready != b"READY\n" {
        return Err(io::Error::other("nested helper did not become ready"));
    }
    control.set_write_timeout(Some(nested_setup_remaining(started, timeout)?))?;
    control.write_all(&ready)?;
    let status = wrapper.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("nested wrapper exited unsuccessfully"))
    }
}

fn nested_setup_remaining(started: Instant, timeout: Duration) -> io::Result<Duration> {
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "nested helper setup timed out",
        ));
    }
    Ok(remaining)
}

fn read_nested_status(
    reader: &mut std::fs::File,
    output: &mut [u8],
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    let mut offset = 0;
    while offset < output.len() {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "nested helper readiness timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 50) as i32) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if poll.revents & libc::POLLIN != 0 {
            match reader.read(&mut output[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "nested helper readiness closed",
                    ));
                }
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        } else if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "nested helper readiness closed",
            ));
        }
    }
    Ok(())
}

fn validate_nested_layout(bwrap: &std::path::Path, root: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !bwrap.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bubblewrap path must be absolute",
        ));
    }
    let executable = std::fs::metadata(bwrap).map_err(|error| {
        io::Error::new(error.kind(), "configured bubblewrap executable unavailable")
    })?;
    if !executable.is_file() || executable.permissions().mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configured bubblewrap must be an executable file",
        ));
    }
    for name in ["usr", "lib", "lib64"] {
        if !root.join(name).is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("nested launch requires /{name}; this host layout is not supported"),
            ));
        }
    }
    Ok(())
}

unsafe fn run_gated_worker_inner(
    helper: &std::path::Path,
    policy: &str,
    executable: &std::path::Path,
    args: &[std::ffi::OsString],
    timeout: Duration,
    reduce_capabilities: bool,
    directories: Option<[std::os::fd::RawFd; 2]>,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    // SAFETY: the caller guarantees launcher-provided unique descriptors.
    let (reader, mut channel, transfer) =
        unsafe { receive_worker_setup(timeout) }.map_err(WorkerFailure::BeforeOrReaped)?;
    let gate_fd = reader.as_raw_fd();
    channel
        .set_write_timeout(Some(timeout))
        .map_err(WorkerFailure::BeforeOrReaped)?;
    transfer
        .set_read_timeout(Some(timeout))
        .map_err(WorkerFailure::BeforeOrReaped)?;
    transfer
        .set_write_timeout(Some(timeout))
        .map_err(WorkerFailure::BeforeOrReaped)?;
    // SAFETY: the caller owns the worker and helper wait state.
    let child = match if reduce_capabilities {
        // SAFETY: the caller owns the worker and helper wait state.
        unsafe {
            crate::supervisor::spawn_restricted_helper_with_gate(
                helper, executable, args, reader, timeout,
            )
        }
    } else if let Some(directories) = directories {
        // SAFETY: the caller retains both descriptors and helper lifecycle authority.
        unsafe {
            crate::supervisor::spawn_copy_helper_with_directories(
                helper,
                executable,
                args,
                reader,
                timeout,
                directories,
            )
        }
    } else {
        // SAFETY: the caller owns the worker and helper wait state.
        unsafe {
            crate::supervisor::spawn_helper_with_gate(
                helper, policy, executable, args, reader, timeout,
            )
        }
    } {
        Ok(child) => child,
        Err(crate::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
            return Err(WorkerFailure::BeforeOrReaped(error));
        }
        Err(crate::supervisor::HelperSpawnError::AfterSpawn(failure)) => {
            return Err(WorkerFailure::Untraced {
                error: failure.error,
                child: failure.child,
            });
        }
    };
    // SAFETY: this dedicated worker exclusively owns the helper child.
    unsafe { continue_gated_worker(child, &mut channel, &transfer, gate_fd, timeout) }
}

unsafe fn continue_gated_worker(
    child: Child,
    channel: &mut std::os::unix::net::UnixStream,
    transfer: &std::os::unix::net::UnixDatagram,
    gate_fd: i32,
    timeout: Duration,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    use std::io::Write;
    // SAFETY: the caller exclusively owns this live unreaped child.
    let identity = match unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) } {
        Ok(identity) => identity,
        Err(error) => return Err(WorkerFailure::Untraced { error, child }),
    };
    if let Err(error) = channel
        .write_all(&child.id().to_be_bytes())
        .and_then(|_| crate::supervisor_transfer::send_and_wait(transfer, identity.as_fd()))
    {
        return Err(WorkerFailure::Untraced { error, child });
    }
    // SAFETY: the caller owns the child and tracing state on this thread.
    let helper_pid = child.id();
    let observer =
        unsafe { crate::exec_observation::ArmedExec::attach_at_gate(child, gate_fd, timeout) }
            .map_err(WorkerFailure::observation)?;
    if let Err(error) = crate::supervisor_gate::send_ready(channel, helper_pid, gate_fd) {
        return match observer.abort() {
            Some(child) => Err(WorkerFailure::Traced { error, child }),
            None => Err(WorkerFailure::BeforeOrReaped(error)),
        };
    }
    let event = observer
        .wait_for_exec(timeout)
        .map_err(WorkerFailure::observation)?;
    let (evidence, child) = event.resume().map_err(WorkerFailure::observation)?;
    match evidence {
        crate::exec_observation::StartEvidence::KernelExecTransition => {
            if let Err(error) = channel.write_all(b"BWE1") {
                return Err(WorkerFailure::Untraced { error, child });
            }
        }
    }
    let status = wait_owned_child(child, Child::wait)?;
    // Send the native wait status only after wait has completed. The watchdog
    // still requires a successful worker exit and successful cleanup.
    use std::os::unix::process::ExitStatusExt;
    channel
        .write_all(b"X")
        .map_err(WorkerFailure::BeforeOrReaped)?;
    channel
        .write_all(&status.into_raw().to_be_bytes())
        .map_err(WorkerFailure::BeforeOrReaped)?;
    Ok(status)
}

fn wait_owned_child(
    mut child: Child,
    wait: impl FnOnce(&mut Child) -> io::Result<std::process::ExitStatus>,
) -> Result<std::process::ExitStatus, WorkerFailure> {
    match wait(&mut child) {
        Ok(status) => Ok(status),
        Err(error) => Err(WorkerFailure::Untraced { error, child }),
    }
}

/// A completed payload and successful cleanup, reported independently of the
/// payload exit code. Nonzero or signal exits are not successful executions.
#[derive(Debug)]
pub struct WatchdogOutcome {
    pub payload_status: std::process::ExitStatus,
    pub worker_status: std::process::ExitStatus,
}

impl WatchdogOutcome {
    pub fn success(&self) -> bool {
        self.payload_status.success() && self.worker_status.success()
    }
}

/// Send a terminal watchdog result to the independently retained outer owner.
pub fn send_watchdog_outcome(
    channel: &mut std::os::unix::net::UnixStream,
    outcome: &WatchdogOutcome,
) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    channel.write_all(b"BW1")?;
    channel.write_all(&outcome.payload_status.into_raw().to_be_bytes())?;
    channel.write_all(&outcome.worker_status.into_raw().to_be_bytes())
}

/// Read the terminal result only after the watchdog has exited and outer
/// cleanup has succeeded. Missing or malformed results are failures. One
/// deadline covers the complete frame and EOF, not each individual read.
pub fn receive_watchdog_outcome(
    channel: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<WatchdogOutcome> {
    use std::os::unix::process::ExitStatusExt;
    let started = Instant::now();
    let mut bytes = [0; 11];
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "watchdog result timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining))?;
        match channel.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete watchdog result",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if &bytes[..3] != b"BW1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid watchdog result marker",
        ));
    }
    let payload = i32::from_be_bytes(bytes[3..7].try_into().unwrap());
    let worker = i32::from_be_bytes(bytes[7..11].try_into().unwrap());
    if (!libc::WIFEXITED(payload) && !libc::WIFSIGNALED(payload))
        || (!libc::WIFEXITED(worker) && !libc::WIFSIGNALED(worker))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "nonterminal watchdog result",
        ));
    }
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "watchdog result EOF timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining))?;
        let mut extra = [0];
        match channel.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra watchdog result bytes",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(WatchdogOutcome {
        payload_status: std::process::ExitStatus::from_raw(payload),
        worker_status: std::process::ExitStatus::from_raw(worker),
    })
}

fn validate_watchdog_channel(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    let mut kind: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&kind) as libc::socklen_t;
    // SAFETY: fd is borrowed and the option buffer is valid and writable.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of_val(&kind) || kind != libc::SOCK_STREAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watchdog channel must be a stream socket",
        ));
    }
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: address and length are valid output buffers.
    if unsafe { libc::getpeername(fd.as_raw_fd(), address.as_mut_ptr().cast(), &mut length) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getpeername initialized the address and reported its length.
    if length < std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t
        || unsafe { address.assume_init().ss_family as i32 } != libc::AF_UNIX
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watchdog channel must be a connected Unix stream",
        ));
    }
    Ok(())
}

/// Take the result channel passed by `spawn_with_result`.
///
/// # Safety
/// The descriptor must be uniquely owned and supplied by the trusted launcher.
pub unsafe fn take_watchdog_result_channel() -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::FromRawFd;
    let fd = std::env::var("BACKWRAP_WATCHDOG_RESULT_FD")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing watchdog result descriptor",
            )
        })?;
    // SAFETY: caller guarantees unique ownership of the inherited socket.
    let channel = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    validate_watchdog_channel(channel.as_fd())?;
    // SAFETY: fd is an open descriptor owned by channel.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(channel)
}

/// Take the private exec-observation channel inherited by a trusted watchdog.
///
/// # Safety
/// The descriptor must be uniquely owned and supplied by the trusted launcher.
pub unsafe fn take_watchdog_exec_channel() -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::FromRawFd;
    let fd = std::env::var("BACKWRAP_WATCHDOG_EXEC_FD")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing watchdog exec descriptor",
            )
        })?;
    // SAFETY: caller guarantees unique ownership of the inherited socket.
    let channel = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    validate_watchdog_channel(channel.as_fd())?;
    // SAFETY: fd is an open descriptor owned by channel.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(channel)
}

/// Take the separate private owner-lifetime channel. It carries no messages;
/// EOF or unexpected input indicates that the trusted owner is unavailable.
///
/// # Safety
/// The descriptor must be unique and supplied by the trusted launcher. The
/// owner endpoint must not be duplicated or leaked to other processes.
pub unsafe fn take_watchdog_lifetime_channel() -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::FromRawFd;
    let fd = std::env::var("BACKWRAP_WATCHDOG_LIFETIME_FD")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing watchdog lifetime descriptor",
            )
        })?;
    // SAFETY: the caller guarantees a uniquely owned inherited descriptor.
    let channel = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    validate_watchdog_channel(channel.as_fd())?;
    // SAFETY: fd is owned by channel and remains open.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(channel)
}

/// Send a versioned exec observation bound to a caller-supplied launch nonce.
/// This is only evidence that the trusted worker reported a kernel transition;
/// it does not prove executable identity, initialization or successful work.
pub fn send_exec_observed(
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
    timeout: Duration,
) -> io::Result<()> {
    use std::io::Write;
    if nonce == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    channel.set_write_timeout(Some(timeout))?;
    let mut frame = [0; 20];
    frame[..4].copy_from_slice(b"BWO1");
    frame[4..].copy_from_slice(&nonce);
    channel.write_all(&frame)
}

/// Receive one launch-bound observation using a single deadline. The caller
/// owns the channel and must reject duplicates and enforce protocol ordering.
pub fn receive_exec_observed(
    channel: &mut std::os::unix::net::UnixStream,
    expected: [u8; 16],
    timeout: Duration,
) -> io::Result<()> {
    if expected == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    let start = Instant::now();
    let mut frame = [0; 20];
    let mut offset = 0;
    while offset < frame.len() {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "exec observation timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining))?;
        match channel.read(&mut frame[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete exec observation",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if &frame[..4] != b"BWO1" || frame[4..] != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "exec observation does not match launch",
        ));
    }
    Ok(())
}

fn write_launch_frame(
    channel: &mut std::os::unix::net::UnixStream,
    prefix: &[u8; 4],
    nonce: [u8; 16],
    started: Instant,
    timeout: Duration,
) -> io::Result<()> {
    write_launch_frame_with_check(channel, prefix, nonce, started, timeout, &mut || Ok(()))
}

fn write_launch_frame_with_check(
    channel: &mut std::os::unix::net::UnixStream,
    prefix: &[u8; 4],
    nonce: [u8; 16],
    started: Instant,
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    use std::io::Write;
    if nonce == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    let mut frame = [0; 20];
    frame[..4].copy_from_slice(prefix);
    frame[4..].copy_from_slice(&nonce);
    let mut offset = 0;
    while offset < frame.len() {
        check()?;
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launch exchange timed out",
            ));
        }
        channel.set_write_timeout(Some(remaining.min(Duration::from_millis(50))))?;
        match channel.write(&frame[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "incomplete launch frame",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_launch_frame(
    channel: &mut std::os::unix::net::UnixStream,
    prefix: &[u8; 4],
    nonce: [u8; 16],
    started: Instant,
    timeout: Duration,
) -> io::Result<()> {
    read_launch_frame_with_check(channel, prefix, nonce, started, timeout, &mut || Ok(()))
}

fn read_launch_frame_with_check(
    channel: &mut std::os::unix::net::UnixStream,
    prefix: &[u8; 4],
    nonce: [u8; 16],
    started: Instant,
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if nonce == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    let mut frame = [0; 20];
    let mut offset = 0;
    while offset < frame.len() {
        check()?;
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launch exchange timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining.min(Duration::from_millis(50))))?;
        match channel.read(&mut frame[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete launch frame",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    if &frame[..4] != prefix || frame[4..] != nonce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "launch frame does not match expected phase and nonce",
        ));
    }
    Ok(())
}

fn reject_buffered_launch_data(
    channel: &std::os::unix::net::UnixStream,
    started: Instant,
    timeout: Duration,
) -> io::Result<()> {
    let mut extra = [0_u8];
    loop {
        if timeout.saturating_sub(started.elapsed()).is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launch exchange timed out",
            ));
        }
        // SAFETY: the live socket and one-byte buffer remain valid for this
        // nonblocking, non-consuming inspection; descriptor flags are unchanged.
        let count = unsafe {
            libc::recv(
                channel.as_raw_fd(),
                extra.as_mut_ptr().cast(),
                extra.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if count > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate or trailing launch event",
            ));
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "launch event channel closed before acknowledgement",
            ));
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::WouldBlock => return Ok(()),
            io::ErrorKind::Interrupted => continue,
            _ => return Err(error),
        }
    }
}

fn expect_launch_eof(
    channel: &mut std::os::unix::net::UnixStream,
    started: Instant,
    timeout: Duration,
    extra_message: &'static str,
) -> io::Result<()> {
    expect_launch_eof_with_check(channel, started, timeout, extra_message, &mut || Ok(()))
}

fn expect_launch_eof_with_check(
    channel: &mut std::os::unix::net::UnixStream,
    started: Instant,
    timeout: Duration,
    extra_message: &'static str,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let mut extra = [0];
    loop {
        check()?;
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "launch exchange timed out",
            ));
        }
        channel.set_read_timeout(Some(remaining.min(Duration::from_millis(50))))?;
        match channel.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, extra_message)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Send the exec event and await a matching acknowledgement under one deadline.
/// A lost or invalid acknowledgement is ambiguous, not evidence that the peer
/// did not publish. The private channel and fresh nonce are caller obligations.
pub fn send_exec_observed_and_wait_ack(
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
    timeout: Duration,
) -> io::Result<()> {
    send_exec_observed_and_wait_ack_with_check(channel, nonce, timeout, &mut || Ok(()))
}

/// Send the exec event while observing a separate owner-lifetime source.
/// A disconnect remains ambiguous and requires independent recovery.
pub fn send_exec_observed_and_wait_ack_with_owner(
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
    timeout: Duration,
    owner: &std::os::unix::net::UnixStream,
) -> io::Result<()> {
    send_exec_observed_and_wait_ack_with_check(channel, nonce, timeout, &mut || {
        ensure_nested_owner_live(owner)
    })
}

fn send_exec_observed_and_wait_ack_with_check(
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let started = Instant::now();
    check()?;
    write_launch_frame_with_check(channel, b"BWO1", nonce, started, timeout, check)?;
    read_launch_frame_with_check(channel, b"BWA1", nonce, started, timeout, check)?;
    channel.shutdown(std::net::Shutdown::Write)?;
    expect_launch_eof_with_check(
        channel,
        started,
        timeout,
        "duplicate or trailing acknowledgement",
        check,
    )
}

/// Receive one launch-bound event, run the caller publication step, then
/// acknowledge it. The caller must enforce ordering and establish that the
/// publication step is durably complete when required. After acknowledging,
/// the receiver requires end-of-stream and rejects duplicate or trailing data.
/// A publication, acknowledgement, or trailing-data error can be ambiguous.
pub fn receive_exec_observed_and_ack(
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
    timeout: Duration,
    publish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::net::UnixStream;
    let started = Instant::now();
    read_launch_frame(channel, b"BWO1", nonce, started, timeout)?;
    reject_buffered_launch_data(channel, started, timeout)?;
    publish()?;
    write_launch_frame(channel, b"BWA1", nonce, started, timeout)?;
    UnixStream::shutdown(channel, std::net::Shutdown::Write)?;
    expect_launch_eof(
        channel,
        started,
        timeout,
        "duplicate or trailing launch event",
    )
}

/// Run a trusted worker under a dedicated ancestor subreaper. This operation
/// always attempts cgroup termination and child reaping, including after a
/// successful payload. The caller must retain an outer watchdog that can
/// clean the cgroup if this process dies.
///
/// # Safety
/// The caller must be a dedicated process satisfying `Subreaper::enable`, own
/// the protected cgroup and all children exclusively, and provide a trusted
/// worker which uses the protocol above without leaking its private channels.
/// Procfs must be trustworthy and reflect the relevant PID namespace; helper
/// and worker PIDs must remain unreaped and unreused through observation.
/// The helper descriptor table must remain stable and unshared throughout the
/// point-in-time gate check and until release.
pub unsafe fn run_watchdog(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    timeout: Duration,
) -> io::Result<WatchdogOutcome> {
    // SAFETY: this wrapper retains the same process ownership contract.
    unsafe { run_watchdog_with_event(cgroup, spec, timeout, || Ok(())) }
}

/// Run the watchdog and report one verified worker exec-observed frame before
/// accepting its terminal result. The callback runs synchronously and must be
/// bounded by the caller; an error triggers transaction cleanup.
///
/// # Safety
/// The caller must meet all requirements of `run_watchdog`.
pub unsafe fn run_watchdog_with_event(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    timeout: Duration,
    on_exec: impl FnMut() -> io::Result<()>,
) -> io::Result<WatchdogOutcome> {
    // SAFETY: the caller supplies the dedicated process and wait ownership.
    let reaper = unsafe { Subreaper::enable() }?;
    // SAFETY: the caller supplies a trusted worker and exclusive cgroup.
    let mut worker = match unsafe { spawn_gated_worker(cgroup, spec) } {
        Ok(worker) => worker,
        Err(WorkerLaunchError::BeforeSpawn(error)) => return Err(error),
        Err(WorkerLaunchError::AfterSpawn { error, mut worker }) => {
            drop(worker.gate);
            // SAFETY: the caller owns this live unreaped direct child.
            let identity = match worker.identity.take() {
                Some(identity) => identity,
                // SAFETY: the caller owns this live unreaped direct child.
                None => match unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker.child) }
                {
                    Ok(identity) => identity,
                    Err(open_error) => {
                        // The unreaped direct child PID cannot be reused under the
                        // caller ownership contract. This path is needed when
                        // pidfds are unavailable before cgroup placement.
                        return Err(recover_failed_spawn(
                            open_error,
                            || {
                                // SAFETY: this direct child remains unreaped and exclusively owned.
                                if unsafe {
                                    libc::kill(worker.child.id() as libc::pid_t, libc::SIGKILL)
                                } < 0
                                {
                                    return Err(io::Error::last_os_error());
                                }
                                Ok(())
                            },
                            || reaper.terminate_and_reap(cgroup, timeout),
                        ));
                    }
                },
            };
            return Err(recover_failed_spawn(
                error,
                || identity.kill(),
                || reaper.terminate_and_reap(cgroup, timeout),
            ));
        }
    };
    let prepared = worker
        .channel
        .set_write_timeout(Some(timeout))
        .and_then(|_| authorize_worker_setup(&mut worker))
        // SAFETY: the caller guarantees private channels and child ownership.
        .and_then(|_| unsafe { receive_helper_identity(cgroup, &mut worker, timeout) });
    let (identity, helper_pid) = match prepared {
        Ok(identity) => identity,
        Err(error) => {
            drop(worker.gate);
            let cleanup = reaper.terminate_and_reap(cgroup, timeout);
            return cleanup.and(Err(error));
        }
    };
    let mut gate = crate::supervisor_gate::Gate::new(worker.gate.expect("gate retained"));
    let gate_identity = match gate.writer().expect("new gate owns its writer").metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            drop(gate);
            let cleanup = reaper.terminate_and_reap(cgroup, timeout);
            return cleanup.and(Err(error));
        }
    };
    // SAFETY: placement, transfer, dedicated ownership and worker protocol are
    // established above; the release request confirms observer attachment.
    let release = crate::supervisor_gate::decide_release_with(
        &mut gate,
        &worker.channel,
        crate::supervisor_gate::ReleasePrerequisites {
            identity_retained: true,
            placement_verified: true,
            observer_attached: true,
        },
        helper_pid,
        timeout,
        |gate_fd| {
            // SAFETY: the trusted worker retains its unreaped helper, and the
            // watchdog retains the unreaped worker throughout this decision.
            unsafe {
                verify_worker_tracer(helper_pid, worker.child.id())?;
                verify_helper_gate(helper_pid, gate_fd, &gate_identity)
            }
        },
    );
    let result = if let Err(error) = release {
        let cleanup = reaper.terminate_and_reap(cgroup, timeout);
        cleanup.and(Err(error))
    } else {
        // SAFETY: this dedicated watchdog exclusively owns the worker.
        unsafe {
            reaper.monitor_result_with_event(
                cgroup,
                &mut worker.child,
                &mut worker.channel,
                timeout,
                on_exec,
            )
        }
    };
    drop(identity);
    result
}

/// Observe a trusted nested helper from the dedicated watchdog thread and
/// report its exec before accepting the namespace launcher status. The
/// launcher passes its gate descriptor number and relays the helper readiness
/// frame over its private control socket. The helper transfers its own pidfd.
///
/// The returned payload status is the trusted wrapper status, not an
/// independently observed wait status of the nested helper. Every error
/// requires independent transaction recovery; a released gate, lost event or
/// interrupted transfer can have ambiguous effects. This is not a complete
/// isolation runtime or proof of recovery after either owner dies.
///
/// # Safety
/// The caller must satisfy `run_watchdog` requirements, use a trusted
/// single-threaded launcher and helper, protect the channels, cgroup and
/// process identities, prevent helper reaping and migration before detach,
/// and retain independent transaction and process recovery on every outcome.
/// The lifetime stream must be an authenticated, exclusively owned connection
/// to that transaction owner and must remain open throughout the launch. Its
/// liveness checks can race death or disconnect; they are not crash recovery.
pub unsafe fn run_nested_watchdog_with_event(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    timeout: Duration,
    lifetime: &std::os::unix::net::UnixStream,
    mut on_exec: impl FnMut() -> io::Result<()>,
) -> io::Result<WatchdogOutcome> {
    // SAFETY: the caller provides a dedicated reaper and protected cgroup.
    let reaper = unsafe { Subreaper::enable() }?;
    ensure_nested_owner_live(lifetime)?;
    // SAFETY: the caller retains this recovery handle independently.
    let mut guard = CgroupAbortGuard::new(cgroup);
    // SAFETY: the trusted worker cannot fork before the setup authorization.
    let mut worker = match unsafe { spawn_gated_worker(cgroup, spec) } {
        Ok(worker) => worker,
        Err(WorkerLaunchError::BeforeSpawn(error)) => return Err(error),
        Err(WorkerLaunchError::AfterSpawn { error, worker }) => {
            drop(worker.gate);
            // SAFETY: the caller owns this live direct child and its wait state.
            let identity = match worker.identity {
                Some(identity) => identity,
                None => match unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker.child) }
                {
                    Ok(identity) => identity,
                    Err(open_error) => {
                        return Err(recover_failed_spawn(
                            open_error,
                            || {
                                // SAFETY: this direct child remains unreaped and exclusively owned.
                                if unsafe {
                                    libc::kill(worker.child.id() as libc::pid_t, libc::SIGKILL)
                                } < 0
                                {
                                    return Err(io::Error::last_os_error());
                                }
                                Ok(())
                            },
                            || reaper.terminate_and_reap(cgroup, timeout),
                        ));
                    }
                },
            };
            return Err(recover_failed_spawn(
                error,
                || identity.kill(),
                || reaper.terminate_and_reap(cgroup, timeout),
            ));
        }
    };
    let mut gate = crate::supervisor_gate::Gate::new(worker.gate.expect("gate retained"));
    let mut phase = "setup";
    let mut observer = None;
    let operation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<()> {
        nested_setup_write(&mut worker.channel, lifetime, timeout, b"S")?;
        let mut descriptor = [0; 4];
        nested_setup_read(&mut worker.channel, lifetime, timeout, &mut descriptor)?;
        let gate_fd = i32::from_be_bytes(descriptor);
        if gate_fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid nested gate descriptor",
            ));
        }
        // SAFETY: the caller supplies the trusted private helper sender.
        phase = "helper identity transfer";
        wait_nested_transfer(&worker.transfer, lifetime, timeout)?;
        worker.transfer.set_read_timeout(Some(timeout))?;
        worker.transfer.set_write_timeout(Some(timeout))?;
        let identity =
            unsafe { crate::supervisor_transfer::receive_helper_pidfd_and_ack(&worker.transfer) }?;
        if identity.outer_pid() == worker.child.id() {
            return Err(io::Error::other("nested helper identity names the wrapper"));
        }
        phase = "helper readiness";
        read_nested_ready_with_check(&mut worker.channel, timeout, &mut || {
            ensure_nested_owner_live(lifetime)
        })?;
        let helper_pid = identity.outer_pid();
        // SAFETY: the caller retains exclusive same-thread tracing ownership.
        observer = Some(unsafe { crate::exec_observation::NestedTracee::new(identity) });
        let tracee = observer.as_mut().expect("nested observer retained");
        // SAFETY: the dedicated watchdog owns this gate and its recovery path.
        phase = "gate observation and release";
        unsafe {
            release_nested_gate_with_owner(
                cgroup, tracee, helper_pid, gate_fd, &mut gate, lifetime, timeout,
            )
        }?;
        phase = "exec observation";
        tracee.wait_for_exec_with_check(timeout, &mut || ensure_nested_owner_live(lifetime))?;
        // Like the direct-worker protocol, publication follows detach;
        // the payload may already have side effects before acknowledgement.
        phase = "trace detach";
        tracee.detach_after_exec()?;
        observer = None;
        phase = "exec publication";
        on_exec()?;
        phase = "wrapper completion";
        wait_nested_worker(&worker.child, lifetime, timeout)
    }));
    drop(gate);
    let trace_recovery = if !matches!(&operation, Ok(Ok(_))) {
        if let Some(tracee) = observer.as_mut() {
            // Unattached or already-detached states reject this; cgroup cleanup still runs.
            tracee.terminate_and_wait(timeout).err()
        } else {
            None
        }
    } else {
        None
    };
    let cleanup_started = Instant::now();
    let cleanup = cgroup.terminate_and_wait(timeout).and_then(|_| {
        // SAFETY: WNOWAIT preserves this direct child until cleanup.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker.child) }?;
        let observed = identity.wait(
            &mut worker.child,
            timeout.saturating_sub(cleanup_started.elapsed()),
        )?;
        reaper.reap_all(timeout.saturating_sub(cleanup_started.elapsed()))?;
        Ok(observed)
    });
    drop(observer);
    if cleanup.is_ok() {
        guard.disarm();
    }
    let operation = match operation {
        Ok(operation) => operation,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let status = match (operation, cleanup) {
        (Ok(()), Ok(status)) => status,
        (Err(error), Ok(_)) => {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "nested watchdog {phase}: {error}; trace recovery: {trace_recovery:?}; retain independent recovery"
                ),
            ));
        }
        (Ok(()), Err(error)) => return Err(error),
        (Err(error), Err(cleanup)) => {
            return Err(io::Error::other(format!(
                "nested watchdog failed: {error}; trace recovery: {trace_recovery:?}; cleanup failed: {cleanup}; retain independent recovery"
            )));
        }
    };
    Ok(WatchdogOutcome {
        payload_status: status,
        worker_status: status,
    })
}

fn wait_nested_ready_fd(
    fd: std::os::fd::BorrowedFd<'_>,
    events: i16,
    owner: &std::os::unix::net::UnixStream,
    started: Instant,
    timeout: Duration,
) -> io::Result<()> {
    loop {
        ensure_nested_owner_live(owner)?;
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "nested setup timed out",
            ));
        }
        let mut descriptors = [
            libc::pollfd {
                fd: fd.as_raw_fd(),
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: owner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: both descriptors and poll entries remain live for this call.
        let result = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                2,
                left.as_millis().clamp(1, 50) as i32,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if descriptors[1].revents != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transaction owner disconnected or sent unexpected data",
            ));
        }
        if descriptors[0].revents & events != 0 {
            return Ok(());
        }
        if descriptors[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "nested setup channel closed",
            ));
        }
    }
}

fn nested_setup_write(
    channel: &mut std::os::unix::net::UnixStream,
    owner: &std::os::unix::net::UnixStream,
    timeout: Duration,
    bytes: &[u8],
) -> io::Result<()> {
    use std::io::Write;
    let started = Instant::now();
    let mut offset = 0;
    while offset < bytes.len() {
        wait_nested_ready_fd(channel.as_fd(), libc::POLLOUT, owner, started, timeout)?;
        channel.set_write_timeout(Some(
            timeout
                .saturating_sub(started.elapsed())
                .min(Duration::from_millis(50))
                .max(Duration::from_nanos(1)),
        ))?;
        match channel.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "nested setup write closed",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn nested_setup_read(
    channel: &mut std::os::unix::net::UnixStream,
    owner: &std::os::unix::net::UnixStream,
    timeout: Duration,
    bytes: &mut [u8],
) -> io::Result<()> {
    let started = Instant::now();
    let mut offset = 0;
    while offset < bytes.len() {
        wait_nested_ready_fd(channel.as_fd(), libc::POLLIN, owner, started, timeout)?;
        channel.set_read_timeout(Some(
            timeout
                .saturating_sub(started.elapsed())
                .min(Duration::from_millis(50))
                .max(Duration::from_nanos(1)),
        ))?;
        match channel.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "nested setup frame closed",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn wait_nested_transfer(
    transfer: &std::os::unix::net::UnixDatagram,
    owner: &std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    wait_nested_ready_fd(
        transfer.as_fd(),
        libc::POLLIN,
        owner,
        Instant::now(),
        timeout,
    )
}

fn wait_nested_worker(
    child: &Child,
    lifetime: &std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    loop {
        ensure_nested_owner_live(lifetime)?;
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: the watchdog exclusively owns this unreaped direct child.
        if unsafe {
            libc::waitid(
                libc::P_PID,
                child.id() as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: waitid initialized the zeroed siginfo.
        if unsafe { info.assume_init().si_pid() } != 0 {
            return Ok(());
        }
        let left = timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "nested wrapper completion timed out",
                )
            })?;
        let mut poll = libc::pollfd {
            fd: lifetime.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the lifetime descriptor is live and exclusively owned.
        if unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 10) as i32) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

fn ensure_nested_owner_live(owner: &std::os::unix::net::UnixStream) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: owner.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll references one live private descriptor.
    if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if poll.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "transaction owner disconnected or sent unexpected data",
        ));
    }
    Ok(())
}

struct CgroupAbortGuard<'a> {
    cgroup: &'a Cgroup,
    armed: bool,
}

impl<'a> CgroupAbortGuard<'a> {
    fn new(cgroup: &'a Cgroup) -> Self {
        Self {
            cgroup,
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CgroupAbortGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.cgroup.terminate_and_wait(Duration::from_secs(3));
        }
    }
}

#[cfg(test)]
fn read_nested_ready(
    status: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
) -> io::Result<()> {
    read_nested_ready_with_check(status, timeout, &mut || Ok(()))
}

fn read_nested_ready_with_check(
    status: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    use std::io::Read;
    let started = Instant::now();
    let mut ready = [0; 6];
    let mut offset = 0;
    while offset < ready.len() {
        check()?;
        let left = timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "nested helper readiness timed out")
            })?;
        let mut poll = libc::pollfd {
            fd: status.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll references one live descriptor and initialized entry.
        let count = unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 50) as i32) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if poll.revents & libc::POLLIN != 0 {
            match status.read(&mut ready[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "nested helper readiness closed",
                    ));
                }
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        } else if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "nested helper readiness failed",
            ));
        }
    }
    if ready != *b"READY\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid nested helper readiness",
        ));
    }
    Ok(())
}

fn recover_failed_spawn(
    original: io::Error,
    signal: impl FnOnce() -> io::Result<()>,
    cleanup: impl FnOnce() -> io::Result<()>,
) -> io::Error {
    let signal = match signal() {
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result,
    };
    let cleanup = cleanup();
    match (signal, cleanup) {
        (Ok(()), Ok(())) => original,
        (signal, cleanup) => io::Error::new(
            original.kind(),
            format!(
                "worker launch failed: {original}; signal result: {signal:?}; cleanup result: {cleanup:?}; retain independent recovery authority"
            ),
        ),
    }
}

/// Forward the observation over a dedicated launch-bound stream. An I/O
/// failure or timeout triggers the same cleanup as any monitoring failure.
///
/// # Safety
/// The caller must meet `run_watchdog` requirements and exclusively own a
/// private event channel and fresh nonzero nonce for this launch.
pub unsafe fn run_watchdog_with_exec_channel(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    timeout: Duration,
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
) -> io::Result<WatchdogOutcome> {
    if nonce == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    // SAFETY: this wrapper retains the same process ownership contract.
    unsafe {
        run_watchdog_with_event(cgroup, spec, timeout, || {
            send_exec_observed(channel, nonce, timeout)
        })
    }
}

/// Report the observed exec event and require an acknowledgement before
/// monitoring continues. The event is post-exec, not an execution gate: the
/// payload may already have side effects before publication or rejection.
/// Failure causes transaction cleanup; it does not prove whether the owner
/// published its state. This does not implement a storage owner.
///
/// # Safety
/// The caller must meet the requirements of `run_watchdog_with_exec_channel`.
pub unsafe fn run_watchdog_with_exec_ack(
    cgroup: &Cgroup,
    spec: &WorkerLaunchSpec,
    timeout: Duration,
    channel: &mut std::os::unix::net::UnixStream,
    nonce: [u8; 16],
) -> io::Result<WatchdogOutcome> {
    if nonce == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch nonce must be nonzero",
        ));
    }
    // SAFETY: this wrapper retains the same process ownership contract.
    unsafe {
        run_watchdog_with_event(cgroup, spec, timeout, || {
            send_exec_observed_and_wait_ack(channel, nonce, timeout)
        })
    }
}

/// A dedicated process that owns all children and becomes their subreaper.
pub struct Subreaper {
    _private: (),
}

/// Caller-asserted release prerequisites and the expected helper PID.
pub struct ReleaseRequest {
    pub prerequisites: crate::supervisor_gate::ReleasePrerequisites,
    pub expected_pid: u32,
}

fn validate_worker_progress(
    bytes: &[u8],
    observed: &mut bool,
    on_exec: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if bytes.len() > 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "extra worker result bytes",
        ));
    }
    let prefix_len = bytes.len().min(4);
    if bytes[..prefix_len] != b"BWE1"[..prefix_len] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid exec-observed frame",
        ));
    }
    if bytes.len() >= 5 && bytes[4] != b'X' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker result is duplicated or out of order",
        ));
    }
    if bytes.len() >= 4 && !*observed {
        on_exec()?;
        *observed = true;
    }
    Ok(())
}

impl Subreaper {
    /// Collect the worker result without treating channel EOF as success.
    /// Regardless of the result, transaction cleanup is attempted before return.
    ///
    /// # Safety
    /// The caller exclusively owns the worker wait state and protected cgroup.
    pub unsafe fn monitor_result(
        &self,
        cgroup: &Cgroup,
        worker: &mut Child,
        channel: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
    ) -> io::Result<WatchdogOutcome> {
        // SAFETY: this wrapper retains the same process ownership contract.
        unsafe { self.monitor_result_with_event(cgroup, worker, channel, timeout, || Ok(())) }
    }

    /// Like `monitor_result`, reporting a single bounded protocol transition.
    /// The callback must be bounded and must not consume worker wait state.
    /// A later protocol failure can occur after the callback has run; callers
    /// must treat incomplete or failed monitoring as ambiguous and clean up.
    /// Callback unwinding attempts cleanup before resuming the original panic;
    /// callers must independently recover because cleanup can fail. Abort-mode
    /// panics and process termination cannot be handled by this method.
    ///
    /// # Safety
    /// The caller must meet the requirements of `monitor_result`.
    pub unsafe fn monitor_result_with_event(
        &self,
        cgroup: &Cgroup,
        worker: &mut Child,
        channel: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
        mut on_exec: impl FnMut() -> io::Result<()>,
    ) -> io::Result<WatchdogOutcome> {
        use std::os::unix::process::ExitStatusExt;
        let started = Instant::now();
        let mut bytes = Vec::new();
        let mut eof = false;
        let mut terminal = false;
        let mut observed = false;
        let monitoring = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            channel.set_nonblocking(true).and_then(|_| {
                loop {
                    if !terminal {
                        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
                        // SAFETY: this dedicated process exclusively owns this
                        // unreaped direct child; WNOWAIT preserves its status.
                        if unsafe {
                            libc::waitid(
                                libc::P_PID,
                                worker.id() as libc::id_t,
                                info.as_mut_ptr(),
                                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                            )
                        } < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                        // SAFETY: waitid initialized the zeroed siginfo.
                        terminal = unsafe { info.assume_init().si_pid() != 0 };
                    }
                    if !eof {
                        let mut buffer = [0; 16];
                        match channel.read(&mut buffer) {
                            Ok(0) => eof = true,
                            Ok(count) => {
                                bytes.extend_from_slice(&buffer[..count]);
                                validate_worker_progress(&bytes, &mut observed, &mut on_exec)?;
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                ) => {}
                            Err(error) => break Err(error),
                        }
                    }
                    if terminal && eof {
                        if bytes.len() != 9 || &bytes[..4] != b"BWE1" || bytes[4] != b'X' {
                            break Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "worker exited without a complete payload result",
                            ));
                        }
                        let raw = i32::from_be_bytes(bytes[5..9].try_into().unwrap());
                        if !libc::WIFEXITED(raw) && !libc::WIFSIGNALED(raw) {
                            break Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "payload status is not terminal",
                            ));
                        }
                        break Ok(std::process::ExitStatus::from_raw(raw));
                    }
                    let remaining = timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        break Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "worker result timed out",
                        ));
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(10)));
                }
            })
        }));
        // Keep the worker unreaped until the entire cgroup is quiescent.
        let cleanup_started = Instant::now();
        let cleanup: io::Result<std::process::ExitStatus> = (|| {
            cgroup.terminate_and_wait(timeout)?;
            // SAFETY: WNOWAIT preserved the caller-owned direct child until now.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(worker) }?;
            let worker_status =
                identity.wait(worker, timeout.saturating_sub(cleanup_started.elapsed()))?;
            self.reap_all(timeout.saturating_sub(cleanup_started.elapsed()))?;
            Ok(worker_status)
        })();
        let monitoring = match monitoring {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        let worker_status = cleanup?;
        let payload_status = monitoring?;
        if !worker_status.success() {
            return Err(io::Error::other(format!("worker failed: {worker_status}")));
        }
        Ok(WatchdogOutcome {
            payload_status,
            worker_status,
        })
    }

    /// Set process-wide subreaper state before creating transaction children.
    ///
    /// # Safety
    /// This must run in a dedicated single-threaded process with no unrelated
    /// children. No signal handler or other thread may wait for its children,
    /// ignore SIGCHLD, or enable automatic reaping until cleanup completes.
    pub unsafe fn enable() -> io::Result<Self> {
        crate::offline_fixture::ensure_exclusive_reaping_disposition()?;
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

    /// Monitor a retained owner and reap transaction children after stopping the cgroup.
    ///
    /// This does not create or authenticate the owner, bind the cgroup to a
    /// transaction, authorize execution, or recover from this process dying.
    /// Monitoring and cleanup each have their own timeout budget. An error is
    /// not proof of quiescence; retain independent recovery state.
    ///
    /// # Safety
    /// This dedicated subreaper must own all child wait states, the owner pidfd
    /// must identify the intended owner, and the protected cgroup must contain
    /// every transaction process before untrusted execution can begin. A
    /// separate recovery authority must outlive this subreaper.
    pub unsafe fn monitor_owner_and_reap(
        &self,
        cgroup: &Cgroup,
        owner_pidfd: &std::os::fd::OwnedFd,
        timeout: Duration,
    ) -> io::Result<()> {
        // Validate before cleanup: an unrelated descriptor must not kill a cgroup.
        validate_owner_pidfd(owner_pidfd)?;
        let monitored = monitor_validated_owner_pidfd(owner_pidfd, timeout);
        let cleanup = self.terminate_and_reap(cgroup, timeout);
        monitored.and(cleanup)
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
        request: ReleaseRequest,
        timeout: Duration,
    ) -> io::Result<()> {
        let release = crate::supervisor_gate::decide_release(
            gate,
            channel,
            request.prerequisites,
            request.expected_pid,
            timeout,
        );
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
                    Ok(Some(status)) if status.success() => break Ok(()),
                    Ok(Some(status)) => {
                        break Err(io::Error::other(format!("worker failed: {status}")));
                    }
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
                        Ok(0) => {
                            // EOF can arrive before wait status. Wait for the
                            // actual terminal result instead of accepting EOF.
                            match worker.try_wait() {
                                Ok(Some(status)) if status.success() => break Ok(()),
                                Ok(Some(status)) => {
                                    break Err(io::Error::other(format!(
                                        "worker failed: {status}"
                                    )));
                                }
                                Ok(None) => {
                                    break Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "worker channel closed before exit",
                                    ));
                                }
                                Err(error) => break Err(error),
                            }
                        }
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
    validate_owner_pidfd(owner_pidfd)?;
    let monitored = monitor_validated_owner_pidfd(owner_pidfd, timeout);
    let cleanup = cgroup.terminate_and_wait(timeout);
    monitored.and(cleanup)
}

fn monitor_validated_owner_pidfd(
    owner_pidfd: &std::os::fd::OwnedFd,
    timeout: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    loop {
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
    }
}

/// Identifies which protected process caused a guardian observation to finish.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardianLiveness {
    OwnerExited,
    LauncherExited,
}

/// Wait for either of two independently authenticated pidfds to become readable.
///
/// This only observes process exit. It does not kill a process, resolve journal
/// writes, prove storage quiescence, or provide recovery if the guardian dies.
pub fn wait_for_owner_or_launcher(
    owner: &std::os::fd::OwnedFd,
    launcher: &std::os::fd::OwnedFd,
    timeout: Duration,
) -> io::Result<GuardianLiveness> {
    validate_owner_pidfd(owner)?;
    validate_owner_pidfd(launcher)?;
    let started = Instant::now();
    loop {
        let left = timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "guardian monitoring timed out")
            })?;
        let mut fds = [
            libc::pollfd {
                fd: owner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: launcher.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: both entries contain retained, validated descriptors.
        let result = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                left.as_millis().clamp(1, 50) as i32,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(io::Error::other("invalid guardian liveness descriptor"));
        }
        // Launcher exit takes precedence if both have exited: the owner may
        // have been interrupted while publishing a journal entry.
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(GuardianLiveness::LauncherExited);
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(GuardianLiveness::OwnerExited);
        }
    }
}

/// Fence an authenticated owner and its dedicated cgroup without requiring a
/// journal handoff. This preserves neither journal authority nor storage state.
///
/// # Safety
/// The caller must authenticate the exact owner and dedicated cgroup, prevent
/// migration and retain separate recovery if this operation or guardian fails.
pub unsafe fn fence_guardian_owner(
    cgroup: &Cgroup,
    owner: &std::os::fd::OwnedFd,
    timeout: Duration,
) -> io::Result<()> {
    validate_owner_pidfd(owner)?;
    // SAFETY: the retained authenticated pidfd identifies the exact owner.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            owner.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    let signal = if result == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    };
    let cleanup = cgroup.terminate_and_wait(timeout);
    let exited = monitor_validated_owner_pidfd(owner, timeout);
    signal.and(cleanup).and(exited)
}

pub(crate) fn validate_owner_pidfd(owner_pidfd: &std::os::fd::OwnedFd) -> io::Result<()> {
    // Signal zero checks the descriptor type without changing the process. A
    // dead or inaccessible process is still a valid pidfd to monitor.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            owner_pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ESRCH | libc::EPERM) => Ok(()),
        _ => Err(error),
    }
}

/// A failed journal handoff and any received recovery authority.
pub enum JournalHandoffError {
    Receive(io::Error),
    Adopt(crate::transaction_record::JournalAdoptionError),
    Retained {
        error: io::Error,
        journal: crate::transaction_record::ProtectedJournal,
    },
}

/// A one-shot transfer of a preparing journal to a recovery guardian.
/// The sender keeps its journal and cgroup handles for the entire transfer.
#[must_use = "retain journal authority until handoff is independently resolved"]
pub struct PreparingJournalHandoff<'a> {
    journal: &'a crate::transaction_record::ProtectedJournal,
    cgroup: &'a Cgroup,
    transaction_id: &'a str,
    attempted: bool,
}

/// Direct child guardian retained by its launching owner.
#[must_use = "retain guardian process and independent recovery authority"]
pub struct TransactionGuardianProcess {
    child: Child,
    channel: std::os::unix::net::UnixDatagram,
    #[cfg(test)]
    child_socket_fd: i32,
}

/// A separate manager-fencing guardian which never receives the journal.
/// Its readiness acknowledgement is diagnostic and does not authorize launch.
#[must_use = "retain guardian and independent recovery on every outcome"]
pub struct ManagerGuardianProcess {
    child: Child,
    channel: std::os::unix::net::UnixDatagram,
    attempted: bool,
}

/// Independent monitor retained before manager-guardian handoff.
#[must_use = "retain watchdog and independent recovery on every outcome"]
pub struct ManagerRecoveryWatchdog {
    child: Child,
    channel: std::os::unix::net::UnixDatagram,
    monitor: Option<std::sync::mpsc::Receiver<WatchdogDeathEvidence>>,
    monitor_evidence: Option<WatchdogDeathEvidence>,
    #[cfg(test)]
    monitor_fault: Option<std::sync::mpsc::Sender<std::sync::mpsc::SyncSender<()>>>,
    monitor_attempted: bool,
    readiness_attempted: bool,
    ready: bool,
    attempted: bool,
}

/// Separate observations from the launcher-side watchdog-death monitor.
/// Neither result authorizes journal reconciliation or payload execution.
pub struct WatchdogDeathEvidence {
    pub observation: io::Result<()>,
    pub fence: io::Result<()>,
}

impl ManagerRecoveryWatchdog {
    /// Spawn before guardian startup; readiness never authorizes execution.
    ///
    /// # Safety
    /// Authenticate all handles and the executable, protect cgroup membership,
    /// keep execution gated and retain independent recovery on every outcome.
    pub unsafe fn spawn(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        manager_pidfd: std::os::fd::BorrowedFd<'_>,
        timeout: Duration,
    ) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        if !executable.is_absolute()
            || timeout.as_millis() == 0
            || timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid recovery watchdog launch",
            ));
        }
        let group = cgroup.as_fd().try_clone_to_owned()?;
        let manager = manager_pidfd.try_clone_to_owned()?;
        validate_owner_pidfd(&manager)?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let launcher = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
        let (parent, child) = std::os::unix::net::UnixDatagram::pair()?;
        parent.set_read_timeout(Some(timeout))?;
        parent.set_write_timeout(Some(timeout))?;
        let fds = [
            child.as_raw_fd(),
            group.as_raw_fd(),
            manager.as_raw_fd(),
            launcher.as_raw_fd(),
        ];
        let mut command = guardian_command(executable);
        command.arg("--manager-recovery-watchdog");
        for fd in fds {
            command.arg(fd.to_string());
        }
        command.arg(timeout.as_millis().to_string());
        unsafe {
            command.pre_exec(move || {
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
        let child_process = command.spawn()?;
        drop((child, group, manager, launcher));
        Ok(Self {
            child: child_process,
            channel: parent,
            monitor: None,
            monitor_evidence: None,
            #[cfg(test)]
            monitor_fault: None,
            monitor_attempted: false,
            readiness_attempted: false,
            ready: false,
            attempted: false,
        })
    }

    /// Begin continuously monitoring the exact watchdog child before readiness.
    /// Failed installation retains the child and requires independent fencing.
    ///
    /// # Safety
    /// Protect and authenticate the manager and cgroup, prevent migration,
    /// exclude all other child reapers from watchdog spawn, and retain separate
    /// recovery if the launcher or monitor dies. This does not hold a journal.
    pub unsafe fn install_death_monitor_once(
        &mut self,
        cgroup: &Cgroup,
        manager: std::os::fd::BorrowedFd<'_>,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.monitor_attempted || self.readiness_attempted || timeout.is_zero() {
            return Err(io::Error::other(
                "watchdog death monitor already attempted or invalid",
            ));
        }
        self.monitor_attempted = true;
        let group = cgroup.try_clone()?;
        let manager = manager.try_clone_to_owned()?;
        validate_owner_pidfd(&manager)?;
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&self.child) }?;
        let watcher = identity.as_fd().try_clone_to_owned()?;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        #[cfg(test)]
        let (fault_sender, fault_receiver) = std::sync::mpsc::channel();
        #[cfg(not(test))]
        let poll_interval = Duration::from_secs(1);
        #[cfg(test)]
        let poll_interval = Duration::from_millis(100);
        #[cfg(test)]
        {
            self.monitor_fault = Some(fault_sender);
        }
        std::thread::Builder::new()
            .name("manager-watchdog-monitor".into())
            .spawn(move || {
                let observation = loop {
                    #[cfg(test)]
                    if let Ok(ack) = fault_receiver.try_recv() {
                        drop(sender);
                        let _ = ack.send(());
                        return;
                    }
                    match monitor_validated_owner_pidfd(&watcher, poll_interval) {
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                        result => break result,
                    }
                };
                // SAFETY: the installing caller authenticates and protects both handles.
                let fence = unsafe { fence_guardian_owner(&group, &manager, timeout) };
                let _ = sender.send(WatchdogDeathEvidence { observation, fence });
            })?;
        self.monitor = Some(receiver);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_monitor_fault_sender(
        &self,
    ) -> io::Result<std::sync::mpsc::Sender<std::sync::mpsc::SyncSender<()>>> {
        self.monitor_fault
            .as_ref()
            .cloned()
            .ok_or_else(|| io::Error::other("monitor fault channel absent"))
    }

    /// Await and retain monitor evidence without reaping the watchdog child.
    /// A timeout or disconnected monitor is unresolved and requires recovery.
    pub fn death_evidence(&mut self, timeout: Duration) -> io::Result<&WatchdogDeathEvidence> {
        if self.monitor_evidence.is_none() {
            let receiver = self
                .monitor
                .as_ref()
                .ok_or_else(|| io::Error::other("watchdog death monitor unavailable"))?;
            self.monitor_evidence = Some(receiver.recv_timeout(timeout).map_err(
                |error| match error {
                    std::sync::mpsc::RecvTimeoutError::Timeout => {
                        io::Error::new(io::ErrorKind::TimedOut, "watchdog monitor did not report")
                    }
                    std::sync::mpsc::RecvTimeoutError::Disconnected => {
                        io::Error::other("watchdog monitor disconnected")
                    }
                },
            )?);
        }
        Ok(self.monitor_evidence.as_ref().expect("evidence retained"))
    }

    /// Reject a monitor that already reported or disconnected. This is only a
    /// point-in-time check and cannot make a later handoff atomic.
    pub fn death_monitor_live(&mut self) -> io::Result<()> {
        if self.monitor_evidence.is_some() {
            return Err(io::Error::other("watchdog death already observed"));
        }
        let receiver = self
            .monitor
            .as_ref()
            .ok_or_else(|| io::Error::other("watchdog death monitor unavailable"))?;
        match receiver.try_recv() {
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(()),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Err(io::Error::other("watchdog death monitor disconnected"))
            }
            Ok(evidence) => {
                self.monitor_evidence = Some(evidence);
                Err(io::Error::other("watchdog death already observed"))
            }
        }
    }

    /// Observe startup once, before spawning the manager guardian.
    pub fn readiness_once(&mut self) -> io::Result<()> {
        if self.readiness_attempted {
            return Err(io::Error::other("watchdog readiness already attempted"));
        }
        self.readiness_attempted = true;
        self.death_monitor_live()?;
        receive_watchdog_byte(&self.channel, b"W")?;
        if self.child.try_wait()?.is_some() {
            return Err(io::Error::other("recovery watchdog exited during startup"));
        }
        self.death_monitor_live()?;
        self.ready = true;
        Ok(())
    }

    /// Install one guardian pidfd; all failures are ambiguous and terminal.
    ///
    /// # Safety
    /// Authenticate the exact guardian, keep execution gated, and retain
    /// independent recovery before and after this one-shot exchange.
    pub unsafe fn attach_guardian_once(
        &mut self,
        guardian: std::os::fd::BorrowedFd<'_>,
    ) -> io::Result<()> {
        if self.attempted || !self.ready {
            return Err(io::Error::other(
                "watchdog not ready or transfer already attempted",
            ));
        }
        self.attempted = true;
        self.death_monitor_live()?;
        crate::supervisor_transfer::send_descriptor(&self.channel, guardian)?;
        receive_watchdog_byte(&self.channel, b"G")?;
        if self.child.try_wait()?.is_some() {
            return Err(io::Error::other("recovery watchdog exited"));
        }
        self.death_monitor_live()
    }

    /// Observe F (fence completed); any other result is unresolved.
    pub fn outcome_once(&self) -> io::Result<()> {
        receive_watchdog_byte(&self.channel, b"F")
    }
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

fn receive_watchdog_byte(
    channel: &std::os::unix::net::UnixDatagram,
    expected: &[u8; 1],
) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let count = unsafe {
        libc::recv(
            channel.as_raw_fd(),
            byte.as_mut_ptr().cast(),
            1,
            libc::MSG_TRUNC,
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count != 1 || &byte != expected {
        return Err(io::Error::other("recovery watchdog outcome unresolved"));
    }
    Ok(())
}

impl ManagerGuardianProcess {
    /// Spawn a guardian retaining exact manager and launcher identities.
    ///
    /// # Safety
    /// Authenticate distinct manager and launcher identities and the executable, protect cgroup membership,
    /// protect the original exclusive journal lock, keep payload gated and retain
    /// independent recovery on every failure. This does not authorize execution.
    pub unsafe fn spawn(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        journal: &crate::transaction_record::ProtectedJournal,
        manager_pidfd: std::os::fd::BorrowedFd<'_>,
        timeout: Duration,
    ) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        if !executable.is_absolute()
            || timeout.as_millis() == 0
            || timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid manager guardian launch",
            ));
        }
        let group = cgroup.as_fd().try_clone_to_owned()?;
        let lock = journal.duplicate_lock_for_guardian()?;
        let manager = manager_pidfd.try_clone_to_owned()?;
        validate_owner_pidfd(&manager)?;
        // SAFETY: pidfd_open returns a fresh descriptor for this process.
        let launcher_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if launcher_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let launcher = unsafe { std::os::fd::OwnedFd::from_raw_fd(launcher_raw as i32) };
        let (parent, child) = std::os::unix::net::UnixDatagram::pair()?;
        parent.set_read_timeout(Some(timeout))?;
        let fds = [
            child.as_raw_fd(),
            group.as_raw_fd(),
            manager.as_raw_fd(),
            launcher.as_raw_fd(),
            lock.as_raw_fd(),
        ];
        let mut command = guardian_command(executable);
        command.arg("--manager-fence");
        for fd in fds {
            command.arg(fd.to_string());
        }
        command.arg(timeout.as_millis().to_string());
        // SAFETY: only these dedicated descriptors are inherited into the helper.
        unsafe {
            command.pre_exec(move || {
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
        let child_process = command.spawn()?;
        drop((child, group, manager, launcher, lock));
        Ok(Self {
            child: child_process,
            channel: parent,
            attempted: false,
        })
    }

    /// Observe one exact readiness byte while retaining the child on failure.
    pub fn readiness_once(&mut self) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "manager guardian readiness already attempted",
            ));
        }
        self.attempted = true;
        let mut byte = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                byte.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count != 1 || byte != *b"M" {
            return Err(io::Error::other("manager guardian readiness unresolved"));
        }
        if self.child.try_wait()?.is_some() {
            return Err(io::Error::other("manager guardian exited during startup"));
        }
        Ok(())
    }

    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

fn guardian_command(executable: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new(executable);
    // The guardian holds recovery authority; it must not inherit loader hooks
    // or other caller environment into the trusted process.
    command
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    command
}

/// Retains the outer authority while preparing one gated transaction owner.
/// Dropping this value neither stops children nor resolves partial handoffs.
#[must_use = "retain all transaction authority on every launch outcome"]
pub struct TransactionOwnerLaunch {
    journal: crate::transaction_record::ProtectedJournal,
    cgroup: Cgroup,
    owner: crate::pidfd_lifecycle::OwnedChild,
    guardian: Option<TransactionGuardianProcess>,
    attempted: bool,
    handed_off: bool,
}

impl TransactionOwnerLaunch {
    /// Retain independently established, protected journal and child authority.
    ///
    /// # Safety
    /// The caller must protect and authenticate all handles and paths, exclude
    /// competing journal writers and child waiters, keep the owner and payload
    /// gated, and retain independent recovery if this process fails.
    pub unsafe fn new(
        journal: crate::transaction_record::ProtectedJournal,
        cgroup: Cgroup,
        owner: crate::pidfd_lifecycle::OwnedChild,
    ) -> Self {
        Self {
            journal,
            cgroup,
            owner,
            guardian: None,
            attempted: false,
            handed_off: false,
        }
    }

    /// Launch the guardian and transfer the preparing journal to both children.
    /// An error retains any spawned guardian and all original handles; it may
    /// reflect an ambiguous handoff and this operation is never retried.
    /// Success does not authorize or release a payload.
    ///
    /// # Safety
    /// The caller must satisfy the constructor and handoff requirements, keep
    /// the owner gated until both handoffs complete, protect the exact guardian
    /// against replacement, and resolve all prior ambiguous publications.
    pub unsafe fn handoff_once(
        &mut self,
        executable: &std::path::Path,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        owner_channel: &std::os::unix::net::UnixDatagram,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe {
            self.handoff_inner(
                executable,
                journal_root,
                storage_parent,
                transaction_id,
                owner_channel,
                timeout,
                None,
            )
        }
    }

    /// Handoff with an already bound, protected read-only guardian listener.
    ///
    /// # Safety
    /// Satisfy `handoff_once` and protect the listener and its clients.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn handoff_with_status_once(
        &mut self,
        executable: &std::path::Path,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        owner_channel: &std::os::unix::net::UnixDatagram,
        timeout: Duration,
        listener: &std::os::unix::net::UnixListener,
    ) -> io::Result<()> {
        unsafe {
            self.handoff_inner(
                executable,
                journal_root,
                storage_parent,
                transaction_id,
                owner_channel,
                timeout,
                Some(listener),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn handoff_inner(
        &mut self,
        executable: &std::path::Path,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        owner_channel: &std::os::unix::net::UnixDatagram,
        timeout: Duration,
        listener: Option<&std::os::unix::net::UnixListener>,
    ) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "transaction owner handoff already attempted",
            ));
        }
        self.attempted = true;
        let guardian = unsafe {
            TransactionGuardianProcess::spawn_inner(
                executable,
                &self.cgroup,
                self.owner.identity().as_fd(),
                journal_root,
                storage_parent,
                transaction_id,
                timeout,
                true,
                listener.map(AsFd::as_fd),
            )
        }?;
        self.guardian = Some(guardian);
        let mut guardian_handoff =
            unsafe { PreparingJournalHandoff::new(&self.journal, &self.cgroup, transaction_id) };
        unsafe {
            self.guardian
                .as_mut()
                .expect("guardian retained")
                .handoff(&mut guardian_handoff)
        }?;
        let mut owner_handoff =
            unsafe { PreparingJournalHandoff::new(&self.journal, &self.cgroup, transaction_id) };
        unsafe { owner_handoff.send_once(owner_channel) }?;
        self.handed_off = true;
        Ok(())
    }

    /// Observe the retained owner to drain output or coordinate its gate.
    pub fn owner_mut(&mut self) -> &mut crate::pidfd_lifecycle::OwnedChild {
        &mut self.owner
    }

    /// Observe a spawned guardian without relinquishing wait ownership.
    pub fn guardian_mut(&mut self) -> Option<&mut TransactionGuardianProcess> {
        self.guardian.as_mut()
    }

    /// Retained journal, including after an unsuccessful or ambiguous handoff.
    pub fn journal(&self) -> &crate::transaction_record::ProtectedJournal {
        &self.journal
    }

    /// Borrow the retained cgroup without authorizing cleanup.
    pub fn cgroup(&self) -> &Cgroup {
        &self.cgroup
    }

    /// Whether both handoffs acknowledged; this is not launch authorization.
    pub fn handed_off(&self) -> bool {
        self.handed_off
    }

    /// Move retained authority into the separately fenced recovery monitor.
    ///
    /// # Safety
    /// All `GuardianDeathRecovery::new` and `GuardianOwnerRecovery::new`
    /// obligations must hold, including independent recovery and exclusive waits.
    pub unsafe fn into_recovery(self) -> Result<GuardianOwnerRecovery, Box<Self>> {
        if !self.handed_off {
            return Err(Box::new(self));
        }
        let Self {
            journal,
            cgroup,
            owner,
            guardian,
            ..
        } = self;
        let recovery = unsafe {
            GuardianDeathRecovery::new(guardian.expect("handoff retains guardian"), journal, cgroup)
        };
        Ok(unsafe { GuardianOwnerRecovery::new(recovery, owner) })
    }
}

/// Outer recovery owner for an independently launched guardian.
/// Dropping this value does not stop or recover either process tree.
#[must_use = "retain guardian, journal and cgroup authority until recovery completes"]
pub struct GuardianDeathRecovery {
    guardian: TransactionGuardianProcess,
    journal: crate::transaction_record::ProtectedJournal,
    cgroup: Cgroup,
    unknown_attempted: bool,
}

/// Direct owner and guardian, retained together until the owner is fenced.
#[must_use = "retain owner and guardian recovery authority"]
pub struct GuardianOwnerRecovery {
    recovery: GuardianDeathRecovery,
    owner: crate::pidfd_lifecycle::OwnedChild,
    guardian_status: Option<std::process::ExitStatus>,
    owner_status: Option<std::process::ExitStatus>,
}

/// Observations are separate: an error never proves that cleanup is safe.
pub struct GuardianOwnerEvidence {
    pub guardian: io::Result<std::process::ExitStatus>,
    pub owner: io::Result<std::process::ExitStatus>,
}

/// Distinct guardian wait, cgroup cleanup and journal publication results.
#[must_use = "inspect all recovery outcomes and retain authority on failure"]
pub struct GuardianDeathEvidence {
    pub guardian: io::Result<std::process::ExitStatus>,
    pub cleanup: io::Result<()>,
    pub publication:
        Result<crate::transaction_record::Record, crate::transaction_record::PublishError>,
}

impl GuardianDeathRecovery {
    /// Retain independently established outer authority.
    ///
    /// # Safety
    /// The caller must authenticate and protect all handles as belonging to
    /// one transaction, retain the journal lock independently of the guardian,
    /// exclude competing writers and waiters, and retain further recovery if
    /// this outer process dies. The guardian must not already have been reaped,
    /// and SIGCHLD auto-reaping must have been disabled before its spawn.
    /// This does not establish those conditions.
    pub unsafe fn new(
        guardian: TransactionGuardianProcess,
        journal: crate::transaction_record::ProtectedJournal,
        cgroup: Cgroup,
    ) -> Self {
        Self {
            guardian,
            journal,
            cgroup,
            unknown_attempted: false,
        }
    }

    /// Wait for guardian death, attempt cgroup cleanup and record an unresolved
    /// execution only after death was observed. All handles remain retained.
    /// A timeout or observation error does not authorize either action.
    ///
    /// # Safety
    /// The caller must meet `new` requirements, establish that execution is
    /// unresolved, prevent further publication by the original owner, prevent
    /// cgroup migration, and independently resolve earlier ambiguous writes.
    /// None of these observations proves mount or process-tree quiescence.
    pub unsafe fn recover_after_death(&mut self, timeout: Duration) -> GuardianDeathEvidence {
        if self.unknown_attempted {
            let error =
                || io::Error::other("guardian recovery already attempted; retain authority");
            return GuardianDeathEvidence {
                guardian: Err(error()),
                cleanup: Err(error()),
                publication: Err(error().into()),
            };
        }
        let guardian = match self
            .guardian
            .child
            .try_wait()
            .and_then(|status| match status {
                Some(status) => Ok(status),
                None => {
                    unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&self.guardian.child) }
                        .and_then(|identity| identity.wait(&mut self.guardian.child, timeout))
                }
            }) {
            Ok(status) => status,
            Err(error) => {
                return GuardianDeathEvidence {
                    guardian: Err(error),
                    cleanup: Err(io::Error::other("guardian death not established")),
                    publication: Err(io::Error::other("guardian death not established").into()),
                };
            }
        };
        self.unknown_attempted = true;
        let association = self.journal.verify_cgroup_identity(&self.cgroup);
        let cleanup = match &association {
            Ok(()) => self.cgroup.terminate_and_wait(timeout),
            Err(error) => Err(io::Error::new(
                error.kind(),
                "journal and cgroup association unavailable",
            )),
        };
        let publication = match association {
            Ok(()) => unsafe {
                self.journal
                    .append(crate::transaction_record::State::ExecutionUnknown)
            },
            Err(error) => Err(error.into()),
        };
        GuardianDeathEvidence {
            guardian: Ok(guardian),
            cleanup,
            publication,
        }
    }

    /// Observe the retained journal without relinquishing recovery authority.
    pub fn journal_head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.journal.head()
    }

    /// Retry cgroup cleanup after guardian death without retrying publication.
    ///
    /// # Safety
    /// The caller must continue to satisfy the obligations of
    /// `recover_after_death`, including exclusion of cgroup migration.
    pub unsafe fn retry_cleanup(&self, timeout: Duration) -> io::Result<()> {
        if !self.unknown_attempted {
            return Err(io::Error::other("guardian death not established"));
        }
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        self.cgroup.terminate_and_wait(timeout)
    }
}

impl GuardianOwnerRecovery {
    /// Retain the guardian recovery and the exact direct owner child.
    ///
    /// # Safety
    /// The caller must establish the requirements of `GuardianDeathRecovery::new`,
    /// authenticate this owner as the only possible competing journal writer,
    /// exclude other writers and waiters, and retain separate recovery if this
    /// outer process dies. Descendants must not retain publication authority.
    pub unsafe fn new(
        recovery: GuardianDeathRecovery,
        owner: crate::pidfd_lifecycle::OwnedChild,
    ) -> Self {
        Self {
            recovery,
            owner,
            guardian_status: None,
            owner_status: None,
        }
    }

    /// Inspect interrupted layers without relinquishing retained authority.
    /// Both direct children must first have been fenced; that observation is
    /// not sufficient to establish process or mount quiescence.
    ///
    /// # Safety
    /// The caller must independently satisfy every obligation of
    /// `inspect_interrupted_btrfs_pair`, authenticate the protected parent and
    /// its namespace, exclude all remaining users and writers, and resolve
    /// ambiguous publications. This does not authorize recovery or rollback.
    pub unsafe fn inspect_interrupted(
        &mut self,
        parent: &std::path::Path,
    ) -> io::Result<crate::storage::PairedInspection<'_>> {
        if self.guardian_status.is_none() || self.owner_status.is_none() {
            return Err(io::Error::other(
                "guardian and owner have not both been fenced",
            ));
        }
        self.recovery
            .journal
            .verify_cgroup_identity(&self.recovery.cgroup)?;
        // SAFETY: the caller independently establishes the inspection obligations.
        unsafe {
            crate::storage::inspect_interrupted_btrfs_pair(parent, &mut self.recovery.journal)
        }
    }

    #[cfg(test)]
    pub(crate) unsafe fn inspect_interrupted_with_other_cgroup(
        &mut self,
        parent: &std::path::Path,
        other: Cgroup,
    ) -> io::Result<()> {
        let original = std::mem::replace(&mut self.recovery.cgroup, other);
        let result = unsafe { self.inspect_interrupted(parent) }.map(drop);
        self.recovery.cgroup = original;
        result
    }

    /// Observe guardian death, then kill and reap the exact owner.
    /// Each timeout is a separate best-effort budget; all handles are retained.
    ///
    /// # Safety
    /// The constructor obligations must remain true, cgroup migration must be
    /// excluded, and the caller must authorize stopping the exact owner even if
    /// its payload outcome is already known. Retain transaction authority and
    /// independently resolve interrupted writes. Fencing does not publish an
    /// outcome, authorize cleanup, or establish that execution is unresolved;
    /// recovery that publishes `ExecutionUnknown` has separate obligations.
    pub unsafe fn fence_owner(&mut self, timeout: Duration) -> GuardianOwnerEvidence {
        if self.recovery.unknown_attempted {
            let error =
                || io::Error::other("guardian recovery already attempted; retain authority");
            return GuardianOwnerEvidence {
                guardian: Err(error()),
                owner: Err(error()),
            };
        }
        let guardian = match self.guardian_status {
            Some(status) => Ok(status),
            None => self
                .recovery
                .guardian
                .child
                .try_wait()
                .and_then(|status| match status {
                    Some(status) => Ok(status),
                    None => unsafe {
                        crate::pidfd_lifecycle::ChildIdentity::open(&self.recovery.guardian.child)
                    }
                    .and_then(|identity| identity.wait(&mut self.recovery.guardian.child, timeout)),
                }),
        };
        let status = match guardian {
            Ok(status) => status,
            Err(error) => {
                return GuardianOwnerEvidence {
                    guardian: Err(error),
                    owner: Err(io::Error::other("guardian death not established")),
                };
            }
        };
        self.guardian_status = Some(status);
        let owner = match self.owner_status {
            Some(status) => Ok(status),
            None => {
                let signal = self.owner.kill();
                match signal {
                    Ok(()) => self.owner.wait(timeout),
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {
                        self.owner.wait(timeout)
                    }
                    Err(error) => Err(error),
                }
            }
        };
        let owner_status = match owner {
            Ok(status) => status,
            Err(error) => {
                return GuardianOwnerEvidence {
                    guardian: Ok(status),
                    owner: Err(error),
                };
            }
        };
        self.owner_status = Some(owner_status);
        GuardianOwnerEvidence {
            guardian: Ok(status),
            owner: Ok(owner_status),
        }
    }

    /// Observe the journal while retaining the fenced transaction authority.
    /// This does not resolve an interrupted write or authorize recovery.
    #[cfg(test)]
    pub(crate) fn fenced_journal_head(
        &self,
    ) -> io::Result<Option<crate::transaction_record::Record>> {
        self.recovery.journal_head()
    }

    /// Recover only after a separate reconciliation of the fenced writer.
    ///
    /// # Safety
    /// The caller must meet the constructor requirements, independently resolve
    /// every prior ambiguous write after fencing, and satisfy all obligations of
    /// `GuardianDeathRecovery::recover_after_death`.
    pub unsafe fn recover_after_reconciliation(
        &mut self,
        timeout: Duration,
        reconcile: impl FnOnce(&crate::transaction_record::ProtectedJournal) -> io::Result<()>,
    ) -> io::Result<GuardianDeathEvidence> {
        if self.guardian_status.is_none() || self.owner_status.is_none() {
            return Err(io::Error::other(
                "guardian and owner have not both been fenced",
            ));
        }
        reconcile(&self.recovery.journal)?;
        Ok(unsafe { self.recovery.recover_after_death(timeout) })
    }

    /// Re-sync an independently identified journal position after fencing,
    /// then recover. A mismatch or sync failure retains authority and never
    /// appends.
    ///
    /// # Safety
    /// The caller must independently identify the expected sequence and exact
    /// record, and establish that re-syncing that occurrence resolves every
    /// prior ambiguous publication. A fresh observation alone is not evidence
    /// that reconciliation is authorized.
    /// All obligations of `recover_after_reconciliation` continue to apply;
    /// this does not prove operation completion or filesystem quiescence.
    pub unsafe fn recover_after_expected_position_sync(
        &mut self,
        expected: &crate::transaction_record::JournalPosition,
        timeout: Duration,
    ) -> io::Result<GuardianDeathEvidence> {
        unsafe {
            self.recover_after_reconciliation(timeout, |journal| {
                journal.sync_expected_position(expected)
            })
        }
    }

    /// Resolve a retained journal transition after both processes are fenced,
    /// then record unresolved execution. All authority remains retained.
    ///
    /// # Safety
    /// The caller must independently authenticate the expected intent and
    /// journal, fence every possible writer, resolve the represented operation
    /// and any earlier ambiguous writes, and meet every obligation of
    /// `recover_after_reconciliation`. A visible intent or head is not proof.
    pub unsafe fn recover_after_pending_transition(
        &mut self,
        expected: &crate::transaction_record::TransitionIntent,
        timeout: Duration,
    ) -> io::Result<GuardianDeathEvidence> {
        unsafe {
            self.recover_after_reconciliation(timeout, |journal| {
                journal.resolve_pending_transition(expected).map(|_| ())
            })
        }
    }

    /// Complete an independently verified published result after both retained
    /// writers are fenced, then record the unresolved execution. A failure
    /// retains all recovery authority and must not be blindly retried.
    ///
    /// # Safety
    /// Satisfy `recover_after_reconciliation` and every obligation of
    /// `ProtectedJournal::complete_result_publication`: authenticate the exact
    /// expected intent and both descriptors, protect all aliases, exclude all
    /// writers, and independently verify image contents and quiescence. This
    /// method does not publish an image or establish crash-safe restart recovery.
    pub unsafe fn recover_after_result_publication(
        &mut self,
        expected: &crate::transaction_record::ResultPublicationIntent,
        destination: &std::fs::File,
        image: &std::fs::File,
        timeout: Duration,
    ) -> io::Result<GuardianDeathEvidence> {
        unsafe {
            self.recover_after_reconciliation(timeout, |journal| {
                journal
                    .complete_result_publication(expected, destination, image)
                    .map_err(io::Error::other)
            })
        }
    }

    /// Recover after a previously removed transition intent has been synced
    /// absent against an independently established exact journal position.
    ///
    /// # Safety
    /// The caller must satisfy every obligation of
    /// `recover_after_reconciliation` and
    /// `ProtectedJournal::sync_expected_no_pending_transition`. In particular,
    /// both processes and every other writer must be fenced, the expected
    /// position independently authenticated, and the represented operation
    /// and all earlier ambiguities resolved. Absence is not authority.
    pub unsafe fn recover_after_absent_transition_sync(
        &mut self,
        expected: &crate::transaction_record::JournalPosition,
        timeout: Duration,
    ) -> io::Result<GuardianDeathEvidence> {
        unsafe {
            self.recover_after_reconciliation(timeout, |journal| {
                journal.sync_expected_no_pending_transition(expected)
            })
        }
    }
}

impl TransactionGuardianProcess {
    /// Spawn the trusted guardian with its private channel, cgroup and owner pidfd.
    ///
    /// # Safety
    /// The caller must exclusively own the live unreaped owner child, protect
    /// all paths and cgroup membership, authenticate the executable, and retain
    /// independent recovery if the guardian dies. Before invoking this
    /// owner-only mode, the caller must ensure any possible interrupted
    /// owner publication can be independently resolved; this mode attempts
    /// to append an unknown outcome after observing owner exit.
    /// Successful spawn does not authorize payload execution.
    pub unsafe fn spawn(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        owner_pidfd: std::os::fd::BorrowedFd<'_>,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        timeout: Duration,
    ) -> io::Result<Self> {
        // SAFETY: this preserves the original owner-only guardian contract.
        unsafe {
            Self::spawn_inner(
                executable,
                cgroup,
                owner_pidfd,
                journal_root,
                storage_parent,
                transaction_id,
                timeout,
                false,
                None,
            )
        }
    }

    /// Also watch this launching process and fence the owner if it exits.
    ///
    /// # Safety
    /// The requirements of `spawn` apply. The caller must additionally ensure
    /// this process is the protected outer launcher, prevent cgroup migration,
    /// exclude unrelated journal writers, and retain separate recovery if the
    /// guardian itself dies. Launcher death leaves journal outcome unresolved.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_watching_launcher(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        owner_pidfd: std::os::fd::BorrowedFd<'_>,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        timeout: Duration,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the same protected-handle obligations.
        unsafe {
            Self::spawn_inner(
                executable,
                cgroup,
                owner_pidfd,
                journal_root,
                storage_parent,
                transaction_id,
                timeout,
                true,
                None,
            )
        }
    }

    /// Spawn the launcher-watching guardian with a protected status listener.
    /// The listener is observational only and grants no recovery authority.
    ///
    /// # Safety
    /// The caller must satisfy `spawn_watching_launcher`, bind and protect the
    /// listener before launch, and restrict access to trusted observers.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_watching_launcher_with_status(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        owner_pidfd: std::os::fd::BorrowedFd<'_>,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        timeout: Duration,
        listener: &std::os::unix::net::UnixListener,
    ) -> io::Result<Self> {
        unsafe {
            Self::spawn_inner(
                executable,
                cgroup,
                owner_pidfd,
                journal_root,
                storage_parent,
                transaction_id,
                timeout,
                true,
                Some(listener.as_fd()),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn spawn_inner(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        owner_pidfd: std::os::fd::BorrowedFd<'_>,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        timeout: Duration,
        watch_launcher: bool,
        status_listener: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> io::Result<Self> {
        unsafe {
            Self::spawn_inner_with_trace(
                executable,
                cgroup,
                owner_pidfd,
                journal_root,
                storage_parent,
                transaction_id,
                timeout,
                watch_launcher,
                status_listener,
                #[cfg(test)]
                false,
                #[cfg(test)]
                None,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn spawn_inner_with_trace(
        executable: &std::path::Path,
        cgroup: &Cgroup,
        owner_pidfd: std::os::fd::BorrowedFd<'_>,
        journal_root: &std::path::Path,
        storage_parent: &std::path::Path,
        transaction_id: &str,
        timeout: Duration,
        watch_launcher: bool,
        status_listener: Option<std::os::fd::BorrowedFd<'_>>,
        #[cfg(test)] trace_exec: bool,
        #[cfg(test)] launcher_override: Option<std::os::fd::OwnedFd>,
    ) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        if !executable.is_absolute()
            || !journal_root.is_absolute()
            || !storage_parent.is_absolute()
            || transaction_id.is_empty()
            || timeout.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid guardian launch parameters",
            ));
        }
        let mut command = guardian_command(executable);
        let group = cgroup.as_fd().try_clone_to_owned()?;
        let owner = owner_pidfd.try_clone_to_owned()?;
        validate_owner_pidfd(&owner)?;
        let launcher = if watch_launcher {
            // SAFETY: pidfd_open returns a fresh descriptor for this process.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) })
        } else {
            None
        };
        #[cfg(test)]
        let launcher = launcher_override.or(launcher);
        if status_listener.is_some() && launcher.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "status listener requires launcher monitoring",
            ));
        }
        let status_listener = status_listener
            .map(|listener| listener.try_clone_to_owned())
            .transpose()?;
        let (parent, child) = std::os::unix::net::UnixDatagram::pair()?;
        parent.set_read_timeout(Some(timeout))?;
        parent.set_write_timeout(Some(timeout))?;
        let mut fds = vec![child.as_raw_fd(), group.as_raw_fd(), owner.as_raw_fd()];
        #[cfg(test)]
        let child_socket_fd = fds[0];
        if let Some(launcher) = &launcher {
            fds.push(launcher.as_raw_fd());
        }
        if let Some(listener) = &status_listener {
            fds.push(listener.as_raw_fd());
        }
        command.args([fds[0].to_string(), fds[1].to_string(), fds[2].to_string()]);
        command
            .arg(journal_root)
            .arg(storage_parent)
            .arg(transaction_id)
            .arg(timeout.as_millis().to_string());
        if let Some(launcher) = &launcher {
            command.arg(launcher.as_raw_fd().to_string());
        }
        if let Some(listener) = &status_listener {
            command.arg(listener.as_raw_fd().to_string());
        }
        #[cfg(test)]
        let trace_parent = unsafe { libc::getpid() };
        // SAFETY: this dedicated command owns the inherited descriptors until spawn.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for &fd in &fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                #[cfg(test)]
                if trace_exec {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != trace_parent {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child_process = command.spawn()?;
        drop((child, group, owner, launcher, status_listener));
        Ok(Self {
            child: child_process,
            channel: parent,
            #[cfg(test)]
            child_socket_fd,
        })
    }

    /// Transfer the preparing journal once while retaining both owners.
    ///
    /// # Safety
    /// The caller must satisfy `PreparingJournalHandoff::send_once` and protect
    /// this exact guardian against death or replacement during the operation.
    pub unsafe fn handoff(&mut self, handoff: &mut PreparingJournalHandoff<'_>) -> io::Result<()> {
        // SAFETY: the caller accepts the same handoff obligations.
        unsafe { handoff.send_once(&self.channel) }
    }

    /// Retain the direct child and wait authority for independent recovery.
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl<'a> PreparingJournalHandoff<'a> {
    /// Create a transfer bound to retained sender handles.
    ///
    /// # Safety
    /// The caller must protect and authenticate the journal, cgroup and
    /// transaction association, exclude concurrent writers, and retain
    /// independent process and storage recovery authority. This constructor
    /// neither authorizes execution nor authenticates a future receiver.
    pub unsafe fn new(
        journal: &'a crate::transaction_record::ProtectedJournal,
        cgroup: &'a Cgroup,
        transaction_id: &'a str,
    ) -> Self {
        Self {
            journal,
            cgroup,
            transaction_id,
            attempted: false,
        }
    }

    /// Send once and wait for an exact acknowledgement.
    ///
    /// # Safety
    /// The socket must have bounded read and write deadlines and be exclusively
    /// controlled by the intended trusted receiver. The caller must keep the
    /// payload gated, protect all paths and retained handles, and resolve any
    /// ambiguous send, acknowledgement or prior publication independently. A
    /// successful acknowledgement does not authorize release or prove that the
    /// guardian remains alive; an error must not be retried on this object.
    pub unsafe fn send_once(
        &mut self,
        socket: &std::os::unix::net::UnixDatagram,
    ) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "journal handoff already attempted; retain recovery authority",
            ));
        }
        self.attempted = true;
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != self.transaction_id
            || head.state != crate::transaction_record::State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal does not match expected preparing transaction",
            ));
        }
        self.journal.verify_cgroup_identity(self.cgroup)?;
        let lock = self.journal.duplicate_lock_for_guardian()?;
        crate::supervisor_transfer::send_descriptor(socket, lock.as_fd())?;
        crate::supervisor_transfer::receive_ack(socket)
    }
}

/// Adopt a transferred journal lock, validate its association, then acknowledge.
/// On failure, return any received lock or adopted journal to the caller.
///
/// # Safety
/// The caller must exclusively control and authenticate both socket endpoints,
/// protect all journal and cgroup paths and ancestors, authenticate the lock
/// and cgroup as the intended transaction, and retain separate recovery
/// authority across lost or ambiguous acknowledgements. The socket must have
/// bounded read and write deadlines. Identity comparisons do not authenticate
/// authority or authorize payload release. The caller must independently
/// resolve ambiguous journal and association publications before handoff.
pub unsafe fn receive_journal_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    transaction_id: &str,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    // SAFETY: the caller accepts the same handoff obligations.
    unsafe {
        receive_journal_at_state_and_ack(
            socket,
            root,
            cgroup,
            transaction_id,
            crate::transaction_record::State::Active,
        )
    }
}

/// Adopt a preparing journal before allowing any payload release.
///
/// # Safety
/// The caller must meet all requirements of [`receive_journal_and_ack`],
/// retain independent recovery, and keep the payload gated until its separate
/// launch authorization completes. An ACK only confirms lock adoption and
/// observation, not permission to release or proof of a later exec.
pub unsafe fn receive_preparing_journal_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    transaction_id: &str,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    // SAFETY: the caller accepts the same handoff obligations.
    unsafe {
        receive_journal_at_state_and_ack(
            socket,
            root,
            cgroup,
            transaction_id,
            crate::transaction_record::State::Preparing,
        )
    }
}

/// Adopt a preparing journal after validating the owner pidfd, then acknowledge.
///
/// # Safety
/// The caller must meet `receive_preparing_journal_and_ack` requirements and
/// authenticate the pidfd as the exact protected transaction owner.
pub unsafe fn receive_preparing_journal_for_owner_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    owner_pidfd: &std::os::fd::OwnedFd,
    transaction_id: &str,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    validate_owner_pidfd(owner_pidfd).map_err(JournalHandoffError::Receive)?;
    // SAFETY: the caller accepts the same protected handoff obligations.
    unsafe { receive_preparing_journal_and_ack(socket, root, cgroup, transaction_id) }
}

unsafe fn receive_journal_at_state_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    transaction_id: &str,
    expected: crate::transaction_record::State,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    let lock = crate::supervisor_transfer::receive_descriptor(socket)
        .map_err(JournalHandoffError::Receive)?;
    unsafe { adopt_journal_at_state_and_ack(socket, root, cgroup, transaction_id, expected, lock) }
}

/// Adopt a previously received preparing lock and acknowledge after validation.
///
/// # Safety
/// The caller must meet the protected handoff obligations of
/// receive_preparing_journal_and_ack and retain custody of the lock until
/// this call transfers it into the returned journal or error.
pub unsafe fn adopt_preparing_journal_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    transaction_id: &str,
    lock: std::os::fd::OwnedFd,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    unsafe {
        adopt_journal_at_state_and_ack(
            socket,
            root,
            cgroup,
            transaction_id,
            crate::transaction_record::State::Preparing,
            lock,
        )
    }
}

unsafe fn adopt_journal_at_state_and_ack(
    socket: &std::os::unix::net::UnixDatagram,
    root: &std::path::Path,
    cgroup: &Cgroup,
    transaction_id: &str,
    expected: crate::transaction_record::State,
    lock: std::os::fd::OwnedFd,
) -> Result<crate::transaction_record::ProtectedJournal, JournalHandoffError> {
    // SAFETY: the caller authenticates the transferred lock and protected path.
    let journal = unsafe { crate::transaction_record::ProtectedJournal::adopt_lock(root, lock) }
        .map_err(JournalHandoffError::Adopt)?;
    let validation = (|| {
        let head = journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id || head.state != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guardian journal does not match expected transaction and phase",
            ));
        }
        journal.verify_cgroup_identity(cgroup)?;
        if socket.send(b"A")? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "guardian journal acknowledgement failed",
            ));
        }
        Ok(())
    })();
    match validation {
        Ok(()) => Ok(journal),
        Err(error) => Err(JournalHandoffError::Retained { error, journal }),
    }
}

/// Retains the live handles associated with an interrupted transaction.
///
/// This is an ownership container for already established authority, not a
/// launcher, authentication mechanism, restart protocol, or cleanup permit.
/// Dropping it closes its handles and does not stop or recover the transaction.
#[must_use = "retain transaction authority until an independent recovery owner takes over"]
pub struct GuardianTransaction {
    journal: crate::transaction_record::ProtectedJournal,
    cgroup: Cgroup,
    owner_pidfd: std::os::fd::OwnedFd,
    storage_parent: std::path::PathBuf,
    unknown_attempted: bool,
}

impl GuardianTransaction {
    /// Bundle independently established live transaction authority.
    ///
    /// # Safety
    /// The caller must authenticate and protect the journal, storage path,
    /// cgroup and pidfd as belonging to the same transaction. The cgroup must
    /// satisfy its dedicated ownership and migration requirements. Another
    /// recovery authority must outlive this guardian. This association is not
    /// persisted or verified by this constructor; call `verify_cgroup_identity`
    /// and resolve any ambiguous publication before relying on its observation.
    pub unsafe fn new(
        journal: crate::transaction_record::ProtectedJournal,
        cgroup: Cgroup,
        owner_pidfd: std::os::fd::OwnedFd,
        storage_parent: std::path::PathBuf,
    ) -> Self {
        Self {
            journal,
            cgroup,
            owner_pidfd,
            storage_parent,
            unknown_attempted: false,
        }
    }

    /// Observe the protected journal while retaining the other handles.
    pub fn journal_head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.journal.head()
    }

    /// Compare the retained cgroup with the protected journal association.
    /// This observation neither authenticates it nor resolves an ambiguous
    /// publication; it grants no cleanup, execution or inspection authority.
    pub fn verify_cgroup_identity(&self) -> io::Result<()> {
        self.journal.verify_cgroup_identity(&self.cgroup)
    }

    /// Observe cgroup population; this is not proof of mount quiescence.
    pub fn cgroup_populated(&self) -> io::Result<bool> {
        self.cgroup.populated()
    }

    /// Monitor the owner and attempt cgroup termination, retaining all handles
    /// even if monitoring or termination fails. This does not reap children.
    pub fn monitor_owner(&self, timeout: Duration) -> io::Result<()> {
        self.verify_cgroup_identity()?;
        monitor_owner_pidfd(&self.cgroup, &self.owner_pidfd, timeout)
    }

    /// Wait for the retained owner to exit without changing the cgroup.
    /// The caller must retain independent process and storage recovery authority.
    pub fn wait_for_owner_exit(&self, timeout: Duration) -> io::Result<()> {
        self.verify_cgroup_identity()?;
        validate_owner_pidfd(&self.owner_pidfd)?;
        monitor_validated_owner_pidfd(&self.owner_pidfd, timeout)
    }

    /// Observe the owner and protected launcher without changing either.
    pub fn wait_for_owner_or_launcher(
        &self,
        launcher: &std::os::fd::OwnedFd,
        timeout: Duration,
    ) -> io::Result<GuardianLiveness> {
        self.verify_cgroup_identity()?;
        wait_for_owner_or_launcher(&self.owner_pidfd, launcher, timeout)
    }

    /// Fence the exact owner and terminate its dedicated payload cgroup.
    /// The caller must separately reconcile journal state and retain storage.
    ///
    /// # Safety
    /// The caller must authenticate the owner and cgroup association, exclude
    /// unrelated writers and migration, and retain independent recovery if
    /// this guardian dies. Success is not proof of mount quiescence.
    pub unsafe fn fence_owner_after_monitored_exit(&self, timeout: Duration) -> io::Result<()> {
        self.verify_cgroup_identity()?;
        // SAFETY: the caller accepts the same protected association contract.
        unsafe { fence_guardian_owner(&self.cgroup, &self.owner_pidfd, timeout) }
    }

    /// Retain the protected lock without authorizing any state transition.
    pub fn hold_recovery_authority(&self) -> ! {
        loop {
            std::thread::park();
        }
    }

    /// Attempt owner recovery and record an unresolved execution separately.
    /// Both results and all retained handles remain available on failure.
    /// A failed cleanup still attempts unknown publication.
    ///
    /// # Safety
    /// The caller must protect and authenticate the journal, owner and cgroup,
    /// establish that execution is unresolved, prevent further owner publication,
    /// exclude other writers, and
    /// resolve earlier ambiguous publications. A cleanup observation is not
    /// proof of mount quiescence or authority to discard transaction data.
    pub unsafe fn recover_and_record_unknown(
        &mut self,
        timeout: Duration,
    ) -> GuardianUnknownEvidence {
        let recovery = if self.unknown_attempted {
            Err(io::Error::other(
                "unknown outcome already attempted; retain recovery authority",
            ))
        } else {
            self.monitor_owner(timeout)
        };
        let publication = if self.unknown_attempted {
            Err(
                io::Error::other("unknown outcome already attempted; retain recovery authority")
                    .into(),
            )
        } else {
            self.unknown_attempted = true;
            match self
                .verify_cgroup_identity()
                .and_then(|_| validate_owner_pidfd(&self.owner_pidfd))
            {
                Ok(()) => unsafe {
                    self.journal
                        .append(crate::transaction_record::State::ExecutionUnknown)
                },
                Err(error) => Err(error.into()),
            }
        };
        GuardianUnknownEvidence {
            recovery,
            publication,
        }
    }

    /// Inspect the interrupted layers while retaining the guardian handles.
    ///
    /// # Safety
    /// The caller must independently satisfy every requirement of
    /// [`crate::storage::inspect_interrupted_btrfs_pair`], including protected
    /// paths and quiescence. Monitoring success alone is not sufficient.
    pub unsafe fn inspect_interrupted(
        &mut self,
    ) -> io::Result<crate::storage::PairedInspection<'_>> {
        self.verify_cgroup_identity()?;
        // SAFETY: the caller accepts the same inspection obligations.
        unsafe {
            crate::storage::inspect_interrupted_btrfs_pair(&self.storage_parent, &mut self.journal)
        }
    }
}

/// Separate process cleanup and unknown-outcome publication observations.
#[must_use = "inspect both recovery and publication outcomes"]
pub struct GuardianUnknownEvidence {
    pub recovery: io::Result<()>,
    pub publication:
        Result<crate::transaction_record::Record, crate::transaction_record::PublishError>,
}

/// A separate watchdog process and independently retained recovery cgroup.
///
/// This wrapper only supervises an already implemented watchdog executable; it
/// does not make an arbitrary command into a watchdog or authorize execution.
#[must_use = "wait for the watchdog and retain recovery state on failure"]
pub struct WatchdogProcess {
    child: Child,
    cgroup: Cgroup,
    unwind_recovery_error: Option<io::Error>,
    unwind_recovery_evidence: Option<WatchdogUnwindRecoveryEvidence>,
}

/// Keeps the outer watchdog and adopted journal lock together during recovery.
/// Dropping this value does not stop processes or establish storage quiescence.
#[must_use = "retain journal and watchdog authority through independent recovery"]
pub struct OuterGuardianRecovery {
    watchdog: WatchdogProcess,
    journal: crate::transaction_record::ProtectedJournal,
    unknown_publication_attempted: bool,
}

/// Keeps a watchdog and transaction recovery handles together across failures.
/// Dropping it neither stops processes nor establishes storage quiescence.
#[must_use = "retain independent recovery authority until transaction recovery is complete"]
pub struct OuterTransactionRecovery {
    watchdog: WatchdogProcess,
    transaction: GuardianTransaction,
}

impl OuterTransactionRecovery {
    /// Bundle independently established outer and transaction authority.
    ///
    /// # Safety
    /// The caller must protect and authenticate all handles as belonging to
    /// the same transaction, retain the journal lock before payload release,
    /// coordinate exclusive ownership, and retain further recovery authority
    /// if this owner dies. The watchdog and workload cgroups may be distinct.
    /// This does not establish those conditions or mount quiescence.
    pub unsafe fn new(watchdog: WatchdogProcess, transaction: GuardianTransaction) -> Self {
        Self {
            watchdog,
            transaction,
        }
    }

    /// Recover the watchdog without discarding the transaction handles.
    /// The separate result does not authorize storage inspection or cleanup.
    pub fn wait_and_recover(&mut self, timeout: Duration) -> WatchdogRecoveryEvidence {
        self.watchdog.wait_and_recover_evidence(timeout)
    }

    /// Borrow the retained transaction for independently authorized recovery.
    pub fn transaction(&mut self) -> &mut GuardianTransaction {
        &mut self.transaction
    }

    /// Transfer both retained owners without authorizing cleanup.
    pub fn into_parts(self) -> (WatchdogProcess, GuardianTransaction) {
        (self.watchdog, self.transaction)
    }
}

impl OuterGuardianRecovery {
    /// Bundle independently established outer recovery handles.
    ///
    /// # Safety
    /// The caller must protect and authenticate the journal, watchdog and
    /// dedicated cgroup as the same transaction, retain the adopted lock
    /// before any payload release, and retain further recovery authority if
    /// this outer owner dies. The handles must not be used concurrently by
    /// another owner without explicit lifecycle coordination. This constructor
    /// does not establish those conditions or prove mount quiescence.
    pub unsafe fn new(
        watchdog: WatchdogProcess,
        journal: crate::transaction_record::ProtectedJournal,
    ) -> Self {
        Self {
            watchdog,
            journal,
            unknown_publication_attempted: false,
        }
    }

    /// Observe the journal without relinquishing its lock.
    pub fn journal_head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.journal.head()
    }

    /// Wait for the guardian and attempt cgroup cleanup, preserving separate
    /// outcomes and both handles on error. This neither reaps unrelated
    /// descendants nor establishes mount or storage quiescence.
    pub fn wait_and_recover(&mut self, timeout: Duration) -> WatchdogRecoveryEvidence {
        self.watchdog.wait_and_recover_evidence(timeout)
    }

    /// Attempt guardian recovery and record an unresolved execution.
    /// The two outcomes remain separate, and all owned handles remain held.
    /// Publication is attempted once; even a pre-publication error requires
    /// independent inspection before another attempt or state transition.
    ///
    /// # Safety
    /// In addition to `new` requirements, the caller must establish that the
    /// execution outcome is unresolved even if the journal still says
    /// preparing, protect journal and cgroup paths,
    /// exclude other writers, and resolve any earlier ambiguous publication.
    /// This operation neither proves guardian death nor authorizes cleanup,
    /// unmount, rollback, or a later journal transition.
    pub unsafe fn recover_and_record_unknown(&mut self, timeout: Duration) -> OuterUnknownEvidence {
        let recovery = self.watchdog.wait_and_recover_evidence(timeout);
        // SAFETY: the caller accepts the unresolved outcome and journal obligations.
        unknown_evidence_with(
            recovery,
            &mut self.unknown_publication_attempted,
            || unsafe {
                self.journal
                    .append(crate::transaction_record::State::ExecutionUnknown)
            },
        )
    }

    /// Return the still-owned handles without authorizing any cleanup.
    pub fn into_parts(self) -> (WatchdogProcess, crate::transaction_record::ProtectedJournal) {
        (self.watchdog, self.journal)
    }
}

/// Independent recovery and durable-publication outcomes for an unknown run.
#[must_use = "inspect recovery and publication separately"]
pub struct OuterUnknownEvidence {
    pub recovery: WatchdogRecoveryEvidence,
    pub publication:
        Result<crate::transaction_record::Record, crate::transaction_record::PublishError>,
}

fn unknown_evidence_with(
    recovery: WatchdogRecoveryEvidence,
    attempted: &mut bool,
    publish: impl FnOnce() -> Result<
        crate::transaction_record::Record,
        crate::transaction_record::PublishError,
    >,
) -> OuterUnknownEvidence {
    let publication = if *attempted {
        Err(io::Error::other(
            "unknown outcome publication already attempted; retain and inspect journal",
        )
        .into())
    } else {
        *attempted = true;
        publish()
    };
    OuterUnknownEvidence {
        recovery,
        publication,
    }
}

/// Owns the watchdog and its private result channel for one trusted copy.
/// Dropping this value does not terminate processes or unmount storage.
#[must_use = "retain the owner until all process and storage recovery is complete"]
pub struct TrustedCopyOwner {
    watchdog: WatchdogProcess,
    result: std::os::unix::net::UnixStream,
    result_attempted: bool,
}

/// Keeps caller-owned storage borrowed while copy-process recovery is in progress.
/// Dropping this value does not stop processes or unmount storage.
///
/// The borrow prevents concurrent access while this value remains live; it does
/// not prevent the caller from dropping or splitting the owner prematurely.
///
/// ```compile_fail
/// # fn example(copy: backwrap::supervisor_recovery::TrustedCopyOwner, storage: &mut Vec<u8>) {
/// let owner = unsafe { backwrap::supervisor_recovery::RetainedCopyStorage::new(copy, storage) };
/// storage.clear();
/// drop(owner);
/// # }
/// ```
#[must_use = "retain the owner and storage until independent recovery is complete"]
pub struct RetainedCopyStorage<'a, T> {
    copy: TrustedCopyOwner,
    storage: &'a mut T,
}

impl<'a, T> RetainedCopyStorage<'a, T> {
    /// Couple an existing copy owner to its caller-protected storage handle.
    /// This does not verify that the copy actually accesses this storage.
    ///
    /// # Safety
    /// The caller must protect the storage, mount and paths, prevent cgroup
    /// migration, and retain independent recovery authority if either owner
    /// dies. No result or recovery observation alone authorizes unmounting.
    pub unsafe fn new(copy: TrustedCopyOwner, storage: &'a mut T) -> Self {
        Self { copy, storage }
    }

    /// Observe the copy result once, preserving both handles on every return.
    pub fn wait(&mut self, timeout: Duration) -> io::Result<WatchdogResultEvidence> {
        self.copy.wait(timeout)
    }

    /// Retry process recovery without consuming a possibly partial result.
    pub fn recover(&mut self, timeout: Duration) -> WatchdogRecoveryEvidence {
        self.copy.recover(timeout)
    }

    /// Recover both handles without authorizing storage cleanup or publication.
    pub fn into_parts(self) -> (TrustedCopyOwner, &'a mut T) {
        (self.copy, self.storage)
    }
}

impl TrustedCopyOwner {
    /// Spawn using a duplicate cgroup handle while the caller retains recovery
    /// authority even when descriptor setup or watchdog spawn fails.
    ///
    /// # Safety
    /// The caller must meet `spawn` requirements, coordinate exclusive access
    /// to the retained cgroup, and preserve storage independently. A returned
    /// owner or retained cgroup does not prove process or mount quiescence.
    /// The consumed command must be fresh and must not already contain stale
    /// pre-exec hooks; this call installs its own temporary descriptor hook.
    ///
    /// ```compile_fail
    /// # fn example(mut command: std::process::Command, group: &backwrap::process_lifecycle::Cgroup) {
    /// let _ = unsafe { backwrap::supervisor_recovery::TrustedCopyOwner::spawn_with_retained_cgroup(command, group) };
    /// let _ = command.spawn();
    /// # }
    /// ```
    pub unsafe fn spawn_with_retained_cgroup(
        command: std::process::Command,
        cgroup: &Cgroup,
    ) -> io::Result<Self> {
        let owned = cgroup.try_clone()?;
        // SAFETY: the caller accepts the same watchdog and cgroup obligations.
        unsafe { Self::spawn(command, owned) }
    }

    /// Spawn the trusted copy watchdog with two retained directory handles.
    ///
    /// # Safety
    /// Meet `spawn_with_retained_cgroup` requirements. Both directories must
    /// remain stable and uniquely owned until the watchdog has been spawned.
    /// The command must be fresh and contain no existing pre-exec hooks.
    ///
    /// ```compile_fail
    /// # fn example(command: std::process::Command, group: &backwrap::process_lifecycle::Cgroup, a: &std::fs::File, b: &std::fs::File) {
    /// let _ = unsafe { backwrap::supervisor_recovery::TrustedCopyOwner::spawn_with_copy_directories(command, group, [a, b]) };
    /// let _ = command.spawn();
    /// # }
    /// ```
    pub unsafe fn spawn_with_copy_directories(
        mut command: std::process::Command,
        cgroup: &Cgroup,
        directories: [&std::fs::File; 2],
    ) -> io::Result<Self> {
        use std::os::unix::process::CommandExt;
        let owned = cgroup.try_clone()?;
        let fds = directories.map(AsRawFd::as_raw_fd);
        if fds[0] < 3 || fds[1] < 3 || fds[0] == fds[1] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid copy directory descriptors",
            ));
        }
        let (parent, child) = std::os::unix::net::UnixStream::pair()?;
        let result_fd = child.as_raw_fd();
        command.env("BACKWRAP_WATCHDOG_RESULT_FD", result_fd.to_string());
        // SAFETY: this is a fresh command, and all selected descriptors remain open through spawn.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in [result_fd, fds[0], fds[1]] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        // SAFETY: the caller accepts watchdog and cgroup lifecycle obligations.
        let watchdog = unsafe { WatchdogProcess::spawn(&mut command, owned) }?;
        drop(child);
        Ok(Self {
            watchdog,
            result: parent,
            result_attempted: false,
        })
    }

    /// Start a trusted watchdog outside the copy cgroup. The watchdog must run
    /// the gated trusted-copy protocol and send its outcome on the result channel.
    /// On spawn failure no owner is returned and no copy may have been started.
    ///
    /// # Safety
    /// The caller must satisfy `WatchdogProcess::spawn_with_result`, protect the
    /// dedicated cgroup and all paths, prevent migration, and retain independent
    /// recovery authority if this owner or watchdog dies. This is not a sandbox.
    /// The consumed command must be fresh and must not already contain stale
    /// pre-exec hooks; this call installs its own temporary descriptor hook.
    pub unsafe fn spawn(command: std::process::Command, cgroup: Cgroup) -> io::Result<Self> {
        // SAFETY: the caller supplies the watchdog and cgroup ownership contract.
        let (watchdog, result) = unsafe { WatchdogProcess::spawn_with_result(command, cgroup) }?;
        Ok(Self {
            watchdog,
            result,
            result_attempted: false,
        })
    }

    /// Wait once for result and cleanup. The returned observations are not an
    /// unmount authorization. The owner remains live even when cleanup fails.
    pub fn wait(&mut self, timeout: Duration) -> io::Result<WatchdogResultEvidence> {
        if self.result_attempted {
            return Err(io::Error::other(
                "copy result was already attempted; retain the owner and recover",
            ));
        }
        self.result_attempted = true;
        Ok(self
            .watchdog
            .wait_result_and_recover_evidence(&mut self.result, timeout))
    }

    /// Retry process recovery without consuming or reinterpreting a possibly
    /// partial result frame. An error retains the owner for a later attempt.
    pub fn recover(&mut self, timeout: Duration) -> WatchdogRecoveryEvidence {
        self.watchdog.wait_and_recover_evidence(timeout)
    }
}

/// Separate observations from one watchdog wait and cgroup cleanup attempt.
///
/// A successful cgroup cleanup is only a point-in-time kernel observation; it
/// does not prove child reaping, mount quiescence, or protection from migration.
#[must_use = "inspect both watchdog and cgroup recovery outcomes"]
pub struct WatchdogRecoveryEvidence {
    /// The original watchdog wait result; a timeout remains an error even if
    /// a subsequent forced termination succeeds.
    pub wait: io::Result<std::process::ExitStatus>,
    /// An error while confirming termination. `None` alone does not establish
    /// that termination was attempted or that the child was reaped.
    pub termination_error: Option<io::Error>,
    /// Exit status observed while reaping this direct watchdog child. This is
    /// present after successful forced reaping even if the original wait failed;
    /// it says nothing about descendants, cgroup containment or mount users.
    pub reaped_status: Option<std::process::ExitStatus>,
    /// The cgroup kill and empty-observation result.
    pub cgroup_cleanup: io::Result<()>,
}

/// Separate observations from the first exchange and recovery attempt.
///
/// These are diagnostic observations from trusted, exclusively owned handles,
/// not an authorization to unmount or discard transaction state.
#[must_use = "inspect the exchange, recovery, and watchdog-result outcomes"]
pub struct WatchdogExchangeEvidence {
    /// Whether the observed-exec publication and acknowledgement succeeded.
    pub exchange: io::Result<()>,
    /// The direct watchdog and cgroup recovery observations.
    pub recovery: WatchdogRecoveryEvidence,
    /// Watchdog result, present only when waiting and cleanup succeeded and the
    /// watchdog exited successfully. A failed result is separate from cleanup.
    pub watchdog_result: Option<io::Result<WatchdogOutcome>>,
}

impl WatchdogExchangeEvidence {
    /// Return an outcome only when the exchange, direct-child wait and reap,
    /// and cgroup cleanup observations all completed consistently.
    ///
    /// This does not authenticate the result, establish mount quiescence,
    /// prevent later cgroup migration, or authorize finalization or recovery.
    pub fn completed_outcome(&self) -> io::Result<&WatchdogOutcome> {
        use std::os::unix::process::ExitStatusExt;

        let recovery = &self.recovery;
        if self.exchange.is_err()
            || !matches!((&recovery.wait, &recovery.reaped_status),
                (Ok(wait), Some(reaped)) if wait.success() && wait == reaped)
            || recovery.termination_error.is_some()
            || recovery.cgroup_cleanup.is_err()
        {
            return Err(io::Error::other(
                "launch observations are incomplete; retain recovery authority",
            ));
        }
        match self.watchdog_result.as_ref() {
            Some(Ok(outcome))
                if [outcome.payload_status, outcome.worker_status]
                    .into_iter()
                    .map(ExitStatusExt::into_raw)
                    .all(|status| libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) =>
            {
                Ok(outcome)
            }
            _ => Err(io::Error::other(
                "payload outcome is unknown; retain recovery authority",
            )),
        }
    }
}

/// Separate observations from watchdog recovery and its terminal payload result.
/// Neither observation alone authorizes unmounting or proves crash recovery.
#[must_use = "inspect both watchdog recovery and payload result"]
pub struct WatchdogResultEvidence {
    pub recovery: WatchdogRecoveryEvidence,
    /// Present only when direct watchdog wait and cgroup cleanup succeeded.
    /// A missing or malformed frame is returned as an error, not success.
    pub watchdog_result: Option<io::Result<WatchdogOutcome>>,
}

fn result_evidence(
    recovery: WatchdogRecoveryEvidence,
    receive: impl FnOnce() -> io::Result<WatchdogOutcome>,
) -> WatchdogResultEvidence {
    let watchdog_result = recovery.watchdog_result_permitted().then(receive);
    WatchdogResultEvidence {
        recovery,
        watchdog_result,
    }
}

/// Observations retained after a publication callback unwinds.
/// These do not establish quiescence or authorize storage cleanup.
#[must_use = "inspect watchdog and cgroup recovery separately"]
pub struct WatchdogUnwindRecoveryEvidence {
    /// Direct-child wait and cgroup cleanup observations.
    pub recovery: WatchdogRecoveryEvidence,
    /// Watchdog outcome read after successful recovery and a successful exit.
    pub watchdog_result: Option<io::Result<WatchdogOutcome>>,
}

impl WatchdogRecoveryEvidence {
    fn watchdog_result_permitted(&self) -> bool {
        matches!((&self.wait, &self.termination_error, &self.cgroup_cleanup),
            (Ok(status), None, Ok(())) if status.success())
    }

    fn into_result(self) -> io::Result<std::process::ExitStatus> {
        let result = match (self.wait, self.cgroup_cleanup) {
            (Ok(status), Ok(())) => Ok(status),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(io::Error::new(
                error.kind(),
                format!("watchdog wait failed: {error}; cgroup cleanup also failed: {cleanup}"),
            )),
        };
        match (result, self.termination_error) {
            (Err(error), Some(termination)) => Err(io::Error::new(
                error.kind(),
                format!(
                    "{error}; watchdog termination not confirmed: {termination}; retain cgroup for recovery"
                ),
            )),
            (Ok(_), Some(termination)) => Err(io::Error::other(format!(
                "watchdog termination not confirmed: {termination}; retain cgroup for recovery"
            ))),
            (result, None) => result,
        }
    }
}

impl WatchdogProcess {
    #[cfg(test)]
    pub(crate) fn test_child_id(&self) -> u32 {
        self.child.id()
    }

    /// Spawn with an additional private owner-lifetime channel. The caller
    /// must keep the returned endpoint exclusively owned for the entire run.
    ///
    /// # Safety
    /// Meet `spawn_with_result_and_exec_channel` obligations and ensure the
    /// lifetime endpoint is never duplicated, inherited or leaked. Closure
    /// is only a liveness signal, not proof of durable transaction recovery.
    pub unsafe fn spawn_with_lifetime_channel(
        command: std::process::Command,
        cgroup: Cgroup,
    ) -> io::Result<(
        Self,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )> {
        let (parent, child) = std::os::unix::net::UnixStream::pair()?;
        // SAFETY: the caller accepts the same watchdog ownership contract.
        let (watchdog, result, event) =
            unsafe { Self::spawn_with_supplied_lifetime_channel(command, cgroup, child) }?;
        Ok((watchdog, result, event, parent))
    }

    /// Spawn with an already connected watchdog-side lifetime endpoint.
    /// This permits the sole writer to be monitored before the watchdog starts.
    ///
    /// # Safety
    /// Meet `spawn_with_lifetime_channel` obligations. The caller must ensure
    /// the supplied endpoint is connected to its exclusive, already-monitored
    /// writer, and independently recover on monitor, spawn, or owner failure.
    pub unsafe fn spawn_with_supplied_lifetime_channel(
        mut command: std::process::Command,
        cgroup: Cgroup,
        child: std::os::unix::net::UnixStream,
    ) -> io::Result<(
        Self,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )> {
        use std::os::unix::process::CommandExt;
        let fd = child.as_raw_fd();
        command.env("BACKWRAP_WATCHDOG_LIFETIME_FD", fd.to_string());
        // SAFETY: this pre-exec closure only changes the lifetime descriptor.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // SAFETY: the caller accepts the same watchdog ownership contract.
        let (watchdog, result, event) =
            unsafe { Self::spawn_with_result_and_exec_channel(command, cgroup) }?;
        drop(child);
        Ok((watchdog, result, event))
    }

    /// Spawn a trusted watchdog with separate result and exec-event channels.
    /// The caller retains the event channel and must complete its exchange
    /// before waiting for the result, or recover on any ambiguous failure.
    ///
    /// # Safety
    /// The caller must meet `spawn_with_result` requirements and invoke only a
    /// trusted watchdog that uniquely owns and never leaks the event channel.
    /// The consumed command must be fresh and must not already contain stale
    /// pre-exec hooks; this call installs temporary descriptor hooks.
    ///
    /// ```compile_fail
    /// # fn example(mut command: std::process::Command, group: backwrap::process_lifecycle::Cgroup) {
    /// let _ = unsafe { backwrap::supervisor_recovery::WatchdogProcess::spawn_with_result_and_exec_channel(command, group) };
    /// let _ = command.spawn();
    /// # }
    /// ```
    pub unsafe fn spawn_with_result_and_exec_channel(
        mut command: std::process::Command,
        cgroup: Cgroup,
    ) -> io::Result<(
        Self,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )> {
        use std::os::unix::process::CommandExt;
        let (parent, child) = std::os::unix::net::UnixStream::pair()?;
        let fd = child.as_raw_fd();
        command.env("BACKWRAP_WATCHDOG_EXEC_FD", fd.to_string());
        // SAFETY: this pre-exec closure only changes the event descriptor.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // SAFETY: the caller provides the required watchdog ownership.
        let (watchdog, result) = unsafe { Self::spawn_with_result(command, cgroup) }?;
        drop(child);
        Ok((watchdog, result, parent))
    }

    /// Spawn a watchdog with a private result channel inherited by that process.
    ///
    /// # Safety
    /// The caller must meet `spawn` requirements and invoke only a trusted
    /// watchdog that sends one result and does not leak the result descriptor.
    /// The consumed command must be fresh and must not already contain stale
    /// pre-exec hooks; channel setup installs a temporary descriptor hook.
    ///
    /// ```compile_fail
    /// # fn example(mut command: std::process::Command, group: backwrap::process_lifecycle::Cgroup) {
    /// let _ = unsafe { backwrap::supervisor_recovery::WatchdogProcess::spawn_with_result(command, group) };
    /// let _ = command.spawn();
    /// # }
    /// ```
    pub unsafe fn spawn_with_result(
        mut command: std::process::Command,
        cgroup: Cgroup,
    ) -> io::Result<(Self, std::os::unix::net::UnixStream)> {
        use std::os::unix::process::CommandExt;
        let (parent, child) = std::os::unix::net::UnixStream::pair()?;
        let fd = child.as_raw_fd();
        command.env("BACKWRAP_WATCHDOG_RESULT_FD", fd.to_string());
        // SAFETY: this pre-exec closure only changes the result descriptor.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // SAFETY: the caller provides the required watchdog ownership.
        let watchdog = unsafe { Self::spawn(&mut command, cgroup) }?;
        drop(child);
        Ok((watchdog, parent))
    }

    /// Verify watchdog termination and cgroup cleanup before reading its result.
    pub fn wait_result_and_recover(
        &mut self,
        channel: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
    ) -> io::Result<WatchdogOutcome> {
        let status = self.wait_and_recover(timeout)?;
        if !status.success() {
            return Err(io::Error::other(format!("watchdog failed: {status}")));
        }
        receive_watchdog_outcome(channel, timeout)
    }

    /// Collect separate recovery and result observations without consuming the
    /// watchdog owner. On any ambiguity retain the owner and storage for
    /// independent recovery. The timeout applies per operation, not globally.
    /// This does not prove mount quiescence, migration prevention, or recovery
    /// of descendants that escaped the caller-protected cgroup.
    pub fn wait_result_and_recover_evidence(
        &mut self,
        channel: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
    ) -> WatchdogResultEvidence {
        result_evidence(self.wait_and_recover_evidence(timeout), || {
            receive_watchdog_outcome(channel, timeout)
        })
    }

    /// Complete a launch-bound publication exchange and attempt watchdog and
    /// cgroup recovery on return or callback unwind. On failure the caller must
    /// retain any mount and journal: publication and cleanup may be ambiguous.
    /// The callback must be bounded and must not consume wait state; its runtime
    /// cannot be enforced here. `timeout` is per operation, not a total deadline.
    /// Abort-mode panics and process termination cannot be recovered here.
    /// If the callback unwinds, the original panic resumes after recovery is
    /// attempted. Callers must independently recover and confirm quiescence
    /// after every unwind, even if `unwind_recovery_error` returns `None`.
    /// A reported error does not distinguish failure to obtain the watchdog
    /// result from failure of cgroup cleanup.
    pub fn exchange_exec_and_wait_result(
        &mut self,
        event: &mut std::os::unix::net::UnixStream,
        result: &mut std::os::unix::net::UnixStream,
        nonce: [u8; 16],
        timeout: Duration,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<WatchdogOutcome> {
        let evidence =
            self.exchange_exec_and_wait_result_evidence(event, result, nonce, timeout, publish);
        let outcome = match evidence.recovery.into_result() {
            Ok(status) if status.success() => evidence
                .watchdog_result
                .expect("successful wait reads watchdog result"),
            Ok(status) => Err(io::Error::other(format!("watchdog failed: {status}"))),
            Err(error) => Err(error),
        };
        match (evidence.exchange, outcome) {
            (Ok(()), outcome) => outcome,
            (Err(error), Ok(_)) => Err(error),
            (Err(error), Err(recovery)) => Err(io::Error::other(format!(
                "exec exchange failed: {error}; watchdog recovery failed: {recovery}"
            ))),
        }
    }

    /// Perform the same exchange as [`Self::exchange_exec_and_wait_result`],
    /// preserving separate observations from its first recovery attempt.
    /// A callback panic resumes after attempted recovery; in that case use the
    /// existing conservative unwind contract and independently recover.
    pub fn exchange_exec_and_wait_result_evidence(
        &mut self,
        event: &mut std::os::unix::net::UnixStream,
        result: &mut std::os::unix::net::UnixStream,
        nonce: [u8; 16],
        timeout: Duration,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> WatchdogExchangeEvidence {
        let exchange = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            receive_exec_observed_and_ack(event, nonce, timeout, publish)
        }));
        // Closing the event channel on an ambiguous exchange wakes a watchdog
        // waiting for an acknowledgement before recovery is attempted.
        if !matches!(&exchange, Ok(Ok(()))) {
            let _ = event.shutdown(std::net::Shutdown::Both);
        }
        let recovery = self.wait_and_recover_evidence(timeout);
        let watchdog_result = recovery
            .watchdog_result_permitted()
            .then(|| receive_watchdog_outcome(result, timeout));
        match exchange {
            Ok(exchange) => WatchdogExchangeEvidence {
                exchange,
                recovery,
                watchdog_result,
            },
            Err(panic) => {
                let result = match (&recovery.wait, &recovery.termination_error, &recovery.cgroup_cleanup, &watchdog_result) {
                    (Ok(status), None, Ok(()), Some(Ok(_))) if status.success() => None,
                    (Ok(status), None, Ok(()), Some(Err(error))) if status.success() => Some((error.kind(), error.to_string())),
                    (Ok(status), None, Ok(()), _) if !status.success() => Some((io::ErrorKind::Other, format!("watchdog failed: {status}"))),
                    _ => Some((io::ErrorKind::Other, "watchdog recovery failed during callback unwind; inspect structured evidence and retain recovery authority".to_owned())),
                };
                if let Some((kind, message)) = result {
                    self.unwind_recovery_error = Some(io::Error::new(kind, message));
                }
                self.unwind_recovery_evidence = Some(WatchdogUnwindRecoveryEvidence {
                    recovery,
                    watchdog_result,
                });
                std::panic::resume_unwind(panic)
            }
        }
    }

    /// Return an error reported while waiting for the watchdog or recovering
    /// after a callback unwind. Errors persist across later exchanges, but a
    /// subsequent unwind may replace one error with another. An error does not
    /// distinguish watchdog-result failure from cgroup-cleanup failure. The
    /// absence of an error is not proof of child, descendant, or mount cleanup;
    /// callers must independently recover and confirm quiescence after every
    /// callback unwind regardless of this value.
    pub fn unwind_recovery_error(&self) -> Option<&io::Error> {
        self.unwind_recovery_error.as_ref()
    }

    /// Return the most recent unwind recovery observations, if any. Later
    /// successful exchanges do not clear them; a later unwind replaces them.
    /// As with the combined error, independently establish quiescence after
    /// every unwind, even when all observed operations report success.
    pub fn unwind_recovery_evidence(&self) -> Option<&WatchdogUnwindRecoveryEvidence> {
        self.unwind_recovery_evidence.as_ref()
    }

    /// Spawn a trusted watchdog executable as a separate process.
    ///
    /// # Safety
    /// The caller must exclusively own the cgroup, watchdog child and all wait
    /// state, prevent SIGCHLD auto-reaping and competing waiters from before
    /// spawn through reaping, and keep the watchdog outside the target cgroup.
    /// The watchdog must not release a payload until independently established
    /// containment and recovery authority are available. This wrapper cannot
    /// reap descendants that are not its own children.
    pub unsafe fn spawn(command: &mut std::process::Command, cgroup: Cgroup) -> io::Result<Self> {
        Ok(Self {
            child: command.spawn()?,
            cgroup,
            unwind_recovery_error: None,
            unwind_recovery_evidence: None,
        })
    }

    /// Wait for watchdog termination and always attempt cgroup cleanup.
    /// A failed cleanup is returned and is never evidence of quiescence. If
    /// both waiting and cleanup fail, the error message includes both errors.
    /// The child remains owned by this value when it could not be reaped.
    pub fn wait_and_recover(&mut self, timeout: Duration) -> io::Result<std::process::ExitStatus> {
        self.wait_and_recover_evidence(timeout).into_result()
    }

    /// Attempt watchdog waiting and cgroup cleanup, preserving both outcomes.
    /// Callers must still retain recovery authority and establish all required
    /// process, mount and storage conditions independently.
    pub fn wait_and_recover_evidence(&mut self, timeout: Duration) -> WatchdogRecoveryEvidence {
        wait_and_recover_evidence_with(
            &mut self.child,
            timeout,
            |child| {
                // SAFETY: the constructor requires exclusive child ownership and waits.
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(child) }
            },
            |timeout| self.cgroup.terminate_and_wait(timeout),
        )
    }
}

#[cfg(test)]
fn wait_and_recover_with(
    child: &mut Child,
    timeout: Duration,
    open: impl FnOnce(&Child) -> io::Result<crate::pidfd_lifecycle::ChildIdentity>,
    cleanup: impl FnOnce(Duration) -> io::Result<()>,
) -> io::Result<std::process::ExitStatus> {
    wait_and_recover_evidence_with(child, timeout, open, cleanup).into_result()
}

fn wait_and_recover_evidence_with(
    child: &mut Child,
    timeout: Duration,
    open: impl FnOnce(&Child) -> io::Result<crate::pidfd_lifecycle::ChildIdentity>,
    cleanup: impl FnOnce(Duration) -> io::Result<()>,
) -> WatchdogRecoveryEvidence {
    let mut termination_error = None;
    let mut reaped_status = None;
    let status = match child.try_wait() {
        Ok(Some(status)) => {
            reaped_status = Some(status);
            Ok(status)
        }
        Err(error) => {
            termination_error = Some(io::Error::other(format!(
                "cannot observe watchdog termination: {error}"
            )));
            Err(error)
        }
        Ok(None) => match open(child) {
            Ok(identity) => {
                let status = identity.wait(child, timeout);
                if let Ok(status) = status {
                    reaped_status = Some(status);
                }
                if status.is_err() {
                    let signal = identity.kill();
                    let waited = identity.wait(child, timeout);
                    match waited {
                        Ok(status) => {
                            reaped_status = Some(status);
                            if let Err(error) = signal {
                                if error.raw_os_error() != Some(libc::ESRCH) {
                                    termination_error = Some(error);
                                }
                            }
                        }
                        Err(error) => termination_error = Some(error),
                    }
                }
                status
            }
            Err(error) => {
                // The constructor guarantees this is an unreaped direct child and
                // excludes competing waiters and SIGCHLD auto-reaping. Its PID
                // therefore cannot be reused until this owner reaps it.
                let signal = child.kill();
                let started = Instant::now();
                let waited = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Ok(status),
                        Err(error) => break Err(error),
                        Ok(None) if started.elapsed() >= timeout => {
                            break Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "watchdog termination was not confirmed",
                            ));
                        }
                        Ok(None) => std::thread::sleep(
                            Duration::from_millis(10)
                                .min(timeout.saturating_sub(started.elapsed())),
                        ),
                    }
                };
                match waited {
                    Ok(status) => {
                        reaped_status = Some(status);
                        if let Err(signal_error) = signal {
                            if signal_error.raw_os_error() != Some(libc::ESRCH) {
                                termination_error = Some(signal_error);
                            }
                        }
                    }
                    Err(wait_error) => termination_error = Some(wait_error),
                }
                Err(error)
            }
        },
    };
    WatchdogRecoveryEvidence {
        wait: status,
        termination_error,
        reaped_status,
        cgroup_cleanup: cleanup(timeout),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn completed_outcome_requires_consistent_exchange_and_recovery() {
        use super::{WatchdogExchangeEvidence, WatchdogOutcome, WatchdogRecoveryEvidence};
        use std::{io, os::unix::process::ExitStatusExt};

        let status = |code| std::process::ExitStatus::from_raw(code << 8);
        let mut evidence = WatchdogExchangeEvidence {
            exchange: Ok(()),
            recovery: WatchdogRecoveryEvidence {
                wait: Ok(status(0)),
                termination_error: None,
                reaped_status: Some(status(0)),
                cgroup_cleanup: Ok(()),
            },
            watchdog_result: Some(Ok(WatchdogOutcome {
                payload_status: status(0),
                worker_status: status(0),
            })),
        };
        assert!(evidence.completed_outcome().unwrap().success());
        evidence
            .watchdog_result
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .payload_status = status(1);
        assert!(!evidence.completed_outcome().unwrap().success());
        for raw in [0x7f, 0xffff] {
            let outcome = evidence.watchdog_result.as_mut().unwrap().as_mut().unwrap();
            outcome.payload_status = std::process::ExitStatus::from_raw(raw);
            outcome.worker_status = status(0);
            assert!(evidence.completed_outcome().is_err());
            let outcome = evidence.watchdog_result.as_mut().unwrap().as_mut().unwrap();
            outcome.payload_status = status(0);
            outcome.worker_status = std::process::ExitStatus::from_raw(raw);
            assert!(evidence.completed_outcome().is_err());
        }
        let outcome = evidence.watchdog_result.as_mut().unwrap().as_mut().unwrap();
        outcome.payload_status = std::process::ExitStatus::from_raw(libc::SIGKILL);
        outcome.worker_status = status(0);
        assert!(!evidence.completed_outcome().unwrap().success());
        evidence.exchange = Err(io::Error::other("exchange"));
        assert!(evidence.completed_outcome().is_err());
        evidence.exchange = Ok(());
        evidence.recovery.wait = Err(io::Error::other("wait"));
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.wait = Ok(status(1));
        evidence.recovery.reaped_status = Some(status(1));
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.wait = Ok(status(0));
        evidence.recovery.reaped_status = Some(status(1));
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.reaped_status = None;
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.reaped_status = Some(status(0));
        evidence.recovery.termination_error = Some(io::Error::other("termination"));
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.termination_error = None;
        evidence.recovery.cgroup_cleanup = Err(io::Error::other("cleanup"));
        assert!(evidence.completed_outcome().is_err());
        evidence.recovery.cgroup_cleanup = Ok(());
        evidence.watchdog_result = None;
        assert!(evidence.completed_outcome().is_err());
        evidence.watchdog_result = Some(Err(io::Error::other("outcome")));
        assert!(evidence.completed_outcome().is_err());
    }

    #[test]
    fn nested_gate_deadline_and_failure_revoke_without_release() {
        use std::io::{ErrorKind, Read};
        use std::os::fd::OwnedFd;
        use std::time::Duration;

        for scenario in ["zero", "late", "failure", "panic", "success"] {
            let (read, write) = std::io::pipe().unwrap();
            let mut reader = std::fs::File::from(OwnedFd::from(read));
            let writer = std::fs::File::from(OwnedFd::from(write));
            let mut gate = crate::supervisor_gate::Gate::new(writer);
            let timeout = if scenario == "zero" {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::prepare_and_release_nested_gate(&mut gate, timeout, |_, remaining| {
                    assert!(!remaining.is_zero());
                    match scenario {
                        "zero" => panic!("zero deadline invoked preparation"),
                        "late" => std::thread::sleep(Duration::from_millis(150)),
                        "failure" => return Err(std::io::Error::other("preparation failed")),
                        "panic" => panic!("preparation panicked"),
                        _ => {}
                    }
                    Ok(())
                })
            }));
            match scenario {
                "zero" | "late" => {
                    assert_eq!(outcome.unwrap().unwrap_err().kind(), ErrorKind::TimedOut)
                }
                "failure" => assert_eq!(outcome.unwrap().unwrap_err().kind(), ErrorKind::Other),
                "panic" => assert!(outcome.is_err()),
                "success" => outcome.unwrap().unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(
                gate.decision(),
                if scenario == "success" {
                    crate::supervisor_gate::GateDecision::Released
                } else {
                    crate::supervisor_gate::GateDecision::Revoked
                }
            );
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(
                bytes,
                if scenario == "success" {
                    b"G".as_slice()
                } else {
                    b"".as_slice()
                }
            );
        }
    }

    #[test]
    fn nested_transfer_rejects_bad_dead_worker_and_unplaced_identities_retained() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        let invalid: OwnedFd = tempfile::tempfile().unwrap().into();
        let mut retained = vec![invalid];
        assert!(
            super::validate_nested_transfer(0, &retained, |_| panic!("bad fd reached placement"))
                .is_err()
        );
        assert!(retained[0].as_fd().try_clone_to_owned().is_ok());
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        assert!(raw >= 0);
        retained.push(unsafe { OwnedFd::from_raw_fd(raw) });
        assert!(
            super::validate_nested_transfer(pid, &retained, |_| panic!(
                "worker identity reached placement"
            ))
            .is_err()
        );
        assert!(
            super::validate_nested_transfer(0, &retained, |_| Err(std::io::Error::other(
                "not in cgroup"
            )))
            .is_err()
        );
        assert_eq!(
            super::validate_nested_transfer(0, &retained, |target| {
                assert_eq!(target, pid);
                Ok(())
            })
            .unwrap(),
            pid
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            super::validate_nested_transfer(0, &retained, |_| panic!(
                "dead process reached placement"
            ))
            .is_err()
        );
        assert!(retained[1].as_fd().try_clone_to_owned().is_ok());
    }
    #[test]
    fn nested_layout_requires_absolute_executable_and_all_current_library_roots() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("bwrap");
        std::fs::write(&binary, b"fixture").unwrap();
        assert!(
            super::validate_nested_layout(std::path::Path::new("relative"), root.path()).is_err()
        );
        assert!(super::validate_nested_layout(&binary, root.path()).is_err());
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["usr", "lib", "lib64"] {
            assert!(super::validate_nested_layout(&binary, root.path()).is_err());
            std::fs::create_dir(root.path().join(name)).unwrap();
        }
        assert!(super::validate_nested_layout(&binary, root.path()).is_ok());
    }

    #[test]
    fn nested_status_read_is_bounded_and_rejects_closed_pipe() {
        use std::os::fd::FromRawFd;
        use std::time::{Duration, Instant};
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut bytes = [0; 6];
        let started = Instant::now();
        assert_eq!(
            super::read_nested_status(&mut reader, &mut bytes, Duration::from_millis(40))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(writer);
        assert_eq!(
            super::read_nested_status(&mut reader, &mut bytes, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn nested_setup_remaining_does_not_restart_the_budget() {
        use std::time::{Duration, Instant};
        let started = Instant::now() - Duration::from_secs(2);
        assert_eq!(
            super::nested_setup_remaining(started, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(
            super::nested_setup_remaining(Instant::now(), Duration::from_secs(1)).unwrap()
                <= Duration::from_secs(1)
        );
    }

    #[test]
    fn nested_readiness_rejects_bad_frame_wrong_gate_and_timeout() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixDatagram, UnixStream};
        use std::time::Duration;
        for scenario in ["bad-frame", "wrong-gate", "timeout", "disconnect"] {
            let (mut peer, channel) = UnixStream::pair().unwrap();
            let (transfer, _other) = UnixDatagram::pair().unwrap();
            let (mut reader, gate) = crate::supervisor::create_gate().unwrap();
            let mut worker = super::GatedWorker {
                child: std::process::Command::new("/bin/true").spawn().unwrap(),
                gate: Some(gate),
                channel,
                transfer,
                identity: None,
            };
            match scenario {
                "bad-frame" => peer.write_all(b"\0\0\0\x03BADBAD").unwrap(),
                "wrong-gate" => {
                    peer.write_all(&peer.as_raw_fd().to_be_bytes()).unwrap();
                    peer.write_all(b"READY\n").unwrap();
                }
                "disconnect" => peer.shutdown(std::net::Shutdown::Both).unwrap(),
                _ => {}
            }
            assert!(
                unsafe {
                    super::observe_nested_helper_ready(
                        &mut worker,
                        std::process::id(),
                        Duration::from_millis(50),
                    )
                }
                .is_err()
            );
            let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
            assert_eq!(
                unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            assert_eq!(
                reader.read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            worker.child.wait().unwrap();
        }
    }

    #[test]
    fn helper_pidfd_requires_a_live_exact_target() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::process::Command;
        struct TestChild(std::process::Child);
        impl Drop for TestChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let invalid: OwnedFd = tempfile::tempfile().unwrap().into();
        assert!(super::validate_live_helper_pidfd(&invalid, std::process::id()).is_err());
        let mut child = TestChild(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) } as i32;
        assert!(raw >= 0);
        let identity = unsafe { OwnedFd::from_raw_fd(raw) };
        assert!(super::validate_live_helper_pidfd(&identity, child.0.id()).is_ok());
        assert!(super::validate_live_helper_pidfd(&identity, std::process::id()).is_err());
        child.0.kill().unwrap();
        let mut watched = libc::pollfd {
            fd: identity.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut watched, 1, 3000) }, 1);
        assert!(super::validate_live_helper_pidfd(&identity, child.0.id()).is_err());
        child.0.wait().unwrap();
    }

    #[test]
    fn helper_readiness_rejects_malformed_and_times_out_without_gate_release() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixDatagram, UnixStream};
        use std::process::Command;
        use std::time::Duration;
        struct Worker(super::GatedWorker);
        impl Drop for Worker {
            fn drop(&mut self) {
                let _ = self.0.child.kill();
                let _ = self.0.child.wait();
            }
        }
        for scenario in ["malformed", "wrong-pid", "timeout", "disconnect"] {
            let (mut peer, channel) = UnixStream::pair().unwrap();
            let (transfer, _other) = UnixDatagram::pair().unwrap();
            let (mut reader, gate) = crate::supervisor::create_gate().unwrap();
            let child = Command::new("/bin/true").spawn().unwrap();
            let mut worker = Worker(super::GatedWorker {
                child,
                gate: Some(gate),
                channel,
                transfer,
                identity: None,
            });
            match scenario {
                "malformed" => peer.write_all(b"BAD!\0\0\0\x01\0\0\0\x03").unwrap(),
                "wrong-pid" => peer.write_all(b"BWR2\0\0\0\x02\0\0\0\x03").unwrap(),
                "disconnect" => peer.shutdown(std::net::Shutdown::Both).unwrap(),
                _ => {}
            }
            assert!(
                unsafe { super::observe_helper_ready(&mut worker.0, 1, Duration::from_millis(50)) }
                    .is_err()
            );
            let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            let mut byte = [0];
            assert_eq!(
                std::io::Read::read(&mut reader, &mut byte)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::WouldBlock
            );
            worker.0.child.wait().unwrap();
        }
    }

    #[test]
    fn guardian_command_discards_ambient_environment() {
        use std::{os::unix::ffi::OsStrExt, path::Path, process::Command};

        let current = std::env::current_exe().unwrap();
        let helper = "BACKWRAP_GUARDIAN_ENV_PROBE";
        let marker = "BACKWRAP_GUARDIAN_ENV_SENTINEL";
        if std::env::var_os(helper).is_some() {
            let environment = std::fs::read("/proc/self/environ").unwrap();
            let entries: Vec<_> = environment
                .split(|byte| *byte == 0)
                .filter(|entry| !entry.is_empty())
                .collect();
            assert_eq!(entries, [b"BACKWRAP_GUARDIAN_ENV_PROBE=1".as_slice()]);
            return;
        }

        if std::env::var_os(marker).is_some() {
            let mut command = super::guardian_command(Path::new(&current));
            command
                .arg("--exact")
                .arg("supervisor_recovery::tests::guardian_command_discards_ambient_environment")
                .env(helper, "1");
            assert!(command.status().unwrap().success());
            return;
        }

        let mut control = Command::new(&current);
        control
            .arg("--exact")
            .arg("supervisor_recovery::tests::guardian_command_discards_ambient_environment")
            .env(marker, "visible");
        assert!(
            control
                .get_envs()
                .any(|(key, _)| key.as_bytes() == marker.as_bytes())
        );
        assert!(control.status().unwrap().success());
    }

    #[test]
    fn unknown_outcome_retains_cleanup_and_publication_failures_and_refuses_retry() {
        use super::{WatchdogRecoveryEvidence, unknown_evidence_with};
        use crate::transaction_record::PublishError;
        use std::io;
        let failed_cleanup = || WatchdogRecoveryEvidence {
            wait: Err(io::Error::other("wait failed")),
            termination_error: Some(io::Error::other("termination failed")),
            reaped_status: None,
            cgroup_cleanup: Err(io::Error::other("cleanup failed")),
        };
        for ambiguous in [false, true] {
            let mut attempted = false;
            let evidence = unknown_evidence_with(failed_cleanup(), &mut attempted, || {
                let error = io::Error::other("publication failed");
                Err(if ambiguous {
                    PublishError::PublishedButNotDurable(error)
                } else {
                    PublishError::BeforePublication(error)
                })
            });
            assert!(evidence.recovery.wait.is_err());
            assert!(evidence.recovery.termination_error.is_some());
            assert!(evidence.recovery.cgroup_cleanup.is_err());
            assert_eq!(
                matches!(
                    evidence.publication,
                    Err(PublishError::PublishedButNotDurable(_))
                ),
                ambiguous
            );
            let retry = unknown_evidence_with(failed_cleanup(), &mut attempted, || {
                panic!("publication retried")
            });
            assert!(retry.publication.is_err());
            assert!(retry.recovery.cgroup_cleanup.is_err());
        }
    }
    #[test]
    fn owner_monitor_rejects_non_pidfds_and_accepts_live_and_dead_pidfds() {
        use std::os::fd::OwnedFd;
        use std::process::Command;

        let file: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        assert!(super::validate_owner_pidfd(&file).is_err());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let socket = socket.as_fd().try_clone_to_owned().unwrap();
        assert!(super::validate_owner_pidfd(&socket).is_err());

        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        // SAFETY: this test exclusively owns the child and its wait status.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let pidfd = identity.as_fd().try_clone_to_owned().unwrap();
        assert!(super::validate_owner_pidfd(&pidfd).is_ok());
        identity.kill().unwrap();
        child.wait().unwrap();
        assert!(super::validate_owner_pidfd(&pidfd).is_ok());
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn owner_monitor_invalid_descriptor_does_not_kill_cgroup() {
        use std::os::fd::OwnedFd;
        use std::path::Path;
        use std::time::Duration;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-invalid-pidfd-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this guest test exclusively owns the disposable cgroup.
        let cgroup = unsafe { super::Cgroup::open(directory.path()) }.unwrap();
        let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
        // SAFETY: this dedicated test owns and reaps the gated child.
        let mut helper = match unsafe {
            crate::supervisor::spawn_helper(
                Path::new(&helper_path),
                "offline-seccomp",
                Path::new("/bin/sleep"),
                &["30".into()],
                Duration::from_secs(3),
            )
        } {
            Ok(helper) => helper,
            Err(_) => panic!("helper readiness failed"),
        };
        // SAFETY: the gated child cannot run or be reaped by another thread.
        let identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
        // SAFETY: this test owns the child and protects the cgroup hierarchy.
        unsafe { cgroup.attach_gated_child(&identity, &helper.child) }.unwrap();
        let file: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        assert!(super::monitor_owner_pidfd(&cgroup, &file, Duration::from_secs(1)).is_err());
        assert!(
            cgroup.populated().unwrap(),
            "invalid descriptor killed the child"
        );
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
        helper.child.wait().unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup, helper and fixture supervisor"]
    fn fixture_supervisor_runs_acknowledged_real_worker_and_rejects_bad_nonce() {
        use super::{Cgroup, WatchdogProcess};
        use std::{
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
            time::Duration,
        };

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
        let supervisor = std::env::var_os("BACKWRAP_FIXTURE_SUPERVISOR").unwrap();
        for case in [
            "success",
            "nonzero",
            "signal",
            "wrong-nonce",
            "publish-fails",
        ] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-fixture-entry-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: this disposable guest owns the cgroup and all child waits.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(&supervisor);
            command
                .arg("watchdog")
                .arg(directory.path())
                .arg(&helper)
                .args(["/bin/busybox", "3000", "01010101010101010101010101010101"])
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            match case {
                "nonzero" => {
                    command.args(["sh", "-c", "exit 23"]);
                }
                "signal" => {
                    command.args(["sh", "-c", "kill -TERM $$"]);
                }
                _ => {
                    command.arg("true");
                }
            }
            // SAFETY: this guest owns both channels, the child and protected cgroup.
            let (mut owner, mut result, mut event) =
                unsafe { WatchdogProcess::spawn_with_result_and_exec_channel(command, cgroup) }
                    .unwrap();
            let mut published = false;
            let evidence = owner.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                if case == "wrong-nonce" {
                    [2; 16]
                } else {
                    [1; 16]
                },
                Duration::from_secs(8),
                || {
                    published = true;
                    if case == "publish-fails" {
                        Err(std::io::Error::other("publication failed"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(published, case != "wrong-nonce");
            assert_eq!(
                evidence.exchange.is_ok(),
                !matches!(case, "wrong-nonce" | "publish-fails")
            );
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            assert!(evidence.recovery.reaped_status.is_some());
            if matches!(case, "success" | "nonzero" | "signal") {
                let outcome = evidence.watchdog_result.unwrap().unwrap();
                assert!(outcome.worker_status.success());
                match case {
                    "success" => assert!(outcome.success()),
                    "nonzero" => {
                        assert!(!outcome.success());
                        assert_eq!(outcome.payload_status.code(), Some(23));
                    }
                    "signal" => {
                        assert!(!outcome.success());
                        assert_eq!(outcome.payload_status.signal(), Some(libc::SIGTERM));
                    }
                    _ => unreachable!(),
                }
            }
            let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
            assert!(events.lines().any(|line| line == "populated 0"));
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup, CAP_SETPCAP and fixture supervisor"]
    fn fixture_supervisor_restricted_mode_reduces_capabilities() {
        use super::{Cgroup, WatchdogProcess};
        use std::{
            process::{Command, Stdio},
            time::Duration,
        };

        let denied = std::env::var("BACKWRAP_RESTRICTED_ENTRY_DENY").ok();
        if denied.is_none() {
            for kind in ["capset", "seccomp"] {
                let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_recovery::tests::fixture_supervisor_restricted_mode_reduces_capabilities", "--ignored", "--nocapture"])
                .env("BACKWRAP_RESTRICTED_ENTRY_DENY", kind)
                .status().unwrap();
                assert!(status.success());
            }
        } else {
            let syscall = match denied.as_deref() {
                Some("capset") => libc::SYS_capset,
                Some("seccomp") => libc::SYS_seccomp,
                _ => panic!("unknown denial fixture"),
            };
            let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
                [(syscall, vec![])].into_iter().collect(),
                seccompiler::SeccompAction::Allow,
                seccompiler::SeccompAction::Errno(libc::EPERM as u32),
                std::env::consts::ARCH.try_into().unwrap(),
            )
            .unwrap()
            .try_into()
            .unwrap();
            seccompiler::apply_filter(&program).unwrap();
        }

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-restricted-entry-")
            .tempdir_in(parent)
            .unwrap();
        let marker = tempfile::tempdir().unwrap();
        let marker_path = marker.path().join("executed");
        // SAFETY: this disposable guest owns the cgroup and all child waits.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new(std::env::var_os("BACKWRAP_FIXTURE_SUPERVISOR").unwrap());
        command.arg("restricted-watchdog").arg(directory.path())
            .arg(std::env::var_os("BACKWRAP_TEST_HELPER").unwrap())
            .args(["/bin/busybox", "3000", "01010101010101010101010101010101", "sh", "-c", "printf ran > \"$1\"; while read -r name value; do if [ \"$name\" = CapEff: ]; then [ \"$value\" = 0000000000000000 ]; exit $?; fi; done < /proc/self/status; exit 1", "fixture"])
            .arg(&marker_path)
            .stdout(Stdio::null()).stderr(Stdio::piped());
        // SAFETY: this guest owns both channels, the child and protected cgroup.
        let (mut owner, mut result, mut event) =
            unsafe { WatchdogProcess::spawn_with_result_and_exec_channel(command, cgroup) }
                .unwrap();
        let evidence = owner.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [1; 16],
            Duration::from_secs(8),
            || Ok(()),
        );
        if denied.is_some() {
            assert!(evidence.exchange.is_err());
            assert!(
                evidence.watchdog_result.is_none()
                    || evidence.watchdog_result.as_ref().unwrap().is_err()
            );
            assert!(
                !marker_path.exists(),
                "payload executed despite denied security setup"
            );
        } else {
            assert!(evidence.exchange.is_ok());
            assert!(evidence.watchdog_result.unwrap().unwrap().success());
            assert_eq!(std::fs::read(marker_path).unwrap(), b"ran");
        }
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.recovery.reaped_status.is_some());
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }

    #[test]
    #[ignore = "requires a disposable cgroup, CAP_SETPCAP and restricted payload probe"]
    fn fixture_supervisor_restricted_mode_filters_final_payload() {
        use super::{Cgroup, WatchdogProcess};
        use std::{
            os::{fd::AsRawFd, unix::process::CommandExt},
            process::{Command, Stdio},
            time::Duration,
        };

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-restricted-probe-")
            .tempdir_in(parent)
            .unwrap();
        let marker = tempfile::tempdir().unwrap();
        let marker_path = marker.path().join("probe-passed");
        let inherited = std::fs::File::open("/dev/null").unwrap();
        let inherited_fd = inherited.as_raw_fd();
        // SAFETY: this disposable guest owns the cgroup and all child waits.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new(std::env::var_os("BACKWRAP_FIXTURE_SUPERVISOR").unwrap());
        command
            .arg("restricted-watchdog")
            .arg(directory.path())
            .arg(std::env::var_os("BACKWRAP_TEST_HELPER").unwrap())
            .args([
                "/backwrap-restricted-payload",
                "3000",
                "01010101010101010101010101010101",
                "--probe",
            ])
            .arg(&marker_path)
            .arg("--check-fd-900")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: this duplicates only the test descriptor before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(inherited_fd, 900) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // SAFETY: this guest owns both channels, the child and protected cgroup.
        let (mut owner, mut result, mut event) =
            unsafe { WatchdogProcess::spawn_with_result_and_exec_channel(command, cgroup) }
                .unwrap();
        let evidence = owner.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [1; 16],
            Duration::from_secs(8),
            || Ok(()),
        );
        assert!(evidence.exchange.is_ok());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.recovery.reaped_status.is_some());
        assert!(evidence.watchdog_result.unwrap().unwrap().success());
        assert_eq!(
            std::fs::read(marker_path).unwrap(),
            b"RESTRICTED_PAYLOAD_PASSED"
        );
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }

    #[test]
    fn failed_spawn_always_attempts_cleanup_and_retains_failure_evidence() {
        use std::{cell::Cell, io};

        let attempted = Cell::new(false);
        let error = super::recover_failed_spawn(
            io::Error::other("launch failed"),
            || Err(io::Error::from_raw_os_error(libc::EPERM)),
            || {
                attempted.set(true);
                Err(io::Error::other("cleanup failed"))
            },
        );
        assert!(attempted.get());
        let message = error.to_string();
        assert!(message.contains("launch failed"));
        assert!(message.contains("Operation not permitted"));
        assert!(message.contains("cleanup failed"));
        assert!(message.contains("retain independent recovery authority"));

        let attempted = Cell::new(false);
        let error = super::recover_failed_spawn(
            io::Error::new(io::ErrorKind::InvalidData, "original"),
            || Err(io::Error::from_raw_os_error(libc::ESRCH)),
            || {
                attempted.set(true);
                Ok(())
            },
        );
        assert!(attempted.get());
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "original");
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn failed_copy_spawn_does_not_leak_hook_into_fresh_command() {
        use super::{Cgroup, TrustedCopyOwner};
        use std::{
            os::fd::AsRawFd, os::unix::process::CommandExt, process::Command, time::Duration,
        };

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-command-reuse-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this disposable guest owns the cgroup and all child waits.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let probe = std::os::unix::net::UnixStream::pair().unwrap();
        let expected_fd = probe.1.as_raw_fd();
        drop(probe);
        let missing = Command::new("/no-such-backwrap-watchdog");
        // SAFETY: the command is fresh and the retained cgroup remains owned here.
        let result = unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(missing, &cgroup) };
        assert!(matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::NotFound));

        let reused = std::fs::File::open("/dev/null").unwrap();
        let extra = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            extra.as_raw_fd(),
            expected_fd,
            "test did not reuse the channel descriptor"
        );
        let fd = extra.as_raw_fd();
        let mut fresh = Command::new("/bin/busybox");
        fresh.arg("true");
        // SAFETY: F_GETFD observes the inherited descriptor flags in the child.
        unsafe {
            fresh.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
                    return Err(std::io::Error::other(
                        "fresh command inherited a stale hook",
                    ));
                }
                Ok(())
            });
        }
        assert!(fresh.status().unwrap().success());
        drop((reused, extra));
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn copy_spawn_failure_preserves_caller_cgroup() {
        use super::{Cgroup, TrustedCopyOwner};
        use std::{process::Command, time::Duration};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-spawn-retain-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let missing = Command::new("/no-such-backwrap-watchdog");
        // SAFETY: no child can start, and the caller retains recovery authority.
        let result = unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(missing, &cgroup) };
        assert!(matches!(result, Err(ref error) if error.kind() == std::io::ErrorKind::NotFound));
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));

        let mut success = Command::new("/bin/busybox");
        success.arg("true");
        // SAFETY: the caller keeps the child outside the dedicated cgroup and owns its wait.
        let mut owner =
            unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(success, &cgroup) }.unwrap();
        let evidence = owner.wait(Duration::from_secs(3)).unwrap();
        assert!(evidence.recovery.reaped_status.unwrap().success());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.watchdog_result.unwrap().is_err());
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn copy_storage_owner_retains_both_handles_on_cleanup_failure() {
        use super::{Cgroup, RetainedCopyStorage, TrustedCopyOwner};
        use std::{process::Command, time::Duration};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-storage-owner-")
            .tempdir_in(parent)
            .unwrap();
        let mut storage = tempfile::tempfile().unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup and wait state.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new("/bin/busybox");
        command.arg("true");
        // SAFETY: the child remains outside the protected disposable cgroup.
        let copy = unsafe { TrustedCopyOwner::spawn(command, cgroup) }.unwrap();
        // SAFETY: the test retains its file and independent recovery authority.
        let mut owner = unsafe { RetainedCopyStorage::new(copy, &mut storage) };
        std::fs::remove_dir(directory.path()).unwrap();
        let evidence = owner.wait(Duration::from_secs(3)).unwrap();
        assert!(evidence.recovery.reaped_status.unwrap().success());
        assert!(evidence.recovery.cgroup_cleanup.is_err());
        assert!(evidence.watchdog_result.is_none());
        assert!(owner.wait(Duration::from_secs(3)).is_err());
        assert!(
            owner
                .recover(Duration::from_secs(3))
                .cgroup_cleanup
                .is_err()
        );
        let (mut copy, storage) = owner.into_parts();
        assert!(storage.metadata().is_ok());
        assert!(copy.recover(Duration::from_secs(3)).cgroup_cleanup.is_err());
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn trusted_copy_owner_retains_recovery_after_missing_result() {
        use super::{Cgroup, TrustedCopyOwner};
        use std::{process::Command, time::Duration};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-owner-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test owns the cgroup and all child waits.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new("/bin/busybox");
        command.arg("true");
        // SAFETY: the test keeps the child outside its disposable cgroup.
        let mut owner = unsafe { TrustedCopyOwner::spawn(command, cgroup) }.unwrap();
        let evidence = owner.wait(Duration::from_secs(3)).unwrap();
        assert!(evidence.recovery.reaped_status.unwrap().success());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert_eq!(
            evidence.watchdog_result.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert!(owner.wait(Duration::from_secs(3)).is_err());
        let retry = owner.recover(Duration::from_secs(3));
        assert!(retry.reaped_status.unwrap().success());
        assert!(retry.cgroup_cleanup.is_ok());
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn trusted_copy_owner_retains_handles_after_cleanup_failure() {
        use super::{Cgroup, TrustedCopyOwner};
        use std::{process::Command, time::Duration};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-owner-fail-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new("/bin/busybox");
        command.arg("true");
        // SAFETY: the test owns wait state and keeps the child outside the cgroup.
        let mut owner = unsafe { TrustedCopyOwner::spawn(command, cgroup) }.unwrap();
        std::fs::remove_dir(directory.path()).unwrap();
        let evidence = owner.wait(Duration::from_secs(3)).unwrap();
        assert!(evidence.recovery.reaped_status.unwrap().success());
        assert!(evidence.recovery.cgroup_cleanup.is_err());
        assert!(evidence.watchdog_result.is_none());
        assert!(owner.wait(Duration::from_secs(3)).is_err());
        assert!(
            owner
                .recover(Duration::from_secs(3))
                .cgroup_cleanup
                .is_err()
        );
    }
    #[test]
    fn result_evidence_keeps_cleanup_and_missing_result_distinct() {
        use super::{WatchdogRecoveryEvidence, result_evidence};
        use std::{io, os::unix::process::ExitStatusExt, process::ExitStatus};

        for cleanup_ok in [false, true] {
            let status = ExitStatus::from_raw(0);
            let recovery = WatchdogRecoveryEvidence {
                wait: Ok(status),
                termination_error: None,
                reaped_status: Some(status),
                cgroup_cleanup: if cleanup_ok {
                    Ok(())
                } else {
                    Err(io::Error::other("cleanup failed"))
                },
            };
            let mut called = false;
            let evidence = result_evidence(recovery, || {
                called = true;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing result",
                ))
            });
            assert_eq!(called, cleanup_ok);
            assert_eq!(evidence.recovery.cgroup_cleanup.is_ok(), cleanup_ok);
            if cleanup_ok {
                assert_eq!(
                    evidence.watchdog_result.unwrap().unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            } else {
                assert!(evidence.watchdog_result.is_none());
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn result_evidence_preserves_payload_result_and_missing_frame() {
        use super::{Cgroup, WatchdogOutcome, WatchdogProcess, send_watchdog_outcome};
        use std::{
            os::unix::process::ExitStatusExt,
            process::{Command, ExitStatus},
            time::Duration,
        };

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for with_frame in [false, true] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-evidence-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup and child.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new("/bin/busybox");
            command.arg("true");
            // SAFETY: the test owns wait state and keeps the child outside the cgroup.
            let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
            let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
            if with_frame {
                send_watchdog_outcome(
                    &mut writer,
                    &WatchdogOutcome {
                        payload_status: ExitStatus::from_raw(3 << 8),
                        worker_status: ExitStatus::from_raw(0),
                    },
                )
                .unwrap();
            }
            drop(writer);
            let evidence =
                watchdog.wait_result_and_recover_evidence(&mut reader, Duration::from_secs(3));
            assert!(evidence.recovery.wait.unwrap().success());
            assert!(evidence.recovery.reaped_status.unwrap().success());
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            if with_frame {
                assert_eq!(
                    evidence
                        .watchdog_result
                        .unwrap()
                        .unwrap()
                        .payload_status
                        .code(),
                    Some(3)
                );
            } else {
                assert_eq!(
                    evidence.watchdog_result.unwrap().unwrap_err().kind(),
                    std::io::ErrorKind::UnexpectedEof
                );
            }
        }
    }
    #[test]
    fn recovery_evidence_preserves_wait_and_cleanup_failures_separately() {
        use super::wait_and_recover_evidence_with;
        use std::{io, process::Command, time::Duration};

        for cleanup_fails in [false, true] {
            let mut child = Command::new("sleep").arg("30").spawn().unwrap();
            let evidence = wait_and_recover_evidence_with(
                &mut child,
                Duration::from_secs(2),
                |_| {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "pidfd denied",
                    ))
                },
                |_| {
                    if cleanup_fails {
                        Err(io::Error::other("cleanup failed"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(
                evidence.wait.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(evidence.termination_error.is_none());
            assert!(!evidence.reaped_status.unwrap().success());
            assert_eq!(evidence.cgroup_cleanup.is_err(), cleanup_fails);
            assert!(!child.try_wait().unwrap().unwrap().success());
        }
    }

    #[test]
    fn recovery_evidence_preserves_successful_wait_when_cleanup_fails() {
        use super::wait_and_recover_evidence_with;
        use std::{io, process::Command, time::Duration};

        let mut child = Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        let evidence = wait_and_recover_evidence_with(
            &mut child,
            Duration::from_secs(1),
            |_| panic!("a reaped child must not be reopened"),
            |_| Err(io::Error::other("cleanup failed")),
        );
        assert!(!evidence.watchdog_result_permitted());
        assert!(evidence.reaped_status.unwrap().success());
        assert!(evidence.wait.unwrap().success());
        assert!(evidence.termination_error.is_none());
        assert_eq!(
            evidence.cgroup_cleanup.unwrap_err().to_string(),
            "cleanup failed"
        );
    }

    #[test]
    fn recovery_evidence_does_not_read_watchdog_result_after_nonzero_exit() {
        use super::wait_and_recover_evidence_with;
        use std::{process::Command, time::Duration};

        let mut child = Command::new("false").spawn().unwrap();
        child.wait().unwrap();
        let evidence = wait_and_recover_evidence_with(
            &mut child,
            Duration::from_secs(1),
            |_| panic!("a reaped child must not be reopened"),
            |_| Ok(()),
        );
        assert!(!evidence.watchdog_result_permitted());
        assert!(!evidence.reaped_status.unwrap().success());
        assert!(!evidence.wait.unwrap().success());
        assert!(evidence.cgroup_cleanup.is_ok());
    }

    #[test]
    fn recovery_evidence_keeps_timeout_after_pidfd_kill_and_reap() {
        use super::wait_and_recover_evidence_with;
        use std::{io, process::Command, time::Duration};

        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let evidence = wait_and_recover_evidence_with(
            &mut child,
            Duration::from_secs(2),
            |child| {
                // SAFETY: this test exclusively owns the direct child and waits.
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(child) }
            },
            |_| Ok(()),
        );
        assert_eq!(evidence.wait.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(evidence.termination_error.is_none());
        assert!(!evidence.reaped_status.unwrap().success());
        assert!(evidence.cgroup_cleanup.is_ok());
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[test]
    #[ignore = "requires disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn failed_exchange_preserves_original_cgroup_cleanup_failure() {
        use super::WatchdogProcess;
        use crate::process_lifecycle::Cgroup;
        use std::{io, os::unix::net::UnixStream, process::Command, time::Duration};

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-evidence-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the isolated test owns this disposable cgroup and its children.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        // SAFETY: the test exclusively owns the watchdog and waits.
        let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let (mut event, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let (mut result, result_peer) = UnixStream::pair().unwrap();
        drop(result_peer);
        // Removing the empty group makes its retained handle fail cleanup.
        std::fs::remove_dir(directory.path()).unwrap();
        let evidence = watchdog.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [3; 16],
            Duration::from_secs(2),
            || Err(io::Error::other("must not publish")),
        );
        assert!(evidence.exchange.is_err());
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.cgroup_cleanup.is_err());
        assert!(evidence.watchdog_result.is_none());
        assert!(watchdog.child.try_wait().unwrap().is_some());
    }

    // Test-only adapter retains explicitly configured inputs, not inherited
    // environment or caller-defined pre-exec hooks.
    fn worker_spec(command: &std::process::Command) -> super::WorkerLaunchSpec {
        let mut spec = super::WorkerLaunchSpec::new(command.get_program()).unwrap();
        spec.args(command.get_args());
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                spec.env(key, value).unwrap();
            }
        }
        for key in [
            "BACKWRAP_TEST_HELPER",
            "BACKWRAP_TEST_CGROUP_PARENT",
            "BACKWRAP_RESULT_TEST_CASE",
            "BACKWRAP_INJECT_CAP_DENIAL",
        ] {
            if let Some(value) = std::env::var_os(key) {
                if !spec.environment.iter().any(|(existing, _)| existing == key) {
                    spec.env(key, value).unwrap();
                }
            }
        }
        spec
    }

    #[test]
    fn worker_spec_rejects_untrusted_or_ambiguous_environment() {
        assert!(super::WorkerLaunchSpec::new("relative").is_err());
        let mut spec = super::WorkerLaunchSpec::new("/bin/true").unwrap();
        for key in [
            "",
            "A=B",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "GLIBC_TUNABLES",
            "BACKWRAP_WORKER_GATE_FD",
        ] {
            assert!(spec.env(key, "value").is_err(), "accepted {key:?}");
        }
        spec.env("SAFE_VALUE", "ok").unwrap();
        assert!(spec.env("SAFE_VALUE", "duplicate").is_err());
        let output = spec.command().output().unwrap();
        assert!(output.status.success());
    }

    #[test]
    fn worker_spec_clears_ambient_environment_and_retains_explicit_values() {
        const MODE: &str = "BACKWRAP_SPEC_ENV_TEST";
        if std::env::var_os(MODE).is_some() {
            let mut spec = super::WorkerLaunchSpec::new("/bin/sh").unwrap();
            spec.args(["-c", "[ -z \"${BACKWRAP_AMBIENT_SENTINEL+x}\" ] && [ \"$BACKWRAP_EXPLICIT_SENTINEL\" = expected ]"]);
            spec.env("BACKWRAP_EXPLICIT_SENTINEL", "expected").unwrap();
            assert!(spec.command().status().unwrap().success());
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "supervisor_recovery::tests::worker_spec_clears_ambient_environment_and_retains_explicit_values"])
            .env(MODE, "1")
            .env("BACKWRAP_AMBIENT_SENTINEL", "not-in-worker")
            .status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn process_status_fields_are_unique_and_numeric() {
        assert_eq!(
            super::status_number("Name:\thelper\nTracerPid:\t123\n", "TracerPid:").unwrap(),
            123
        );
        for invalid in ["", "TracerPid: x", "TracerPid: 1\nTracerPid: 2"] {
            assert!(super::status_number(invalid, "TracerPid:").is_err());
        }
    }

    #[test]
    fn helper_pid_read_has_one_deadline_for_fragmented_input() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};
        let (mut owner, mut peer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for byte in [0u8, 0, 0, 1] {
                if peer.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(70));
            }
        });
        let started = Instant::now();
        let error = super::read_helper_pid(&mut owner, Duration::from_millis(120)).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(owner);
        sender.join().unwrap();
        let (mut owner, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&42u32.to_be_bytes()).unwrap();
        assert_eq!(
            super::read_helper_pid(&mut owner, Duration::from_secs(1)).unwrap(),
            42
        );
        peer.write_all(&0u32.to_be_bytes()).unwrap();
        assert_eq!(
            super::read_helper_pid(&mut owner, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn watchdog_channels_require_connected_unix_streams() {
        use std::{
            net::{TcpListener, TcpStream},
            os::{
                fd::AsFd,
                unix::net::{UnixDatagram, UnixStream},
            },
        };
        let (stream, _peer) = UnixStream::pair().unwrap();
        assert!(super::validate_watchdog_channel(stream.as_fd()).is_ok());
        let (datagram, _peer) = UnixDatagram::pair().unwrap();
        assert!(super::validate_watchdog_channel(datagram.as_fd()).is_err());
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(super::validate_watchdog_channel(file.as_fd()).is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        assert!(super::validate_watchdog_channel(tcp.as_fd()).is_err());
    }

    #[test]
    fn worker_authorization_bounds_stalled_and_rejects_bad_channels() {
        use std::{
            io::Write,
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };

        let (mut control, mut ancestor) = UnixStream::pair().unwrap();
        ancestor.write_all(b"S").unwrap();
        super::receive_worker_authorization(&mut control, Duration::from_secs(1)).unwrap();

        let (mut control, mut ancestor) = UnixStream::pair().unwrap();
        ancestor.write_all(b"X").unwrap();
        assert_eq!(
            super::receive_worker_authorization(&mut control, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        let (mut control, ancestor) = UnixStream::pair().unwrap();
        drop(ancestor);
        assert_eq!(
            super::receive_worker_authorization(&mut control, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );

        let (mut control, _ancestor) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let error = super::receive_worker_authorization(&mut control, Duration::from_millis(100))
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(
            super::receive_worker_authorization(&mut control, Duration::ZERO)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn watchdog_result_uses_one_deadline_for_frame_and_eof() {
        use std::{
            io::Write,
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for byte in b"BW1\0\0\0\0\0\0\0\0" {
                if writer.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let start = Instant::now();
        assert!(super::receive_watchdog_outcome(&mut reader, Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_millis(300));
        drop(reader);
        sender.join().unwrap();

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(70));
            writer.write_all(b"BW1\0\0\0\0\0\0\0\0").unwrap();
            std::thread::sleep(Duration::from_millis(100));
        });
        let start = Instant::now();
        assert!(super::receive_watchdog_outcome(&mut reader, Duration::from_millis(120)).is_err());
        assert!(start.elapsed() < Duration::from_millis(160));
        sender.join().unwrap();

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"BW1\0\0\0\0\0\0\0\0").unwrap();
        drop(writer);
        assert!(
            super::receive_watchdog_outcome(&mut reader, Duration::from_secs(1))
                .unwrap()
                .success()
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn watchdog_cleans_worker_that_stalls_during_identity_frame() {
        use std::io::Write;
        use std::time::{Duration, Instant};
        const WORKER: &str = "BACKWRAP_STALL_IDENTITY_TEST";
        if std::env::var_os(WORKER).is_some() {
            // SAFETY: this dedicated worker inherited the launcher channels.
            let (_reader, mut channel, _transfer) =
                unsafe { super::receive_worker_setup(Duration::from_secs(5)) }.unwrap();
            channel.write_all(&[0]).unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-stalled-identity-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this dedicated test owns the disposable cgroup.
        let cgroup = unsafe { super::Cgroup::open(directory.path()) }.unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "supervisor_recovery::tests::watchdog_cleans_worker_that_stalls_during_identity_frame", "--ignored", "--nocapture"]).env(WORKER, "1");
        let started = Instant::now();
        // SAFETY: this test owns the worker wait state and protected cgroup.
        let error =
            unsafe { super::run_watchdog(&cgroup, &worker_spec(&command), Duration::from_secs(2)) }
                .unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(10));
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }

    #[test]
    fn untraced_process_is_not_accepted_as_observed() {
        let pid = std::process::id();
        // SAFETY: this test process remains live throughout the read.
        assert_eq!(
            unsafe { super::verify_worker_tracer(pid, pid) }
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn helper_gate_identity_requires_matching_blocking_read_end() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let (reader, writer) = crate::supervisor::create_gate().unwrap();
        let (other_reader, _other_writer) = crate::supervisor::create_gate().unwrap();
        let expected = writer.metadata().unwrap();
        let pid = std::process::id();
        // SAFETY: this test owns both descriptors and does not mutate them concurrently.
        unsafe { super::verify_helper_gate(pid, reader.as_raw_fd(), &expected) }.unwrap();
        let path_only = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(format!("/proc/self/fd/{}", reader.as_raw_fd()))
            .unwrap();
        // SAFETY: this test owns the path-only descriptor and keeps it stable.
        assert_eq!(
            unsafe { super::verify_helper_gate(pid, path_only.as_raw_fd(), &expected) }
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        for fd in [other_reader.as_raw_fd(), writer.as_raw_fd()] {
            // SAFETY: the tested descriptors remain open and stable.
            assert_eq!(
                unsafe { super::verify_helper_gate(pid, fd, &expected) }
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        // SAFETY: this process remains live and owns its descriptor table.
        assert!(unsafe { super::verify_helper_gate(pid, i32::MAX, &expected) }.is_err());
        // SAFETY: this test owns the descriptor and updates its flags in isolation.
        assert_eq!(
            unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        assert_eq!(
            unsafe { super::verify_helper_gate(pid, reader.as_raw_fd(), &expected) }
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn watchdog_rejects_ready_without_tracer() {
        use std::io::Write;
        const WORKER: &str = "BACKWRAP_UNTRACED_READY_TEST";
        if std::env::var_os(WORKER).is_some() {
            // SAFETY: this dedicated worker inherited the launcher channels.
            let (reader, mut channel, transfer) =
                unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
            let gate_fd = reader.as_raw_fd();
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this worker owns the live unreaped helper.
            let mut helper = unsafe {
                crate::supervisor::spawn_helper_with_gate(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/busybox"),
                    &["true".into()],
                    reader,
                    std::time::Duration::from_secs(3),
                )
            }
            .unwrap_or_else(|_| panic!("helper launch failed"));
            // SAFETY: this worker exclusively owns the helper wait state.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper) }.unwrap();
            channel.write_all(&helper.id().to_be_bytes()).unwrap();
            crate::supervisor_transfer::send_and_wait(&transfer, identity.as_fd()).unwrap();
            crate::supervisor_gate::send_ready(&mut channel, helper.id(), gate_fd).unwrap();
            assert!(!helper.wait().unwrap().success());
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-untraced-ready-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this dedicated process exclusively owns this test cgroup.
        let cgroup = unsafe { super::Cgroup::open(directory.path()) }.unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::watchdog_rejects_ready_without_tracer",
                "--ignored",
                "--nocapture",
            ])
            .env(WORKER, "1");
        // SAFETY: the test supplies an exclusive worker and cgroup.
        let error = unsafe {
            super::run_watchdog(
                &cgroup,
                &worker_spec(&command),
                std::time::Duration::from_secs(3),
            )
        }
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("not traced by worker"));
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn watchdog_rejects_traced_helper_with_wrong_gate() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        const WORKER: &str = "BACKWRAP_WRONG_GATE_TEST";
        if std::env::var_os(WORKER).is_some() {
            // SAFETY: this dedicated worker inherited the launcher channels.
            let (original, mut channel, transfer) =
                unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
            let (reader, _writer) = crate::supervisor::create_gate().unwrap();
            let gate_fd = reader.as_raw_fd();
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this worker owns the live unreaped helper.
            let helper = unsafe {
                crate::supervisor::spawn_helper_with_gate(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/busybox"),
                    &["true".into()],
                    reader,
                    std::time::Duration::from_secs(3),
                )
            }
            .unwrap_or_else(|_| panic!("helper launch failed"));
            // SAFETY: this worker exclusively owns the helper wait state.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper) }.unwrap();
            channel.write_all(&helper.id().to_be_bytes()).unwrap();
            crate::supervisor_transfer::send_and_wait(&transfer, identity.as_fd()).unwrap();
            let helper_pid = helper.id();
            // SAFETY: this worker owns tracing and waits for this child.
            let observer = unsafe {
                crate::exec_observation::ArmedExec::attach(
                    helper,
                    std::time::Duration::from_secs(3),
                )
            }
            .unwrap();
            crate::supervisor_gate::send_ready(&mut channel, helper_pid, gate_fd).unwrap();
            drop(original);
            let failure = match observer.wait_for_exec(std::time::Duration::from_secs(3)) {
                Err(failure) => failure,
                Ok(_) => panic!("wrong gate unexpectedly executed"),
            };
            if let Some(mut child) = failure.child {
                child
                    .terminate_and_reap(std::time::Duration::from_secs(3))
                    .unwrap();
            }
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-wrong-gate-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this dedicated process exclusively owns this test cgroup.
        let cgroup = unsafe { super::Cgroup::open(directory.path()) }.unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::watchdog_rejects_traced_helper_with_wrong_gate",
                "--ignored",
                "--nocapture",
            ])
            .env(WORKER, "1");
        // SAFETY: the test supplies an exclusive worker and cgroup.
        let error = unsafe {
            super::run_watchdog(
                &cgroup,
                &worker_spec(&command),
                std::time::Duration::from_secs(3),
            )
        }
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            error
                .to_string()
                .contains("helper gate does not match watchdog pipe")
        );
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }
    #[test]
    fn wait_failure_returns_live_untraced_child() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let failure = super::wait_owned_child(child, |_| {
            Err(std::io::Error::other("injected wait failure"))
        })
        .unwrap_err();
        let super::WorkerFailure::Untraced { error, mut child } = failure else {
            panic!("expected untraced child")
        };
        assert_eq!(error.to_string(), "injected wait failure");
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }
    #[test]
    fn transfer_failure_returns_live_untraced_child() {
        use std::os::unix::net::{UnixDatagram, UnixStream};
        use std::time::{Duration, Instant};
        for retain_peer in [false, true] {
            let child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let (mut channel, _peer) = UnixStream::pair().unwrap();
            channel
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let (transfer, other) = UnixDatagram::pair().unwrap();
            transfer
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            transfer
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let _retained_peer = if retain_peer { Some(other) } else { None };
            let started = Instant::now();
            // SAFETY: this test exclusively owns the live direct child.
            let failure = unsafe {
                super::continue_gated_worker(
                    child,
                    &mut channel,
                    &transfer,
                    3,
                    Duration::from_secs(2),
                )
            }
            .unwrap_err();
            let super::WorkerFailure::Untraced { mut child, .. } = failure else {
                panic!("expected untraced child")
            };
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(child.try_wait().unwrap().is_none());
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn ptrace_failure_returns_live_traced_recovery() {
        use std::os::unix::net::{UnixDatagram, UnixStream};
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        // SAFETY: this test exclusively traces the child to make a second attach fail.
        assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) }, 0);
        let (mut channel, _peer) = UnixStream::pair().unwrap();
        let (transfer, receiver) = UnixDatagram::pair().unwrap();
        let ack = std::thread::spawn(move || {
            crate::supervisor_transfer::receive_and_ack(&receiver).unwrap()
        });
        // SAFETY: the test retains exclusive child and tracing ownership on this thread.
        let failure = unsafe {
            super::continue_gated_worker(
                child,
                &mut channel,
                &transfer,
                3,
                std::time::Duration::from_secs(2),
            )
        }
        .unwrap_err();
        drop(ack.join().unwrap());
        let super::WorkerFailure::Traced { mut child, .. } = failure else {
            panic!("expected traced recovery")
        };
        assert_eq!(child.id(), pid as u32);
        // SAFETY: signal zero checks existence without terminating the child.
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        child
            .terminate_and_reap(std::time::Duration::from_secs(5))
            .unwrap();
    }

    extern "C" fn test_sigchld_handler(_: libc::c_int) {}

    #[test]
    fn subreaper_rejects_inherited_auto_reaping() {
        const MODE: &str = "BACKWRAP_SUBREAPER_DISPOSITION_TEST";
        if let Ok(mode) = std::env::var(MODE) {
            // SAFETY: this subprocess changes only its own SIGCHLD disposition.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_sigaction = match mode.as_str() {
                    "ignored" => libc::SIG_IGN,
                    "handler" => test_sigchld_handler as *const () as libc::sighandler_t,
                    _ => libc::SIG_DFL,
                };
                action.sa_flags = if mode == "nocldwait" {
                    libc::SA_NOCLDWAIT
                } else {
                    0
                };
                assert_eq!(
                    libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()),
                    0
                );
                match super::Subreaper::enable() {
                    Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput),
                    Ok(_) => panic!("auto-reaping disposition was accepted"),
                }
            }
            return;
        }
        for mode in ["ignored", "nocldwait", "handler"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor_recovery::tests::subreaper_rejects_inherited_auto_reaping",
                ])
                .env(MODE, mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn pidfd_open_failure_terminates_child_before_cleanup() {
        use std::cell::Cell;
        for cleanup_fails in [false, true] {
            let mut child = Command::new("sleep").arg("30").spawn().unwrap();
            let attempted = Cell::new(false);
            let failure = wait_and_recover_with(
                &mut child,
                Duration::from_secs(1),
                |_| {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected pidfd failure",
                    ))
                },
                |_| {
                    attempted.set(true);
                    if cleanup_fails {
                        Err(io::Error::other("injected cleanup failure"))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
            assert!(attempted.get());
            assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
            assert!(failure.to_string().contains("injected pidfd failure"));
            assert_eq!(
                failure.to_string().contains("injected cleanup failure"),
                cleanup_fails
            );
            assert!(!child.try_wait().unwrap().unwrap().success());
        }
    }

    #[test]
    fn already_reaped_child_is_not_reopened() {
        let mut child = Command::new("true").spawn().unwrap();
        let expected = child.wait().unwrap();
        let status = wait_and_recover_with(
            &mut child,
            Duration::from_secs(1),
            |_| panic!("a reaped child must not be reopened"),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(status, expected);
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn pidfd_open_failure_cleans_real_cgroup() {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-pidfd-failure-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut payload = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        // SAFETY: this test exclusively owns the live unreaped child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&payload) }.unwrap();
        // SAFETY: this trusted child does not fork or migrate.
        unsafe { cgroup.attach_gated_child(&identity, &payload) }.unwrap();
        let mut watchdog = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let failure = wait_and_recover_with(
            &mut watchdog,
            Duration::from_secs(3),
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected pidfd failure",
                ))
            },
            |timeout| cgroup.terminate_and_wait(timeout),
        )
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        assert!(!payload.wait().unwrap().success());
        assert!(!watchdog.try_wait().unwrap().unwrap().success());
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn pidfd_failure_cannot_release_paused_watchdog_after_cleanup() {
        use std::io::{Read, Write};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-pidfd-gate-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let (reader, mut writer) = crate::supervisor::create_gate().unwrap();
        let fd = reader.as_raw_fd();
        use std::os::unix::process::CommandExt;
        let mut command = Command::new("/bin/busybox");
        command.args([
            "sh",
            "-c",
            "printf R >&2; read x <&3; echo started > /tmp/backwrap-pidfd-gate-marker",
        ]);
        command.stderr(Stdio::piped());
        // SAFETY: duplicate only the intended pipe reader into fd 3.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut watchdog = command.spawn().unwrap();
        drop(reader);
        let mut ready = [0];
        watchdog
            .stderr
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"R");
        let failure = wait_and_recover_with(
            &mut watchdog,
            Duration::from_secs(3),
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected pidfd failure",
                ))
            },
            |timeout| cgroup.terminate_and_wait(timeout),
        )
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        assert!(!watchdog.try_wait().unwrap().unwrap().success());
        assert!(writer.write_all(b"G\n").is_err());
        assert!(!std::path::Path::new("/tmp/backwrap-pidfd-gate-marker").exists());
    }

    #[test]
    fn outer_result_rejects_malformed_and_trailing_data() {
        use std::io::Write;
        for bytes in [
            &b"bad"[..],
            &b"BW1\0\0\0\0\0\0\0\0extra"[..],
            &b"BW1\0\0\0\x7f\0\0\0\0"[..],
        ] {
            let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
            writer.write_all(bytes).unwrap();
            drop(writer);
            assert!(receive_watchdog_outcome(&mut reader, Duration::from_secs(1)).is_err());
        }
    }

    #[test]
    fn exec_observation_rejects_wrong_launch_version_and_truncation() {
        use std::io::Write;
        for bytes in [
            &b"bad"[..],
            &b"BWO2abcdefghijklmnop"[..],
            &b"BWO1abcdefghijklmnop"[..],
        ] {
            let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
            writer.write_all(bytes).unwrap();
            drop(writer);
            assert!(
                super::receive_exec_observed(&mut reader, [7; 16], Duration::from_secs(1)).is_err()
            );
        }
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        super::send_exec_observed(&mut writer, [7; 16], Duration::from_secs(1)).unwrap();
        super::receive_exec_observed(&mut reader, [7; 16], Duration::from_secs(1)).unwrap();
        assert!(super::send_exec_observed(&mut writer, [0; 16], Duration::from_secs(1)).is_err());
    }

    #[test]
    fn exec_observation_uses_one_deadline_for_fragmented_frames() {
        use std::io::Write;
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for byte in b"BWO1abcdefghijklmnop" {
                if writer.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = std::time::Instant::now();
        assert!(
            super::receive_exec_observed(
                &mut reader,
                *b"abcdefghijklmnop",
                Duration::from_millis(80)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_millis(300));
        drop(reader);
        sender.join().unwrap();
    }

    #[test]
    fn acknowledged_exec_exchange_orders_publication_and_rejects_bad_frames() {
        use std::io::Write;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let nonce = [9; 16];
        let (mut owner, mut watchdog) = std::os::unix::net::UnixStream::pair().unwrap();
        let published = Arc::new(AtomicBool::new(false));
        let completed = Arc::clone(&published);
        let receiver = std::thread::spawn(move || {
            super::receive_exec_observed_and_ack(&mut owner, nonce, Duration::from_secs(1), || {
                completed.store(true, Ordering::SeqCst);
                Ok(())
            })
        });
        super::send_exec_observed_and_wait_ack(&mut watchdog, nonce, Duration::from_secs(1))
            .unwrap();
        assert!(published.load(Ordering::SeqCst));
        receiver.join().unwrap().unwrap();

        for frame in [
            &b"BWA2abcdefghijklmnop"[..],
            &b"BWA1abcdefghijklmnop"[..],
            &b"BWA1"[..],
        ] {
            let (mut sender, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
            peer.write_all(frame).unwrap();
            drop(peer);
            assert!(
                super::send_exec_observed_and_wait_ack(&mut sender, nonce, Duration::from_secs(1))
                    .is_err()
            );
        }
        let (mut sender, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(
            super::send_exec_observed_and_wait_ack(&mut sender, [0; 16], Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn failed_publication_or_lost_ack_is_ambiguous_and_bounded() {
        use std::io::Write;
        let nonce = [8; 16];
        let (mut owner, mut watchdog) = std::os::unix::net::UnixStream::pair().unwrap();
        let receiver = std::thread::spawn(move || {
            let error = super::receive_exec_observed_and_ack(
                &mut owner,
                nonce,
                Duration::from_secs(1),
                || Err(io::Error::other("publication failed")),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "publication failed");
        });
        assert!(
            super::send_exec_observed_and_wait_ack(&mut watchdog, nonce, Duration::from_secs(1))
                .is_err()
        );
        receiver.join().unwrap();

        let (mut owner, mut watchdog) = std::os::unix::net::UnixStream::pair().unwrap();
        let receiver = std::thread::spawn(move || {
            let mut frame = [0; 20];
            owner.read_exact(&mut frame).unwrap();
            for byte in b"BWA1abcdefghijklmnop" {
                if owner.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = std::time::Instant::now();
        assert!(
            super::send_exec_observed_and_wait_ack(&mut watchdog, nonce, Duration::from_millis(80))
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_millis(300));
        drop(watchdog);
        receiver.join().unwrap();

        let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.write_all(b"BWO2abcdefghijklmnop").unwrap();
        let mut published = false;
        assert!(
            super::receive_exec_observed_and_ack(&mut owner, nonce, Duration::from_secs(1), || {
                published = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!published);
    }

    #[test]
    fn acknowledged_exchange_rejects_buffered_duplicate_before_publication() {
        use std::io::Write;
        let nonce = [6; 16];
        let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut frames = [0; 40];
        frames[..4].copy_from_slice(b"BWO1");
        frames[4..20].copy_from_slice(&nonce);
        frames[20..24].copy_from_slice(b"BWO1");
        frames[24..].copy_from_slice(&nonce);
        peer.write_all(&frames).unwrap();
        let mut published = false;
        let error =
            super::receive_exec_observed_and_ack(&mut owner, nonce, Duration::from_secs(1), || {
                published = true;
                Ok(())
            })
            .unwrap_err();
        assert!(!published, "buffered duplicate must prevent publication");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn acknowledged_exchange_rejects_late_duplicate_as_ambiguous() {
        use std::io::Write;
        let nonce = [6; 16];
        let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let (written_tx, written_rx) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let mut published = false;
            let error = super::receive_exec_observed_and_ack(
                &mut owner,
                nonce,
                Duration::from_secs(1),
                || {
                    published = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(published);
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            // Keep the receiver open until the test finishes writing the frame.
            written_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(owner);
        });
        peer.write_all(b"BWO1").unwrap();
        peer.write_all(&nonce).unwrap();
        let mut ack = [0; 20];
        peer.read_exact(&mut ack).unwrap();
        assert_eq!(&ack[..4], b"BWA1");
        assert_eq!(&ack[4..], &nonce);
        peer.write_all(b"BWO1").unwrap();
        peer.write_all(&nonce).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        written_tx.send(()).unwrap();
        receiver.join().unwrap();
    }

    #[test]
    fn acknowledged_exchange_rejects_duplicate_ack() {
        use std::io::Write;
        let nonce = [4; 16];
        let (mut watchdog, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let (written_tx, written_rx) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || {
            let mut event = [0; 20];
            peer.read_exact(&mut event).unwrap();
            for _ in 0..2 {
                peer.write_all(b"BWA1").unwrap();
                peer.write_all(&nonce).unwrap();
            }
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            written_tx.send(()).unwrap();
        });
        let error =
            super::send_exec_observed_and_wait_ack(&mut watchdog, nonce, Duration::from_secs(1))
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        written_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(watchdog);
        sender.join().unwrap();
    }

    #[test]
    fn worker_progress_validates_buffer_before_delivering_exec() {
        for bytes in [
            &b"BWE1BWE1"[..],
            &b"BWE1?"[..],
            &b"BWE1X\0\0\0\0!"[..],
            &b"BWZ"[..],
        ] {
            let mut observed = false;
            let mut calls = 0;
            let error = super::validate_worker_progress(bytes, &mut observed, &mut || {
                calls += 1;
                Ok(())
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!observed);
            assert_eq!(calls, 0);
        }

        let mut observed = false;
        let mut calls = 0;
        let mut callback = || {
            calls += 1;
            Ok(())
        };
        super::validate_worker_progress(b"BW", &mut observed, &mut callback).unwrap();
        super::validate_worker_progress(b"BWE1", &mut observed, &mut callback).unwrap();
        super::validate_worker_progress(b"BWE1X\0\0\0\0", &mut observed, &mut callback).unwrap();
        assert!(
            super::validate_worker_progress(b"BWE1BWE1", &mut observed, &mut callback).is_err()
        );
        assert!(observed);
        assert_eq!(calls, 1);
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn monitor_drains_split_results_and_rejects_extra_bytes() {
        use std::io::Write;
        const MODE: &str = "BACKWRAP_SPLIT_RESULT_TEST";
        if std::env::var_os(MODE).is_some() {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-split-result-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this dedicated subprocess owns all children and waits.
            let reaper = unsafe { Subreaper::enable() }.unwrap();
            // SAFETY: the test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            for extra in [false, true] {
                let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                let mut worker = Command::new("/bin/busybox").arg("true").spawn().unwrap();
                // Wait without consuming status, ensuring terminal-before-drain.
                loop {
                    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
                    assert_eq!(
                        unsafe {
                            libc::waitid(
                                libc::P_PID,
                                worker.id() as libc::id_t,
                                info.as_mut_ptr(),
                                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                            )
                        },
                        0
                    );
                    if unsafe { info.assume_init().si_pid() } != 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                let thread = std::thread::spawn(move || {
                    peer.write_all(b"BWE1X").unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    peer.write_all(&[0, 0, 0, 0]).unwrap();
                    if extra {
                        peer.write_all(b"!").unwrap();
                    }
                });
                // SAFETY: this process exclusively owns worker and cgroup.
                let result = unsafe {
                    reaper.monitor_result(&cgroup, &mut worker, &mut owner, Duration::from_secs(2))
                };
                thread.join().unwrap();
                if extra {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    assert!(result.unwrap().success());
                }
            }
            for malformed in [&b"BWE1BWE1"[..], &b"BWE1?"[..]] {
                let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                peer.write_all(malformed).unwrap();
                drop(peer);
                let mut worker = Command::new("/bin/busybox").arg("true").spawn().unwrap();
                let mut calls = 0;
                // SAFETY: this process exclusively owns worker and cgroup.
                let result = unsafe {
                    reaper.monitor_result_with_event(
                        &cgroup,
                        &mut worker,
                        &mut owner,
                        Duration::from_secs(2),
                        || {
                            calls += 1;
                            Ok(())
                        },
                    )
                };
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert_eq!(calls, 0);
            }
            {
                let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                let mut worker = Command::new("/bin/busybox")
                    .args(["sleep", "30"])
                    .spawn()
                    .unwrap();
                // SAFETY: this dedicated test owns the unreaped child and cgroup.
                let identity =
                    unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
                unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
                peer.write_all(b"BWE1").unwrap();
                drop(peer);
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                    reaper.monitor_result_with_event(
                        &cgroup,
                        &mut worker,
                        &mut owner,
                        Duration::from_secs(2),
                        || panic!("expected callback panic"),
                    )
                }));
                let payload = panic.unwrap_err();
                assert_eq!(
                    payload.downcast_ref::<&str>(),
                    Some(&"expected callback panic")
                );
                assert!(!cgroup.populated().unwrap());
                assert!(worker.try_wait().unwrap().is_some());
                assert_eq!(
                    unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
            }
            for acknowledge in [true, false] {
                let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
                peer.write_all(b"BWE1X\0\0\0\0").unwrap();
                drop(peer);
                let (mut observer, mut notifier) = std::os::unix::net::UnixStream::pair().unwrap();
                let receiver = std::thread::spawn(move || {
                    if acknowledge {
                        super::receive_exec_observed_and_ack(
                            &mut observer,
                            [5; 16],
                            Duration::from_secs(2),
                            || Ok(()),
                        )
                        .unwrap();
                    } else {
                        super::receive_exec_observed(
                            &mut observer,
                            [5; 16],
                            Duration::from_secs(2),
                        )
                        .unwrap();
                    }
                });
                let mut worker = Command::new("/bin/busybox").arg("true").spawn().unwrap();
                // SAFETY: this process exclusively owns worker and cgroup.
                let result = unsafe {
                    reaper.monitor_result_with_event(
                        &cgroup,
                        &mut worker,
                        &mut owner,
                        Duration::from_secs(2),
                        || {
                            super::send_exec_observed_and_wait_ack(
                                &mut notifier,
                                [5; 16],
                                Duration::from_secs(1),
                            )
                        },
                    )
                };
                receiver.join().unwrap();
                assert_eq!(result.is_ok(), acknowledge);
                let events =
                    std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
                assert!(events.lines().any(|line| line == "populated 0"));
                assert_eq!(
                    unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
            }
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::monitor_drains_split_results_and_rejects_extra_bytes",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn monitor_bounds_wait_for_worker_outside_cgroup() {
        const MODE: &str = "BACKWRAP_ESCAPED_WORKER_TEST";
        if std::env::var_os(MODE).is_some() {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-unplaced-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this dedicated subprocess owns all children and waits.
            let reaper = unsafe { Subreaper::enable() }.unwrap();
            // SAFETY: the test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut worker = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            let (mut owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            drop(peer);
            // SAFETY: this test owns the worker, even though it is unplaced.
            let failure = unsafe {
                reaper.monitor_result(&cgroup, &mut worker, &mut owner, Duration::from_millis(100))
            }
            .unwrap_err();
            assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
            worker.kill().unwrap();
            worker.wait().unwrap();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::monitor_bounds_wait_for_worker_outside_cgroup",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn ancestor_owns_gate_before_worker_and_helper_start() {
        use std::io::Write;
        const WORKER: &str = "BACKWRAP_ANCESTOR_GATE_TEST";
        if std::env::var_os(WORKER).is_some() {
            // SAFETY: this dedicated subprocess received only launcher-owned fds.
            let (reader, mut channel, transfer) =
                unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
            let gate_fd = reader.as_raw_fd();
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this worker owns helper waits and never owns the gate writer.
            let helper = match unsafe {
                crate::supervisor::spawn_helper_with_gate(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/busybox"),
                    &["true".into()],
                    reader,
                    Duration::from_secs(3),
                )
            } {
                Ok(helper) => helper,
                Err(_) => panic!("helper readiness failed"),
            };
            let expected = std::env::var_os("BACKWRAP_EXPECT_RELEASE").is_some();
            // SAFETY: this worker owns the live unreaped helper exclusively.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper) }.unwrap();
            channel.write_all(&helper.id().to_be_bytes()).unwrap();
            transfer
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            crate::supervisor_transfer::send_and_wait(&transfer, identity.as_fd()).unwrap();
            // SAFETY: this worker owns helper tracing and waits on this thread.
            let helper_pid = helper.id();
            let observer = unsafe {
                crate::exec_observation::ArmedExec::attach(helper, Duration::from_secs(3))
            }
            .unwrap();
            crate::supervisor_gate::send_ready(&mut channel, helper_pid, gate_fd).unwrap();
            match observer.wait_for_exec(Duration::from_secs(3)) {
                Ok(event) if expected => {
                    let (_, mut child) = event.resume().unwrap();
                    assert!(child.wait().unwrap().success());
                }
                Err(failure) if !expected => {
                    if let Some(mut child) = failure.child {
                        child.terminate_and_reap(Duration::from_secs(3)).unwrap();
                    }
                }
                _ => panic!("unexpected helper observation result"),
            }
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for release in [true, false] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-ancestor-gate-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: the test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "supervisor_recovery::tests::ancestor_owns_gate_before_worker_and_helper_start",
                    "--ignored",
                    "--nocapture",
                ])
                .env(WORKER, "1")
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            if release {
                command.env("BACKWRAP_EXPECT_RELEASE", "1");
            }
            // SAFETY: the worker is dedicated and waits for setup authorization.
            let mut worker = match unsafe { spawn_gated_worker(&cgroup, &worker_spec(&command)) } {
                Ok(worker) => worker,
                Err(_) => panic!("worker launch or placement failed"),
            };
            authorize_worker_setup(&mut worker).unwrap();
            // SAFETY: the private channels are exclusively owned by this test.
            let (identity, helper_pid) =
                unsafe { receive_helper_identity(&cgroup, &mut worker, Duration::from_secs(3)) }
                    .unwrap();
            if release {
                let mut gate =
                    crate::supervisor_gate::Gate::new(worker.gate.expect("gate retained"));
                crate::supervisor_gate::decide_release(
                    &mut gate,
                    &worker.channel,
                    crate::supervisor_gate::ReleasePrerequisites {
                        identity_retained: true,
                        placement_verified: true,
                        observer_attached: true,
                    },
                    helper_pid,
                    Duration::from_secs(3),
                )
                .unwrap();
            } else {
                let mut ready = [0; 12];
                worker.channel.read_exact(&mut ready).unwrap();
                assert_eq!(&ready[..4], b"BWR2");
                assert_eq!(&ready[4..8], &helper_pid.to_be_bytes());
                drop(worker.gate);
            }
            let status = worker.child.wait().unwrap();
            assert!(
                status.success(),
                "worker failed, release={release}: {status}"
            );
            drop(identity);
            cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn helper_identity_outside_cgroup_is_rejected_without_acknowledgement() {
        use std::io::Write;
        use std::os::fd::{AsFd, FromRawFd};
        const WORKER: &str = "BACKWRAP_OUTSIDE_IDENTITY_TEST";
        if std::env::var_os(WORKER).is_some() {
            // SAFETY: this dedicated process received launcher-owned fds.
            let (_gate, mut channel, transfer) =
                unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
            let pid: libc::pid_t = std::env::var("BACKWRAP_OUTSIDE_IDENTITY_PID")
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: pidfd_open only obtains a descriptor for the test process.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int };
            assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
            // SAFETY: pidfd_open returned a new descriptor owned by this process.
            let identity = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
            channel.write_all(&(pid as u32).to_be_bytes()).unwrap();
            transfer
                .set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            crate::supervisor_transfer::send(&transfer, identity.as_fd()).unwrap();
            let mut acknowledgement = [0];
            match transfer.recv(&mut acknowledgement) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                other => panic!("unexpected helper acknowledgement: {other:?}"),
            }
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-outside-identity-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut outside = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::helper_identity_outside_cgroup_is_rejected_without_acknowledgement",
                "--ignored",
                "--nocapture",
            ])
            .env(WORKER, "1")
            .env("BACKWRAP_OUTSIDE_IDENTITY_PID", outside.id().to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: the dedicated worker waits for authorization before sending.
        let mut worker = match unsafe { spawn_gated_worker(&cgroup, &worker_spec(&command)) } {
            Ok(worker) => worker,
            Err(_) => panic!("worker launch failed"),
        };
        authorize_worker_setup(&mut worker).unwrap();
        // The sender is deliberately faulty; the outside process is held
        // alive and unreaped by this test while its membership is checked.
        let error =
            unsafe { receive_helper_identity(&cgroup, &mut worker, Duration::from_secs(3)) }
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("gated child not found in cgroup.procs")
        );
        drop(worker.gate);
        drop(worker.transfer);
        assert!(worker.child.wait().unwrap().success());
        assert!(outside.try_wait().unwrap().is_none());
        outside.kill().unwrap();
        outside.wait().unwrap();
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn closed_standard_descriptor_fails_before_worker_spawn() {
        const CHILD: &str = "BACKWRAP_CLOSED_STANDARD_TEST";
        if std::env::var_os(CHILD).is_some() {
            let closed: libc::c_int = std::env::var("BACKWRAP_CLOSED_STANDARD_FD")
                .unwrap()
                .parse()
                .unwrap();
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-closed-standard-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new("/bin/busybox");
            command.arg("true");
            // SAFETY: this is a dedicated subprocess with no stream owners.
            assert_eq!(unsafe { libc::close(closed) }, 0);
            // SAFETY: this dedicated subprocess owns the disposable cgroup.
            match unsafe { spawn_gated_worker(&cgroup, &worker_spec(&command)) } {
                Err(WorkerLaunchError::BeforeSpawn(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput)
                }
                _ => panic!("expected a pre-spawn standard descriptor failure"),
            }
            return;
        }
        for fd in 0..=2 {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_recovery::tests::closed_standard_descriptor_fails_before_worker_spawn", "--ignored", "--nocapture"])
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
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn production_worker_protocol_observes_real_helper_exec() {
        const WORKER: &str = "BACKWRAP_PRODUCTION_WORKER_TEST";
        const PARENT: &str = "BACKWRAP_WORKER_ENV_PARENT";
        if std::env::var_os(PARENT).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_recovery::tests::production_worker_protocol_observes_real_helper_exec", "--ignored", "--nocapture"])
                .env(PARENT, "1")
                .env("BACKWRAP_WORKER_AMBIENT_SENTINEL", "not-for-worker")
                .output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        if std::env::var_os(WORKER).is_some() {
            assert!(std::env::var_os("BACKWRAP_WORKER_AMBIENT_SENTINEL").is_none());
            assert_eq!(
                std::env::var("BACKWRAP_EXPLICIT_WORKER_VALUE").unwrap(),
                "allowed"
            );
            use std::os::unix::fs::MetadataExt;
            let null = std::fs::metadata("/dev/null").unwrap();
            for fd in 0..=2 {
                let stream = std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
                assert_eq!(stream.rdev(), null.rdev(), "worker fd {fd} is not null");
            }
            let unexpected: i32 = std::env::var("BACKWRAP_UNEXPECTED_FD")
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: F_GETFD only inspects the inherited test descriptor.
            assert_eq!(unsafe { libc::fcntl(unexpected, libc::F_GETFD) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
            let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this is a dedicated worker with launcher-owned fds.
            let status = unsafe {
                run_gated_worker(
                    std::path::Path::new(&helper),
                    "offline-seccomp",
                    std::path::Path::new("/bin/busybox"),
                    &["true".into()],
                    Duration::from_secs(3),
                )
            }
            .unwrap();
            assert!(status.success());
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-production-worker-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        use std::os::fd::AsRawFd;
        let sentinel = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: duplicate creates a test-owned descriptor deliberately inheritable across exec.
        let unexpected = unsafe { libc::fcntl(sentinel.as_raw_fd(), libc::F_DUPFD, 200) };
        assert!(unexpected >= 200);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::production_worker_protocol_observes_real_helper_exec",
                "--ignored",
                "--nocapture",
            ])
            .env(WORKER, "1")
            .env(PARENT, "1")
            .env("BACKWRAP_UNEXPECTED_FD", unexpected.to_string())
            .env("BACKWRAP_EXPLICIT_WORKER_VALUE", "allowed")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: this dedicated worker waits for setup before creating children.
        let mut worker = match unsafe { spawn_gated_worker(&cgroup, &worker_spec(&command)) } {
            Ok(worker) => worker,
            Err(_) => panic!("worker launch failed"),
        };
        // SAFETY: the parent owns this duplicate and no longer needs it.
        assert_eq!(unsafe { libc::close(unexpected) }, 0);
        authorize_worker_setup(&mut worker).unwrap();
        // SAFETY: this test exclusively owns the private channels.
        let (identity, helper_pid) =
            unsafe { receive_helper_identity(&cgroup, &mut worker, Duration::from_secs(3)) }
                .unwrap();
        let mut gate = crate::supervisor_gate::Gate::new(worker.gate.expect("gate retained"));
        crate::supervisor_gate::decide_release(
            &mut gate,
            &worker.channel,
            crate::supervisor_gate::ReleasePrerequisites {
                identity_retained: true,
                placement_verified: true,
                observer_attached: true,
            },
            helper_pid,
            Duration::from_secs(3),
        )
        .unwrap();
        let status = worker.child.wait().unwrap();
        assert!(status.success(), "worker failed: {status}");
        drop(identity);
        cgroup.terminate_and_wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn production_watchdog_runs_real_worker_and_cleans_up() {
        const MODE: &str = "BACKWRAP_FULL_WATCHDOG_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                // SAFETY: this is a dedicated launcher-owned worker.
                let status = unsafe {
                    run_gated_worker(
                        std::path::Path::new(&helper),
                        "offline-seccomp",
                        std::path::Path::new("/bin/busybox"),
                        &["true".into()],
                        Duration::from_secs(3),
                    )
                }
                .unwrap();
                assert!(status.success());
                return;
            }
            Ok("watchdog") => {
                // SAFETY: this dedicated watchdog inherited the result socket.
                let mut outer = unsafe { take_watchdog_result_channel() }.unwrap();
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "supervisor_recovery::tests::production_watchdog_runs_real_worker_and_cleans_up", "--ignored", "--nocapture"])
                    .env(MODE, "worker").stdout(Stdio::null());
                let marker = std::env::var_os("BACKWRAP_EXEC_EVENT_MARKER").unwrap();
                // SAFETY: this dedicated process exclusively owns worker waits.
                let outcome = unsafe {
                    run_watchdog_with_event(
                        &cgroup,
                        &worker_spec(&command),
                        Duration::from_secs(3),
                        || std::fs::write(&marker, b"observed"),
                    )
                }
                .unwrap();
                send_watchdog_outcome(&mut outer, &outcome).unwrap();
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-full-watchdog-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("exec-observed");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::production_watchdog_runs_real_worker_and_cleans_up",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "watchdog")
            .env("BACKWRAP_EXEC_EVENT_MARKER", &marker)
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: the outer owner retains recovery authority for this cgroup.
        let (mut watchdog, mut result) =
            unsafe { WatchdogProcess::spawn_with_result(command, cgroup) }.unwrap();
        let outcome = watchdog
            .wait_result_and_recover(&mut result, Duration::from_secs(5))
            .unwrap();
        assert_eq!(std::fs::read(marker).unwrap(), b"observed");
        let mut diagnostic = String::new();
        watchdog
            .child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut diagnostic)
            .unwrap();
        assert!(outcome.success(), "watchdog failed: {diagnostic}");
    }

    #[test]
    #[ignore = "requires a disposable cgroup, rsync and BACKWRAP_TEST_HELPER"]
    fn trusted_copy_owner_runs_real_rsync() {
        const MODE: &str = "BACKWRAP_RSYNC_OWNER_TEST";
        const TEST: &str = "supervisor_recovery::tests::trusted_copy_owner_runs_real_rsync";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                let source = std::env::var_os("BACKWRAP_RSYNC_SOURCE").unwrap();
                let destination = std::env::var_os("BACKWRAP_RSYNC_DESTINATION").unwrap();
                // SAFETY: this dedicated worker owns the supplied setup and helper wait state.
                let status = unsafe {
                    run_trusted_copy_worker(
                        std::path::Path::new(&helper),
                        std::path::Path::new("/usr/bin/rsync"),
                        &["-a".into(), "--".into(), source, destination],
                        Duration::from_secs(10),
                    )
                }
                .unwrap();
                assert_eq!(
                    status.success(),
                    std::env::var_os("BACKWRAP_RSYNC_FAIL").is_none()
                );
                return;
            }
            Ok("watchdog") => {
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the owner protects this disposable cgroup and recovery authority.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut spec = WorkerLaunchSpec::new(std::env::current_exe().unwrap()).unwrap();
                spec.args(["--exact", TEST, "--ignored", "--nocapture"]);
                spec.env(MODE, "worker").unwrap();
                for name in [
                    "BACKWRAP_TEST_HELPER",
                    "BACKWRAP_RSYNC_SOURCE",
                    "BACKWRAP_RSYNC_DESTINATION",
                ] {
                    spec.env(name, std::env::var_os(name).unwrap()).unwrap();
                }
                if let Some(value) = std::env::var_os("BACKWRAP_RSYNC_FAIL") {
                    spec.env("BACKWRAP_RSYNC_FAIL", value).unwrap();
                }
                // SAFETY: this dedicated watchdog owns worker waits and cgroup placement.
                let outcome =
                    unsafe { run_watchdog(&cgroup, &spec, Duration::from_secs(12)) }.unwrap();
                // SAFETY: the owner supplies the unique result descriptor to this watchdog.
                let mut result = unsafe { take_watchdog_result_channel() }.unwrap();
                send_watchdog_outcome(&mut result, &outcome).unwrap();
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for fail in [false, true] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-rsync-")
                .tempdir_in(&parent)
                .unwrap();
            let files = tempfile::tempdir().unwrap();
            let source = files.path().join("source");
            let destination = files.path().join("destination");
            std::fs::create_dir(&source).unwrap();
            std::fs::create_dir(&destination).unwrap();
            std::fs::write(source.join("file"), b"supervised rsync").unwrap();
            let input = if fail {
                source.join("missing")
            } else {
                source.join("file")
            };
            // SAFETY: this test exclusively owns the disposable cgroup and child waits.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(MODE, "watchdog")
                .env("BACKWRAP_TEST_CGROUP", directory.path())
                .env("BACKWRAP_RSYNC_SOURCE", input)
                .env("BACKWRAP_RSYNC_DESTINATION", &destination)
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            if fail {
                command.env("BACKWRAP_RSYNC_FAIL", "1");
            }
            // SAFETY: the owner retains the child and independent cgroup recovery authority.
            let mut owner = unsafe { TrustedCopyOwner::spawn(command, cgroup) }.unwrap();
            let evidence = owner.wait(Duration::from_secs(20)).unwrap();
            assert!(evidence.recovery.wait.unwrap().success());
            assert!(evidence.recovery.reaped_status.unwrap().success());
            assert!(evidence.recovery.termination_error.is_none());
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            let outcome = evidence.watchdog_result.unwrap().unwrap();
            assert_eq!(outcome.payload_status.success(), !fail);
            assert!(outcome.worker_status.success());
            let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
            assert!(events.lines().any(|line| line == "populated 0"));
            if fail {
                assert!(!destination.join("missing").exists());
            } else {
                assert_eq!(
                    std::fs::read(destination.join("file")).unwrap(),
                    b"supervised rsync"
                );
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup, rsync and BACKWRAP_COPY_SUPERVISOR"]
    fn installed_copy_supervisor_runs_real_rsync() {
        use super::{Cgroup, TrustedCopyOwner};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let supervisor = std::env::var_os("BACKWRAP_COPY_SUPERVISOR").unwrap();
        let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
        for fail in [false, true] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-copy-process-")
                .tempdir_in(&parent)
                .unwrap();
            let files = tempfile::tempdir().unwrap();
            let source = files.path().join("source");
            let destination = files.path().join("destination");
            std::fs::create_dir(&source).unwrap();
            std::fs::create_dir(&destination).unwrap();
            std::fs::write(source.join("file"), b"supervised binary copy").unwrap();
            let input = source.join(if fail { "missing" } else { "file" });
            // SAFETY: this test owns the disposable cgroup and all child waits.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(&supervisor);
            command
                .arg("watchdog")
                .arg(directory.path())
                .arg(&helper)
                .arg("/usr/bin/rsync")
                .arg("12000")
                .args(["-a", "--"])
                .arg(input)
                .arg(&destination)
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            // SAFETY: this test protects the cgroup and retains independent recovery authority.
            let mut owner =
                unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(command, &cgroup) }.unwrap();
            let evidence = owner.wait(Duration::from_secs(20)).unwrap();
            assert!(evidence.recovery.wait.unwrap().success());
            assert!(evidence.recovery.reaped_status.unwrap().success());
            assert!(evidence.recovery.termination_error.is_none());
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            let outcome = evidence.watchdog_result.unwrap().unwrap();
            assert_eq!(outcome.payload_status.success(), !fail);
            assert!(outcome.worker_status.success());
            assert!(
                std::fs::read_to_string(directory.path().join("cgroup.events"))
                    .unwrap()
                    .lines()
                    .any(|line| line == "populated 0")
            );
            if fail {
                assert!(!destination.join("missing").exists());
            } else {
                assert_eq!(
                    std::fs::read(destination.join("file")).unwrap(),
                    b"supervised binary copy"
                );
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn trusted_copy_watchdog_kills_descendant_on_timeout() {
        const MODE: &str = "BACKWRAP_COPY_WATCHDOG_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                let marker = std::env::var_os("BACKWRAP_COPY_MARKER").unwrap();
                // SAFETY: this is a dedicated launcher-owned worker.
                let result = unsafe {
                    run_trusted_copy_worker(
                        std::path::Path::new(&helper),
                        std::path::Path::new("/bin/sh"),
                        &[
                            "-c".into(),
                            "(printf started > \"$1\"; sleep 30) & wait".into(),
                            "sh".into(),
                            marker,
                        ],
                        Duration::from_secs(8),
                    )
                };
                assert!(result.is_err());
                return;
            }
            Ok("watchdog") => {
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                let marker = std::env::var_os("BACKWRAP_COPY_MARKER").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut spec = WorkerLaunchSpec::new(std::env::current_exe().unwrap()).unwrap();
                spec.args([
                    "--exact",
                    "supervisor_recovery::tests::trusted_copy_watchdog_kills_descendant_on_timeout",
                    "--ignored",
                    "--nocapture",
                ]);
                spec.env(MODE, "worker").unwrap();
                spec.env(
                    "BACKWRAP_TEST_HELPER",
                    std::env::var_os("BACKWRAP_TEST_HELPER").unwrap(),
                )
                .unwrap();
                spec.env("BACKWRAP_COPY_MARKER", marker).unwrap();
                // SAFETY: this dedicated watchdog owns all waits and the cgroup.
                let result = unsafe { run_watchdog(&cgroup, &spec, Duration::from_secs(2)) };
                assert!(
                    matches!(result, Err(ref error) if error.kind() == io::ErrorKind::TimedOut),
                    "expected copy timeout, got {result:?}"
                );
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-copy-")
            .tempdir_in(parent)
            .unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("started");
        // SAFETY: the outer owner exclusively owns this disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::trusted_copy_watchdog_kills_descendant_on_timeout",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "watchdog")
            .env("BACKWRAP_COPY_MARKER", &marker)
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: the outer owner retains recovery authority.
        let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let evidence = watchdog.wait_and_recover_evidence(Duration::from_secs(15));
        assert!(evidence.wait.unwrap().success());
        assert!(evidence.termination_error.is_none());
        assert!(evidence.cgroup_cleanup.is_ok());
        assert_eq!(std::fs::read(marker).unwrap(), b"started");
        let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
        assert!(events.lines().any(|line| line == "populated 0"));
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn acknowledged_exec_channel_crosses_watchdog_process_boundary() {
        const MODE: &str = "BACKWRAP_ACK_PROCESS_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                // SAFETY: this dedicated worker owns launcher-provided descriptors.
                let status = unsafe {
                    run_gated_worker(
                        std::path::Path::new(&helper),
                        "offline-seccomp",
                        std::path::Path::new("/bin/busybox"),
                        &["true".into()],
                        Duration::from_secs(3),
                    )
                }
                .unwrap();
                assert!(status.success());
                return;
            }
            Ok("watchdog") => {
                // SAFETY: this trusted watchdog uniquely owns the inherited channels.
                let mut result = unsafe { take_watchdog_result_channel() }.unwrap();
                let mut event = unsafe { super::take_watchdog_exec_channel() }.unwrap();
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "supervisor_recovery::tests::acknowledged_exec_channel_crosses_watchdog_process_boundary", "--ignored", "--nocapture"])
                    .env(MODE, "worker").stdout(Stdio::null());
                // SAFETY: dedicated watchdog owns waits, cgroup and private event channel.
                let outcome = unsafe {
                    super::run_watchdog_with_exec_ack(
                        &cgroup,
                        &worker_spec(&command),
                        Duration::from_secs(3),
                        &mut event,
                        [11; 16],
                    )
                };
                if std::env::var_os("BACKWRAP_DROP_ACK").is_some() {
                    assert!(outcome.is_err());
                    return;
                }
                send_watchdog_outcome(&mut result, &outcome.unwrap()).unwrap();
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for case in [
            "success",
            "publish-fails",
            "publish-panics",
            "wrong-nonce",
            "drop-ack",
        ] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-ack-process-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: the test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "supervisor_recovery::tests::acknowledged_exec_channel_crosses_watchdog_process_boundary", "--ignored", "--nocapture"])
            .env(MODE, "watchdog").env("BACKWRAP_TEST_CGROUP", directory.path()).stdout(Stdio::null()).stderr(Stdio::piped());
            if case != "success" {
                command.env("BACKWRAP_DROP_ACK", "1");
            }
            // SAFETY: the outer owner retains recovery authority for this cgroup.
            let (mut watchdog, mut result, mut event) =
                unsafe { WatchdogProcess::spawn_with_result_and_exec_channel(command, cgroup) }
                    .unwrap();
            if case == "drop-ack" {
                super::receive_exec_observed(&mut event, [11; 16], Duration::from_secs(5)).unwrap();
                drop(event);
                assert!(
                    watchdog
                        .wait_result_and_recover(&mut result, Duration::from_secs(5))
                        .is_err()
                );
            } else {
                let mut published = false;
                let expected = if case == "wrong-nonce" {
                    [12; 16]
                } else {
                    [11; 16]
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    watchdog.exchange_exec_and_wait_result(
                        &mut event,
                        &mut result,
                        expected,
                        Duration::from_secs(5),
                        || {
                            published = true;
                            if case == "publish-panics" {
                                panic!("publication panic sentinel");
                            }
                            if case == "publish-fails" {
                                Err(io::Error::other("publication failed"))
                            } else {
                                Ok(())
                            }
                        },
                    )
                }));
                if case == "success" {
                    assert!(published);
                    assert!(outcome.unwrap().unwrap().success());
                } else if case == "publish-panics" {
                    assert!(published);
                    let panic = outcome.unwrap_err();
                    assert_eq!(
                        panic.downcast_ref::<&str>(),
                        Some(&"publication panic sentinel")
                    );
                    let evidence = watchdog.unwind_recovery_evidence().unwrap();
                    assert!(evidence.recovery.wait.is_ok());
                    assert!(evidence.recovery.termination_error.is_none());
                    assert!(evidence.recovery.cgroup_cleanup.is_ok());
                    assert!(
                        evidence
                            .watchdog_result
                            .as_ref()
                            .is_some_and(Result::is_err)
                    );
                    let original_error = watchdog.unwind_recovery_error().unwrap().to_string();
                    let (mut failed_event, event_peer) =
                        std::os::unix::net::UnixStream::pair().unwrap();
                    drop(event_peer);
                    assert!(
                        watchdog
                            .exchange_exec_and_wait_result(
                                &mut failed_event,
                                &mut result,
                                [11; 16],
                                Duration::from_secs(5),
                                || Ok(())
                            )
                            .is_err()
                    );
                    assert_eq!(
                        watchdog.unwind_recovery_error().unwrap().to_string(),
                        original_error
                    );
                    let preserved = watchdog.unwind_recovery_evidence().unwrap();
                    assert!(preserved.recovery.wait.is_ok());
                    assert!(preserved.recovery.cgroup_cleanup.is_ok());
                    assert!(
                        preserved
                            .watchdog_result
                            .as_ref()
                            .is_some_and(Result::is_err)
                    );
                } else {
                    assert_eq!(published, case == "publish-fails");
                    assert!(outcome.unwrap().is_err());
                }
                assert!(watchdog.child.try_wait().unwrap().is_some());
            }
            let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
            assert!(events.lines().any(|line| line == "populated 0"));
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup, OverlayFS and BACKWRAP_TEST_HELPER"]
    fn mounted_fixture_publication_crosses_real_watchdog_boundary() {
        mounted_fixture_watchdog(false);
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup, OverlayFS and BACKWRAP_TEST_HELPER"]
    fn checked_btrfs_fixture_crosses_real_watchdog_boundary() {
        mounted_fixture_watchdog(true);
    }

    #[test]
    fn nested_owner_liveness_rejects_closed_or_unsolicited_frames() {
        use std::io::Write;
        let (owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(super::ensure_nested_owner_live(&owner).is_ok());
        peer.write_all(b"unexpected").unwrap();
        assert!(super::ensure_nested_owner_live(&owner).is_err());
        let (owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        // A concurrent fork can temporarily retain a duplicate of this endpoint.
        peer.shutdown(std::net::Shutdown::Both).unwrap();
        drop(peer);
        assert!(super::ensure_nested_owner_live(&owner).is_err());
    }

    #[test]
    fn nested_owner_liveness_tracks_duplicate_peer_until_shutdown() {
        let (owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let retained_peer = peer.try_clone().unwrap();
        drop(peer);
        assert!(super::ensure_nested_owner_live(&owner).is_ok());
        retained_peer.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(super::ensure_nested_owner_live(&owner).is_err());
    }

    #[test]
    #[ignore = "requires a disposable cgroup, bubblewrap and BACKWRAP_TEST_HELPER"]
    fn nested_watchdog_stops_payload_after_owner_process_death() {
        use std::io::{Read, Write};
        const MODE: &str = "BACKWRAP_NESTED_LIFETIME_OWNER";
        if std::env::var_os(MODE).is_some() {
            let group = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            let marker = std::env::var_os("BACKWRAP_TEST_MARKER").unwrap();
            // SAFETY: this disposable guest protects the cgroup and launch paths.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&group)) }.unwrap();
            let mut command = Command::new("/backwrap-fixture-supervisor");
            command.args([
                "nested-watchdog",
                group.to_str().unwrap(),
                "/backwrap-exec-helper",
                "/bin/busybox",
                "12000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "sh",
                "-c",
                "echo started > \"$1\"; exec /bin/busybox sleep 30",
                "fixture",
                marker.to_str().unwrap(),
            ]);
            // SAFETY: this process exclusively owns the watchdog and private channels.
            let (mut watchdog, mut result, mut event, lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [29; 16],
                Duration::from_secs(12),
                || {
                    std::io::stderr().write_all(b"A")?;
                    Ok(())
                },
            );
            drop(lifetime);
            panic!(
                "owner unexpectedly completed before being killed: exchange={:?}",
                evidence.exchange
            );
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-owner-lifetime-")
            .tempdir_in(parent)
            .unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker_path = marker_dir.path().join("started");
        // SAFETY: the observer retains independent recovery for this guest cgroup.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "supervisor_recovery::tests::nested_watchdog_stops_payload_after_owner_process_death", "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_TEST_CGROUP", group.path())
            .env("BACKWRAP_TEST_MARKER", &marker_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn().unwrap();
        let mut acknowledgment = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut acknowledgment)
            .unwrap();
        if acknowledgment != *b"A" {
            let mut diagnostic = Vec::from(acknowledgment);
            owner
                .stderr
                .as_mut()
                .unwrap()
                .read_to_end(&mut diagnostic)
                .unwrap();
            let status = owner.wait().unwrap();
            panic!(
                "nested owner failed before acknowledgement ({status}): {}",
                String::from_utf8_lossy(&diagnostic)
            );
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !marker_path.exists() {
            assert!(Instant::now() < deadline, "nested payload did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cgroup.populated().unwrap());
        owner.kill().unwrap();
        assert!(!owner.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while cgroup.populated().unwrap() {
            if Instant::now() >= deadline {
                let _ = cgroup.terminate_and_wait(Duration::from_secs(3));
                panic!("watchdog failed to clean up after owner death");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup, bubblewrap and BACKWRAP_TEST_HELPER"]
    fn nested_watchdog_stops_payload_when_owner_dies_during_exec_ack() {
        use std::io::{Read, Write};
        const MODE: &str = "BACKWRAP_NESTED_ACK_OWNER";
        if std::env::var_os(MODE).is_some() {
            let group = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&group)) }.unwrap();
            let mut command = Command::new("/backwrap-fixture-supervisor");
            command.args([
                "nested-watchdog",
                group.to_str().unwrap(),
                "/backwrap-exec-helper",
                "/bin/busybox",
                "12000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "sleep",
                "30",
            ]);
            // SAFETY: this disposable owner holds all private channels and wait state.
            let (_watchdog, _result, mut event, _lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
            let mut frame = [0; 20];
            event.read_exact(&mut frame).unwrap();
            assert_eq!(&frame[..4], b"BWO1");
            std::io::stderr().write_all(b"A").unwrap();
            loop {
                std::thread::park();
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-owner-ack-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this observer independently retains the disposable group.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "supervisor_recovery::tests::nested_watchdog_stops_payload_when_owner_dies_during_exec_ack", "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_TEST_CGROUP", group.path())
            .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let mut ready = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(ready, *b"A");
        assert!(cgroup.populated().unwrap());
        owner.kill().unwrap();
        assert!(!owner.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while cgroup.populated().unwrap() {
            if Instant::now() >= deadline {
                let _ = cgroup.terminate_and_wait(Duration::from_secs(3));
                panic!("watchdog failed to clean up after owner death during ACK");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup, bubblewrap and BACKWRAP_TEST_HELPER"]
    fn nested_guardian_death_records_unknown_after_real_payload_exec() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-nested-unknown-")
            .tempdir_in(parent)
            .unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("started");
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this disposable guest protects the journal and cgroup.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let initial = Record {
            version: 1,
            transaction_id: "nested-unknown".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.unwrap();
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity(&initial.transaction_id, &cgroup) }.unwrap();
        unsafe { journal.append(State::Active) }.unwrap();
        let mut command = Command::new("/backwrap-fixture-supervisor");
        command.args([
            "nested-watchdog",
            group.path().to_str().unwrap(),
            "/backwrap-exec-helper",
            "/bin/busybox",
            "12000",
            "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
            "sh",
            "-c",
            "echo started > \"$1\"; exec /bin/busybox sleep 30",
            "fixture",
            marker.to_str().unwrap(),
        ]);
        // SAFETY: the owner retains the protected cgroup, private channels and wait state.
        let (watchdog, _result, mut event, _lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut outer = unsafe { OuterGuardianRecovery::new(watchdog, journal) };
        super::receive_exec_observed_and_ack(&mut event, [29; 16], Duration::from_secs(12), || {
            Ok(())
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !marker.exists() {
            assert!(Instant::now() < deadline, "nested payload did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(outer.watchdog.cgroup.populated().unwrap());
        outer.watchdog.child.kill().unwrap();
        // SAFETY: guardian death leaves this active execution unresolved; all handles remain protected.
        let evidence = unsafe { outer.recover_and_record_unknown(Duration::from_secs(5)) };
        assert!(
            evidence
                .recovery
                .wait
                .as_ref()
                .is_ok_and(|status| !status.success())
        );
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert_eq!(
            outer.journal_head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup, bubblewrap and BACKWRAP_TEST_HELPER"]
    fn nested_guardian_retains_mounted_storage_after_payload_exec() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::unix::net::UnixDatagram;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-mounted-nested-")
            .tempdir_in(parent)
            .unwrap();
        let storage_parent = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap();
        let storage = tempfile::Builder::new()
            .prefix("backwrap-mounted-nested-")
            .tempdir_in(storage_parent)
            .unwrap();
        std::process::Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(storage.path().join("source-subvol"))
            .status()
            .unwrap()
            .success()
            .then_some(())
            .unwrap();
        std::fs::write(storage.path().join("source-subvol/file"), b"baseline").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let namespace = crate::overlay_mount::PrivateMountNamespace::enter().unwrap();
        // SAFETY: this disposable guest protects the journal, storage and cgroups.
        let mut journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let initial = Record {
            version: 1,
            transaction_id: "nested-mounted".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.unwrap();
        unsafe {
            crate::offline_fixture::prepare_guest_baseline(
                &storage.path().join("source-subvol"),
                &storage.path().join("baseline"),
                &mut journal,
                "nested-mounted",
            )
        }
        .unwrap();
        let mut layer =
            unsafe { crate::storage::BtrfsOverlayStorage.prepare_named(storage.path(), "overlay") }
                .unwrap();
        unsafe { layer.bind_btrfs_journal(&journal, "nested-mounted") }.unwrap();
        let target = storage.path().join("merged");
        std::fs::create_dir(&target).unwrap();
        let mount = namespace
            .mount_overlay(&storage.path().join("baseline"), &mut layer, &target)
            .unwrap();
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity(&initial.transaction_id, &cgroup) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        let retained = match unsafe {
            receive_preparing_journal_and_ack(&receiver, root.path(), &cgroup, "nested-mounted")
        } {
            Ok(journal) => journal,
            Err(_) => panic!("preparing handoff failed"),
        };
        let mut ack = [0];
        assert_eq!(sender.recv(&mut ack).unwrap(), 1);
        assert_eq!(ack, *b"A");
        assert_eq!(retained.head().unwrap().unwrap().state, State::Preparing);
        let marker = target.join("file");
        let mut command = Command::new("/backwrap-fixture-supervisor");
        command.args([
            "nested-watchdog",
            group.path().to_str().unwrap(),
            "/backwrap-exec-helper",
            "/bin/busybox",
            "12000",
            "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
            "sh",
            "-c",
            "echo changed > \"$1\"; exec /bin/busybox sleep 30",
            "fixture",
            marker.to_str().unwrap(),
        ]);
        let (watchdog, _result, mut event, _lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut outer = unsafe { OuterGuardianRecovery::new(watchdog, retained) };
        super::receive_exec_observed_and_ack(&mut event, [29; 16], Duration::from_secs(12), || {
            unsafe { outer.journal.append(State::Active) }
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok(())
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while std::fs::read(&marker).unwrap() == b"baseline" {
            assert!(
                Instant::now() < deadline,
                "nested payload did not modify mounted storage"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        outer.watchdog.child.kill().unwrap();
        let evidence = unsafe { outer.recover_and_record_unknown(Duration::from_secs(5)) };
        assert!(
            evidence
                .recovery
                .wait
                .as_ref()
                .is_ok_and(|status| !status.success())
        );
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert_eq!(std::fs::read(&marker).unwrap(), b"changed\n");
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(mount);
        let view = unsafe {
            crate::storage::inspect_interrupted_btrfs_pair(storage.path(), &mut outer.journal)
        }
        .unwrap();
        assert_eq!(
            view.read_baseline(std::path::Path::new("file"), 16)
                .unwrap(),
            b"baseline"
        );
        assert_eq!(
            view.read_upper(std::path::Path::new("file"), 16).unwrap(),
            b"changed\n"
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup, bubblewrap and BACKWRAP_TEST_HELPER"]
    fn nested_guardian_death_before_exec_publication_preserves_unknown() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-preparing-unknown-")
            .tempdir_in(parent)
            .unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("started");
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this disposable guest protects the journal and cgroup.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let initial = Record {
            version: 1,
            transaction_id: "preparing-unknown".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.unwrap();
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity(&initial.transaction_id, &cgroup) }.unwrap();
        let mut command = Command::new("/backwrap-fixture-supervisor");
        command.args([
            "nested-watchdog",
            group.path().to_str().unwrap(),
            "/backwrap-exec-helper",
            "/bin/busybox",
            "12000",
            "1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e",
            "sh",
            "-c",
            "echo started > \"$1\"; exec /bin/busybox sleep 30",
            "fixture",
            marker.to_str().unwrap(),
        ]);
        // SAFETY: the owner retains the protected cgroup, private channels and wait state.
        let (watchdog, _result, _event, _lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut outer = unsafe { OuterGuardianRecovery::new(watchdog, journal) };
        let deadline = Instant::now() + Duration::from_secs(12);
        while !marker.exists() {
            assert!(Instant::now() < deadline, "nested payload did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            outer.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(outer.watchdog.cgroup.populated().unwrap());
        outer.watchdog.child.kill().unwrap();
        // SAFETY: the payload ran but the exec event was not published or acknowledged.
        let evidence = unsafe { outer.recover_and_record_unknown(Duration::from_secs(5)) };
        assert!(
            evidence
                .recovery
                .wait
                .as_ref()
                .is_ok_and(|status| !status.success())
        );
        assert!(evidence.recovery.termination_error.is_none());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    fn nested_readiness_rejects_truncation_and_invalid_content() {
        use std::io::Write;
        for bytes in [&b"READY\n"[..], &b"READY"[..], &b"FAILED"[..]] {
            let (mut owner, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
            peer.write_all(bytes).unwrap();
            drop(peer);
            let result = super::read_nested_ready(&mut owner, Duration::from_secs(1));
            assert_eq!(result.is_ok(), bytes == b"READY\n");
        }
    }

    #[test]
    fn nested_readiness_stops_promptly_when_owner_disconnects() {
        let (mut status, _worker) = std::os::unix::net::UnixStream::pair().unwrap();
        let (owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            peer.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let started = Instant::now();
        let error =
            super::read_nested_ready_with_check(&mut status, Duration::from_secs(5), &mut || {
                super::ensure_nested_owner_live(&owner)
            })
            .unwrap_err();
        closer.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn nested_setup_rejects_owner_loss_during_partial_frame_and_transfer() {
        use std::io::Write;
        let (mut channel, mut worker) = std::os::unix::net::UnixStream::pair().unwrap();
        let (owner, owner_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        worker.write_all(&[1, 2]).unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            owner_peer.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let mut frame = [0; 4];
        let start = Instant::now();
        let error =
            super::nested_setup_read(&mut channel, &owner, Duration::from_secs(5), &mut frame)
                .unwrap_err();
        closer.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(&frame[..2], &[1, 2]);
        assert!(start.elapsed() < Duration::from_secs(2));

        let (transfer, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let (owner, owner_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            owner_peer.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let start = Instant::now();
        let error =
            super::wait_nested_transfer(&transfer, &owner, Duration::from_secs(5)).unwrap_err();
        closer.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn nested_setup_preserves_partial_frames_and_times_out() {
        use std::io::Write;
        let (mut channel, mut worker) = std::os::unix::net::UnixStream::pair().unwrap();
        let (owner, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            worker.write_all(&[1, 2]).unwrap();
            std::thread::sleep(Duration::from_millis(80));
            worker.write_all(&[3, 4]).unwrap();
        });
        let mut frame = [0; 4];
        super::nested_setup_read(&mut channel, &owner, Duration::from_secs(2), &mut frame).unwrap();
        writer.join().unwrap();
        assert_eq!(frame, [1, 2, 3, 4]);

        let (transfer, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let error =
            super::wait_nested_transfer(&transfer, &owner, Duration::from_millis(80)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn nested_exec_ack_wait_stops_when_owner_disconnects() {
        use std::io::Read;
        let (mut event, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let (owner, owner_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut frame = [0; 20];
            peer.read_exact(&mut frame).unwrap();
            owner_peer.shutdown(std::net::Shutdown::Both).unwrap();
            std::thread::sleep(Duration::from_millis(150));
        });
        let started = Instant::now();
        let error = super::send_exec_observed_and_wait_ack_with_owner(
            &mut event,
            [1; 16],
            Duration::from_secs(5),
            &owner,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() < Duration::from_secs(2));
        worker.join().unwrap();
    }

    #[test]
    fn nested_exec_write_stops_when_owner_disconnects() {
        use std::io::Write;
        let (mut event, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        event.set_nonblocking(true).unwrap();
        let buffer = [0; 4096];
        loop {
            match event.write(&buffer) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("cannot fill test socket: {error}"),
            }
        }
        event.set_nonblocking(false).unwrap();
        let (owner, owner_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            owner_peer.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let started = Instant::now();
        let error = super::send_exec_observed_and_wait_ack_with_owner(
            &mut event,
            [2; 16],
            Duration::from_secs(5),
            &owner,
        )
        .unwrap_err();
        worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn mounted_fixture_watchdog(btrfs: bool) {
        use crate::offline_fixture::{LaunchBoundFixture, MountedFixtureOwner};
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::{BtrfsOverlayStorage, OverlayStorage, StorageBackend};
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};

        const MODE: &str = "BACKWRAP_MOUNTED_WATCHDOG_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                let target = std::env::var_os("BACKWRAP_TEST_TARGET").unwrap();
                let marker = std::path::Path::new(&target).join("marker");
                let script = if std::env::var_os("BACKWRAP_TEST_REJECT").is_some()
                    || std::env::var_os("BACKWRAP_TEST_LOST_ACK").is_some()
                    || std::env::var_os("BACKWRAP_TEST_OWNER_FAULT").is_some()
                {
                    "/bin/busybox sleep 30 & echo $! > \"$1\"; wait"
                } else if std::env::var_os("BACKWRAP_TEST_PAYLOAD_FAILURE").is_some() {
                    "printf failed > \"$1\"; exit 23"
                } else {
                    "printf changed > \"$1\""
                };
                // SAFETY: this dedicated worker owns its launcher channels and child.
                let status = unsafe {
                    run_gated_worker(
                        std::path::Path::new(&helper),
                        "offline-seccomp",
                        std::path::Path::new("/bin/busybox"),
                        &[
                            "sh".into(),
                            "-c".into(),
                            script.into(),
                            "backwrap-test".into(),
                            marker.into_os_string(),
                        ],
                        Duration::from_secs(3),
                    )
                }
                .unwrap();
                assert_eq!(
                    status.success(),
                    std::env::var_os("BACKWRAP_TEST_PAYLOAD_FAILURE").is_none()
                );
                return;
            }
            Ok("watchdog") => {
                // SAFETY: this dedicated watchdog uniquely owns the channels.
                let mut result = unsafe { take_watchdog_result_channel() }.unwrap();
                let mut event = unsafe { super::take_watchdog_exec_channel() }.unwrap();
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent retains exclusive ownership of this test cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", if btrfs { "supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary" } else { "supervisor_recovery::tests::mounted_fixture_publication_crosses_real_watchdog_boundary" }, "--ignored", "--nocapture"])
                    .env(MODE, "worker")
                    .env("BACKWRAP_TEST_TARGET", std::env::var_os("BACKWRAP_TEST_TARGET").unwrap());
                if std::env::var_os("BACKWRAP_TEST_REJECT").is_some() {
                    command.env("BACKWRAP_TEST_REJECT", "1");
                }
                if std::env::var_os("BACKWRAP_TEST_LOST_ACK").is_some() {
                    command.env("BACKWRAP_TEST_LOST_ACK", "1");
                }
                if std::env::var_os("BACKWRAP_TEST_OWNER_FAULT").is_some() {
                    command.env("BACKWRAP_TEST_OWNER_FAULT", "1");
                }
                if std::env::var_os("BACKWRAP_TEST_PAYLOAD_FAILURE").is_some() {
                    command.env("BACKWRAP_TEST_PAYLOAD_FAILURE", "1");
                }
                // SAFETY: this process exclusively owns worker waits and its channel.
                let outcome = unsafe {
                    super::run_watchdog_with_exec_ack(
                        &cgroup,
                        &worker_spec(&command),
                        Duration::from_secs(3),
                        &mut event,
                        [29; 16],
                    )
                };
                if std::env::var_os("BACKWRAP_TEST_REJECT").is_some()
                    || std::env::var_os("BACKWRAP_TEST_LOST_ACK").is_some()
                    || std::env::var_os("BACKWRAP_TEST_OWNER_FAULT").is_some()
                {
                    assert!(outcome.is_err());
                } else {
                    send_watchdog_outcome(&mut result, &outcome.unwrap()).unwrap();
                }
                return;
            }
            _ => {}
        }

        // This guest test is a dedicated process with no shared filesystem context.
        let namespace = PrivateMountNamespace::enter().unwrap();
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for case in [
            "success",
            "reject",
            "lost-ack",
            "owned-success",
            "owned-teardown",
            "owned-teardown-retain",
            "owned-unpublished-retained",
            "owned-ambiguous-retained",
            "owned-bad-nonce",
            "owned-unattempted-preparing",
            "owned-unattempted-active",
            "owned-busy",
            "owned-lost-ack",
            "owned-panic",
            "owned-payload-failure",
            "owned-real-supervisor",
            "owned-real-supervisor-failure",
            "owned-real-supervisor-restricted",
            "owned-real-supervisor-restricted-failure",
            "owned-real-supervisor-restricted-failure-busy",
            "owned-real-supervisor-restricted-probe",
            "owned-real-supervisor-signal",
            "owned-real-supervisor-nested",
            "owned-real-supervisor-nested-failure",
            "owned-real-supervisor-nested-lost-ack",
            "owned-real-supervisor-nested-owner-death",
            "owned-real-supervisor-nested-lifetime-loss",
            "owned-real-supervisor-nested-watchdog-death",
        ] {
            if case.starts_with("owned-") && !btrfs {
                continue;
            }
            let reject = case == "reject";
            let lost_ack = case == "lost-ack";
            let root = if btrfs {
                tempfile::tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
                    .unwrap()
            } else {
                tempfile::tempdir().unwrap()
            };
            let source = root.path().join("source");
            let lower = root.path().join("lower");
            let target = root.path().join("target");
            let journal_root = root.path().join("journal");
            if btrfs {
                assert!(
                    Command::new("/usr/bin/btrfs")
                        .args(["subvolume", "create"])
                        .arg(&source)
                        .status()
                        .unwrap()
                        .success()
                );
                std::fs::write(source.join("baseline-evidence"), b"baseline").unwrap();
            } else {
                std::fs::create_dir(&lower).unwrap();
            }
            std::fs::create_dir(&target).unwrap();
            std::fs::create_dir(&journal_root).unwrap();
            std::fs::create_dir(journal_root.join("entries")).unwrap();
            std::fs::create_dir(journal_root.join("staging")).unwrap();
            std::fs::write(journal_root.join("lock"), b"").unwrap();
            // SAFETY: the dedicated guest test exclusively owns this journal.
            let mut journal = unsafe { ProtectedJournal::open(&journal_root) }.unwrap();
            let initial = Record {
                version: 1,
                transaction_id: "task".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            // SAFETY: the transaction is synthetic and the journal is empty.
            unsafe { journal.initialize(&initial) }.unwrap();
            let mut layer = if btrfs {
                // SAFETY: the guest protects the source, paths and journal.
                unsafe {
                    crate::offline_fixture::prepare_guest_baseline(
                        &source,
                        &lower,
                        &mut journal,
                        "task",
                    )
                }
                .unwrap();
                let layer =
                    unsafe { BtrfsOverlayStorage.prepare_named(root.path(), "overlay") }.unwrap();
                unsafe { layer.bind_btrfs_journal(&journal, "task") }.unwrap();
                layer
            } else {
                OverlayStorage.prepare(root.path()).unwrap()
            };
            let mut owner = if btrfs {
                // SAFETY: this guest owns the protected journal and both Btrfs identities.
                let baseline = unsafe {
                    crate::storage_snapshot::reopen_guest_baseline(root.path(), &mut journal)
                }
                .unwrap();
                unsafe {
                    MountedFixtureOwner::mount_checked_btrfs(
                        &namespace, baseline, &mut layer, &target,
                    )
                }
                .unwrap()
            } else {
                let mount = namespace
                    .mount_overlay(&lower, &mut layer, &target)
                    .unwrap();
                // SAFETY: this test exclusively owns both disposable fixture handles.
                unsafe { MountedFixtureOwner::new(&mut journal, mount) }
            };
            let merged_view = std::fs::File::open(&target).unwrap();
            let unrelated_view = std::fs::File::open(&lower).unwrap();
            assert!(owner.matches_merged_root(&merged_view).unwrap());
            assert!(!owner.matches_merged_root(&unrelated_view).unwrap());
            let directory = tempfile::Builder::new()
                .prefix("backwrap-mounted-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: the guest test exclusively owns this cgroup and all children.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = if case.starts_with("owned-real-supervisor") {
                let mut command = Command::new("/backwrap-fixture-supervisor");
                // This namespace mode is a disposable Btrfs guest fixture only.
                let script = if matches!(
                    case,
                    "owned-real-supervisor-nested-lost-ack"
                        | "owned-real-supervisor-nested-lifetime-loss"
                        | "owned-real-supervisor-nested-watchdog-death"
                ) {
                    "/bin/busybox sleep 30 & echo $! > \"$1\"; wait"
                } else if case == "owned-real-supervisor-nested-owner-death" {
                    "printf released > \"$1\""
                } else if case == "owned-real-supervisor-failure"
                    || case.starts_with("owned-real-supervisor-restricted-failure")
                    || case == "owned-real-supervisor-nested-failure"
                {
                    "printf failed > \"$1\"; exit 23"
                } else if case == "owned-real-supervisor-signal" {
                    "printf failed > \"$1\"; kill -TERM $$"
                } else {
                    "printf changed > \"$1\""
                };
                command
                    .arg(if case.starts_with("owned-real-supervisor-nested") {
                        "nested-watchdog"
                    } else if case.starts_with("owned-real-supervisor-restricted") {
                        "restricted-watchdog"
                    } else {
                        "watchdog"
                    })
                    .arg(directory.path())
                    .arg(std::env::var_os("BACKWRAP_TEST_HELPER").unwrap());
                if case == "owned-real-supervisor-restricted-probe" {
                    command.args([
                        "/backwrap-restricted-payload",
                        "3000",
                        "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                        "--probe",
                    ]);
                } else {
                    command.args([
                        "/bin/busybox",
                        "3000",
                        "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                        "sh",
                        "-c",
                        script,
                        "fixture",
                    ]);
                }
                command.arg(target.join("marker"));
                command
            } else {
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", if btrfs { "supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary" } else { "supervisor_recovery::tests::mounted_fixture_publication_crosses_real_watchdog_boundary" }, "--ignored", "--nocapture"])
                    .env(MODE, "watchdog").env("BACKWRAP_TEST_CGROUP", directory.path())
                    .env("BACKWRAP_TEST_TARGET", &target);
                command
            };
            command.stdout(Stdio::null()).stderr(Stdio::piped());
            if case.starts_with("owned-real-supervisor-nested") {
                command.stderr(Stdio::inherit());
            }
            if reject {
                command.env("BACKWRAP_TEST_REJECT", "1");
            }
            if lost_ack {
                command.env("BACKWRAP_TEST_LOST_ACK", "1");
            }
            if matches!(case, "owned-lost-ack" | "owned-panic") {
                command.env("BACKWRAP_TEST_OWNER_FAULT", "1");
            }
            if case == "owned-payload-failure" {
                command.env("BACKWRAP_TEST_PAYLOAD_FAILURE", "1");
            }
            if case.starts_with("owned-") {
                // Every rejected launch leaves the original cgroup and fixture accessible.
                for (id, nonce, program) in [
                    ("task", [0; 16], "/bin/busybox"),
                    ("wrong", [29; 16], "/bin/busybox"),
                    ("task", [29; 16], "/no-such-backwrap-watchdog"),
                ] {
                    // SAFETY: this disposable guest owns the fixture and cgroup.
                    assert!(
                        unsafe {
                            LaunchBoundFixture::spawn(
                                &mut owner,
                                Command::new(program),
                                &cgroup,
                                id.into(),
                                nonce,
                            )
                        }
                        .is_err()
                    );
                    assert_eq!(owner.head().unwrap().unwrap().state, State::Preparing);
                    assert!(owner.matches_merged_root(&merged_view).unwrap());
                }
                // SAFETY: the command, cgroup, journal and mount are guest-owned.
                let expected_nonce = if case == "owned-bad-nonce" {
                    [30; 16]
                } else {
                    [29; 16]
                };
                let mut launch = if case.starts_with("owned-real-supervisor-nested") {
                    let args: Vec<std::ffi::OsString> =
                        command.get_args().skip(6).map(Into::into).collect();
                    let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                    let spec = crate::offline_fixture::FixtureWatchdogSpec {
                        supervisor: std::path::Path::new("/backwrap-fixture-supervisor"),
                        cgroup_path: directory.path(),
                        helper: std::path::Path::new(&helper),
                        executable: std::path::Path::new("/bin/busybox"),
                        arguments: &args,
                        timeout: Duration::from_secs(3),
                        nonce: expected_nonce,
                    };
                    // SAFETY: this disposable guest owns the fixture, watchdog and cgroup.
                    unsafe {
                        LaunchBoundFixture::spawn_nested_fixture_watchdog(
                            &mut owner,
                            spec,
                            &cgroup,
                            "task".into(),
                        )
                    }
                    .unwrap()
                } else {
                    unsafe {
                        LaunchBoundFixture::spawn(
                            &mut owner,
                            command,
                            &cgroup,
                            "task".into(),
                            expected_nonce,
                        )
                    }
                    .unwrap()
                };
                // SAFETY: this checks an absent exchange; no unmount is attempted.
                assert!(unsafe { launch.finalize_retained() }.is_err());
                assert!(unsafe { launch.record_failed_exchange() }.is_err());
                assert_eq!(launch.head().unwrap().unwrap().state, State::Preparing);
                if matches!(
                    case,
                    "owned-real-supervisor-nested-lifetime-loss"
                        | "owned-real-supervisor-nested-watchdog-death"
                ) {
                    let start = Instant::now();
                    let wait_for_descendant = || -> io::Result<()> {
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while !target.join("marker").exists() {
                            if Instant::now() >= deadline {
                                return Err(io::Error::other("descendant readiness timed out"));
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Ok(())
                    };
                    let mut killer = None;
                    let outcome = if case == "owned-real-supervisor-nested-lifetime-loss" {
                        launch.exchange_with_lifetime_test_fault(
                            Duration::from_secs(5),
                            |lifetime| {
                                wait_for_descendant()?;
                                lifetime.shutdown(std::net::Shutdown::Both)
                            },
                        )
                    } else {
                        launch.exchange_with_watchdog_test_fault(
                            Duration::from_secs(5),
                            |pid, event| {
                                wait_for_descendant()?;
                                killer = Some(std::thread::spawn(move || {
                                    let deadline = Instant::now() + Duration::from_secs(2);
                                    loop {
                                        let mut poll = libc::pollfd {
                                            fd: event.as_raw_fd(),
                                            events: libc::POLLIN,
                                            revents: 0,
                                        };
                                        // SAFETY: this test owns a live clone of the private event socket.
                                        let ready = unsafe { libc::poll(&mut poll, 1, 10) };
                                        assert!(ready >= 0);
                                        let mut byte = [0u8; 1];
                                        // SAFETY: this nonblocking peek does not consume protocol data.
                                        let n = unsafe {
                                            libc::recv(
                                                event.as_raw_fd(),
                                                byte.as_mut_ptr().cast(),
                                                1,
                                                libc::MSG_PEEK | libc::MSG_DONTWAIT,
                                            )
                                        };
                                        if n == 0 {
                                            // SAFETY: the watchdog is an unreaped direct child of the test.
                                            assert_eq!(
                                                unsafe {
                                                    libc::kill(pid as libc::pid_t, libc::SIGKILL)
                                                },
                                                0
                                            );
                                            break;
                                        }
                                        assert!(
                                            Instant::now() < deadline,
                                            "acknowledgement barrier timed out"
                                        );
                                    }
                                }));
                                Ok(())
                            },
                        )
                    };
                    if let Some(killer) = killer {
                        killer.join().unwrap();
                    }
                    assert!(outcome.is_err());
                    assert!(start.elapsed() < Duration::from_secs(4));
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Active);
                    if case == "owned-real-supervisor-nested-watchdog-death" {
                        assert!(launch.evidence().unwrap().exchange.is_ok());
                        assert!(
                            !launch
                                .evidence()
                                .unwrap()
                                .recovery
                                .reaped_status
                                .unwrap()
                                .success()
                        );
                    }
                    assert!(launch.evidence().unwrap().recovery.cgroup_cleanup.is_ok());
                    assert!(launch.matches_merged_root(&merged_view).unwrap());
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    // SAFETY: this disposable guest protects paths and has no outside users.
                    assert!(unsafe { teardown.inspect_interrupted_layers(root.path()) }.is_err());
                    assert!(unsafe { teardown.record_execution_unknown_after_recovery() }.is_err());
                    assert!(
                        teardown
                            .recover_processes(Duration::from_secs(3))
                            .cgroup_cleanup
                            .is_ok()
                    );
                    // SAFETY: all guest payloads stopped and the paths are protected.
                    let inspection =
                        unsafe { teardown.inspect_interrupted_layers(root.path()) }.unwrap();
                    assert_eq!(
                        inspection
                            .read_baseline(std::path::Path::new("baseline-evidence"), 8)
                            .unwrap(),
                        b"baseline"
                    );
                    assert!(
                        !inspection
                            .read_upper(std::path::Path::new("marker"), 32)
                            .unwrap()
                            .is_empty()
                    );
                    drop(inspection);
                    // This is a post-ack watchdog failure, not a failed exchange.
                    // Keep the unresolved transaction mounted for independent recovery.
                    assert!(unsafe { teardown.record_failed_exchange_after_recovery() }.is_err());
                    // SAFETY: the guest owns and quiesces the fixture and its journal.
                    unsafe { teardown.record_execution_unknown_after_recovery() }.unwrap();
                    assert_eq!(
                        teardown.head().unwrap().unwrap().state,
                        State::ExecutionUnknown
                    );
                    assert!(unsafe { teardown.record_execution_unknown_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_retained_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    let inspection =
                        unsafe { teardown.inspect_interrupted_layers(root.path()) }.unwrap();
                    assert!(
                        !inspection
                            .read_upper(std::path::Path::new("marker"), 32)
                            .unwrap()
                            .is_empty()
                    );
                    drop(inspection);
                    let launch = teardown.into_launch();
                    assert_eq!(
                        launch.head().unwrap().unwrap().state,
                        State::ExecutionUnknown
                    );
                    drop(launch);
                    drop(merged_view);
                    drop(unrelated_view);
                    drop(owner);
                    continue;
                }
                if case == "owned-real-supervisor-nested-owner-death" {
                    let (fixture, mut watchdog, event, result, lifetime) = launch.into_parts();
                    event.shutdown(std::net::Shutdown::Both).unwrap();
                    let recovery = watchdog.wait_and_recover_evidence(Duration::from_secs(5));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    assert!(!target.join("marker").exists());
                    assert_eq!(fixture.head().unwrap().unwrap().state, State::Preparing);
                    assert!(fixture.matches_merged_root(&merged_view).unwrap());
                    drop((watchdog, event, result, lifetime));
                    drop(merged_view);
                    drop(unrelated_view);
                    drop(owner);
                    continue;
                }
                if case == "owned-unattempted-preparing" {
                    // A watchdog may have released the payload before the owner
                    // consumes any event; no exchange evidence is not success.
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    let recovery = teardown.recover_processes(Duration::from_secs(5));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    assert_eq!(teardown.head().unwrap().unwrap().state, State::Preparing);
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    drop(teardown.into_launch());
                    drop(merged_view);
                    drop(unrelated_view);
                    drop(owner);
                    continue;
                }
                if case == "owned-unattempted-active" {
                    // This synthetic journal phase does not establish a payload outcome.
                    unsafe { launch.test_record_active() }.unwrap();
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    let recovery = teardown.recover_processes(Duration::from_secs(5));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    assert_eq!(teardown.head().unwrap().unwrap().state, State::Active);
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    drop(teardown.into_launch());
                    drop(merged_view);
                    drop(unrelated_view);
                    drop(owner);
                    continue;
                }
                if matches!(
                    case,
                    "owned-lost-ack" | "owned-panic" | "owned-real-supervisor-nested-lost-ack"
                ) {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        launch.exchange_with_test_fault(Duration::from_secs(5), |event| {
                            let deadline = Instant::now() + Duration::from_secs(2);
                            while !target.join("marker").exists() {
                                if Instant::now() >= deadline {
                                    return Err(io::Error::other("descendant readiness timed out"));
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            if case == "owned-panic" {
                                panic!("publication fault sentinel");
                            }
                            event.shutdown(std::net::Shutdown::Both)
                        })
                    }));
                    if case == "owned-panic" {
                        assert!(outcome.is_err());
                        let unwind = launch.unwind_recovery_evidence().unwrap();
                        assert!(unwind.recovery.cgroup_cleanup.is_ok());
                        assert!(unwind.recovery.reaped_status.is_some());
                    } else {
                        assert!(outcome.unwrap().is_err());
                        assert!(launch.evidence().unwrap().recovery.cgroup_cleanup.is_ok());
                    }
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Active);
                    assert!(launch.exchange(Duration::from_secs(5)).is_err());
                    // SAFETY: this tests the missing/failed evidence guard only.
                    assert!(unsafe { launch.finalize_retained() }.is_err());
                    let marker = std::fs::read(target.join("marker")).unwrap();
                    assert!(!marker.is_empty());
                    let events =
                        std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
                    assert!(events.lines().any(|line| line == "populated 0"));
                    assert!(launch.matches_merged_root(&merged_view).unwrap());
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    // SAFETY: no recovery has been retained yet.
                    assert!(unsafe { teardown.record_failed_exchange_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    let recovery = teardown.recover_processes(Duration::from_secs(3));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.termination_error.is_none());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    // SAFETY: an unclassified exchange failure cannot authorize unmount.
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    // SAFETY: the guest owns the fixture and has stopped its users.
                    unsafe { teardown.record_failed_exchange_after_recovery() }.unwrap();
                    assert_eq!(
                        teardown.head().unwrap().unwrap().state,
                        State::ExecutionUnknown
                    );
                    assert!(unsafe { teardown.record_failed_exchange_after_recovery() }.is_err());
                    // SAFETY: an interrupted exchange cannot authorize finalization or unmount.
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    assert!(
                        unsafe { teardown.retry_failed_retained_after_unmount_error() }.is_err()
                    );
                    assert_eq!(std::fs::read(target.join("marker")).unwrap(), marker);
                    drop(merged_view);
                    drop(unrelated_view);
                    assert_eq!(
                        teardown.head().unwrap().unwrap().state,
                        State::ExecutionUnknown
                    );
                    drop(teardown.into_launch());
                    drop(owner);
                    // SAFETY: the guest independently protects and quiesces the layers.
                    let upper = unsafe {
                        crate::storage::inspect_interrupted_btrfs_pair(root.path(), &mut journal)
                    }
                    .unwrap();
                    assert_eq!(
                        upper
                            .read_upper(std::path::Path::new("marker"), 128)
                            .unwrap(),
                        marker
                    );
                    continue;
                }
                let exchanged = launch.exchange(Duration::from_secs(5));
                assert!(launch.evidence().is_some());
                assert!(launch.exchange(Duration::from_secs(5)).is_err());
                if case == "owned-bad-nonce" {
                    assert!(exchanged.is_err());
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Preparing);
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    let recovery = teardown.recover_processes(Duration::from_secs(3));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    // SAFETY: this disposable guest owns and quiesces the fixture.
                    unsafe { teardown.record_failed_exchange_after_recovery() }.unwrap();
                    assert_eq!(
                        teardown.head().unwrap().unwrap().state,
                        State::ExecutionUnknown
                    );
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    drop(teardown.into_launch());
                    drop(merged_view);
                    drop(unrelated_view);
                    drop(owner);
                    // SAFETY: this disposable guest protects and quiesces both layers.
                    let layers = unsafe {
                        crate::storage::inspect_interrupted_btrfs_pair(root.path(), &mut journal)
                    }
                    .unwrap();
                    assert_eq!(
                        layers
                            .read_baseline(std::path::Path::new("baseline-evidence"), 8)
                            .unwrap(),
                        b"baseline"
                    );
                    continue;
                }
                if matches!(
                    case,
                    "owned-payload-failure"
                        | "owned-real-supervisor-failure"
                        | "owned-real-supervisor-restricted-failure"
                        | "owned-real-supervisor-restricted-failure-busy"
                        | "owned-real-supervisor-nested-failure"
                        | "owned-real-supervisor-signal"
                ) {
                    assert!(exchanged.is_err());
                    let evidence = launch.evidence().unwrap();
                    assert!(evidence.exchange.is_ok());
                    assert!(evidence.recovery.cgroup_cleanup.is_ok());
                    let outcome = evidence.watchdog_result.as_ref().unwrap().as_ref().unwrap();
                    if case == "owned-real-supervisor-signal" {
                        use std::os::unix::process::ExitStatusExt;
                        assert_eq!(outcome.payload_status.signal(), Some(libc::SIGTERM));
                    } else {
                        assert_eq!(outcome.payload_status.code(), Some(23));
                    }
                    assert!(!outcome.success());
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Active);
                    // SAFETY: this checks failure evidence and must not unmount.
                    assert!(unsafe { launch.finalize_retained() }.is_err());
                    assert_eq!(std::fs::read(target.join("marker")).unwrap(), b"failed");
                    let events =
                        std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
                    assert!(events.lines().any(|line| line == "populated 0"));
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    // SAFETY: absent recovery must prevent failure-state mutation.
                    assert!(unsafe { teardown.record_active_failed_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    let recovery = teardown.recover_processes(Duration::from_secs(3));
                    assert!(recovery.reaped_status.is_some());
                    assert!(recovery.termination_error.is_none());
                    assert!(recovery.cgroup_cleanup.is_ok());
                    // SAFETY: the guest protects the owner and observed failed execution.
                    unsafe { teardown.record_active_failed_after_recovery() }.unwrap();
                    if case == "owned-real-supervisor-restricted-failure-busy" {
                        // SAFETY: retained views deliberately force a busy unmount.
                        assert!(
                            unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err()
                        );
                        // SAFETY: the retained views still prevent unmount; the
                        // live owner preserves the same failed-finalizing state.
                        assert!(
                            unsafe { teardown.retry_failed_retained_after_unmount_error() }
                                .is_err()
                        );
                        assert_eq!(
                            teardown.head().unwrap().unwrap().state,
                            State::FailedFinalizing
                        );
                        assert_eq!(std::fs::read(target.join("marker")).unwrap(), b"failed");
                        assert_eq!(
                            teardown.head().unwrap().unwrap().state,
                            State::FailedFinalizing
                        );
                        assert_eq!(std::fs::read(target.join("marker")).unwrap(), b"failed");
                        // SAFETY: failed finalization cannot be blindly repeated.
                        assert!(
                            unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err()
                        );
                    }
                    drop(merged_view);
                    drop(unrelated_view);
                    if case == "owned-real-supervisor-restricted-failure-busy" {
                        // SAFETY: this live owner observed the definite unmount error;
                        // the guest stopped users and prevented intervening changes.
                        unsafe { teardown.retry_failed_retained_after_unmount_error() }.unwrap();
                    } else {
                        // SAFETY: the guest established quiescence and owns the mount.
                        unsafe { teardown.finalize_failed_retained_after_recovery() }.unwrap();
                    }
                    assert_eq!(
                        teardown.head().unwrap().unwrap().state,
                        State::FailedRetained
                    );
                    assert!(teardown.recovery().is_some());
                    let launch = teardown.into_launch();
                    assert!(launch.evidence().is_some());
                    drop(launch);
                    drop(owner);
                    // SAFETY: the guest protects the retained failed container.
                    let upper = unsafe {
                        crate::storage::inspect_failed_btrfs_overlay(root.path(), &mut journal)
                    }
                    .unwrap();
                    assert_eq!(
                        upper
                            .read_file(std::path::Path::new("marker"), 128)
                            .unwrap(),
                        b"failed"
                    );
                    continue;
                }
                exchanged.unwrap();
                // SAFETY: a successful exchange cannot be marked failed.
                assert!(unsafe { launch.record_failed_exchange() }.is_err());
                assert_eq!(launch.head().unwrap().unwrap().state, State::Active);
                let active = launch.head_position().unwrap().unwrap();
                let mut mismatch = active.clone();
                mismatch.record.state = State::Preparing;
                assert!(launch.sync_expected_position(&mismatch).is_err());
                launch.sync_expected_position(&active).unwrap();
                assert_eq!(launch.head_position().unwrap(), Some(active));
                let expected = if case == "owned-real-supervisor-restricted-probe" {
                    &b"RESTRICTED_PAYLOAD_PASSED"[..]
                } else {
                    &b"changed"[..]
                };
                assert_eq!(std::fs::read(target.join("marker")).unwrap(), expected);
                let events =
                    std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
                assert!(events.lines().any(|line| line == "populated 0"));
                if matches!(case, "owned-teardown" | "owned-teardown-retain") {
                    let mut teardown = crate::offline_fixture::FixtureTeardown::new(launch);
                    // SAFETY: this exercises the missing-recovery guard only.
                    assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_retained_after_recovery() }.is_err());
                    let evidence = teardown.recover_processes(Duration::from_secs(3));
                    assert!(evidence.reaped_status.is_some());
                    assert!(evidence.termination_error.is_none());
                    assert!(evidence.cgroup_cleanup.is_ok());
                    // SAFETY: successful exchanges cannot be recorded as failures.
                    assert!(unsafe { teardown.record_failed_exchange_after_recovery() }.is_err());
                    assert!(unsafe { teardown.finalize_failed_retained_after_recovery() }.is_err());
                    // SAFETY: retained views deliberately keep the mount busy.
                    if case == "owned-teardown-retain" {
                        assert!(unsafe { teardown.finalize_retained_after_recovery() }.is_err());
                        assert_eq!(teardown.head().unwrap().unwrap().state, State::Finalizing);
                        assert!(
                            unsafe { teardown.retry_retained_after_unpublished_record() }.is_err()
                        );
                    } else {
                        assert!(unsafe { teardown.unmount_after_recovery() }.is_err());
                        assert_eq!(teardown.head().unwrap().unwrap().state, State::Active);
                    }
                    assert_eq!(std::fs::read(target.join("marker")).unwrap(), expected);
                    drop(merged_view);
                    drop(unrelated_view);
                    // SAFETY: the guest owns all users, cgroup and mount namespace.
                    if case == "owned-teardown-retain" {
                        unsafe { teardown.retry_retained_after_unmount_error() }.unwrap();
                        assert_eq!(teardown.head().unwrap().unwrap().state, State::Retained);
                        assert!(unsafe { teardown.retry_retained_after_unmount_error() }.is_err());
                    } else {
                        unsafe { teardown.unmount_after_recovery() }.unwrap();
                        unsafe { teardown.unmount_after_recovery() }.unwrap();
                    }
                    assert!(teardown.recovery().is_some());
                    let launch = teardown.into_launch();
                    assert_eq!(
                        launch.head().unwrap().unwrap().state,
                        if case == "owned-teardown-retain" {
                            State::Retained
                        } else {
                            State::Active
                        }
                    );
                    drop(launch);
                    drop(owner);
                    // The coordinator does not discard or claim retention.
                    assert_eq!(
                        std::fs::read(layer.upper().join("marker")).unwrap(),
                        expected
                    );
                    continue;
                }
                if matches!(
                    case,
                    "owned-unpublished-retained" | "owned-ambiguous-retained"
                ) {
                    // SAFETY: this validates the guard before finalization starts.
                    assert!(unsafe { launch.retry_retained_after_unpublished_record() }.is_err());
                    drop(merged_view);
                    drop(unrelated_view);
                    let fault = if case == "owned-unpublished-retained" {
                        crate::transaction_record::Stage::Write
                    } else {
                        crate::transaction_record::Stage::DirectorySync
                    };
                    // SAFETY: the guest owns all mount users and the cgroup is empty.
                    let failure = unsafe {
                        launch.finalize_retained_with_test_fault(&mut |stage| {
                            if stage == fault {
                                Err(io::Error::other("retained fault"))
                            } else {
                                Ok(())
                            }
                        })
                    }
                    .unwrap_err();
                    assert!(matches!(
                        failure,
                        crate::transaction_record::PublishError::PublishedButNotDurable(_)
                    ));
                    assert_eq!(
                        launch.head().unwrap().unwrap().state,
                        if case == "owned-unpublished-retained" {
                            State::Finalizing
                        } else {
                            State::Retained
                        }
                    );
                    // The durable intent makes both failures recovery-only.
                    assert!(unsafe { launch.retry_retained_after_unpublished_record() }.is_err());
                    drop(launch);
                    drop(owner);
                    assert!(journal.pending_transition().unwrap().is_some());
                    assert_eq!(
                        std::fs::read(layer.upper().join("marker")).unwrap(),
                        expected
                    );
                    continue;
                }
                if case == "owned-busy" {
                    // SAFETY: this validates the guard before finalization starts.
                    assert!(unsafe { launch.retry_retained_after_unmount_error() }.is_err());
                    // SAFETY: this deliberately tests the mount-busy failure path.
                    assert!(unsafe { launch.finalize_retained() }.is_err());
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Finalizing);
                    assert_eq!(std::fs::read(target.join("marker")).unwrap(), expected);
                    // SAFETY: the retained views still force a definite unmount error.
                    assert!(unsafe { launch.retry_retained_after_unmount_error() }.is_err());
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Finalizing);
                    drop(merged_view);
                    drop(unrelated_view);
                    // SAFETY: the one-shot guard prevents a blind retry after failure.
                    assert!(unsafe { launch.finalize_retained() }.is_err());
                    // SAFETY: the live owner observed the definite busy unmount,
                    // all guest users stopped, and no remount or mutation occurred.
                    unsafe { launch.retry_retained_after_unmount_error() }.unwrap();
                    assert_eq!(launch.head().unwrap().unwrap().state, State::Retained);
                    // SAFETY: the retained state rejects a duplicate retry.
                    assert!(unsafe { launch.retry_retained_after_unmount_error() }.is_err());
                    drop(launch);
                    drop(owner);
                    // SAFETY: the guest protects the retained quiescent container.
                    let upper = unsafe {
                        crate::storage::reopen_retained_btrfs_overlay(root.path(), &mut journal)
                    }
                    .unwrap();
                    assert_eq!(
                        upper
                            .read_file(std::path::Path::new("marker"), 128)
                            .unwrap(),
                        expected
                    );
                    continue;
                }
                drop(merged_view);
                drop(unrelated_view);
                // SAFETY: the test independently checked its cgroup and owns all mount users.
                unsafe { launch.finalize_retained() }.unwrap();
                assert_eq!(launch.head().unwrap().unwrap().state, State::Retained);
                // SAFETY: this only exercises the one-shot guard, without unmounting again.
                assert!(unsafe { launch.finalize_retained() }.is_err());
                drop(launch);
                drop(owner);
                // SAFETY: this guest owns the protected, quiescent container.
                let upper = unsafe {
                    crate::storage::reopen_retained_btrfs_overlay(root.path(), &mut journal)
                }
                .unwrap();
                assert_eq!(
                    upper
                        .read_file(std::path::Path::new("marker"), 128)
                        .unwrap(),
                    expected
                );
                continue;
            }
            // SAFETY: the test retains the channels, cgroup and direct-child wait.
            let (mut watchdog, mut result, mut event) =
                unsafe { WatchdogProcess::spawn_with_result_and_exec_channel(command, cgroup) }
                    .unwrap();
            // The payload is already running when its exec event is observed.
            // Rejection stops it but cannot undo its pre-acknowledgement writes.
            let id = if reject { "wrong" } else { "task" };
            let mut observed_descendant = None;
            let close_event = event.try_clone().unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [29; 16],
                Duration::from_secs(5),
                || {
                    if reject || lost_ack {
                        let deadline = Instant::now() + Duration::from_secs(2);
                        let pid = loop {
                            if let Ok(value) = std::fs::read_to_string(target.join("marker")) {
                                if let Ok(pid) = value.trim().parse::<i32>() {
                                    break pid;
                                }
                            }
                            if Instant::now() >= deadline {
                                return Err(io::Error::other("descendant readiness timed out"));
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        };
                        let members =
                            std::fs::read_to_string(directory.path().join("cgroup.procs"))?;
                        if !members.lines().any(|entry| entry == pid.to_string()) {
                            return Err(io::Error::other("descendant was not in the test cgroup"));
                        }
                        // SAFETY: signal 0 does not modify the observed process.
                        if unsafe { libc::kill(pid, 0) } != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        observed_descendant = Some(pid);
                    }
                    // SAFETY: the trusted, private launch channel belongs to this fixture.
                    unsafe { owner.record_exec_observed(id) }.map_err(io::Error::other)?;
                    assert_eq!(owner.head()?.unwrap().state, State::Active);
                    if !owner.matches_merged_root(&merged_view)? {
                        return Err(io::Error::other("merged fixture identity changed"));
                    }
                    if lost_ack {
                        close_event.shutdown(std::net::Shutdown::Both)?;
                    }
                    Ok(())
                },
            );
            assert!(evidence.recovery.wait.is_ok());
            assert!(evidence.recovery.termination_error.is_none());
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            assert_eq!(evidence.exchange.is_err(), reject || lost_ack);
            if reject || lost_ack {
                assert!(evidence.exchange.is_err());
                assert_eq!(
                    owner.head().unwrap().unwrap().state,
                    if reject {
                        State::Preparing
                    } else {
                        State::Active
                    }
                );
                let pid = observed_descendant.expect("live in-cgroup descendant was not observed");
                // SAFETY: signal 0 only queries existence; the isolated guest has no PID reuse here.
                assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
            } else {
                assert!(
                    matches!(&evidence.watchdog_result, Some(Ok(outcome)) if outcome.success())
                );
                assert_eq!(owner.head().unwrap().unwrap().state, State::Active);
                assert_eq!(std::fs::read(target.join("marker")).unwrap(), b"changed");
                assert!(!lower.join("marker").exists());
            }
            assert!(watchdog.child.try_wait().unwrap().is_some());
            let events = std::fs::read_to_string(directory.path().join("cgroup.events")).unwrap();
            assert!(events.lines().any(|line| line == "populated 0"));
            assert!(owner.matches_merged_root(&merged_view).unwrap());
            if reject {
                // This post-exec failure can already have changed the overlay.
                let marker = std::fs::read(target.join("marker")).unwrap();
                assert_eq!(
                    std::str::from_utf8(&marker)
                        .unwrap()
                        .trim()
                        .parse::<i32>()
                        .unwrap(),
                    observed_descendant.unwrap()
                );
                assert!(!lower.join("marker").exists());
                // SAFETY: this test owns the fixture and observed launch failure;
                // the mount and its side effects remain intact for inspection.
                unsafe { owner.record_preparing_failed("task") }.unwrap();
                assert_eq!(owner.head().unwrap().unwrap().state, State::PreparingFailed);
                assert_eq!(std::fs::read(target.join("marker")).unwrap(), marker);
            }
            if lost_ack {
                // The exec event is post-exec: the worker already wrote to the overlay.
                let marker = std::fs::read(target.join("marker")).unwrap();
                assert_eq!(
                    std::str::from_utf8(&marker)
                        .unwrap()
                        .trim()
                        .parse::<i32>()
                        .unwrap(),
                    observed_descendant.unwrap()
                );
                assert!(!lower.join("marker").exists());
                // SAFETY: this test owns the fixture, observed the failed
                // exchange and independently checked the watchdog and cgroup.
                unsafe { owner.record_active_failed("task") }.unwrap();
                assert_eq!(owner.head().unwrap().unwrap().state, State::ActiveFailed);
                assert_eq!(std::fs::read(target.join("marker")).unwrap(), marker);
                assert!(!lower.join("marker").exists());
            }
            let retained_marker = if reject || lost_ack {
                Some(std::fs::read(target.join("marker")).unwrap())
            } else {
                None
            };
            // The caller must release every view before requesting unmount.
            drop(merged_view);
            drop(unrelated_view);
            if (reject || lost_ack) && btrfs {
                // SAFETY: this dedicated guest owns the fixture and verified its users stopped.
                unsafe { owner.finalize_failed_retained("task") }.unwrap();
                assert_eq!(owner.head().unwrap().unwrap().state, State::FailedRetained);
                assert!(std::fs::read_dir(&target).unwrap().next().is_none());
            } else if reject || lost_ack {
                // SAFETY: the dedicated guest test has no other fixture users.
                unsafe { owner.unmount() }.unwrap();
            } else {
                // SAFETY: the dedicated test owns all users, the watchdog exited,
                // and the exclusively owned cgroup was independently inspected.
                unsafe { owner.finalize_retained_after_watchdog("task", &evidence) }.unwrap();
                assert_eq!(owner.head().unwrap().unwrap().state, State::Retained);
                assert!(std::fs::read_dir(&target).unwrap().next().is_none());
            }
            drop(owner);
            if btrfs {
                if reject || lost_ack {
                    // SAFETY: this guest owns both protected, quiescent layers.
                    let pair =
                        unsafe { crate::storage::inspect_btrfs_pair(root.path(), &mut journal) }
                            .unwrap();
                    assert_eq!(
                        pair.read_baseline(std::path::Path::new("baseline-evidence"), 8)
                            .unwrap(),
                        b"baseline"
                    );
                    assert_eq!(
                        pair.read_upper(std::path::Path::new("marker"), 128)
                            .unwrap(),
                        retained_marker.as_deref().unwrap()
                    );
                    drop(pair);
                    assert_eq!(
                        journal.head().unwrap().unwrap().state,
                        State::FailedRetained
                    );
                }
                // SAFETY: the guest protects the journal and container and has stopped fixture users.
                let upper = if reject || lost_ack {
                    unsafe {
                        crate::storage::inspect_failed_btrfs_overlay(root.path(), &mut journal)
                    }
                } else {
                    unsafe {
                        crate::storage::reopen_retained_btrfs_overlay(root.path(), &mut journal)
                    }
                }
                .unwrap();
                let expected = retained_marker.as_deref().unwrap_or(b"changed");
                assert_eq!(
                    upper
                        .read_file(std::path::Path::new("marker"), 128)
                        .unwrap(),
                    expected
                );
                drop(upper);
            }
            if !btrfs {
                layer.discard().unwrap();
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup, CAP_SETPCAP and BACKWRAP_TEST_HELPER"]
    fn restricted_watchdog_reduces_capabilities_before_payload() {
        const MODE: &str = "BACKWRAP_RESTRICTED_WATCHDOG_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                if std::env::var_os("BACKWRAP_INJECT_CAP_DENIAL").is_some() {
                    // This denial is inherited by the helper and prevents capset.
                    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
                        [(libc::SYS_capset, vec![])].into_iter().collect(),
                        seccompiler::SeccompAction::Allow,
                        seccompiler::SeccompAction::Errno(libc::EPERM as u32),
                        std::env::consts::ARCH.try_into().unwrap(),
                    )
                    .unwrap()
                    .try_into()
                    .unwrap();
                    seccompiler::apply_filter(&program).unwrap();
                }
                // SAFETY: this is a dedicated launcher-owned worker.
                let status = unsafe {
                    run_restricted_gated_worker(
                        std::path::Path::new(&helper),
                        std::path::Path::new("/bin/busybox"),
                        &["true".into()],
                        Duration::from_secs(3),
                    )
                };
                if std::env::var_os("BACKWRAP_INJECT_CAP_DENIAL").is_some() {
                    assert!(status.is_err());
                    return;
                }
                let status = status.unwrap();
                assert!(status.success());
                return;
            }
            Ok("watchdog") => {
                // SAFETY: this watchdog inherited its private result channel.
                let mut outer = unsafe { take_watchdog_result_channel() }.unwrap();
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "supervisor_recovery::tests::restricted_watchdog_reduces_capabilities_before_payload", "--ignored", "--nocapture"])
                    .env(MODE, "worker").stdout(Stdio::null());
                // SAFETY: this dedicated watchdog exclusively owns worker waits.
                let outcome = unsafe {
                    run_watchdog(&cgroup, &worker_spec(&command), Duration::from_secs(3))
                };
                if std::env::var_os("BACKWRAP_INJECT_CAP_DENIAL").is_some() {
                    assert!(outcome.is_err());
                    return;
                }
                let outcome = outcome.unwrap();
                send_watchdog_outcome(&mut outer, &outcome).unwrap();
                return;
            }
            _ => {}
        }
        if std::env::var_os("BACKWRAP_INJECT_CAP_DENIAL").is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_recovery::tests::restricted_watchdog_reduces_capabilities_before_payload", "--ignored", "--nocapture"])
                .env("BACKWRAP_INJECT_CAP_DENIAL", "1").status().unwrap();
            assert!(status.success());
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-restricted-watchdog-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "supervisor_recovery::tests::restricted_watchdog_reduces_capabilities_before_payload", "--ignored", "--nocapture"])
            .env(MODE, "watchdog").env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null()).stderr(Stdio::piped());
        // SAFETY: the outer owner retains recovery authority for this cgroup.
        let (mut watchdog, mut result) =
            unsafe { WatchdogProcess::spawn_with_result(command, cgroup) }.unwrap();
        let outcome = watchdog.wait_result_and_recover(&mut result, Duration::from_secs(8));
        let mut diagnostic = String::new();
        watchdog
            .child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut diagnostic)
            .unwrap();
        if std::env::var_os("BACKWRAP_INJECT_CAP_DENIAL").is_some() {
            assert!(outcome.is_err(), "injected capability failure was accepted");
        } else {
            assert!(
                outcome
                    .unwrap_or_else(|error| panic!("{error}: {diagnostic}"))
                    .success()
            );
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn watchdog_reports_payload_and_worker_failures() {
        use std::os::unix::process::ExitStatusExt;
        const MODE: &str = "BACKWRAP_RESULT_TEST_MODE";
        const CASE: &str = "BACKWRAP_RESULT_TEST_CASE";
        let case = std::env::var(CASE).unwrap_or_default();
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                if case == "early" {
                    std::process::exit(19);
                }
                if case == "signal" {
                    // SAFETY: this dedicated subprocess signals only itself.
                    unsafe { libc::raise(libc::SIGKILL) };
                }
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                let (program, args): (&str, Vec<std::ffi::OsString>) = match case.as_str() {
                    "nonzero" => ("/bin/busybox", vec!["false".into()]),
                    "payload-signal" => (
                        "/bin/busybox",
                        vec!["sh".into(), "-c".into(), "kill -TERM $$".into()],
                    ),
                    "exec-failure" => ("/does-not-exist", vec![]),
                    _ => ("/bin/busybox", vec!["true".into()]),
                };
                // SAFETY: this dedicated worker owns launcher-provided fds.
                let result = unsafe {
                    run_gated_worker(
                        std::path::Path::new(&helper),
                        if case == "setup-failure" {
                            "invalid-policy"
                        } else {
                            "offline-seccomp"
                        },
                        std::path::Path::new(program),
                        &args,
                        Duration::from_secs(3),
                    )
                };
                if case == "setup-failure" {
                    let WorkerFailure::Untraced { error, child } = result.unwrap_err() else {
                        panic!("setup failure did not retain the helper child");
                    };
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                    assert_eq!(error.to_string(), "helper readiness channel failed");
                    drop(child);
                } else if case == "exec-failure" {
                    assert!(result.is_err());
                } else {
                    assert!(result.is_ok());
                }
                return;
            }
            Ok("watchdog") => {
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command
                    .args([
                        "--exact",
                        "supervisor_recovery::tests::watchdog_reports_payload_and_worker_failures",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env(MODE, "worker")
                    .stdout(Stdio::null());
                // SAFETY: this dedicated watchdog owns all transaction children.
                let result = unsafe {
                    run_watchdog(&cgroup, &worker_spec(&command), Duration::from_secs(3))
                };
                if matches!(case.as_str(), "nonzero" | "success" | "payload-signal") {
                    // SAFETY: this dedicated watchdog inherited the result socket.
                    let mut outer = unsafe { take_watchdog_result_channel() }.unwrap();
                    send_watchdog_outcome(&mut outer, result.as_ref().unwrap()).unwrap();
                }
                match case.as_str() {
                    "nonzero" => {
                        let outcome = result.unwrap();
                        assert_eq!(outcome.payload_status.code(), Some(1));
                        assert!(outcome.worker_status.success());
                        assert!(!outcome.success());
                    }
                    "payload-signal" => {
                        let outcome = result.unwrap();
                        assert_eq!(outcome.payload_status.signal(), Some(libc::SIGTERM));
                        assert!(!outcome.success());
                    }
                    "success" => assert!(result.unwrap().success()),
                    _ => assert!(result.is_err(), "failure incorrectly accepted: {case}"),
                }
                let events =
                    std::fs::read_to_string(std::path::Path::new(&path).join("cgroup.events"))
                        .unwrap();
                assert!(events.lines().any(|line| line == "populated 0"), "{events}");
                // SAFETY: this dedicated watchdog owns all of its children.
                assert_eq!(
                    unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for case in [
            "success",
            "nonzero",
            "payload-signal",
            "early",
            "signal",
            "exec-failure",
            "setup-failure",
        ] {
            let directory = tempfile::Builder::new()
                .prefix("backwrap-result-")
                .tempdir_in(&parent)
                .unwrap();
            // SAFETY: the test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "supervisor_recovery::tests::watchdog_reports_payload_and_worker_failures",
                    "--ignored",
                    "--nocapture",
                ])
                .env(MODE, "watchdog")
                .env(CASE, case)
                .env("BACKWRAP_TEST_CGROUP", directory.path())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            // SAFETY: the outer owner retains recovery authority for this cgroup.
            let (mut watchdog, mut result) =
                unsafe { WatchdogProcess::spawn_with_result(command, cgroup) }.unwrap();
            let outer = watchdog.wait_result_and_recover(&mut result, Duration::from_secs(8));
            let mut diagnostic = String::new();
            watchdog
                .child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut diagnostic)
                .unwrap();
            match case {
                "success" => assert!(outer.unwrap().success()),
                "nonzero" => assert_eq!(outer.unwrap().payload_status.code(), Some(1)),
                "payload-signal" => {
                    assert_eq!(outer.unwrap().payload_status.signal(), Some(libc::SIGTERM))
                }
                _ => assert!(
                    outer.is_err(),
                    "case {case} unexpectedly succeeded: {diagnostic}"
                ),
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn exited_worker_is_not_reaped_before_descendant_cleanup() {
        use std::io::Write;
        const MODE: &str = "BACKWRAP_UNREAPED_WORKER_TEST";
        if std::env::var_os(MODE).is_some() && std::env::var_os("BACKWRAP_UNREAPED_INNER").is_none()
        {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let directory = tempfile::Builder::new()
                .prefix("backwrap-unreaped-")
                .tempdir_in(parent)
                .unwrap();
            // SAFETY: this dedicated subprocess owns all children and waits.
            let reaper = unsafe { Subreaper::enable() }.unwrap();
            // SAFETY: this test exclusively owns the disposable cgroup.
            let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
            let (mut owner, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let fd = peer.as_raw_fd();
            use std::os::unix::process::CommandExt;
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "supervisor_recovery::tests::exited_worker_is_not_reaped_before_descendant_cleanup", "--ignored", "--nocapture"])
                .env("BACKWRAP_UNREAPED_INNER", fd.to_string()).stdout(Stdio::null());
            // SAFETY: only the intended test descriptor is made inheritable.
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut worker = command.spawn().unwrap();
            drop(peer);
            // SAFETY: the test exclusively owns this live direct child.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
            // SAFETY: this trusted worker has not yet started its descendant.
            unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
            owner.write_all(b"S").unwrap();
            // SAFETY: this dedicated subprocess owns the worker and cgroup.
            let outcome = unsafe {
                reaper.monitor_result(&cgroup, &mut worker, &mut owner, Duration::from_secs(3))
            }
            .unwrap();
            assert!(outcome.success());
            let mut status = 0;
            // SAFETY: all transaction children belong to this subprocess.
            assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            return;
        }
        if let Ok(value) = std::env::var("BACKWRAP_UNREAPED_INNER") {
            use std::os::fd::FromRawFd;
            let mut channel =
                unsafe { std::os::unix::net::UnixStream::from_raw_fd(value.parse().unwrap()) };
            // SAFETY: this worker owns the control channel; descendants must not inherit it.
            assert_eq!(
                unsafe { libc::fcntl(channel.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
            let mut start = [0];
            channel.read_exact(&mut start).unwrap();
            assert_eq!(start, *b"S");
            // This child is deliberately adopted and reaped by the subreaper.
            #[allow(clippy::zombie_processes)]
            let _descendant = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            channel.write_all(b"BWE1X\0\0\0\0").unwrap();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::exited_worker_is_not_reaped_before_descendant_cleanup",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn production_watchdog_cleans_after_worker_death() {
        use std::io::Write;
        const MODE: &str = "BACKWRAP_WORKER_DEATH_TEST";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                // SAFETY: this is a dedicated launcher-owned worker.
                let (reader, mut channel, transfer) =
                    unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
                // SAFETY: the worker exclusively owns the helper child.
                let helper = match unsafe {
                    crate::supervisor::spawn_helper_with_gate(
                        std::path::Path::new(&helper),
                        "offline-seccomp",
                        std::path::Path::new("/bin/busybox"),
                        &["sleep".into(), "30".into()],
                        reader,
                        Duration::from_secs(3),
                    )
                } {
                    Ok(helper) => helper,
                    Err(_) => panic!("helper readiness failed"),
                };
                // SAFETY: the worker owns the live unreaped helper.
                let identity =
                    unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper) }.unwrap();
                channel.write_all(&helper.id().to_be_bytes()).unwrap();
                crate::supervisor_transfer::send_and_wait(&transfer, identity.as_fd()).unwrap();
                // SAFETY: the worker owns helper tracing and waits.
                let helper_pid = helper.id();
                let _observer = unsafe {
                    crate::exec_observation::ArmedExec::attach(helper, Duration::from_secs(3))
                }
                .unwrap();
                crate::supervisor_gate::send_ready(&mut channel, helper_pid, 3).unwrap();
                std::process::exit(42);
            }
            Ok("watchdog") => {
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command
                    .args([
                        "--exact",
                        "supervisor_recovery::tests::production_watchdog_cleans_after_worker_death",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env(MODE, "worker")
                    .stdout(Stdio::null());
                // SAFETY: this dedicated watchdog owns all transaction children.
                let _ = unsafe {
                    run_watchdog(&cgroup, &worker_spec(&command), Duration::from_secs(3))
                };
                let mut status = 0;
                // SAFETY: this dedicated watchdog owns all its child wait state.
                assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
                cgroup.terminate_and_wait(Duration::ZERO).unwrap();
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-worker-death-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::production_watchdog_cleans_after_worker_death",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "watchdog")
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: the outer owner retains recovery authority for this cgroup.
        let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let status = watchdog.wait_and_recover(Duration::from_secs(5)).unwrap();
        let mut diagnostic = String::new();
        watchdog
            .child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut diagnostic)
            .unwrap();
        assert!(status.success(), "watchdog failed: {diagnostic}");
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn production_watchdog_death_triggers_outer_recovery() {
        use std::io::Write;
        const MODE: &str = "BACKWRAP_PRODUCTION_WATCHDOG_DEATH";
        match std::env::var(MODE).as_deref() {
            Ok("worker") => {
                let helper = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
                // SAFETY: this dedicated worker received launcher-owned fds.
                let (reader, mut channel, transfer) =
                    unsafe { receive_worker_setup(Duration::from_secs(5)) }.unwrap();
                // SAFETY: this worker owns the helper and child wait state.
                let helper = match unsafe {
                    crate::supervisor::spawn_helper_with_gate(
                        std::path::Path::new(&helper),
                        "offline-seccomp",
                        std::path::Path::new("/bin/busybox"),
                        &["sleep".into(), "30".into()],
                        reader,
                        Duration::from_secs(3),
                    )
                } {
                    Ok(helper) => helper,
                    Err(_) => panic!("helper readiness failed"),
                };
                // SAFETY: this worker owns the live unreaped helper.
                let identity =
                    unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper) }.unwrap();
                channel.write_all(&helper.id().to_be_bytes()).unwrap();
                crate::supervisor_transfer::send_and_wait(&transfer, identity.as_fd()).unwrap();
                // SAFETY: this worker owns helper tracing and waits.
                let helper_pid = helper.id();
                let _observer = unsafe {
                    crate::exec_observation::ArmedExec::attach(helper, Duration::from_secs(3))
                }
                .unwrap();
                crate::supervisor_gate::send_ready(&mut channel, helper_pid, 3).unwrap();
                std::fs::write(
                    std::env::var_os("BACKWRAP_WORKER_READY_FILE").unwrap(),
                    b"W",
                )
                .unwrap();
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            Ok("watchdog") => {
                let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
                // SAFETY: the parent exclusively owns this disposable cgroup.
                let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "supervisor_recovery::tests::production_watchdog_death_triggers_outer_recovery", "--ignored", "--nocapture"])
                    .env(MODE, "worker")
                    .env("BACKWRAP_WORKER_READY_FILE", std::env::var_os("BACKWRAP_WORKER_READY_FILE").unwrap())
                    .stdout(Stdio::null());
                // SAFETY: this dedicated watchdog owns all transaction children.
                let _ = unsafe {
                    run_watchdog(&cgroup, &worker_spec(&command), Duration::from_secs(30))
                };
                return;
            }
            _ => {}
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-production-death-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: the test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("worker-ready");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::production_watchdog_death_triggers_outer_recovery",
                "--ignored",
                "--nocapture",
            ])
            .env(MODE, "watchdog")
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .env("BACKWRAP_WORKER_READY_FILE", &marker)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: the outer owner retains recovery authority for this cgroup.
        let mut watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let start = std::time::Instant::now();
        while !marker.exists() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(std::fs::read(&marker).unwrap(), b"W");
        watchdog.child.kill().unwrap();
        assert!(
            !watchdog
                .wait_and_recover(Duration::from_secs(5))
                .unwrap()
                .success()
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn outer_recovery_retains_journal_after_guardian_death() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-outer-journal-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup and journal.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let record = Record {
            version: 1,
            transaction_id: "outer-guardian".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&record) }.unwrap();
        unsafe { journal.append(State::Active) }.unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        let adopted = unsafe { ProtectedJournal::adopt_lock(root.path(), lock) }.unwrap();
        let mut command = Command::new("/bin/busybox");
        command.args(["sleep", "30"]);
        // SAFETY: this controlled fixture owns the child and protected cgroup.
        let watchdog = unsafe { WatchdogProcess::spawn(&mut command, cgroup) }.unwrap();
        let mut outer = unsafe { OuterGuardianRecovery::new(watchdog, adopted) };
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        outer.watchdog.child.kill().unwrap();
        let evidence = unsafe { outer.recover_and_record_unknown(Duration::from_secs(3)) };
        assert!(
            evidence
                .recovery
                .wait
                .as_ref()
                .is_ok_and(|status| !status.success())
        );
        assert!(evidence.recovery.termination_error.is_none());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert_eq!(
            outer.journal_head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        let repeated = unsafe { outer.recover_and_record_unknown(Duration::from_secs(3)) };
        assert!(repeated.publication.is_err());
        assert_eq!(
            outer.journal_head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let (watchdog, journal) = outer.into_parts();
        drop(watchdog);
        drop(journal);
    }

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
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn guardian_retains_cgroup_descriptor_after_owner_death() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        const GUARDIAN: &str = "BACKWRAP_GUARDIAN_CGROUP_FD";
        const OWNER: &str = "BACKWRAP_GUARDIAN_TEST_OWNER";
        if let Ok(value) = std::env::var(GUARDIAN) {
            let group_fd: i32 = value.parse().unwrap();
            let owner_fd: i32 = std::env::var("BACKWRAP_GUARDIAN_OWNER_FD")
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: this dedicated guardian inherits two distinct owned descriptors.
            let (group_fd, owner_fd) = unsafe {
                (
                    std::os::fd::OwnedFd::from_raw_fd(group_fd),
                    std::os::fd::OwnedFd::from_raw_fd(owner_fd),
                )
            };
            // SAFETY: the trusted test parent provides its protected dedicated cgroup.
            let cgroup = unsafe { Cgroup::from_owned_fd(group_fd) }.unwrap();
            let journal_path = std::env::var_os("BACKWRAP_GUARDIAN_JOURNAL").unwrap();
            // SAFETY: the test protects this path and only the owner holds its lock.
            assert!(
                unsafe {
                    crate::transaction_record::ProtectedJournal::open(std::path::Path::new(
                        &journal_path,
                    ))
                }
                .is_err()
            );
            std::io::stderr().write_all(b"G").unwrap();
            monitor_owner_pidfd(&cgroup, &owner_fd, Duration::from_secs(8)).unwrap();
            // SAFETY: the owner exited, and this guest still protects the journal paths.
            let journal = unsafe {
                crate::transaction_record::ProtectedJournal::open(std::path::Path::new(
                    &journal_path,
                ))
            }
            .unwrap();
            let head = journal.head().unwrap().unwrap();
            assert_eq!(head.transaction_id, "guardian-test");
            assert_eq!(head.state, crate::transaction_record::State::Active);
            return;
        }
        if std::env::var_os(OWNER).is_some() {
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            let path = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            let journal_path = std::env::var_os("BACKWRAP_GUARDIAN_JOURNAL").unwrap();
            // SAFETY: the test owns this private journal and its fixed paths.
            let journal = unsafe {
                crate::transaction_record::ProtectedJournal::open(std::path::Path::new(
                    &journal_path,
                ))
            }
            .unwrap();
            let record = crate::transaction_record::Record {
                version: 1,
                transaction_id: "guardian-test".into(),
                backend: crate::transaction_record::Backend::BtrfsOverlay,
                state: crate::transaction_record::State::Preparing,
            };
            // SAFETY: these synthetic transitions are protected test evidence only.
            unsafe { journal.initialize(&record) }.unwrap();
            unsafe { journal.append(crate::transaction_record::State::Active) }.unwrap();
            // SAFETY: the guest exclusively owns the test cgroup and gated helper.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&path)) }.unwrap();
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
            // SAFETY: the helper is gated and this owner exclusively controls waits.
            let identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
            unsafe { cgroup.attach_gated_child(&identity, &helper.child) }.unwrap();
            std::io::stderr().write_all(b"H").unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-guardian-")
            .tempdir_in(parent)
            .unwrap();
        let journal_root = tempfile::tempdir().unwrap();
        std::fs::create_dir(journal_root.path().join("entries")).unwrap();
        std::fs::create_dir(journal_root.path().join("staging")).unwrap();
        std::fs::write(journal_root.path().join("lock"), b"").unwrap();
        // SAFETY: this guest protects this dedicated cgroup throughout the test.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::guardian_retains_cgroup_descriptor_after_owner_death",
                "--ignored",
                "--nocapture",
            ])
            .env(OWNER, "1")
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .env("BACKWRAP_GUARDIAN_JOURNAL", journal_root.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // SAFETY: the test exclusively owns the unreaped child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let mut marker = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"H");
        assert!(cgroup.populated().unwrap());
        let group_fd = cgroup.as_fd().as_raw_fd();
        let owner_fd = identity.as_fd().as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_recovery::tests::guardian_retains_cgroup_descriptor_after_owner_death",
                "--ignored",
                "--nocapture",
            ])
            .env(GUARDIAN, group_fd.to_string())
            .env("BACKWRAP_GUARDIAN_OWNER_FD", owner_fd.to_string())
            .env("BACKWRAP_GUARDIAN_JOURNAL", journal_root.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: only the intended child copies of the descriptors are made inheritable.
        unsafe {
            command.pre_exec(move || {
                for fd in [group_fd, owner_fd] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut guardian = command.spawn().unwrap();
        guardian
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"G");
        identity.kill().unwrap();
        owner.wait().unwrap();
        assert!(guardian.wait().unwrap().success());
        assert!(!cgroup.populated().unwrap());
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn guardian_adopts_journal_and_cgroup_after_owner_death() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        const MODE: &str = "BACKWRAP_COMBINED_GUARDIAN_MODE";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_adopts_journal_and_cgroup_after_owner_death";
        if std::env::var_os(MODE).is_some() {
            let parse = |name| std::env::var(name).unwrap().parse::<i32>().unwrap();
            let group_fd = parse("BACKWRAP_COMBINED_GROUP_FD");
            let owner_fd = parse("BACKWRAP_COMBINED_OWNER_FD");
            let lock_fd = parse("BACKWRAP_COMBINED_LOCK_FD");
            assert!(group_fd != owner_fd && group_fd != lock_fd && owner_fd != lock_fd);
            // SAFETY: this dedicated guardian inherits three distinct owned descriptors.
            let (group, owner, lock) = unsafe {
                (
                    std::os::fd::OwnedFd::from_raw_fd(group_fd),
                    std::os::fd::OwnedFd::from_raw_fd(owner_fd),
                    std::os::fd::OwnedFd::from_raw_fd(lock_fd),
                )
            };
            let root = std::env::var_os("BACKWRAP_COMBINED_JOURNAL").unwrap();
            // SAFETY: this isolated test protects both paths and transferred handles.
            let group = unsafe { Cgroup::from_owned_fd(group) }.unwrap();
            let mut journal = unsafe {
                crate::transaction_record::ProtectedJournal::adopt_lock(
                    std::path::Path::new(&root),
                    lock,
                )
            }
            .unwrap();
            assert_eq!(
                journal.head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            std::io::stderr().write_all(b"G").unwrap();
            monitor_owner_pidfd(&group, &owner, Duration::from_secs(8)).unwrap();
            assert_eq!(
                journal.head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            assert!(
                unsafe {
                    crate::transaction_record::ProtectedJournal::open(std::path::Path::new(&root))
                }
                .is_err()
            );
            assert!(!group.populated().unwrap());
            let storage = std::env::var_os("BACKWRAP_COMBINED_STORAGE").unwrap();
            // SAFETY: this isolated guest protects the stopped storage and journal.
            let view = unsafe {
                crate::storage::inspect_interrupted_btrfs_pair(
                    std::path::Path::new(&storage),
                    &mut journal,
                )
            }
            .unwrap();
            assert_eq!(
                view.read_baseline(std::path::Path::new("file"), 16)
                    .unwrap(),
                b"baseline"
            );
            assert_eq!(
                view.read_upper(std::path::Path::new("file"), 16).unwrap(),
                b"changed"
            );
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-combined-")
            .tempdir_in(parent)
            .unwrap();
        let journal_root = tempfile::tempdir().unwrap();
        let storage_parent = tempfile::Builder::new()
            .prefix("backwrap-guardian-storage-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(storage_parent.path().join("source"))
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(storage_parent.path().join("source/file"), b"baseline").unwrap();
        std::fs::create_dir(journal_root.path().join("entries")).unwrap();
        std::fs::create_dir(journal_root.path().join("staging")).unwrap();
        std::fs::write(journal_root.path().join("lock"), b"").unwrap();
        // SAFETY: the isolated test owns the journal and cgroup throughout.
        let mut journal =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .unwrap();
        let record = crate::transaction_record::Record {
            version: 1,
            transaction_id: "combined-guardian".into(),
            backend: crate::transaction_record::Backend::BtrfsOverlay,
            state: crate::transaction_record::State::Preparing,
        };
        unsafe { journal.initialize(&record) }.unwrap();
        // SAFETY: this guest owns and quiesces its disposable storage.
        unsafe {
            crate::offline_fixture::prepare_guest_baseline(
                &storage_parent.path().join("source"),
                &storage_parent.path().join("baseline"),
                &mut journal,
                "combined-guardian",
            )
        }
        .unwrap();
        let layer = unsafe {
            crate::storage::BtrfsOverlayStorage.prepare_named(storage_parent.path(), "overlay")
        }
        .unwrap();
        unsafe { layer.bind_btrfs_journal(&journal, "combined-guardian") }.unwrap();
        std::fs::write(storage_parent.path().join("overlay/upper/file"), b"changed").unwrap();
        unsafe { journal.append(crate::transaction_record::State::Active) }.unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut owner = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let mut helper = unsafe {
            crate::supervisor::spawn_helper(
                std::path::Path::new(&std::env::var_os("BACKWRAP_TEST_HELPER").unwrap()),
                "offline-seccomp",
                std::path::Path::new("/bin/sleep"),
                &["30".into()],
                Duration::from_secs(3),
            )
        }
        .unwrap_or_else(|_| panic!("helper readiness failed"));
        let helper_identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
        unsafe { group.attach_gated_child(&helper_identity, &helper.child) }.unwrap();
        assert!(group.populated().unwrap());
        let (group_fd, owner_fd, lock_fd) = (
            group.as_fd().as_raw_fd(),
            identity.as_fd().as_raw_fd(),
            lock.as_raw_fd(),
        );
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "guardian")
            .env("BACKWRAP_COMBINED_GROUP_FD", group_fd.to_string())
            .env("BACKWRAP_COMBINED_OWNER_FD", owner_fd.to_string())
            .env("BACKWRAP_COMBINED_LOCK_FD", lock_fd.to_string())
            .env("BACKWRAP_COMBINED_JOURNAL", journal_root.path())
            .env("BACKWRAP_COMBINED_STORAGE", storage_parent.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: only the dedicated child copies become inheritable.
        unsafe {
            command.pre_exec(move || {
                for fd in [group_fd, owner_fd, lock_fd] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut guardian = command.spawn().unwrap();
        let mut marker = [0];
        guardian
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"G");
        drop(lock);
        drop(journal);
        identity.kill().unwrap();
        owner.wait().unwrap();
        assert!(guardian.wait().unwrap().success());
        helper.child.wait().unwrap();
        assert!(!group.populated().unwrap());
        // SAFETY: guardian has exited and the private paths remain protected.
        let reopened =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .unwrap();
        assert_eq!(
            reopened.head().unwrap().unwrap().state,
            crate::transaction_record::State::Active
        );
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn journal_handoff_retains_authority_on_failure() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::unix::net::UnixDatagram;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-journal-handoff-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup and journal.
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let record = Record {
            version: 1,
            transaction_id: "handoff".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&record) }.unwrap();
        unsafe { journal.publish_cgroup_identity("handoff", &group) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        let retained = match unsafe {
            receive_preparing_journal_and_ack(&receiver, root.path(), &group, "handoff")
        } {
            Ok(journal) => journal,
            Err(_) => panic!("preparing handoff failed"),
        };
        let mut ack = [0];
        assert_eq!(sender.recv(&mut ack).unwrap(), 1);
        assert_eq!(ack, *b"A");
        assert_eq!(retained.head().unwrap().unwrap().state, State::Preparing);
        drop(retained);
        unsafe { journal.append(State::Active) }.unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        let received =
            unsafe { receive_preparing_journal_and_ack(&receiver, root.path(), &group, "handoff") };
        let retained = match received {
            Err(JournalHandoffError::Retained { journal, .. }) => journal,
            _ => panic!("active journal accepted as preparing"),
        };
        assert_eq!(retained.head().unwrap().unwrap().state, State::Active);
        drop(retained);

        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        let received = unsafe {
            receive_journal_and_ack(&receiver, &root.path().join("missing"), &group, "handoff")
        };
        let lock = match received {
            Err(JournalHandoffError::Adopt(error)) => error.lock,
            _ => panic!("expected retained lock"),
        };
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(lock);

        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        let received = unsafe { receive_journal_and_ack(&receiver, root.path(), &group, "wrong") };
        let retained = match received {
            Err(JournalHandoffError::Retained { journal, .. }) => journal,
            _ => panic!("expected retained journal"),
        };
        assert_eq!(retained.head().unwrap().unwrap().state, State::Active);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(retained);

        let lock = journal.duplicate_lock_for_guardian().unwrap();
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        drop(sender);
        let received =
            unsafe { receive_journal_and_ack(&receiver, root.path(), &group, "handoff") };
        let retained = match received {
            Err(JournalHandoffError::Retained { journal, .. }) => journal,
            _ => panic!("expected retained journal after ack failure"),
        };
        assert_eq!(retained.head().unwrap().unwrap().state, State::Active);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    fn preparing_handoff_fails_closed_and_retains_sender_lock() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::unix::net::UnixDatagram;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this test exclusively owns the temporary journal.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "task".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        // SAFETY: the live current cgroup is used only for identity observation.
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("task", &group) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        // SAFETY: test exclusively controls the journal and socket pair.
        let mut wrong = unsafe { PreparingJournalHandoff::new(&journal, &group, "wrong") };
        assert!(unsafe { wrong.send_once(&sender) }.is_err());
        assert!(unsafe { wrong.send_once(&sender) }.is_err());
        assert!(crate::supervisor_transfer::receive_descriptor(&receiver).is_err());
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let thread = std::thread::spawn(move || {
            let _retained = crate::supervisor_transfer::receive_descriptor(&receiver).unwrap();
            receiver.send(b"Aextra").unwrap();
        });
        // SAFETY: the test controls both endpoints and keeps the journal live.
        let mut handoff = unsafe { PreparingJournalHandoff::new(&journal, &group, "task") };
        assert_eq!(
            unsafe { handoff.send_once(&sender) }.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(unsafe { handoff.send_once(&sender) }.is_err());
        thread.join().unwrap();
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
        unsafe { journal.append(State::Active) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        // SAFETY: the test controls both endpoints and the synthetic journal.
        let mut active = unsafe { PreparingJournalHandoff::new(&journal, &group, "task") };
        assert!(unsafe { active.send_once(&sender) }.is_err());
        assert!(crate::supervisor_transfer::receive_descriptor(&receiver).is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    fn guardian_adoption_survives_lost_acknowledgement() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::unix::net::UnixDatagram;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this test protects the journal and its temporary paths.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "lost-ack".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        // SAFETY: this test only observes the existing cgroup.
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("lost-ack", &group) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let path = root.path().to_owned();
        let guardian_group = group.try_clone().unwrap();
        let (adopted_tx, adopted_rx) = std::sync::mpsc::channel();
        let (close_ack_tx, close_ack_rx) = std::sync::mpsc::channel();
        let (continue_tx, continue_rx) = std::sync::mpsc::channel();
        let guardian = std::thread::spawn(move || {
            let lock = crate::supervisor_transfer::receive_descriptor(&receiver).unwrap();
            // SAFETY: the test controls both endpoints and the exact journal.
            let adopted = unsafe { ProtectedJournal::adopt_lock(&path, lock) }.unwrap();
            assert_eq!(adopted.head().unwrap().unwrap().state, State::Preparing);
            adopted.verify_cgroup_identity(&guardian_group).unwrap();
            adopted_tx.send(()).unwrap();
            close_ack_rx.recv().unwrap();
            drop(receiver);
            continue_rx.recv().unwrap();
            assert!(unsafe { ProtectedJournal::open(&path) }.is_err());
            adopted
        });
        // This end observes no acknowledgement, including if a signal interrupts the wait.
        let (mut handoff, error) = std::thread::scope(|scope| {
            let send = scope.spawn(|| {
                // SAFETY: this test controls the journal and both private channel ends.
                let mut handoff =
                    unsafe { PreparingJournalHandoff::new(&journal, &group, "lost-ack") };
                let error = unsafe { handoff.send_once(&sender) }.unwrap_err();
                (handoff, error)
            });
            adopted_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            close_ack_tx.send(()).unwrap();
            send.join().unwrap()
        });
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
            ),
            "unexpected lost-ack error: {error:?}"
        );
        assert!(unsafe { handoff.send_once(&sender) }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(handoff);
        drop(journal);
        continue_tx.send(()).unwrap();
        let retained = guardian.join().unwrap();
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(retained.head().unwrap().unwrap().state, State::Preparing);
    }

    #[test]
    fn guardian_death_recovery_timeout_retains_journal_without_publication() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this test protects its temporary journal and excludes writers.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "outer".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        // SAFETY: the live group is observed only; the timeout path never terminates it.
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("outer", &group) }.unwrap();
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let guardian = TransactionGuardianProcess {
            child,
            channel,
            child_socket_fd: -1,
        };
        // SAFETY: the test owns the journal, child wait state and temporary association.
        let mut recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        // SAFETY: the timeout path cannot publish or touch the group.
        let evidence = unsafe { recovery.recover_after_death(Duration::from_millis(50)) };
        assert_eq!(
            evidence.guardian.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(evidence.cleanup.is_err());
        assert!(evidence.publication.is_err());
        assert!(unsafe { recovery.retry_cleanup(Duration::from_millis(50)) }.is_err());
        assert_eq!(
            recovery.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        recovery.guardian.child.kill().unwrap();
        recovery.guardian.child.wait().unwrap();
    }

    #[test]
    fn guardian_owner_timeout_does_not_fence_live_owner() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "fence".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("fence", &group) }.unwrap();
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let guardian = TransactionGuardianProcess {
            child: Command::new("sleep").arg("30").spawn().unwrap(),
            channel,
            child_socket_fd: -1,
        };
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("sleep").arg("30").spawn().unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        assert!(
            unsafe { monitor.recover_after_reconciliation(Duration::from_millis(50), |_| Ok(())) }
                .is_err()
        );
        let evidence = unsafe { monitor.fence_owner(Duration::from_millis(50)) };
        assert_eq!(
            evidence.guardian.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(evidence.owner.is_err());
        assert!(unsafe { monitor.inspect_interrupted(root.path()) }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(monitor.owner.wait(Duration::from_millis(10)).is_err());
        monitor.owner.kill().unwrap();
        monitor.owner.wait(Duration::from_secs(2)).unwrap();
        monitor.recovery.guardian.child.kill().unwrap();
        monitor.recovery.guardian.child.wait().unwrap();
    }

    #[test]
    fn guardian_owner_retains_partial_fence_when_owner_wait_authority_is_lost() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "partial-fence".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("partial-fence", &group) }.unwrap();
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut guardian_child = Command::new("sleep").arg("30").spawn().unwrap();
        guardian_child.kill().unwrap();
        let guardian = TransactionGuardianProcess {
            child: guardian_child,
            channel,
            child_socket_fd: -1,
        };
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("sleep").arg("30").spawn().unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        owner.kill().unwrap();
        let mut status = 0;
        // A competing waiter violates production prerequisites and forces
        // partial fencing without caching the child exit status.
        assert_eq!(
            unsafe { libc::waitpid(owner.identity().pid() as i32, &mut status, 0) },
            owner.identity().pid() as i32
        );
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        let evidence = unsafe { monitor.fence_owner(Duration::from_secs(2)) };
        assert!(evidence.guardian.is_ok());
        assert!(evidence.owner.is_err());
        assert!(unsafe { monitor.inspect_interrupted(root.path()) }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
    }

    #[test]
    fn interrupted_inspection_rejects_partial_fence_and_unassociated_cgroup() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "inspection".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        // No cgroup association is published, so verification must fail.
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut child = Command::new("true").spawn().unwrap();
        let status = child.wait().unwrap();
        let guardian = TransactionGuardianProcess {
            child,
            channel,
            child_socket_fd: -1,
        };
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("sleep").arg("30").spawn().unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        monitor.guardian_status = Some(status);
        assert!(unsafe { monitor.inspect_interrupted(root.path()) }.is_err());
        monitor.owner.kill().unwrap();
        monitor.owner_status = Some(monitor.owner.wait(Duration::from_secs(2)).unwrap());
        let error = unsafe { monitor.inspect_interrupted(root.path()) }
            .err()
            .expect("missing cgroup association must fail");
        assert_ne!(
            error.to_string(),
            "guardian and owner have not both been fenced"
        );
        // Publish an actual association, then alter its observed inode to model
        // a different cgroup without requiring a writable host cgroup hierarchy.
        unsafe {
            monitor
                .recovery
                .journal
                .publish_cgroup_identity("inspection", &monitor.recovery.cgroup)
        }
        .unwrap();
        let association = root.path().join("cgroup-identity.json");
        let mut recorded: crate::transaction_record::CgroupIdentityRecord =
            serde_json::from_slice(&std::fs::read(&association).unwrap()).unwrap();
        recorded.observation.inode = if recorded.observation.inode == u64::MAX {
            1
        } else {
            recorded.observation.inode + 1
        };
        std::fs::write(&association, serde_json::to_vec(&recorded).unwrap()).unwrap();
        let error = unsafe { monitor.inspect_interrupted(root.path()) }
            .err()
            .expect("mismatched cgroup association must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "cgroup identity does not match journal and retained cgroup"
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    fn guardian_owner_requires_reconciliation_for_ambiguous_prior_write() {
        use crate::transaction_record::{
            Backend, ProtectedJournal, PublishError, Record, Stage, State,
        };
        for stage in [Stage::FileSync, Stage::DirectorySync, Stage::StagingSync] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "ambiguous".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
            unsafe { journal.publish_cgroup_identity("ambiguous", &group) }.unwrap();
            let failure = unsafe {
                journal.append_with(State::Active, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected interrupted sync"))
                    } else {
                        Ok(())
                    }
                })
            }
            .unwrap_err();
            assert!(matches!(failure, PublishError::PublishedButNotDurable(_)));
            let expected = journal.head().unwrap().unwrap().state;
            let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let mut child = Command::new("sleep").arg("30").spawn().unwrap();
            child.kill().unwrap();
            let guardian = TransactionGuardianProcess {
                child,
                channel,
                child_socket_fd: -1,
            };
            let owner = unsafe {
                crate::pidfd_lifecycle::OwnedChild::acquire(
                    Command::new("sleep").arg("30").spawn().unwrap(),
                )
            }
            .unwrap_or_else(|_| panic!("pidfd unavailable"));
            let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
            let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
            let intent = monitor
                .recovery
                .journal
                .pending_transition()
                .unwrap()
                .unwrap();
            assert!(
                unsafe {
                    monitor.recover_after_pending_transition(&intent, Duration::from_secs(2))
                }
                .is_err()
            );
            assert_eq!(
                monitor.recovery.journal.pending_transition().unwrap(),
                Some(intent.clone())
            );
            let fence = unsafe { monitor.fence_owner(Duration::from_secs(2)) };
            assert!(fence.guardian.is_ok() && fence.owner.is_ok());
            assert!(
                unsafe {
                    monitor.recover_after_reconciliation(Duration::from_secs(2), |_| {
                        Err(io::Error::other("unresolved"))
                    })
                }
                .is_err()
            );
            assert_eq!(
                monitor.recovery.journal_head().unwrap().unwrap().state,
                expected
            );
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        }
    }

    #[test]
    fn guardian_owner_rejects_repeated_record_at_stale_sequence() {
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, State,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let initial = Record {
            version: 1,
            transaction_id: "repeated".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.unwrap();
        unsafe { journal.append(State::PreparingFailed) }.unwrap();
        unsafe { journal.append_recovery(State::Preparing) }.unwrap();
        let stale = JournalPosition {
            sequence: 0,
            record: initial.clone(),
        };
        let current = JournalPosition {
            sequence: 2,
            record: initial,
        };
        assert_eq!(journal.head_position().unwrap(), Some(current.clone()));
        // This host cgroup is observed only: mismatch must return before cleanup.
        let group = unsafe { Cgroup::open(std::path::Path::new("/sys/fs/cgroup")) }.unwrap();
        unsafe { journal.publish_cgroup_identity("repeated", &group) }.unwrap();
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        child.kill().unwrap();
        let guardian = TransactionGuardianProcess {
            child,
            channel,
            child_socket_fd: -1,
        };
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("sleep").arg("30").spawn().unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        let fence = unsafe { monitor.fence_owner(Duration::from_secs(2)) };
        assert!(fence.guardian.is_ok() && fence.owner.is_ok());
        let error =
            unsafe { monitor.recover_after_expected_position_sync(&stale, Duration::from_secs(2)) }
                .err()
                .expect("stale sequence must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            monitor.recovery.journal.head_position().unwrap(),
            Some(current)
        );
        assert!(!monitor.recovery.unknown_attempted);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn guardian_owner_reconciles_live_interrupted_writer() {
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, Stage, State,
        };
        use std::io::{BufRead, BufReader, Write};
        const MODE: &str = "BACKWRAP_LIVE_WRITER_STAGE";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_owner_reconciles_live_interrupted_writer";
        if let Some(stage) = std::env::var_os(MODE) {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LIVE_WRITER_ROOT").unwrap());
            let fd = std::env::var("BACKWRAP_LIVE_WRITER_LOCK")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            use std::os::fd::{FromRawFd, OwnedFd};
            let lock = unsafe { OwnedFd::from_raw_fd(fd) };
            let journal = unsafe { ProtectedJournal::adopt_lock(&root, lock) }.unwrap();
            let _ = unsafe {
                journal.append_with(State::Active, &mut |at| {
                    let hit = match at {
                        Stage::FileSync => "file",
                        Stage::DirectorySync => "directory",
                        Stage::StagingSync => "staging",
                        _ => "other",
                    };
                    if stage == hit {
                        writeln!(std::io::stdout(), "ready").unwrap();
                        std::io::stdout().flush().unwrap();
                        loop {
                            std::thread::park();
                        }
                    }
                    Ok(())
                })
            };
            panic!("writer did not reach requested stage");
        }
        for stage in ["file", "directory", "staging"] {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let group_dir = tempfile::Builder::new()
                .prefix("backwrap-live-writer-")
                .tempdir_in(parent)
                .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            let initial = Record {
                version: 1,
                transaction_id: "live-writer".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.unwrap();
            unsafe { journal.publish_cgroup_identity("live-writer", &group) }.unwrap();
            let lock = journal.duplicate_lock_for_guardian().unwrap();
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;
            let fd = lock.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(MODE, stage)
                .env("BACKWRAP_LIVE_WRITER_ROOT", root.path())
                .env("BACKWRAP_LIVE_WRITER_LOCK", fd.to_string())
                .stdout(Stdio::piped());
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
            }
            let mut child = command.spawn().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.trim() == "ready" {
                    break;
                }
            }
            let owner = unsafe { crate::pidfd_lifecycle::OwnedChild::acquire(child) }
                .unwrap_or_else(|_| panic!("pidfd unavailable"));
            let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let mut child = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            child.kill().unwrap();
            let guardian = TransactionGuardianProcess {
                child,
                channel,
                child_socket_fd: -1,
            };
            let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
            let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
            let fence = unsafe { monitor.fence_owner(Duration::from_secs(3)) };
            assert!(fence.guardian.is_ok() && fence.owner.is_ok());
            let expected = if stage == "file" {
                JournalPosition {
                    sequence: 0,
                    record: initial.clone(),
                }
            } else {
                JournalPosition {
                    sequence: 1,
                    record: initial.transition(State::Active).unwrap(),
                }
            };
            let mut mismatch = expected.clone();
            mismatch.record.transaction_id = "wrong".into();
            assert!(
                unsafe {
                    monitor.recover_after_expected_position_sync(&mismatch, Duration::from_secs(3))
                }
                .is_err()
            );
            let mut wrong_sequence = expected.clone();
            wrong_sequence.sequence += 1;
            assert!(
                unsafe {
                    monitor.recover_after_expected_position_sync(
                        &wrong_sequence,
                        Duration::from_secs(3),
                    )
                }
                .is_err()
            );
            assert_eq!(
                monitor.recovery.journal.head_position().unwrap(),
                Some(expected.clone())
            );
            for failed_sync in [Stage::DirectorySync, Stage::StagingSync] {
                let result = unsafe {
                    monitor.recover_after_reconciliation(Duration::from_secs(3), |journal| {
                        journal.sync_expected_position_with(&expected, &mut |at| {
                            if at == failed_sync {
                                Err(io::Error::other("injected resync failure"))
                            } else {
                                Ok(())
                            }
                        })
                    })
                };
                assert!(result.is_err());
                assert_eq!(
                    monitor.recovery.journal.head_position().unwrap(),
                    Some(expected.clone())
                );
                assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            }
            let intent = monitor
                .recovery
                .journal
                .pending_transition()
                .unwrap()
                .unwrap();
            let observed = monitor
                .recovery
                .journal
                .inspect_pending_transition()
                .unwrap()
                .unwrap();
            assert_eq!(
                observed,
                if stage == "file" {
                    crate::transaction_record::InterruptedTransition::Previous
                } else {
                    crate::transaction_record::InterruptedTransition::Target
                }
            );
            let mut wrong_intent = intent.clone();
            wrong_intent.target.sequence += 1;
            assert!(
                unsafe {
                    monitor.recover_after_pending_transition(&wrong_intent, Duration::from_secs(3))
                }
                .is_err()
            );
            assert_eq!(
                monitor.recovery.journal.pending_transition().unwrap(),
                Some(intent.clone())
            );
            let evidence = unsafe {
                monitor.recover_after_pending_transition(&intent, Duration::from_secs(3))
            }
            .unwrap();
            evidence.cleanup.unwrap();
            assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn guardian_owner_recovers_verified_result_after_fencing() {
        use crate::transaction_record::{
            Backend, ProtectedJournal, Record, ResultPublicationIntent, State,
        };
        use std::os::unix::fs::MetadataExt;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-result-recovery-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let initial = Record {
            version: 1,
            transaction_id: "result-recovery".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.unwrap();
        unsafe { journal.publish_cgroup_identity("result-recovery", &group) }.unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::write(output.path().join("result"), b"result image").unwrap();
        let destination = std::fs::File::open(output.path()).unwrap();
        let image = std::fs::File::open(output.path().join("result")).unwrap();
        let dir_meta = destination.metadata().unwrap();
        let image_meta = image.metadata().unwrap();
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "0123456789abcdef0123456789abcdef".into(),
            position: journal.head_position().unwrap().unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: dir_meta.dev(),
            destination_inode: dir_meta.ino(),
            image_device: image_meta.dev(),
            image_inode: image_meta.ino(),
        };
        unsafe { journal.persist_result_publication_intent(&intent) }.unwrap();
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("/bin/busybox")
                    .args(["sleep", "30"])
                    .spawn()
                    .unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut child = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        child.kill().unwrap();
        let guardian = TransactionGuardianProcess {
            child,
            channel,
            child_socket_fd: -1,
        };
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        assert!(
            unsafe {
                monitor.recover_after_result_publication(
                    &intent,
                    &destination,
                    &image,
                    Duration::from_secs(3),
                )
            }
            .is_err()
        );
        assert_eq!(
            monitor
                .recovery
                .journal
                .result_publication_intent()
                .unwrap(),
            Some(intent.clone())
        );
        let fence = unsafe { monitor.fence_owner(Duration::from_secs(3)) };
        assert!(fence.guardian.is_ok() && fence.owner.is_ok());
        let mut wrong = intent.clone();
        wrong.publication_id = "fedcba9876543210fedcba9876543210".into();
        assert!(
            unsafe {
                monitor.recover_after_result_publication(
                    &wrong,
                    &destination,
                    &image,
                    Duration::from_secs(3),
                )
            }
            .is_err()
        );
        assert_eq!(
            monitor
                .recovery
                .journal
                .result_publication_intent()
                .unwrap(),
            Some(intent.clone())
        );
        let evidence = unsafe {
            monitor.recover_after_result_publication(
                &intent,
                &destination,
                &image,
                Duration::from_secs(3),
            )
        }
        .unwrap();
        evidence.guardian.unwrap();
        evidence.cleanup.unwrap();
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert_eq!(
            monitor
                .recovery
                .journal
                .result_publication_intent()
                .unwrap(),
            None
        );
        assert_eq!(
            monitor
                .recovery
                .journal
                .result_publication_receipts()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            std::fs::read(output.path().join("result")).unwrap(),
            b"result image"
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        eprintln!("FENCED_RESULT_PUBLICATION_RECOVERY=passed");
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn guardian_owner_recovers_after_uncertain_intent_removal() {
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, Stage, State,
        };
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for stage in [Stage::Write, Stage::DirectorySync] {
            let group_dir = tempfile::Builder::new()
                .prefix("backwrap-removal-recovery-")
                .tempdir_in(&parent)
                .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            let initial = Record {
                version: 1,
                transaction_id: "removal-recovery".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.unwrap();
            unsafe { journal.publish_cgroup_identity("removal-recovery", &group) }.unwrap();
            assert!(
                unsafe {
                    journal.append_with(State::Active, &mut |at| {
                        if at == stage {
                            Err(io::Error::other("record fault"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            let intent = journal.pending_transition().unwrap().unwrap();
            let expected = JournalPosition {
                sequence: if stage == Stage::Write { 0 } else { 1 },
                record: if stage == Stage::Write {
                    initial.clone()
                } else {
                    initial.transition(State::Active).unwrap()
                },
            };
            let owner = unsafe {
                crate::pidfd_lifecycle::OwnedChild::acquire(
                    Command::new("/bin/busybox")
                        .args(["sleep", "30"])
                        .spawn()
                        .unwrap(),
                )
            }
            .unwrap_or_else(|_| panic!("pidfd unavailable"));
            let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let mut child = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            child.kill().unwrap();
            let guardian = TransactionGuardianProcess {
                child,
                channel,
                child_socket_fd: -1,
            };
            let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
            let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
            assert!(
                unsafe {
                    monitor.recover_after_absent_transition_sync(&expected, Duration::from_secs(3))
                }
                .is_err()
            );
            let fence = unsafe { monitor.fence_owner(Duration::from_secs(3)) };
            assert!(fence.guardian.is_ok() && fence.owner.is_ok());
            assert!(
                unsafe {
                    monitor.recover_after_absent_transition_sync(&expected, Duration::from_secs(3))
                }
                .is_err()
            );
            assert!(
                unsafe {
                    monitor
                        .recovery
                        .journal
                        .resolve_pending_transition_with(&intent, &mut |at| {
                            if at == Stage::DirectorySync {
                                Err(io::Error::other(
                                    "injected root sync failure after intent removal",
                                ))
                            } else {
                                Ok(())
                            }
                        })
                }
                .is_err()
            );
            assert_eq!(monitor.recovery.journal.pending_transition().unwrap(), None);
            let mut wrong = expected.clone();
            wrong.sequence += 1;
            assert!(
                unsafe {
                    monitor.recover_after_absent_transition_sync(&wrong, Duration::from_secs(3))
                }
                .is_err()
            );
            let evidence = unsafe {
                monitor.recover_after_absent_transition_sync(&expected, Duration::from_secs(3))
            }
            .unwrap();
            evidence.cleanup.unwrap();
            assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        }
    }

    #[test]
    fn guardian_liveness_observes_each_pidfd_and_rejects_invalid_descriptors() {
        use std::os::fd::OwnedFd;
        let mut owner = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut launcher = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let launcher_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&launcher) }.unwrap();
        let owner_fd = owner_id.as_fd().try_clone_to_owned().unwrap();
        let launcher_fd = launcher_id.as_fd().try_clone_to_owned().unwrap();
        assert_eq!(
            wait_for_owner_or_launcher(&owner_fd, &launcher_fd, Duration::from_millis(20))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let invalid: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        assert!(wait_for_owner_or_launcher(&owner_fd, &invalid, Duration::from_secs(1)).is_err());
        owner_id.kill().unwrap();
        assert_eq!(
            wait_for_owner_or_launcher(&owner_fd, &launcher_fd, Duration::from_secs(3)).unwrap(),
            GuardianLiveness::OwnerExited
        );
        launcher_id.kill().unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if wait_for_owner_or_launcher(&owner_fd, &launcher_fd, Duration::from_secs(1)).unwrap()
                == GuardianLiveness::LauncherExited
            {
                break;
            }
            assert!(Instant::now() < until);
        }
        owner.wait().unwrap();
        launcher.wait().unwrap();
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn manager_guardian_rejects_invalid_input_without_releasing_journal() {
        use crate::transaction_record::ProtectedJournal;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("manager-guardian-input-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let invalid = std::fs::File::open("/dev/null").unwrap();
        assert!(
            unsafe {
                ManagerGuardianProcess::spawn(
                    std::path::Path::new("/bin/true"),
                    &group,
                    &journal,
                    invalid.as_fd(),
                    Duration::from_nanos(1),
                )
            }
            .is_err()
        );
        assert!(
            unsafe {
                ManagerGuardianProcess::spawn(
                    std::path::Path::new("relative"),
                    &group,
                    &journal,
                    invalid.as_fd(),
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert!(
            unsafe {
                ManagerGuardianProcess::spawn(
                    std::path::Path::new("/bin/true"),
                    &group,
                    &journal,
                    invalid.as_fd(),
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    fn recovery_watchdog_process_fences_after_guardian_death() {
        use std::os::unix::process::ExitStatusExt;
        struct TestChild(Child);
        impl Drop for TestChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct TestWatchdog(ManagerRecoveryWatchdog);
        impl Drop for TestWatchdog {
            fn drop(&mut self) {
                let _ = self.0.child.kill();
                let _ = self.0.child.wait();
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("manager-watchdog-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut manager = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        let manager_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager.0) }.unwrap();
        let mut guardian = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        let guardian_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&guardian.0) }.unwrap();
        let mut payload = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )
        .unwrap();
        let mut watchdog = TestWatchdog(
            unsafe {
                ManagerRecoveryWatchdog::spawn(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    manager_id.as_fd(),
                    Duration::from_secs(3),
                )
            }
            .unwrap(),
        );
        assert!(unsafe { watchdog.0.attach_guardian_once(guardian_id.as_fd()) }.is_err());
        unsafe {
            watchdog.0.install_death_monitor_once(
                &group,
                manager_id.as_fd(),
                Duration::from_secs(3),
            )
        }
        .unwrap();
        watchdog.0.readiness_once().unwrap();
        assert!(watchdog.0.readiness_once().is_err());
        unsafe { watchdog.0.attach_guardian_once(guardian_id.as_fd()) }.unwrap();
        assert!(unsafe { watchdog.0.attach_guardian_once(guardian_id.as_fd()) }.is_err());
        guardian.0.kill().unwrap();
        guardian.0.wait().unwrap();
        watchdog.0.outcome_once().unwrap();
        assert_eq!(manager.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(payload.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(!group.populated().unwrap());
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    fn recovery_watchdog_lost_transfer_fences_and_reports_unresolved() {
        use std::os::unix::process::ExitStatusExt;
        struct TestChild(Child);
        impl Drop for TestChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct TestWatchdog(ManagerRecoveryWatchdog);
        impl Drop for TestWatchdog {
            fn drop(&mut self) {
                let _ = self.0.child.kill();
                let _ = self.0.child.wait();
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("watchdog-lost-transfer-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut manager = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        let manager_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager.0) }.unwrap();
        let mut payload = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )
        .unwrap();
        let mut watchdog = TestWatchdog(
            unsafe {
                ManagerRecoveryWatchdog::spawn(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    manager_id.as_fd(),
                    Duration::from_secs(2),
                )
            }
            .unwrap(),
        );
        unsafe {
            watchdog.0.install_death_monitor_once(
                &group,
                manager_id.as_fd(),
                Duration::from_secs(3),
            )
        }
        .unwrap();
        watchdog.0.readiness_once().unwrap();
        watchdog
            .0
            .channel
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut outcome = [0];
        assert_eq!(watchdog.0.channel.recv(&mut outcome).unwrap(), 1);
        assert_eq!(outcome, *b"U");
        assert_eq!(manager.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(payload.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(!group.populated().unwrap());
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    fn recovery_watchdog_death_triggers_launcher_fence() {
        use std::os::unix::process::ExitStatusExt;
        struct TestChild(Child);
        impl Drop for TestChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct TestWatchdog(ManagerRecoveryWatchdog);
        impl Drop for TestWatchdog {
            fn drop(&mut self) {
                let _ = self.0.child.kill();
                let _ = self.0.child.wait();
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("watchdog-death-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut manager = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        let manager_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager.0) }.unwrap();
        let mut payload = TestChild(
            Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap(),
        );
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )
        .unwrap();
        let mut watchdog = TestWatchdog(
            unsafe {
                ManagerRecoveryWatchdog::spawn(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    manager_id.as_fd(),
                    Duration::from_secs(3),
                )
            }
            .unwrap(),
        );
        unsafe {
            watchdog.0.install_death_monitor_once(
                &group,
                manager_id.as_fd(),
                Duration::from_secs(3),
            )
        }
        .unwrap();
        watchdog.0.readiness_once().unwrap();
        watchdog.0.child.kill().unwrap();
        let evidence = watchdog.0.death_evidence(Duration::from_secs(8)).unwrap();
        evidence.observation.as_ref().unwrap();
        evidence.fence.as_ref().unwrap();
        assert!(watchdog.0.death_monitor_live().is_err());
        let evidence = watchdog.0.death_evidence(Duration::ZERO).unwrap();
        evidence.observation.as_ref().unwrap();
        evidence.fence.as_ref().unwrap();
        watchdog.0.child.wait().unwrap();
        assert_eq!(manager.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(payload.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(!group.populated().unwrap());
    }

    #[test]
    fn recovery_watchdog_rejects_bad_readiness_and_transfer_ack() {
        use std::os::unix::net::UnixDatagram;
        let (channel, peer) = UnixDatagram::pair().unwrap();
        channel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut watchdog = ManagerRecoveryWatchdog {
            child,
            channel,
            monitor: None,
            monitor_evidence: None,
            monitor_fault: None,
            monitor_attempted: false,
            readiness_attempted: false,
            ready: false,
            attempted: false,
        };
        let (_sender, receiver) = std::sync::mpsc::sync_channel(1);
        watchdog.monitor = Some(receiver);
        peer.send(b"WW").unwrap();
        assert!(watchdog.readiness_once().is_err());
        assert!(watchdog.readiness_once().is_err());
        watchdog.child.kill().unwrap();
        watchdog.child.wait().unwrap();

        let (channel, peer) = UnixDatagram::pair().unwrap();
        channel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut watchdog = ManagerRecoveryWatchdog {
            child,
            channel,
            monitor: None,
            monitor_evidence: None,
            monitor_fault: None,
            monitor_attempted: false,
            readiness_attempted: false,
            ready: false,
            attempted: false,
        };
        let (_sender, receiver) = std::sync::mpsc::sync_channel(1);
        watchdog.monitor = Some(receiver);
        peer.send(b"W").unwrap();
        watchdog.readiness_once().unwrap();
        let descriptor = std::fs::File::open("/dev/null").unwrap();
        let receiver = std::thread::spawn(move || {
            let _received = crate::supervisor_transfer::receive_descriptor(&peer).unwrap();
            peer.send(b"GG").unwrap();
        });
        assert!(unsafe { watchdog.attach_guardian_once(descriptor.as_fd()) }.is_err());
        assert!(unsafe { watchdog.attach_guardian_once(descriptor.as_fd()) }.is_err());
        receiver.join().unwrap();
        watchdog.child.kill().unwrap();
        watchdog.child.wait().unwrap();
    }

    #[test]
    fn recovery_watchdog_retains_observation_and_fence_failures() {
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        sender
            .send(WatchdogDeathEvidence {
                observation: Err(io::Error::other("observation failed")),
                fence: Err(io::Error::other("fence failed")),
            })
            .unwrap();
        drop(sender);
        let mut watchdog = ManagerRecoveryWatchdog {
            child,
            channel,
            monitor: Some(receiver),
            monitor_evidence: None,
            monitor_fault: None,
            monitor_attempted: true,
            readiness_attempted: false,
            ready: false,
            attempted: false,
        };
        for _ in 0..2 {
            assert!(watchdog.death_monitor_live().is_err());
            let evidence = watchdog.death_evidence(Duration::ZERO).unwrap();
            assert_eq!(
                evidence.observation.as_ref().unwrap_err().to_string(),
                "observation failed"
            );
            assert_eq!(
                evidence.fence.as_ref().unwrap_err().to_string(),
                "fence failed"
            );
        }
        watchdog.child.kill().unwrap();
        watchdog.child.wait().unwrap();
    }

    #[test]
    fn recovery_watchdog_rejects_disconnected_monitor_before_readiness() {
        let (channel, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        drop(sender);
        let mut watchdog = ManagerRecoveryWatchdog {
            child,
            channel,
            monitor: Some(receiver),
            monitor_evidence: None,
            monitor_fault: None,
            monitor_attempted: true,
            readiness_attempted: false,
            ready: false,
            attempted: false,
        };
        peer.send(b"W").unwrap();
        assert!(watchdog.readiness_once().is_err());
        assert!(!watchdog.ready);
        watchdog.child.kill().unwrap();
        watchdog.child.wait().unwrap();
    }

    #[test]
    fn recovery_watchdog_rejects_disconnected_monitor_before_transfer() {
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        drop(sender);
        let mut watchdog = ManagerRecoveryWatchdog {
            child,
            channel,
            monitor: Some(receiver),
            monitor_evidence: None,
            monitor_fault: None,
            monitor_attempted: true,
            readiness_attempted: true,
            ready: true,
            attempted: false,
        };
        let descriptor = std::fs::File::open("/dev/null").unwrap();
        assert!(unsafe { watchdog.attach_guardian_once(descriptor.as_fd()) }.is_err());
        assert!(watchdog.attempted);
        watchdog.child.kill().unwrap();
        watchdog.child.wait().unwrap();
    }

    #[test]
    fn manager_guardian_readiness_is_one_shot_and_rejects_bad_frames() {
        let (parent, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut guardian = ManagerGuardianProcess {
            child,
            channel: parent,
            attempted: false,
        };
        peer.send(b"MM").unwrap();
        assert!(guardian.readiness_once().is_err());
        assert!(guardian.readiness_once().is_err());
        guardian.child.kill().unwrap();
        guardian.child.wait().unwrap();
    }

    #[test]
    fn manager_guardian_readiness_accepts_one_frame_only() {
        let (parent, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut guardian = ManagerGuardianProcess {
            child,
            channel: parent,
            attempted: false,
        };
        peer.send(b"M").unwrap();
        guardian.readiness_once().unwrap();
        assert!(guardian.readiness_once().is_err());
        guardian.child.kill().unwrap();
        guardian.child.wait().unwrap();
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    fn manager_guardian_exec_failure_preserves_caller_lock() {
        use crate::transaction_record::ProtectedJournal;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("manager-guardian-exec-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let mut manager = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager) }.unwrap();
        assert!(
            unsafe {
                ManagerGuardianProcess::spawn(
                    std::path::Path::new("/missing-manager-guardian"),
                    &group,
                    &journal,
                    identity.as_fd(),
                    Duration::from_secs(3),
                )
            }
            .is_err()
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        manager.kill().unwrap();
        manager.wait().unwrap();
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    #[allow(clippy::zombie_processes)] // The disposable guest kills the launcher.
    fn manager_guardian_fences_on_launcher_death_and_retains_lock() {
        use crate::transaction_record::ProtectedJournal;
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{FromRawFd, OwnedFd};
        const MODE: &str = "BACKWRAP_MANAGER_GUARDIAN_LAUNCHER";
        const TEST: &str = "supervisor_recovery::tests::manager_guardian_fences_on_launcher_death_and_retains_lock";
        if std::env::var_os(MODE).is_some() {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_GUARDIAN_JOURNAL").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_GUARDIAN_GROUP").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(&root) }.unwrap();
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            let mut manager = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            let identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager) }.unwrap();
            let mut guardian = unsafe {
                ManagerGuardianProcess::spawn(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    &journal,
                    identity.as_fd(),
                    Duration::from_secs(3),
                )
            }
            .unwrap();
            guardian.readiness_once().unwrap();
            let payload = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            std::fs::write(group_path.join("cgroup.procs"), payload.id().to_string()).unwrap();
            writeln!(
                std::io::stderr(),
                "{} {}",
                guardian.child_mut().id(),
                manager.id()
            )
            .unwrap();
            std::io::stderr().flush().unwrap();
            loop {
                std::thread::park();
                std::hint::black_box((&mut manager, &payload, &guardian, &journal));
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("manager-guardian-launcher-")
            .tempdir_in(parent)
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut launcher = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_GUARDIAN_JOURNAL", root.path())
            .env("BACKWRAP_GUARDIAN_GROUP", group_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(launcher.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let ids: Vec<i32> = line
            .split_whitespace()
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(ids.len(), 2, "launcher did not report identities: {line:?}");
        let open_pidfd = |pid: i32| {
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
            assert!(raw >= 0);
            unsafe { OwnedFd::from_raw_fd(raw) }
        };
        let guardian = open_pidfd(ids[0]);
        let manager = open_pidfd(ids[1]);
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        launcher.kill().unwrap();
        launcher.wait().unwrap();
        monitor_validated_owner_pidfd(&manager, Duration::from_secs(8)).unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        while group.populated().unwrap() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    guardian.as_fd().as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        monitor_validated_owner_pidfd(&guardian, Duration::from_secs(8)).unwrap();
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_ok());
    }

    #[test]
    #[ignore = "requires disposable cgroup and guardian executable"]
    fn manager_guardian_fences_real_process_and_retains_lock() {
        use crate::transaction_record::ProtectedJournal;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("manager-guardian-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let mut manager = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&manager) }.unwrap();
        let mut guardian = unsafe {
            ManagerGuardianProcess::spawn(
                std::path::Path::new("/backwrap-transaction-guardian"),
                &group,
                &journal,
                identity.as_fd(),
                Duration::from_secs(3),
            )
        }
        .unwrap();
        guardian.readiness_once().unwrap();
        assert!(guardian.readiness_once().is_err());
        let mut payload = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        std::fs::write(
            group_dir.path().join("cgroup.procs"),
            payload.id().to_string(),
        )
        .unwrap();
        assert!(group.populated().unwrap());
        manager.kill().unwrap();
        manager.wait().unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        while group.populated().unwrap() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        payload.wait().unwrap();
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        guardian.child.kill().unwrap();
        guardian.child.wait().unwrap();
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_ok());
    }

    #[test]
    fn guardian_handoff_before_ack_boundary_is_deterministic() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::fd::AsFd;
        use std::os::unix::net::UnixDatagram;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "pre-ack".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let lock = journal.duplicate_lock_for_guardian().unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let filler = receiver.try_clone().unwrap();
        filler.set_nonblocking(true).unwrap();
        let mut saturated = false;
        for _ in 0..65536 {
            match filler.send(b"x") {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    saturated = true;
                    break;
                }
                Err(error) => panic!("saturating acknowledgement queue: {error}"),
            }
        }
        assert!(saturated, "acknowledgement queue did not saturate");
        // The clone shares file status flags with receiver. Restore blocking
        // mode so its descriptor read waits for the sender deterministically.
        filler.set_nonblocking(false).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let root_path = root.path().to_owned();
        let receiver_thread = std::thread::spawn(move || {
            let received = crate::supervisor_transfer::receive_descriptor(&receiver).unwrap();
            let adopted = unsafe { ProtectedJournal::adopt_lock(&root_path, received) }.unwrap();
            assert_eq!(adopted.head().unwrap().unwrap().state, State::Preparing);
            ready_tx.send(()).unwrap();
            resume_rx.recv().unwrap();
            assert!(receiver.send(b"A").is_err());
            adopted
        });
        crate::supervisor_transfer::send_descriptor(&sender, lock.as_fd()).unwrap();
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(lock);
        drop(sender);
        resume_tx.send(()).unwrap();
        let adopted = receiver_thread.join().unwrap();
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(adopted);
    }

    #[test]
    #[ignore = "requires disposable cgroup and actual guardian executable"]
    fn guardian_owner_death_fences_owner_before_unknown() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-owner-fence-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "owner-fence".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        unsafe { journal.publish_cgroup_identity("owner-fence", &group) }.unwrap();
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("/bin/busybox")
                    .args(["sleep", "30"])
                    .spawn()
                    .unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let mut guardian = unsafe {
            TransactionGuardianProcess::spawn(
                std::path::Path::new("/backwrap-transaction-guardian"),
                &group,
                owner.identity().as_fd(),
                root.path(),
                root.path(),
                "owner-fence",
                Duration::from_secs(3),
            )
        }
        .unwrap();
        let mut handoff = unsafe { PreparingJournalHandoff::new(&journal, &group, "owner-fence") };
        unsafe { guardian.handoff(&mut handoff) }.unwrap();
        let guardian_id =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(guardian.child_mut()) }.unwrap();
        guardian_id.kill().unwrap();
        let recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let mut monitor = unsafe { GuardianOwnerRecovery::new(recovery, owner) };
        let evidence = unsafe { monitor.fence_owner(Duration::from_secs(3)) };
        assert!(!evidence.guardian.unwrap().success());
        assert!(!evidence.owner.unwrap().success());
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(
            unsafe {
                monitor.recover_after_reconciliation(Duration::from_secs(3), |_| {
                    Err(io::Error::other("unresolved write"))
                })
            }
            .is_err()
        );
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Preparing
        );
        let recovery =
            unsafe { monitor.recover_after_reconciliation(Duration::from_secs(3), |_| Ok(())) }
                .unwrap();
        recovery.cleanup.unwrap();
        assert_eq!(recovery.publication.unwrap().state, State::ExecutionUnknown);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let repeated = unsafe { monitor.fence_owner(Duration::from_secs(3)) };
        assert!(repeated.guardian.is_err() && repeated.owner.is_err());
    }

    #[test]
    #[ignore = "requires a disposable cgroup"]
    fn guardian_death_recovery_terminates_group_and_retains_unknown() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-guardian-death-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this disposable guest exclusively owns the test cgroup.
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this guest protects its journal and cgroup association.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "outer-death".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        unsafe { journal.publish_cgroup_identity("outer-death", &group) }.unwrap();
        let mut payload = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.id().to_string(),
        )
        .unwrap();
        assert!(group.populated().unwrap());
        let (channel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut child = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        child.kill().unwrap();
        let guardian = TransactionGuardianProcess {
            child,
            channel,
            child_socket_fd: -1,
        };
        // SAFETY: this isolated test owns all handles and excludes publication races.
        let mut recovery = unsafe { GuardianDeathRecovery::new(guardian, journal, group) };
        let evidence = unsafe { recovery.recover_after_death(Duration::from_secs(3)) };
        assert!(!evidence.guardian.unwrap().success());
        evidence.cleanup.unwrap();
        unsafe { recovery.retry_cleanup(Duration::from_secs(3)) }.unwrap();
        assert_eq!(evidence.publication.unwrap().state, State::ExecutionUnknown);
        assert!(!recovery.cgroup.populated().unwrap());
        assert!(!payload.wait().unwrap().success());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let second = unsafe { recovery.recover_after_death(Duration::from_secs(1)) };
        assert!(second.guardian.is_err() && second.cleanup.is_err() && second.publication.is_err());
    }

    #[test]
    #[ignore = "requires disposable cgroup and transaction guardian executable"]
    #[allow(clippy::zombie_processes)] // The disposable guest deliberately kills this launcher.
    fn guardian_fences_owner_when_launcher_dies_and_retains_journal() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        const MODE: &str = "BACKWRAP_LAUNCHER_DEATH_CHILD";
        const TEST: &str = "supervisor_recovery::tests::guardian_fences_owner_when_launcher_dies_and_retains_journal";

        if std::env::var_os(MODE).is_some() {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_JOURNAL").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_GROUP").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(&root) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "launcher-death".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            unsafe { journal.publish_cgroup_identity("launcher-death", &group) }.unwrap();
            let mut owner = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
            let listener =
                std::os::unix::net::UnixListener::bind(root.join("status.sock")).unwrap();
            let mut guardian = unsafe {
                TransactionGuardianProcess::spawn_watching_launcher_with_status(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    owner_id.as_fd(),
                    &root,
                    &root,
                    "launcher-death",
                    Duration::from_secs(3),
                    &listener,
                )
            }
            .unwrap();
            let mut handoff =
                unsafe { PreparingJournalHandoff::new(&journal, &group, "launcher-death") };
            unsafe { guardian.handoff(&mut handoff) }.unwrap();
            let payload = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            std::fs::write(group_path.join("cgroup.procs"), payload.id().to_string()).unwrap();
            assert!(group.populated().unwrap());
            writeln!(
                std::io::stderr(),
                "{} {}",
                guardian.child_mut().id(),
                owner.id()
            )
            .unwrap();
            std::io::stderr().flush().unwrap();
            loop {
                std::thread::park();
                std::hint::black_box((&mut owner, &payload, &guardian, &handoff));
            }
        }

        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-launcher-death-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut launcher = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_LAUNCHER_JOURNAL", root.path())
            .env("BACKWRAP_LAUNCHER_GROUP", group_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(launcher.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let ids: Vec<i32> = line
            .split_whitespace()
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(ids.len(), 2, "launcher did not report identities: {line:?}");
        let open_pidfd = |pid: i32| {
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
            assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
            unsafe { OwnedFd::from_raw_fd(raw) }
        };
        let guardian = open_pidfd(ids[0]);
        let owner = open_pidfd(ids[1]);
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        assert!(group.populated().unwrap());
        launcher.kill().unwrap();
        launcher.wait().unwrap();
        monitor_validated_owner_pidfd(&owner, Duration::from_secs(8)).unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        while group.populated().unwrap() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            unsafe { ProtectedJournal::open(root.path()) }.is_err(),
            "guardian must retain the journal"
        );
        for _ in 0..2 {
            let status =
                std::os::unix::net::UnixStream::connect(root.path().join("status.sock")).unwrap();
            let response = crate::guardian_status::observe(status, Duration::from_secs(8)).unwrap();
            match response {
                crate::guardian_status::GuardianStatus::Observed {
                    journal,
                    cgroup_populated_at_fence,
                    fence_observed,
                } => {
                    assert_eq!(journal.transaction_id, "launcher-death");
                    assert_eq!(journal.state, State::Preparing);
                    assert!(!cgroup_populated_at_fence);
                    assert!(fence_observed);
                }
                crate::guardian_status::GuardianStatus::Unavailable => panic!("status unavailable"),
            }
        }
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    guardian.as_fd().as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(8);
        let journal = loop {
            match unsafe { ProtectedJournal::open(root.path()) } {
                Ok(journal) => break journal,
                Err(_) => {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
    }

    #[test]
    #[ignore = "requires disposable cgroup and transaction guardian executable"]
    #[allow(clippy::zombie_processes)] // The guest deliberately kills the launcher.
    fn guardian_fences_during_failed_handoff_after_launcher_death() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::io::{Read, Write};
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        use std::os::unix::net::UnixDatagram;
        const MODE: &str = "BACKWRAP_HANDOFF_FAILURE_CHILD";
        const TEST: &str = "supervisor_recovery::tests::guardian_fences_during_failed_handoff_after_launcher_death";
        if let Some(mode) = std::env::var_os(MODE) {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_JOURNAL").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_GROUP").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(&root) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "handoff-failure".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            unsafe { journal.publish_cgroup_identity("handoff-failure", &group) }.unwrap();
            let mut owner = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
            let fixture = UnixDatagram::unbound().unwrap();
            fixture
                .connect(std::env::var_os("BACKWRAP_HANDOFF_TEST_SOCKET").unwrap())
                .unwrap();
            // Arrange a broken or full inherited stderr before guardian exec.
            let saved_stderr = unsafe { libc::dup(libc::STDERR_FILENO) };
            assert!(saved_stderr >= 0);
            let mut pipe = [-1; 2];
            assert_eq!(
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            if mode != "full-stderr" {
                assert_eq!(unsafe { libc::close(pipe[0]) }, 0);
            } else {
                let flags = unsafe { libc::fcntl(pipe[1], libc::F_GETFL) };
                assert!(flags >= 0);
                assert_eq!(
                    unsafe { libc::fcntl(pipe[1], libc::F_SETFL, flags | libc::O_NONBLOCK) },
                    0
                );
                let bytes = [120u8; 4096];
                for _ in 0..4096 {
                    let written =
                        unsafe { libc::write(pipe[1], bytes.as_ptr().cast(), bytes.len()) };
                    if written < 0 {
                        assert_eq!(
                            std::io::Error::last_os_error().kind(),
                            std::io::ErrorKind::WouldBlock
                        );
                        break;
                    }
                    assert!(written > 0);
                }
                assert_eq!(
                    unsafe { libc::write(pipe[1], bytes.as_ptr().cast(), bytes.len()) },
                    -1
                );
                assert_eq!(
                    std::io::Error::last_os_error().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
                crate::supervisor_transfer::send_descriptor(&fixture, reader.as_fd()).unwrap();
                assert_eq!(unsafe { libc::fcntl(pipe[1], libc::F_SETFL, flags) }, 0);
            }
            assert_eq!(
                unsafe { libc::dup2(pipe[1], libc::STDERR_FILENO) },
                libc::STDERR_FILENO
            );
            assert_eq!(unsafe { libc::close(pipe[1]) }, 0);
            let mut guardian = unsafe {
                TransactionGuardianProcess::spawn_watching_launcher(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    owner_id.as_fd(),
                    &root,
                    &root,
                    "handoff-failure",
                    Duration::from_secs(2),
                )
            }
            .unwrap();
            assert_eq!(
                unsafe { libc::dup2(saved_stderr, libc::STDERR_FILENO) },
                libc::STDERR_FILENO
            );
            assert_eq!(unsafe { libc::close(saved_stderr) }, 0);
            let payload = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            std::fs::write(group_path.join("cgroup.procs"), payload.id().to_string()).unwrap();
            if mode != "no-send" {
                if mode == "adoption-error" || mode == "closed-stderr" || mode == "full-stderr" {
                    std::fs::rename(root.join("staging"), root.join("staging-hidden")).unwrap();
                }
                if mode == "validation-error" {
                    for entry in std::fs::read_dir(root.join("entries")).unwrap() {
                        std::fs::remove_file(entry.unwrap().path()).unwrap();
                    }
                }
                let lock = journal.duplicate_lock_for_guardian().unwrap();
                crate::supervisor_transfer::send_descriptor(&guardian.channel, lock.as_fd())
                    .unwrap();
            }
            writeln!(
                std::io::stderr(),
                "{} {}",
                guardian.child_mut().id(),
                owner.id()
            )
            .unwrap();
            std::io::stderr().flush().unwrap();
            loop {
                std::thread::park();
                std::hint::black_box((&mut owner, &payload, &guardian, &journal));
            }
        }
        for mode in [
            "no-send",
            "adoption-error",
            "validation-error",
            "transfer",
            "closed-stderr",
            "full-stderr",
        ] {
            let group_dir = tempfile::Builder::new()
                .prefix("backwrap-handoff-failure-")
                .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
                .unwrap();
            let root = tempfile::tempdir().unwrap();
            let fixture = UnixDatagram::bind(root.path().join("fixture.sock")).unwrap();
            fixture
                .set_read_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            let mut launcher = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(MODE, mode)
                .env("BACKWRAP_LAUNCHER_JOURNAL", root.path())
                .env("BACKWRAP_LAUNCHER_GROUP", group_dir.path())
                .env(
                    "BACKWRAP_HANDOFF_TEST_SOCKET",
                    root.path().join("fixture.sock"),
                )
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let _retained_pipe_reader = if mode == "full-stderr" {
                Some(crate::supervisor_transfer::receive_descriptor(&fixture).unwrap())
            } else {
                None
            };
            let mut diagnostics = launcher.stderr.take().unwrap();
            let flags = unsafe { libc::fcntl(diagnostics.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe {
                    libc::fcntl(
                        diagnostics.as_raw_fd(),
                        libc::F_SETFL,
                        flags | libc::O_NONBLOCK,
                    )
                },
                0
            );
            let mut bytes = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut poll = libc::pollfd {
                fd: diagnostics.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            while !bytes.contains(&10) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(!remaining.is_zero(), "{mode}: launcher timed out");
                assert!(
                    unsafe {
                        libc::poll(
                            &mut poll,
                            1,
                            remaining.as_millis().min(i32::MAX as u128) as i32,
                        )
                    } > 0,
                    "{mode}: launcher timed out"
                );
                let mut chunk = [0; 128];
                match diagnostics.read(&mut chunk) {
                    Ok(0) => panic!("{mode}: launcher exited"),
                    Ok(count) => bytes.extend_from_slice(&chunk[..count]),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(error) => panic!("{mode}: diagnostic read failed: {error}"),
                }
                assert!(bytes.len() <= 1024, "{mode}: diagnostic too long");
            }
            let line = std::str::from_utf8(&bytes).unwrap();
            let ids: Vec<i32> = line
                .split_whitespace()
                .map(|value| value.parse().unwrap())
                .collect();
            assert_eq!(
                ids.len(),
                2,
                "{mode}: launcher identities missing: {line:?}"
            );
            let open_pidfd = |pid: i32| {
                let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
                assert!(raw >= 0);
                unsafe { OwnedFd::from_raw_fd(raw) }
            };
            let guardian = open_pidfd(ids[0]);
            let owner = open_pidfd(ids[1]);
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            if mode != "no-send" {
                use std::os::unix::fs::MetadataExt;
                let expected = std::fs::metadata(root.path().join("lock")).unwrap();
                let deadline = Instant::now() + Duration::from_secs(8);
                loop {
                    let mut guardian_poll = libc::pollfd {
                        fd: guardian.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    assert_eq!(
                        unsafe { libc::poll(&mut guardian_poll, 1, 0) },
                        0,
                        "{mode}: guardian exited before lock observation"
                    );
                    let found = std::fs::read_dir(format!("/proc/{}/fd", ids[0]))
                        .ok()
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|entry| std::fs::metadata(entry.path()).ok())
                        .any(|metadata| {
                            metadata.dev() == expected.dev() && metadata.ino() == expected.ino()
                        });
                    assert_eq!(
                        unsafe { libc::poll(&mut guardian_poll, 1, 0) },
                        0,
                        "{mode}: guardian exited during lock observation"
                    );
                    if found {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{mode}: guardian never received lock"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            launcher.kill().unwrap();
            launcher.wait().unwrap();
            monitor_validated_owner_pidfd(&owner, Duration::from_secs(8)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            while group.populated().unwrap() {
                assert!(Instant::now() < deadline, "{mode}");
                std::thread::sleep(Duration::from_millis(10));
            }
            if mode == "adoption-error" || mode == "closed-stderr" || mode == "full-stderr" {
                std::fs::rename(
                    root.path().join("staging-hidden"),
                    root.path().join("staging"),
                )
                .unwrap();
            }
            if mode != "no-send" {
                assert!(
                    unsafe { ProtectedJournal::open(root.path()) }.is_err(),
                    "{mode}: lock lost"
                );
            }
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        guardian.as_fd().as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                },
                0
            );
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup, ptrace and transaction guardian executable"]
    #[allow(clippy::zombie_processes)] // The disposable guest deliberately kills this launcher.
    fn guardian_fences_at_exact_handoff_syscall_boundaries() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::io::{Read, Write};
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;
        struct ChildCleanup(Child);
        impl Drop for ChildCleanup {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < deadline {
                        if self.0.try_wait().ok().flatten().is_some() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }
        struct GroupCleanup(Cgroup);
        impl Drop for GroupCleanup {
            fn drop(&mut self) {
                let _ = self.0.terminate_and_wait(Duration::from_secs(2));
            }
        }
        fn fixture_sleep() -> io::Result<Child> {
            let parent = unsafe { libc::getpid() };
            let mut command = Command::new("/bin/busybox");
            command.args(["sleep", "30"]);
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    Ok(())
                });
            }
            command.spawn()
        }
        struct PidfdCleanup(OwnedFd);
        impl Drop for PidfdCleanup {
            fn drop(&mut self) {
                // The pidfd identifies the exact child even after reparenting.
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.0.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
            }
        }
        const MODE: &str = "BACKWRAP_HANDOFF_BOUNDARY_CHILD";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_fences_at_exact_handoff_syscall_boundaries";
        if let Some(mode) = std::env::var_os(MODE) {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_JOURNAL").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_LAUNCHER_GROUP").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(&root) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "boundary".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            unsafe { journal.publish_cgroup_identity("boundary", &group) }.unwrap();
            let mut owner = ChildCleanup(fixture_sleep().unwrap());
            let owner_id =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner.0) }.unwrap();
            let control = UnixDatagram::bind(root.join("tracer.sock")).unwrap();
            control
                .connect(std::env::var_os("BACKWRAP_HANDOFF_TEST_SOCKET").unwrap())
                .unwrap();
            assert_eq!(control.send(b"R").unwrap(), 1);
            let launcher = crate::supervisor_transfer::receive_descriptor(&control).unwrap();
            crate::supervisor_transfer::send_descriptor(&control, owner_id.as_fd()).unwrap();
            let mut guardian = unsafe {
                TransactionGuardianProcess::spawn_inner_with_trace(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    owner_id.as_fd(),
                    &root,
                    &root,
                    "boundary",
                    Duration::from_secs(8),
                    true,
                    None,
                    true,
                    Some(launcher),
                )
            }
            .unwrap();
            let guardian_identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(guardian.child_mut()) }
                    .unwrap();
            crate::supervisor_transfer::send_descriptor(&control, guardian_identity.as_fd())
                .unwrap();
            let payload = ChildCleanup(fixture_sleep().unwrap());
            std::fs::write(group_path.join("cgroup.procs"), payload.0.id().to_string()).unwrap();
            let pid = guardian.child_mut().id() as libc::pid_t;
            let socket_fd = guardian.child_socket_fd;
            let started = Instant::now();
            let deadline = started + Duration::from_secs(8);
            let mut trace = std::collections::VecDeque::with_capacity(32);
            let mut early_trace = Vec::with_capacity(128);
            let mut channel_trace = Vec::with_capacity(32);
            let mut pending_channel = false;
            let mut channel_events = 0usize;
            let mut wait_stop = |trace: &std::collections::VecDeque<String>,
                                 early_trace: &[String],
                                 channel_trace: &[String],
                                 channel_events: usize,
                                 lock_sent: bool| {
                let mut status = 0;
                loop {
                    let result =
                        unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
                    assert!(
                        result >= 0,
                        "ptrace wait failed: {}",
                        io::Error::last_os_error()
                    );
                    if result == pid {
                        assert!(libc::WIFSTOPPED(status));
                        return status;
                    }
                    if Instant::now() >= deadline {
                        let task_summary: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/task"))
                            .into_iter()
                            .flatten()
                            .filter_map(Result::ok)
                            .take(16)
                            .map(|task| {
                                let read = |name| {
                                    let mut value = String::new();
                                    std::fs::File::open(task.path().join(name))?
                                        .take(512)
                                        .read_to_string(&mut value)?;
                                    Ok::<_, io::Error>(value)
                                };
                                (
                                    task.file_name(),
                                    read("comm"),
                                    read("syscall"),
                                    read("wchan"),
                                )
                            })
                            .collect();
                        let mut alive = libc::pollfd {
                            fd: guardian_identity.as_fd().as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let guardian_poll = unsafe { libc::poll(&mut alive, 1, 0) };
                        panic!(
                            "ptrace stop timeout elapsed={:?} lock_sent={lock_sent} guardian_poll={guardian_poll} revents={} owner={:?} group={:?} channel_events={channel_events} channel_trace={channel_trace:?} early_trace={early_trace:?} trace={trace:?} tasks={task_summary:?}",
                            started.elapsed(),
                            alive.revents,
                            owner.0.try_wait(),
                            group.populated()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            assert_eq!(
                libc::WSTOPSIG(wait_stop(
                    &trace,
                    &early_trace,
                    &channel_trace,
                    channel_events,
                    false
                )),
                libc::SIGTRAP
            );
            assert_eq!(
                unsafe {
                    libc::ptrace(
                        libc::PTRACE_SETOPTIONS,
                        pid,
                        0,
                        libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL,
                    )
                },
                0
            );
            let mut lock_sent = false;
            loop {
                assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, 0) }, 0);
                let status = wait_stop(
                    &trace,
                    &early_trace,
                    &channel_trace,
                    channel_events,
                    lock_sent,
                );
                assert_eq!(libc::WSTOPSIG(status), libc::SIGTRAP | 0x80);
                let mut info = std::mem::MaybeUninit::<libc::ptrace_syscall_info>::zeroed();
                let size = unsafe {
                    libc::ptrace(
                        libc::PTRACE_GET_SYSCALL_INFO,
                        pid,
                        std::mem::size_of::<libc::ptrace_syscall_info>(),
                        info.as_mut_ptr(),
                    )
                };
                assert!(size >= 0, "ptrace syscall inspection failed");
                assert!(size as usize >= std::mem::offset_of!(libc::ptrace_syscall_info, u));
                let info = unsafe { info.assume_init() };
                let info_size = size as usize;
                let union_offset = std::mem::offset_of!(libc::ptrace_syscall_info, u);
                if trace.len() == 32 {
                    trace.pop_front();
                }
                let event = match info.op {
                    libc::PTRACE_SYSCALL_INFO_ENTRY => {
                        assert!(
                            info_size
                                >= union_offset
                                    + std::mem::size_of::<
                                        libc::__c_anonymous_ptrace_syscall_info_entry,
                                    >()
                        );
                        let entry = unsafe { info.u.entry };
                        format!(
                            "{:?} entry nr={} fd={} len={}",
                            started.elapsed(),
                            entry.nr,
                            entry.args[0],
                            entry.args[2]
                        )
                    }
                    libc::PTRACE_SYSCALL_INFO_EXIT => {
                        assert!(
                            info_size
                                >= union_offset
                                    + std::mem::offset_of!(
                                        libc::__c_anonymous_ptrace_syscall_info_exit,
                                        is_error
                                    )
                                    + std::mem::size_of::<u8>()
                        );
                        let exit = unsafe { info.u.exit };
                        format!(
                            "{:?} exit value={} error={}",
                            started.elapsed(),
                            exit.sval,
                            exit.is_error
                        )
                    }
                    other => format!("{:?} op={other}", started.elapsed()),
                };
                let channel_event = match info.op {
                    libc::PTRACE_SYSCALL_INFO_ENTRY => {
                        let entry = unsafe { info.u.entry };
                        pending_channel = entry.args[0] == socket_fd as u64
                            && [
                                libc::SYS_recvmsg,
                                libc::SYS_sendto,
                                libc::SYS_sendmsg,
                                libc::SYS_write,
                            ]
                            .contains(&(entry.nr as i64));
                        pending_channel
                    }
                    libc::PTRACE_SYSCALL_INFO_EXIT => {
                        let matched = pending_channel;
                        pending_channel = false;
                        matched
                    }
                    _ => false,
                };
                if channel_event {
                    channel_events += 1;
                    if channel_trace.len() < 32 {
                        channel_trace.push(event.clone());
                    }
                }
                if lock_sent && early_trace.len() < 128 {
                    early_trace.push(event.clone());
                }
                trace.push_back(event);
                if info.op != libc::PTRACE_SYSCALL_INFO_ENTRY {
                    continue;
                }
                #[cfg(target_arch = "x86_64")]
                assert_eq!(info.arch, 0xc000003e, "unexpected tracee architecture");
                #[cfg(target_arch = "aarch64")]
                assert_eq!(info.arch, 0xc00000b7, "unexpected tracee architecture");
                assert!(
                    size as usize
                        >= std::mem::offset_of!(libc::ptrace_syscall_info, u)
                            + std::mem::size_of::<libc::__c_anonymous_ptrace_syscall_info_entry>()
                );
                let entry = unsafe { info.u.entry };
                if entry.nr == libc::SYS_recvmsg as u64
                    && entry.args[0] == socket_fd as u64
                    && !lock_sent
                {
                    // This is a sampled observation on the qualified kernel,
                    // not authentication of the monitor poll descriptors.
                    let monitor_deadline = Instant::now() + Duration::from_secs(3);
                    loop {
                        let guardian_fd =
                            unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
                        assert!(guardian_fd >= 0, "guardian vanished before monitor sample");
                        let guardian_fd = unsafe { OwnedFd::from_raw_fd(guardian_fd) };
                        let mut alive = libc::pollfd {
                            fd: guardian_fd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        assert_eq!(
                            unsafe { libc::poll(&mut alive, 1, 0) },
                            0,
                            "guardian exited before monitor sample"
                        );
                        let sampled = std::fs::read_dir(format!("/proc/{pid}/task"))
                            .unwrap()
                            .filter_map(Result::ok)
                            .filter(|task| {
                                std::fs::read_to_string(task.path().join("comm"))
                                    .is_ok_and(|name| name.trim() == "guardian-startu")
                            })
                            .any(|task| {
                                std::fs::read_to_string(task.path().join("syscall"))
                                    .ok()
                                    .is_some_and(|line| {
                                        let fields: Vec<_> = line.split_whitespace().collect();
                                        fields.first().and_then(|value| value.parse::<i64>().ok())
                                            == Some(libc::SYS_poll)
                                            && fields
                                                .get(2)
                                                .and_then(|value| value.strip_prefix("0x"))
                                                .and_then(|value| {
                                                    u64::from_str_radix(value, 16).ok()
                                                })
                                                == Some(2)
                                    })
                            });
                        assert_eq!(
                            unsafe { libc::poll(&mut alive, 1, 0) },
                            0,
                            "guardian exited during monitor sample"
                        );
                        if sampled {
                            break;
                        }
                        assert!(
                            Instant::now() < monitor_deadline,
                            "guardian monitor poll not observed"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let lock = journal.duplicate_lock_for_guardian().unwrap();
                    crate::supervisor_transfer::send_descriptor(&guardian.channel, lock.as_fd())
                        .unwrap();
                    lock_sent = true;
                    if mode == "pre-receive" {
                        break;
                    }
                }
                if mode == "pre-ack"
                    && [libc::SYS_sendto as u64, libc::SYS_write as u64].contains(&entry.nr)
                    && entry.args[0] == socket_fd as u64
                    && entry.args[2] == 1
                    && lock_sent
                {
                    // A valid data word can be -1; distinguish it from errno.
                    unsafe { *libc::__errno_location() = 0 };
                    let word = unsafe {
                        libc::ptrace(libc::PTRACE_PEEKDATA, pid, entry.args[1] as usize, 0)
                    };
                    assert!(
                        word != -1 || unsafe { *libc::__errno_location() } == 0,
                        "ACK buffer inspection failed"
                    );
                    assert_eq!(word.to_ne_bytes()[0], b'A');
                    break;
                }
            }
            // Only the queued descriptor or adopted guardian now owns the lock.
            drop(journal);
            writeln!(std::io::stderr(), "READY").unwrap();
            std::io::stderr().flush().unwrap();
            control
                .set_read_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            let mut release = [0; 1];
            assert_eq!(control.recv(&mut release).unwrap(), 1);
            assert_eq!(release, *b"V");
            let mut info = std::mem::MaybeUninit::<libc::ptrace_syscall_info>::zeroed();
            let size = unsafe {
                libc::ptrace(
                    libc::PTRACE_GET_SYSCALL_INFO,
                    pid,
                    std::mem::size_of::<libc::ptrace_syscall_info>(),
                    info.as_mut_ptr(),
                )
            };
            assert!(size >= 0);
            assert!(
                size as usize
                    >= std::mem::offset_of!(libc::ptrace_syscall_info, u)
                        + std::mem::size_of::<libc::__c_anonymous_ptrace_syscall_info_entry>()
            );
            let info = unsafe { info.assume_init() };
            assert_eq!(info.op, libc::PTRACE_SYSCALL_INFO_ENTRY);
            let entry = unsafe { info.u.entry };
            assert_eq!(entry.args[0], socket_fd as u64);
            if mode == "pre-receive" {
                assert_eq!(entry.nr, libc::SYS_recvmsg as u64);
            } else {
                assert!([libc::SYS_sendto as u64, libc::SYS_write as u64].contains(&entry.nr));
                assert_eq!(entry.args[2], 1);
            }
            assert_eq!(control.send(b"V").unwrap(), 1);
            assert_eq!(control.recv(&mut release).unwrap(), 1);
            assert_eq!(release, *b"R");
            assert_eq!(unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) }, 0);
            loop {
                std::thread::park();
                std::hint::black_box((&mut owner, &payload, &guardian));
            }
        }
        for mode in ["pre-receive", "pre-ack"] {
            let group_dir = tempfile::Builder::new()
                .prefix("backwrap-boundary-")
                .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
                .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            let _group_cleanup = GroupCleanup(group);
            let root = tempfile::tempdir().unwrap();
            let control = UnixDatagram::bind(root.path().join("fixture.sock")).unwrap();
            control
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let launcher = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(MODE, mode)
                .env("BACKWRAP_LAUNCHER_JOURNAL", root.path())
                .env("BACKWRAP_LAUNCHER_GROUP", group_dir.path())
                .env(
                    "BACKWRAP_HANDOFF_TEST_SOCKET",
                    root.path().join("fixture.sock"),
                )
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut launcher = ChildCleanup(launcher);
            let mut hello = [0u8; 1];
            let (count, sender) = control.recv_from(&mut hello).unwrap();
            assert_eq!((count, hello), (1, *b"R"));
            control.connect(sender.as_pathname().unwrap()).unwrap();
            let controller = Command::new("/bin/busybox")
                .args(["sleep", "30"])
                .spawn()
                .unwrap();
            let mut controller = ChildCleanup(controller);
            let controller_identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&controller.0) }.unwrap();
            crate::supervisor_transfer::send_descriptor(&control, controller_identity.as_fd())
                .unwrap();
            let owner = crate::supervisor_transfer::receive_descriptor(&control).unwrap();
            let _owner_cleanup = PidfdCleanup(owner.as_fd().try_clone_to_owned().unwrap());
            let guardian = crate::supervisor_transfer::receive_descriptor(&control).unwrap();
            let _guardian_cleanup = PidfdCleanup(guardian.as_fd().try_clone_to_owned().unwrap());
            let stderr = launcher.0.stderr.take().unwrap();
            let mut stderr = stderr;
            let flags = unsafe { libc::fcntl(stderr.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(stderr.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut bytes = Vec::new();
            while !bytes.contains(&10) {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "{mode}: identity timeout");
                let mut ready = libc::pollfd {
                    fd: stderr.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                assert!(
                    unsafe {
                        libc::poll(
                            &mut ready,
                            1,
                            left.as_millis().clamp(1, i32::MAX as u128) as i32,
                        )
                    } > 0,
                    "{mode}: identity timeout"
                );
                let mut chunk = [0; 128];
                match stderr.read(&mut chunk) {
                    Ok(0) => panic!("{mode}: launcher closed identity stream"),
                    Ok(count) => bytes.extend_from_slice(&chunk[..count]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => panic!("{mode}: identity read failed: {error}"),
                }
                assert!(bytes.len() <= 1024, "{mode}: oversized identity");
            }
            let line = std::str::from_utf8(&bytes).unwrap();
            assert_eq!(line.trim(), "READY");
            // The separate tracer remains alive and holds the handoff stop.
            controller.0.kill().unwrap();
            controller.0.wait().unwrap();
            monitor_validated_owner_pidfd(&owner, Duration::from_secs(8)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            while _group_cleanup.0.populated().unwrap() {
                assert!(Instant::now() < deadline, "{mode}: payload not fenced");
                std::thread::sleep(Duration::from_millis(10));
            }
            let lock_error = match unsafe { ProtectedJournal::open(root.path()) } {
                Ok(_) => panic!("{mode}: queued or guardian-held lock lost"),
                Err(error) => error,
            };
            assert_eq!(lock_error.kind(), io::ErrorKind::WouldBlock);
            let mut guardian_alive = libc::pollfd {
                fd: guardian.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(
                unsafe { libc::poll(&mut guardian_alive, 1, 0) },
                0,
                "{mode}: guardian exited during fencing"
            );
            assert_eq!(control.send(b"V").unwrap(), 1);
            let mut verified = [0; 1];
            assert_eq!(control.recv(&mut verified).unwrap(), 1);
            assert_eq!(verified, *b"V", "{mode}: guardian stop changed");
            assert_eq!(control.send(b"R").unwrap(), 1);
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        guardian.as_fd().as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                },
                0
            );
            let mut guardian_exit = libc::pollfd {
                fd: guardian.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(
                unsafe { libc::poll(&mut guardian_exit, 1, 8_000) },
                1,
                "{mode}: guardian exit was not observed"
            );
            assert_ne!(guardian_exit.revents & libc::POLLIN, 0);
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                match unsafe { ProtectedJournal::open(root.path()) } {
                    Ok(journal) => {
                        assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
                        break;
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{mode}: lock not released after guardian death: {error}"),
                }
            }
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and transaction guardian executable"]
    fn transaction_guardian_process_retains_unknown_after_owner_death() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-service-group-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this disposable guest owns the dedicated cgroup.
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        // SAFETY: this disposable guest protects the journal and storage.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "service".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        unsafe { journal.publish_cgroup_identity("service", &group) }.unwrap();
        let mut owner = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        // SAFETY: this test owns and has not reaped the owner child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let mut guardian = unsafe {
            TransactionGuardianProcess::spawn(
                std::path::Path::new("/backwrap-transaction-guardian"),
                &group,
                identity.as_fd(),
                root.path(),
                root.path(),
                "service",
                Duration::from_secs(1),
            )
        }
        .unwrap();
        // SAFETY: the test exclusively protects both handoff endpoints and handles.
        let mut handoff = unsafe { PreparingJournalHandoff::new(&journal, &group, "service") };
        unsafe { guardian.handoff(&mut handoff) }.unwrap();
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        std::thread::sleep(Duration::from_millis(1500));
        assert!(guardian.child_mut().try_wait().unwrap().is_none());
        assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
        identity.kill().unwrap();
        owner.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while journal.head().unwrap().unwrap().state != State::ExecutionUnknown {
            assert!(
                Instant::now() < deadline,
                "guardian did not record unknown outcome"
            );
            assert!(guardian.child_mut().try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(handoff);
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        guardian.child_mut().kill().unwrap();
        guardian.child_mut().wait().unwrap();
        // SAFETY: the owner and guardian have exited and this guest still protects the path.
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        assert_eq!(
            journal.head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup, nested watchdog and guardian executable"]
    fn guardian_process_tracks_nested_owner_mounted_transaction() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        const MODE: &str = "BACKWRAP_NESTED_GUARDIAN_OWNER";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_process_tracks_nested_owner_mounted_transaction";

        if std::env::var_os(MODE).is_some() {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_JOURNAL").unwrap());
            let storage =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_STORAGE").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_GROUP").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let namespace = crate::overlay_mount::PrivateMountNamespace::enter().unwrap();
            // SAFETY: this disposable guest protects all test paths and journal access.
            let journal = unsafe { ProtectedJournal::open(&root) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "nested-service".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let mut storage_owner = unsafe {
                crate::storage::PreparingStorageOwner::new(journal, "nested-service".into())
            };
            unsafe { storage_owner.prepare(&storage.join("source"), &storage) }.unwrap();
            let (journal, layer) = storage_owner.prepared_parts().unwrap();
            let target = storage.join("merged");
            std::fs::create_dir(&target).unwrap();
            let _mount = namespace
                .mount_overlay(&storage.join("baseline"), layer, &target)
                .unwrap();
            std::fs::write(target.join("file"), b"changed").unwrap();
            // SAFETY: this guest reserves and protects the dedicated workload cgroup.
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            unsafe { journal.publish_cgroup_identity("nested-service", &group) }.unwrap();
            // SAFETY: pidfd_open returns a new descriptor for this owner process.
            let owner_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) as i32 };
            assert!(owner_fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
            let owner_fd = unsafe { OwnedFd::from_raw_fd(owner_fd) };
            let mut guardian = unsafe {
                TransactionGuardianProcess::spawn(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    &group,
                    owner_fd.as_fd(),
                    &root,
                    &storage,
                    "nested-service",
                    Duration::from_secs(8),
                )
            }
            .unwrap();
            let guardian_pid = guardian.child_mut().id();
            let mut handoff =
                unsafe { PreparingJournalHandoff::new(journal, &group, "nested-service") };
            unsafe { guardian.handoff(&mut handoff) }.unwrap();
            let watchdog_group = unsafe { Cgroup::open(&group_path) }.unwrap();
            let mut command = Command::new("/backwrap-fixture-supervisor");
            command.args([
                "nested-watchdog",
                group_path.to_str().unwrap(),
                "/backwrap-exec-helper",
                "/bin/busybox",
                "12000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "sh",
                "-c",
                "printf payload > \"$1\"; exec /bin/busybox sleep 30",
                "fixture",
                target.join("payload").to_str().unwrap(),
            ]);
            let (mut watchdog, mut result, mut event, _lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, watchdog_group) }
                    .unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [29; 16],
                Duration::from_secs(12),
                || {
                    unsafe { journal.append(State::Active) }
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    writeln!(std::io::stderr(), "{guardian_pid}")?;
                    Ok(())
                },
            );
            panic!(
                "nested workload unexpectedly completed: {:?}",
                evidence.exchange
            );
        }

        let group_parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-service-nested-")
            .tempdir_in(group_parent)
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let storage = tempfile::Builder::new()
            .prefix("backwrap-service-storage-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(storage.path().join("source"))
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(storage.path().join("source/file"), b"baseline").unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_MOUNTED_JOURNAL", root.path())
            .env("BACKWRAP_MOUNTED_STORAGE", storage.path())
            .env("BACKWRAP_MOUNTED_GROUP", group_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(owner.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let guardian_pid = line
            .trim()
            .parse::<i32>()
            .unwrap_or_else(|_| panic!("owner did not report guardian identity: {line:?}"));
        // SAFETY: the isolated test captures the newly created guardian before its owner exits.
        let guardian_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, guardian_pid, 0) as i32 };
        assert!(
            guardian_fd >= 0,
            "guardian pidfd_open: {}",
            io::Error::last_os_error()
        );
        let guardian_fd = unsafe { OwnedFd::from_raw_fd(guardian_fd) };
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while !storage.path().join("overlay/upper/payload").exists() {
            assert!(
                Instant::now() < deadline,
                "nested payload did not write its marker"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(group.populated().unwrap());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        identity.kill().unwrap();
        owner.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while group.populated().unwrap() {
            assert!(
                Instant::now() < deadline,
                "nested workload remained populated"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let published = std::fs::read_dir(root.path().join("entries"))
                .unwrap()
                .filter_map(Result::ok)
                .filter_map(|entry| std::fs::read(entry.path()).ok())
                .filter_map(|bytes| serde_json::from_slice::<Record>(&bytes).ok())
                .any(|record| record.state == State::ExecutionUnknown);
            if published {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "guardian did not publish unknown outcome"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    guardian_fd.as_fd().as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut journal = loop {
            match unsafe { ProtectedJournal::open(root.path()) } {
                Ok(journal) => break journal,
                Err(_) => {
                    assert!(
                        Instant::now() < deadline,
                        "guardian did not release its lock after death"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        assert_eq!(
            journal.head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        // SAFETY: this isolated guest observes its owner and workload gone and protects these paths.
        let view =
            unsafe { crate::storage::inspect_interrupted_btrfs_pair(storage.path(), &mut journal) }
                .unwrap();
        assert_eq!(
            view.read_baseline(std::path::Path::new("file"), 16)
                .unwrap(),
            b"baseline"
        );
        assert_eq!(
            view.read_upper(std::path::Path::new("file"), 16).unwrap(),
            b"changed"
        );
        assert_eq!(
            view.read_upper(std::path::Path::new("payload"), 16)
                .unwrap(),
            b"payload"
        );
    }

    #[test]
    #[ignore = "requires disposable cgroup and transaction guardian executable"]
    fn transaction_owner_launch_retains_failed_handoff() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-launch-fail-")
            .tempdir_in(parent)
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "launch-fail".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("launch-fail", &group) }.unwrap();
        let owner = unsafe {
            crate::pidfd_lifecycle::OwnedChild::acquire(
                Command::new("/bin/busybox")
                    .args(["sleep", "30"])
                    .spawn()
                    .unwrap(),
            )
        }
        .unwrap_or_else(|_| panic!("pidfd unavailable"));
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        sender
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut launch = unsafe { TransactionOwnerLaunch::new(journal, group, owner) };
        assert!(
            unsafe {
                launch.handoff_once(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    root.path(),
                    root.path(),
                    "launch-fail",
                    &sender,
                    Duration::from_secs(2),
                )
            }
            .is_err()
        );
        assert!(!launch.handed_off());
        assert!(launch.guardian_mut().is_some());
        assert_eq!(
            launch.journal().head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert!(
            unsafe {
                launch.handoff_once(
                    std::path::Path::new("/backwrap-transaction-guardian"),
                    root.path(),
                    root.path(),
                    "launch-fail",
                    &sender,
                    Duration::from_secs(2),
                )
            }
            .is_err()
        );
        let mut launch = match unsafe { launch.into_recovery() } {
            Err(launch) => launch,
            Ok(_) => panic!("partial handoff accepted"),
        };
        launch.guardian_mut().unwrap().child_mut().kill().unwrap();
        launch.guardian_mut().unwrap().child_mut().wait().unwrap();
        launch.owner_mut().kill().unwrap();
        launch.owner_mut().wait(Duration::from_secs(2)).unwrap();
        drop(receiver);
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and transaction guardian executable"]
    fn guardian_owner_fences_active_mounted_transaction() {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;
        const MODE: &str = "BACKWRAP_FENCED_MOUNTED_OWNER";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_owner_fences_active_mounted_transaction";
        const ID: &str = "fenced-mounted";

        if std::env::var_os(MODE).is_some() {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_JOURNAL").unwrap());
            let storage =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_STORAGE").unwrap());
            let group_path =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_GROUP").unwrap());
            let fd = std::env::var("BACKWRAP_OWNER_SOCKET")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            // SAFETY: the isolated launcher transfers exclusive ownership of this socket.
            let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
            socket
                .set_read_timeout(Some(Duration::from_secs(12)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(12)))
                .unwrap();
            let namespace = crate::overlay_mount::PrivateMountNamespace::enter().unwrap();
            let group = unsafe { Cgroup::open(&group_path) }.unwrap();
            let journal = unsafe { receive_preparing_journal_and_ack(&socket, &root, &group, ID) }
                .unwrap_or_else(|_| panic!("owner journal handoff failed"));
            let mut storage_owner =
                unsafe { crate::storage::PreparingStorageOwner::new(journal, ID.into()) };
            unsafe { storage_owner.prepare(&storage.join("source"), &storage) }.unwrap();
            let (journal, layer) = storage_owner.prepared_parts().unwrap();
            let target = storage.join("merged");
            std::fs::create_dir(&target).unwrap();
            let _mount = namespace
                .mount_overlay(&storage.join("baseline"), layer, &target)
                .unwrap();
            std::fs::write(target.join("file"), b"changed").unwrap();
            let mut command = Command::new("/backwrap-fixture-supervisor");
            command.args([
                "nested-watchdog",
                group_path.to_str().unwrap(),
                "/backwrap-exec-helper",
                "/bin/busybox",
                "12000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "sh",
                "-c",
                "printf payload > \"$1\"; exec /bin/busybox sleep 30",
                "fixture",
                target.join("payload").to_str().unwrap(),
            ]);
            let (mut watchdog, mut result, mut event, _lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, group) }.unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [29; 16],
                Duration::from_secs(12),
                || {
                    unsafe { journal.append(State::Active) }
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    writeln!(std::io::stderr(), "active")?;
                    Ok(())
                },
            );
            panic!(
                "nested workload unexpectedly completed: {:?}",
                evidence.exchange
            );
        }

        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-fenced-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let storage = tempfile::Builder::new()
            .prefix("backwrap-fenced-storage-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(storage.path().join("source"))
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(storage.path().join("source/file"), b"baseline").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: ID.into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity(ID, &group) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(12)))
            .unwrap();
        sender
            .set_write_timeout(Some(Duration::from_secs(12)))
            .unwrap();
        let child_fd = receiver.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_MOUNTED_JOURNAL", root.path())
            .env("BACKWRAP_MOUNTED_STORAGE", storage.path())
            .env("BACKWRAP_MOUNTED_GROUP", group_dir.path())
            .env("BACKWRAP_OWNER_SOCKET", child_fd.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        // SAFETY: only the private owner channel is deliberately inherited.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(child_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
        };
        let owner =
            unsafe { crate::pidfd_lifecycle::OwnedChild::acquire(command.spawn().unwrap()) }
                .unwrap_or_else(|_| panic!("owner pidfd unavailable"));
        drop(receiver);
        let mut launch = unsafe { TransactionOwnerLaunch::new(journal, group, owner) };
        unsafe {
            launch.handoff_once(
                std::path::Path::new("/backwrap-transaction-guardian"),
                root.path(),
                storage.path(),
                ID,
                &sender,
                Duration::from_secs(8),
            )
        }
        .unwrap();
        assert!(launch.handed_off());
        let mut output = BufReader::new(launch.owner_mut().take_stderr().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "active");
        let deadline = Instant::now() + Duration::from_secs(8);
        while !storage.path().join("overlay/upper/payload").exists() {
            assert!(
                Instant::now() < deadline,
                "nested payload did not write its marker"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(launch.cgroup().populated().unwrap());
        assert_eq!(
            launch.journal().head().unwrap().unwrap().state,
            State::Active
        );
        let guardian_id = unsafe {
            crate::pidfd_lifecycle::ChildIdentity::open(launch.guardian_mut().unwrap().child_mut())
        }
        .unwrap();
        guardian_id.kill().unwrap();
        let mut monitor =
            unsafe { launch.into_recovery() }.unwrap_or_else(|_| panic!("handoff lost"));
        let fence = unsafe { monitor.fence_owner(Duration::from_secs(8)) };
        assert!(!fence.guardian.unwrap().success());
        assert!(!fence.owner.unwrap().success());
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Active
        );
        assert!(
            unsafe {
                monitor.recover_after_reconciliation(Duration::from_secs(8), |_| {
                    Err(io::Error::other("unresolved"))
                })
            }
            .is_err()
        );
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Active
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        // The fixture controls the complete journal history and payload outcome.
        let expected = crate::transaction_record::JournalPosition {
            sequence: 1,
            record: Record {
                version: 1,
                transaction_id: ID.into(),
                backend: Backend::BtrfsOverlay,
                state: State::Active,
            },
        };
        assert!(
            unsafe {
                monitor.recover_after_reconciliation(Duration::from_secs(8), |journal| {
                    let mut wrong = expected.clone();
                    wrong.record.state = State::Preparing;
                    journal.sync_expected_position(&wrong)
                })
            }
            .is_err()
        );
        assert_eq!(
            monitor.recovery.journal_head().unwrap().unwrap().state,
            State::Active
        );
        let recovered = unsafe {
            monitor.recover_after_expected_position_sync(&expected, Duration::from_secs(8))
        }
        .unwrap();
        recovered.cleanup.unwrap();
        assert_eq!(
            recovered.publication.unwrap().state,
            State::ExecutionUnknown
        );
        let view = unsafe {
            crate::storage::inspect_interrupted_btrfs_pair(
                storage.path(),
                &mut monitor.recovery.journal,
            )
        }
        .unwrap();
        assert_eq!(
            view.read_baseline(std::path::Path::new("file"), 16)
                .unwrap(),
            b"baseline"
        );
        assert_eq!(
            view.read_upper(std::path::Path::new("file"), 16).unwrap(),
            b"changed"
        );
        assert_eq!(
            view.read_upper(std::path::Path::new("payload"), 16)
                .unwrap(),
            b"payload"
        );
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and BACKWRAP_TEST_HELPER"]
    fn guardian_retains_owner_created_mounted_transaction() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;
        const MODE: &str = "BACKWRAP_MOUNTED_GUARDIAN_MODE";
        const TEST: &str =
            "supervisor_recovery::tests::guardian_retains_owner_created_mounted_transaction";
        if std::env::var(MODE).as_deref() == Ok("guardian") {
            let parse = |name| std::env::var(name).unwrap().parse::<i32>().unwrap();
            let socket_fd = parse("BACKWRAP_MOUNTED_GUARDIAN_SOCKET");
            let group_fd = parse("BACKWRAP_COMBINED_GROUP_FD");
            let owner_fd = parse("BACKWRAP_COMBINED_OWNER_FD");
            assert!(socket_fd != group_fd && socket_fd != owner_fd && group_fd != owner_fd);
            // SAFETY: this dedicated child exclusively owns its inherited handles.
            let (socket, group, owner) = unsafe {
                (
                    UnixDatagram::from_raw_fd(socket_fd),
                    std::os::fd::OwnedFd::from_raw_fd(group_fd),
                    std::os::fd::OwnedFd::from_raw_fd(owner_fd),
                )
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let root = std::env::var_os("BACKWRAP_MOUNTED_JOURNAL").unwrap();
            let storage = std::env::var_os("BACKWRAP_MOUNTED_STORAGE").unwrap();
            // SAFETY: the isolated test protects its paths, peers and transferred handles.
            let group = unsafe { Cgroup::from_owned_fd(group) }.unwrap();
            let journal = match unsafe {
                receive_preparing_journal_and_ack(
                    &socket,
                    std::path::Path::new(&root),
                    &group,
                    "owner-mounted",
                )
            } {
                Ok(journal) => journal,
                Err(_) => panic!("journal handoff failed"),
            };
            assert_eq!(socket.send(b"R").unwrap(), 1);
            let mut active = [0u8; 1];
            assert_eq!(socket.recv(&mut active).unwrap(), 1);
            assert_eq!(active, *b"A");
            // SAFETY: this isolated test establishes and protects the association.
            let guardian =
                unsafe { GuardianTransaction::new(journal, group, owner, storage.into()) };
            let watchdog_parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let watchdog_group = tempfile::Builder::new()
                .prefix("backwrap-outer-watchdog-")
                .tempdir_in(watchdog_parent)
                .unwrap();
            // SAFETY: this fixture exclusively owns this separate watchdog cgroup.
            let watchdog_cgroup = unsafe { Cgroup::open(watchdog_group.path()) }.unwrap();
            let mut command = Command::new("/bin/busybox");
            command.args(["sleep", "30"]);
            let watchdog =
                unsafe { WatchdogProcess::spawn(&mut command, watchdog_cgroup) }.unwrap();
            // SAFETY: this fixture protects and coordinates the transaction handles.
            let mut outer = unsafe { OuterTransactionRecovery::new(watchdog, guardian) };
            outer.watchdog.child.kill().unwrap();
            let evidence = outer.wait_and_recover(Duration::from_secs(3));
            assert!(evidence.wait.as_ref().is_ok_and(|status| !status.success()));
            assert!(evidence.termination_error.is_none());
            assert!(evidence.cgroup_cleanup.is_ok());
            let guardian = outer.transaction();
            assert_eq!(
                guardian.journal_head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            guardian.verify_cgroup_identity().unwrap();
            let group_parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let wrong_group = tempfile::Builder::new()
                .prefix("backwrap-wrong-group-")
                .tempdir_in(group_parent)
                .unwrap();
            // SAFETY: this test exclusively owns the disposable wrong group.
            let wrong = unsafe { Cgroup::open(wrong_group.path()) }.unwrap();
            let correct = std::mem::replace(&mut guardian.cgroup, wrong);
            assert!(guardian.monitor_owner(Duration::from_secs(1)).is_err());
            assert!(unsafe { guardian.inspect_interrupted() }.is_err());
            assert_eq!(
                guardian.journal_head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            guardian.cgroup = correct;
            guardian.verify_cgroup_identity().unwrap();
            // SAFETY: this test substitutes an unrelated descriptor to exercise
            // the failure path, restoring the authenticated pidfd immediately.
            let real_owner = std::mem::replace(
                &mut guardian.owner_pidfd,
                std::fs::File::open("/dev/null").unwrap().into(),
            );
            assert!(guardian.monitor_owner(Duration::from_secs(1)).is_err());
            assert_eq!(
                guardian.journal_head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            assert!(
                unsafe {
                    crate::transaction_record::ProtectedJournal::open(std::path::Path::new(&root))
                }
                .is_err()
            );
            guardian.owner_pidfd = real_owner;
            guardian.monitor_owner(Duration::from_secs(8)).unwrap();
            assert!(!guardian.cgroup_populated().unwrap());
            assert!(
                unsafe {
                    crate::transaction_record::ProtectedJournal::open(std::path::Path::new(&root))
                }
                .is_err()
            );
            let original_parent = guardian.storage_parent.clone();
            guardian.storage_parent.push("missing");
            assert!(unsafe { guardian.inspect_interrupted() }.is_err());
            assert_eq!(
                guardian.journal_head().unwrap().unwrap().state,
                crate::transaction_record::State::Active
            );
            guardian.storage_parent = original_parent;
            let view = unsafe { guardian.inspect_interrupted() }.unwrap();
            assert_eq!(
                view.read_baseline(std::path::Path::new("file"), 16)
                    .unwrap(),
                b"baseline"
            );
            assert_eq!(
                view.read_upper(std::path::Path::new("file"), 16).unwrap(),
                b"changed"
            );
            return;
        }
        if std::env::var(MODE).as_deref() == Ok("owner") {
            let fd = std::env::var("BACKWRAP_MOUNTED_GUARDIAN_SOCKET")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            // SAFETY: this dedicated child exclusively owns the inherited socket.
            let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_JOURNAL").unwrap());
            let storage =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_MOUNTED_STORAGE").unwrap());
            std::fs::create_dir(root.join("entries")).unwrap();
            std::fs::create_dir(root.join("staging")).unwrap();
            std::fs::write(root.join("lock"), b"").unwrap();
            let namespace = crate::overlay_mount::PrivateMountNamespace::enter().unwrap();
            let mut journal =
                unsafe { crate::transaction_record::ProtectedJournal::open(&root) }.unwrap();
            let record = crate::transaction_record::Record {
                version: 1,
                transaction_id: "owner-mounted".into(),
                backend: crate::transaction_record::Backend::BtrfsOverlay,
                state: crate::transaction_record::State::Preparing,
            };
            unsafe { journal.initialize(&record) }.unwrap();
            unsafe {
                crate::offline_fixture::prepare_guest_baseline(
                    &storage.join("source"),
                    &storage.join("baseline"),
                    &mut journal,
                    "owner-mounted",
                )
            }
            .unwrap();
            let mut layer =
                unsafe { crate::storage::BtrfsOverlayStorage.prepare_named(&storage, "overlay") }
                    .unwrap();
            unsafe { layer.bind_btrfs_journal(&journal, "owner-mounted") }.unwrap();
            let target = storage.join("merged");
            std::fs::create_dir(&target).unwrap();
            let _mount = namespace
                .mount_overlay(&storage.join("baseline"), &mut layer, &target)
                .unwrap();
            std::fs::write(target.join("file"), b"changed").unwrap();
            let group_path = std::env::var_os("BACKWRAP_MOUNTED_GROUP").unwrap();
            // SAFETY: this fixture protects the group and exclusively owns its gated child.
            let group = unsafe { Cgroup::open(std::path::Path::new(&group_path)) }.unwrap();
            unsafe { journal.publish_cgroup_identity("owner-mounted", &group) }.unwrap();
            let helper = unsafe {
                crate::supervisor::spawn_helper(
                    std::path::Path::new(&std::env::var_os("BACKWRAP_TEST_HELPER").unwrap()),
                    "offline-seccomp",
                    std::path::Path::new("/bin/sleep"),
                    &["30".into()],
                    Duration::from_secs(3),
                )
            }
            .unwrap_or_else(|_| panic!("helper readiness failed"));
            let helper_identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
            unsafe { group.attach_gated_child(&helper_identity, &helper.child) }.unwrap();
            assert!(group.populated().unwrap());
            // SAFETY: this dedicated fixture protects the journal and guardian channel.
            let mut handoff =
                unsafe { PreparingJournalHandoff::new(&journal, &group, "owner-mounted") };
            unsafe { handoff.send_once(&socket) }.unwrap();
            let mut ack = [0];
            assert_eq!(socket.recv(&mut ack).unwrap(), 1);
            assert_eq!(ack, *b"R");
            unsafe { journal.append(crate::transaction_record::State::Active) }.unwrap();
            assert_eq!(socket.send(b"A").unwrap(), 1);
            // SAFETY: this dedicated fixture owns the gated child, cgroup and wait state;
            // the guardian has already retained independent cleanup authority.
            let started = unsafe {
                crate::supervisor::Supervised::start(
                    group,
                    helper_identity,
                    helper.child,
                    crate::supervisor_gate::Gate::new(helper.gate),
                    Duration::from_secs(3),
                )
            };
            let (_supervised, evidence) = match started {
                Ok(result) => result,
                Err(failure) => panic!("supervised start failed: {}", failure.error),
            };
            assert!(matches!(
                evidence,
                crate::exec_observation::StartEvidence::KernelExecTransition
            ));
            std::io::stderr().write_all(b"O").unwrap();
            loop {
                std::thread::park();
            }
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-mounted-group-")
            .tempdir_in(parent)
            .unwrap();
        let journal_root = tempfile::tempdir().unwrap();
        let storage = tempfile::Builder::new()
            .prefix("backwrap-mounted-storage-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(storage.path().join("source"))
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(storage.path().join("source/file"), b"baseline").unwrap();
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let fd = sender.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "owner")
            .env("BACKWRAP_MOUNTED_GUARDIAN_SOCKET", fd.to_string())
            .env("BACKWRAP_MOUNTED_JOURNAL", journal_root.path())
            .env("BACKWRAP_MOUNTED_STORAGE", storage.path())
            .env("BACKWRAP_MOUNTED_GROUP", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut owner = command.spawn().unwrap();
        drop(sender);
        let group = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let (group_fd, owner_fd, socket_fd) = (
            group.as_fd().as_raw_fd(),
            identity.as_fd().as_raw_fd(),
            receiver.as_raw_fd(),
        );
        let mut guardian_command = Command::new(std::env::current_exe().unwrap());
        guardian_command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "guardian")
            .env("BACKWRAP_COMBINED_GROUP_FD", group_fd.to_string())
            .env("BACKWRAP_COMBINED_OWNER_FD", owner_fd.to_string())
            .env("BACKWRAP_MOUNTED_GUARDIAN_SOCKET", socket_fd.to_string())
            .env("BACKWRAP_MOUNTED_JOURNAL", journal_root.path())
            .env("BACKWRAP_MOUNTED_STORAGE", storage.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            guardian_command.pre_exec(move || {
                for fd in [group_fd, owner_fd, socket_fd] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let guardian = guardian_command.spawn().unwrap();
        drop(receiver);
        let mut marker = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut marker)
            .unwrap();
        assert_eq!(marker, *b"O");
        identity.kill().unwrap();
        owner.wait().unwrap();
        let guardian_result = guardian.wait_with_output().unwrap();
        assert!(
            guardian_result.status.success(),
            "guardian failed: {}",
            String::from_utf8_lossy(&guardian_result.stderr)
        );
        assert!(!group.populated().unwrap());
        let reopened =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .unwrap();
        assert_eq!(
            reopened.head().unwrap().unwrap().state,
            crate::transaction_record::State::Active
        );
    }

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn ancestor_subreaper_reaps_gated_helper_after_owner_death() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        const MODE: &str = "BACKWRAP_ANCESTOR_REAPER_MODE";
        const TEST: &str =
            "supervisor_recovery::tests::ancestor_subreaper_reaps_gated_helper_after_owner_death";
        if std::env::var(MODE).as_deref() == Ok("owner") {
            let group = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this disposable guest protects the cgroup and gated child.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&group)) }.unwrap();
            let gate_fd: i32 = std::env::var("BACKWRAP_TEST_GATE_FD")
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: the dedicated parent transferred this inherited descriptor.
            let gate = unsafe { std::fs::File::from_raw_fd(gate_fd) };
            let child = match unsafe {
                crate::supervisor::spawn_helper_with_gate(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/sleep"),
                    &["30".into()],
                    gate,
                    Duration::from_secs(3),
                )
            } {
                Ok(helper) => helper,
                Err(_) => panic!("helper readiness failed"),
            };
            // SAFETY: this owner exclusively controls the unreaped gated child.
            let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
            unsafe { cgroup.attach_gated_child(&identity, &child) }.unwrap();
            writeln!(std::io::stderr(), "{}", child.id()).unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        if !matches!(
            std::env::var(MODE).as_deref(),
            Ok("reaper-live" | "reaper-exited")
        ) {
            for mode in ["reaper-live", "reaper-exited"] {
                let output = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--ignored", "--nocapture"])
                    .env(MODE, mode)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "subreaper subprocess {mode} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-ancestor-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this dedicated subprocess owns all children and their wait state.
        let reaper = unsafe { Subreaper::enable() }.unwrap();
        // SAFETY: the guest protects the dedicated cgroup and prevents migration.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let (reader, writer) = crate::supervisor::create_gate().unwrap();
        let reader_fd = reader.as_raw_fd();
        let mut owner_command = Command::new(std::env::current_exe().unwrap());
        owner_command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "owner")
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .env("BACKWRAP_TEST_GATE_FD", reader_fd.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: only the gate reader crosses exec; its writer remains CLOEXEC.
        unsafe {
            owner_command.pre_exec(move || {
                if libc::fcntl(reader_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut owner = owner_command.spawn().unwrap();
        drop(reader);
        let mut line = String::new();
        BufReader::new(owner.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let helper_pid: libc::pid_t = line.trim().parse().unwrap();
        assert!(cgroup.populated().unwrap());
        // SAFETY: this dedicated subreaper exclusively owns the owner child.
        let owner_identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let pidfd = owner_identity.as_fd().try_clone_to_owned().unwrap();
        let invalid: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        // SAFETY: protected cgroup and all child waits belong to this subprocess.
        assert!(
            unsafe { reaper.monitor_owner_and_reap(&cgroup, &invalid, Duration::from_secs(1)) }
                .is_err()
        );
        assert!(cgroup.populated().unwrap());
        // Preserve wait ownership until the helper has reparented to this process.
        owner_identity.kill().unwrap();
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    owner.id(),
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOWAIT,
                )
            },
            0
        );
        let exited_case = std::env::var(MODE).as_deref() == Ok("reaper-exited");
        let mut writer = Some(writer);
        if exited_case {
            drop(writer.take());
        }
        // Observe without consuming wait state; the exited case is bounded.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let mut helper_info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            assert_eq!(
                unsafe {
                    libc::waitid(
                        libc::P_PID,
                        helper_pid as libc::id_t,
                        helper_info.as_mut_ptr(),
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                },
                0
            );
            let observed = unsafe { helper_info.assume_init().si_pid() };
            if !exited_case {
                assert_eq!(observed, 0, "gated helper unexpectedly exited");
                break;
            }
            if observed != 0 {
                assert_eq!(observed, helper_pid);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "gated helper did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: owner identity and child ownership are retained through cleanup.
        unsafe { reaper.monitor_owner_and_reap(&cgroup, &pidfd, Duration::from_secs(3)) }.unwrap();
        drop(writer);
        assert_eq!(owner.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
        assert!(!cgroup.populated().unwrap());
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(helper_pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    #[ignore = "requires a disposable cgroup and BACKWRAP_TEST_HELPER"]
    fn ancestor_subreaper_cleans_payload_after_owner_death() {
        use std::io::{BufRead, BufReader, Write};
        const MODE: &str = "BACKWRAP_POSTEXEC_REAPER_MODE";
        const TEST: &str =
            "supervisor_recovery::tests::ancestor_subreaper_cleans_payload_after_owner_death";
        if std::env::var(MODE).as_deref() == Ok("owner") {
            let group = std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap();
            let helper_path = std::env::var_os("BACKWRAP_TEST_HELPER").unwrap();
            // SAFETY: this disposable guest protects the cgroup and gated child.
            let cgroup = unsafe { Cgroup::open(std::path::Path::new(&group)) }.unwrap();
            let helper = unsafe {
                crate::supervisor::spawn_helper(
                    std::path::Path::new(&helper_path),
                    "offline-seccomp",
                    std::path::Path::new("/bin/sleep"),
                    &["30".into()],
                    Duration::from_secs(3),
                )
            }
            .unwrap_or_else(|_| panic!("helper readiness failed"));
            let child_pid = helper.child.id();
            // SAFETY: this dedicated owner retains child wait and tracing state.
            let identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&helper.child) }.unwrap();
            // SAFETY: the gated helper, gate and cgroup are private to this owner.
            let result = unsafe {
                crate::supervisor::Supervised::start(
                    cgroup,
                    identity,
                    helper.child,
                    crate::supervisor_gate::Gate::new(helper.gate),
                    Duration::from_secs(3),
                )
            };
            let _retained = match result {
                Ok((owner, crate::exec_observation::StartEvidence::KernelExecTransition)) => owner,
                _ => panic!("payload exec was not observed"),
            };
            writeln!(std::io::stderr(), "{child_pid}").unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        if std::env::var(MODE).as_deref() != Ok("reaper") {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .env(MODE, "reaper")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "subreaper subprocess failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-postexec-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this dedicated subprocess owns all children and their wait state.
        let reaper = unsafe { Subreaper::enable() }.unwrap();
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "owner")
            .env("BACKWRAP_TEST_CGROUP", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(owner.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let payload_pid: libc::pid_t = line.trim().parse().unwrap();
        assert!(cgroup.populated().unwrap());
        // SAFETY: this process exclusively owns the owner child and its wait state.
        let owner_identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let pidfd = owner_identity.as_fd().try_clone_to_owned().unwrap();
        owner_identity.kill().unwrap();
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    owner.id(),
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOWAIT,
                )
            },
            0
        );
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(payload_pid, &mut status, libc::WNOHANG) },
            0
        );
        // SAFETY: this dedicated ancestor owns child waits and protects the cgroup.
        unsafe { reaper.monitor_owner_and_reap(&cgroup, &pidfd, Duration::from_secs(3)) }.unwrap();
        assert_eq!(owner.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
        assert!(!cgroup.populated().unwrap());
        assert_eq!(
            unsafe { libc::waitpid(payload_pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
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
            let failure = unsafe {
                reaper.monitor_worker(&cgroup, &mut worker, &mut owner, Duration::from_secs(3))
            }
            .unwrap_err();
            assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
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
            let worker_pid = worker.id();
            let thread = std::thread::spawn(move || {
                crate::supervisor_gate::send_ready(&mut peer, worker_pid, 3).unwrap();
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
            let failure = unsafe {
                reaper.release_and_monitor(
                    &cgroup,
                    &mut worker,
                    &mut owner,
                    &mut gate,
                    ReleaseRequest {
                        prerequisites: ready,
                        expected_pid: worker_pid,
                    },
                    Duration::from_secs(3),
                )
            }
            .unwrap_err();
            assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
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
