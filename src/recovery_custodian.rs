// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Fail-closed monitor for an independently retained manager and cgroup.
//! An optional retained journal lock preserves cooperative lock custody; it
//! does not exclude other writers or authorize recovery or payload execution.

use std::io;
use std::os::fd::AsFd;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;
use crate::supervisor_recovery::validate_owner_pidfd;

/// A spawned diagnostic custodian and its control endpoint. Losing this value
/// does not fence any process; the caller must retain independent supervision.
#[must_use = "retain the custodian and independently resolve any failure"]
pub struct CustodianProcess {
    child: Child,
    channel: Option<UnixStream>,
    gate_transfer: Option<UnixDatagram>,
}

/// A failure after spawn returns the child and channel instead of discarding them.
#[must_use = "retain any started custodian and resolve its authority"]
pub enum StartError {
    BeforeSpawn(io::Error),
    AfterSpawn {
        error: io::Error,
        process: CustodianProcess,
    },
}

/// Exact identities whose exit requires diagnostic fencing.
pub struct MonitoredIdentities<'a> {
    pub manager: &'a OwnedFd,
    pub guardian: &'a OwnedFd,
    pub launcher: &'a OwnedFd,
    pub owner: &'a OwnedFd,
    pub watchdog: &'a OwnedFd,
}

impl CustodianProcess {
    #[cfg(test)]
    pub(crate) fn child_pid(&self) -> u32 {
        self.child.id()
    }

    /// Spawn and await the initial monitor readiness byte.
    ///
    /// # Safety
    /// Authenticate executable and every descriptor, ensure the launcher is
    /// distinct from every writer identity, protect the dedicated
    /// cgroup and all paths, exclude signal handlers or threads sharing the
    /// post-fork descriptor table, exclude competing waiters, and retain
    /// separate recovery across all failures.
    /// Readiness is an observation only and grants no journal or payload rights.
    /// Spawn may wait for exec; failure and readiness paths retain any child
    /// that was successfully spawned. Readiness is not a lasting liveness
    /// guarantee: monitor this child independently before transferring any
    /// authority and retain recovery across custodian death.
    pub unsafe fn spawn(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        unsafe {
            Self::spawn_inner(
                executable, group, identities, None, None, None, None, timeout, None,
            )
        }
    }

    /// Spawn a custodian retaining a duplicate of the existing journal lock.
    /// Readiness confirms startup only; it is not writer exclusion or authority.
    ///
    /// # Safety
    /// Satisfy `spawn` and authenticate and protect the journal and all aliases.
    /// No holder may unlock the shared description; retain independent recovery
    /// across all failures, including launcher or custodian death. A successful
    /// spawn transfers a duplicate of the lock, not exclusive writer authority.
    pub unsafe fn spawn_with_journal(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let lock = journal
            .duplicate_lock_for_guardian()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        unsafe {
            Self::spawn_inner(
                executable,
                group,
                identities,
                Some(lock),
                None,
                None,
                None,
                timeout,
                None,
            )
        }
    }

    /// Spawn with a caller-protected listener for read-only failure status.
    /// The listener and its pathname do not authenticate either endpoint.
    ///
    /// # Safety
    /// Satisfy `spawn_with_journal`, authenticate and protect the listener,
    /// all its aliases and clients, and retain separate recovery if the
    /// custodian is lost. No alias may change its nonblocking status.
    /// Status observations never authorize reconciliation or execution.
    pub unsafe fn spawn_with_journal_status(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        listener: &UnixListener,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let lock = journal
            .duplicate_lock_for_guardian()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let listener = listener
            .try_clone()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        require_nonblocking_status(&listener)
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        unsafe {
            Self::spawn_inner(
                executable,
                group,
                identities,
                Some(lock),
                Some(listener),
                None,
                None,
                timeout,
                None,
            )
        }
    }

    /// Retain the pinned journal directories together with its shared lock.
    /// This does not grant exclusive writer ownership or recovery authority.
    ///
    /// # Safety
    /// Satisfy `spawn_with_journal`, protect all directory and lock aliases,
    /// and independently recover if the custodian or any participant dies.
    pub unsafe fn spawn_with_journal_descriptors(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        unsafe {
            Self::spawn_with_journal_bundle(executable, group, identities, journal, None, timeout)
        }
    }

    /// Retain the pinned journal and a caller-protected status listener.
    ///
    /// # Safety
    /// Satisfy both `spawn_with_journal_descriptors` and
    /// `spawn_with_journal_status`; neither status nor retention grants authority.
    pub unsafe fn spawn_with_journal_descriptors_status(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        listener: &UnixListener,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let listener = listener
            .try_clone()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        require_nonblocking_status(&listener)
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        unsafe {
            Self::spawn_with_journal_bundle(
                executable,
                group,
                identities,
                journal,
                Some(listener),
                timeout,
            )
        }
    }

    /// Add a private prearranged recovery handoff endpoint.
    ///
    /// # Safety
    /// Satisfy `spawn_with_journal_descriptors_status`; exclusively protect and
    /// authenticate both datagram endpoints and the intended recovery process.
    /// The nonce correlates one handoff only; it is not an authentication key.
    /// A transfer or acknowledgement grants no recovery or execution authority.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_with_recovery_handoff(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        listener: &UnixListener,
        handoff: &std::os::unix::net::UnixDatagram,
        nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let listener = listener
            .try_clone()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        require_nonblocking_status(&listener)
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let handoff = handoff
            .try_clone()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let bundle = journal
            .duplicate_for_custodian()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let directories = [root, entries, staging]
            .map(|fd| fd.try_clone_to_owned())
            .into_iter()
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let directories = directories.try_into().map_err(|_| {
            Box::new(StartError::BeforeSpawn(io::Error::other(
                "journal descriptor count",
            )))
        })?;
        unsafe {
            Self::spawn_inner(
                executable,
                group,
                identities,
                Some(lock),
                Some(listener),
                Some(directories),
                Some((handoff, nonce)),
                timeout,
                None,
            )
        }
    }

    unsafe fn spawn_with_journal_bundle(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        journal: &crate::transaction_record::ProtectedJournal,
        listener: Option<UnixListener>,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let bundle = journal
            .duplicate_for_custodian()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let directories = [root, entries, staging]
            .map(|fd| fd.try_clone_to_owned())
            .into_iter()
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let directories: [OwnedFd; 3] = directories.try_into().map_err(|_| {
            Box::new(StartError::BeforeSpawn(io::Error::other(
                "journal descriptor count",
            )))
        })?;
        unsafe {
            Self::spawn_inner(
                executable,
                group,
                identities,
                Some(lock),
                listener,
                Some(directories),
                None,
                timeout,
                None,
            )
        }
    }

    /// Retain the journal while independently monitoring additional identities.
    /// Unlike the ordinary custodian, fence the launcher on any observed loss.
    ///
    /// # Safety
    /// Satisfy `spawn_with_journal_descriptors` and authenticate all additional
    /// distinct pidfds. Protect every writer, including the launcher, and keep
    /// another independent recovery path if this supervisor itself is lost.
    pub unsafe fn spawn_owner_supervisor(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        additional: &[&OwnedFd; 2],
        journal: &crate::transaction_record::ProtectedJournal,
        timeout: Duration,
    ) -> Result<Self, Box<StartError>> {
        let bundle = journal
            .duplicate_for_custodian()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let lock = lock
            .try_clone_to_owned()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let directories = [root, entries, staging]
            .map(|fd| fd.try_clone_to_owned())
            .into_iter()
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?
            .try_into()
            .map_err(|_| {
                Box::new(StartError::BeforeSpawn(io::Error::other(
                    "journal descriptor count",
                )))
            })?;
        unsafe {
            Self::spawn_inner(
                executable,
                group,
                identities,
                Some(lock),
                None,
                Some(directories),
                None,
                timeout,
                Some(additional),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn spawn_inner(
        executable: &Path,
        group: &Cgroup,
        identities: &MonitoredIdentities<'_>,
        lock: Option<OwnedFd>,
        listener: Option<UnixListener>,
        directories: Option<[OwnedFd; 3]>,
        handoff: Option<(std::os::unix::net::UnixDatagram, [u8; 16])>,
        timeout: Duration,
        additional: Option<&[&OwnedFd; 2]>,
    ) -> Result<Self, Box<StartError>> {
        use std::io::Read;
        if timeout.is_zero() {
            return Err(Box::new(StartError::BeforeSpawn(io::Error::other(
                "zero timeout",
            ))));
        }
        let (channel, child_channel) =
            UnixStream::pair().map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let gate_pair = if additional.is_some() {
            Some(UnixDatagram::pair().map_err(|error| Box::new(StartError::BeforeSpawn(error)))?)
        } else {
            None
        };
        channel
            .set_read_timeout(Some(timeout))
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        let descriptors = [
            child_channel.as_fd(),
            group.as_fd(),
            identities.manager.as_fd(),
            identities.guardian.as_fd(),
            identities.launcher.as_fd(),
            identities.owner.as_fd(),
            identities.watchdog.as_fd(),
        ];
        let mut raw = descriptors.map(|fd| fd.as_raw_fd()).to_vec();
        if let Some(lock) = &lock {
            raw.push(lock.as_raw_fd());
        }
        if let Some(listener) = &listener {
            raw.push(listener.as_raw_fd());
        }
        if let Some(directories) = &directories {
            raw.extend(directories.iter().map(AsRawFd::as_raw_fd));
        }
        if let Some((handoff, _)) = &handoff {
            raw.push(handoff.as_raw_fd());
        }
        if let Some(additional) = additional {
            let identities = [
                identities.manager,
                identities.guardian,
                identities.launcher,
                identities.owner,
                identities.watchdog,
                additional[0],
                additional[1],
            ];
            validate_distinct_identities(&identities)
                .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
            raw.extend(additional.iter().map(|fd| fd.as_raw_fd()));
        }
        if let Some((_, child_gate_transfer)) = &gate_pair {
            raw.push(child_gate_transfer.as_raw_fd());
        }
        if let Some((parent_gate_transfer, _)) = &gate_pair {
            parent_gate_transfer
                .set_read_timeout(Some(timeout))
                .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
            parent_gate_transfer
                .set_write_timeout(Some(timeout))
                .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        }
        let mut preserve = raw.clone();
        preserve.sort_unstable();
        if preserve[0] < 3 || preserve.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Box::new(StartError::BeforeSpawn(io::Error::other(
                "duplicate custodian descriptor",
            ))));
        }
        let mut command = Command::new(executable);
        command
            .args(raw.iter().map(|fd| fd.to_string()))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((_, nonce)) = &handoff {
            let encoded: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            command.env("BACKWRAP_RECOVERY_HANDOFF_NONCE", encoded);
        }
        if additional.is_some() {
            command.env("BACKWRAP_OWNER_SUPERVISOR", "1");
        }
        // SAFETY: the caller prevents concurrent fd changes and protects inheritance.
        unsafe {
            command.pre_exec(move || {
                // Mark inherited descriptors close-on-exec while preserving the
                // standard library exec-error pipe until exec actually occurs.
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for &fd in &raw {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|error| Box::new(StartError::BeforeSpawn(error)))?;
        drop((child_channel, lock, listener, directories, handoff));
        // Retain both the child and socket before the first fallible read.
        let process = Self {
            child,
            channel: Some(channel),
            gate_transfer: gate_pair.map(|(parent, _)| parent),
        };
        let mut ready = [0];
        let received = process
            .channel
            .as_ref()
            .expect("control retained")
            .read_exact(&mut ready)
            .and_then(|()| {
                if ready == *b"R" {
                    Ok(())
                } else {
                    Err(io::Error::other("invalid custodian readiness"))
                }
            });
        if let Err(error) = received {
            return Err(Box::new(StartError::AfterSpawn { error, process }));
        }
        Ok(process)
    }

    /// Retain the child and control channel across an unresolved outcome.
    pub fn into_parts(self) -> (Child, Option<UnixStream>) {
        (self.child, self.channel)
    }

    /// Transfer the sole launcher control endpoint to the monitor. Dropping it
    /// wakes the custodian; this is not evidence that fencing completed.
    pub fn take_control(&mut self) -> io::Result<UnixStream> {
        self.channel
            .take()
            .ok_or_else(|| io::Error::other("custodian control already taken"))
    }

    /// Abort a failed startup without dropping the retained child handle.
    /// This wakes the peer and is not evidence that fencing completed.
    pub fn shutdown_control(&self) -> io::Result<()> {
        self.channel
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian control unavailable"))?
            .shutdown(std::net::Shutdown::Both)
    }

    /// Release a cloned control endpoint without losing it on clone failure.
    pub fn clone_and_release_control(&mut self) -> io::Result<UnixStream> {
        let control = self
            .channel
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian control unavailable"))?
            .try_clone()?;
        self.channel.take();
        Ok(control)
    }

    /// Transfer the gate over the private owner-supervisor channel.
    /// The caller must drop every local writer regardless of this outcome.
    pub(crate) fn transfer_gate(&self, gate: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
        let transfer = self
            .gate_transfer
            .as_ref()
            .ok_or_else(|| io::Error::other("supervisor gate transfer unavailable"))?;
        crate::supervisor_transfer::send_descriptor(transfer, gate)?;
        let mut acknowledgement = [0];
        if receive_gate_ack(transfer, &mut acknowledgement)? != 1 || acknowledgement != *b"A" {
            return Err(io::Error::other(
                "supervisor gate transfer not acknowledged",
            ));
        }
        Ok(())
    }

    /// Ask the supervisor to consume its retained gate exactly once.
    /// A failed or missing acknowledgement leaves the release outcome unknown.
    pub(crate) fn request_gate_release(&self) -> io::Result<()> {
        let transfer = self
            .gate_transfer
            .as_ref()
            .ok_or_else(|| io::Error::other("supervisor gate transfer unavailable"))?;
        if transfer.send(b"G")? != 1 {
            return Err(io::Error::other("supervisor release request failed"));
        }
        let mut acknowledgement = [0];
        if receive_gate_ack(transfer, &mut acknowledgement)? != 1 || acknowledgement != *b"G" {
            return Err(io::Error::other("supervisor release outcome unknown"));
        }
        Ok(())
    }

    pub(crate) fn revoke_gate_request_channel(&self) -> io::Result<()> {
        self.gate_transfer
            .as_ref()
            .ok_or_else(|| io::Error::other("supervisor gate transfer unavailable"))?
            .shutdown(std::net::Shutdown::Both)
    }

    /// Monitor the exact child without transferring wait ownership. The caller
    /// must keep the child unreaped and prevent competing waiters while opening.
    ///
    /// # Safety
    /// Exclude auto-reaping and all external waiters until the pidfd is opened
    /// and the child has been independently recovered and reaped.
    pub unsafe fn identity(&self) -> io::Result<crate::pidfd_lifecycle::ChildIdentity> {
        // SAFETY: the caller provides exclusive wait ownership.
        unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&self.child) }
    }
}

fn receive_gate_ack(transfer: &UnixDatagram, acknowledgement: &mut [u8; 1]) -> io::Result<usize> {
    let length = unsafe {
        libc::recv(
            transfer.as_raw_fd(),
            acknowledgement.as_mut_ptr().cast(),
            acknowledgement.len(),
            libc::MSG_TRUNC,
        )
    };
    if length < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(length as usize)
    }
}

fn validate_distinct_identities(identities: &[&OwnedFd]) -> io::Result<()> {
    let mut targets = Vec::new();
    for identity in identities {
        let target = crate::supervisor_transfer::pidfd_target(identity)?;
        if targets.contains(&target) {
            return Err(io::Error::other(
                "duplicate owner-supervisor process identity",
            ));
        }
        targets.push(target);
    }
    Ok(())
}

fn require_nonblocking_status(listener: &UnixListener) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0 {
        return Err(io::Error::other("status listener must be nonblocking"));
    }
    Ok(())
}

/// Monitor retained identities and fence the manager on any observed failure.
/// After fencing, this function deliberately retains all handles indefinitely,
/// including on an error. This legacy entry point holds no journal; neither it
/// nor the lock-retaining child path proves that other writers have stopped.
///
/// # Safety
/// The caller must authenticate every descriptor, ensure the launcher is
/// distinct from every writer identity, protect the dedicated cgroup, prevent
/// process migration, and retain independent recovery if this
/// process dies. No journal mutation or payload operation is authorized.
pub unsafe fn monitor_and_hold(
    channel: UnixStream,
    group: Cgroup,
    identities: [OwnedFd; 5],
    timeout: Duration,
) -> ! {
    unsafe {
        monitor_and_hold_with_lock(
            channel,
            group,
            identities,
            None,
            None,
            Vec::new(),
            None,
            timeout,
            Vec::new(),
            false,
            None,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn monitor_and_hold_with_lock(
    channel: UnixStream,
    group: Cgroup,
    identities: [OwnedFd; 5],
    lock: Option<OwnedFd>,
    listener: Option<UnixListener>,
    directories: Vec<OwnedFd>,
    handoff: Option<(std::os::unix::net::UnixDatagram, [u8; 16])>,
    timeout: Duration,
    additional: Vec<OwnedFd>,
    fence_launcher: bool,
    gate_transfer: Option<UnixDatagram>,
) -> ! {
    let _observed = observe_with_gate(
        &channel,
        identities.each_ref(),
        &additional,
        timeout,
        gate_transfer.as_ref(),
    );
    // The launcher must not be able to write after any participant is lost.
    // Terminate it before waiting on other processes or cgroup I/O.
    let launcher_fence = if fence_launcher {
        crate::recovery_supervision::send_kill(&identities[2])
    } else {
        Ok(())
    };
    // SAFETY: the caller authenticates and protects the retained handles.
    let fenced = if fence_launcher {
        fence_all(&group, &identities, &additional, timeout)
    } else {
        unsafe { fence_known_writers(&group, &identities, timeout) }
    }
    .and(launcher_fence);
    let delivery = transfer_after_known_fence(
        &fenced,
        &handoff,
        &lock,
        &directories,
        group.as_fd(),
        &identities,
    );
    // F certifies fencing and, when requested, successful local handoff send.
    let status =
        if fenced.is_ok() && delivery != crate::custodian_recovery_status::HandoffStatus::Failed {
            b"F"
        } else {
            b"E"
        };
    let _ = unsafe {
        libc::send(
            channel.as_raw_fd(),
            status.as_ptr().cast(),
            1,
            libc::MSG_NOSIGNAL,
        )
    };
    if let Some(listener) = &listener {
        std::hint::black_box((&channel, &group, &identities, &lock, &directories, &handoff));
        crate::custodian_recovery_status::serve_retained(listener, fenced.is_ok(), delivery);
    }
    loop {
        std::thread::park();
        std::hint::black_box((
            &channel,
            &group,
            &identities,
            &lock,
            &listener,
            &directories,
            &handoff,
            &additional,
        ));
    }
}

fn transfer_after_known_fence(
    fenced: &io::Result<()>,
    handoff: &Option<(std::os::unix::net::UnixDatagram, [u8; 16])>,
    lock: &Option<OwnedFd>,
    directories: &[OwnedFd],
    group: std::os::fd::BorrowedFd<'_>,
    identities: &[OwnedFd; 5],
) -> crate::custodian_recovery_status::HandoffStatus {
    use crate::custodian_recovery_status::HandoffStatus;
    if let (Ok(()), Some((socket, nonce)), Some(lock)) = (fenced, handoff, lock) {
        if directories.len() == 3 {
            return match crate::recovery_handoff::send_fenced(
                socket,
                *nonce,
                [
                    directories[0].as_fd(),
                    directories[1].as_fd(),
                    directories[2].as_fd(),
                    lock.as_fd(),
                    group,
                    identities[0].as_fd(),
                    identities[1].as_fd(),
                    identities[2].as_fd(),
                    identities[3].as_fd(),
                    identities[4].as_fd(),
                ],
            ) {
                Ok(()) => HandoffStatus::Sent,
                Err(_) => HandoffStatus::Failed,
            };
        }
        return HandoffStatus::Failed;
    }
    HandoffStatus::NotAttempted
}

/// Fence known writer processes and the protected cgroup; unknown aliases and
/// writers remain an independent obligation and success grants no authority.
unsafe fn fence_known_writers(
    group: &Cgroup,
    identities: &[OwnedFd; 5],
    timeout: Duration,
) -> io::Result<()> {
    fence_known_writers_with(
        identities,
        timeout,
        Instant::now,
        crate::recovery_supervision::send_kill,
        |remaining| group.terminate_and_wait(remaining),
        crate::recovery_supervision::wait_exited,
    )
}

fn fence_all(
    group: &Cgroup,
    identities: &[OwnedFd; 5],
    additional: &[OwnedFd],
    timeout: Duration,
) -> io::Result<()> {
    if timeout.is_zero() {
        return Err(io::Error::other("zero owner-supervisor fence timeout"));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::other("owner-supervisor deadline overflow"))?;
    let mut failure = None;
    for id in std::iter::once(&identities[2])
        .chain(identities.iter())
        .chain(additional)
    {
        if let Err(error) = crate::recovery_supervision::send_kill(id) {
            failure.get_or_insert(error);
        }
    }
    if let Err(error) = group.terminate_and_wait(deadline.saturating_duration_since(Instant::now()))
    {
        failure.get_or_insert(error);
    }
    for id in identities.iter().chain(additional) {
        if let Err(error) = crate::recovery_supervision::wait_exited(
            id,
            deadline.saturating_duration_since(Instant::now()),
        ) {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

fn fence_known_writers_with(
    identities: &[OwnedFd; 5],
    timeout: Duration,
    mut now: impl FnMut() -> Instant,
    mut signal: impl FnMut(&OwnedFd) -> io::Result<()>,
    mut terminate: impl FnMut(Duration) -> io::Result<()>,
    mut wait: impl FnMut(&OwnedFd, Duration) -> io::Result<()>,
) -> io::Result<()> {
    if timeout.is_zero() {
        return Err(io::Error::other("zero writer fence timeout"));
    }
    let deadline = now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::other("writer fence deadline overflow"))?;
    let mut failure = None;
    for id in [
        &identities[0],
        &identities[1],
        &identities[3],
        &identities[4],
    ] {
        if let Err(error) = signal(id) {
            failure.get_or_insert(error);
        }
    }
    if let Err(error) = terminate(deadline.saturating_duration_since(now())) {
        failure.get_or_insert(error);
    }
    for id in [
        &identities[0],
        &identities[1],
        &identities[3],
        &identities[4],
    ] {
        if let Err(error) = wait(id, deadline.saturating_duration_since(now())) {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
fn observe(channel: &UnixStream, ids: [&OwnedFd; 5], timeout: Duration) -> io::Result<()> {
    observe_additional(channel, ids, &[], timeout)
}

#[cfg(test)]
fn observe_additional(
    channel: &UnixStream,
    ids: [&OwnedFd; 5],
    additional: &[OwnedFd],
    timeout: Duration,
) -> io::Result<()> {
    observe_with_gate(channel, ids, additional, timeout, None)
}

fn observe_with_gate(
    channel: &UnixStream,
    ids: [&OwnedFd; 5],
    additional: &[OwnedFd],
    timeout: Duration,
    gate_transfer: Option<&UnixDatagram>,
) -> io::Result<()> {
    observe_with_gate_hook(channel, ids, additional, timeout, gate_transfer, |_| Ok(()))
}

fn observe_with_gate_hook(
    channel: &UnixStream,
    ids: [&OwnedFd; 5],
    additional: &[OwnedFd],
    timeout: Duration,
    gate_transfer: Option<&UnixDatagram>,
    hook: impl FnMut(&'static str) -> io::Result<()>,
) -> io::Result<()> {
    observe_with_gate_hook_using(
        channel,
        ids,
        additional,
        timeout,
        gate_transfer,
        hook,
        validate_owner_pidfd,
    )
}

fn observe_with_gate_hook_using(
    channel: &UnixStream,
    ids: [&OwnedFd; 5],
    additional: &[OwnedFd],
    timeout: Duration,
    gate_transfer: Option<&UnixDatagram>,
    mut hook: impl FnMut(&'static str) -> io::Result<()>,
    validate: impl Fn(&OwnedFd) -> io::Result<()>,
) -> io::Result<()> {
    if timeout.is_zero() || timeout.as_millis() > i32::MAX as u128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid monitor timeout",
        ));
    }
    for id in ids.into_iter().chain(additional) {
        validate(id)?;
    }
    channel.set_write_timeout(Some(timeout))?;
    channel.peer_addr()?;
    let mut fds = vec![
        libc::pollfd {
            fd: ids[0].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ids[1].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ids[2].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ids[3].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ids[4].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    fds.extend(additional.iter().map(|id| libc::pollfd {
        fd: id.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }));
    if let Some(transfer) = gate_transfer {
        transfer.set_read_timeout(Some(timeout))?;
        transfer.set_write_timeout(Some(timeout))?;
        fds.push(libc::pollfd {
            fd: transfer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    poll(&mut fds, Duration::ZERO)?;
    if fds.iter().any(signalled) {
        return Err(io::Error::other("identity exited before custody"));
    }
    let sent = unsafe {
        libc::send(
            channel.as_raw_fd(),
            b"R".as_ptr().cast(),
            1,
            libc::MSG_NOSIGNAL,
        )
    };
    if sent != 1 {
        return Err(io::Error::other("custodian readiness failed"));
    }
    let mut gate = None;
    let mut transferred = false;
    loop {
        poll(&mut fds, timeout)?;
        let transfer_index = gate_transfer.map(|_| fds.len() - 1);
        if fds
            .iter()
            .enumerate()
            .any(|(index, fd)| Some(index) != transfer_index && signalled(fd))
        {
            return Ok(());
        }
        if let (Some(transfer), Some(index)) = (gate_transfer, transfer_index) {
            if signalled(&fds[index]) {
                if fds[index].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                    return Err(io::Error::other("supervisor gate channel closed"));
                }
                if !transferred {
                    hook("before-transfer")?;
                    let descriptor = crate::supervisor_transfer::receive_descriptor(transfer)?;
                    validate_gate_writer(&descriptor)?;
                    gate = Some(std::fs::File::from(descriptor));
                    transferred = true;
                    hook("before-transfer-ack")?;
                    if transfer.send(b"A")? != 1 {
                        return Err(io::Error::other("gate acknowledgement failed"));
                    }
                } else {
                    let mut request = [0];
                    let length = unsafe {
                        libc::recv(
                            transfer.as_raw_fd(),
                            request.as_mut_ptr().cast(),
                            request.len(),
                            libc::MSG_TRUNC,
                        )
                    };
                    if length != 1 || request != *b"G" {
                        return Err(io::Error::other("invalid supervisor release request"));
                    }
                    hook("before-final-poll")?;
                    poll(&mut fds, Duration::ZERO)?;
                    if fds
                        .iter()
                        .enumerate()
                        .any(|(i, fd)| i != index && signalled(fd))
                    {
                        return Err(io::Error::other(
                            "participant lost before supervisor release",
                        ));
                    }
                    use std::io::Write;
                    let mut writer = gate
                        .take()
                        .ok_or_else(|| io::Error::other("gate already resolved"))?;
                    hook("before-gate-write")?;
                    writer.write_all(b"G")?;
                    hook("before-release-ack")?;
                    if transfer.send(b"G")? != 1 {
                        return Err(io::Error::other("gate release acknowledgement failed"));
                    }
                }
            }
        }
        std::hint::black_box(&gate);
    }
}

fn validate_gate_writer(descriptor: &OwnedFd) -> io::Result<()> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(descriptor.as_raw_fd(), metadata.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { metadata.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFIFO
        || flags & (libc::O_ACCMODE | libc::O_NONBLOCK | libc::O_PATH) != libc::O_WRONLY
    {
        return Err(io::Error::other("invalid supervisor gate writer"));
    }
    Ok(())
}

fn signalled(fd: &libc::pollfd) -> bool {
    fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
}

fn poll(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let started = Instant::now();
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        let millis = if timeout.is_zero() {
            0
        } else {
            remaining.as_millis().clamp(1, i32::MAX as u128) as i32
        };
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        if result >= 0 {
            if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
                return Err(io::Error::other("invalid custodian descriptor"));
            }
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        if started.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "custodian poll interrupted",
            ));
        }
    }
}

/// Entry point for the internal executable.
///
/// # Safety
/// An authenticated, single-threaded launcher must supply seven to thirteen distinct
/// open descriptors and exclude all other threads, descriptor changes and waiters.
/// The launcher must authenticate distinct launcher and writer identities,
/// protect the exact identities and dedicated cgroup, and
/// retain independent recovery across startup failure and custodian death. If
/// supplied, the eighth descriptor is the authenticated shared journal lock, and
/// the ninth may be a protected nonblocking Unix status listener, followed
/// optionally by protected journal root, entries and staging descriptors and
/// a protected connected datagram endpoint with a prearranged nonce.
/// For a journal bundle the launcher must authenticate that the lock and all
/// three directories are correctly paired to the same journal and protect
/// every alias; this entry point checks descriptor types, not their pairing.
pub unsafe fn child_main() -> io::Result<()> {
    let mut values = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value >= 3)
                .ok_or_else(|| io::Error::other("invalid descriptor"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let owner_supervisor = std::env::var_os("BACKWRAP_OWNER_SUPERVISOR").is_some();
    if owner_supervisor && values.len() != 14 {
        return Err(io::Error::other(
            "owner supervisor requires fourteen descriptors",
        ));
    }
    if values.len() < 7
        || values
            .iter()
            .enumerate()
            .any(|(i, value)| values[..i].contains(value))
    {
        return Err(io::Error::other("expected distinct custodian descriptors"));
    }
    let gate_raw = if owner_supervisor {
        values.last().copied()
    } else {
        None
    };
    let gate_transfer = if owner_supervisor {
        Some(unsafe { UnixDatagram::from_raw_fd(values.pop().expect("count checked")) })
    } else {
        None
    };
    let additional: Vec<OwnedFd> = if owner_supervisor {
        values
            .split_off(11)
            .into_iter()
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
            .collect()
    } else {
        Vec::new()
    };
    // SAFETY: the internal launcher owns and explicitly transfers these descriptors.
    let (channel, group, manager, guardian, launcher, owner, watchdog) = unsafe {
        (
            UnixStream::from_raw_fd(values[0]),
            OwnedFd::from_raw_fd(values[1]),
            OwnedFd::from_raw_fd(values[2]),
            OwnedFd::from_raw_fd(values[3]),
            OwnedFd::from_raw_fd(values[4]),
            OwnedFd::from_raw_fd(values[5]),
            OwnedFd::from_raw_fd(values[6]),
        )
    };
    let locks: Vec<OwnedFd> = values[7..values.len().min(8)]
        .iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
        .collect();
    let has_handoff = values.len() == 13;
    let handoff_end = values.len() - usize::from(has_handoff);
    let has_directories = matches!(values.len(), 11..=13);
    let listener_end = if has_directories {
        handoff_end - 3
    } else {
        values.len()
    };
    let listeners: Vec<OwnedFd> = values[values.len().min(8)..listener_end]
        .iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
        .collect();
    let directories: Vec<OwnedFd> = if has_directories {
        values[listener_end..handoff_end]
            .iter()
            .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
            .collect()
    } else {
        Vec::new()
    };
    let handoff_socket = if has_handoff {
        Some(unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(values[handoff_end]) })
    } else {
        None
    };
    let mut setup_failed = listeners.len() > 1;
    let nonce = std::env::var("BACKWRAP_RECOVERY_HANDOFF_NONCE")
        .ok()
        .and_then(|value| {
            if value.len() != 32 || !value.is_ascii() {
                return None;
            }
            let mut nonce = [0; 16];
            for (index, byte) in nonce.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
            }
            Some(nonce)
        });
    if has_handoff && nonce.is_none() {
        setup_failed = true;
    }
    if let Some(socket) = &handoff_socket {
        let mut socket_type: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
            || length as usize != std::mem::size_of::<libc::c_int>()
            || socket_type != libc::SOCK_DGRAM
            || socket.peer_addr().is_err()
        {
            setup_failed = true;
        }
    }
    for fd in &values {
        if unsafe { libc::fcntl(*fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            setup_failed = true;
        }
    }
    if let Some(fd) = gate_raw {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            setup_failed = true;
        }
    }
    if let Some(transfer) = &gate_transfer {
        let mut socket_type: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                transfer.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
            || length as usize != std::mem::size_of::<libc::c_int>()
            || socket_type != libc::SOCK_DGRAM
            || transfer.peer_addr().is_err()
        {
            setup_failed = true;
        }
    }
    for lock in &locks {
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(lock.as_raw_fd(), metadata.as_mut_ptr()) } < 0 {
            setup_failed = true;
        } else {
            let metadata = unsafe { metadata.assume_init() };
            if metadata.st_mode & libc::S_IFMT != libc::S_IFREG {
                setup_failed = true;
            }
        }
    }
    for directory in &directories {
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(directory.as_raw_fd(), metadata.as_mut_ptr()) } < 0
            || unsafe { metadata.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFDIR
        {
            setup_failed = true;
        }
    }
    for listener in &listeners {
        let mut socket_type: libc::c_int = 0;
        let mut accept: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
            || length as usize != std::mem::size_of::<libc::c_int>()
            || socket_type != libc::SOCK_STREAM
        {
            setup_failed = true;
        }
        length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                (&mut accept as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
            || length as usize != std::mem::size_of::<libc::c_int>()
            || accept != 1
        {
            setup_failed = true;
        }
        let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 || flags & libc::O_NONBLOCK == 0 {
            setup_failed = true;
        }
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                listener.as_raw_fd(),
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut length,
            )
        } != 0
            || length < std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t
            || address.ss_family as libc::c_int != libc::AF_UNIX
        {
            setup_failed = true;
        }
    }
    // SAFETY: the launcher must supply a protected dedicated cgroup.
    let validated = group
        .try_clone()
        .and_then(|fd| unsafe { Cgroup::from_owned_fd(fd) });
    let validated = match validated {
        Ok(validated) => validated,
        Err(_) => {
            let identities = [manager, guardian, launcher, owner, watchdog];
            if owner_supervisor {
                for id in std::iter::once(&identities[2])
                    .chain(identities.iter())
                    .chain(&additional)
                {
                    let _ = crate::recovery_supervision::send_kill(id);
                }
            } else {
                let _ = fence_known_writers_with(
                    &identities,
                    Duration::from_secs(30),
                    Instant::now,
                    crate::recovery_supervision::send_kill,
                    |_| Err(io::Error::other("unvalidated custodian cgroup")),
                    crate::recovery_supervision::wait_exited,
                );
            }
            loop {
                std::thread::park();
                std::hint::black_box((
                    &channel,
                    &group,
                    &identities,
                    &locks,
                    &listeners,
                    &directories,
                    &handoff_socket,
                    &additional,
                ));
            }
        }
    };
    let identities = [manager, guardian, launcher, owner, watchdog];
    if setup_failed {
        if owner_supervisor {
            let _ = fence_all(
                &validated,
                &identities,
                &additional,
                Duration::from_secs(30),
            );
        } else {
            let _ =
                unsafe { fence_known_writers(&validated, &identities, Duration::from_secs(30)) };
        }
        loop {
            std::thread::park();
            std::hint::black_box((
                &channel,
                &group,
                &validated,
                &identities,
                &locks,
                &listeners,
                &directories,
                &handoff_socket,
                &additional,
            ));
        }
    }
    drop(group);
    let lock = locks.into_iter().next();
    let listener = listeners.into_iter().next().map(UnixListener::from);
    // SAFETY: the launcher is responsible for the complete custody contract.
    unsafe {
        monitor_and_hold_with_lock(
            channel,
            validated,
            identities,
            lock,
            listener,
            directories,
            handoff_socket.zip(nonce),
            Duration::from_secs(30),
            additional,
            owner_supervisor,
            gate_transfer,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pidfd_lifecycle::ChildIdentity;
    use std::process::{Child, Command};

    #[test]
    fn handoff_reports_delivery_and_missing_or_disconnected_receivers() -> io::Result<()> {
        use crate::custodian_recovery_status::HandoffStatus;
        use std::os::unix::net::UnixDatagram;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root_fd, entries, staging, lock] = bundle.as_fds();
        let directories = [
            root_fd.try_clone_to_owned()?,
            entries.try_clone_to_owned()?,
            staging.try_clone_to_owned()?,
        ];
        let lock = Some(lock.try_clone_to_owned()?);
        let group = std::fs::File::open("/dev/null")?;
        let identities: [OwnedFd; 5] = std::array::from_fn(|_| group.try_clone().unwrap().into());
        let (sender, receiver) = UnixDatagram::pair()?;
        let handoff = Some((sender, [9; 16]));
        assert_eq!(
            transfer_after_known_fence(
                &Ok(()),
                &handoff,
                &lock,
                &directories[..2],
                group.as_fd(),
                &identities
            ),
            HandoffStatus::Failed
        );
        assert_eq!(
            transfer_after_known_fence(
                &Ok(()),
                &handoff,
                &lock,
                &directories,
                group.as_fd(),
                &identities
            ),
            HandoffStatus::Sent
        );
        receiver.shutdown(std::net::Shutdown::Both)?;
        drop(receiver);
        assert_eq!(
            transfer_after_known_fence(
                &Ok(()),
                &handoff,
                &lock,
                &directories,
                group.as_fd(),
                &identities
            ),
            HandoffStatus::Failed
        );
        Ok(())
    }

    #[test]
    fn failed_fence_sends_no_bundle_and_retains_originals() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root_fd, entries, staging, lock] = bundle.as_fds();
        let directories = [
            root_fd.try_clone_to_owned()?,
            entries.try_clone_to_owned()?,
            staging.try_clone_to_owned()?,
        ];
        let lock = Some(lock.try_clone_to_owned()?);
        let (sender, receiver) = UnixDatagram::pair()?;
        let handoff = Some((sender, [2; 16]));
        let group = std::fs::File::open("/dev/null")?;
        let identities: [OwnedFd; 5] = std::array::from_fn(|_| group.try_clone().unwrap().into());
        let delivery = transfer_after_known_fence(
            &Err(io::Error::other("injected fence failure")),
            &handoff,
            &lock,
            &directories,
            group.as_fd(),
            &identities,
        );
        assert_eq!(
            delivery,
            crate::custodian_recovery_status::HandoffStatus::NotAttempted
        );
        let failure = unsafe {
            crate::recovery_handoff::receive(&receiver, [2; 16], Duration::from_millis(20))
        }
        .unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        drop(bundle);
        drop(journal);
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&root) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(lock);
        wait_for_journal_unlock(&root)?;
        Ok(())
    }

    #[test]
    fn real_process_fence_failure_never_transfers_journal() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root_fd, entries, staging, lock] = bundle.as_fds();
        let directories = [
            root_fd.try_clone_to_owned()?,
            entries.try_clone_to_owned()?,
            staging.try_clone_to_owned()?,
        ];
        let lock = Some(lock.try_clone_to_owned()?);
        let (sender, receiver) = UnixDatagram::pair()?;
        let handoff = Some((sender, [4; 16]));
        let (mut manager, manager_fd) = child();
        let (mut guardian, guardian_fd) = child();
        let (mut launcher, launcher_fd) = child();
        let (mut owner, owner_fd) = child();
        let (mut watchdog, watchdog_fd) = child();
        let identities = [manager_fd, guardian_fd, launcher_fd, owner_fd, watchdog_fd];
        let result = fence_known_writers_with(
            &identities,
            Duration::from_secs(3),
            Instant::now,
            crate::recovery_supervision::send_kill,
            |_| Err(io::Error::other("injected cgroup fence failure")),
            crate::recovery_supervision::wait_exited,
        );
        assert!(result.is_err());
        let group = std::fs::File::open("/dev/null")?;
        let delivery = transfer_after_known_fence(
            &result,
            &handoff,
            &lock,
            &directories,
            group.as_fd(),
            &identities,
        );
        assert_eq!(
            delivery,
            crate::custodian_recovery_status::HandoffStatus::NotAttempted
        );
        let failure = unsafe {
            crate::recovery_handoff::receive(&receiver, [4; 16], Duration::from_millis(20))
        }
        .unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        assert!(launcher.0.try_wait()?.is_none());
        for process in [&mut manager, &mut guardian, &mut owner, &mut watchdog] {
            assert!(!wait_child(&mut process.0)?.success());
        }
        drop(bundle);
        drop(journal);
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&root) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(lock);
        wait_for_journal_unlock(&root)?;
        Ok(())
    }

    fn wait_for_journal_unlock(root: &Path) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match unsafe { crate::transaction_record::ProtectedJournal::open(root) } {
                Ok(_) => return Ok(()),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn status_listener_check_never_changes_shared_flags() {
        let directory = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(directory.path().join("status.sock")).unwrap();
        let alias = listener.try_clone().unwrap();
        let flags = || unsafe { libc::fcntl(alias.as_raw_fd(), libc::F_GETFL) };
        let before = flags();
        assert!(require_nonblocking_status(&listener).is_err());
        assert_eq!(flags(), before);
        listener.set_nonblocking(true).unwrap();
        let before = flags();
        assert!(require_nonblocking_status(&listener).is_ok());
        assert_eq!(flags(), before);
    }

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    match self.0.try_wait() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            }
        }
    }

    fn wait_child(child: &mut Child) -> io::Result<std::process::ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child did not exit",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn child() -> (Process, OwnedFd) {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        unsafe {
            command.pre_exec(|| {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = Process(command.spawn().unwrap());
        let identity = unsafe { ChildIdentity::open(&process.0) }.unwrap();
        let descriptor = identity.as_fd().try_clone_to_owned().unwrap();
        (process, descriptor)
    }

    fn own_identity() -> OwnedFd {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) as i32 };
        assert!(fd >= 0);
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn waitable_identity() -> OwnedFd {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(fd >= 0);
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn signal_waitable(fd: &OwnedFd) {
        let value = 1u64;
        assert_eq!(
            unsafe { libc::write(fd.as_raw_fd(), (&value as *const u64).cast(), 8) },
            8
        );
    }

    fn child_object_identities(child: &Child) -> io::Result<Vec<(u64, u64, u32)>> {
        use std::os::unix::fs::MetadataExt;
        std::fs::read_dir(format!("/proc/{}/fd", child.id()))?
            .map(|entry| {
                let metadata = std::fs::metadata(entry?.path())?;
                Ok((
                    metadata.dev(),
                    metadata.ino(),
                    metadata.mode() & libc::S_IFMT,
                ))
            })
            .collect()
    }

    fn assert_child_retains_objects(child: &Child, expected: &[&Path]) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let identities = child_object_identities(child)?;
        for path in expected {
            let metadata = std::fs::metadata(path)?;
            assert!(identities.contains(&(
                metadata.dev(),
                metadata.ino(),
                metadata.mode() & libc::S_IFMT
            )));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable cgroup, Btrfs and the real custodian executable"]
    fn execed_custodian_failed_cgroup_fence_never_transfers_journal() -> io::Result<()> {
        use std::io::Read;
        use std::os::unix::net::{UnixDatagram, UnixListener};
        let group_dir = tempfile::Builder::new()
            .prefix("custodian-fence-error-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                    .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
            )?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let parent = tempfile::Builder::new()
            .prefix("custodian-fence-journal-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        let listener = UnixListener::bind(parent.path().join("status"))?;
        listener.set_nonblocking(true)?;
        let (handoff, receiver) = UnixDatagram::pair()?;
        let (mut manager, manager_fd) = child();
        let (mut guardian, guardian_fd) = child();
        let (mut launcher, launcher_fd) = child();
        let (mut owner, owner_fd) = child();
        let (mut watchdog, watchdog_fd) = child();
        let identities = MonitoredIdentities {
            manager: &manager_fd,
            guardian: &guardian_fd,
            launcher: &launcher_fd,
            owner: &owner_fd,
            watchdog: &watchdog_fd,
        };
        let custodian = unsafe {
            CustodianProcess::spawn_with_recovery_handoff(
                Path::new("/backwrap-recovery-custodian"),
                &group,
                &identities,
                &journal,
                &listener,
                &handoff,
                [11; 16],
                Duration::from_secs(8),
            )
        }
        .map_err(|failure| match *failure {
            StartError::BeforeSpawn(error) => error,
            StartError::AfterSpawn { error, process } => {
                let (child, control) = process.into_parts();
                let _guard = Process(child);
                drop(control);
                error
            }
        })?;
        let (child, mut control) = custodian.into_parts();
        let mut custodian = Process(child);
        let mut control = control
            .take()
            .ok_or_else(|| io::Error::other("missing control"))?;
        control.set_read_timeout(Some(Duration::from_secs(10)))?;
        std::fs::remove_dir(group_dir.path())?;
        guardian.0.kill()?;
        wait_child(&mut guardian.0)?;
        let mut status = [0];
        control.read_exact(&mut status)?;
        assert_eq!(status, *b"E");
        let failure = unsafe {
            crate::recovery_handoff::receive(&receiver, [11; 16], Duration::from_millis(250))
        }
        .unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        assert!(failure.descriptors.is_empty());
        for process in [&mut manager, &mut owner, &mut watchdog] {
            assert!(!wait_child(&mut process.0)?.success());
        }
        assert!(launcher.0.try_wait()?.is_none());
        assert!(custodian.0.try_wait()?.is_none());
        assert_child_retains_objects(
            &custodian.0,
            &[
                &root,
                &root.join("entries"),
                &root.join("staging"),
                &root.join("lock"),
            ],
        )?;
        drop(journal);
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&root) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        custodian.0.kill()?;
        wait_child(&mut custodian.0)?;
        wait_for_journal_unlock(&root)?;
        eprintln!("EXECED_CUSTODIAN_FAILED_FENCE_RETAINS_JOURNAL=passed");
        Ok(())
    }

    #[test]
    fn writer_fence_attempts_every_identity_after_errors_with_one_deadline() {
        use std::cell::{Cell, RefCell};
        let identities: [OwnedFd; 5] =
            std::array::from_fn(|_| std::fs::File::open("/dev/null").unwrap().into());
        let start = Instant::now();
        let clock = Cell::new(start);
        let signalled = RefCell::new(Vec::new());
        let waited = RefCell::new(Vec::new());
        let group_budget = Cell::new(Duration::ZERO);
        let result = fence_known_writers_with(
            &identities,
            Duration::from_secs(10),
            || clock.get(),
            |fd| {
                signalled.borrow_mut().push(fd.as_raw_fd());
                clock.set(clock.get() + Duration::from_secs(1));
                if fd.as_raw_fd() == identities[1].as_raw_fd() {
                    Err(io::Error::other("guardian signal failed"))
                } else {
                    Ok(())
                }
            },
            |remaining| {
                group_budget.set(remaining);
                clock.set(clock.get() + Duration::from_secs(2));
                Err(io::Error::other("group failed"))
            },
            |fd, remaining| {
                waited.borrow_mut().push((fd.as_raw_fd(), remaining));
                clock.set(clock.get() + Duration::from_secs(1));
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().to_string(), "guardian signal failed");
        let expected = [0, 1, 3, 4].map(|index| identities[index].as_raw_fd());
        assert_eq!(&*signalled.borrow(), &expected);
        assert_eq!(group_budget.get(), Duration::from_secs(6));
        assert_eq!(
            *waited.borrow(),
            expected
                .into_iter()
                .zip([4, 3, 2, 1].map(Duration::from_secs))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn each_identity_exit_triggers_fencing_observation() {
        for exited in 0..5 {
            let (mut manager, manager_fd) = child();
            let (mut guardian, guardian_fd) = child();
            let (mut launcher, launcher_fd) = child();
            let (mut owner, owner_fd) = child();
            let (mut watchdog, watchdog_fd) = child();
            let (reader, mut writer) = UnixStream::pair().unwrap();
            use std::io::Read;
            writer
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let monitor = std::thread::spawn(move || {
                observe(
                    &reader,
                    [
                        &manager_fd,
                        &guardian_fd,
                        &launcher_fd,
                        &owner_fd,
                        &watchdog_fd,
                    ],
                    Duration::from_secs(1),
                )
            });
            let mut ready = [0];
            assert_eq!(writer.read(&mut ready).unwrap(), 1);
            assert_eq!(ready, *b"R");
            let victim = match exited {
                0 => &mut manager,
                1 => &mut guardian,
                2 => &mut launcher,
                3 => &mut owner,
                _ => &mut watchdog,
            };
            victim.0.kill().unwrap();
            wait_child(&mut victim.0).unwrap();
            monitor.join().unwrap().unwrap();
        }
    }

    #[test]
    fn supervisor_consumes_transferred_gate_and_rejects_repeated_release() {
        use std::io::Read;
        let [manager, guardian, launcher, owner, watchdog] =
            std::array::from_fn(|_| own_identity());
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        transfer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe_with_gate(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"R");
        let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
        assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"A");
        drop(writer);
        transfer.send(b"G").unwrap();
        assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"G");
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"G");
        transfer.send(b"G").unwrap();
        assert!(monitor.join().unwrap().is_err());
    }

    #[test]
    fn supervisor_revokes_transferred_gate_when_launcher_channel_closes() {
        use std::io::Read;
        let [manager, guardian, launcher, owner, watchdog] =
            std::array::from_fn(|_| own_identity());
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        transfer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe_with_gate(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
        assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"A");
        drop(writer);
        drop(peer);
        monitor.join().unwrap().unwrap();
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn supervisor_rejects_non_gate_descriptor_before_acknowledgement() {
        use std::io::Read;
        let [manager, guardian, launcher, owner, watchdog] =
            std::array::from_fn(|_| own_identity());
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        let monitor = std::thread::spawn(move || {
            observe_with_gate(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        let bad = std::fs::File::open("/dev/null").unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, bad.as_fd()).unwrap();
        assert!(monitor.join().unwrap().is_err());
        transfer.set_nonblocking(true).unwrap();
        assert_eq!(
            transfer.recv(&mut byte).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn failed_gate_transfer_or_lost_release_ack_retains_unknown_outcome() {
        use std::io::Read;
        for lose_release_ack in [false, true] {
            let [manager, guardian, launcher, owner, watchdog] =
                std::array::from_fn(|_| own_identity());
            let (control, mut peer) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
            transfer
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let monitor = std::thread::spawn(move || {
                observe_with_gate_hook(
                    &control,
                    [&manager, &guardian, &launcher, &owner, &watchdog],
                    &[],
                    Duration::from_secs(1),
                    Some(&supervisor_transfer),
                    |point| {
                        let failure = if lose_release_ack {
                            "before-release-ack"
                        } else {
                            "before-transfer-ack"
                        };
                        if point == failure {
                            Err(io::Error::other("injected lost acknowledgement"))
                        } else {
                            Ok(())
                        }
                    },
                )
            });
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
            crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
            if lose_release_ack {
                assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
                drop(writer);
                transfer.send(b"G").unwrap();
                assert_eq!(reader.read(&mut byte).unwrap(), 1);
                assert_eq!(byte, *b"G");
            } else {
                drop(writer);
            }
            assert!(monitor.join().unwrap().is_err());
            assert_eq!(reader.read(&mut byte).unwrap(), 0);
        }
    }

    #[test]
    fn dead_participant_before_release_revokes_the_transferred_gate() {
        use std::io::Read;
        let manager = waitable_identity();
        let signal = manager.try_clone().unwrap();
        let [guardian, launcher, owner, watchdog] = std::array::from_fn(|_| own_identity());
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        transfer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe_with_gate_hook_using(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
                |_| Ok(()),
                |_| Ok(()),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
        assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
        drop(writer);
        signal_waitable(&signal);
        let _ = transfer.send(b"G");
        let _ = monitor.join().unwrap();
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn oversized_release_request_does_not_open_gate() {
        use std::io::Read;
        let [manager, guardian, launcher, owner, watchdog] =
            std::array::from_fn(|_| own_identity());
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        transfer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe_with_gate(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
        assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
        drop(writer);
        transfer.send(b"Garbage").unwrap();
        assert!(monitor.join().unwrap().is_err());
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn gate_protocol_failure_boundaries_revoke_or_leave_release_unknown() {
        use std::io::Read;
        for stage in [
            "before-transfer",
            "before-transfer-ack",
            "before-final-poll",
            "before-gate-write",
            "before-release-ack",
        ] {
            let [manager, guardian, launcher, owner, watchdog] =
                std::array::from_fn(|_| own_identity());
            let (control, mut peer) = UnixStream::pair().unwrap();
            let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
            transfer
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let monitor = std::thread::spawn(move || {
                observe_with_gate_hook(
                    &control,
                    [&manager, &guardian, &launcher, &owner, &watchdog],
                    &[],
                    Duration::from_secs(1),
                    Some(&supervisor_transfer),
                    |point| {
                        if point == stage {
                            Err(io::Error::other("injected boundary failure"))
                        } else {
                            Ok(())
                        }
                    },
                )
            });
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
            crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
            drop(writer);
            if !matches!(stage, "before-transfer" | "before-transfer-ack") {
                assert_eq!(transfer.recv(&mut byte).unwrap(), 1);
                assert_eq!(byte, *b"A");
                transfer.send(b"G").unwrap();
            }
            assert!(monitor.join().unwrap().is_err());
            if stage == "before-release-ack" {
                reader.read_exact(&mut byte).unwrap();
                assert_eq!(byte, *b"G");
            }
            assert_eq!(reader.read(&mut byte).unwrap(), 0);
        }
    }

    #[test]
    fn launcher_exit_after_final_poll_demonstrates_release_race() {
        use std::io::Read;
        let [manager, guardian, owner, watchdog] = std::array::from_fn(|_| own_identity());
        let launcher = waitable_identity();
        let signal = launcher.try_clone().unwrap();
        let (control, mut peer) = UnixStream::pair().unwrap();
        let (transfer, supervisor_transfer) = UnixDatagram::pair().unwrap();
        transfer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (at_write, wait_for_write) = std::sync::mpsc::sync_channel(0);
        let (resume, wait_for_resume) = std::sync::mpsc::sync_channel(0);
        let monitor = std::thread::spawn(move || {
            observe_with_gate_hook_using(
                &control,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[],
                Duration::from_secs(1),
                Some(&supervisor_transfer),
                |stage| {
                    if stage == "before-gate-write" {
                        at_write.send(()).map_err(io::Error::other)?;
                        wait_for_resume.recv().map_err(io::Error::other)?;
                    }
                    Ok(())
                },
                |_| Ok(()),
            )
        });
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        let (mut reader, writer) = crate::supervisor::create_gate().unwrap();
        crate::supervisor_transfer::send_descriptor(&transfer, writer.as_fd()).unwrap();
        transfer.recv(&mut byte).unwrap();
        drop(writer);
        transfer.send(b"G").unwrap();
        wait_for_write.recv_timeout(Duration::from_secs(3)).unwrap();
        signal_waitable(&signal);
        resume.send(()).unwrap();
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"G");
        assert!(monitor.join().unwrap().is_ok());
    }

    #[test]
    fn gate_acknowledgement_rejects_trailing_bytes() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender.send(b"Garbage").unwrap();
        let mut byte = [0];
        assert_eq!(receive_gate_ack(&receiver, &mut byte).unwrap(), 7);
        assert_eq!(byte, *b"G");
    }

    #[test]
    fn dead_or_invalid_identity_never_reports_ready() {
        let (mut process, fd) = child();
        process.0.kill().unwrap();
        wait_child(&mut process.0).unwrap();
        let (_other, other_fd) = child();
        let (_third, third_fd) = child();
        let (_fourth, fourth_fd) = child();
        let (_fifth, fifth_fd) = child();
        let (reader, mut writer) = UnixStream::pair().unwrap();
        use std::io::Read;
        writer.set_nonblocking(true).unwrap();
        assert!(
            observe(
                &reader,
                [&fd, &other_fd, &third_fd, &fourth_fd, &fifth_fd],
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert_eq!(
            writer.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let invalid = std::fs::File::open("/dev/null").unwrap();
        let invalid: OwnedFd = invalid.into();
        assert!(
            observe(
                &reader,
                [&invalid, &other_fd, &third_fd, &fourth_fd, &fifth_fd],
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert_eq!(
            writer.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn every_dead_or_invalid_identity_is_rejected_before_readiness() {
        use std::io::Read;
        for invalid_slot in 0..5 {
            let identities = (0..5).map(|_| child()).collect::<Vec<_>>();
            let invalid: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
            let mut fds = identities.iter().map(|(_, fd)| fd).collect::<Vec<_>>();
            fds[invalid_slot] = &invalid;
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.set_nonblocking(true).unwrap();
            assert!(
                observe(
                    &reader,
                    [fds[0], fds[1], fds[2], fds[3], fds[4]],
                    Duration::from_secs(1)
                )
                .is_err()
            );
            assert_eq!(
                writer.read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        for dead_slot in 0..5 {
            let mut identities = (0..5).map(|_| child()).collect::<Vec<_>>();
            identities[dead_slot].0.0.kill().unwrap();
            wait_child(&mut identities[dead_slot].0.0).unwrap();
            let fds = identities.iter().map(|(_, fd)| fd).collect::<Vec<_>>();
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.set_nonblocking(true).unwrap();
            assert!(
                observe(
                    &reader,
                    [fds[0], fds[1], fds[2], fds[3], fds[4]],
                    Duration::from_secs(1)
                )
                .is_err()
            );
            assert_eq!(
                writer.read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn disconnected_control_triggers_observation_with_all_identities_alive() {
        use std::io::Read;
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe(
                &reader,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                Duration::from_secs(1),
            )
        });
        let mut ready = [0];
        assert_eq!(writer.read(&mut ready).unwrap(), 1);
        assert_eq!(ready, *b"R");
        drop(writer);
        monitor.join().unwrap().unwrap();
    }

    #[test]
    fn closed_control_before_readiness_is_an_error() {
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (reader, writer) = UnixStream::pair().unwrap();
        // Shutdown affects every duplicate of this endpoint, including handles
        // temporarily inherited by unrelated concurrent fork/exec children.
        writer.shutdown(std::net::Shutdown::Both).unwrap();
        drop(writer);
        assert!(
            observe(
                &reader,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn inherited_control_peer_delays_disconnect_observation() {
        use std::io::Read;
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (reader, writer) = UnixStream::pair().unwrap();
        let mut inherited = writer.try_clone().unwrap();
        drop(writer);
        inherited
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let monitor = std::thread::spawn(move || {
            observe(
                &reader,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                Duration::from_secs(1),
            )
        });
        let mut ready = [0];
        inherited.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        inherited.shutdown(std::net::Shutdown::Both).unwrap();
        drop(inherited);
        monitor.join().unwrap().unwrap();
    }

    #[test]
    fn shutdown_disconnects_even_when_peer_handle_is_inherited() {
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (reader, writer) = UnixStream::pair().unwrap();
        let _inherited = writer.try_clone().unwrap();
        writer.shutdown(std::net::Shutdown::Both).unwrap();
        drop(writer);
        assert!(
            observe(
                &reader,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn exec_error_pipe_is_preserved_when_unrelated_descriptors_are_marked_cloexec() {
        use std::os::unix::process::CommandExt;
        let error = unsafe {
            Command::new("/definitely-missing-backwrap-custodian")
                .pre_exec(|| {
                    if libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
                .spawn()
        }
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn additional_owner_identity_is_monitored_after_readiness() -> io::Result<()> {
        use std::io::Read;
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (mut recovery_owner, recovery_owner_fd) = child();
        let (_custodian, custodian_fd) = child();
        let (mut channel, monitor_channel) = UnixStream::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(3)))?;
        let monitor = std::thread::spawn(move || {
            observe_additional(
                &monitor_channel,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[recovery_owner_fd, custodian_fd],
                Duration::from_millis(100),
            )
        });
        let mut ready = [0];
        channel.read_exact(&mut ready)?;
        assert_eq!(ready, *b"R");
        std::thread::sleep(Duration::from_millis(250));
        recovery_owner.0.kill()?;
        monitor
            .join()
            .map_err(|_| io::Error::other("monitor panicked"))??;
        Ok(())
    }

    #[test]
    fn invalid_additional_identity_rejects_readiness() -> io::Result<()> {
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let invalid: OwnedFd = std::fs::File::open("/dev/null")?.into();
        let (channel, _) = UnixStream::pair()?;
        assert!(
            observe_additional(
                &channel,
                [&manager, &guardian, &launcher, &owner, &watchdog],
                &[invalid],
                Duration::from_secs(1),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn duplicate_process_identity_is_rejected_even_with_different_fd() -> io::Result<()> {
        let (_first, first) = child();
        let (_second, second) = child();
        let duplicate = first.try_clone()?;
        assert!(validate_distinct_identities(&[&first, &second]).is_ok());
        assert!(validate_distinct_identities(&[&first, &duplicate]).is_err());
        Ok(())
    }

    #[test]
    fn supervisor_exec_failure_has_no_started_child_and_retains_journal() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        let group = unsafe { Cgroup::open(Path::new("/sys/fs/cgroup")) }?;
        let (_manager, manager) = child();
        let (_guardian, guardian) = child();
        let (_launcher, launcher) = child();
        let (_owner, owner) = child();
        let (_watchdog, watchdog) = child();
        let (_recovery, recovery) = child();
        let (_custodian, custodian) = child();
        let identities = MonitoredIdentities {
            manager: &manager,
            guardian: &guardian,
            launcher: &launcher,
            owner: &owner,
            watchdog: &watchdog,
        };
        let error = unsafe {
            CustodianProcess::spawn_owner_supervisor(
                Path::new("/missing-backwrap-owner-supervisor"),
                &group,
                &identities,
                &[&recovery, &custodian],
                &journal,
                Duration::from_secs(1),
            )
        }
        .err()
        .ok_or_else(|| io::Error::other("unexpected spawn success"))?;
        assert!(
            matches!(*error, StartError::BeforeSpawn(ref e) if e.kind() == io::ErrorKind::NotFound)
        );
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&root) }
                .err()
                .ok_or_else(|| io::Error::other("journal lock lost"))?
                .kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires dedicated disposable cgroup and custodian executable"]
    fn execed_custodian_fences_process_after_observed_guardian_exit() -> io::Result<()> {
        use std::io::Read;
        use std::os::unix::process::ExitStatusExt;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
        let group_dir = tempfile::Builder::new()
            .prefix("custodian-")
            .tempdir_in(parent)?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let (mut manager, manager_fd) = child();
        let (mut guardian, guardian_fd) = child();
        let (mut launcher, launcher_fd) = child();
        let (mut owner, owner_fd) = child();
        let (mut watchdog, watchdog_fd) = child();
        let identities = MonitoredIdentities {
            manager: &manager_fd,
            guardian: &guardian_fd,
            launcher: &launcher_fd,
            owner: &owner_fd,
            watchdog: &watchdog_fd,
        };
        let journal_root = tempfile::Builder::new()
            .prefix("custodian-journal-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        std::fs::create_dir(journal_root.path().join("entries"))?;
        std::fs::create_dir(journal_root.path().join("staging"))?;
        std::fs::write(journal_root.path().join("lock"), b"")?;
        let journal =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }?;
        let lock = journal.duplicate_lock_for_guardian()?;
        assert!(
            unsafe {
                CustodianProcess::spawn_inner(
                    Path::new("/backwrap-recovery-custodian"),
                    &group,
                    &identities,
                    Some(lock),
                    None,
                    None,
                    None,
                    Duration::ZERO,
                    None,
                )
            }
            .is_err()
        );
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_err()
        );
        let failed_lock = journal.duplicate_lock_for_guardian()?;
        let invalid_identity: OwnedFd = std::fs::File::open("/dev/null")?.into();
        let (mut failed_manager, failed_manager_fd) = child();
        let (mut failed_member, _) = child();
        let (mut failed_owner, failed_owner_fd) = child();
        let (mut failed_watchdog, failed_watchdog_fd) = child();
        let failed_group_dir = tempfile::Builder::new()
            .prefix("custodian-failed-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                    .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
            )?;
        let failed_group = unsafe { Cgroup::open(failed_group_dir.path()) }?;
        std::fs::write(
            failed_group_dir.path().join("cgroup.procs"),
            failed_member.0.id().to_string(),
        )?;
        let bad_identities = MonitoredIdentities {
            manager: &failed_manager_fd,
            guardian: &invalid_identity,
            launcher: &launcher_fd,
            owner: &failed_owner_fd,
            watchdog: &failed_watchdog_fd,
        };
        let failed = unsafe {
            CustodianProcess::spawn_inner(
                Path::new("/backwrap-recovery-custodian"),
                &failed_group,
                &bad_identities,
                Some(failed_lock),
                None,
                None,
                None,
                Duration::from_millis(100),
                None,
            )
        };
        let failed = match failed {
            Err(error) => match *error {
                StartError::AfterSpawn { process, .. } => process,
                StartError::BeforeSpawn(error) => return Err(error),
            },
            Ok(_) => return Err(io::Error::other("invalid identities unexpectedly ready")),
        };
        let (failed_child, _failed_channel) = failed.into_parts();
        let mut failed = Process(failed_child);
        assert!(failed.0.try_wait()?.is_none());
        for process in [
            &mut failed_manager,
            &mut failed_owner,
            &mut failed_watchdog,
            &mut failed_member,
        ] {
            assert_eq!(wait_child(&mut process.0)?.signal(), Some(libc::SIGKILL));
        }
        assert!(launcher.0.try_wait()?.is_none());
        drop(journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_err()
        );
        failed.0.kill()?;
        wait_child(&mut failed.0)?;
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_ok()
        );
        eprintln!("CUSTODIAN_FAILED_START_JOURNAL_RETAINED=passed");
        let invalid_journal =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }?;
        let retained = invalid_journal.duplicate_for_custodian()?;
        let [root, entries, _, lock] = retained.as_fds();
        let wrong_directory: OwnedFd = std::fs::File::open("/dev/null")?.into();
        let directories = [
            root.try_clone_to_owned()?,
            entries.try_clone_to_owned()?,
            wrong_directory,
        ];
        let invalid_lock = lock.try_clone_to_owned()?;
        let (mut invalid_manager, invalid_manager_fd) = child();
        let (mut invalid_guardian, invalid_guardian_fd) = child();
        let (mut invalid_owner, invalid_owner_fd) = child();
        let (mut invalid_watchdog, invalid_watchdog_fd) = child();
        let invalid_ids = MonitoredIdentities {
            manager: &invalid_manager_fd,
            guardian: &invalid_guardian_fd,
            launcher: &launcher_fd,
            owner: &invalid_owner_fd,
            watchdog: &invalid_watchdog_fd,
        };
        let failed = unsafe {
            CustodianProcess::spawn_inner(
                Path::new("/backwrap-recovery-custodian"),
                &failed_group,
                &invalid_ids,
                Some(invalid_lock),
                None,
                Some(directories),
                None,
                Duration::from_millis(100),
                None,
            )
        };
        let failed = match failed {
            Err(error) => match *error {
                StartError::AfterSpawn { process, .. } => process,
                StartError::BeforeSpawn(error) => return Err(error),
            },
            Ok(_) => return Err(io::Error::other("invalid journal directory accepted")),
        };
        let (failed_child, _failed_channel) = failed.into_parts();
        let mut failed = Process(failed_child);
        assert_child_retains_objects(
            &failed.0,
            &[
                journal_root.path(),
                &journal_root.path().join("entries"),
                &journal_root.path().join("lock"),
            ],
        )?;
        for process in [
            &mut invalid_manager,
            &mut invalid_guardian,
            &mut invalid_owner,
            &mut invalid_watchdog,
        ] {
            assert_eq!(wait_child(&mut process.0)?.signal(), Some(libc::SIGKILL));
        }
        drop(retained);
        drop(invalid_journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_err()
        );
        assert!(failed.0.try_wait()?.is_none());
        failed.0.kill()?;
        wait_child(&mut failed.0)?;
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_ok()
        );
        eprintln!("CUSTODIAN_INVALID_DIRECTORY_RETAINED=passed");
        std::fs::write(
            group_dir.path().join("cgroup.procs"),
            manager.0.id().to_string(),
        )?;
        match unsafe {
            CustodianProcess::spawn(
                Path::new("/bin/busybox"),
                &group,
                &identities,
                Duration::from_secs(3),
            )
        } {
            Err(error) => match *error {
                StartError::AfterSpawn { process, .. } => {
                    let (child, _channel) = process.into_parts();
                    let mut retained = Process(child);
                    wait_child(&mut retained.0)?;
                }
                StartError::BeforeSpawn(error) => return Err(error),
            },
            Ok(process) => {
                let (child, _channel) = process.into_parts();
                let _retained = Process(child);
                return Err(io::Error::other("invalid custodian unexpectedly ready"));
            }
        }
        let retained_journal =
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }?;
        let custodian = match unsafe {
            CustodianProcess::spawn_with_journal_descriptors(
                Path::new("/backwrap-recovery-custodian"),
                &group,
                &identities,
                &retained_journal,
                Duration::from_secs(3),
            )
        } {
            Ok(process) => process,
            Err(error) => {
                if let StartError::AfterSpawn { process, .. } = *error {
                    let (child, _channel) = process.into_parts();
                    let _cleanup = Process(child);
                }
                return Err(io::Error::other("custodian startup failed"));
            }
        };
        let (custodian_child, control) = custodian.into_parts();
        let mut control = control.ok_or_else(|| io::Error::other("custodian control absent"))?;
        let mut cleanup = Process(custodian_child);
        let old_entries = journal_root.path().join("entries-retained");
        std::fs::rename(journal_root.path().join("entries"), &old_entries)?;
        std::fs::create_dir(journal_root.path().join("entries"))?;
        assert_child_retains_objects(
            &cleanup.0,
            &[
                journal_root.path(),
                &old_entries,
                &journal_root.path().join("staging"),
                &journal_root.path().join("lock"),
            ],
        )?;
        let replacement = std::fs::metadata(journal_root.path().join("entries"))?;
        use std::os::unix::fs::MetadataExt;
        assert!(!child_object_identities(&cleanup.0)?.contains(&(
            replacement.dev(),
            replacement.ino(),
            replacement.mode() & libc::S_IFMT
        )));
        std::fs::remove_dir(journal_root.path().join("entries"))?;
        std::fs::rename(&old_entries, journal_root.path().join("entries"))?;
        drop(retained_journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_err()
        );
        eprintln!("CUSTODIAN_JOURNAL_DESCRIPTORS_RETAINED=passed");
        assert!(manager.0.try_wait()?.is_none());
        assert!(guardian.0.try_wait()?.is_none());
        assert!(owner.0.try_wait()?.is_none());
        assert!(watchdog.0.try_wait()?.is_none());
        guardian.0.kill()?;
        wait_child(&mut guardian.0)?;
        let mut status = [0];
        control.set_read_timeout(Some(Duration::from_secs(5)))?;
        control.read_exact(&mut status)?;
        assert_eq!(status, *b"F");
        assert!(wait_child(&mut manager.0)?.signal().is_some());
        assert_eq!(wait_child(&mut owner.0)?.signal(), Some(libc::SIGKILL));
        assert_eq!(wait_child(&mut watchdog.0)?.signal(), Some(libc::SIGKILL));
        assert!(launcher.0.try_wait()?.is_none());
        assert!(!group.populated()?);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_err()
        );
        cleanup.0.kill()?;
        wait_child(&mut cleanup.0)?;
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(journal_root.path()) }
                .is_ok()
        );
        eprintln!("CUSTODIAN_EXECED_FENCE=passed");
        Ok(())
    }
}
