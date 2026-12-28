// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Atomic, bounded descriptor receipt from a separately protected custodian.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use crate::transaction_record::RetainedJournalDescriptors;

const MAGIC: &[u8; 8] = b"BWRH\x01\0\0\0";
const FENCED_MAGIC: &[u8; 8] = b"BWRH\x02\0\0\0";
const MESSAGE_LEN: usize = 24;

/// A failed transfer retains every descriptor installed before failure.
#[derive(Debug)]
#[must_use]
pub struct ReceiveError {
    pub error: io::Error,
    pub descriptors: Vec<OwnedFd>,
}

/// Kernel-reported sender identity for one handoff datagram. A privileged
/// sender may supply credentials; this observation does not authenticate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderCredentials {
    pub pid: libc::pid_t,
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
}

/// A descriptor bundle and the credentials delivered on the same datagram.
pub struct ObservedHandoff {
    pub descriptors: RetainedJournalDescriptors,
    pub sender: SenderCredentials,
}

/// A single received transfer of the journal, cgroup and five writer pidfds.
/// These descriptors must be authenticated and protected by the recipient.
pub struct ObservedFencedHandoff {
    pub descriptors: RetainedJournalDescriptors,
    pub group: OwnedFd,
    pub writers: [OwnedFd; 5],
    pub sender: SenderCredentials,
}

impl ObservedFencedHandoff {
    /// Keep every descriptor if a later consistency check fails.
    pub fn reject(self, error: io::Error) -> ReceiveError {
        let mut descriptors = Vec::from(self.descriptors.into_fds());
        descriptors.push(self.group);
        descriptors.extend(self.writers);
        ReceiveError { error, descriptors }
    }
    /// Validate boundary consistency while retaining the original bundle.
    /// This is not authentication, exclusive ownership, or a recovery permit.
    ///
    /// # Safety
    /// The caller must protect every descriptor and journal path from changes,
    /// exclude unrelated writers and preserve all custody if this check fails.
    pub unsafe fn validate_boundary(&self, root: &std::path::Path) -> io::Result<()> {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal path must be absolute",
            ));
        }
        let group =
            unsafe { crate::process_lifecycle::Cgroup::from_owned_fd(self.group.try_clone()?) }?;
        for writer in &self.writers {
            match crate::recovery_supervision::wait_exited(writer, Duration::ZERO) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => (),
                Err(error) => return Err(error),
            }
        }
        let [root_fd, entries, staging, lock] = self.descriptors.as_fds();
        let bundle = unsafe {
            RetainedJournalDescriptors::from_received(
                root_fd.try_clone_to_owned()?,
                entries.try_clone_to_owned()?,
                staging.try_clone_to_owned()?,
                lock.try_clone_to_owned()?,
            )
        }
        .map_err(|error| error.error)?;
        let recovery =
            unsafe { RetainedRecovery::adopt(root, bundle) }.map_err(|error| error.error)?;
        recovery.journal.verify_cgroup_identity(&group)
    }
}

/// A checked handoff or all descriptors retained after an authentication error.
pub enum CheckedFencedHandoff {
    Observed(ObservedFencedHandoff),
    Rejected(ReceiveError),
}

/// A separate process can keep this terminal outcome alive after its launcher
/// exits. A failed or rejected handoff remains unresolved and retains every fd.
/// No status emitted here grants release, recovery, rollback or cleanup rights.
///
/// # Safety
/// Satisfy `receive_checked_fenced` and retain independent recovery if this
/// process is killed, the status is lost, or sender custody fails.
pub unsafe fn receive_checked_and_hold(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    sender_identity: &OwnedFd,
    expected_uid: libc::uid_t,
    timeout: Duration,
    status: &UnixDatagram,
) -> ! {
    let outcome =
        unsafe { receive_checked_fenced(socket, nonce, sender_identity, expected_uid, timeout) };
    unsafe { hold_checked_outcome(outcome, socket, sender_identity, status) }
}

/// Keep the entire received outcome after the caller has performed any
/// additional, non-authorizing validation. No status is an execution grant.
///
/// # Safety
/// Protect the retained handles and preserve independent recovery on process death.
pub unsafe fn hold_checked_outcome(
    outcome: CheckedFencedHandoff,
    socket: &UnixDatagram,
    sender_identity: &OwnedFd,
    status: &UnixDatagram,
) -> ! {
    let byte = match &outcome {
        CheckedFencedHandoff::Observed(_) => b"O",
        CheckedFencedHandoff::Rejected(_) => b"E",
    };
    let _ = unsafe {
        libc::send(
            status.as_raw_fd(),
            byte.as_ptr().cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    loop {
        std::thread::park();
        std::hint::black_box((&outcome, socket, sender_identity, status));
    }
}

/// Receive and validate the retained boundary before reporting observation.
/// The returned status remains diagnostic and never authorizes gate release.
///
/// # Safety
/// Satisfy `receive_checked_fenced` and `ObservedFencedHandoff::validate_boundary`;
/// retain independent recovery across receiver or custodian failure.
pub unsafe fn receive_validated_and_hold(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    sender_identity: &OwnedFd,
    expected_uid: libc::uid_t,
    timeout: Duration,
    status: &UnixDatagram,
    root: &std::path::Path,
) -> ! {
    let outcome = match unsafe {
        receive_checked_fenced(socket, nonce, sender_identity, expected_uid, timeout)
    } {
        CheckedFencedHandoff::Observed(observed) => {
            match unsafe { observed.validate_boundary(root) } {
                Ok(()) => CheckedFencedHandoff::Observed(observed),
                Err(error) => CheckedFencedHandoff::Rejected(observed.reject(error)),
            }
        }
        rejected => rejected,
    };
    unsafe { hold_checked_outcome(outcome, socket, sender_identity, status) }
}

/// Observe a credential-bound handoff against a separately retained sender identity.
/// Matching kernel credentials and a live pidfd is a consistency check, not an
/// authentication boundary against privileged or same-user hostile processes.
///
/// # Safety
/// Satisfy `receive_fenced_observed`; protect the socket, sender and pidfd from
/// substitution and retain every returned descriptor on all outcomes.
pub unsafe fn receive_checked_fenced(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    sender_identity: &OwnedFd,
    expected_uid: libc::uid_t,
    timeout: Duration,
) -> CheckedFencedHandoff {
    let initial_identity = crate::supervisor_transfer::pidfd_target(sender_identity);
    let observed = match unsafe { receive_fenced_observed(socket, nonce, timeout) } {
        Ok(observed) => observed,
        Err(error) => return CheckedFencedHandoff::Rejected(error),
    };
    let verification = initial_identity.and_then(|expected_pid| {
        crate::supervisor_transfer::pidfd_target(sender_identity).and_then(|pid| {
            if pid != expected_pid
                || pid != observed.sender.pid as u32
                || observed.sender.uid != expected_uid
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unexpected recovery handoff sender",
                ));
            }
            match crate::recovery_supervision::wait_exited(sender_identity, Duration::ZERO) {
                Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(()),
                Ok(()) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "recovery handoff sender exited",
                )),
                Err(error) => Err(error),
            }
        })
    });
    if let Err(error) = verification {
        return CheckedFencedHandoff::Rejected(observed.reject(error));
    }
    CheckedFencedHandoff::Observed(observed)
}

/// A recovery owner which retains its adopted journal after every outcome.
/// This object does not establish writer exclusion, authentication or quiescence.
#[must_use = "retain journal authority on every recovery outcome"]
pub struct RetainedRecovery {
    journal: crate::transaction_record::ProtectedJournal,
    attempted: bool,
}

/// Recovery authority retained together with the protected execution boundary.
/// It observes known identities only; it does not establish their completeness.
#[must_use = "retain journal and writer custody on every recovery outcome"]
pub struct RetainedFencedRecovery {
    recovery: RetainedRecovery,
    group: crate::process_lifecycle::Cgroup,
    writers: [OwnedFd; 5],
    attempted: bool,
}

impl RetainedFencedRecovery {
    /// Retain the launcher, manager, guardian, owner and watchdog identities.
    ///
    /// # Safety
    /// Authenticate and protect every retained handle, establish that these
    /// are all possible outside-cgroup writers, prevent process migration and
    /// journal aliases, and retain independent recovery if this process fails.
    /// The identities and group must remain associated with this transaction.
    pub unsafe fn new(
        recovery: RetainedRecovery,
        group: crate::process_lifecycle::Cgroup,
        writers: [OwnedFd; 5],
    ) -> Self {
        Self {
            recovery,
            group,
            writers,
            attempted: false,
        }
    }

    /// Record unresolved execution only after checking the retained boundary.
    /// Boundary observation failures retain all handles and may be rechecked.
    /// Once the journal publication is attempted it cannot be retried.
    ///
    /// # Safety
    /// Continue to satisfy `new`, authenticate the exact expected position,
    /// independently resolve prior ambiguous publications, and establish that
    /// execution is unresolved. Observations do not establish mount quiescence
    /// or authorize cleanup, rollback, or later journal publications.
    pub unsafe fn record_unknown_once(
        &mut self,
        expected: &crate::transaction_record::JournalPosition,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        if self.attempted {
            return Err(
                io::Error::other("fenced recovery already attempted; retain authority").into(),
            );
        }
        self.recovery.journal.verify_cgroup_identity(&self.group)?;
        for writer in &self.writers {
            crate::recovery_supervision::wait_exited(writer, Duration::ZERO)?;
        }
        if self.group.populated()? {
            return Err(io::Error::other("recovery cgroup remains populated").into());
        }
        self.attempted = true;
        unsafe { self.recovery.record_unknown_once(expected) }
    }

    /// Observe the retained head without authorizing any recovery operation.
    pub fn head_position(&self) -> io::Result<Option<crate::transaction_record::JournalPosition>> {
        self.recovery.head_position()
    }

    #[cfg(test)]
    pub(crate) fn duplicate_for_test(&self) -> io::Result<RetainedJournalDescriptors> {
        self.recovery.duplicate_for_custodian()
    }
}

impl RetainedRecovery {
    /// Adopt an authenticated descriptor bundle without discarding it on failure.
    ///
    /// # Safety
    /// Satisfy all `ProtectedJournal::adopt_retained` obligations and retain an
    /// independent recovery owner if this process exits.
    pub unsafe fn adopt(
        root: &std::path::Path,
        bundle: RetainedJournalDescriptors,
    ) -> Result<Self, Box<crate::transaction_record::RetainedJournalAdoptionError>> {
        let journal =
            unsafe { crate::transaction_record::ProtectedJournal::adopt_retained(root, bundle) }?;
        Ok(Self {
            journal,
            attempted: false,
        })
    }

    /// Record unresolved execution after resyncing an independently known head.
    /// The attempt is single-use, including on failure. No cleanup is authorized.
    ///
    /// # Safety
    /// Authenticate the exact expected position, fence every possible writer,
    /// protect all paths and aliases, independently resolve all prior ambiguous
    /// publications and operations, establish that execution is unresolved,
    /// and retain independent recovery if this process dies.
    pub unsafe fn record_unknown_once(
        &mut self,
        expected: &crate::transaction_record::JournalPosition,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        unsafe {
            self.record_unknown_once_with(expected, &mut |_| Ok(()), &mut |_| Ok(()), &mut |_| {
                Ok(())
            })
        }
    }

    unsafe fn record_unknown_once_with(
        &mut self,
        expected: &crate::transaction_record::JournalPosition,
        sync_inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
        intent_inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
        record_inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        if self.attempted {
            return Err(io::Error::other("recovery already attempted; retain authority").into());
        }
        self.attempted = true;
        unsafe {
            self.journal
                .sync_expected_no_pending_transition_with(expected, sync_inject)
        }?;
        unsafe {
            self.journal.append_with_authorization_faults(
                crate::transaction_record::State::ExecutionUnknown,
                &mut |_| Ok(()),
                intent_inject,
                record_inject,
            )
        }
    }

    /// Observe the retained head without authorizing any recovery operation.
    pub fn head_position(&self) -> io::Result<Option<crate::transaction_record::JournalPosition>> {
        self.journal.head_position()
    }

    /// Duplicate the protected bundle without relinquishing this authority.
    pub fn duplicate_for_custodian(&self) -> io::Result<RetainedJournalDescriptors> {
        self.journal.duplicate_for_custodian()
    }
}

/// Send one atomic bundle. Originals remain with the sender on every outcome.
#[cfg(test)]
pub(crate) fn send(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    fds: [BorrowedFd<'_>; 4],
) -> io::Result<()> {
    send_inner(socket, nonce, MAGIC, &fds)
}

/// Send a single correlated bundle without relinquishing any original handle.
pub(crate) fn send_fenced(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    fds: [BorrowedFd<'_>; 10],
) -> io::Result<()> {
    send_inner(socket, nonce, FENCED_MAGIC, &fds)
}

fn send_inner(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    magic: &[u8; 8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    let mut payload = [0u8; MESSAGE_LEN];
    payload[..8].copy_from_slice(magic);
    payload[8..].copy_from_slice(&nonce);
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 16];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE((fds.len() * mem::size_of::<libc::c_int>()) as u32) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len =
            libc::CMSG_LEN((fds.len() * mem::size_of::<libc::c_int>()) as u32) as usize;
        for (index, fd) in fds.iter().enumerate() {
            libc::CMSG_DATA(header)
                .cast::<libc::c_int>()
                .add(index)
                .write_unaligned(fd.as_raw_fd());
        }
        let result = libc::sendmsg(
            socket.as_raw_fd(),
            &msg,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        );
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result as usize != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short recovery handoff",
            ));
        }
    }
    Ok(())
}

/// Receive exactly one versioned and correlated bundle; no authority is implied.
///
/// # Safety
/// Exclusively protect/authenticate endpoints and the exact sender, independently
/// fence every possible writer, protect journal aliases and authenticate the lock
/// before any mutation. A nonce, message, or transfer proves none of these.
pub unsafe fn receive(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    timeout: Duration,
) -> Result<RetainedJournalDescriptors, ReceiveError> {
    let (fds, _) = receive_inner(socket, nonce, timeout, false, MAGIC, 4)?;
    unsafe { validate_journal(fds) }
}

/// Receive descriptors together with kernel-reported credentials. The caller
/// must enable `SO_PASSCRED` before any sender can send, protect the socket and
/// authenticate the sender independently; credentials can be supplied by a
/// sufficiently privileged process and are not recovery authority.
///
/// # Safety
/// Satisfy all `receive` obligations and prevent changes to the socket option
/// and competing receivers throughout the handoff.
pub unsafe fn receive_observed(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    timeout: Duration,
) -> Result<ObservedHandoff, ReceiveError> {
    let (fds, sender) = receive_inner(socket, nonce, timeout, true, MAGIC, 4)?;
    let descriptors = unsafe { validate_journal(fds) }?;
    Ok(ObservedHandoff {
        descriptors,
        sender: sender.expect("credential presence checked"),
    })
}

/// Receive the complete retained boundary on one versioned datagram.
///
/// # Safety
/// Satisfy `receive_observed` requirements for every descriptor, authenticate
/// the actual sender independently and preserve all rejected descriptors.
pub unsafe fn receive_fenced_observed(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    timeout: Duration,
) -> Result<ObservedFencedHandoff, ReceiveError> {
    let (mut fds, sender) = receive_inner(socket, nonce, timeout, true, FENCED_MAGIC, 10)?;
    let rest = fds.split_off(4);
    let descriptors = match unsafe { validate_journal(fds) } {
        Ok(bundle) => bundle,
        Err(mut failure) => {
            failure.descriptors.extend(rest);
            return Err(failure);
        }
    };
    let [group, manager, guardian, launcher, owner, watchdog]: [OwnedFd; 6] =
        rest.try_into().expect("six boundary descriptors");
    Ok(ObservedFencedHandoff {
        descriptors,
        group,
        writers: [manager, guardian, launcher, owner, watchdog],
        sender: sender.expect("credential presence checked"),
    })
}

unsafe fn validate_journal(fds: Vec<OwnedFd>) -> Result<RetainedJournalDescriptors, ReceiveError> {
    let [root, entries, staging, lock]: [OwnedFd; 4] = fds.try_into().expect("four descriptors");
    unsafe { RetainedJournalDescriptors::from_received(root, entries, staging, lock) }.map_err(
        |failure| ReceiveError {
            error: failure.error,
            descriptors: failure.bundle.into_fds().into(),
        },
    )
}

fn receive_inner(
    socket: &UnixDatagram,
    nonce: [u8; 16],
    timeout: Duration,
    require_credentials: bool,
    magic: &[u8; 8],
    expected_fds: usize,
) -> Result<(Vec<OwnedFd>, Option<SenderCredentials>), ReceiveError> {
    let fail = |error| ReceiveError {
        error,
        descriptors: Vec::new(),
    };
    if require_credentials {
        let mut enabled: libc::c_int = 0;
        let mut size = mem::size_of_val(&enabled) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&mut enabled as *mut libc::c_int).cast(),
                &mut size,
            )
        } != 0
        {
            return Err(fail(io::Error::last_os_error()));
        }
        if size as usize != mem::size_of_val(&enabled) || enabled != 1 {
            return Err(fail(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enable kernel sender credentials before handoff",
            )));
        }
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| fail(io::Error::other("invalid handoff timeout")))?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(fail(io::Error::new(
                io::ErrorKind::TimedOut,
                "recovery handoff timed out",
            )));
        }
        let mut pollfd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let result = unsafe { libc::poll(&mut pollfd, 1, millis) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(fail(error));
        }
        if result == 0 {
            continue;
        }
        if pollfd.revents & libc::POLLIN == 0 {
            return Err(fail(io::Error::other("recovery channel unavailable")));
        }
        break;
    }
    let mut payload = [0u8; MESSAGE_LEN];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 32];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control);
    let count = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut msg,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
        )
    };
    if count < 0 {
        return Err(fail(io::Error::last_os_error()));
    }
    let mut descriptors = Vec::new();
    let mut headers = 0usize;
    let mut invalid = false;
    let mut credentials = None;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            let length = (*header).cmsg_len;
            let base = libc::CMSG_LEN(0) as usize;
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
                && length >= base
            {
                headers += 1;
                let bytes = length - base;
                invalid |= bytes == 0 || bytes % mem::size_of::<libc::c_int>() != 0;
                for index in 0..bytes / mem::size_of::<libc::c_int>() {
                    descriptors.push(OwnedFd::from_raw_fd(
                        libc::CMSG_DATA(header)
                            .cast::<libc::c_int>()
                            .add(index)
                            .read_unaligned(),
                    ));
                }
            } else if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_CREDENTIALS
                && require_credentials
                && length == libc::CMSG_LEN(mem::size_of::<libc::ucred>() as u32) as usize
                && credentials.is_none()
            {
                let value = libc::CMSG_DATA(header)
                    .cast::<libc::ucred>()
                    .read_unaligned();
                credentials = Some(SenderCredentials {
                    pid: value.pid,
                    uid: value.uid,
                    gid: value.gid,
                });
            } else {
                invalid = true;
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if count as usize != MESSAGE_LEN
        || &payload[..8] != magic
        || payload[8..] != nonce
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || invalid
        || headers != 1
        || descriptors.len() != expected_fds
        || (require_credentials && credentials.is_none_or(|value| value.pid <= 0))
    {
        return Err(ReceiveError {
            error: io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recovery descriptor bundle",
            ),
            descriptors,
        });
    }
    Ok((descriptors, credentials))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    fn wait_for_journal_unlock(root: &std::path::Path, timeout: Duration) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match unsafe { crate::transaction_record::ProtectedJournal::open(root) } {
                Ok(_) => return Ok(()),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn journal_unlock_wait_rejects_retained_lock() -> io::Result<()> {
        let (parent, journal) = journal()?;
        let root = parent.path().join("journal");
        assert_eq!(
            wait_for_journal_unlock(&root, Duration::from_millis(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(journal);
        wait_for_journal_unlock(&root, Duration::from_secs(5))
    }

    #[test]
    fn checked_handoff_requires_live_matching_sender_and_retains_rejections() -> io::Result<()> {
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let filler = std::fs::File::open("/dev/null")?;
        let fd = filler.as_fd();
        let fds = [root, entries, staging, lock, fd, fd, fd, fd, fd, fd];
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity = unsafe { OwnedFd::from_raw_fd(raw) };
        send_fenced(&sender, [4; 16], fds)?;
        assert!(matches!(
            unsafe {
                receive_checked_fenced(
                    &receiver,
                    [4; 16],
                    &identity,
                    libc::geteuid(),
                    Duration::from_secs(1),
                )
            },
            CheckedFencedHandoff::Observed(_)
        ));
        send_fenced(&sender, [4; 16], fds)?;
        let rejected = unsafe {
            receive_checked_fenced(
                &receiver,
                [4; 16],
                &identity,
                libc::geteuid().wrapping_add(1),
                Duration::from_secs(1),
            )
        };
        assert!(
            matches!(rejected, CheckedFencedHandoff::Rejected(ref failure) if failure.error.kind() == io::ErrorKind::PermissionDenied && failure.descriptors.len() == 10)
        );
        send_fenced(&sender, [4; 16], fds)?;
        let invalid: OwnedFd = filler.try_clone()?.into();
        let rejected = unsafe {
            receive_checked_fenced(
                &receiver,
                [4; 16],
                &invalid,
                libc::geteuid(),
                Duration::from_secs(1),
            )
        };
        assert!(
            matches!(rejected, CheckedFencedHandoff::Rejected(ref failure) if failure.descriptors.len() == 10)
        );
        Ok(())
    }

    #[test]
    fn checked_handoff_rejects_exited_sender_and_keeps_all_descriptors() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        let inherited = [
            sender.as_raw_fd(),
            root.as_raw_fd(),
            entries.as_raw_fd(),
            staging.as_raw_fd(),
            lock.as_raw_fd(),
        ];
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_handoff::tests::exited_sender_child",
                "--nocapture",
            ])
            .env("BACKWRAP_EXITED_SENDER_CHILD", "1")
            .env(
                "BACKWRAP_EXITED_SENDER_FDS",
                inherited.map(|fd| fd.to_string()).join(","),
            )
            .stdout(std::process::Stdio::null());
        unsafe {
            command.pre_exec(move || {
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = Child(command.spawn()?);
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity = unsafe { OwnedFd::from_raw_fd(raw) };
        assert!(child.0.wait()?.success());
        let result = unsafe {
            receive_checked_fenced(
                &receiver,
                [4; 16],
                &identity,
                libc::geteuid(),
                Duration::from_secs(3),
            )
        };
        assert!(
            matches!(result, CheckedFencedHandoff::Rejected(ref error) if error.descriptors.len() == 10)
        );
        Ok(())
    }

    #[test]
    fn exited_sender_child() -> io::Result<()> {
        if std::env::var_os("BACKWRAP_EXITED_SENDER_CHILD").is_none() {
            return Ok(());
        }
        let fds: Vec<i32> = std::env::var("BACKWRAP_EXITED_SENDER_FDS")
            .map_err(io::Error::other)?
            .split(",")
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(io::Error::other)?;
        if fds.len() != 5 {
            return Err(io::Error::other("wrong descriptor count"));
        }
        let socket = unsafe { UnixDatagram::from_raw_fd(fds[0]) };
        let owned: Vec<OwnedFd> = fds[1..]
            .iter()
            .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
            .collect();
        let filler = std::fs::File::open("/dev/null")?;
        let fd = filler.as_fd();
        send_fenced(
            &socket,
            [4; 16],
            [
                owned[0].as_fd(),
                owned[1].as_fd(),
                owned[2].as_fd(),
                owned[3].as_fd(),
                fd,
                fd,
                fd,
                fd,
                fd,
                fd,
            ],
        )?;
        if std::env::var_os("BACKWRAP_EXITED_SENDER_WAIT").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
        Ok(())
    }

    #[test]
    fn checked_handoff_preserves_bundle_when_sender_dies_during_receive() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        let inherited = [
            sender.as_raw_fd(),
            root.as_raw_fd(),
            entries.as_raw_fd(),
            staging.as_raw_fd(),
            lock.as_raw_fd(),
        ];
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_handoff::tests::exited_sender_child",
                "--nocapture",
            ])
            .env("BACKWRAP_EXITED_SENDER_CHILD", "1")
            .env("BACKWRAP_EXITED_SENDER_WAIT", "1")
            .env(
                "BACKWRAP_EXITED_SENDER_FDS",
                inherited.map(|fd| fd.to_string()).join(","),
            )
            .stdout(std::process::Stdio::null());
        unsafe {
            command.pre_exec(move || {
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = Child(command.spawn()?);
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity = unsafe { OwnedFd::from_raw_fd(raw) };
        crate::supervisor_transfer::pidfd_target(&identity)?;
        let mut pollfd = libc::pollfd {
            fd: receiver.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pollfd, 1, 3000) } != 1 {
            return Err(io::Error::other("sender did not send"));
        }
        child.0.kill()?;
        child.0.wait()?;
        let outcome = unsafe {
            receive_checked_fenced(
                &receiver,
                [4; 16],
                &identity,
                libc::geteuid(),
                Duration::from_secs(3),
            )
        };
        assert!(
            matches!(outcome, CheckedFencedHandoff::Rejected(ref error) if error.descriptors.len() == 10)
        );
        Ok(())
    }

    #[test]
    fn independent_receiver_child() -> io::Result<()> {
        use std::os::fd::FromRawFd;
        if std::env::var_os("BACKWRAP_HANDOFF_RECEIVER_CHILD").is_none() {
            return Ok(());
        }
        let parse = |name| -> io::Result<i32> {
            std::env::var(name)
                .map_err(io::Error::other)?
                .parse()
                .map_err(io::Error::other)
        };
        let socket = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_HANDOFF_SOCKET")?) };
        let status = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_HANDOFF_STATUS")?) };
        let identity = unsafe { OwnedFd::from_raw_fd(parse("BACKWRAP_HANDOFF_SENDER")?) };
        unsafe {
            receive_checked_and_hold(
                &socket,
                [4; 16],
                &identity,
                libc::geteuid(),
                Duration::from_secs(3),
                &status,
            )
        }
    }

    #[test]
    fn independent_sender_child() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        if std::env::var_os("BACKWRAP_HANDOFF_SENDER_CHILD").is_none() {
            return Ok(());
        }
        let parse = |name| -> io::Result<i32> {
            std::env::var(name)
                .map_err(io::Error::other)?
                .parse()
                .map_err(io::Error::other)
        };
        let send_socket = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_SENDER_SOCKET")?) };
        let receiver_socket =
            unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_SENDER_RECEIVER")?) };
        let status = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_SENDER_STATUS")?) };
        let control = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_SENDER_CONTROL")?) };
        let journal = unsafe {
            crate::transaction_record::ProtectedJournal::open(std::path::Path::new(
                &std::env::var_os("BACKWRAP_SENDER_ROOT")
                    .ok_or_else(|| io::Error::other("missing root"))?,
            ))
        }?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let filler = std::fs::File::open("/dev/null")?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity = unsafe { OwnedFd::from_raw_fd(raw) };
        let inherited = [
            receiver_socket.as_raw_fd(),
            status.as_raw_fd(),
            identity.as_raw_fd(),
        ];
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_handoff::tests::independent_receiver_child",
                "--nocapture",
            ])
            .env("BACKWRAP_HANDOFF_RECEIVER_CHILD", "1")
            .env("BACKWRAP_HANDOFF_SOCKET", inherited[0].to_string())
            .env("BACKWRAP_HANDOFF_STATUS", inherited[1].to_string())
            .env("BACKWRAP_HANDOFF_SENDER", inherited[2].to_string())
            .stdout(std::process::Stdio::null());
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
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        control.send(&child.id().to_ne_bytes())?;
        let fd = filler.as_fd();
        send_fenced(
            &send_socket,
            [4; 16],
            [root, entries, staging, lock, fd, fd, fd, fd, fd, fd],
        )?;
        std::thread::sleep(Duration::from_secs(30));
        Ok(())
    }

    #[test]
    fn accepted_receiver_keeps_lock_after_sender_death() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct Receiver(OwnedFd);
        impl Drop for Receiver {
            fn drop(&mut self) {
                let _ = crate::recovery_supervision::send_kill(&self.0);
                let _ = crate::recovery_supervision::wait_exited(&self.0, Duration::from_secs(3));
            }
        }
        let parent = tempfile::tempdir()?;
        let created = unsafe { crate::recovery_journal::create(parent.path(), "journal") }?;
        let root_path = created.path();
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        let (status, child_status) = UnixDatagram::pair()?;
        let (control, child_control) = UnixDatagram::pair()?;
        status.set_read_timeout(Some(Duration::from_secs(3)))?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        let inherited = [
            sender.as_raw_fd(),
            receiver.as_raw_fd(),
            child_status.as_raw_fd(),
            child_control.as_raw_fd(),
        ];
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_handoff::tests::independent_sender_child",
                "--nocapture",
            ])
            .env("BACKWRAP_HANDOFF_SENDER_CHILD", "1")
            .env("BACKWRAP_SENDER_SOCKET", inherited[0].to_string())
            .env("BACKWRAP_SENDER_RECEIVER", inherited[1].to_string())
            .env("BACKWRAP_SENDER_STATUS", inherited[2].to_string())
            .env("BACKWRAP_SENDER_CONTROL", inherited[3].to_string())
            .env("BACKWRAP_SENDER_ROOT", root_path)
            .stdout(std::process::Stdio::null());
        unsafe {
            command.pre_exec(move || {
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = Child(command.spawn()?);
        drop(sender);
        drop(receiver);
        drop(child_status);
        drop(child_control);
        let mut bytes = [0; 4];
        assert_eq!(control.recv(&mut bytes)?, 4);
        let raw =
            unsafe { libc::syscall(libc::SYS_pidfd_open, u32::from_ne_bytes(bytes), 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let receiver = Receiver(unsafe { OwnedFd::from_raw_fd(raw) });
        let mut byte = [0];
        assert_eq!(status.recv(&mut byte)?, 1);
        assert_eq!(&byte, b"O");
        child.0.kill()?;
        child.0.wait()?;
        drop(status);
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(root_path) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        crate::recovery_supervision::send_kill(&receiver.0)?;
        crate::recovery_supervision::wait_exited(&receiver.0, Duration::from_secs(3))?;
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(root_path) }.is_ok());
        Ok(())
    }

    #[test]
    fn separate_receiver_retains_handoff_after_status_disconnect() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let (parent, journal) = journal()?;
        let root_path = parent.path().join("journal");
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let filler = std::fs::File::open("/dev/null")?;
        let fd = filler.as_fd();
        let fds = [root, entries, staging, lock, fd, fd, fd, fd, fd, fd];
        // An invalid sender identity forces rejection after the descriptors arrive.
        let identity = filler.try_clone()?;
        for expected_accept in [false, true] {
            let (sender, receiver) = UnixDatagram::pair()?;
            crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
            let (status, child_status) = UnixDatagram::pair()?;
            status.set_read_timeout(Some(Duration::from_secs(3)))?;
            let sender_fd = if expected_accept {
                let raw =
                    unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) as i32 };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe { OwnedFd::from_raw_fd(raw) }
            } else {
                identity.try_clone()?.into()
            };
            let inherited = [
                receiver.as_raw_fd(),
                child_status.as_raw_fd(),
                sender_fd.as_raw_fd(),
            ];
            let mut command = std::process::Command::new(std::env::current_exe()?);
            command
                .args([
                    "--exact",
                    "recovery_handoff::tests::independent_receiver_child",
                    "--nocapture",
                ])
                .env("BACKWRAP_HANDOFF_RECEIVER_CHILD", "1")
                .env("BACKWRAP_HANDOFF_SOCKET", inherited[0].to_string())
                .env("BACKWRAP_HANDOFF_STATUS", inherited[1].to_string())
                .env("BACKWRAP_HANDOFF_SENDER", inherited[2].to_string())
                .stdout(std::process::Stdio::null());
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
                    for fd in inherited {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let mut child = Child(command.spawn()?);
            drop(receiver);
            drop(child_status);
            send_fenced(&sender, [4; 16], fds)?;
            let mut byte = [0];
            assert_eq!(status.recv(&mut byte)?, 1);
            assert_eq!(&byte, if expected_accept { b"O" } else { b"E" });
            drop(status);
            assert!(child.0.try_wait()?.is_none());
            use std::os::unix::fs::MetadataExt;
            let expected = std::fs::metadata(root_path.join("lock"))?;
            let held = std::fs::read_dir(format!("/proc/{}/fd", child.0.id()))?
                .filter_map(|entry| {
                    entry
                        .ok()
                        .and_then(|entry| std::fs::metadata(entry.path()).ok())
                })
                .any(|metadata| {
                    (metadata.dev(), metadata.ino()) == (expected.dev(), expected.ino())
                });
            assert!(
                held,
                "independent receiver lost the transferred lock descriptor"
            );
            child.0.kill()?;
            child.0.wait()?;
        }
        drop(bundle);
        drop(journal);
        wait_for_journal_unlock(&root_path, Duration::from_secs(5))?;
        Ok(())
    }

    #[test]
    fn receiver_outlives_launcher_and_keeps_received_lock() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        const LAUNCHER: &str = "BACKWRAP_HANDOFF_LAUNCHER";
        if std::env::var_os(LAUNCHER).is_some() {
            let parse = |name| -> io::Result<i32> {
                std::env::var(name)
                    .map_err(io::Error::other)?
                    .parse()
                    .map_err(io::Error::other)
            };
            let socket = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_OUTER_SOCKET")?) };
            let report = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_OUTER_REPORT")?) };
            let status = unsafe { UnixDatagram::from_raw_fd(parse("BACKWRAP_OUTER_STATUS")?) };
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) as i32 };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let identity = unsafe { OwnedFd::from_raw_fd(raw) };
            let inherited = [socket.as_raw_fd(), status.as_raw_fd(), identity.as_raw_fd()];
            let mut command = std::process::Command::new(std::env::current_exe()?);
            command
                .args([
                    "--exact",
                    "recovery_handoff::tests::independent_receiver_child",
                    "--nocapture",
                ])
                .env("BACKWRAP_HANDOFF_RECEIVER_CHILD", "1")
                .env("BACKWRAP_HANDOFF_SOCKET", inherited[0].to_string())
                .env("BACKWRAP_HANDOFF_STATUS", inherited[1].to_string())
                .env("BACKWRAP_HANDOFF_SENDER", inherited[2].to_string())
                .stdout(std::process::Stdio::null());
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
                    for fd in inherited {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let child = command.spawn()?;
            report.send(&child.id().to_ne_bytes())?;
            std::thread::sleep(Duration::from_secs(30));
            return Ok(());
        }
        struct Process(std::process::Child);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct Receiver(OwnedFd);
        impl Drop for Receiver {
            fn drop(&mut self) {
                let _ = crate::recovery_supervision::send_kill(&self.0);
                let _ = crate::recovery_supervision::wait_exited(&self.0, Duration::from_secs(3));
            }
        }
        let (parent, journal) = journal()?;
        let root_path = parent.path().join("journal");
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let filler = std::fs::File::open("/dev/null")?;
        let fd = filler.as_fd();
        let (sender, socket) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&socket)?;
        let (report, child_report) = UnixDatagram::pair()?;
        let (status, child_status) = UnixDatagram::pair()?;
        report.set_read_timeout(Some(Duration::from_secs(3)))?;
        status.set_read_timeout(Some(Duration::from_secs(3)))?;
        let inherited = [
            socket.as_raw_fd(),
            child_report.as_raw_fd(),
            child_status.as_raw_fd(),
        ];
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "recovery_handoff::tests::receiver_outlives_launcher_and_keeps_received_lock",
                "--nocapture",
            ])
            .env(LAUNCHER, "1")
            .env("BACKWRAP_OUTER_SOCKET", inherited[0].to_string())
            .env("BACKWRAP_OUTER_REPORT", inherited[1].to_string())
            .env("BACKWRAP_OUTER_STATUS", inherited[2].to_string())
            .stdout(std::process::Stdio::null());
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
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut launcher = Process(command.spawn()?);
        drop(socket);
        drop(child_report);
        drop(child_status);
        let mut bytes = [0; 4];
        assert_eq!(report.recv(&mut bytes)?, 4);
        let receiver_pid = u32::from_ne_bytes(bytes);
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, receiver_pid, 0) as i32 };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let receiver = Receiver(unsafe { OwnedFd::from_raw_fd(raw) });
        send_fenced(
            &sender,
            [4; 16],
            [root, entries, staging, lock, fd, fd, fd, fd, fd, fd],
        )?;
        let mut byte = [0];
        assert_eq!(status.recv(&mut byte)?, 1);
        assert_eq!(&byte, b"E");
        launcher.0.kill()?;
        launcher.0.wait()?;
        drop(bundle);
        drop(journal);
        drop(status);
        assert_eq!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&root_path) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        crate::recovery_supervision::send_kill(&receiver.0)?;
        crate::recovery_supervision::wait_exited(&receiver.0, Duration::from_secs(3))?;
        drop(sender);
        wait_for_journal_unlock(&root_path, Duration::from_secs(5))?;
        Ok(())
    }

    #[test]
    fn fenced_bundle_preserves_distinct_writer_identity_and_order() -> io::Result<()> {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let group = std::fs::File::open("/dev/null")?;
        let mut children = Vec::new();
        let mut writers = Vec::new();
        for _ in 0..5 {
            let child = Child(std::process::Command::new("sleep").arg("30").spawn()?);
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) as i32 };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            writers.push(unsafe { OwnedFd::from_raw_fd(fd) });
            children.push(child);
        }
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        send_fenced(
            &sender,
            [6; 16],
            [
                root,
                entries,
                staging,
                lock,
                group.as_fd(),
                writers[0].as_fd(),
                writers[1].as_fd(),
                writers[2].as_fd(),
                writers[3].as_fd(),
                writers[4].as_fd(),
            ],
        )?;
        let received =
            unsafe { receive_fenced_observed(&receiver, [6; 16], Duration::from_secs(1)) }
                .map_err(|error| error.error)?;
        for (writer, child) in received.writers.iter().zip(&children) {
            crate::supervisor_transfer::verify_pidfd_target(writer, child.0.id())?;
        }
        assert!(
            crate::supervisor_transfer::verify_pidfd_target(
                &received.writers[0],
                children[1].0.id()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn fenced_bundle_is_atomic_versioned_and_retains_all_rejected_descriptors() -> io::Result<()> {
        let (parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let [root, entries, staging, lock] = bundle.as_fds();
        let group = std::fs::File::open("/dev/null")?;
        let fd = group.as_fd();
        let fds = [root, entries, staging, lock, fd, fd, fd, fd, fd, fd];
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        send_fenced(&sender, [7; 16], fds)?;
        let error =
            match unsafe { receive_fenced_observed(&receiver, [8; 16], Duration::from_secs(1)) } {
                Ok(_) => panic!("wrong nonce accepted"),
                Err(error) => error,
            };
        assert_eq!(error.descriptors.len(), 10);
        send_fenced(&sender, [7; 16], fds)?;
        let observed =
            unsafe { receive_fenced_observed(&receiver, [7; 16], Duration::from_secs(1)) }
                .map_err(|error| error.error)?;
        assert!(unsafe { observed.validate_boundary(&parent.path().join("journal")) }.is_err());
        assert_eq!(observed.sender.pid, unsafe { libc::getpid() });
        for descriptor in observed
            .descriptors
            .as_fds()
            .into_iter()
            .chain(std::iter::once(observed.group.as_fd()))
            .chain(observed.writers.iter().map(AsFd::as_fd))
        {
            assert_ne!(
                unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
        let other_parent = tempfile::tempdir()?;
        let other_dir = std::fs::File::open(other_parent.path())?;
        let invalid = [
            other_dir.as_fd(),
            entries,
            staging,
            lock,
            fd,
            fd,
            fd,
            fd,
            fd,
            fd,
        ];
        send_fenced(&sender, [7; 16], invalid)?;
        let error =
            match unsafe { receive_fenced_observed(&receiver, [7; 16], Duration::from_secs(1)) } {
                Ok(_) => panic!("mixed journal accepted"),
                Err(error) => error,
            };
        assert_eq!(error.descriptors.len(), 10);
        send(&sender, [7; 16], bundle.as_fds())?;
        let error =
            match unsafe { receive_fenced_observed(&receiver, [7; 16], Duration::from_secs(1)) } {
                Ok(_) => panic!("legacy bundle accepted as fenced"),
                Err(error) => error,
            };
        assert_eq!(error.descriptors.len(), 4);
        let mut payload = [0; MESSAGE_LEN];
        payload[..8].copy_from_slice(FENCED_MAGIC);
        payload[8..].fill(7);
        raw_send(&sender, &payload[..3], &fds)?;
        let error =
            match unsafe { receive_fenced_observed(&receiver, [7; 16], Duration::from_secs(1)) } {
                Ok(_) => panic!("truncated payload accepted"),
                Err(error) => error,
            };
        assert_eq!(error.descriptors.len(), 10);
        let many = [fd; 100];
        raw_send(&sender, &payload, &many)?;
        let error =
            match unsafe { receive_fenced_observed(&receiver, [7; 16], Duration::from_secs(1)) } {
                Ok(_) => panic!("truncated ancillary data accepted"),
                Err(error) => error,
            };
        assert!(!error.descriptors.is_empty());
        assert!(error.descriptors.len() < many.len());
        Ok(())
    }

    #[test]
    fn observed_handoff_reports_sender_and_preserves_rejected_descriptors() -> io::Result<()> {
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        let error = match unsafe { receive_observed(&receiver, [7; 16], Duration::from_secs(1)) } {
            Ok(_) => panic!("credentials were not enabled"),
            Err(error) => error,
        };
        assert_eq!(error.error.kind(), io::ErrorKind::InvalidInput);
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        send(&sender, [7; 16], bundle.as_fds())?;
        let rejected = match unsafe { receive_observed(&receiver, [8; 16], Duration::from_secs(1)) }
        {
            Ok(_) => panic!("wrong nonce was accepted"),
            Err(error) => error,
        };
        assert_eq!(rejected.descriptors.len(), 4);
        drop(rejected);
        send(&sender, [7; 16], bundle.as_fds())?;
        let observed = unsafe { receive_observed(&receiver, [7; 16], Duration::from_secs(1)) }
            .map_err(|error| error.error)?;
        assert_eq!(observed.sender.pid, unsafe { libc::getpid() });
        assert_eq!(observed.sender.uid, unsafe { libc::geteuid() });
        assert_eq!(observed.sender.gid, unsafe { libc::getegid() });
        assert_eq!(observed.descriptors.as_fds().len(), 4);
        for descriptor in observed.descriptors.as_fds() {
            let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
        Ok(())
    }

    #[test]
    fn observed_handoff_rejects_malformed_and_truncated_messages_with_installed_fds()
    -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "recovery_handoff::tests::observed_handoff_rejects_malformed_and_truncated_messages_with_installed_fds",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let (parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&receiver)?;
        let mut valid = [0; MESSAGE_LEN];
        valid[..8].copy_from_slice(MAGIC);
        valid[8..].fill(5);
        for payload in [&valid[..3], &[0; MESSAGE_LEN + 1][..]] {
            raw_send(&sender, payload, &bundle.as_fds())?;
            let failure =
                match unsafe { receive_observed(&receiver, [5; 16], Duration::from_secs(1)) } {
                    Ok(_) => panic!("malformed payload accepted"),
                    Err(error) => error,
                };
            assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(failure.descriptors.len(), 4);
        }
        raw_send(&sender, &valid, &[])?;
        let failure = match unsafe { receive_observed(&receiver, [5; 16], Duration::from_secs(1)) }
        {
            Ok(_) => panic!("missing descriptors accepted"),
            Err(error) => error,
        };
        assert!(failure.descriptors.is_empty());

        let [root, entries, _, lock] = bundle.as_fds();
        send(&sender, [5; 16], [root, entries, entries, lock])?;
        let failure = match unsafe { receive_observed(&receiver, [5; 16], Duration::from_secs(1)) }
        {
            Ok(_) => panic!("mismatched journal descriptors accepted"),
            Err(error) => error,
        };
        assert_eq!(failure.descriptors.len(), 4);
        drop(failure);

        let many = vec![bundle.as_fds()[3]; 80];
        raw_send(&sender, &valid, &many)?;
        let failure = match unsafe { receive_observed(&receiver, [5; 16], Duration::from_secs(1)) }
        {
            Ok(_) => panic!("truncated descriptors accepted"),
            Err(error) => error,
        };
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
        assert!(!failure.descriptors.is_empty());
        assert!(failure.descriptors.len() < many.len());
        drop(bundle);
        drop(journal);
        assert_eq!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(failure);
        assert!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .is_ok()
        );
        run.finish()
    }

    fn raw_send(socket: &UnixDatagram, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let mut control = [0usize; 256];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !fds.is_empty() {
            let size = (fds.len() * mem::size_of::<libc::c_int>()) as u32;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = unsafe { libc::CMSG_SPACE(size) } as usize;
            unsafe {
                let header = libc::CMSG_FIRSTHDR(&msg);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN(size) as usize;
                for (index, fd) in fds.iter().enumerate() {
                    libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .add(index)
                        .write_unaligned(fd.as_raw_fd());
                }
            }
        }
        if unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn journal() -> io::Result<(
        tempfile::TempDir,
        crate::transaction_record::ProtectedJournal,
    )> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
        Ok((parent, journal))
    }

    #[test]
    fn retained_recovery_requires_exact_head_and_consumes_attempt() -> io::Result<()> {
        use crate::transaction_record::{Backend, Record, State};
        let (parent, journal) = journal()?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "recovery-test".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let expected = journal.head_position()?.unwrap();
        let bundle = journal.duplicate_for_custodian()?;
        let mut recovery =
            unsafe { RetainedRecovery::adopt(&parent.path().join("journal"), bundle) }
                .map_err(|failure| failure.error)?;
        let mut wrong = expected.clone();
        wrong.sequence += 1;
        assert!(unsafe { recovery.record_unknown_once(&wrong) }.is_err());
        assert_eq!(recovery.head_position()?, Some(expected.clone()));
        assert!(unsafe { recovery.record_unknown_once(&expected) }.is_err());
        assert_eq!(recovery.head_position()?, Some(expected));
        assert!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retained_recovery_publishes_unknown_once_and_retains_lock() -> io::Result<()> {
        use crate::transaction_record::{Backend, JournalPosition, Record, State};
        let (parent, journal) = journal()?;
        let initial = Record {
            version: 1,
            transaction_id: "recovery-success".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        let expected = JournalPosition {
            sequence: 0,
            record: initial,
        };
        let bundle = journal.duplicate_for_custodian()?;
        let mut recovery =
            unsafe { RetainedRecovery::adopt(&parent.path().join("journal"), bundle) }
                .map_err(|failure| failure.error)?;
        let recorded =
            unsafe { recovery.record_unknown_once(&expected) }.map_err(io::Error::other)?;
        assert_eq!(recorded.state, State::ExecutionUnknown);
        assert_eq!(recovery.head_position()?.unwrap().sequence, 1);
        assert!(unsafe { recovery.record_unknown_once(&expected) }.is_err());
        drop(journal);
        assert!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retained_recovery_faults_consume_attempt_and_preserve_evidence() -> io::Result<()> {
        use crate::transaction_record::{Backend, PublishError, Record, Stage, State};
        let run = crate::test_process::run_isolated(
            "recovery_handoff::tests::retained_recovery_faults_consume_attempt_and_preserve_evidence",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for fault in 0..4 {
            let (parent, journal) = journal()?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "recovery-fault".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .map_err(io::Error::other)?;
            let expected = journal.head_position()?.unwrap();
            let bundle = journal.duplicate_for_custodian()?;
            let mut recovery =
                unsafe { RetainedRecovery::adopt(&parent.path().join("journal"), bundle) }
                    .map_err(|failure| failure.error)?;
            drop(journal);
            let mut reached = false;
            let mut sync = |stage| {
                if fault == 0 && stage == Stage::DirectorySync {
                    reached = true;
                    return Err(io::Error::other("injected resync failure"));
                }
                Ok(())
            };
            let mut intent_reached = false;
            let mut intent = |stage| {
                if fault == 1 && stage == Stage::DirectorySync {
                    intent_reached = true;
                    return Err(io::Error::other("injected intent sync failure"));
                }
                Ok(())
            };
            let mut record_reached = false;
            let mut record = |stage| {
                if (fault == 2 && stage == Stage::Publish)
                    || (fault == 3 && stage == Stage::DirectorySync)
                {
                    record_reached = true;
                    return Err(io::Error::other("injected record publication failure"));
                }
                Ok(())
            };
            let result = unsafe {
                recovery.record_unknown_once_with(&expected, &mut sync, &mut intent, &mut record)
            };
            match fault {
                0 => {
                    assert!(reached);
                    assert!(matches!(result, Err(PublishError::BeforePublication(_))));
                }
                1 => {
                    assert!(intent_reached);
                    assert!(matches!(
                        result,
                        Err(PublishError::PublishedButNotDurable(_))
                    ));
                }
                _ => {
                    assert!(record_reached);
                    assert!(matches!(
                        result,
                        Err(PublishError::PublishedButNotDurable(_))
                    ));
                }
            }
            let root = parent.path().join("journal");
            assert_eq!(root.join("transition-intent.json").exists(), fault != 0);
            assert_eq!(
                recovery.head_position()?.unwrap().sequence,
                usize::from(fault == 3)
            );
            assert!(unsafe { recovery.record_unknown_once(&expected) }.is_err());
            assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&root) }.is_err());
            drop(recovery);
            assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&root) }.is_ok());
        }
        run.finish()
    }

    #[test]
    fn atomic_bundle_requires_matching_nonce_and_retains_rejected_descriptors() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "recovery_handoff::tests::atomic_bundle_requires_matching_nonce_and_retains_rejected_descriptors",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let (parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        send(&sender, [7; 16], bundle.as_fds())?;
        let error = unsafe { receive(&receiver, [8; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(error.error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.descriptors.len(), 4);
        drop(bundle);
        drop(journal);
        assert_eq!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(error);
        assert!(
            unsafe {
                crate::transaction_record::ProtectedJournal::open(&parent.path().join("journal"))
            }
            .is_ok()
        );
        run.finish()
    }

    #[test]
    fn rejects_missing_extra_wrong_or_mixed_descriptor_messages() -> io::Result<()> {
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::send_descriptor(&sender, bundle.as_fds()[0])?;
        send(&sender, [9; 16], bundle.as_fds())?;
        let error = unsafe { receive(&receiver, [9; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(error.error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.descriptors.len(), 1);
        let accepted = unsafe { receive(&receiver, [9; 16], Duration::from_secs(1)) }
            .map_err(|error| error.error)?;
        assert_eq!(accepted.inspect_pending_transition()?, None);
        let file = std::fs::File::open("/dev/null")?;
        send(
            &sender,
            [9; 16],
            [file.as_fd(), file.as_fd(), file.as_fd(), file.as_fd()],
        )?;
        let error = unsafe { receive(&receiver, [9; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(error.descriptors.len(), 4);
        let error = unsafe { receive(&receiver, [9; 16], Duration::from_millis(20)) }.unwrap_err();
        assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
        assert!(error.descriptors.is_empty());
        Ok(())
    }

    #[test]
    fn malformed_payloads_and_ancillary_truncation_retain_installed_fds() -> io::Result<()> {
        let (_parent, journal) = journal()?;
        let bundle = journal.duplicate_for_custodian()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        let mut valid = [0; MESSAGE_LEN];
        valid[..8].copy_from_slice(MAGIC);
        valid[8..].fill(3);
        for payload in [&valid[..], &valid[..3]] {
            raw_send(&sender, payload, &[])?;
            let failure =
                unsafe { receive(&receiver, [3; 16], Duration::from_secs(1)) }.unwrap_err();
            assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
            assert!(failure.descriptors.is_empty());
        }
        let extra_data = [0u8; MESSAGE_LEN + 1];
        raw_send(&sender, &extra_data, &bundle.as_fds())?;
        let failure = unsafe { receive(&receiver, [3; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(failure.descriptors.len(), 4);
        drop(failure);
        let many = vec![bundle.as_fds()[3]; 80];
        raw_send(&sender, &valid, &many)?;
        let failure = unsafe { receive(&receiver, [3; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
        assert!(!failure.descriptors.is_empty());
        assert!(failure.descriptors.len() < many.len());
        drop(failure);
        let [root, entries, _, lock] = bundle.as_fds();
        send(&sender, [3; 16], [root, entries, entries, lock])?;
        let failure = unsafe { receive(&receiver, [3; 16], Duration::from_secs(1)) }.unwrap_err();
        assert_eq!(failure.descriptors.len(), 4);
        Ok(())
    }
}
