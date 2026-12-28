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
        let (_parent, journal) = journal()?;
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
