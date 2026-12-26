// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Single-message pidfd transfer; this module does not authorize gate release.
//! Callers must configure socket deadlines and authenticate the peer.

use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;

/// Enable kernel-validated credentials on a private readiness channel.
///
/// Credentials can be explicitly supplied by a privileged sender and must not
/// be treated as proof of the actual sender or as authority to release a gate.
pub fn enable_kernel_sender_credentials(socket: &UnixDatagram) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    // SAFETY: the socket and scalar option buffer remain live for setsockopt.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enabled as *const libc::c_int).cast(),
            mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive a readiness marker with kernel-validated, potentially supplied credentials.
/// A sufficiently privileged sender can nominate another PID. These credentials
/// alone do not authenticate the sender or authorize a gate release.
pub fn receive_kernel_sender(socket: &UnixDatagram) -> io::Result<libc::ucred> {
    let mut enabled: libc::c_int = 0;
    let mut option_len = mem::size_of_val(&enabled) as libc::socklen_t;
    // SAFETY: the option buffer and length remain valid for getsockopt.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&mut enabled as *mut libc::c_int).cast(),
            &mut option_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if option_len as usize != mem::size_of_val(&enabled) || enabled != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enable kernel credentials before starting the sender",
        ));
    }
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 32];
    // SAFETY: zero is a valid initial msghdr; buffers remain live for recvmsg.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control);
    // SAFETY: all message pointers and buffers are valid for this call.
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut credentials = None;
    let mut malformed = false;
    let mut received_fds = Vec::new();
    // SAFETY: recvmsg initialized ancillary data and the CMSG macros bound iteration.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            let len = (*header).cmsg_len;
            let base = libc::CMSG_LEN(0) as usize;
            if (*header).cmsg_level != libc::SOL_SOCKET || len < base {
                malformed = true;
            } else if (*header).cmsg_type == libc::SCM_CREDENTIALS {
                if len != libc::CMSG_LEN(mem::size_of::<libc::ucred>() as u32) as usize
                    || credentials.is_some()
                {
                    malformed = true;
                } else {
                    credentials = Some(
                        libc::CMSG_DATA(header)
                            .cast::<libc::ucred>()
                            .read_unaligned(),
                    );
                }
            } else if (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = len - base;
                for index in 0..bytes / mem::size_of::<libc::c_int>() {
                    received_fds.push(OwnedFd::from_raw_fd(
                        libc::CMSG_DATA(header)
                            .cast::<libc::c_int>()
                            .add(index)
                            .read_unaligned(),
                    ));
                }
                malformed = true;
            } else {
                malformed = true;
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if count != 1
        || byte != b"R"[0]
        || malformed
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid helper readiness message",
        ));
    }
    let credentials = credentials.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing kernel sender credentials",
        )
    })?;
    if credentials.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sender is not visible in receiver PID namespace",
        ));
    }
    Ok(credentials)
}

/// A pidfd explicitly supplied by a trusted, gated helper.
/// This retains a process identity, but not wait ownership, tracing rights,
/// cgroup placement, executable identity or gate-release authorization.
/// Retaining a pidfd does not prevent reuse of its numeric PID after reaping.
#[must_use]
pub struct RetainedHelper {
    pidfd: OwnedFd,
    outer_pid: u32,
}

impl RetainedHelper {
    /// Duplicate and validate a retained pidfd without consuming the original
    /// recovery handle. This does not authenticate its sender.
    pub(crate) fn duplicate_for_trace(pidfd: BorrowedFd<'_>, target: u32) -> io::Result<Self> {
        verify_pidfd_target(&pidfd, target)?;
        Ok(Self {
            pidfd: pidfd.try_clone_to_owned()?,
            outer_pid: target,
        })
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Return the numeric PID observed at receipt, not a stable identity.
    ///
    /// The PID can be reused after the process is reaped, even while the
    /// pidfd remains open. Do not use it for PID-based operations unless
    /// independent exclusive child ownership prevents reaping and reuse for
    /// the entire operation. Prefer operations performed through the pidfd.
    pub fn outer_pid(&self) -> u32 {
        self.outer_pid
    }
}

/// Retain a transferred helper pidfd and acknowledge receipt.
///
/// # Safety
/// The caller must exclusively control the private sender endpoint and know
/// that only its trusted helper can send the descriptor. The helper must be
/// blocked and live until acknowledgement. The caller must retain independent
/// recovery and verify process containment and exec separately; this operation
/// does not authenticate SCM_CREDENTIALS or authorize execution.
pub unsafe fn receive_helper_pidfd_and_ack(socket: &UnixDatagram) -> io::Result<RetainedHelper> {
    let pidfd = receive(socket)?;
    let pid = pidfd_target(&pidfd)?;
    if socket.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "helper pidfd acknowledgement failed",
        ));
    }
    Ok(RetainedHelper {
        pidfd,
        outer_pid: pid,
    })
}

/// Send one pidfd and a one-byte protocol marker over a connected datagram.
pub fn send(socket: &UnixDatagram, pidfd: BorrowedFd<'_>) -> io::Result<()> {
    send_descriptor(socket, pidfd)
}

/// Send a descriptor over a private, authenticated channel. The receiver must
/// independently validate its identity and retain authority on all failures.
pub(crate) fn send_descriptor(socket: &UnixDatagram, descriptor: BorrowedFd<'_>) -> io::Result<()> {
    let mut byte = b'P';
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    // SAFETY: zero is a valid initial msghdr; buffers remain live for sendmsg.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as u32) } as usize;
    // SAFETY: control storage is aligned and large enough for one descriptor.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as usize;
        libc::CMSG_DATA(cmsg)
            .cast::<libc::c_int>()
            .write_unaligned(descriptor.as_raw_fd());
        if libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive exactly one descriptor without leaking descriptors on malformed input.
pub fn receive(socket: &UnixDatagram) -> io::Result<OwnedFd> {
    let fd = receive_descriptor(socket)?;
    // Signal 0 validates this is a pidfd without affecting the target process.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Receive one descriptor without authenticating its sender or identity.
pub(crate) fn receive_descriptor(socket: &UnixDatagram) -> io::Result<OwnedFd> {
    receive_descriptor_retaining(socket).map_err(|failure| failure.error)
}

/// A malformed custody transfer retains every descriptor installed by recvmsg.
/// This does not authenticate any descriptor or establish recovery authority.
#[derive(Debug)]
#[must_use = "retain received descriptors until independent custody is established"]
pub struct DescriptorReceiveError {
    pub error: io::Error,
    pub descriptors: Vec<OwnedFd>,
}

pub fn receive_descriptor_retaining(
    socket: &UnixDatagram,
) -> Result<OwnedFd, DescriptorReceiveError> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 32];
    // SAFETY: zero is a valid initial msghdr; buffers remain live for recvmsg.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control);
    // SAFETY: all message pointers and buffers are valid for this call.
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if count < 0 {
        return Err(DescriptorReceiveError {
            error: io::Error::last_os_error(),
            descriptors: Vec::new(),
        });
    }
    let mut fds = Vec::new();
    let mut invalid_control = false;
    let mut rights_headers = 0usize;
    // SAFETY: recvmsg initialized the ancillary buffer and CMSG macros bound iteration.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            let len = (*header).cmsg_len;
            let base = libc::CMSG_LEN(0) as usize;
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
                && len >= base
            {
                rights_headers += 1;
                let bytes = len - base;
                invalid_control |= bytes == 0 || bytes % mem::size_of::<libc::c_int>() != 0;
                for index in 0..bytes / mem::size_of::<libc::c_int>() {
                    let fd = libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .add(index)
                        .read_unaligned();
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            } else {
                invalid_control = true;
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if count != 1
        || byte != b'P'
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || invalid_control
        || rights_headers != 1
        || fds.len() != 1
    {
        return Err(DescriptorReceiveError {
            error: io::Error::new(io::ErrorKind::InvalidData, "invalid descriptor transfer"),
            descriptors: fds,
        });
    }
    Ok(fds.pop().unwrap())
}

/// Send a pidfd and wait for confirmation that the receiving process retained it.
/// The connected socket must be private to the intended peers, and its read
/// and write deadlines must be set by the caller. An acknowledgement does not
/// prove placement, tracing, or permission to release the execution gate.
pub fn send_and_wait(socket: &UnixDatagram, pidfd: BorrowedFd<'_>) -> io::Result<()> {
    send(socket, pidfd)?;
    receive_ack(socket)
}

pub(crate) fn receive_ack(socket: &UnixDatagram) -> io::Result<()> {
    let mut reply = [0; 1];
    // MSG_TRUNC returns the full datagram length so a valid prefix with extra
    // bytes cannot be mistaken for an exact acknowledgement.
    let length = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            reply.as_mut_ptr().cast(),
            reply.len(),
            libc::MSG_TRUNC,
        )
    };
    if length < 0 {
        return Err(io::Error::last_os_error());
    }
    if length != 1 || reply[0] != b'A' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid pidfd acknowledgement",
        ));
    }
    Ok(())
}

/// Retain a transferred pidfd and acknowledge receipt to the sender.
/// The caller must exclusively own the channel and retain the result until
/// cleanup is complete. A failed acknowledgement must not authorize release.
pub fn receive_and_ack(socket: &UnixDatagram) -> io::Result<OwnedFd> {
    let pidfd = receive(socket)?;
    if socket.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "pidfd acknowledgement failed",
        ));
    }
    Ok(pidfd)
}

/// Verify peer credentials and target identity before acknowledging transfer.
/// Socket-pair inheritance and PID reuse restrictions of the verification
/// functions still apply; this is not by itself release authorization.
pub fn receive_verified_and_ack(
    socket: &UnixDatagram,
    peer_pid: libc::pid_t,
    peer_uid: libc::uid_t,
    target_pid: u32,
) -> io::Result<OwnedFd> {
    verify_peer(socket, peer_pid, peer_uid)?;
    let pidfd = receive(socket)?;
    verify_pidfd_target(&pidfd, target_pid)?;
    if socket.send(b"A")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "pidfd acknowledgement failed",
        ));
    }
    Ok(pidfd)
}

/// Verify the credentials recorded when the peer endpoint was connected.
/// For socket pairs created before fork, these are the creating process, not
/// necessarily the process currently holding the peer. The caller must ensure
/// the endpoint was not inherited or passed to another process after connection.
pub fn verify_peer(
    socket: &UnixDatagram,
    expected_pid: libc::pid_t,
    expected_uid: libc::uid_t,
) -> io::Result<()> {
    let mut credentials: libc::ucred = unsafe { mem::zeroed() };
    let mut length = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials and length point to valid writable storage.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != mem::size_of::<libc::ucred>()
        || credentials.pid != expected_pid
        || credentials.uid != expected_uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "watchdog peer credentials do not match",
        ));
    }
    Ok(())
}

/// Verify that a received pidfd names the expected live PID in this namespace.
/// The caller must exclusively own the unreaped child so its PID cannot be
/// reused. Missing procfs, an exited target, and ambiguous entries fail closed.
pub fn verify_pidfd_target(pidfd: &impl AsFd, expected_pid: u32) -> io::Result<()> {
    if pidfd_target(pidfd)? != expected_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pidfd target does not match expected child",
        ));
    }
    Ok(())
}

pub(crate) fn pidfd_target(pidfd: &impl AsFd) -> io::Result<u32> {
    use std::io::Read;
    let path = format!("/proc/self/fdinfo/{}", pidfd.as_fd().as_raw_fd());
    let mut contents = String::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_string(&mut contents)?;
    if contents.len() > 4096 {
        return Err(io::Error::other("pidfd metadata too large"));
    }
    let mut found = None;
    for line in contents.lines() {
        if let Some(value) = line.strip_prefix("Pid:") {
            if found.is_some() {
                return Err(io::Error::other("ambiguous pidfd target"));
            }
            found = value.trim().parse::<u32>().ok();
            if found.is_none() {
                return Err(io::Error::other("invalid pidfd target"));
            }
        }
    }
    found.filter(|pid| *pid != 0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "pidfd target is missing or not visible",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_duplicate_rejects_bad_identity_and_preserves_original() -> io::Result<()> {
        use std::os::fd::FromRawFd;
        let invalid = tempfile::tempfile()?;
        assert!(RetainedHelper::duplicate_for_trace(invalid.as_fd(), std::process::id()).is_err());
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        assert!(
            RetainedHelper::duplicate_for_trace(identity.as_fd(), std::process::id() + 1).is_err()
        );
        let duplicate = RetainedHelper::duplicate_for_trace(identity.as_fd(), std::process::id())?;
        verify_pidfd_target(&identity, std::process::id())?;
        verify_pidfd_target(&duplicate.as_fd(), std::process::id())?;
        drop(duplicate);
        verify_pidfd_target(&identity, std::process::id())?;
        let mut child = std::process::Command::new("/bin/true").spawn()?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        if raw < 0 {
            let _ = child.wait();
            return Err(io::Error::last_os_error());
        }
        let dead = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let pid = child.id();
        child.wait()?;
        assert!(RetainedHelper::duplicate_for_trace(dead.as_fd(), pid).is_err());
        Ok(())
    }

    #[test]
    fn generic_descriptor_transfer_preserves_open_file_description() {
        use std::io::{Read, Seek, SeekFrom, Write};
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"retained").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        send_descriptor(&sender, file.as_fd()).unwrap();
        let fd = receive_descriptor(&receiver).unwrap();
        let mut retained = std::fs::File::from(fd);
        let mut text = String::new();
        retained.read_to_string(&mut text).unwrap();
        assert_eq!(text, "retained");
        assert_eq!(file.stream_position().unwrap(), 8);
    }

    #[test]
    fn malformed_custody_transfer_retains_installed_lock_descriptors() -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let run = crate::test_process::run_isolated(
            "supervisor_transfer::tests::malformed_custody_transfer_retains_installed_lock_descriptors",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }

        for (marker, count, truncated) in [(b'X', 1, false), (b'P', 2, false), (b'P', 80, true)] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("lock");
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert_eq!(
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            let (receiver, sender) = UnixDatagram::pair().unwrap();
            let mut byte = marker;
            let mut iov = libc::iovec {
                iov_base: (&mut byte as *mut u8).cast(),
                iov_len: 1,
            };
            let mut control = vec![0usize; 128];
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen =
                unsafe { libc::CMSG_SPACE((count * mem::size_of::<libc::c_int>()) as u32) }
                    as usize;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len =
                    libc::CMSG_LEN((count * mem::size_of::<libc::c_int>()) as u32) as usize;
                for index in 0..count {
                    libc::CMSG_DATA(cmsg)
                        .cast::<libc::c_int>()
                        .add(index)
                        .write_unaligned(file.as_raw_fd());
                }
                assert_eq!(
                    libc::sendmsg(sender.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                    1
                );
            }
            let failure = receive_descriptor_retaining(&receiver).unwrap_err();
            assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
            assert!(!failure.descriptors.is_empty());
            for descriptor in &failure.descriptors {
                assert_ne!(
                    unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) }
                        & libc::FD_CLOEXEC,
                    0
                );
            }
            if truncated {
                assert!(failure.descriptors.len() < count);
            } else {
                assert_eq!(failure.descriptors.len(), count);
            }
            drop(file);
            let contender = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(&path)
                .unwrap();
            assert_eq!(
                unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                -1
            );
            assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
            drop(failure);
            assert_eq!(
                unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
        }
        run.finish()
    }

    #[test]
    fn custody_transfer_rejects_unexpected_kernel_credentials_and_retains_lock() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "supervisor_transfer::tests::custody_transfer_rejects_unexpected_kernel_credentials_and_retains_lock",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lock");
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        let enabled: libc::c_int = 1;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    receiver.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PASSCRED,
                    (&enabled as *const libc::c_int).cast(),
                    mem::size_of_val(&enabled) as libc::socklen_t,
                )
            },
            0
        );
        send_descriptor(&sender, file.as_fd()).unwrap();
        let failure = receive_descriptor_retaining(&receiver).unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(failure.descriptors.len(), 1);
        drop(file);
        let contender = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(
            unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        drop(failure);
        assert_eq!(
            unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        run.finish()
    }

    #[test]
    fn pidfd_receiver_rejects_transferred_regular_file() {
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        let file = tempfile::tempfile().unwrap();
        send_descriptor(&sender, file.as_fd()).unwrap();
        assert!(receive(&receiver).is_err());
    }

    #[test]
    fn kernel_sender_reports_actual_sender_not_socketpair_creator() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        if std::env::var_os("BACKWRAP_SENDER_TEST_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_transfer::tests::kernel_sender_reports_actual_sender_not_socketpair_creator"])
                .env("BACKWRAP_SENDER_TEST_CHILD", "1").output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        enable_kernel_sender_credentials(&receiver).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let fd = sender.as_raw_fd();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf R >&\"$BACKWRAP_TEST_FD\""])
            .env("BACKWRAP_TEST_FD", fd.to_string());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let credentials = receive_kernel_sender(&receiver).unwrap();
        assert_eq!(credentials.pid as u32, child.id());
        assert!(child.wait().unwrap().success());
    }

    #[test]
    #[ignore = "requires CAP_SYS_ADMIN in a disposable guest"]
    fn privileged_sender_can_nominate_another_pid() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        const CHILD: &str = "BACKWRAP_SPOOF_CREDENTIALS_CHILD";
        if let Some(fd) = std::env::var_os(CHILD) {
            let fd: i32 = fd.to_str().unwrap().parse().unwrap();
            let nominated: libc::pid_t = std::env::var("BACKWRAP_NOMINATED_PID")
                .unwrap()
                .parse()
                .unwrap();
            let mut byte = b"R"[0];
            let mut iov = libc::iovec {
                iov_base: (&mut byte as *mut u8).cast(),
                iov_len: 1,
            };
            let mut control = [0usize; 16];
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen =
                unsafe { libc::CMSG_SPACE(mem::size_of::<libc::ucred>() as u32) } as usize;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_CREDENTIALS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::ucred>() as u32) as usize;
                libc::CMSG_DATA(cmsg)
                    .cast::<libc::ucred>()
                    .write_unaligned(libc::ucred {
                        pid: nominated,
                        uid: libc::getuid(),
                        gid: libc::getgid(),
                    });
                assert_eq!(
                    libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL),
                    1,
                    "{}",
                    io::Error::last_os_error()
                );
            }
            return;
        }
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        enable_kernel_sender_credentials(&receiver).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let fd = sender.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "supervisor_transfer::tests::privileged_sender_can_nominate_another_pid",
                "--ignored",
            ])
            .env(CHILD, fd.to_string())
            .env("BACKWRAP_NOMINATED_PID", std::process::id().to_string());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let credentials = receive_kernel_sender(&receiver).unwrap();
        assert_eq!(credentials.pid as u32, std::process::id());
        assert_ne!(credentials.pid as u32, child.id());
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn kernel_sender_rejects_bad_marker_and_extra_bytes() {
        let (receiver, _sender) = UnixDatagram::pair().unwrap();
        assert_eq!(
            receive_kernel_sender(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        for message in [&b"X"[..], &b"RR"[..], &b""[..]] {
            let (receiver, sender) = UnixDatagram::pair().unwrap();
            enable_kernel_sender_credentials(&receiver).unwrap();
            sender.send(message).unwrap();
            assert_eq!(
                receive_kernel_sender(&receiver).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn trusted_pidfd_transfer_retains_actual_process_identity() {
        use std::process::Command;
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        // SAFETY: this test exclusively owns the live unreaped child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let sender_thread = std::thread::spawn(move || send_and_wait(&sender, identity.as_fd()));
        // SAFETY: only the test-owned sender can use the private endpoint.
        let retained = unsafe { receive_helper_pidfd_and_ack(&receiver) }.unwrap();
        assert_eq!(retained.outer_pid(), child.id());
        assert!(sender_thread.join().unwrap().is_ok());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn malformed_helper_pidfd_is_not_acknowledged() {
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        sender.send(b"R").unwrap();
        // SAFETY: this test exclusively owns both endpoints.
        assert!(unsafe { receive_helper_pidfd_and_ack(&receiver) }.is_err());
        let mut reply = [0];
        assert!(sender.recv(&mut reply).is_err());
    }

    #[test]
    #[ignore = "requires a disposable guest with user and PID namespaces"]
    fn helper_pidfd_crosses_nested_pid_namespace() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        const CHILD: &str = "BACKWRAP_NESTED_PIDFD_CHILD";
        if let Some(fd) = std::env::var_os(CHILD) {
            let fd: i32 = fd.to_str().unwrap().parse().unwrap();
            // SAFETY: this test process owns the inherited private endpoint.
            let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
            // SAFETY: zero selects the current process and pidfd_open returns a new fd.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
            assert!(raw >= 0, "{}", io::Error::last_os_error());
            let identity = unsafe { OwnedFd::from_raw_fd(raw as i32) };
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            send_and_wait(&socket, identity.as_fd()).unwrap();
            return;
        }
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let fd = sender.as_raw_fd();
        let mut command = Command::new("/usr/bin/unshare");
        command
            .args(["--user", "--map-root-user", "--pid", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_transfer::tests::helper_pidfd_crosses_nested_pid_namespace",
                "--ignored",
            ])
            .env(CHILD, fd.to_string());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut wrapper = command.spawn().unwrap();
        // SAFETY: this test exclusively owns the channel and trusted child.
        let retained = unsafe { receive_helper_pidfd_and_ack(&receiver) }.unwrap();
        assert_ne!(retained.outer_pid(), wrapper.id());
        assert!(wrapper.wait().unwrap().success());
    }

    #[test]
    #[ignore = "requires a disposable guest with user and PID namespaces"]
    fn kernel_sender_reports_outer_pid_for_nested_pid_namespace() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        enable_kernel_sender_credentials(&receiver).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let fd = sender.as_raw_fd();
        let mut command = Command::new("/usr/bin/unshare");
        command
            .args([
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "/bin/sh",
                "-c",
                "printf R >&\"$BACKWRAP_TEST_FD\"; sleep 2",
            ])
            .env("BACKWRAP_TEST_FD", fd.to_string());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut wrapper = command.spawn().unwrap();
        let credentials = receive_kernel_sender(&receiver).unwrap();
        assert_ne!(credentials.pid as u32, wrapper.id());
        let status = std::fs::read_to_string(format!("/proc/{}/status", credentials.pid)).unwrap();
        let nspid = status
            .lines()
            .find(|line| line.starts_with("NSpid:"))
            .unwrap();
        assert_eq!(nspid.split_whitespace().last(), Some("1"));
        assert!(wrapper.wait().unwrap().success());
    }

    #[test]
    fn kernel_sender_rejects_and_closes_unexpected_descriptors() {
        use std::os::fd::AsFd;
        use std::process::Command;
        if std::env::var_os("BACKWRAP_FD_REJECTION_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor_transfer::tests::kernel_sender_rejects_and_closes_unexpected_descriptors"])
                .env("BACKWRAP_FD_REJECTION_CHILD", "1").output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        enable_kernel_sender_credentials(&receiver).unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        send(&sender, file.as_fd()).unwrap();
        assert_eq!(
            receive_kernel_sender(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let after = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(before, after);
    }
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn transferred_pidfd_still_targets_exact_child() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        // SAFETY: this test is the sole owner and waiter for the child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        send(&sender, identity.as_fd()).unwrap();
        let received = receive(&receiver).unwrap();
        verify_pidfd_target(&received, child.id()).unwrap();
        assert_eq!(
            verify_pidfd_target(&received, child.id() + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(identity);
        // SAFETY: received is the pidfd transferred above.
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    received.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn rejects_message_without_descriptor_and_non_pidfd() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        sender.send(b"P").unwrap();
        assert_eq!(
            receive(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        use std::os::fd::AsFd;
        let file = std::fs::File::open("/dev/null").unwrap();
        send(&sender, file.as_fd()).unwrap();
        assert!(receive(&receiver).is_err());
    }

    #[test]
    fn acknowledged_transfer_retains_pidfd_until_receiver_drops_it() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        // SAFETY: this test is the sole owner and waiter for the child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let thread = std::thread::spawn(move || receive_and_ack(&receiver).unwrap());
        send_and_wait(&sender, identity.as_fd()).unwrap();
        let received = thread.join().unwrap();
        drop(identity);
        // SAFETY: this is the transferred pidfd retained by the receiver.
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    received.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn invalid_acknowledgement_is_rejected() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        // SAFETY: this test is the sole owner and waiter for the child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let thread = std::thread::spawn(move || {
            let _fd = receive(&receiver).unwrap();
            receiver.send(b"no").unwrap();
        });
        assert_eq!(
            send_and_wait(&sender, identity.as_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        thread.join().unwrap();
        identity.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn peer_credentials_reject_wrong_identity() {
        let (sender, _) = UnixDatagram::pair().unwrap();
        // SAFETY: these getters have no preconditions.
        let (pid, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
        verify_peer(&sender, pid, uid).unwrap();
        assert_eq!(
            verify_peer(&sender, pid + 1, uid).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn verified_transfer_acknowledges_only_matching_target() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        // SAFETY: this test is the sole owner and waiter for the child.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let pid = child.id();
        let thread = std::thread::spawn(move || {
            // SAFETY: these getters have no preconditions.
            let (peer, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
            receive_verified_and_ack(&receiver, peer, uid, pid).unwrap()
        });
        send_and_wait(&sender, identity.as_fd()).unwrap();
        let retained = thread.join().unwrap();
        verify_pidfd_target(&retained, child.id()).unwrap();
        identity.kill().unwrap();
        child.wait().unwrap();
    }
}
