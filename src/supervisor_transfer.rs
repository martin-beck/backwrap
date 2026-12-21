// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Single-message pidfd transfer; this module does not authorize gate release.
//! Callers must configure socket deadlines and authenticate the peer.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;

/// Send one pidfd and a one-byte protocol marker over a connected datagram.
pub fn send(socket: &UnixDatagram, pidfd: BorrowedFd<'_>) -> io::Result<()> {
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
            .write_unaligned(pidfd.as_raw_fd());
        if libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive exactly one descriptor without leaking descriptors on malformed input.
pub fn receive(socket: &UnixDatagram) -> io::Result<OwnedFd> {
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
    let mut fds = Vec::new();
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
                let bytes = len - base;
                for index in 0..bytes / mem::size_of::<libc::c_int>() {
                    let fd = libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .add(index)
                        .read_unaligned();
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if count != 1
        || byte != b'P'
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || fds.len() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid pidfd transfer",
        ));
    }
    let fd = fds.pop().unwrap();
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

/// Send a pidfd and wait for confirmation that the receiving process retained it.
/// The connected socket must be private to the intended peers, and its read
/// and write deadlines must be set by the caller. An acknowledgement does not
/// prove placement, tracing, or permission to release the execution gate.
pub fn send_and_wait(socket: &UnixDatagram, pidfd: BorrowedFd<'_>) -> io::Result<()> {
    send(socket, pidfd)?;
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
pub fn verify_pidfd_target(pidfd: &OwnedFd, expected_pid: u32) -> io::Result<()> {
    use std::io::Read;
    let path = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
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
    if found != Some(expected_pid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pidfd target does not match expected child",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
