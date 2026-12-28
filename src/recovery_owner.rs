// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Separate retained receiver for a fenced custodian handoff.
//! This is not an authenticated or independently supervised production owner.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::recovery_handoff::CheckedFencedHandoff;

/// A separate owner and its private setup, handoff and status endpoints.
/// Retain and independently supervise this child across all outcomes.
pub struct RecoveryOwnerProcess {
    child: Child,
    setup: UnixDatagram,
    handoff: UnixDatagram,
    status: UnixDatagram,
}

impl RecoveryOwnerProcess {
    /// Spawn an owner before the custodian and wait for no authority signal.
    ///
    /// # Safety
    /// Authenticate the executable and protect all endpoints, journal paths,
    /// process identities and fd inheritance. Retain independent recovery.
    pub unsafe fn spawn(
        executable: &Path,
        root: &Path,
        nonce: [u8; 16],
        timeout: Duration,
    ) -> io::Result<Self> {
        if !root.is_absolute() || timeout.as_secs() == 0 || timeout.as_secs() > 3600 {
            return Err(io::Error::other("invalid owner configuration"));
        }
        let (setup, child_setup) = UnixDatagram::pair()?;
        let (handoff, child_handoff) = UnixDatagram::pair()?;
        crate::supervisor_transfer::enable_kernel_sender_credentials(&child_handoff)?;
        let (status, child_status) = UnixDatagram::pair()?;
        status.set_read_timeout(Some(timeout))?;
        let raw = [
            child_setup.as_raw_fd(),
            child_handoff.as_raw_fd(),
            child_status.as_raw_fd(),
        ];
        let encoded: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut command = Command::new(executable);
        command
            .args(raw.iter().map(ToString::to_string))
            .arg(root)
            .arg(encoded)
            .arg(timeout.as_secs().to_string())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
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
                for fd in raw {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        Ok(Self {
            child,
            setup,
            handoff,
            status,
        })
    }

    /// Endpoint to pass to the separately protected custodian.
    pub fn handoff(&self) -> &UnixDatagram {
        &self.handoff
    }

    /// Transfer the retained custodian identity over the private setup channel.
    pub fn set_custodian(&self, identity: &OwnedFd) -> io::Result<()> {
        use std::os::fd::AsFd;
        crate::supervisor_transfer::send_descriptor(&self.setup, identity.as_fd())
    }

    /// Observe one diagnostic status byte; never grants execution or recovery.
    pub fn status(&self) -> io::Result<u8> {
        let mut byte = [0];
        if self.status.recv(&mut byte)? != 1 {
            return Err(io::Error::other("invalid owner status"));
        }
        Ok(byte[0])
    }

    /// Duplicate the protected observation endpoint for an independent monitor.
    pub fn duplicate_status(&self) -> io::Result<UnixDatagram> {
        self.status.try_clone()
    }

    /// Retain the process handle for independent supervision and cleanup.
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Transfer the retained endpoints without terminating the owner.
    pub fn into_parts(self) -> (Child, UnixDatagram, UnixDatagram, UnixDatagram) {
        (self.child, self.setup, self.handoff, self.status)
    }
}

fn report(socket: &UnixDatagram, byte: u8) {
    let _ = unsafe {
        libc::send(
            socket.as_raw_fd(),
            (&byte as *const u8).cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
}

fn hold<T>(value: T) -> ! {
    loop {
        std::thread::park();
        std::hint::black_box(&value);
    }
}

/// Receive the retained custodian identity and then its fenced journal bundle.
/// A successful observation holds the original descriptors across custodian
/// death. An invalid or lost transfer remains unresolved; no response grants
/// execution, recovery publication, rollback or cleanup authority.
///
/// # Safety
/// Protect the private sockets, sender, journal paths and all aliases. The
/// caller must independently supervise this process and recover on its loss.
/// Credentials and pidfds are consistency checks, not same-user authentication.
pub unsafe fn receive_and_supervise(
    setup: UnixDatagram,
    handoff: UnixDatagram,
    status: UnixDatagram,
    root: &Path,
    nonce: [u8; 16],
    timeout: Duration,
) -> ! {
    if timeout.is_zero() || !root.is_absolute() {
        report(&status, b"E"[0]);
        hold((setup, handoff, status));
    }
    if setup.set_read_timeout(Some(timeout)).is_err() {
        report(&status, b"E"[0]);
        hold((setup, handoff, status));
    }
    let identity = match crate::supervisor_transfer::receive_descriptor_retaining(&setup) {
        Ok(identity) => identity,
        Err(error) => {
            report(&status, b"E"[0]);
            hold((error, setup, handoff, status));
        }
    };
    report(&status, b"R"[0]);
    let received = loop {
        match unsafe {
            crate::recovery_handoff::receive_checked_fenced(
                &handoff,
                nonce,
                &identity,
                libc::geteuid(),
                timeout,
            )
        } {
            CheckedFencedHandoff::Rejected(error)
                if error.error.kind() == io::ErrorKind::TimedOut
                    && error.descriptors.is_empty() =>
            {
                match crate::recovery_supervision::wait_exited(&identity, Duration::ZERO) {
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                    _ => {
                        report(&status, b"E"[0]);
                        hold((identity, setup, handoff, status));
                    }
                }
            }
            outcome => break outcome,
        }
    };
    let outcome = match received {
        CheckedFencedHandoff::Observed(observed) => {
            match unsafe { observed.validate_boundary(root) } {
                Ok(()) => CheckedFencedHandoff::Observed(observed),
                Err(error) => CheckedFencedHandoff::Rejected(observed.reject(error)),
            }
        }
        rejected => rejected,
    };
    if matches!(outcome, CheckedFencedHandoff::Rejected(_)) {
        report(&status, b"E"[0]);
        hold((outcome, identity, setup, handoff, status));
    }
    report(&status, b"O"[0]);
    loop {
        match crate::recovery_supervision::wait_exited(&identity, timeout) {
            Ok(()) => {
                report(&status, b"D"[0]);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
            Err(_) => {
                report(&status, b"E"[0]);
                break;
            }
        }
    }
    hold((outcome, identity, setup, handoff, status));
}

/// Internal entry point for a caller-protected descriptor setup.
///
/// # Safety
/// Only an authenticated launcher may provide the inherited descriptors,
/// nonce, path and timeout; an independent owner must supervise this process.
pub unsafe fn child_main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let parse_fd = |value: Option<std::ffi::OsString>| -> io::Result<i32> {
        value
            .and_then(|value| value.into_string().ok())
            .ok_or_else(|| io::Error::other("missing descriptor"))?
            .parse::<i32>()
            .map_err(io::Error::other)
    };
    let setup_fd = parse_fd(args.next())?;
    let handoff_fd = parse_fd(args.next())?;
    let status_fd = parse_fd(args.next())?;
    let mut fds = [setup_fd, handoff_fd, status_fd];
    fds.sort_unstable();
    if fds[0] < 3 || fds.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(io::Error::other("invalid or duplicate descriptors"));
    }
    let root = args
        .next()
        .ok_or_else(|| io::Error::other("missing journal path"))?;
    let nonce = args
        .next()
        .ok_or_else(|| io::Error::other("missing nonce"))?;
    let nonce = nonce
        .into_string()
        .map_err(|_| io::Error::other("invalid nonce"))?;
    if nonce.len() != 32 || !nonce.is_ascii() {
        return Err(io::Error::other("invalid nonce"));
    }
    let mut decoded = [0; 16];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&nonce[index * 2..index * 2 + 2], 16).map_err(io::Error::other)?;
    }
    let timeout = args
        .next()
        .ok_or_else(|| io::Error::other("missing timeout"))?;
    let timeout = timeout
        .into_string()
        .map_err(|_| io::Error::other("invalid timeout"))?
        .parse::<u64>()
        .map_err(io::Error::other)?;
    if args.next().is_some() || timeout == 0 || timeout > 3600 {
        return Err(io::Error::other("invalid arguments"));
    }
    let setup = unsafe { UnixDatagram::from_raw_fd(setup_fd) };
    let handoff = unsafe { UnixDatagram::from_raw_fd(handoff_fd) };
    let status = unsafe { UnixDatagram::from_raw_fd(status_fd) };
    unsafe {
        receive_and_supervise(
            setup,
            handoff,
            status,
            Path::new(&root),
            decoded,
            Duration::from_secs(timeout),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_rejects_invalid_configuration_before_starting_process() {
        for (root, timeout) in [
            (Path::new("relative"), Duration::from_secs(1)),
            (Path::new("/tmp"), Duration::ZERO),
            (Path::new("/tmp"), Duration::from_secs(3601)),
        ] {
            assert!(
                unsafe {
                    RecoveryOwnerProcess::spawn(Path::new("/missing"), root, [0; 16], timeout)
                }
                .is_err()
            );
        }
    }

    #[test]
    fn disconnected_status_is_nonblocking_and_ignored() -> io::Result<()> {
        let (sender, receiver) = UnixDatagram::pair()?;
        drop(receiver);
        report(&sender, b"E"[0]);
        Ok(())
    }
}
