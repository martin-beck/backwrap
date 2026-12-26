// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Exclusive gate release primitive. This is not a process supervisor.

use std::io::{self, Write};

const READY_PREFIX: [u8; 4] = *b"BWR2";
const READY_LEN: usize = 12;

/// Send a versioned readiness request for the previously transferred PID.
/// This consistency marker does not authenticate the sender or prove tracing.
pub fn send_ready(
    peer: &mut std::os::unix::net::UnixStream,
    pid: u32,
    gate_fd: i32,
) -> io::Result<()> {
    if pid == 0 || gate_fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper pid or gate descriptor",
        ));
    }
    let mut frame = [0; READY_LEN];
    frame[..4].copy_from_slice(&READY_PREFIX);
    frame[4..8].copy_from_slice(&pid.to_be_bytes());
    frame[8..].copy_from_slice(&gate_fd.to_be_bytes());
    peer.write_all(&frame)
}

/// A terminal decision on a single owned gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Pending,
    Revoked,
    Released,
    Ambiguous,
}

/// Owns the sole gate writer. The caller must enforce sole ownership outside
/// this type and serialize peer liveness and release decisions in one loop.
pub struct Gate<W: Write> {
    writer: Option<W>,
    decision: GateDecision,
}

/// A pre-release decision made by the process holding the only gate writer.
/// Peer death wins over a simultaneous release request.
pub fn decide_release<W: Write>(
    gate: &mut Gate<W>,
    peer: &std::os::unix::net::UnixStream,
    prerequisites: ReleasePrerequisites,
    expected_pid: u32,
    timeout: std::time::Duration,
) -> io::Result<()> {
    decide_release_with(gate, peer, prerequisites, expected_pid, timeout, |_| Ok(()))
}

/// Check independently observed launch state after readiness and before release.
/// The callback must fail closed; it does not itself authenticate the peer.
/// A callback that returns after the deadline cannot release the gate. The
/// deadline cannot interrupt a callback that blocks, and independent recovery
/// is required if the callback or the process does not return.
/// If it unwinds, revocation is attempted before resuming the original panic.
/// Abort-mode panics and process termination require independent recovery.
pub fn decide_release_with<W: Write>(
    gate: &mut Gate<W>,
    peer: &std::os::unix::net::UnixStream,
    prerequisites: ReleasePrerequisites,
    expected_pid: u32,
    timeout: std::time::Duration,
    verify: impl FnOnce(i32) -> io::Result<()>,
) -> io::Result<()> {
    decide_release_with_writer(gate, peer, prerequisites, expected_pid, timeout, |fd, _| {
        verify(fd)
    })
}

/// Like `decide_release_with`, exposing only a borrowed pending writer to the
/// verification callback. The callback must not write or duplicate it.
pub(crate) fn decide_release_with_writer<W: Write>(
    gate: &mut Gate<W>,
    peer: &std::os::unix::net::UnixStream,
    prerequisites: ReleasePrerequisites,
    expected_pid: u32,
    timeout: std::time::Duration,
    verify: impl FnOnce(i32, &W) -> io::Result<()>,
) -> io::Result<()> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::time::Instant;
    if gate.decision() != GateDecision::Pending {
        return Err(io::Error::other("gate decision is already terminal"));
    }
    if let Err(error) = peer.set_nonblocking(true) {
        gate.revoke()?;
        return Err(error);
    }
    let started = Instant::now();
    let mut frame = [0; READY_LEN];
    let mut received = 0;
    if expected_pid == 0 {
        gate.revoke()?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper pid",
        ));
    }
    loop {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            gate.revoke()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "release request timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized descriptor entry.
        let result = unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 50) as i32) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            gate.revoke()?;
            return Err(error);
        }
        if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            gate.revoke()?;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "release peer disconnected",
            ));
        }
        if poll.revents & libc::POLLIN != 0 {
            match (&*peer).read(&mut frame[received..]) {
                Ok(0) => {
                    gate.revoke()?;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete release request",
                    ));
                }
                Ok(count) => {
                    received += count;
                    if received < READY_LEN {
                        continue;
                    }
                    let gate_fd = i32::from_be_bytes(frame[8..12].try_into().unwrap());
                    if frame[..4] != READY_PREFIX
                        || frame[4..8] != expected_pid.to_be_bytes()
                        || gate_fd < 3
                    {
                        gate.revoke()?;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "release request does not match helper identity",
                        ));
                    }
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        verify(gate_fd, gate.writer().expect("pending gate owns writer"))
                    })) {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            gate.revoke()?;
                            return Err(error);
                        }
                        Err(panic) => {
                            let _ = gate.revoke();
                            std::panic::resume_unwind(panic);
                        }
                    }
                    if started.elapsed() >= timeout {
                        gate.revoke()?;
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "release verification timed out",
                        ));
                    }
                    // Recheck HUP before writing, but peer death can race the
                    // write: a separate watchdog must clean up either way.
                    poll.revents = 0;
                    if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
                        gate.revoke()?;
                        return Err(io::Error::last_os_error());
                    }
                    if poll.revents
                        & (libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)
                        != 0
                    {
                        gate.revoke()?;
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "release peer disconnected or sent extra data",
                        ));
                    }
                    let result = gate.release(prerequisites);
                    if result.is_err() && gate.decision() == GateDecision::Pending {
                        gate.revoke()?;
                    }
                    return result;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    gate.revoke()?;
                    return Err(error);
                }
            }
        }
    }
}

/// Prerequisites established by the trusted owner before requesting release.
/// These are assertions by the caller, not independently verified evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePrerequisites {
    pub identity_retained: bool,
    pub placement_verified: bool,
    pub observer_attached: bool,
}

impl ReleasePrerequisites {
    fn complete(self) -> bool {
        self.identity_retained && self.placement_verified && self.observer_attached
    }
}

impl<W: Write> Gate<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: Some(writer),
            decision: GateDecision::Pending,
        }
    }

    pub fn decision(&self) -> GateDecision {
        self.decision
    }

    pub(crate) fn writer(&self) -> Option<&W> {
        self.writer.as_ref()
    }

    /// Close without writing. Revocation is valid only while no other writer
    /// exists and the caller has not already released the gate.
    pub fn revoke(&mut self) -> io::Result<()> {
        if self.decision != GateDecision::Pending {
            return Err(io::Error::other("gate decision is already terminal"));
        }
        self.writer.take();
        self.decision = GateDecision::Revoked;
        Ok(())
    }

    /// Write exactly one release byte. A write error is ambiguous: callers
    /// must perform post-release cleanup and retain state until quiescent.
    pub fn release(&mut self, prerequisites: ReleasePrerequisites) -> io::Result<()> {
        if self.decision != GateDecision::Pending {
            return Err(io::Error::other("gate decision is already terminal"));
        }
        if !prerequisites.complete() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "gate release prerequisites incomplete",
            ));
        }
        let mut writer = self.writer.take().expect("pending gate owns writer");
        self.decision = GateDecision::Ambiguous;
        writer.write_all(b"G")?;
        self.decision = GateDecision::Released;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: ReleasePrerequisites = ReleasePrerequisites {
        identity_retained: true,
        placement_verified: true,
        observer_attached: true,
    };

    #[test]
    fn release_is_once_only() {
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        gate.release(READY).unwrap();
        assert_eq!(gate.decision(), GateDecision::Released);
        assert!(gate.release(READY).is_err());
        assert!(gate.revoke().is_err());
        assert_eq!(bytes, b"G");
    }

    #[test]
    fn revoked_gate_cannot_release() {
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        gate.revoke().unwrap();
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(gate.release(READY).is_err());
        assert!(bytes.is_empty());
    }

    #[test]
    fn incomplete_prerequisites_never_release() {
        for missing in 0..3 {
            let mut bytes = Vec::new();
            let mut gate = Gate::new(&mut bytes);
            let mut prerequisites = READY;
            match missing {
                0 => prerequisites.identity_retained = false,
                1 => prerequisites.placement_verified = false,
                _ => prerequisites.observer_attached = false,
            }
            assert_eq!(
                gate.release(prerequisites).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(gate.decision(), GateDecision::Pending);
            gate.revoke().unwrap();
            assert!(bytes.is_empty());
        }
    }

    struct FailedWrite;
    impl Write for FailedWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("injected write failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_failure_is_ambiguous_and_terminal() {
        let mut gate = Gate::new(FailedWrite);
        assert!(gate.release(READY).is_err());
        assert_eq!(gate.decision(), GateDecision::Ambiguous);
        assert!(gate.release(READY).is_err());
        assert!(gate.revoke().is_err());
    }

    #[test]
    fn revocation_closes_the_only_pipe_writer() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut gate = Gate::new(writer);
        gate.revoke().unwrap();
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn release_sends_one_byte_then_closes_pipe() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut gate = Gate::new(writer);
        gate.release(READY).unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"G");
    }

    #[test]
    fn write_zero_is_ambiguous() {
        struct ZeroWrite;
        impl Write for ZeroWrite {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut gate = Gate::new(ZeroWrite);
        assert_eq!(
            gate.release(READY).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(gate.decision(), GateDecision::Ambiguous);
    }

    #[test]
    fn dropping_pending_gate_closes_writer_without_release() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        drop(Gate::new(writer));
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn peer_loss_or_timeout_revokes_gate() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        for disconnect in [true, false] {
            let (owner, peer) = UnixStream::pair().unwrap();
            let mut bytes = Vec::new();
            let mut gate = Gate::new(&mut bytes);
            let _retained_peer = if disconnect { None } else { Some(peer) };
            assert!(
                decide_release(&mut gate, &owner, READY, 42, Duration::from_millis(10)).is_err()
            );
            assert_eq!(gate.decision(), GateDecision::Revoked);
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn live_peer_can_request_exactly_one_release() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        decide_release(&mut gate, &owner, READY, 42, Duration::from_secs(1)).unwrap();
        assert_eq!(gate.decision(), GateDecision::Released);
        assert_eq!(bytes, b"G");
    }

    #[test]
    fn verification_panic_revokes_gate_before_unwinding() {
        use std::{
            io::Read,
            os::{fd::FromRawFd, unix::net::UnixStream},
            time::Duration,
        };
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut gate = Gate::new(writer);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            decide_release_with(&mut gate, &owner, READY, 42, Duration::from_secs(1), |_| {
                panic!("expected verification panic")
            })
        }))
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"expected verification panic")
        );
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(gate.release(READY).is_err());
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn extra_request_bytes_revoke_gate() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        peer.write_all(b"X").unwrap();
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        assert!(decide_release(&mut gate, &owner, READY, 42, Duration::from_secs(1)).is_err());
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(bytes.is_empty());
    }

    #[test]
    fn wrong_version_pid_duplicate_and_truncation_revoke_gate() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        for request in [
            &b"BWR1\0\0\0*\0\0\0\x03"[..],
            &b"BWR2\0\0\0+\0\0\0\x03"[..],
            &b"BWR2\0\0\0*\0\0\0\x03BWR2\0\0\0*\0\0\0\x03"[..],
            &b"BWR2\0\0\0*\0\0\0\x02"[..],
            &b"BWR2\0\0"[..],
        ] {
            let (owner, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(request).unwrap();
            let mut bytes = Vec::new();
            let mut gate = Gate::new(&mut bytes);
            assert!(
                decide_release(&mut gate, &owner, READY, 42, Duration::from_millis(30)).is_err()
            );
            assert_eq!(gate.decision(), GateDecision::Revoked);
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn fragmented_ready_frame_is_accepted() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            peer.write_all(b"BWR2").unwrap();
            std::thread::sleep(Duration::from_millis(10));
            peer.write_all(&42u32.to_be_bytes()).unwrap();
            peer.write_all(&3i32.to_be_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        decide_release(&mut gate, &owner, READY, 42, Duration::from_secs(1)).unwrap();
        assert_eq!(bytes, b"G");
        writer.join().unwrap();
    }

    #[test]
    fn failed_independent_check_revokes_without_releasing() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        let error =
            decide_release_with(&mut gate, &owner, READY, 42, Duration::from_secs(1), |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "tracer mismatch",
                ))
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(bytes.is_empty());
    }

    #[test]
    fn verification_finishing_after_deadline_revokes_without_releasing() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        let error = decide_release_with(
            &mut gate,
            &owner,
            READY,
            42,
            Duration::from_millis(10),
            |_| {
                std::thread::sleep(Duration::from_millis(30));
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(bytes.is_empty());
    }

    #[test]
    fn zero_deadline_revokes_without_invoking_verification() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        send_ready(&mut peer, 42, 3).unwrap();
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        let error = decide_release_with(&mut gate, &owner, READY, 42, Duration::ZERO, |_| {
            panic!("verification must not run after the deadline")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(bytes.is_empty());
    }
}
