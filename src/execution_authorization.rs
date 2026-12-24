// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! One-shot execution authorization and guardian liveness primitives.
//!
//! These do not launch or contain a process. The caller must authenticate the
//! channel and guardian identity, establish all execution prerequisites, and
//! retain independent recovery for every uncertain outcome. A liveness check
//! cannot make process death and gate release atomic.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const GRANT: &[u8; 4] = b"BWG1";
const ACK: &[u8; 4] = b"BWA1";
const FRAME_LEN: usize = 20;

/// A retained pidfd. Identity authentication and recovery remain with the caller.
pub struct Guardian {
    pidfd: OwnedFd,
}

impl Guardian {
    /// Validate the descriptor type and current liveness.
    ///
    /// # Safety
    /// The caller must authenticate that this exact pidfd identifies the
    /// guardian holding the relevant transaction recovery authority.
    pub unsafe fn from_authenticated_pidfd(pidfd: OwnedFd) -> io::Result<Self> {
        // Signal zero validates the pidfd without changing the target.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        let guardian = Self { pidfd };
        guardian.check()?;
        Ok(guardian)
    }

    /// Check the stable process identity without reaping it.
    pub fn check(&self) -> io::Result<()> {
        let mut descriptor = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: descriptor points to one initialized poll entry.
            let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            return if result == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "guardian is not live",
                ))
            };
        }
    }
}

impl AsRawFd for Guardian {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.pidfd.as_raw_fd()
    }
}

/// The terminal state is retained even when a write or acknowledgment fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationState {
    Pending,
    Uncertain,
    Acknowledged,
}

/// Exclusive sender for a single nonce-bound authorization attempt.
pub struct AuthorizationSender {
    peer: UnixStream,
    state: AuthorizationState,
}

impl AuthorizationSender {
    pub fn new(peer: UnixStream) -> Self {
        Self {
            peer,
            state: AuthorizationState::Pending,
        }
    }

    pub fn state(&self) -> AuthorizationState {
        self.state
    }

    /// A failed attempt is terminal and must be independently recovered.
    pub fn authorize(
        &mut self,
        guardian: &Guardian,
        nonce: [u8; 16],
        timeout: Duration,
    ) -> io::Result<()> {
        if self.state != AuthorizationState::Pending {
            return Err(io::Error::other("authorization was already attempted"));
        }
        self.state = AuthorizationState::Uncertain;
        guardian.check()?;
        validate_nonce(nonce)?;
        let started = Instant::now();
        let grant = frame(GRANT, nonce);
        transfer(
            &mut self.peer,
            guardian,
            started,
            timeout,
            Some(&grant),
            None,
        )?;
        self.peer.shutdown(Shutdown::Write)?;
        let mut ack = [0; FRAME_LEN];
        transfer(
            &mut self.peer,
            guardian,
            started,
            timeout,
            None,
            Some(&mut ack),
        )?;
        if ack != frame(ACK, nonce) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid authorization acknowledgment",
            ));
        }
        require_eof(&mut self.peer, guardian, started, timeout)?;
        guardian.check()?;
        self.state = AuthorizationState::Acknowledged;
        Ok(())
    }
}

/// Exclusive receiver; caller must retain recovery even after successful receipt.
pub struct AuthorizationReceiver {
    peer: UnixStream,
    state: AuthorizationState,
}

impl AuthorizationReceiver {
    pub fn new(peer: UnixStream) -> Self {
        Self {
            peer,
            state: AuthorizationState::Pending,
        }
    }

    pub fn state(&self) -> AuthorizationState {
        self.state
    }

    pub fn receive(
        &mut self,
        guardian: &Guardian,
        nonce: [u8; 16],
        timeout: Duration,
    ) -> io::Result<()> {
        if self.state != AuthorizationState::Pending {
            return Err(io::Error::other("authorization was already attempted"));
        }
        self.state = AuthorizationState::Uncertain;
        guardian.check()?;
        validate_nonce(nonce)?;
        let started = Instant::now();
        let mut grant = [0; FRAME_LEN];
        transfer(
            &mut self.peer,
            guardian,
            started,
            timeout,
            None,
            Some(&mut grant),
        )?;
        if grant != frame(GRANT, nonce) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid authorization grant",
            ));
        }
        // The sender must half-close after exactly one frame: duplicates and
        // extra bytes are rejected before an acknowledgment is sent.
        require_eof(&mut self.peer, guardian, started, timeout)?;
        let ack = frame(ACK, nonce);
        transfer(&mut self.peer, guardian, started, timeout, Some(&ack), None)?;
        self.peer.shutdown(Shutdown::Write)?;
        guardian.check()?;
        self.state = AuthorizationState::Acknowledged;
        Ok(())
    }
}

fn require_eof(
    peer: &mut UnixStream,
    guardian: &Guardian,
    started: Instant,
    timeout: Duration,
) -> io::Result<()> {
    let mut extra = [0];
    loop {
        wait_io(peer, guardian, started, timeout, libc::POLLIN)?;
        match peer.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra authorization data",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

fn validate_nonce(nonce: [u8; 16]) -> io::Result<()> {
    if nonce == [0; 16] {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authorization nonce must be nonzero",
        ))
    } else {
        Ok(())
    }
}

fn frame(prefix: &[u8; 4], nonce: [u8; 16]) -> [u8; FRAME_LEN] {
    let mut result = [0; FRAME_LEN];
    result[..4].copy_from_slice(prefix);
    result[4..].copy_from_slice(&nonce);
    result
}

fn transfer(
    peer: &mut UnixStream,
    guardian: &Guardian,
    started: Instant,
    timeout: Duration,
    outgoing: Option<&[u8]>,
    incoming: Option<&mut [u8]>,
) -> io::Result<()> {
    peer.set_nonblocking(true)?;
    let mut written = 0;
    let mut read = 0;
    let mut incoming = incoming;
    loop {
        let events = if outgoing.is_some() {
            libc::POLLOUT
        } else {
            libc::POLLIN
        };
        wait_io(peer, guardian, started, timeout, events)?;
        let result = if let Some(data) = outgoing {
            peer.write(&data[written..]).and_then(|count| {
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "authorization write made no progress",
                    ));
                }
                written += count;
                Ok(written == data.len())
            })
        } else {
            let data = incoming.as_deref_mut().expect("one transfer direction");
            peer.read(&mut data[read..]).and_then(|count| {
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete authorization frame",
                    ));
                }
                read += count;
                Ok(read == data.len())
            })
        };
        match result {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

fn wait_io(
    peer: &UnixStream,
    guardian: &Guardian,
    started: Instant,
    timeout: Duration,
    events: i16,
) -> io::Result<()> {
    loop {
        guardian.check()?;
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "authorization timed out",
            ));
        }
        let mut descriptors = [
            libc::pollfd {
                fd: peer.as_raw_fd(),
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: guardian.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: descriptors contains two initialized poll entries.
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
                "guardian exited during authorization",
            ));
        }
        if descriptors[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "authorization channel failed",
            ));
        }
        if descriptors[0].revents & (events | libc::POLLHUP) != 0 {
            return Ok(());
        }
    }
}

/// Keeps the sole lifetime writer open only while the guardian remains live.
/// The receiver observes EOF on guardian exit, monitor failure, or owner exit.
/// Other duplicated writers would defeat this guarantee and are forbidden.
#[must_use = "retain the monitor until independent recovery is no longer needed"]
pub struct GuardianMonitor {
    stop: UnixStream,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl GuardianMonitor {
    pub fn start(guardian: Guardian, lifetime_writer: UnixStream) -> io::Result<Self> {
        Self::start_inner(guardian, None, lifetime_writer)
    }

    /// Close the lifetime writer if either caller-authenticated identity exits.
    ///
    /// This does not verify that the pidfds identify distinct processes. The
    /// caller must authenticate both and ensure they identify different roles
    /// and processes; duplicate pidfds supply no independent failure coverage.
    /// This does not establish custody, quiescence, or authorization.
    pub fn start_with_manager(
        guardian: Guardian,
        manager: Guardian,
        lifetime_writer: UnixStream,
    ) -> io::Result<Self> {
        Self::start_inner(guardian, Some(manager), lifetime_writer)
    }

    fn start_inner(
        guardian: Guardian,
        manager: Option<Guardian>,
        lifetime_writer: UnixStream,
    ) -> io::Result<Self> {
        guardian.check()?;
        if let Some(manager) = &manager {
            manager.check()?;
        }
        let (stop, wait) = UnixStream::pair()?;
        let thread = thread::Builder::new()
            .name("backwrap-guardian".into())
            .spawn(move || {
                let _lifetime_writer = lifetime_writer;
                let mut descriptors = [
                    libc::pollfd {
                        fd: guardian.pidfd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wait.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: manager
                            .as_ref()
                            .map_or(-1, |identity| identity.pidfd.as_raw_fd()),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                loop {
                    // SAFETY: descriptors contains three initialized poll entries.
                    let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 3, -1) };
                    if result < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(error);
                    }
                    if descriptors.iter().any(|entry| entry.revents != 0) {
                        return Ok(());
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) -> io::Result<()> {
        let _ = self.stop.shutdown(Shutdown::Both);
        self.thread
            .take()
            .expect("monitor thread retained")
            .join()
            .map_err(|_| io::Error::other("guardian monitor panicked"))?
    }
}

impl Drop for GuardianMonitor {
    fn drop(&mut self) {
        let _ = self.stop.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::process::{Child, Command, Stdio};

    struct TestGuardian(Child);

    impl TestGuardian {
        fn start() -> Self {
            Self(
                Command::new("sleep")
                    .arg("30")
                    .stdin(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        }

        fn guardian(&self) -> Guardian {
            // SAFETY: this test owns and has not reaped the child.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, self.0.id(), 0) as i32 };
            assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
            // SAFETY: pidfd_open returned a newly owned descriptor for our guardian.
            unsafe { Guardian::from_authenticated_pidfd(OwnedFd::from_raw_fd(raw)) }.unwrap()
        }

        fn terminate(&mut self) {
            self.0.kill().unwrap();
            self.0.wait().unwrap();
        }
    }

    impl Drop for TestGuardian {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn authenticated_handshake_is_single_use() {
        let process = TestGuardian::start();
        let sender_guardian = process.guardian();
        let receiver_guardian = process.guardian();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            let mut receiver = AuthorizationReceiver::new(receiver);
            receiver
                .receive(&receiver_guardian, [3; 16], Duration::from_secs(2))
                .unwrap();
            assert_eq!(receiver.state(), AuthorizationState::Acknowledged);
            assert!(
                receiver
                    .receive(&receiver_guardian, [3; 16], Duration::from_secs(2))
                    .is_err()
            );
        });
        let mut sender = AuthorizationSender::new(sender);
        sender
            .authorize(&sender_guardian, [3; 16], Duration::from_secs(2))
            .unwrap();
        assert_eq!(sender.state(), AuthorizationState::Acknowledged);
        assert!(
            sender
                .authorize(&sender_guardian, [3; 16], Duration::from_secs(2))
                .is_err()
        );
        worker.join().unwrap();
    }

    #[test]
    fn duplicate_or_wrong_grants_never_receive_an_ack() {
        for data in [
            [
                frame(GRANT, [4; 16]).as_slice(),
                frame(GRANT, [4; 16]).as_slice(),
            ]
            .concat(),
            frame(GRANT, [5; 16]).to_vec(),
        ] {
            let process = TestGuardian::start();
            let guardian = process.guardian();
            let (mut sender, receiver) = UnixStream::pair().unwrap();
            sender.write_all(&data).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            let mut receiver = AuthorizationReceiver::new(receiver);
            assert!(
                receiver
                    .receive(&guardian, [4; 16], Duration::from_secs(2))
                    .is_err()
            );
            assert_eq!(receiver.state(), AuthorizationState::Uncertain);
            assert!(
                receiver
                    .receive(&guardian, [4; 16], Duration::from_secs(2))
                    .is_err()
            );
            sender
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut byte = [0];
            assert_ne!(sender.read(&mut byte).ok(), Some(1));
        }
    }

    #[test]
    fn lost_ack_is_uncertain_and_cannot_be_retried() {
        let process = TestGuardian::start();
        let guardian = process.guardian();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || {
            let mut grant = [0; FRAME_LEN];
            receiver.read_exact(&mut grant).unwrap();
            assert_eq!(grant, frame(GRANT, [7; 16]));
        });
        let mut sender = AuthorizationSender::new(sender);
        assert!(
            sender
                .authorize(&guardian, [7; 16], Duration::from_secs(2))
                .is_err()
        );
        assert_eq!(sender.state(), AuthorizationState::Uncertain);
        assert!(
            sender
                .authorize(&guardian, [7; 16], Duration::from_secs(2))
                .is_err()
        );
        peer.join().unwrap();
    }

    #[test]
    fn duplicate_or_trailing_ack_is_rejected_without_retry() {
        for extra in [frame(ACK, [9; 16]).to_vec(), vec![42]] {
            let process = TestGuardian::start();
            let guardian = process.guardian();
            let (sender, mut receiver) = UnixStream::pair().unwrap();
            let peer = thread::spawn(move || {
                let mut grant = [0; FRAME_LEN];
                receiver.read_exact(&mut grant).unwrap();
                receiver.write_all(&frame(ACK, [9; 16])).unwrap();
                receiver.write_all(&extra).unwrap();
                receiver.shutdown(Shutdown::Write).unwrap();
            });
            let mut sender = AuthorizationSender::new(sender);
            assert!(
                sender
                    .authorize(&guardian, [9; 16], Duration::from_secs(2))
                    .is_err()
            );
            assert_eq!(sender.state(), AuthorizationState::Uncertain);
            assert!(
                sender
                    .authorize(&guardian, [9; 16], Duration::from_secs(2))
                    .is_err()
            );
            peer.join().unwrap();
        }
    }

    #[test]
    fn ack_without_eof_times_out_and_is_terminal() {
        let process = TestGuardian::start();
        let guardian = process.guardian();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let (ready, wait) = std::sync::mpsc::channel();
        let peer = thread::spawn(move || {
            let mut grant = [0; FRAME_LEN];
            receiver.read_exact(&mut grant).unwrap();
            receiver.write_all(&frame(ACK, [10; 16])).unwrap();
            wait.recv().unwrap();
        });
        let mut sender = AuthorizationSender::new(sender);
        let result = sender.authorize(&guardian, [10; 16], Duration::from_millis(100));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(sender.state(), AuthorizationState::Uncertain);
        assert!(
            sender
                .authorize(&guardian, [10; 16], Duration::from_secs(1))
                .is_err()
        );
        ready.send(()).unwrap();
        peer.join().unwrap();
    }

    #[test]
    fn guardian_exit_interrupts_pending_authorization() {
        let mut process = TestGuardian::start();
        let guardian = process.guardian();
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            let mut sender = AuthorizationSender::new(sender);
            let result = sender.authorize(&guardian, [8; 16], Duration::from_secs(5));
            (result, sender.state())
        });
        let mut grant = [0; FRAME_LEN];
        receiver.read_exact(&mut grant).unwrap();
        process.terminate();
        let (result, state) = worker.join().unwrap();
        assert!(result.is_err());
        assert_eq!(state, AuthorizationState::Uncertain);
    }

    #[test]
    fn monitor_closes_lifetime_when_guardian_exits() {
        let mut process = TestGuardian::start();
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let monitor = GuardianMonitor::start(process.guardian(), writer).unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut byte = [0];
        assert!(reader.read(&mut byte).is_err());
        process.terminate();
        reader
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
        monitor.stop().unwrap();
    }

    #[test]
    fn monitor_closes_lifetime_when_either_required_process_exits() {
        for terminate_manager in [false, true] {
            let mut guardian = TestGuardian::start();
            let mut manager = TestGuardian::start();
            let (writer, mut reader) = UnixStream::pair().unwrap();
            let monitor = GuardianMonitor::start_with_manager(
                guardian.guardian(),
                manager.guardian(),
                writer,
            )
            .unwrap();
            reader
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut byte = [0];
            assert!(reader.read(&mut byte).is_err());
            if terminate_manager {
                manager.terminate();
            } else {
                guardian.terminate();
            }
            reader
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            assert_eq!(reader.read(&mut byte).unwrap(), 0);
            monitor.stop().unwrap();
        }
    }

    #[test]
    fn monitor_rejects_manager_that_exited_before_start() {
        let guardian = TestGuardian::start();
        let mut manager = TestGuardian::start();
        let manager_identity = manager.guardian();
        manager.terminate();
        let (writer, mut reader) = UnixStream::pair().unwrap();
        assert!(
            GuardianMonitor::start_with_manager(guardian.guardian(), manager_identity, writer)
                .is_err()
        );
        reader
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn monitor_rejects_guardian_that_exited_before_start() {
        let mut guardian = TestGuardian::start();
        let guardian_identity = guardian.guardian();
        let manager = TestGuardian::start();
        guardian.terminate();
        let (writer, mut reader) = UnixStream::pair().unwrap();
        assert!(
            GuardianMonitor::start_with_manager(guardian_identity, manager.guardian(), writer)
                .is_err()
        );
        reader
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn duplicate_identities_supply_only_one_failure_signal() {
        let mut process = TestGuardian::start();
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let monitor =
            GuardianMonitor::start_with_manager(process.guardian(), process.guardian(), writer)
                .unwrap();
        process.terminate();
        reader
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        monitor.stop().unwrap();
    }

    #[test]
    fn invalid_pidfd_and_zero_nonce_fail_closed() {
        let (bad, _peer) = UnixStream::pair().unwrap();
        // SAFETY: deliberately invalid descriptor type checks fail-closed validation.
        assert!(unsafe { Guardian::from_authenticated_pidfd(bad.into()) }.is_err());
        let process = TestGuardian::start();
        let guardian = process.guardian();
        let (sender, _peer) = UnixStream::pair().unwrap();
        let mut sender = AuthorizationSender::new(sender);
        assert!(
            sender
                .authorize(&guardian, [0; 16], Duration::from_secs(1))
                .is_err()
        );
        assert_eq!(sender.state(), AuthorizationState::Uncertain);
    }
}
