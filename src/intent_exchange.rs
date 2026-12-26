// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bounded owner proposal and response; neither endpoint confers authority.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::transaction_record::TransitionIntent;

const MAX_FRAME: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeState {
    Pending,
    Uncertain,
    Responded,
}

/// A one-attempt owner endpoint. The caller authenticates and protects the
/// peer and must retain recovery and fence all writers on every outcome.
pub struct IntentRequester {
    peer: UnixStream,
    state: ExchangeState,
}

impl IntentRequester {
    pub fn new(peer: UnixStream) -> Self {
        Self {
            peer,
            state: ExchangeState::Pending,
        }
    }

    pub fn state(&self) -> ExchangeState {
        self.state
    }

    /// Send an exact proposal and require its exact echoed response and EOF.
    /// Timeout, panic and lost response are uncertain, never implicit denial.
    pub fn request(&mut self, intent: &TransitionIntent, timeout: Duration) -> io::Result<()> {
        self.request_inner(intent, timeout, &[])
    }

    /// Abort the one-shot exchange on either caller-authenticated process death.
    /// This observes liveness only; it does not authenticate identities, fence
    /// writers or resolve publication, and death can race the final check.
    pub fn request_guarded(
        &mut self,
        intent: &TransitionIntent,
        timeout: Duration,
        guardian: &crate::execution_authorization::Guardian,
        manager: &crate::execution_authorization::Guardian,
    ) -> io::Result<()> {
        self.request_inner(intent, timeout, &[guardian, manager])
    }

    /// Also watch the independently retained custodian. This is observation,
    /// not authentication, fencing, recovery or permission to execute.
    pub fn request_with_custodian(
        &mut self,
        intent: &TransitionIntent,
        timeout: Duration,
        guardian: &crate::execution_authorization::Guardian,
        manager: &crate::execution_authorization::Guardian,
        custodian: &crate::execution_authorization::Guardian,
    ) -> io::Result<()> {
        self.request_inner(intent, timeout, &[guardian, manager, custodian])
    }

    fn request_inner(
        &mut self,
        intent: &TransitionIntent,
        timeout: Duration,
        guards: &[&crate::execution_authorization::Guardian],
    ) -> io::Result<()> {
        if self.state != ExchangeState::Pending {
            return Err(io::Error::other("intent exchange already attempted"));
        }
        self.state = ExchangeState::Uncertain;
        intent.validate()?;
        let deadline = deadline(timeout)?;
        let encoded = serde_json::to_vec(intent).map_err(io::Error::other)?;
        self.peer.set_nonblocking(true)?;
        write_frame_guarded(&mut self.peer, &encoded, deadline, guards)?;
        self.peer.shutdown(Shutdown::Write)?;
        let echoed = read_frame_guarded(&mut self.peer, deadline, guards)?;
        let actual: TransitionIntent = serde_json::from_slice(&echoed).map_err(io::Error::other)?;
        actual.validate()?;
        if &actual != intent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "intent response differs",
            ));
        }
        require_eof_guarded(&mut self.peer, deadline, guards)?;
        for guard in guards {
            guard.check()?;
        }
        self.state = ExchangeState::Responded;
        Ok(())
    }
}

fn wait_guarded(
    peer: &UnixStream,
    deadline: Instant,
    guards: &[&crate::execution_authorization::Guardian],
    events: i16,
) -> io::Result<()> {
    loop {
        for guard in guards {
            guard.check()?;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "intent exchange timed out",
            ));
        }
        let mut fds = Vec::with_capacity(guards.len() + 1);
        fds.push(libc::pollfd {
            fd: peer.as_raw_fd(),
            events,
            revents: 0,
        });
        fds.extend(guards.iter().map(|guard| libc::pollfd {
            fd: guard.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }));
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
        if fds[1..].iter().any(|fd| fd.revents != 0) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "intent guard exited",
            ));
        }
        if fds[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "intent channel failed",
            ));
        }
        if fds[0].revents & (events | libc::POLLHUP) != 0 {
            return Ok(());
        }
    }
}

pub(crate) fn write_frame_guarded(
    peer: &mut UnixStream,
    bytes: &[u8],
    deadline: Instant,
    guards: &[&crate::execution_authorization::Guardian],
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid intent frame length",
        ));
    }
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(bytes);
    let mut written = 0;
    while written < frame.len() {
        wait_guarded(peer, deadline, guards, libc::POLLOUT)?;
        match peer.write(&frame[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "intent peer closed",
                ));
            }
            Ok(n) => written += n,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_exact_guarded(
    peer: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
    guards: &[&crate::execution_authorization::Guardian],
) -> io::Result<()> {
    while !bytes.is_empty() {
        wait_guarded(peer, deadline, guards, libc::POLLIN)?;
        match peer.read(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete intent frame",
                ));
            }
            Ok(n) => bytes = &mut bytes[n..],
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn read_frame_guarded(
    peer: &mut UnixStream,
    deadline: Instant,
    guards: &[&crate::execution_authorization::Guardian],
) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    read_exact_guarded(peer, &mut len, deadline, guards)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid intent frame length",
        ));
    }
    let mut bytes = vec![0; len];
    read_exact_guarded(peer, &mut bytes, deadline, guards)?;
    Ok(bytes)
}

pub(crate) fn require_eof_guarded(
    peer: &mut UnixStream,
    deadline: Instant,
    guards: &[&crate::execution_authorization::Guardian],
) -> io::Result<()> {
    let mut extra = [0];
    loop {
        wait_guarded(peer, deadline, guards, libc::POLLIN)?;
        match peer.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra intent data",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Manager-side one-attempt endpoint. The callback must publish exactly the
/// independently expected transition; this type cannot enforce its authority,
/// durability, exclusivity, peer identity, or crash recovery.
pub struct IntentResponder {
    peer: UnixStream,
    state: ExchangeState,
}

impl IntentResponder {
    pub fn new(peer: UnixStream) -> Self {
        Self {
            peer,
            state: ExchangeState::Pending,
        }
    }

    pub fn state(&self) -> ExchangeState {
        self.state
    }

    pub fn respond(
        &mut self,
        expected: &TransitionIntent,
        timeout: Duration,
        publish: &mut impl FnMut(&TransitionIntent) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.state != ExchangeState::Pending {
            return Err(io::Error::other("intent exchange already attempted"));
        }
        self.state = ExchangeState::Uncertain;
        expected.validate()?;
        let deadline = deadline(timeout)?;
        self.peer.set_nonblocking(true)?;
        let bytes = read_frame_guarded(&mut self.peer, deadline, &[])?;
        let actual: TransitionIntent = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        actual.validate()?;
        if &actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected intent proposal",
            ));
        }
        require_eof_guarded(&mut self.peer, deadline, &[])?;
        publish(&actual)?;
        write_frame_guarded(&mut self.peer, &bytes, deadline, &[])?;
        self.peer.shutdown(Shutdown::Write)?;
        self.state = ExchangeState::Responded;
        Ok(())
    }
}

fn deadline(timeout: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid intent deadline"))
}

#[cfg(test)]
fn write_frame(peer: &mut UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    peer.set_nonblocking(true)?;
    write_frame_guarded(peer, bytes, deadline, &[])
}

#[cfg(test)]
fn read_frame(peer: &mut UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    peer.set_nonblocking(true)?;
    read_frame_guarded(peer, deadline, &[])
}

#[cfg(test)]
fn require_eof(peer: &mut UnixStream, deadline: Instant) -> io::Result<()> {
    peer.set_nonblocking(true)?;
    require_eof_guarded(peer, deadline, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction_record::{Backend, JournalPosition, Record, State};

    fn intent() -> TransitionIntent {
        let previous = Record {
            version: 1,
            transaction_id: "case".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        TransitionIntent {
            version: 1,
            previous: JournalPosition {
                sequence: 0,
                record: previous.clone(),
            },
            target: JournalPosition {
                sequence: 1,
                record: previous.transition(State::Active).unwrap(),
            },
            recovery: false,
        }
    }

    #[test]
    fn exact_exchange_is_single_use_at_both_ends() {
        let (owner, manager) = UnixStream::pair().unwrap();
        let expected = intent();
        let manager_expected = expected.clone();
        let worker = std::thread::spawn(move || {
            let mut responder = IntentResponder::new(manager);
            let mut calls = 0;
            responder
                .respond(&manager_expected, Duration::from_secs(2), &mut |_| {
                    calls += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(calls, 1);
            assert_eq!(responder.state(), ExchangeState::Responded);
            assert!(
                responder
                    .respond(&manager_expected, Duration::from_secs(2), &mut |_| panic!(
                        "called"
                    ))
                    .is_err()
            );
        });
        let mut requester = IntentRequester::new(owner);
        requester
            .request(&expected, Duration::from_secs(2))
            .unwrap();
        assert_eq!(requester.state(), ExchangeState::Responded);
        assert!(
            requester
                .request(&expected, Duration::from_secs(2))
                .is_err()
        );
        worker.join().unwrap();
    }

    #[test]
    fn mismatches_and_lost_response_are_terminal_uncertainty() {
        for scenario in ["mismatch", "publication-error", "lost-response"] {
            let (owner, manager) = UnixStream::pair().unwrap();
            let expected = intent();
            let manager_expected = expected.clone();
            let worker = std::thread::spawn(move || {
                if scenario == "lost-response" {
                    let mut manager = manager;
                    let end = deadline(Duration::from_secs(2)).unwrap();
                    read_frame(&mut manager, end).unwrap();
                    require_eof(&mut manager, end).unwrap();
                    return;
                }
                let mut responder = IntentResponder::new(manager);
                let mut expected = manager_expected;
                if scenario == "mismatch" {
                    expected.previous.record.transaction_id = "other".into();
                    expected.target.record.transaction_id = "other".into();
                }
                assert!(
                    responder
                        .respond(&expected, Duration::from_secs(2), &mut |_| {
                            Err(io::Error::other("publication uncertain"))
                        })
                        .is_err()
                );
                assert_eq!(responder.state(), ExchangeState::Uncertain);
                assert!(
                    responder
                        .respond(&expected, Duration::from_secs(2), &mut |_| panic!("called"))
                        .is_err()
                );
            });
            let mut requester = IntentRequester::new(owner);
            assert!(
                requester
                    .request(&expected, Duration::from_secs(2))
                    .is_err()
            );
            assert_eq!(requester.state(), ExchangeState::Uncertain);
            assert!(
                requester
                    .request(&expected, Duration::from_secs(2))
                    .is_err()
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn publisher_panic_consumes_responder_attempt() {
        let (owner, manager) = UnixStream::pair().unwrap();
        let expected = intent();
        let requester_intent = expected.clone();
        let worker = std::thread::spawn(move || {
            let mut requester = IntentRequester::new(owner);
            assert!(
                requester
                    .request(&requester_intent, Duration::from_secs(2))
                    .is_err()
            );
            assert_eq!(requester.state(), ExchangeState::Uncertain);
        });
        let mut responder = IntentResponder::new(manager);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            responder.respond(&expected, Duration::from_secs(2), &mut |_| {
                panic!("publisher fault")
            })
        }));
        assert!(result.is_err());
        assert_eq!(responder.state(), ExchangeState::Uncertain);
        assert!(
            responder
                .respond(&expected, Duration::from_secs(2), &mut |_| panic!(
                    "repeated"
                ))
                .is_err()
        );
        drop(responder);
        worker.join().unwrap();
    }

    #[test]
    fn extra_partial_oversized_and_stalled_requests_never_publish() {
        for bytes in [
            vec![],
            vec![0, 0, 0, 0],
            (16_385u32).to_be_bytes().to_vec(),
            vec![0, 0, 0, 1, 123, 120],
        ] {
            let (mut owner, manager) = UnixStream::pair().unwrap();
            owner.write_all(&bytes).unwrap();
            owner.shutdown(Shutdown::Write).unwrap();
            let mut responder = IntentResponder::new(manager);
            assert!(
                responder
                    .respond(&intent(), Duration::from_millis(100), &mut |_| panic!(
                        "called"
                    ))
                    .is_err()
            );
            assert_eq!(responder.state(), ExchangeState::Uncertain);
        }
        let (_owner, manager) = UnixStream::pair().unwrap();
        let mut responder = IntentResponder::new(manager);
        assert!(
            responder
                .respond(&intent(), Duration::from_millis(30), &mut |_| panic!(
                    "called"
                ))
                .is_err()
        );
        assert_eq!(responder.state(), ExchangeState::Uncertain);
    }

    #[test]
    fn fragmented_proposal_succeeds_but_extra_data_or_open_writer_never_publishes() {
        for scenario in ["fragmented", "trailing", "open-writer"] {
            let (mut owner, manager) = UnixStream::pair().unwrap();
            let expected = intent();
            let bytes = serde_json::to_vec(&expected).unwrap();
            let worker = std::thread::spawn(move || {
                let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
                frame.extend(bytes);
                for chunk in frame.chunks(3) {
                    owner.write_all(chunk).unwrap();
                }
                if scenario == "trailing" {
                    owner.write_all(b"x").unwrap();
                }
                if scenario != "open-writer" {
                    owner.shutdown(Shutdown::Write).unwrap();
                }
                let mut sink = Vec::new();
                let _ = owner.read_to_end(&mut sink);
            });
            let mut responder = IntentResponder::new(manager);
            let mut calls = 0;
            let result = responder.respond(&expected, Duration::from_millis(300), &mut |_| {
                calls += 1;
                Ok(())
            });
            assert_eq!(result.is_ok(), scenario == "fragmented");
            assert_eq!(calls, usize::from(scenario == "fragmented"));
            drop(responder);
            worker.join().unwrap();
        }
    }

    #[test]
    fn malformed_mismatched_trailing_or_stalled_responses_are_uncertain() {
        for scenario in ["oversized", "mismatch", "trailing", "open-writer"] {
            let (owner, mut manager) = UnixStream::pair().unwrap();
            let expected = intent();
            let mut response = expected.clone();
            if scenario == "mismatch" {
                response.previous.record.transaction_id = "other".into();
                response.target.record.transaction_id = "other".into();
            }
            let worker = std::thread::spawn(move || {
                let end = deadline(Duration::from_secs(2)).unwrap();
                read_frame(&mut manager, end).unwrap();
                require_eof(&mut manager, end).unwrap();
                if scenario == "oversized" {
                    manager
                        .write_all(&(MAX_FRAME as u32 + 1).to_be_bytes())
                        .unwrap();
                } else {
                    let bytes = serde_json::to_vec(&response).unwrap();
                    write_frame(&mut manager, &bytes, end).unwrap();
                    if scenario == "trailing" {
                        manager.write_all(b"x").unwrap();
                    }
                }
                if scenario != "open-writer" {
                    manager.shutdown(Shutdown::Write).unwrap();
                } else {
                    std::thread::sleep(Duration::from_millis(500));
                }
                let mut sink = Vec::new();
                let _ = manager.read_to_end(&mut sink);
            });
            let mut requester = IntentRequester::new(owner);
            assert!(
                requester
                    .request(&expected, Duration::from_millis(300))
                    .is_err()
            );
            assert_eq!(requester.state(), ExchangeState::Uncertain);
            drop(requester);
            worker.join().unwrap();
        }
    }

    struct TestChild(std::process::Child);

    impl TestChild {
        fn start() -> (Self, crate::execution_authorization::Guardian) {
            use std::os::fd::FromRawFd;
            let child = Self(
                std::process::Command::new("/bin/sleep")
                    .arg("30")
                    .spawn()
                    .unwrap(),
            );
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0) as i32 };
            assert!(raw >= 0);
            let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
            let guardian = unsafe {
                crate::execution_authorization::Guardian::from_authenticated_pidfd(pidfd)
            }
            .unwrap();
            (child, guardian)
        }
    }

    impl Drop for TestChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match self.0.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    result => {
                        eprintln!("intent test child cleanup unresolved: {result:?}");
                        if !std::thread::panicking() {
                            panic!("intent test child was not reaped");
                        }
                        return;
                    }
                }
            }
        }
    }

    #[test]
    fn guarded_request_aborts_on_manager_or_guardian_death() {
        for victim in [0, 1] {
            let (child0, guard0) = TestChild::start();
            let (child1, guard1) = TestChild::start();
            let mut children = [child0, child1];
            let (owner, mut peer) = UnixStream::pair().unwrap();
            let (ready, wait) = std::sync::mpsc::sync_channel(0);
            let (release, released) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let end = deadline(Duration::from_secs(2)).unwrap();
                read_frame(&mut peer, end).unwrap();
                require_eof(&mut peer, end).unwrap();
                ready.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
            });
            let killer = std::thread::spawn(move || {
                wait.recv_timeout(Duration::from_secs(2)).unwrap();
                children[victim].0.kill().unwrap();
                children
            });
            let mut requester = IntentRequester::new(owner);
            let started = Instant::now();
            let result =
                requester.request_guarded(&intent(), Duration::from_secs(2), &guard0, &guard1);
            let children = killer.join().unwrap();
            release.send(()).unwrap();
            worker.join().unwrap();
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert!(error.to_string().contains("guard"));
            assert!(started.elapsed() < Duration::from_secs(2));
            assert_eq!(requester.state(), ExchangeState::Uncertain);
            drop(children);
        }
    }

    #[test]
    fn custodian_death_aborts_inflight_request_and_consumes_attempt() {
        let (_guardian_child, guardian) = TestChild::start();
        let (_manager_child, manager) = TestChild::start();
        let (mut custodian_child, custodian) = TestChild::start();
        let (owner, mut peer) = UnixStream::pair().unwrap();
        let (ready, wait) = std::sync::mpsc::sync_channel(0);
        let (release, released) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let end = deadline(Duration::from_secs(2)).unwrap();
            read_frame(&mut peer, end).unwrap();
            require_eof(&mut peer, end).unwrap();
            ready.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let killer = std::thread::spawn(move || {
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
            custodian_child.0.kill().unwrap();
            custodian_child
        });
        let mut requester = IntentRequester::new(owner);
        let result = requester.request_with_custodian(
            &intent(),
            Duration::from_secs(2),
            &guardian,
            &manager,
            &custodian,
        );
        let custodian_child = killer.join().unwrap();
        release.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(requester.state(), ExchangeState::Uncertain);
        assert!(
            requester
                .request_with_custodian(
                    &intent(),
                    Duration::from_secs(1),
                    &guardian,
                    &manager,
                    &custodian,
                )
                .is_err()
        );
        drop(custodian_child);
    }

    #[test]
    fn guarded_request_prioritizes_dead_identity_over_ready_response() {
        let (_child0, guard0) = TestChild::start();
        let (mut child1, guard1) = TestChild::start();
        child1.0.kill().unwrap();
        child1.0.wait().unwrap();
        let (owner, mut peer) = UnixStream::pair().unwrap();
        let bytes = serde_json::to_vec(&intent()).unwrap();
        write_frame(&mut peer, &bytes, deadline(Duration::from_secs(2)).unwrap()).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let mut requester = IntentRequester::new(owner);
        let error = requester
            .request_guarded(&intent(), Duration::from_secs(2), &guard0, &guard1)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(requester.state(), ExchangeState::Uncertain);
    }

    #[test]
    fn guarded_request_accepts_exact_response_while_both_guards_live() {
        let (_child0, guard0) = TestChild::start();
        let (_child1, guard1) = TestChild::start();
        let (owner, mut peer) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let end = deadline(Duration::from_secs(2)).unwrap();
            let request = read_frame(&mut peer, end).unwrap();
            require_eof(&mut peer, end).unwrap();
            write_frame(&mut peer, &request, end).unwrap();
            peer.shutdown(Shutdown::Write).unwrap();
        });
        let mut requester = IntentRequester::new(owner);
        requester
            .request_guarded(&intent(), Duration::from_secs(2), &guard0, &guard1)
            .unwrap();
        assert_eq!(requester.state(), ExchangeState::Responded);
        worker.join().unwrap();
    }

    #[test]
    fn guarded_request_aborts_during_partial_response_after_guard_death() {
        let (_child0, guard0) = TestChild::start();
        let (mut child1, guard1) = TestChild::start();
        let (owner, mut peer) = UnixStream::pair().unwrap();
        let (release, released) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let end = deadline(Duration::from_secs(2)).unwrap();
            let request = read_frame(&mut peer, end).unwrap();
            require_eof(&mut peer, end).unwrap();
            peer.write_all(&(request.len() as u32).to_be_bytes())
                .unwrap();
            peer.write_all(&request[..1]).unwrap();
            child1.0.kill().unwrap();
            released.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let mut requester = IntentRequester::new(owner);
        let result = requester.request_guarded(&intent(), Duration::from_secs(2), &guard0, &guard1);
        release.send(()).unwrap();
        worker.join().unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(error.to_string().contains("guard"));
        assert_eq!(requester.state(), ExchangeState::Uncertain);
    }
}
