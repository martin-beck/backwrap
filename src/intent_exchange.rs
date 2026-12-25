// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bounded owner proposal and response; neither endpoint confers authority.

use std::io::{self, Read, Write};
use std::net::Shutdown;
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
        if self.state != ExchangeState::Pending {
            return Err(io::Error::other("intent exchange already attempted"));
        }
        self.state = ExchangeState::Uncertain;
        intent.validate()?;
        let deadline = deadline(timeout)?;
        let encoded = serde_json::to_vec(intent).map_err(io::Error::other)?;
        write_frame(&mut self.peer, &encoded, deadline)?;
        self.peer.shutdown(Shutdown::Write)?;
        let echoed = read_frame(&mut self.peer, deadline)?;
        let actual: TransitionIntent = serde_json::from_slice(&echoed).map_err(io::Error::other)?;
        actual.validate()?;
        if &actual != intent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "intent response differs",
            ));
        }
        require_eof(&mut self.peer, deadline)?;
        self.state = ExchangeState::Responded;
        Ok(())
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
        let bytes = read_frame(&mut self.peer, deadline)?;
        let actual: TransitionIntent = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        actual.validate()?;
        if &actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected intent proposal",
            ));
        }
        require_eof(&mut self.peer, deadline)?;
        publish(&actual)?;
        write_frame(&mut self.peer, &bytes, deadline)?;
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

fn remaining(peer: &UnixStream, deadline: Instant) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "intent exchange timed out",
        ));
    }
    peer.set_read_timeout(Some(remaining))?;
    peer.set_write_timeout(Some(remaining))
}

fn write_frame(peer: &mut UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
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
        remaining(peer, deadline)?;
        match peer.write(&frame[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "intent write failed",
                ));
            }
            Ok(n) => written += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_exact(peer: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        remaining(peer, deadline)?;
        match peer.read(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete intent frame",
                ));
            }
            Ok(n) => bytes = &mut bytes[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_frame(peer: &mut UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    read_exact(peer, &mut len, deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid intent frame length",
        ));
    }
    let mut bytes = vec![0; len];
    read_exact(peer, &mut bytes, deadline)?;
    Ok(bytes)
}

fn require_eof(peer: &mut UnixStream, deadline: Instant) -> io::Result<()> {
    let mut extra = [0];
    loop {
        remaining(peer, deadline)?;
        match peer.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra intent data",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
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
}
