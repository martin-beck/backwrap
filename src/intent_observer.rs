// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! One-shot inspection of an owner proposal, never publication authority.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::transaction_record::TransitionIntent;

const MAX_INTENT_BYTES: usize = 16_384;

/// A caller-protected channel is consumed after one observation attempt. This
/// state is per object; callers must prevent duplicated or adopted readers.
/// The returned value is not proof of an operation, a durable receipt, or an
/// authenticated peer. This observer never writes an acknowledgement.
pub struct IntentObserver {
    peer: UnixStream,
    attempted: bool,
}

impl IntentObserver {
    pub fn new(peer: UnixStream) -> Self {
        Self {
            peer,
            attempted: false,
        }
    }

    /// Read one exact framed proposal followed by EOF, within one deadline.
    /// The caller must independently construct and protect the expected value.
    /// All failures are terminal, including timeouts and partial frames.
    pub fn observe(
        &mut self,
        expected: &TransitionIntent,
        timeout: Duration,
    ) -> io::Result<TransitionIntent> {
        if self.attempted {
            return Err(io::Error::other("intent observation already attempted"));
        }
        self.attempted = true;
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid intent deadline")
            })?;
        let mut length = [0; 4];
        read_exact_until(&mut self.peer, &mut length, deadline)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_INTENT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid intent frame length",
            ));
        }
        let mut bytes = vec![0; length];
        read_exact_until(&mut self.peer, &mut bytes, deadline)?;
        let intent: TransitionIntent = serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        intent.validate()?;
        if &intent != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected intent proposal",
            ));
        }
        let mut extra = [0; 1];
        loop {
            set_remaining(&self.peer, deadline)?;
            match self.peer.read(&mut extra) {
                Ok(0) => return Ok(intent),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing intent data",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

fn set_remaining(peer: &UnixStream, deadline: Instant) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "intent observation timed out",
        ));
    }
    peer.set_read_timeout(Some(remaining))
}

fn read_exact_until(
    peer: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        set_remaining(peer, deadline)?;
        match peer.read(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete intent frame",
                ));
            }
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction_record::{Backend, JournalPosition, Record, State};
    use std::io::Write;
    use std::net::Shutdown;

    fn intent() -> TransitionIntent {
        let previous = Record {
            version: 1,
            transaction_id: "case".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        let mut target = previous.clone();
        target.state = State::Active;
        TransitionIntent {
            version: 1,
            previous: JournalPosition {
                sequence: 4,
                record: previous,
            },
            target: JournalPosition {
                sequence: 5,
                record: target,
            },
            recovery: false,
        }
    }

    fn frame(bytes: &[u8]) -> Vec<u8> {
        let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(bytes);
        frame
    }

    #[test]
    fn exact_single_frame_is_observed_only_once() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let expected = intent();
        writer
            .write_all(&frame(&serde_json::to_vec(&expected).unwrap()))
            .unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let mut observer = IntentObserver::new(reader);
        assert_eq!(
            observer.observe(&expected, Duration::from_secs(1)).unwrap(),
            expected
        );
        assert!(observer.observe(&expected, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn malformed_partial_oversized_mismatched_and_extra_frames_fail_terminally() {
        let expected = intent();
        let mut mismatch = expected.clone();
        mismatch.target.record.transaction_id = "other".into();
        let valid = frame(&serde_json::to_vec(&expected).unwrap());
        let mut duplicate = valid.clone();
        duplicate.extend_from_slice(&valid);
        for bytes in [
            vec![],
            vec![0, 0, 0, 0],
            (16_385u32).to_be_bytes().to_vec(),
            frame(b"{"),
            frame(&serde_json::to_vec(&mismatch).unwrap()),
            duplicate,
        ] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&bytes).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            let mut observer = IntentObserver::new(reader);
            assert!(observer.observe(&expected, Duration::from_secs(1)).is_err());
            assert!(observer.observe(&expected, Duration::from_secs(1)).is_err());
        }
    }

    #[test]
    fn matching_invalid_semantics_and_unknown_or_extra_json_are_rejected() {
        let valid = intent();
        let mut bad_version = valid.clone();
        bad_version.version = 2;
        let mut bad_sequence = valid.clone();
        bad_sequence.target.sequence += 1;
        let mut bad_edge = valid.clone();
        bad_edge.target.record.state = State::Retained;
        let mut bad_transaction = valid.clone();
        bad_transaction.target.record.transaction_id = "other".into();
        for invalid in [bad_version, bad_sequence, bad_edge, bad_transaction] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer
                .write_all(&frame(&serde_json::to_vec(&invalid).unwrap()))
                .unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert!(
                IntentObserver::new(reader)
                    .observe(&invalid, Duration::from_secs(1))
                    .is_err()
            );
        }
        let mut unknown = serde_json::to_value(&valid).unwrap();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), true.into());
        let mut extra_json = serde_json::to_vec(&valid).unwrap();
        extra_json.extend_from_slice(b" {}");
        for bytes in [serde_json::to_vec(&unknown).unwrap(), extra_json] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&frame(&bytes)).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert!(
                IntentObserver::new(reader)
                    .observe(&valid, Duration::from_secs(1))
                    .is_err()
            );
        }
    }

    #[test]
    fn partial_body_and_held_eof_share_the_same_deadline() {
        let expected = intent();
        let bytes = serde_json::to_vec(&expected).unwrap();
        for held_eof in [false, true] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            let sender_bytes = bytes.clone();
            let sender = std::thread::spawn(move || {
                writer
                    .write_all(&(sender_bytes.len() as u32).to_be_bytes())
                    .unwrap();
                let end = if held_eof {
                    sender_bytes.len()
                } else {
                    sender_bytes.len() / 2
                };
                writer.write_all(&sender_bytes[..end]).unwrap();
                std::thread::sleep(Duration::from_millis(180));
            });
            let mut observer = IntentObserver::new(reader);
            let start = Instant::now();
            assert!(
                observer
                    .observe(&expected, Duration::from_millis(75))
                    .is_err()
            );
            assert!(start.elapsed() < Duration::from_secs(1));
            assert!(observer.observe(&expected, Duration::from_secs(1)).is_err());
            sender.join().unwrap();
        }
    }

    #[test]
    fn stalled_and_slow_drip_peers_cannot_extend_deadline() {
        let expected = intent();
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for byte in [0u8, 0, 0, 32] {
                if writer.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(45));
            }
        });
        let mut observer = IntentObserver::new(reader);
        let start = Instant::now();
        assert!(
            observer
                .observe(&expected, Duration::from_millis(75))
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(observer.observe(&expected, Duration::from_secs(1)).is_err());
        drop(observer);
        sender.join().unwrap();
    }
}
