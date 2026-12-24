// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Read-only observation of a retained transaction guardian.

use crate::transaction_record::Record;
use serde::Deserialize;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 8192;

/// A point-in-time observation, not a recovery or cleanup authorization.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardianStatus {
    Observed {
        journal: Record,
        cgroup_populated_at_fence: bool,
        fence_observed: bool,
    },
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedResponse {
    version: u32,
    recovery_authorized: bool,
    journal: Record,
    cgroup_populated_at_fence: bool,
    fence_observed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnavailableResponse {
    version: u32,
    recovery_authorized: bool,
    status: String,
}

/// Read a response from an already connected trusted endpoint.
///
/// The caller must authenticate and protect the endpoint and must not infer
/// present quiescence, durable publication, or recovery authority from it.
pub fn observe(mut stream: UnixStream, timeout: Duration) -> io::Result<GuardianStatus> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid timeout"))?;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "guardian status deadline expired")
            })?;
        stream.set_read_timeout(Some(remaining))?;
        let mut chunk = [0; 1024];
        let size = stream.read(&mut chunk)?;
        if size == 0 {
            break;
        }
        if bytes.len() + size > MAX_RESPONSE {
            return Err(invalid("guardian status exceeds size limit"));
        }
        bytes.extend_from_slice(&chunk[..size]);
    }
    if let Ok(value) = serde_json::from_slice::<ObservedResponse>(&bytes) {
        if value.version != 1 || value.recovery_authorized {
            return Err(invalid("unsupported guardian status or claimed authority"));
        }
        value.journal.validate()?;
        return Ok(GuardianStatus::Observed {
            journal: value.journal,
            cgroup_populated_at_fence: value.cgroup_populated_at_fence,
            fence_observed: value.fence_observed,
        });
    }
    let value: UnavailableResponse = serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("invalid guardian status: {error}")))?;
    if value.version != 1 || value.recovery_authorized || value.status != "unavailable" {
        return Err(invalid("unsupported guardian status or claimed authority"));
    }
    Ok(GuardianStatus::Unavailable)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn response(bytes: &[u8]) -> io::Result<GuardianStatus> {
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(bytes).unwrap();
        drop(server);
        observe(client, Duration::from_secs(1))
    }

    #[test]
    fn accepts_observation_and_unavailable_without_authority() {
        let bytes = br#"{"version":1,"journal":{"version":1,"transaction_id":"t","backend":"btrfs","state":"preparing"},"cgroup_populated_at_fence":false,"fence_observed":true,"recovery_authorized":false}"#;
        assert!(matches!(
            response(bytes).unwrap(),
            GuardianStatus::Observed {
                fence_observed: true,
                ..
            }
        ));
        assert_eq!(
            response(br#"{"version":1,"status":"unavailable","recovery_authorized":false}"#)
                .unwrap(),
            GuardianStatus::Unavailable
        );
    }

    #[test]
    fn rejects_authority_duplicates_unknown_fields_nulls_and_invalid_records() {
        for bytes in [
            &br#"{"version":1,"status":"unavailable","recovery_authorized":true}"#[..],
            &br#"{"version":1,"version":1,"status":"unavailable","recovery_authorized":false}"#[..],
            &br#"{"version":1,"status":"unavailable","recovery_authorized":false,"extra":1}"#[..],
            &br#"{"version":1,"status":"unavailable","recovery_authorized":false,"journal":null}"#[..],
            &br#"{"version":1,"journal":{"version":99,"transaction_id":"t","backend":"btrfs","state":"preparing"},"cgroup_populated_at_fence":false,"fence_observed":true,"recovery_authorized":false}"#[..],
            &br#"{"version":1,"recovery_authorized":false}"#[..],
        ] {
            assert!(response(bytes).is_err());
        }
    }

    #[test]
    fn rejects_oversized_and_slow_drip_responses() {
        assert_eq!(
            response(&vec![b"x"[0]; MAX_RESPONSE + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let (client, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            for _ in 0..20 {
                if server.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        assert!(observe(client, Duration::from_millis(50)).is_err());
        assert!(start.elapsed() < Duration::from_millis(180));
        worker.join().unwrap();
    }
}
