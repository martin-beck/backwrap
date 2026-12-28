// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Read-only reconnection to a retained diagnostic custodian.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use serde::Deserialize;

const MAX_RESPONSE: usize = 1024;

/// A point-in-time manager/cgroup fence result, never recovery authority.
#[derive(Debug, PartialEq, Eq)]
pub struct CustodianStatus {
    pub manager_and_group_fenced: bool,
    pub handoff: Option<HandoffStatus>,
}

/// A point-in-time delivery observation; not receipt or recovery authority.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffStatus {
    NotAttempted,
    Sent,
    Failed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u8,
    manager_and_group_fenced: bool,
    recovery_authorized: bool,
    #[serde(default)]
    handoff: Option<HandoffStatus>,
}

/// Read one bounded response from an already authenticated endpoint.
/// The caller must protect and authenticate the peer and must not infer that
/// guardian or other journal writers stopped, that a mount is quiescent, or
/// that any operation is authorized by this point-in-time observation.
pub fn observe(mut stream: UnixStream, timeout: Duration) -> io::Result<CustodianStatus> {
    observe_with(timeout, |remaining, chunk| {
        stream.set_read_timeout(Some(remaining))?;
        stream.read(chunk)
    })
}

fn observe_with(
    timeout: Duration,
    mut read: impl FnMut(Duration, &mut [u8]) -> io::Result<usize>,
) -> io::Result<CustodianStatus> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid status timeout"))?;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "custodian status deadline expired")
            })?;
        let mut chunk = [0; 256];
        let count = match read(remaining, &mut chunk) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        if bytes.len() + count > MAX_RESPONSE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "custodian status exceeds limit",
            ));
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    let value: Response = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid custodian status"))?;
    if value.version != 1 || value.recovery_authorized {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "custodian status claims unsupported authority",
        ));
    }
    Ok(CustodianStatus {
        manager_and_group_fenced: value.manager_and_group_fenced,
        handoff: value.handoff,
    })
}

/// Serve observations forever while the caller retains all custody handles.
/// The listener must be nonblocking and caller-protected; no authority or
/// descriptors are transferred to clients. Permanent listener errors leave
/// status unavailable but do not release custody; this is not recovery.
pub(crate) fn serve_retained(listener: &UnixListener, fenced: bool, handoff: HandoffStatus) -> ! {
    let delivery = match handoff {
        HandoffStatus::NotAttempted => "not_attempted",
        HandoffStatus::Sent => "sent",
        HandoffStatus::Failed => "failed",
    };
    let response = format!(
        "{{\"version\":1,\"manager_and_group_fenced\":{fenced},\"recovery_authorized\":false,\"handoff\":\"{delivery}\"}}\n"
    );
    loop {
        serve_once(listener, response.as_bytes());
        std::hint::black_box(listener);
    }
}

fn serve_once(listener: &UnixListener, response: &[u8]) {
    if let Ok((mut stream, _)) = listener.accept() {
        if stream.set_nonblocking(true).is_ok() {
            let _ = stream.write_all(response);
        }
    } else {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(bytes: &[u8]) -> io::Result<CustodianStatus> {
        let (client, mut server) = UnixStream::pair()?;
        server.write_all(bytes)?;
        drop(server);
        observe(client, Duration::from_secs(1))
    }

    #[test]
    fn rejects_authority_unknown_fields_and_oversized_status() {
        for bytes in [&b"{\"version\":1,\"manager_and_group_fenced\":true,\"recovery_authorized\":true}"[..], &b"{\"version\":1,\"manager_and_group_fenced\":true,\"recovery_authorized\":false,\"other\":0}"[..], &b"{\"version\":1,\"manager_and_group_fenced\":true,\"manager_and_group_fenced\":false,\"recovery_authorized\":false}"[..], &vec![b'x'; MAX_RESPONSE + 1][..]] { assert!(response(bytes).is_err()); }
    }

    #[test]
    fn accepts_fenced_and_unfenced_observation() {
        assert_eq!(
            response(
                b"{\"version\":1,\"manager_and_group_fenced\":true,\"recovery_authorized\":false}"
            )
            .unwrap(),
            CustodianStatus {
                manager_and_group_fenced: true,
                handoff: None,
            }
        );
        assert_eq!(
            response(
                b"{\"version\":1,\"manager_and_group_fenced\":false,\"recovery_authorized\":false}"
            )
            .unwrap(),
            CustodianStatus {
                manager_and_group_fenced: false,
                handoff: None,
            }
        );
    }

    #[test]
    fn reports_delivery_without_authorizing_recovery() {
        for (value, expected) in [
            ("sent", HandoffStatus::Sent),
            ("failed", HandoffStatus::Failed),
            ("not_attempted", HandoffStatus::NotAttempted),
        ] {
            let bytes = format!(
                "{{\"version\":1,\"manager_and_group_fenced\":true,\"recovery_authorized\":false,\"handoff\":\"{value}\"}}"
            );
            assert_eq!(response(bytes.as_bytes()).unwrap().handoff, Some(expected));
        }
        assert!(response(br#"{"version":1,"manager_and_group_fenced":true,"recovery_authorized":false,"handoff":"unknown"}"#).is_err());
    }

    #[test]
    fn stalled_and_invalid_deadlines_fail_closed() {
        let (client, _server) = UnixStream::pair().unwrap();
        let error = observe(client, Duration::from_millis(30)).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        let (client, _server) = UnixStream::pair().unwrap();
        assert_eq!(
            observe(client, Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn interrupted_read_retries_without_losing_response() {
        let mut attempts = 0;
        let status = observe_with(Duration::from_secs(1), |_, chunk| {
            attempts += 1;
            match attempts {
                1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                2 => {
                    let response = br#"{"version":1,"manager_and_group_fenced":true,"recovery_authorized":false}"#;
                    chunk[..response.len()].copy_from_slice(response);
                    Ok(response.len())
                }
                _ => Ok(0),
            }
        }).unwrap();
        assert_eq!(attempts, 3);
        assert!(status.manager_and_group_fenced);
    }

    #[test]
    fn repeated_interruption_does_not_extend_deadline() {
        let started = Instant::now();
        let error = observe_with(Duration::from_millis(20), |remaining, _| {
            std::thread::sleep(remaining + Duration::from_millis(1));
            Err(io::Error::from(io::ErrorKind::Interrupted))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn truncated_and_unsupported_responses_are_rejected() {
        assert!(response(br#"{"version":1,"manager_and_group_fenced":true"#).is_err());
        assert!(
            response(
                br#"{"version":2,"manager_and_group_fenced":true,"recovery_authorized":false}"#
            )
            .is_err()
        );
    }

    #[test]
    fn disconnected_and_nonreading_clients_do_not_block_later_clients() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let response =
            br#"{"version":1,"manager_and_group_fenced":true,"recovery_authorized":false}"#;
        let disconnected = UnixStream::connect(&path).unwrap();
        drop(disconnected);
        serve_once(&listener, response);
        let mut stalled = Vec::new();
        for _ in 0..64 {
            stalled.push(UnixStream::connect(&path).unwrap());
            serve_once(&listener, response);
        }
        let client = UnixStream::connect(&path).unwrap();
        serve_once(&listener, response);
        assert!(
            observe(client, Duration::from_secs(1))
                .unwrap()
                .manager_and_group_fenced
        );
        assert_eq!(stalled.len(), 64);
    }
}
