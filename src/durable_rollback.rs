//! Durable rollback requests, not authorization to delete transaction state.
//!
//! This module deliberately cannot create a quiescence attestation. A future
//! supervisor must independently establish process and mount quiescence and
//! artifact identity before any destructive operation.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Strict record of an owned transaction and its requested rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u32,
    pub transaction_id: String,
    pub state: State,
    pub request: Option<Class>,
}

/// Persisted lifecycle state. A value alone is not proof of quiescence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Active,
    Quiescent,
    RolledBack,
}

/// Transaction-owned state requested for rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    All,
    Filesystem,
}

impl Record {
    /// Validate a durable record before considering a request.
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || self.transaction_id.is_empty()
            || self.transaction_id.len() > 128
            || !self
                .transaction_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid transaction record",
            ));
        }
        Ok(())
    }

    /// Record a request only for a quiescent transaction. This does not authorize deletion.
    pub fn request(&mut self, class: Class) -> io::Result<()> {
        self.validate()?;
        if self.state != State::Quiescent {
            return Err(io::Error::other(
                "transaction is not recorded as quiescent; rollback refused",
            ));
        }
        if self.request.is_some() && self.request != Some(class) {
            return Err(io::Error::other(
                "a different rollback request already exists",
            ));
        }
        self.request = Some(class);
        Ok(())
    }
}

/// Load a bounded strict record. This function performs no mutation.
pub fn read(path: &Path) -> io::Result<Record> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "transaction record exceeds size limit",
        ));
    }
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid transaction record"))?;
    record.validate()?;
    Ok(record)
}

/// Persist a request as a new, non-overwriting file in a trusted directory.
///
/// The request file is durable after success, but does not authorize deletion.
/// A failed write can leave a partial file which must not be interpreted as a
/// valid request. Callers must protect the directory from concurrent writers.
pub fn write_request(path: &Path, record: &Record) -> io::Result<()> {
    use std::io::Write;
    record.validate()?;
    if record.state != State::Quiescent || record.request.is_none() {
        return Err(io::Error::other(
            "only an explicit quiescent request can be persisted",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "request path needs a parent")
        })?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    serde_json::to_writer(&mut file, record)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_and_completed_cannot_request_rollback() {
        for state in [State::Active, State::RolledBack] {
            let mut record = Record {
                version: 1,
                transaction_id: "test".into(),
                state,
                request: None,
            };
            assert!(record.request(Class::All).is_err());
            assert_eq!(record.request, None);
        }
    }

    #[test]
    fn request_is_idempotent_but_cannot_change_class() {
        let mut record = Record {
            version: 1,
            transaction_id: "test".into(),
            state: State::Quiescent,
            request: None,
        };
        record.request(Class::Filesystem).unwrap();
        record.request(Class::Filesystem).unwrap();
        assert!(record.request(Class::All).is_err());
        assert_eq!(record.request, Some(Class::Filesystem));
    }
}
