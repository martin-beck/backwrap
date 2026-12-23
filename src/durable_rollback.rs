// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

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
    let file = crate::config::open_regular_file(path)?;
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

/// A request publication failure, distinguishing an ambiguous directory sync.
#[derive(Debug)]
pub enum PublishError {
    /// The final name was not published by this call.
    BeforePublication(io::Error),
    /// The complete file is visible, but its directory sync failed.
    PublishedButNotDurable(io::Error),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforePublication(error) => write!(f, "request not published: {error}"),
            Self::PublishedButNotDurable(error) => write!(
                f,
                "request published but directory sync failed; preserve and inspect it before retrying: {error}"
            ),
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::BeforePublication(error) | Self::PublishedButNotDurable(error) => error,
        })
    }
}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self::BeforePublication(error)
    }
}

/// Publish a synced request atomically without replacing an existing file.
///
/// The caller must protect the parent directory and record from untrusted
/// modification. Success includes syncing the parent directory; a failed sync
/// after publication is explicitly distinguished and must not be retried
/// blindly. A request never authorizes deletion.
pub fn write_request(path: &Path, record: &Record) -> Result<(), PublishError> {
    write_request_with(path, record, &mut |_| Ok(()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Write,
    FileSync,
    Publish,
    DirectorySync,
}

fn write_request_with(
    path: &Path,
    record: &Record,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    use std::io::Write;
    record.validate()?;
    if record.state != State::Quiescent || record.request.is_none() {
        return Err(io::Error::other("only an explicit quiescent request can be persisted").into());
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "request path needs a parent")
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent_dir = std::fs::File::open(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    inject(Stage::Write)?;
    serde_json::to_writer(&mut staged, record).map_err(io::Error::other)?;
    staged.write_all(b"\n")?;
    inject(Stage::FileSync)?;
    staged.as_file().sync_all()?;
    inject(Stage::Publish)?;
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    inject(Stage::DirectorySync)
        .and_then(|()| parent_dir.sync_all())
        .map_err(PublishError::PublishedButNotDurable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn record_reader_enforces_limit_and_strict_regular_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        let mut valid = serde_json::to_vec(&requested()).unwrap();
        valid.resize(16_384, b' ');
        std::fs::write(&path, &valid).unwrap();
        assert_eq!(read(&path).unwrap(), requested());
        valid.push(b' ');
        std::fs::write(&path, &valid).unwrap();
        assert!(read(&path).unwrap_err().to_string().contains("size limit"));
        std::fs::write(&path, b"invalid secret-record").unwrap();
        let error = read(&path).unwrap_err().to_string();
        assert!(error.contains("invalid transaction record"));
        assert!(!error.contains("secret-record"));
        assert!(
            read(dir.path())
                .unwrap_err()
                .to_string()
                .contains("regular file")
        );
    }

    fn requested() -> Record {
        Record {
            version: 1,
            transaction_id: "test".into(),
            state: State::Quiescent,
            request: Some(Class::All),
        }
    }

    #[test]
    fn prepublication_failures_never_leave_the_final_name() {
        for fail in [Stage::Write, Stage::FileSync, Stage::Publish] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("request.json");
            let error = write_request_with(&path, &requested(), &mut |stage| {
                if stage == fail {
                    Err(io::Error::other("injected failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert!(matches!(error, PublishError::BeforePublication(_)));
            assert!(!path.exists());
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn existing_request_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        std::fs::write(&path, b"existing evidence").unwrap();
        assert!(matches!(
            write_request(&path, &requested()),
            Err(PublishError::BeforePublication(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"existing evidence");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn existing_final_symlink_is_never_followed_or_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        let target = dir.path().join("target.json");
        std::fs::write(&target, b"existing evidence").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(matches!(
            write_request(&path, &requested()),
            Err(PublishError::BeforePublication(_))
        ));
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"existing evidence");
    }

    #[cfg(unix)]
    #[test]
    fn request_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        write_request(&path, &requested()).unwrap();
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    #[test]
    fn failed_directory_sync_reports_a_complete_published_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        let error = write_request_with(&path, &requested(), &mut |stage| {
            if stage == Stage::DirectorySync {
                Err(io::Error::other("injected failure"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
        assert_eq!(read(&path).unwrap(), requested());
        assert!(write_request(&path, &requested()).is_err());
        assert_eq!(read(&path).unwrap(), requested());
    }

    #[test]
    fn interrupted_publication_preserves_only_complete_final_requests() {
        const CHILD_PATH: &str = "BACKWRAP_ROLLBACK_CRASH_TEST_PATH";
        const CHILD_STAGE: &str = "BACKWRAP_ROLLBACK_CRASH_TEST_STAGE";
        if let (Ok(path), Ok(stage)) = (std::env::var(CHILD_PATH), std::env::var(CHILD_STAGE)) {
            let _ = write_request_with(Path::new(&path), &requested(), &mut |point| {
                if (stage == "before" && point == Stage::Publish)
                    || (stage == "after" && point == Stage::DirectorySync)
                {
                    std::process::exit(86);
                }
                Ok(())
            });
            panic!("expected interruption");
        }
        for stage in ["before", "after"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("request.json");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "durable_rollback::tests::interrupted_publication_preserves_only_complete_final_requests"])
                .env(CHILD_PATH, &path)
                .env(CHILD_STAGE, stage)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86));
            if stage == "before" {
                assert!(!path.exists());
            } else {
                assert_eq!(read(&path).unwrap(), requested());
            }
        }
    }

    #[test]
    fn competing_writers_publish_exactly_one_complete_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    write_request(&path, &requested())
                })
            })
            .collect();
        let results: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .all(|error| matches!(error, PublishError::BeforePublication(_)))
        );
        assert_eq!(read(&path).unwrap(), requested());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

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
