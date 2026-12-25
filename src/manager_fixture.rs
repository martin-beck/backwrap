// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Test-only durable observation. This is not authorization or recovery.

use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use crate::intent_observer::IntentObserver;
use crate::transaction_record::TransitionIntent;

const MAX_OBSERVATION: usize = 16_384;
const STAGED: &str = "fixture-observation.pending";
const PUBLISHED: &str = "fixture-observation.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservationStatus {
    Unattempted,
    Uncertain,
    Durable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Write,
    FileSync,
    Publish,
    ReceiptSync,
    StagingSync,
}

struct FixtureObservation {
    receipt_dir: std::fs::File,
    staging_dir: std::fs::File,
    expected: TransitionIntent,
    status: ObservationStatus,
}

impl FixtureObservation {
    /// The caller must protect both directories and exclude competing writers.
    /// Their trees and mount aliases must be disjoint; this is not verified here.
    unsafe fn new(
        receipt_dir: OwnedFd,
        staging_dir: OwnedFd,
        expected: TransitionIntent,
    ) -> io::Result<Self> {
        let receipt_dir = std::fs::File::from(receipt_dir);
        let staging_dir = std::fs::File::from(staging_dir);
        let receipt = receipt_dir.metadata()?;
        let staging = staging_dir.metadata()?;
        if !receipt.is_dir()
            || !staging.is_dir()
            || receipt.dev() != staging.dev()
            || (receipt.dev(), receipt.ino()) == (staging.dev(), staging.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid fixture directories",
            ));
        }
        Ok(Self {
            receipt_dir,
            staging_dir,
            expected,
            status: ObservationStatus::Unattempted,
        })
    }

    fn record_then_deny(&mut self, actual: &TransitionIntent) -> io::Result<()> {
        self.record_then_deny_with(actual, &mut |_| Ok(()))
    }

    fn observe_then_deny_with(
        &mut self,
        observer: &mut IntentObserver,
        timeout: Duration,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.status != ObservationStatus::Unattempted {
            return Err(io::Error::other("fixture observation already attempted"));
        }
        // Consume this fixture even when the channel is malformed or incomplete.
        self.status = ObservationStatus::Uncertain;
        let actual = observer.observe(&self.expected, timeout)?;
        self.publish_observation_with(&actual, inject)
    }

    fn record_then_deny_with(
        &mut self,
        actual: &TransitionIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.status != ObservationStatus::Unattempted {
            return Err(io::Error::other("fixture observation already attempted"));
        }
        self.status = ObservationStatus::Uncertain;
        self.publish_observation_with(actual, inject)
    }

    fn publish_observation_with(
        &mut self,
        actual: &TransitionIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        use rustix::fs::{self, Mode, OFlags, RenameFlags};
        if actual != &self.expected {
            return Err(io::Error::other("fixture intent mismatch"));
        }
        actual.validate()?;
        let bytes = serde_json::to_vec(actual).map_err(io::Error::other)?;
        if bytes.len() > MAX_OBSERVATION {
            return Err(io::Error::other("fixture observation exceeds limit"));
        }
        let fd = fs::openat(
            &self.staging_dir,
            STAGED,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let mut staged = std::fs::File::from(fd);
        inject(Stage::Write)?;
        staged.write_all(&bytes)?;
        inject(Stage::FileSync)?;
        staged.sync_all()?;
        inject(Stage::Publish)?;
        fs::renameat_with(
            &self.staging_dir,
            STAGED,
            &self.receipt_dir,
            PUBLISHED,
            RenameFlags::NOREPLACE,
        )?;
        inject(Stage::ReceiptSync)?;
        self.receipt_dir.sync_all()?;
        inject(Stage::StagingSync)?;
        self.staging_dir.sync_all()?;
        self.status = ObservationStatus::Durable;
        Err(io::Error::other(
            "fixture deliberately denies authorization",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction_record::{Backend, JournalPosition, Record, State};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    struct FixtureGuardian(std::process::Child);

    struct FixtureOwner(Option<crate::transaction_owner::GatedOwnerLaunch>);

    impl FixtureOwner {
        fn cleanup(&mut self) -> io::Result<()> {
            let Some(launch) = self.0.as_mut() else {
                return Ok(());
            };
            let mut failed = false;
            if let Some(guardian) = launch.guardian_mut() {
                let child = guardian.child_mut();
                let _ = child.kill();
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        result => {
                            eprintln!("fixture guardian cleanup unresolved: {result:?}");
                            failed = true;
                            break;
                        }
                    }
                }
            }
            let _ = launch.owner_mut().kill();
            if let Err(error) = launch.owner_mut().wait(Duration::from_secs(3)) {
                eprintln!("fixture owner cleanup unresolved: {error}");
                failed = true;
            }
            if failed {
                Err(io::Error::other("fixture child cleanup unresolved"))
            } else {
                self.0 = None;
                Ok(())
            }
        }
    }

    impl Drop for FixtureOwner {
        fn drop(&mut self) {
            if let Err(error) = self.cleanup() {
                eprintln!("{error}");
                if !std::thread::panicking() {
                    panic!("fixture children were not reaped");
                }
            }
        }
    }

    impl Drop for FixtureGuardian {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                match self.0.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    result => {
                        eprintln!("fixture guardian cleanup unresolved: {result:?}");
                        if !std::thread::panicking() {
                            panic!("fixture guardian was not reaped");
                        }
                        return;
                    }
                }
            }
        }
    }

    fn intent() -> TransitionIntent {
        let previous = Record {
            version: 1,
            transaction_id: "fixture".into(),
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

    fn make_fixture(parent: &std::path::Path) -> io::Result<FixtureObservation> {
        let receipt = parent.join("receipt");
        let staging = parent.join("staging");
        std::fs::create_dir(&receipt)?;
        std::fs::create_dir(&staging)?;
        unsafe {
            FixtureObservation::new(
                std::fs::File::open(receipt)?.into(),
                std::fs::File::open(staging)?.into(),
                intent(),
            )
        }
    }

    fn proposal_stream(proposal: &TransitionIntent) -> io::Result<(UnixStream, UnixStream)> {
        let (reader, mut writer) = UnixStream::pair()?;
        let bytes = serde_json::to_vec(proposal).map_err(io::Error::other)?;
        writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
        writer.write_all(&bytes)?;
        writer.shutdown(Shutdown::Write)?;
        Ok((reader, writer))
    }

    #[test]
    fn stream_observation_records_durably_but_never_acknowledges() -> io::Result<()> {
        use std::io::Read;
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let (reader, mut writer) = proposal_stream(&intent())?;
        let mut observer = IntentObserver::new(reader);
        let error = fixture
            .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "fixture deliberately denies authorization"
        );
        assert_eq!(fixture.status, ObservationStatus::Durable);
        let bytes = std::fs::read(parent.path().join("receipt").join(PUBLISHED))?;
        assert_eq!(
            serde_json::from_slice::<TransitionIntent>(&bytes)?,
            intent()
        );
        assert!(
            fixture
                .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                .is_err()
        );
        drop(observer);
        let mut response = Vec::new();
        writer.read_to_end(&mut response)?;
        assert!(response.is_empty());
        Ok(())
    }

    #[test]
    fn stream_mismatch_and_incomplete_frame_consume_without_receipt() -> io::Result<()> {
        for mismatch in [false, true] {
            let parent = tempfile::tempdir()?;
            let mut fixture = make_fixture(parent.path())?;
            let mut proposal = intent();
            proposal.previous.record.transaction_id = "different".into();
            proposal.target.record.transaction_id = "different".into();
            let (reader, writer) = if mismatch {
                proposal_stream(&proposal)?
            } else {
                let (reader, mut writer) = UnixStream::pair()?;
                writer.write_all(&[0, 0, 0, 4, b'{'])?;
                writer.shutdown(Shutdown::Write)?;
                (reader, writer)
            };
            let mut observer = IntentObserver::new(reader);
            assert!(
                fixture
                    .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                    .is_err()
            );
            assert_eq!(fixture.status, ObservationStatus::Uncertain);
            assert!(!parent.path().join("receipt").join(PUBLISHED).exists());
            assert!(!parent.path().join("staging").join(STAGED).exists());
            assert!(
                fixture
                    .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                    .is_err()
            );
            drop(writer);
        }
        Ok(())
    }

    #[test]
    fn stream_timeout_consumes_fixture_without_receipt() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let (reader, _writer) = UnixStream::pair()?;
        let mut observer = IntentObserver::new(reader);
        let error = fixture
            .observe_then_deny_with(&mut observer, Duration::from_millis(30), &mut |_| Ok(()))
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert_eq!(fixture.status, ObservationStatus::Uncertain);
        assert!(!parent.path().join("receipt").join(PUBLISHED).exists());
        assert!(!parent.path().join("staging").join(STAGED).exists());
        assert!(
            fixture
                .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn stream_receipt_faults_are_terminal_and_preserve_evidence() -> io::Result<()> {
        for fault in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::ReceiptSync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let mut fixture = make_fixture(parent.path())?;
            let (reader, _writer) = proposal_stream(&intent())?;
            let mut observer = IntentObserver::new(reader);
            assert!(
                fixture
                    .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |stage| {
                        if stage == fault {
                            Err(io::Error::other("injected"))
                        } else {
                            Ok(())
                        }
                    })
                    .is_err()
            );
            assert_eq!(fixture.status, ObservationStatus::Uncertain);
            assert!(
                parent.path().join("staging").join(STAGED).exists()
                    || parent.path().join("receipt").join(PUBLISHED).exists()
            );
            assert!(
                fixture
                    .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn durable_observation_still_denies_and_never_retries() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert_eq!(fixture.status, ObservationStatus::Durable);
        let bytes = std::fs::read(parent.path().join("receipt").join(PUBLISHED))?;
        assert_eq!(
            serde_json::from_slice::<TransitionIntent>(&bytes)?,
            intent()
        );
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert_eq!(
            std::fs::read(parent.path().join("receipt").join(PUBLISHED))?,
            bytes
        );
        Ok(())
    }

    #[test]
    fn every_fault_consumes_attempt_and_preserves_possible_publication() -> io::Result<()> {
        for stage in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::ReceiptSync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let mut fixture = make_fixture(parent.path())?;
            assert!(
                fixture
                    .record_then_deny_with(&intent(), &mut |at| {
                        if at == stage {
                            Err(io::Error::other("injected fault"))
                        } else {
                            Ok(())
                        }
                    })
                    .is_err()
            );
            assert_eq!(fixture.status, ObservationStatus::Uncertain);
            assert_eq!(
                parent.path().join("receipt").join(PUBLISHED).exists(),
                matches!(stage, Stage::ReceiptSync | Stage::StagingSync)
            );
            assert!(fixture.record_then_deny(&intent()).is_err());
        }
        Ok(())
    }

    #[test]
    fn mismatch_and_conflicts_are_terminal_without_replacement() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let mut wrong = intent();
        wrong.target.sequence += 1;
        assert!(fixture.record_then_deny(&wrong).is_err());
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert!(!parent.path().join("receipt").join(PUBLISHED).exists());

        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let published = parent.path().join("receipt").join(PUBLISHED);
        std::fs::write(&published, b"existing")?;
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert_eq!(std::fs::read(published)?, b"existing");
        assert_eq!(fixture.status, ObservationStatus::Uncertain);
        Ok(())
    }

    #[test]
    fn oversized_observation_is_rejected_without_writing() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let receipt = parent.path().join("receipt");
        let staging = parent.path().join("staging");
        std::fs::create_dir(&receipt)?;
        std::fs::create_dir(&staging)?;
        let mut oversized = intent();
        oversized.previous.record.transaction_id = "x".repeat(MAX_OBSERVATION);
        oversized.target.record.transaction_id = oversized.previous.record.transaction_id.clone();
        let mut fixture = unsafe {
            FixtureObservation::new(
                std::fs::File::open(&receipt)?.into(),
                std::fs::File::open(&staging)?.into(),
                oversized.clone(),
            )
        }?;
        assert!(fixture.record_then_deny(&oversized).is_err());
        assert_eq!(fixture.status, ObservationStatus::Uncertain);
        assert!(!staging.join(STAGED).exists());
        assert!(!receipt.join(PUBLISHED).exists());
        Ok(())
    }

    #[test]
    fn matching_malformed_intents_are_never_published() -> io::Result<()> {
        for variant in 0..4 {
            let parent = tempfile::tempdir()?;
            let receipt = parent.path().join("receipt");
            let staging = parent.path().join("staging");
            std::fs::create_dir(&receipt)?;
            std::fs::create_dir(&staging)?;
            let mut malformed = intent();
            match variant {
                0 => malformed.version = 2,
                1 => malformed.target.sequence += 1,
                2 => malformed.target.record.transaction_id = "other".into(),
                _ => malformed.target.record.state = State::Retained,
            }
            let mut fixture = unsafe {
                FixtureObservation::new(
                    std::fs::File::open(&receipt)?.into(),
                    std::fs::File::open(&staging)?.into(),
                    malformed.clone(),
                )
            }?;
            assert!(fixture.record_then_deny(&malformed).is_err());
            assert_eq!(fixture.status, ObservationStatus::Uncertain);
            assert!(!staging.join(STAGED).exists());
            assert!(!receipt.join(PUBLISHED).exists());
            assert!(fixture.record_then_deny(&malformed).is_err());
        }
        Ok(())
    }

    #[test]
    fn staging_symlink_and_publish_race_do_not_replace_evidence() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let target = parent.path().join("external");
        std::fs::write(&target, b"protected")?;
        symlink(&target, parent.path().join("staging").join(STAGED))?;
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert_eq!(std::fs::read(&target)?, b"protected");
        assert!(
            std::fs::symlink_metadata(parent.path().join("staging").join(STAGED))?
                .file_type()
                .is_symlink()
        );

        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let target = parent.path().join("receipt").join(PUBLISHED);
        assert!(
            fixture
                .record_then_deny_with(&intent(), &mut |stage| {
                    if stage == Stage::Publish {
                        std::fs::write(&target, b"competing")?;
                    }
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(std::fs::read(target)?, b"competing");
        assert!(parent.path().join("staging").join(STAGED).exists());
        assert_eq!(fixture.status, ObservationStatus::Uncertain);
        Ok(())
    }

    #[test]
    fn directory_replacement_does_not_redirect_descriptor_relative_write() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut fixture = make_fixture(parent.path())?;
        let original = parent.path().join("original-receipt");
        std::fs::rename(parent.path().join("receipt"), &original)?;
        std::fs::create_dir(parent.path().join("receipt"))?;
        assert!(fixture.record_then_deny(&intent()).is_err());
        assert_eq!(fixture.status, ObservationStatus::Durable);
        assert!(original.join(PUBLISHED).exists());
        assert!(!parent.path().join("receipt").join(PUBLISHED).exists());
        Ok(())
    }

    #[test]
    fn same_directory_alias_is_rejected() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let dir = std::fs::File::open(parent.path())?;
        assert!(
            unsafe { FixtureObservation::new(dir.try_clone()?.into(), dir.into(), intent()) }
                .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and real owner executables"]
    fn real_owner_proposal_is_recorded_but_denied() -> Result<(), Box<dyn std::error::Error>> {
        use crate::isolation_plan::SocketPolicy;
        use crate::offline_launch::OfflineLaunchSpec;
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_owner::{DescriptorWorkspaceSpec, GatedOwnerLaunch};
        use crate::transaction_record::ProtectedJournal;
        use std::path::Path;
        use std::process::Command;

        for fault in [
            None,
            Some(Stage::Write),
            Some(Stage::FileSync),
            Some(Stage::Publish),
            Some(Stage::ReceiptSync),
            Some(Stage::StagingSync),
        ] {
            let group_dir = tempfile::Builder::new()
                .prefix("receipt-owner-group-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                        .ok_or("missing cgroup parent")?,
                )?;
            let parent = tempfile::Builder::new()
                .prefix("receipt-owner-storage-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
                )?;
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"before")?;
            std::fs::copy(
                "/backwrap-restricted-payload",
                source.join("restricted-payload"),
            )?;
            let watchdog_marker = parent.path().join("watchdog-executed");
            let watchdog_probe = parent.path().join("watchdog-probe");
            std::fs::write(
                &watchdog_probe,
                format!("#!/bin/sh\n: > {}\nexit 97\n", watchdog_marker.display()),
            )?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&watchdog_probe, std::fs::Permissions::from_mode(0o700))?;
            let target = parent.path().join("merged");
            std::fs::create_dir(&target)?;
            let root = tempfile::tempdir()?;
            std::fs::create_dir(root.path().join("entries"))?;
            std::fs::create_dir(root.path().join("staging"))?;
            std::fs::write(root.path().join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            let mut expected = intent();
            expected.previous.record.transaction_id = "receipt-owner".into();
            expected.target.record.transaction_id = "receipt-owner".into();
            unsafe { journal.initialize(&expected.previous.record) }?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            unsafe { journal.publish_cgroup_identity("receipt-owner", &group) }?;
            let source_fd = std::fs::File::open(&source)?;
            let parent_fd = std::fs::File::open(parent.path())?;
            let (manager, owner_channel) = UnixStream::pair()?;
            let mut launch = unsafe {
                GatedOwnerLaunch::spawn_descriptor_workspace_with_intent_channel(
                    Path::new("/backwrap-transaction-owner"),
                    root.path(),
                    group_dir.path(),
                    "receipt-owner",
                    Duration::from_secs(20),
                    journal,
                    group,
                    DescriptorWorkspaceSpec {
                        source: &source_fd,
                        source_path: &source,
                        parent: &parent_fd,
                        parent_path: parent.path(),
                        target: &target,
                    },
                    OfflineLaunchSpec {
                        supervisor: watchdog_probe,
                        cgroup_path: group_dir.path().to_owned(),
                        helper: "/backwrap-exec-helper".into(),
                        executable: "/work/restricted-payload".into(),
                        arguments: vec!["--probe".into(), "/work/file".into()],
                        timeout: Duration::from_secs(12),
                        nonce: [9; 16],
                        socket_policy: SocketPolicy::SeccompOffline,
                    },
                    &owner_channel,
                )
            }
            .map_err(|_| io::Error::other("owner start failed"))?;
            drop(owner_channel);
            let owner_pid = launch.owner_mut().identity().pid();
            let mut launch = unsafe {
                launch.prepare_and_authorize(
                    Path::new("/backwrap-transaction-guardian"),
                    parent.path(),
                    Duration::from_secs(12),
                )
            }
            .map_err(|error| io::Error::other(format!("owner preparation: {}", error.error)))?;
            assert_eq!(
                launch.journal().head_position()?,
                Some(expected.previous.clone())
            );
            let receipt = tempfile::tempdir()?;
            std::fs::create_dir(receipt.path().join("receipt"))?;
            std::fs::create_dir(receipt.path().join("staging"))?;
            let mut observation = unsafe {
                FixtureObservation::new(
                    std::fs::File::open(receipt.path().join("receipt"))?.into(),
                    std::fs::File::open(receipt.path().join("staging"))?.into(),
                    expected.clone(),
                )
            }?;
            let mut observer = IntentObserver::new(manager);
            assert!(
                observation
                    .observe_then_deny_with(&mut observer, Duration::from_secs(8), &mut |stage| {
                        if Some(stage) == fault {
                            Err(io::Error::other("injected guest fault"))
                        } else {
                            Ok(())
                        }
                    })
                    .is_err()
            );
            assert_eq!(
                observation.status,
                if fault.is_none() {
                    ObservationStatus::Durable
                } else {
                    ObservationStatus::Uncertain
                }
            );
            let published = receipt.path().join("receipt").join(PUBLISHED);
            assert_eq!(
                published.exists(),
                fault.is_none() || matches!(fault, Some(Stage::ReceiptSync | Stage::StagingSync))
            );
            if published.exists() {
                assert_eq!(
                    serde_json::from_slice::<TransitionIntent>(&std::fs::read(published)?)?,
                    expected
                );
            }
            assert!(
                observation
                    .observe_then_deny_with(&mut observer, Duration::from_secs(1), &mut |_| Ok(()))
                    .is_err()
            );
            assert!(
                launch
                    .guarded_payload_result(Duration::from_secs(8))
                    .is_err()
            );
            assert!(!watchdog_marker.exists(), "watchdog executable was invoked");
            assert_eq!(
                launch.journal().head_position()?,
                Some(expected.previous.clone())
            );
            assert!(launch.journal().pending_transition()?.is_none());
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            assert!(launch.guardian_alive()?);
            assert!(!parent.path().join("overlay/upper/file").exists());
            assert_eq!(std::fs::read(source.join("file"))?, b"before");
            assert!(
                std::fs::read_to_string(group_dir.path().join("cgroup.procs"))?
                    .trim()
                    .is_empty()
            );
            let mountinfo = std::fs::read_to_string(format!("/proc/{owner_pid}/mountinfo"))?;
            assert!(mountinfo.lines().any(|line| {
                line.split_once(" - ").is_some_and(|(before, after)| {
                    before.split_whitespace().nth(4) == target.to_str()
                        && after.split_whitespace().next() == Some("overlay")
                })
            }));
            let guardian = launch.guardian_mut().ok_or("missing guardian")?.child_mut();
            guardian.kill()?;
            guardian.wait()?;
            launch.owner_mut().kill()?;
            launch.owner_mut().wait(Duration::from_secs(3))?;
            eprintln!("MANAGER_OWNER_RECEIPT_SCENARIO_PASSED={fault:?}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and real owner executables"]
    fn real_owner_external_exchange_stays_gated() -> Result<(), Box<dyn std::error::Error>> {
        use crate::execution_authorization::Guardian;
        use crate::intent_exchange::IntentResponder;
        use crate::isolation_plan::SocketPolicy;
        use crate::offline_launch::OfflineLaunchSpec;
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_owner::{DescriptorWorkspaceSpec, GatedOwnerLaunch};
        use crate::transaction_record::ProtectedJournal;
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        use std::process::Command;

        for scenario in [
            "published",
            "rejected",
            "lost-response",
            "retained-error",
            "manager-death-held-peer",
        ] {
            let group_dir = tempfile::Builder::new()
                .prefix("external-owner-group-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup")?,
                )?;
            let parent = tempfile::Builder::new()
                .prefix("external-owner-storage-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs")?,
                )?;
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"before")?;
            std::fs::copy(
                "/backwrap-restricted-payload",
                source.join("restricted-payload"),
            )?;
            let marker = parent.path().join("watchdog-executed");
            let watchdog = parent.path().join("watchdog-probe");
            std::fs::write(
                &watchdog,
                format!("#!/bin/sh\n: > {}\nexit 97\n", marker.display()),
            )?;
            std::fs::set_permissions(&watchdog, std::fs::Permissions::from_mode(0o700))?;
            let target = parent.path().join("merged");
            std::fs::create_dir(&target)?;
            let root = tempfile::tempdir()?;
            std::fs::create_dir(root.path().join("entries"))?;
            std::fs::create_dir(root.path().join("staging"))?;
            std::fs::write(root.path().join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            let mut expected = intent();
            expected.previous.record.transaction_id = "external-owner".into();
            expected.target.record.transaction_id = "external-owner".into();
            unsafe { journal.initialize(&expected.previous.record) }?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            unsafe { journal.publish_cgroup_identity("external-owner", &group) }?;
            let publisher_lock = journal.duplicate_lock_for_guardian()?;
            let publisher = unsafe { ProtectedJournal::adopt_lock(root.path(), publisher_lock) }
                .map_err(|error| error.error)?;
            let source_fd = std::fs::File::open(&source)?;
            let parent_fd = std::fs::File::open(parent.path())?;
            let (manager, owner_channel) = UnixStream::pair()?;
            let mut manager_child =
                FixtureGuardian(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
            let raw =
                unsafe { libc::syscall(libc::SYS_pidfd_open, manager_child.0.id(), 0) as i32 };
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let manager_identity =
                unsafe { Guardian::from_authenticated_pidfd(OwnedFd::from_raw_fd(raw)) }?;
            let launch = unsafe {
                GatedOwnerLaunch::spawn_descriptor_workspace_with_external_intent(
                    Path::new("/backwrap-transaction-owner"),
                    root.path(),
                    group_dir.path(),
                    "external-owner",
                    Duration::from_secs(20),
                    journal,
                    group,
                    DescriptorWorkspaceSpec {
                        source: &source_fd,
                        source_path: &source,
                        parent: &parent_fd,
                        parent_path: parent.path(),
                        target: &target,
                    },
                    OfflineLaunchSpec {
                        supervisor: watchdog,
                        cgroup_path: group_dir.path().to_owned(),
                        helper: "/backwrap-exec-helper".into(),
                        executable: "/work/restricted-payload".into(),
                        arguments: vec!["--probe".into(), "/work/file".into()],
                        timeout: Duration::from_secs(12),
                        nonce: [19; 16],
                        socket_policy: SocketPolicy::SeccompOffline,
                    },
                    &owner_channel,
                    &manager_identity,
                )
            }
            .map_err(|_| io::Error::other("owner start failed"))?;
            let mut retained = FixtureOwner(Some(launch));
            drop(owner_channel);
            let launch = retained.0.take().expect("retained owner");
            let prepared = unsafe {
                launch.prepare_and_authorize(
                    Path::new(if scenario == "retained-error" {
                        "/backwrap-missing-guardian"
                    } else {
                        "/backwrap-transaction-guardian"
                    }),
                    parent.path(),
                    Duration::from_secs(12),
                )
            };
            match prepared {
                Ok(launch) => retained.0 = Some(launch),
                Err(error) => {
                    let message = format!("owner preparation: {}", error.error);
                    retained.0 = Some(*error.launch);
                    retained.cleanup()?;
                    if scenario == "retained-error" {
                        assert!(!marker.exists());
                        assert_eq!(std::fs::read(source.join("file"))?, b"before");
                        eprintln!("EXTERNAL_OWNER_SCENARIO_PASSED={scenario}");
                        continue;
                    }
                    return Err(io::Error::other(message).into());
                }
            }
            let launch = retained.0.as_mut().expect("prepared owner");
            if scenario == "manager-death-held-peer" {
                use std::io::Read;
                manager.set_read_timeout(Some(Duration::from_secs(8)))?;
                let mut peer = manager;
                let mut header = [0; 4];
                peer.read_exact(&mut header)?;
                let len = u32::from_be_bytes(header) as usize;
                assert!((1..=16_384).contains(&len));
                let mut body = vec![0; len];
                peer.read_exact(&mut body)?;
                assert_eq!(serde_json::from_slice::<TransitionIntent>(&body)?, expected);
                let mut eof = [0];
                assert_eq!(peer.read(&mut eof)?, 0);
                let killed_at = std::time::Instant::now();
                manager_child.0.kill()?;
                launch.fixture_expect_owner_unresolved(Duration::from_secs(3))?;
                assert!(killed_at.elapsed() < Duration::from_secs(3));
                assert!(!marker.exists());
                assert_eq!(
                    launch.journal().head_position()?,
                    Some(expected.previous.clone())
                );
                assert!(launch.journal().pending_transition()?.is_none());
                assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                assert!(launch.guardian_alive()?);
                drop(peer);
                retained.cleanup()?;
                eprintln!("EXTERNAL_OWNER_SCENARIO_PASSED={scenario}");
                continue;
            }
            let mut responder = IntentResponder::new(manager);
            let response = responder.respond(&expected, Duration::from_secs(8), &mut |_| {
                if scenario == "rejected" {
                    return Err(io::Error::other("rejected"));
                }
                unsafe { publisher.append(State::Active) }.map_err(io::Error::other)?;
                if scenario == "lost-response" {
                    return Err(io::Error::other("lost response"));
                }
                Ok(())
            });
            assert_eq!(response.is_ok(), scenario == "published");
            drop(responder);
            launch.fixture_expect_owner_unresolved(Duration::from_secs(8))?;
            assert!(!marker.exists());
            let observed = launch.journal().head_position()?.ok_or("missing head")?;
            assert_eq!(
                observed,
                if scenario == "rejected" {
                    expected.previous.clone()
                } else {
                    expected.target.clone()
                }
            );
            assert!(launch.journal().pending_transition()?.is_none());
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            assert_eq!(std::fs::read(source.join("file"))?, b"before");
            assert!(launch.guardian_alive()?);
            retained.cleanup()?;
            eprintln!("EXTERNAL_OWNER_SCENARIO_PASSED={scenario}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn mounted_observation_denies_before_watchdog_and_retains_workspace()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::execution_authorization::{
            AuthorizationReceiver, AuthorizationSender, Guardian,
        };
        use crate::isolation_plan::SocketPolicy;
        use crate::offline_launch::{OfflineLaunchSpec, OfflinePayloadLaunch};
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::process_lifecycle::Cgroup;
        use crate::storage::DescriptorStorageOwner;
        use crate::storage_workspace::MountedDescriptorWorkspace;
        use crate::transaction_record::ProtectedJournal;
        use std::os::fd::FromRawFd;
        use std::process::Command;
        use std::time::Duration;

        let parent = tempfile::Builder::new()
            .prefix("manager-observation-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"before")?;
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        let mut expected = intent();
        expected.previous.record.transaction_id = "manager-observation".into();
        expected.target.record.transaction_id = "manager-observation".into();
        unsafe { journal.initialize(&expected.previous.record) }?;
        let group_path = std::path::PathBuf::from(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
        )
        .join("manager-observation");
        std::fs::create_dir(&group_path)?;
        let parent_fd = std::fs::File::open(parent.path())?;
        let source_fd = std::fs::File::open(&source)?;
        let mut storage =
            unsafe { DescriptorStorageOwner::new(journal, "manager-observation".into()) };
        unsafe { storage.prepare(&parent_fd, "overlay") }?;
        unsafe { storage.prepare_baseline(&source_fd, "baseline") }?;
        let group = unsafe { Cgroup::open(&group_path) }?;
        unsafe {
            storage
                .journal()
                .publish_cgroup_identity("manager-observation", &group)
        }?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted =
            unsafe { MountedDescriptorWorkspace::mount(&mut storage, &namespace, &target) }?;
        assert_eq!(
            mounted.journal().head_position()?,
            Some(expected.previous.clone())
        );
        for fault in [
            None,
            Some(Stage::Write),
            Some(Stage::FileSync),
            Some(Stage::Publish),
            Some(Stage::ReceiptSync),
            Some(Stage::StagingSync),
        ] {
            let receipt = tempfile::tempdir()?;
            std::fs::create_dir(receipt.path().join("receipt"))?;
            std::fs::create_dir(receipt.path().join("staging"))?;
            let mut observation = unsafe {
                FixtureObservation::new(
                    std::fs::File::open(receipt.path().join("receipt"))?.into(),
                    std::fs::File::open(receipt.path().join("staging"))?.into(),
                    expected.clone(),
                )
            }?;
            let mut guardian = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
            let make_guardian = |child: &std::process::Child| -> io::Result<Guardian> {
                let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe { Guardian::from_authenticated_pidfd(OwnedFd::from_raw_fd(raw)) }
            };
            let identity = make_guardian(&guardian)?;
            let sender_guardian = make_guardian(&guardian)?;
            let (sender, receiver) = std::os::unix::net::UnixStream::pair()?;
            let mut authorization = AuthorizationReceiver::new(receiver);
            let authorizer = std::thread::spawn(move || {
                AuthorizationSender::new(sender).authorize(
                    &sender_guardian,
                    [43; 16],
                    Duration::from_secs(12),
                )
            });
            let result = unsafe {
                OfflinePayloadLaunch::spawn_guarded_descriptor_authorized_once(
                    &mut mounted,
                    OfflineLaunchSpec {
                        supervisor: "/backwrap-offline-supervisor".into(),
                        cgroup_path: group_path.clone(),
                        helper: "/backwrap-exec-helper".into(),
                        executable: "/work/restricted-payload".into(),
                        arguments: vec!["--probe".into(), "/work/file".into()],
                        timeout: Duration::from_secs(12),
                        nonce: [43; 16],
                        socket_policy: SocketPolicy::SeccompOffline,
                    },
                    &group,
                    "manager-observation",
                    identity,
                    &mut authorization,
                    &mut |actual| {
                        observation.record_then_deny_with(actual, &mut |stage| {
                            if Some(stage) == fault {
                                Err(io::Error::other("injected guest fault"))
                            } else {
                                Ok(())
                            }
                        })
                    },
                )
            };
            assert!(result.is_err());
            drop(result);
            authorizer
                .join()
                .map_err(|_| "authorization thread panicked")??;
            assert_eq!(
                observation.status,
                if fault.is_none() {
                    ObservationStatus::Durable
                } else {
                    ObservationStatus::Uncertain
                }
            );
            let published = receipt.path().join("receipt").join(PUBLISHED);
            let visible =
                fault.is_none() || matches!(fault, Some(Stage::ReceiptSync | Stage::StagingSync));
            assert_eq!(published.exists(), visible);
            if visible {
                assert_eq!(
                    serde_json::from_slice::<TransitionIntent>(&std::fs::read(published)?)?,
                    expected
                );
            }
            assert!(observation.record_then_deny(&expected).is_err());
            assert_eq!(
                mounted.journal().head_position()?,
                Some(expected.previous.clone())
            );
            assert!(mounted.journal().pending_transition()?.is_none());
            mounted.verify_active_root()?;
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            let mountinfo = std::fs::read_to_string("/proc/thread-self/mountinfo")?;
            let target_text = target.to_str().ok_or("non-UTF8 target")?;
            assert!(mountinfo.lines().any(|line| {
                line.split_once(" - ").is_some_and(|(prefix, suffix)| {
                    prefix.split_whitespace().nth(4) == Some(target_text)
                        && suffix.split_whitespace().next() == Some("overlay")
                })
            }));
            assert_eq!(std::fs::read(mounted.path().join("file"))?, b"before");
            assert_eq!(std::fs::read(source.join("file"))?, b"before");
            assert!(
                std::fs::read_to_string(group_path.join("cgroup.procs"))?
                    .trim()
                    .is_empty()
            );
            assert!(guardian.try_wait()?.is_none());
            guardian.kill()?;
            guardian.wait()?;
            eprintln!("MANAGER_OBSERVATION_SCENARIO_PASSED={fault:?}");
        }
        let watchdog_marker = parent.path().join("external-watchdog-executed");
        let watchdog_probe = parent.path().join("external-watchdog-probe");
        std::fs::write(
            &watchdog_probe,
            format!("#!/bin/sh\n: > {}\nexit 97\n", watchdog_marker.display()),
        )?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&watchdog_probe, std::fs::Permissions::from_mode(0o700))?;
        let guardian = FixtureGuardian(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
        let make_guardian = |child: &std::process::Child| -> io::Result<Guardian> {
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe { Guardian::from_authenticated_pidfd(OwnedFd::from_raw_fd(raw)) }
        };
        let identity = make_guardian(&guardian.0)?;
        let sender_guardian = make_guardian(&guardian.0)?;
        let (sender, receiver) = std::os::unix::net::UnixStream::pair()?;
        let mut authorization = AuthorizationReceiver::new(receiver);
        let authorizer = std::thread::spawn(move || {
            AuthorizationSender::new(sender).authorize(
                &sender_guardian,
                [44; 16],
                Duration::from_secs(12),
            )
        });
        let publisher_journal = mounted.journal();
        let publisher_lock = publisher_journal.duplicate_lock_for_guardian()?;
        let publisher = unsafe { ProtectedJournal::adopt_lock(root.path(), publisher_lock) }
            .map_err(|error| error.error)?;
        let mut calls = 0;
        let result = unsafe {
            OfflinePayloadLaunch::observe_guarded_descriptor_external_monitored_once(
                &mut mounted,
                OfflineLaunchSpec {
                    supervisor: watchdog_probe,
                    cgroup_path: group_path.clone(),
                    helper: "/backwrap-exec-helper".into(),
                    executable: "/work/restricted-payload".into(),
                    arguments: vec!["--probe".into(), "/work/file".into()],
                    timeout: Duration::from_secs(12),
                    nonce: [44; 16],
                    socket_policy: SocketPolicy::SeccompOffline,
                },
                &group,
                "manager-observation",
                identity,
                &mut authorization,
                &mut |actual, observed_guardian| {
                    calls += 1;
                    assert_eq!(actual, &expected);
                    observed_guardian.check()?;
                    publisher.append(State::Active).map_err(io::Error::other)?;
                    Ok(())
                },
            )
        };
        assert!(result.is_err());
        drop(result);
        authorizer
            .join()
            .map_err(|_| "authorization thread panicked")??;
        assert_eq!(calls, 1);
        assert_eq!(
            mounted.journal().head_position()?,
            Some(expected.target.clone())
        );
        assert!(mounted.journal().pending_transition()?.is_none());
        assert!(!watchdog_marker.exists());
        assert_eq!(std::fs::read(mounted.path().join("file"))?, b"before");
        assert_eq!(std::fs::read(source.join("file"))?, b"before");
        assert!(
            std::fs::read_to_string(group_path.join("cgroup.procs"))?
                .trim()
                .is_empty()
        );
        eprintln!("EXTERNAL_ACTIVE_GATE_SCENARIO_PASSED=published-no-watchdog");
        unsafe { mounted.unmount() }?;
        Ok(())
    }
}
