// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable guest qualification; this is not production launch authority.

use std::io;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

use crate::intent_exchange::{IntentRequester, IntentResponder};
use crate::offline_launch::{OfflineLaunchSpec, RetainedWatchdog};
use crate::overlay_mount::PrivateMountNamespace;
use crate::process_lifecycle::Cgroup;
use crate::storage_manager::StorageManager;
use crate::supervisor_recovery::WatchdogProcess;
use crate::transaction_record::{
    Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
};

#[test]
#[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
fn manager_retains_actual_watchdog_execution() -> Result<(), Box<dyn std::error::Error>> {
    let namespace = PrivateMountNamespace::enter()?;
    for (scenario, arguments, succeeds) in [
        ("success", vec!["--probe", "/work/file"], true),
        (
            "failed",
            vec!["--probe", "/work/file", "--fail-after-write"],
            false,
        ),
    ] {
        let parent = tempfile::Builder::new()
            .prefix("manager-execution-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let group_dir = tempfile::Builder::new()
            .prefix("manager-execution-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
            )?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"baseline")?;
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        let journal_path = parent.path().join("journal");
        std::fs::create_dir(&journal_path)?;
        std::fs::create_dir(journal_path.join("entries"))?;
        std::fs::create_dir(journal_path.join("staging"))?;
        std::fs::write(journal_path.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
        let initial = Record {
            version: 1,
            transaction_id: "manager-execution".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        unsafe { journal.publish_cgroup_identity("manager-execution", &group) }
            .map_err(io::Error::other)?;
        let mut manager = unsafe {
            StorageManager::from_initialized_journal(journal, "manager-execution".into())
        }
        .map_err(|error| error.error)?;
        let parent_fd = std::fs::File::open(parent.path())?;
        let source_fd = std::fs::File::open(&source)?;
        unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
        unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let mut mounted = unsafe { manager.mount(&namespace, &target) }?;
        let previous = JournalPosition {
            sequence: 0,
            record: initial.clone(),
        };
        let intent = TransitionIntent {
            version: 1,
            target: JournalPosition {
                sequence: 1,
                record: initial.transition(State::Active)?,
            },
            previous,
            recovery: false,
        };
        let expected = intent.target.clone();
        let (sender, receiver) = UnixStream::pair()?;
        let requester = std::thread::spawn(move || {
            IntentRequester::new(sender).request(&intent, Duration::from_secs(8))
        });
        unsafe {
            mounted.respond_active_once(
                &mut IntentResponder::new(receiver),
                &group,
                Duration::from_secs(8),
            )
        }?;
        requester
            .join()
            .map_err(|_| io::Error::other("requester panicked"))??;
        assert_eq!(mounted.active_position(&group)?, expected);
        let spec = OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_dir.path().to_owned(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/work/restricted-payload".into(),
            arguments: arguments.into_iter().map(Into::into).collect(),
            timeout: Duration::from_secs(12),
            nonce: [71; 16],
            socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
        };
        let command = spec.command(&target)?;
        let (watchdog, result, event, lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, group.try_clone()?) }?;
        // SAFETY: this disposable fixture retains the cgroup and watchdog handles.
        let mut execution =
            unsafe { RetainedWatchdog::from_owner(watchdog, result, event, lifetime, [71; 16]) };
        execution.exchange(Duration::from_secs(15), || {
            if mounted.active_position(&group)? != expected {
                return Err(io::Error::other("manager position changed"));
            }
            Ok(())
        })?;
        assert!(
            execution
                .exchange(Duration::from_secs(15), || Ok(()))
                .is_err()
        );
        let evidence = execution.evidence().ok_or("missing execution evidence")?;
        let outcome = evidence.completed_outcome()?;
        assert_eq!(outcome.success(), succeeds, "{scenario}");
        assert_eq!(
            outcome.payload_status.code(),
            Some(if succeeds { 0 } else { 42 })
        );
        assert!(!group.populated()?);
        assert_eq!(
            std::fs::read(target.join("file"))?,
            b"RESTRICTED_PAYLOAD_PASSED"
        );
        assert_eq!(std::fs::read(source.join("file"))?, b"baseline");
        unsafe { mounted.finalize_retained_once(&group, outcome.success()) }?;
        assert!(unsafe { mounted.finalize_retained_once(&group, outcome.success()) }.is_err());
        drop(mounted);
        assert_eq!(
            manager.head_position()?.unwrap().record.state,
            if succeeds {
                State::Retained
            } else {
                State::FailedRetained
            }
        );
        let retained = parent.path().join("overlay/upper/file");
        assert_eq!(std::fs::read(retained)?, b"RESTRICTED_PAYLOAD_PASSED");
        assert_eq!(std::fs::read(source.join("file"))?, b"baseline");
        eprintln!("MANAGER_ACTUAL_EXECUTION_RETAINED={scenario}");
    }
    Ok(())
}
