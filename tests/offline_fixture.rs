// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
#[ignore = "requires two clean boots of a disposable Btrfs guest"]
fn btrfs_overlay_retained_across_guest_reboot() {
    use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State};
    use std::path::Path;
    let parent = std::path::PathBuf::from(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap());
    let root = parent.join("overlay-reboot");
    let journal_root = root.join("journal");
    let baseline_journal_root = root.join("baseline-journal");
    let interrupted_journal_root = root.join("interrupted-journal");
    let phase = std::env::var("BACKWRAP_BTRFS_REBOOT_PHASE").unwrap();
    if phase == "prepare" {
        std::fs::create_dir(&root).unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(root.join("source"))
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir(root.join("merged")).unwrap();
        std::fs::write(root.join("source/file"), b"before").unwrap();
        std::fs::create_dir(&journal_root).unwrap();
        std::fs::create_dir(journal_root.join("entries")).unwrap();
        std::fs::create_dir(journal_root.join("staging")).unwrap();
        std::fs::write(journal_root.join("lock"), b"").unwrap();
        // SAFETY: this test owns the isolated guest and journal.
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }.unwrap();
        // SAFETY: an empty journal must stop preparation before snapshot creation.
        assert!(
            unsafe {
                backwrap::offline_fixture::prepare_guest_baseline(
                    &root.join("source"),
                    &root.join("lower"),
                    &mut journal,
                    "reboot-task",
                )
            }
            .is_err()
        );
        assert!(!root.join("lower").exists());
        let record = Record {
            version: 1,
            transaction_id: "reboot-task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: the test owns this synthetic journal.
        unsafe { journal.initialize(&record) }.unwrap();
        // SAFETY: invalid names are rejected before creating a snapshot.
        let error = unsafe {
            backwrap::offline_fixture::prepare_guest_baseline(
                &root.join("source"),
                &root.join("bad name"),
                &mut journal,
                "reboot-task",
            )
        }
        .unwrap_err();
        assert!(error.to_string().contains("invalid Btrfs identity record"));
        assert!(!root.join("bad name").exists());
        // SAFETY: a wrong transaction id must not create a baseline.
        assert!(
            unsafe {
                backwrap::offline_fixture::prepare_guest_baseline(
                    &root.join("source"),
                    &root.join("lower"),
                    &mut journal,
                    "wrong",
                )
            }
            .is_err()
        );
        assert!(!root.join("lower").exists());
        // SAFETY: the guest harness owns and has quiesced the private source.
        let baseline = unsafe {
            backwrap::offline_fixture::prepare_guest_baseline(
                &root.join("source"),
                &root.join("lower"),
                &mut journal,
                "reboot-task",
            )
        }
        .unwrap();
        assert_ne!(
            baseline.identity,
            backwrap::storage_snapshot::subvolume_identity(&root.join("source")).unwrap()
        );
        assert!(std::fs::write(baseline.path.join("file"), b"forbidden").is_err());
        // SAFETY: the isolated guest protects the baseline and its journal.
        drop(
            unsafe { backwrap::storage_snapshot::reopen_guest_baseline(&root, &mut journal) }
                .unwrap(),
        );
        // SAFETY: an existing association must stop before creating another snapshot.
        assert!(
            unsafe {
                backwrap::offline_fixture::prepare_guest_baseline(
                    &root.join("source"),
                    &root.join("second-lower"),
                    &mut journal,
                    "reboot-task",
                )
            }
            .is_err()
        );
        assert!(!root.join("second-lower").exists());
        std::fs::create_dir(&baseline_journal_root).unwrap();
        std::fs::create_dir(baseline_journal_root.join("entries")).unwrap();
        std::fs::create_dir(baseline_journal_root.join("staging")).unwrap();
        std::fs::write(baseline_journal_root.join("lock"), b"").unwrap();
        // SAFETY: the guest owns a second synthetic journal left in Preparing.
        let mut baseline_journal =
            unsafe { ProtectedJournal::open(&baseline_journal_root) }.unwrap();
        // SAFETY: the second journal is private to this test.
        unsafe { baseline_journal.initialize(&record) }.unwrap();
        // SAFETY: the guest protects the source and second destination.
        unsafe {
            backwrap::offline_fixture::prepare_guest_baseline(
                &root.join("source"),
                &root.join("reboot-lower"),
                &mut baseline_journal,
                "reboot-task",
            )
        }
        .unwrap();
        drop(baseline_journal);
        std::fs::create_dir(&interrupted_journal_root).unwrap();
        std::fs::create_dir(interrupted_journal_root.join("entries")).unwrap();
        std::fs::create_dir(interrupted_journal_root.join("staging")).unwrap();
        std::fs::write(interrupted_journal_root.join("lock"), b"").unwrap();
        // SAFETY: this isolated guest owns the synthetic interrupted journal.
        let mut interrupted = unsafe { ProtectedJournal::open(&interrupted_journal_root) }.unwrap();
        unsafe { interrupted.initialize(&record) }.unwrap();
        unsafe {
            backwrap::offline_fixture::prepare_guest_baseline(
                &root.join("source"),
                &root.join("interrupted-lower"),
                &mut interrupted,
                "reboot-task",
            )
        }
        .unwrap();
        drop(interrupted);
        // SAFETY: an existing baseline must never be replaced.
        assert!(
            unsafe {
                backwrap::offline_fixture::prepare_guest_baseline(
                    &root.join("source"),
                    &root.join("lower"),
                    &mut journal,
                    "reboot-task",
                )
            }
            .is_err()
        );
        assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
        drop(journal);
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::var_os("BACKWRAP_FIXTURE_RUNNER").unwrap())
            .arg("btrfs-bound")
            .arg(std::env::var_os("BACKWRAP_FIXTURE_BWRAP").unwrap())
            .arg(std::env::var_os("BACKWRAP_FIXTURE_HELPER").unwrap())
            .arg(&root)
            .arg(root.join("lower"))
            .arg(root.join("merged"))
            .env("BACKWRAP_FIXTURE_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fixture failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(root.join("fixture-container/upper/file")).unwrap(),
            b"changed"
        );
        assert_eq!(std::fs::read(root.join("lower/file")).unwrap(), b"before");
        assert_eq!(std::fs::read(root.join("source/file")).unwrap(), b"before");
        assert_eq!(std::fs::read_dir(root.join("merged")).unwrap().count(), 0);
        // SAFETY: the child exited and this isolated guest owns the journal.
        let journal = unsafe { ProtectedJournal::open(&journal_root) }.unwrap();
        for state in [State::Active, State::Finalizing, State::Retained] {
            // SAFETY: synthetic fixture transitions do not claim a production lifecycle.
            unsafe { journal.append(state) }.unwrap();
        }
        // Preserve the actual fixture upper identity in a second synthetic journal.
        let identity = journal.btrfs_identity().unwrap();
        drop(journal);
        let interrupted = unsafe { ProtectedJournal::open(&interrupted_journal_root) }.unwrap();
        unsafe { interrupted.publish_btrfs_identity(&identity) }.unwrap();
        unsafe { interrupted.append(State::Active) }.unwrap();
        unsafe { interrupted.append(State::ExecutionUnknown) }.unwrap();
    } else if phase == "verify" {
        // SAFETY: the rebooted guest owns and protects this stopped fixture.
        let mut interrupted = unsafe { ProtectedJournal::open(&interrupted_journal_root) }.unwrap();
        assert_eq!(
            interrupted.head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        let view =
            unsafe { backwrap::storage::inspect_interrupted_btrfs_pair(&root, &mut interrupted) }
                .unwrap();
        assert_eq!(view.read_baseline(Path::new("file"), 7).unwrap(), b"before");
        assert_eq!(view.read_upper(Path::new("file"), 7).unwrap(), b"changed");
        drop(view);
        assert!(unsafe { interrupted.append(State::Finalizing) }.is_err());
        assert!(unsafe { interrupted.append(State::RollbackPending) }.is_err());
        assert_eq!(
            interrupted.head().unwrap().unwrap().state,
            State::ExecutionUnknown
        );
        drop(interrupted);
        // SAFETY: this independent journal remains Preparing across clean boots.
        let mut baseline_journal =
            unsafe { ProtectedJournal::open(&baseline_journal_root) }.unwrap();
        // SAFETY: the guest protects the parent, filesystem and journal.
        drop(
            unsafe {
                backwrap::storage_snapshot::reopen_guest_baseline(&root, &mut baseline_journal)
            }
            .unwrap(),
        );
        let baseline = root.join("reboot-lower");
        let saved_baseline = root.join("reboot-lower-saved");
        std::fs::rename(&baseline, &saved_baseline).unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&baseline)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["property", "set", "-ts"])
                .arg(&baseline)
                .args(["ro", "true"])
                .status()
                .unwrap()
                .success()
        );
        // SAFETY: a structurally valid substitute must be rejected.
        let error = match unsafe {
            backwrap::storage_snapshot::reopen_guest_baseline(&root, &mut baseline_journal)
        } {
            Ok(_) => panic!("substituted baseline accepted"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "baseline identity does not match journal"
        );
        std::fs::rename(&baseline, root.join("reboot-lower-substitute")).unwrap();
        std::fs::rename(&saved_baseline, &baseline).unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["property", "set", "-ts"])
                .arg(&baseline)
                .args(["ro", "false"])
                .status()
                .unwrap()
                .success()
        );
        // SAFETY: a writable baseline must be rejected.
        let error = match unsafe {
            backwrap::storage_snapshot::reopen_guest_baseline(&root, &mut baseline_journal)
        } {
            Ok(_) => panic!("writable baseline accepted"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "baseline subvolume is not read-only");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["property", "set", "-ts"])
                .arg(&baseline)
                .args(["ro", "true"])
                .status()
                .unwrap()
                .success()
        );
        // SAFETY: the protected original read-only baseline is restored.
        drop(
            unsafe {
                backwrap::storage_snapshot::reopen_guest_baseline(&root, &mut baseline_journal)
            }
            .unwrap(),
        );
        drop(baseline_journal);
        // SAFETY: this isolated guest owns and quiesces its disposable filesystem.
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }.unwrap();
        // SAFETY: the guest protects the journal, parent and procfs.
        let view = unsafe { backwrap::storage::reopen_retained_btrfs_overlay(&root, &mut journal) }
            .unwrap();
        assert_eq!(view.read_file(Path::new("file"), 7).unwrap(), b"changed");
        drop(view);
        assert_eq!(std::fs::read(root.join("lower/file")).unwrap(), b"before");
        assert_eq!(std::fs::read(root.join("source/file")).unwrap(), b"before");
        let container = root.join("fixture-container");
        let saved = root.join("fixture-container-saved");
        std::fs::rename(&container, &saved).unwrap();
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&container)
                .status()
                .unwrap()
                .success()
        );
        std::fs::create_dir(container.join("upper")).unwrap();
        std::fs::create_dir(container.join("work")).unwrap();
        // SAFETY: substituted identity must be rejected.
        let error = match unsafe {
            backwrap::storage::reopen_retained_btrfs_overlay(&root, &mut journal)
        } {
            Ok(_) => panic!("substituted container unexpectedly accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "Btrfs overlay identity does not match journal"
        );
        std::fs::rename(&container, root.join("substitute")).unwrap();
        std::fs::rename(&saved, &container).unwrap();
        // SAFETY: the original container is restored and remains protected.
        let view = unsafe { backwrap::storage::reopen_retained_btrfs_overlay(&root, &mut journal) }
            .unwrap();
        assert_eq!(view.read_file(Path::new("file"), 7).unwrap(), b"changed");
    } else {
        panic!("unknown reboot phase");
    }
}

#[test]
#[ignore = "requires a disposable guest, bubblewrap, user namespaces and fd-based OverlayFS"]
fn offline_fixture_in_disposable_guest() {
    let bwrap = std::env::var_os("BACKWRAP_FIXTURE_BWRAP").expect("set guest-local bubblewrap");
    let helper = std::env::var_os("BACKWRAP_FIXTURE_HELPER").expect("set guest-local helper");
    if std::env::var_os("BACKWRAP_FIXTURE_CHILD").is_none() {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "offline_fixture_in_disposable_guest",
                "--ignored",
                "--nocapture",
            ])
            .env("BACKWRAP_FIXTURE_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let parent = tempfile::tempdir().unwrap();
    for mode in ["success", "retained", "failure", "handshake-failure"] {
        let root = parent.path().join(mode);
        let lower = root.join("lower");
        let merged = root.join("merged");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&lower).unwrap();
        std::fs::create_dir(&merged).unwrap();
        std::fs::write(lower.join("file"), "before").unwrap();
        let fixture_child = std::env::var_os("BACKWRAP_FIXTURE_RUNNER")
            .expect("set the separately built offline_fixture_child test executable");
        let output = Command::new(fixture_child)
            .arg(mode)
            .arg(&bwrap)
            .arg(&helper)
            .arg(&root)
            .arg(&lower)
            .arg(&merged)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{mode} fixture child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(lower.join("file")).unwrap(), b"before");
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            if mode == "success" { 2 } else { 3 }
        );
    }
}

#[test]
#[ignore = "requires a disposable Btrfs guest, bubblewrap and fd-based OverlayFS"]
fn btrfs_baseline_offline_fixture_in_disposable_guest() {
    let bwrap = std::env::var_os("BACKWRAP_FIXTURE_BWRAP").expect("set guest-local bubblewrap");
    let helper = std::env::var_os("BACKWRAP_FIXTURE_HELPER").expect("set guest-local helper");
    let fixture_child = std::env::var_os("BACKWRAP_FIXTURE_RUNNER")
        .expect("set the separately built offline_fixture_child test executable");
    let parent = std::path::PathBuf::from(
        std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").expect("set disposable Btrfs parent"),
    );
    let root = parent.join("composed");
    let source = root.join("source");
    let baseline = root.join("baseline");
    let merged = root.join("merged");
    std::fs::create_dir(&root).unwrap();
    assert!(
        Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir(&merged).unwrap();
    std::fs::write(source.join("file"), "before").unwrap();
    // SAFETY: the isolated guest owns and quiesces its disposable filesystem.
    unsafe { backwrap::storage_snapshot::create_baseline(&source, &baseline) }.unwrap();
    std::fs::write(source.join("file"), "changed outside").unwrap();
    assert!(std::fs::write(baseline.join("file"), "must remain read-only").is_err());
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--fork"])
        .arg(fixture_child)
        .arg("retained")
        .arg(bwrap)
        .arg(helper)
        .arg(&root)
        .arg(&baseline)
        .arg(&merged)
        .env("BACKWRAP_FIXTURE_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "composed fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(baseline.join("file")).unwrap(), b"before");
    assert_eq!(
        std::fs::read(source.join("file")).unwrap(),
        b"changed outside"
    );

    for mode in ["btrfs-retained", "btrfs-failure"] {
        let container_parent = root.join(mode);
        std::fs::create_dir(&container_parent).unwrap();
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::var_os("BACKWRAP_FIXTURE_RUNNER").unwrap())
            .arg(mode)
            .arg(std::env::var_os("BACKWRAP_FIXTURE_BWRAP").unwrap())
            .arg(std::env::var_os("BACKWRAP_FIXTURE_HELPER").unwrap())
            .arg(&container_parent)
            .arg(&baseline)
            .arg(&merged)
            .env("BACKWRAP_FIXTURE_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{mode} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let container = container_parent.join("fixture-container");
        assert!(container.is_dir());
        if mode == "btrfs-retained" {
            assert_eq!(
                std::fs::read(container.join("upper/file")).unwrap(),
                b"changed"
            );
        }
        assert_eq!(std::fs::read(baseline.join("file")).unwrap(), b"before");
        assert_eq!(std::fs::read_dir(&merged).unwrap().count(), 0);
    }

    let failed = Command::new("unshare")
        .args(["--user", "--map-root-user", "--fork"])
        .arg(std::env::var_os("BACKWRAP_FIXTURE_RUNNER").unwrap())
        .arg("failure")
        .arg(std::env::var_os("BACKWRAP_FIXTURE_BWRAP").unwrap())
        .arg(std::env::var_os("BACKWRAP_FIXTURE_HELPER").unwrap())
        .arg(&root)
        .arg(&baseline)
        .arg(&merged)
        .env("BACKWRAP_FIXTURE_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        failed.status.success(),
        "expected failure was not contained: {}",
        String::from_utf8_lossy(&failed.stderr)
    );
    assert_eq!(std::fs::read(baseline.join("file")).unwrap(), b"before");
    assert_eq!(
        std::fs::read(source.join("file")).unwrap(),
        b"changed outside"
    );
}
