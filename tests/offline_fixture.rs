// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::process::Command;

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
