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
    for mode in ["success", "failure"] {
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
