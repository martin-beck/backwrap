// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::process::Command;

#[test]
#[ignore = "requires disposable guest, Landlock ABI >= 9, bubblewrap and OverlayFS"]
fn landlock_fixture_in_disposable_guest() {
    let bwrap = std::env::var_os("BACKWRAP_FIXTURE_BWRAP").expect("guest bubblewrap");
    let helper = std::env::var_os("BACKWRAP_FIXTURE_HELPER").expect("guest exec helper");
    let runner = std::env::var_os("BACKWRAP_LANDLOCK_RUNNER").expect("guest test runner");
    if std::env::var_os("BACKWRAP_LANDLOCK_CHILD").is_none() {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "landlock_fixture_in_disposable_guest",
                "--ignored",
                "--nocapture",
            ])
            .env("BACKWRAP_LANDLOCK_CHILD", "1")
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
    let root = tempfile::tempdir().unwrap();
    let lower = root.path().join("lower");
    let merged = root.path().join("merged");
    let outside = root.path().join("outside");
    std::fs::create_dir(&lower).unwrap();
    std::fs::create_dir(&merged).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(lower.join("file"), b"before").unwrap();
    let listener = UnixListener::bind(outside.join("host.sock")).unwrap();
    let address = SocketAddr::from_abstract_name(b"backwrap-fixture-host").unwrap();
    let abstract_listener = UnixListener::bind_addr(&address).unwrap();
    let client = UnixStream::connect(outside.join("host.sock")).unwrap();
    drop((client, listener.accept().unwrap()));
    let client = UnixStream::connect_addr(&address).unwrap();
    drop((client, abstract_listener.accept().unwrap()));
    listener.set_nonblocking(true).unwrap();
    abstract_listener.set_nonblocking(true).unwrap();
    let control = Command::new(&runner)
        .arg(&bwrap)
        .arg(&helper)
        .arg(root.path())
        .arg(&lower)
        .arg(&merged)
        .arg(&outside)
        .env("BACKWRAP_LANDLOCK_FIXTURE", "1")
        .env("BACKWRAP_LANDLOCK_CONTROL", "1")
        .output()
        .unwrap();
    assert!(
        control.status.success(),
        "{}",
        String::from_utf8_lossy(&control.stderr)
    );
    listener
        .accept()
        .expect("pathname positive control must reach host listener");
    let output = Command::new(runner)
        .arg(bwrap)
        .arg(helper)
        .arg(root.path())
        .arg(&lower)
        .arg(&merged)
        .arg(&outside)
        .env("BACKWRAP_LANDLOCK_FIXTURE", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(lower.join("file")).unwrap(), b"before");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 3);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        abstract_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
