// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::Command;

#[test]
fn offline_child() {
    let Some(directory) = std::env::var_os("BACKWRAP_OFFLINE_TEST_DIR") else {
        return;
    };
    backwrap::unix_isolation::enforce(backwrap::isolation_plan::SocketPolicy::SeccompOffline)
        .expect("install offline filter");
    let error =
        UnixStream::connect(std::path::Path::new(&directory).join("outside-stream")).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    let local = UnixStream::pair().unwrap();
    // SAFETY: both descriptors and buffers remain valid during these calls.
    assert_eq!(
        unsafe { libc::write(local.0.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    let mut message = [0];
    // SAFETY: `message` has one writable byte and the descriptor is valid.
    assert_eq!(
        unsafe { libc::read(local.1.as_raw_fd(), message.as_mut_ptr().cast(), 1) },
        1
    );
    assert_eq!(message, *b"x");
}

#[test]
fn selected_offline_filter_is_actually_installed() {
    let temp = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(temp.path().join("outside-stream")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "offline_child", "--nocapture"])
        .env("BACKWRAP_OFFLINE_TEST_DIR", temp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn landlock_child() {
    let Some(directory) = std::env::var_os("BACKWRAP_LANDLOCK_TEST_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    let strategy = backwrap::isolation_plan::select(
        backwrap::config::UnixSockets::Auto,
        backwrap::isolation_plan::NetworkMode::Live,
        backwrap::isolation_plan::LandlockProbe::Abi(9),
        true,
    )
    .expect("select pathname strategy");
    assert_eq!(strategy, backwrap::isolation_plan::SocketPolicy::Landlock);
    backwrap::unix_isolation::enforce(strategy).expect("enforce pathname Landlock");
    let error = UnixStream::connect(directory.join("outside-stream")).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    let datagram = UnixDatagram::unbound().unwrap();
    let error = datagram
        .send_to(b"x", directory.join("outside-datagram"))
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));

    let local_path = directory.join("inside-stream");
    let listener = UnixListener::bind(&local_path).unwrap();
    let mut client = UnixStream::connect(&local_path).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(b"x").unwrap();
    let mut message = [0];
    server.read_exact(&mut message).unwrap();
    assert_eq!(message, *b"x");
}

#[test]
#[ignore = "requires Linux Landlock ABI >= 9"]
fn external_sockets_blocked_and_domain_local_sockets_work() {
    let temp = tempfile::tempdir().unwrap();
    let stream = UnixListener::bind(temp.path().join("outside-stream")).unwrap();
    stream.set_nonblocking(true).unwrap();
    let datagram = UnixDatagram::bind(temp.path().join("outside-datagram")).unwrap();
    datagram.set_nonblocking(true).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "landlock_child", "--nocapture"])
        .env("BACKWRAP_LANDLOCK_TEST_DIR", temp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        stream.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut message = [0];
    assert_eq!(
        datagram.recv(&mut message).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
