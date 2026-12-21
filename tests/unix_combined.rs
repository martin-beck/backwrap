// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::process::Command;

#[test]
fn confined_child() {
    let Some(directory) = std::env::var_os("BACKWRAP_COMBINED_TEST_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    let name = std::env::var("BACKWRAP_COMBINED_TEST_NAME").unwrap();
    let outside = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    backwrap::unix_combined::enforce().expect("enforce combined socket ruleset");
    assert_eq!(
        UnixStream::connect(directory.join("outside"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EACCES)
    );
    assert_eq!(
        UnixStream::connect_addr(&outside)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );

    let inside_path = directory.join("inside");
    let path_listener = UnixListener::bind(&inside_path).unwrap();
    let mut path_client = UnixStream::connect(&inside_path).unwrap();
    let (mut path_server, _) = path_listener.accept().unwrap();
    path_client.write_all(b"p").unwrap();
    let mut buffer = [0];
    path_server.read_exact(&mut buffer).unwrap();
    assert_eq!(buffer, *b"p");

    let inside_name = format!("backwrap-combined-inside-{}", std::process::id());
    let inside = SocketAddr::from_abstract_name(inside_name.as_bytes()).unwrap();
    let abstract_listener = UnixListener::bind_addr(&inside).unwrap();
    let mut abstract_client = UnixStream::connect_addr(&inside).unwrap();
    let (mut abstract_server, _) = abstract_listener.accept().unwrap();
    abstract_client.write_all(b"a").unwrap();
    abstract_server.read_exact(&mut buffer).unwrap();
    assert_eq!(buffer, *b"a");
}

#[test]
#[ignore = "requires enabled Linux Landlock ABI >= 9"]
fn external_sockets_denied_and_domain_local_sockets_allowed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("outside");
    let path_listener = UnixListener::bind(&path).unwrap();
    let name = format!("backwrap-combined-outside-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let abstract_listener = UnixListener::bind_addr(&address).unwrap();
    let path_control = UnixStream::connect(&path).unwrap();
    let (path_accepted, _) = path_listener.accept().unwrap();
    drop((path_control, path_accepted));
    let abstract_control = UnixStream::connect_addr(&address).unwrap();
    let (abstract_accepted, _) = abstract_listener.accept().unwrap();
    drop((abstract_control, abstract_accepted));
    path_listener.set_nonblocking(true).unwrap();
    abstract_listener.set_nonblocking(true).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "confined_child", "--nocapture"])
        .env("BACKWRAP_COMBINED_TEST_DIR", temp.path())
        .env("BACKWRAP_COMBINED_TEST_NAME", name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        path_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        abstract_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
