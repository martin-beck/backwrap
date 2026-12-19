// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::process::Command;

#[test]
fn confined_child() {
    let Some(name) = std::env::var_os("BACKWRAP_ABSTRACT_TEST_NAME") else {
        return;
    };
    use std::os::unix::ffi::OsStrExt;
    let outside = SocketAddr::from_abstract_name(name.as_os_str().as_bytes()).unwrap();
    backwrap::unix_abstract::enforce().expect("enforce abstract socket scope");
    let error = UnixStream::connect_addr(&outside).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));

    let local_name = format!("backwrap-local-{}", std::process::id());
    let local = SocketAddr::from_abstract_name(local_name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&local).unwrap();
    let mut client = UnixStream::connect_addr(&local).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(b"x").unwrap();
    let mut message = [0];
    server.read_exact(&mut message).unwrap();
    assert_eq!(message, *b"x");
}

#[test]
#[ignore = "requires enabled Linux Landlock ABI >= 6"]
fn external_abstract_denied_and_domain_local_allowed() {
    let name = format!("backwrap-external-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    let control = UnixStream::connect_addr(&address).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    drop((control, accepted));
    listener.set_nonblocking(true).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "confined_child", "--nocapture"])
        .env("BACKWRAP_ABSTRACT_TEST_NAME", name)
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
fn unsupported_landlock_fails_closed_in_child() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "unsupported_child", "--nocapture"])
        .env("BACKWRAP_ABSTRACT_UNSUPPORTED_TEST", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn unsupported_child() {
    if std::env::var_os("BACKWRAP_ABSTRACT_UNSUPPORTED_TEST").is_none() {
        return;
    }
    // An outer seccomp filter simulates a kernel with no Landlock syscalls.
    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
        [(libc::SYS_landlock_create_ruleset, vec![])]
            .into_iter()
            .collect(),
        seccompiler::SeccompAction::Allow,
        seccompiler::SeccompAction::Errno(libc::ENOSYS as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    seccompiler::apply_filter(&program).unwrap();
    assert!(backwrap::unix_abstract::enforce().is_err());
}
