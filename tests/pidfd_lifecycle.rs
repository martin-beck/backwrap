// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT
#![cfg(target_os = "linux")]

#[test]
fn auto_reaping_removes_child_before_pidfd_open() {
    if std::env::var_os("BACKWRAP_AUTO_REAP_CHILD").is_some() {
        // This subprocess changes only its own SIGCHLD disposition.
        unsafe {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
        }
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let start = std::time::Instant::now();
        loop {
            let result = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if result == -1 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ESRCH)
                );
                break;
            }
            unsafe {
                libc::close(result as i32);
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(child.wait().is_err(), "SIGCHLD auto-reaped the child");
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "auto_reaping_removes_child_before_pidfd_open",
            "--nocapture",
        ])
        .env("BACKWRAP_AUTO_REAP_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

use backwrap::pidfd_lifecycle::{ChildIdentity, OwnedChild};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn times_out_then_kills_and_reaps_exact_child() {
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    // SAFETY: this test is the sole owner and reaper of the child.
    let identity = unsafe { ChildIdentity::open(&child) }.unwrap();
    let error = identity
        .wait(&mut child, Duration::from_millis(20))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    identity.kill().unwrap();
    let status = identity.wait(&mut child, Duration::from_secs(5)).unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn rejects_mismatched_child_without_signalling_it() {
    let mut first = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let mut second = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    // SAFETY: this test is the sole owner and reaper of both children.
    let identity = unsafe { ChildIdentity::open(&first) }.unwrap();
    assert_eq!(
        identity
            .wait(&mut second, Duration::ZERO)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(second.try_wait().unwrap().is_none());
    identity.kill().unwrap();
    identity.wait(&mut first, Duration::from_secs(5)).unwrap();
    second.kill().unwrap();
    second.wait().unwrap();
}

#[test]
fn owned_child_retains_wait_authority_after_timeout() {
    let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    // SAFETY: this test exclusively owns the child and its waits.
    let mut owned = unsafe { OwnedChild::acquire(child) }
        .unwrap_or_else(|failure| panic!("pidfd acquisition failed: {}", failure.error));
    assert_eq!(
        owned.wait(Duration::ZERO).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    owned.kill().unwrap();
    assert_eq!(
        owned.wait(Duration::from_secs(5)).unwrap().signal(),
        Some(libc::SIGKILL)
    );
}

#[test]
fn owned_child_exposes_streams_for_eof_and_backpressure() {
    use std::io::Read;
    let child = Command::new("/bin/sh")
        .args([
            "-c",
            "cat >/dev/null; head -c 262144 /dev/zero; head -c 262144 /dev/zero >&2",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // SAFETY: this test exclusively owns the child and its waits.
    let mut owned = unsafe { OwnedChild::acquire(child) }
        .unwrap_or_else(|failure| panic!("pidfd acquisition failed: {}", failure.error));
    drop(owned.take_stdin().unwrap());
    let mut stdout = owned.take_stdout().unwrap();
    let mut stderr = owned.take_stderr().unwrap();
    assert!(owned.take_stdin().is_none());
    assert!(owned.take_stdout().is_none());
    assert!(owned.take_stderr().is_none());
    let out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    assert!(owned.wait(Duration::from_secs(5)).unwrap().success());
    assert_eq!(out.join().unwrap().len(), 262144);
    assert_eq!(err.join().unwrap().len(), 262144);
}
