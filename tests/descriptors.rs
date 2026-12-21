// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn closure_child() {
    if std::env::var_os("BACKWRAP_FD_TEST").is_none() {
        return;
    }
    let keep: i32 = std::env::var("BACKWRAP_FD_KEEP").unwrap().parse().unwrap();
    let close: i32 = std::env::var("BACKWRAP_FD_CLOSE").unwrap().parse().unwrap();
    assert!(unsafe { libc::fcntl(keep, libc::F_GETFD) } >= 0);
    // SAFETY: the inherited descriptor is open and owned by this dedicated child.
    assert_eq!(
        unsafe { libc::fcntl(keep, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
    );
    let flags = unsafe { libc::fcntl(keep, libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    let mut preserved = vec![0, 1, 2, keep];
    preserved.sort_unstable();
    preserved.dedup();
    // SAFETY: this dedicated test child exits immediately, and has no Rust
    // owners of the two inherited test descriptors.
    unsafe { backwrap::descriptors::close_except(&preserved) }.unwrap();
    assert_eq!(unsafe { libc::fcntl(keep, libc::F_GETFD) }, flags);
    assert_eq!(unsafe { libc::fcntl(close, libc::F_GETFD) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF)
    );
}

#[test]
fn child_closes_unlisted_descriptors_and_preserves_flags() {
    let first = tempfile::tempfile().unwrap();
    let second = tempfile::tempfile().unwrap();
    let keep = first.as_raw_fd();
    let close = second.as_raw_fd();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "closure_child", "--nocapture"])
        .env("BACKWRAP_FD_TEST", "1")
        .env("BACKWRAP_FD_KEEP", keep.to_string())
        .env("BACKWRAP_FD_CLOSE", close.to_string());
    // SAFETY: F_SETFD is async-signal-safe and the parent keeps both files open
    // until spawn returns. Only the child descriptor table is modified.
    unsafe {
        command.pre_exec(move || {
            for fd in [keep, close] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn invalid_preserve_lists_are_rejected_before_closing() {
    let file = tempfile::tempfile().unwrap();
    let fd = file.as_raw_fd();
    for preserve in [
        vec![-1],
        vec![fd, fd],
        vec![2, 1],
        vec![0; backwrap::descriptors::MAX_PRESERVED + 1],
    ] {
        // SAFETY: every list is invalid and must be rejected before closing.
        let error = unsafe { backwrap::descriptors::close_except(&preserve) }.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
    }
}
