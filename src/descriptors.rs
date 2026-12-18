// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Explicit descriptor closure for a dedicated launcher process.
//!
//! This helper is not a sandbox and does not prevent later descriptor
//! acquisition. It must not be used in a shared or multithreaded process.

use std::io;
use std::os::fd::RawFd;

/// Maximum number of explicitly preserved descriptors.
pub const MAX_PRESERVED: usize = 64;

/// Close every descriptor except the explicitly preserved, strictly sorted set.
///
/// The caller must pass only open descriptors and run in a dedicated single-threaded
/// process after stopping signal handlers or other descriptor-opening activity.
/// Stop execution on *any* error. The function can close descriptors
/// before an error occurs. It never falls back to an incomplete descriptor scan;
/// a kernel without `close_range` returns an error. Preserved descriptors retain
/// their existing close-on-exec flags. No descriptor, including standard input,
/// output, error, or a status channel, is implicitly preserved.
///
/// # Safety
///
/// Closing descriptors invalidates every Rust or foreign owner of them. The
/// caller must ensure that no live owner will access, close, or drop any
/// descriptor being closed, and that no other thread or process shares the
/// descriptor table. No signal handler may open or close descriptors during or
/// after this operation until the launcher has handed control to its payload.
pub unsafe fn close_except(preserve: &[RawFd]) -> io::Result<()> {
    close_except_with(
        preserve,
        |fd| {
            // SAFETY: F_GETFD observes the caller-supplied descriptor without taking ownership.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        },
        close_range,
    )
}

fn close_except_with(
    preserve: &[RawFd],
    mut validate: impl FnMut(RawFd) -> io::Result<()>,
    mut close: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<()> {
    if preserve.len() > MAX_PRESERVED
        || preserve.iter().any(|fd| *fd < 0)
        || preserve.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "preserved descriptors must be nonnegative, strictly sorted, unique, and bounded",
        ));
    }
    for &fd in preserve {
        validate(fd)?;
    }
    let mut first = 0u32;
    for &fd in preserve {
        let fd = fd as u32;
        if first < fd {
            close(first, fd - 1)?;
        }
        first = fd + 1;
    }
    close(first, u32::MAX)
}

fn close_range(first: u32, last: u32) -> io::Result<()> {
    // SAFETY: close_range accepts unsigned bounds and flags 0. Ownership and
    // single-threaded requirements are imposed on the public caller.
    let result = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_failure_is_returned_without_continuing() {
        let mut calls = Vec::new();
        let result = close_except_with(
            &[2, 5],
            |_| Ok(()),
            |first, last| {
                calls.push((first, last));
                if first == 3 {
                    Err(io::Error::from_raw_os_error(libc::ENOSYS))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOSYS));
        assert_eq!(calls, [(0, 1), (3, 4)]);
    }

    #[test]
    fn empty_and_adjacent_preserve_sets_cover_the_full_range() {
        for (preserve, expected) in [
            (vec![], vec![(0, u32::MAX)]),
            (vec![0, 1, 2, 4], vec![(3, 3), (5, u32::MAX)]),
        ] {
            let mut calls = Vec::new();
            close_except_with(
                &preserve,
                |_| Ok(()),
                |first, last| {
                    calls.push((first, last));
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(calls, expected);
        }
    }

    #[test]
    fn closed_preserve_fd_fails_before_closure() {
        // SAFETY: this test is run in a subprocess so closure cannot affect the harness.
        if std::env::var_os("BACKWRAP_CLOSED_FD_CHILD").is_some() {
            let file = tempfile::tempfile().unwrap();
            use std::os::fd::AsRawFd;
            let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 1000) };
            assert!(fd >= 0);
            assert_eq!(unsafe { libc::close(fd) }, 0);
            let error = unsafe { close_except(&[fd]) }.unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EBADF));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "descriptors::tests::closed_preserve_fd_fails_before_closure",
                "--nocapture",
            ])
            .env("BACKWRAP_CLOSED_FD_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
