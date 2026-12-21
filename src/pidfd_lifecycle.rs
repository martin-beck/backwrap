// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT
//! Stable child identity and bounded polling, not a sandbox or tree supervisor.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

/// A pidfd for an exclusively owned direct child. It does not own the Child.
pub struct ChildIdentity {
    pidfd: OwnedFd,
    pid: u32,
}

impl ChildIdentity {
    /// Borrow the pidfd for transfer to an independently owned watchdog.
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }
    /// Return the PID associated with this identity.
    ///
    /// Numeric PID operations remain safe only while the caller maintains the
    /// exclusive child ownership required by `open`; a pidfd alone does not
    /// prevent PID reuse after the child has been reaped.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Open a stable kernel identity for an exclusively owned live child.
    ///
    /// No other thread or signal handler may reap the child while opening or
    /// using this identity; otherwise PID reuse can target an unrelated process.
    /// SIGCHLD must not be ignored or configured with SA_NOCLDWAIT from before
    /// spawn until pidfd acquisition: automatic reaping also permits reuse.
    /// This does not establish descendant containment or ownership.
    ///
    /// # Safety
    /// The caller must exclusively own waits for this child until identity is
    /// opened, prevent SIGCHLD auto-reaping from before spawn until acquisition,
    /// ensure no other reaper can race subsequent operations, and only call this
    /// for a child that has not already been reaped. A `Child` retains its PID
    /// after a successful wait, when that PID can refer to an unrelated process.
    pub unsafe fn open(child: &Child) -> io::Result<Self> {
        let pid = child.id();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pidfd: unsafe { OwnedFd::from_raw_fd(raw as i32) },
            pid,
        })
    }

    /// Signal the exact process, even if its numeric PID is later reused.
    pub fn kill(&self) -> io::Result<()> {
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Poll the child and reap it if exited before the deadline.
    ///
    /// This does not kill, reap, or otherwise account for descendants. Kernel
    /// I/O and an uninterruptible task can exceed any desired cleanup deadline;
    /// the timeout is best-effort rather than a hard wall-clock guarantee.
    /// Timeout is an error and is not proof of process-tree quiescence.
    pub fn wait(&self, child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
        if child.id() != self.pid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child does not match pidfd",
            ));
        }
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            let left = timeout
                .checked_sub(started.elapsed())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "child did not exit before deadline",
                    )
                })?;
            let mut poll = libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = left.as_millis().min(i32::MAX as u128) as i32;
            let result = unsafe { libc::poll(&mut poll, 1, millis.max(1)) };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}
