// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Isolate tests whose lock-release assertions require a process without unrelated forks.

use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

const ISOLATED_TEST: &str = "BACKWRAP_ISOLATED_LOCK_TEST";

pub(crate) fn run_isolated(name: &str) -> io::Result<bool> {
    if std::env::var(ISOLATED_TEST).as_deref() == Ok(name) {
        return Ok(false);
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(ISOLATED_TEST, name)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(io::Error::other("isolated lock test failed"));
                }
                return Ok(true);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other("isolated lock test timed out"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
}

#[test]
fn forked_child_retains_cloexec_lock_until_exit() -> io::Result<()> {
    use crate::transaction_record::JournalLock;
    use std::os::unix::net::UnixDatagram;

    if run_isolated("test_process::forked_child_retains_cloexec_lock_until_exit")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let path = root.path().join("lock");
    std::fs::write(&path, b"")?;
    let lock = JournalLock::acquire(&path)?;
    let (parent, child) = UnixDatagram::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(3)))?;
    child.set_read_timeout(Some(Duration::from_secs(3)))?;
    // SAFETY: the isolated helper has no other test threads; the child uses only
    // async-signal-safe syscalls before exiting and never returns to Rust code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        use std::os::fd::AsRawFd;
        unsafe {
            let fd = child.as_raw_fd();
            libc::send(fd, b"R".as_ptr().cast(), 1, 0);
            let mut byte = 0u8;
            libc::recv(fd, (&mut byte as *mut u8).cast(), 1, 0);
            libc::_exit(0);
        }
    }
    let mut child_guard = ChildGuard(Some(pid));
    drop(child);
    let mut byte = [0];
    parent.recv(&mut byte)?;
    assert_eq!(byte, *b"R");
    drop(lock);
    assert_eq!(
        JournalLock::acquire(&path).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    parent.send(b"X")?;
    // SAFETY: pid is our forked child; ChildGuard reaps it on every exit path.
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    child_guard.0 = None;
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    assert!(JournalLock::acquire(&path).is_ok());
    Ok(())
}

#[cfg(test)]
struct ChildGuard(Option<libc::pid_t>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // SAFETY: pid is our unreaped direct child.
            unsafe {
                if libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) == 0 {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                }
            }
        }
    }
}
