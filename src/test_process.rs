// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Isolate tests whose lock-release assertions require a process without unrelated forks.

use std::io;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ISOLATED_FD: &str = "BACKWRAP_ISOLATED_LOCK_TEST_FD";
const ISOLATED_PID: &str = "BACKWRAP_ISOLATED_LOCK_TEST_PARENT";
const READY: &[u8] = b"backwrap-isolated-test-ready-v1";

pub(crate) enum Run {
    Parent,
    Child(UnixStream),
}

impl Run {
    pub(crate) fn finish(self) -> io::Result<()> {
        if let Self::Child(mut channel) = self {
            channel.write_all(READY)?;
        }
        Ok(())
    }
}

pub(crate) fn run_isolated(name: &str) -> io::Result<Run> {
    let fd_env = std::env::var(ISOLATED_FD).ok();
    let pid_env = std::env::var(ISOLATED_PID).ok();
    if let Some(mut channel) = inherited_channel(fd_env.as_deref(), pid_env.as_deref())? {
        channel.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut marker = [0; 1];
        channel.read_exact(&mut marker)?;
        if marker != *b"I" {
            return Err(io::Error::other("invalid isolated test handshake"));
        }
        return Ok(Run::Child(channel));
    }
    let (mut channel, child_channel) = UnixStream::pair()?;
    channel.set_read_timeout(Some(Duration::from_secs(3)))?;
    let fd = child_channel.as_raw_fd();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(ISOLATED_FD, fd.to_string())
        .env(ISOLATED_PID, std::process::id().to_string())
        .env_remove("RUST_TEST_SKIP")
        .env_remove("RUST_TEST_INCLUDE_IGNORED")
        .env_remove("RUST_TEST_THREADS")
        .env_remove("RUST_TEST_NOCAPTURE")
        .stdin(Stdio::null());
    // SAFETY: only the dedicated child copy is made inheritable before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = SpawnGuard(Some(command.spawn()?));
    drop(child_channel);
    channel.write_all(b"I")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.0.as_mut().unwrap().try_wait() {
            Ok(Some(status)) => {
                child.0 = None;
                if !status.success() {
                    return Err(io::Error::other("isolated lock test failed"));
                }
                let mut marker = vec![0; READY.len()];
                channel.read_exact(&mut marker)?;
                if marker != READY {
                    return Err(io::Error::other(
                        "isolated test did not acknowledge completion",
                    ));
                }
                return Ok(Run::Parent);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                return Err(io::Error::other("isolated lock test timed out"));
            }
            Err(error) => return Err(error),
        }
    }
}

fn inherited_channel(
    fd_env: Option<&str>,
    pid_env: Option<&str>,
) -> io::Result<Option<UnixStream>> {
    if fd_env.is_some() != pid_env.is_some() {
        return Err(io::Error::other("incomplete isolated test handshake"));
    }
    if let (Some(raw_fd), Some(parent_pid)) = (fd_env, pid_env) {
        let fd: i32 = raw_fd.parse().map_err(io::Error::other)?;
        let parent: libc::pid_t = parent_pid.parse().map_err(io::Error::other)?;
        if fd < 3 || unsafe { libc::getppid() } != parent {
            return Err(io::Error::other("invalid isolated test parent"));
        }
        // SAFETY: fcntl duplicates an open descriptor without taking ownership
        // of the ambient descriptor, and returns a new owned descriptor.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: duplicate is a newly-owned descriptor; conversion validates
        // neither its type nor its peer, so check the socket type below.
        let channel = unsafe { UnixStream::from_raw_fd(duplicate) };
        let mut socket_type = 0i32;
        let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                duplicate,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut i32).cast(),
                &mut length,
            )
        };
        if result != 0 || socket_type != libc::SOCK_STREAM {
            return Err(io::Error::other(
                "isolated test descriptor is not a stream socket",
            ));
        }
        return Ok(Some(channel));
    }
    Ok(None)
}

struct SpawnGuard(Option<std::process::Child>);

impl Drop for SpawnGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
    }
}

#[test]
fn forked_child_retains_cloexec_lock_until_exit() -> io::Result<()> {
    use crate::transaction_record::JournalLock;
    use std::os::unix::net::UnixDatagram;

    let run = run_isolated("test_process::forked_child_retains_cloexec_lock_until_exit")?;
    if matches!(run, Run::Parent) {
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
    run.finish()
}

#[test]
fn forked_child_retains_rejected_handoff_lock_until_exit() -> io::Result<()> {
    use crate::recovery_handoff::{receive, send};
    use crate::transaction_record::ProtectedJournal;
    use std::os::unix::net::UnixDatagram;

    let run = run_isolated("test_process::forked_child_retains_rejected_handoff_lock_until_exit")?;
    if matches!(run, Run::Parent) {
        return Ok(());
    }
    let parent = tempfile::tempdir()?;
    let root = parent.path().join("journal");
    std::fs::create_dir(&root)?;
    std::fs::create_dir(root.join("entries"))?;
    std::fs::create_dir(root.join("staging"))?;
    std::fs::write(root.join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(&root) }?;
    let bundle = journal.duplicate_for_custodian()?;
    let (sender, receiver) = UnixDatagram::pair()?;
    send(&sender, [7; 16], bundle.as_fds())?;
    let rejected = unsafe { receive(&receiver, [8; 16], Duration::from_secs(1)) }.unwrap_err();
    assert_eq!(rejected.error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(rejected.descriptors.len(), 4);
    let (control, child_control) = UnixDatagram::pair()?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    child_control.set_read_timeout(Some(Duration::from_secs(3)))?;
    // SAFETY: this isolated helper has no other test threads, and the child
    // performs only async-signal-safe syscalls before exiting.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            let fd = child_control.as_raw_fd();
            libc::send(fd, b"R".as_ptr().cast(), 1, 0);
            let mut byte = 0u8;
            libc::recv(fd, (&mut byte as *mut u8).cast(), 1, 0);
            libc::_exit(0);
        }
    }
    let mut child_guard = ChildGuard(Some(pid));
    drop(child_control);
    let mut marker = [0];
    control.recv(&mut marker)?;
    assert_eq!(marker, *b"R");
    drop(bundle);
    drop(journal);
    drop(rejected);
    assert_eq!(
        unsafe { ProtectedJournal::open(&root) }
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    control.send(b"X")?;
    let mut status = 0;
    // SAFETY: pid is our forked child; ChildGuard reaps it on every exit path.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    child_guard.0 = None;
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    assert!(unsafe { ProtectedJournal::open(&root) }.is_ok());
    run.finish()
}

#[test]
fn isolated_unknown_test_cannot_succeed() {
    assert!(run_isolated("test_process::no_such_test").is_err());
}

#[test]
fn isolated_channel_rejects_bad_environment_without_stealing_descriptors() {
    let parent = unsafe { libc::getppid() }.to_string();
    assert!(inherited_channel(Some("3"), None).is_err());
    assert!(inherited_channel(Some("999999"), Some(&parent)).is_err());
    let (stream, _peer) = UnixStream::pair().unwrap();
    let fd = stream.as_raw_fd().to_string();
    assert!(inherited_channel(Some(&fd), Some("0")).is_err());
    let duplicated = inherited_channel(Some(&fd), Some(&parent))
        .unwrap()
        .unwrap();
    drop(duplicated);
    assert!(stream.local_addr().is_ok());
    let file = std::fs::File::open("/dev/null").unwrap();
    assert!(inherited_channel(Some(&file.as_raw_fd().to_string()), Some(&parent)).is_err());
    assert!(file.metadata().is_ok());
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
