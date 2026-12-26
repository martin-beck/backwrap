// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn recovery_manager(root: &std::path::Path) -> std::io::Result<(Reap, UnixDatagram)> {
    let (parent, child) = UnixDatagram::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(5)))?;
    let fd = child.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .arg("--recovery-only")
        .arg(fd.to_string())
        .arg(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the isolated helper inherits only the selected test socket.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = Reap(command.spawn()?);
    drop(child);
    Ok((process, parent))
}

#[test]
fn recovery_only_process_retains_own_lock_and_never_mutates() -> std::io::Result<()> {
    use backwrap::transaction_record::ProtectedJournal;
    let parent = tempfile::tempdir()?;
    let created = unsafe { backwrap::recovery_journal::create(parent.path(), "journal") }?;
    let evidence = created.path().join("staging/partial");
    std::fs::write(&evidence, b"unresolved")?;
    let intent = created.path().join("transition-intent.json");
    let receipt = created.path().join("result-publication-0-example.json");
    std::fs::write(&intent, b"uncertain intent")?;
    std::fs::write(&receipt, b"uncertain receipt")?;
    let (mut owner, channel) = recovery_manager(created.path())?;
    let mut status = [0; 1];
    assert_eq!(channel.recv(&mut status)?, 1);
    assert_eq!(&status, b"R");
    let (mut competitor, competing_channel) = recovery_manager(created.path())?;
    assert!(competing_channel.recv(&mut status).is_err());
    assert_eq!(competitor.0.wait()?.code(), Some(125));
    assert_eq!(
        unsafe { ProtectedJournal::open(created.path()) }
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    channel.send(b"initialize")?;
    channel.send(b"resolve")?;
    assert!(
        matches!(channel.recv(&mut status), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    drop(channel);
    assert!(owner.0.try_wait()?.is_none());
    assert_eq!(std::fs::read(&evidence)?, b"unresolved");
    owner.0.kill()?;
    owner.0.wait()?;
    assert!(unsafe { ProtectedJournal::open(created.path()) }.is_ok());
    let (mut restarted, channel) = recovery_manager(created.path())?;
    assert_eq!(channel.recv(&mut status)?, 1);
    assert_eq!(&status, b"R");
    assert_eq!(std::fs::read(evidence)?, b"unresolved");
    assert_eq!(std::fs::read(intent)?, b"uncertain intent");
    assert_eq!(std::fs::read(receipt)?, b"uncertain receipt");
    restarted.0.kill()?;
    restarted.0.wait()?;
    Ok(())
}

#[test]
fn recovery_only_full_status_queue_and_closed_peer_retain_lock() -> std::io::Result<()> {
    use backwrap::transaction_record::ProtectedJournal;
    let parent = tempfile::tempdir()?;
    let created = unsafe { backwrap::recovery_journal::create(parent.path(), "journal") }?;
    let (receiver, sender) = UnixDatagram::pair()?;
    sender.set_nonblocking(true)?;
    loop {
        match sender.send(b"fill") {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    sender.set_nonblocking(false)?;
    let fd = sender.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .arg("--recovery-only")
        .arg(fd.to_string())
        .arg(created.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut owner = Reap(command.spawn()?);
    drop(sender);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let identity = std::fs::metadata(created.path().join("lock"))?;
    use std::os::unix::fs::MetadataExt;
    loop {
        let mut owns_lock_file = false;
        for entry in std::fs::read_dir(format!("/proc/{}/fd", owner.0.id()))? {
            let entry = entry?;
            match std::fs::metadata(entry.path()) {
                Ok(found) if (found.dev(), found.ino()) == (identity.dev(), identity.ino()) => {
                    owns_lock_file = true;
                }
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        if owns_lock_file {
            break;
        }
        assert!(owner.0.try_wait()?.is_none());
        assert!(
            std::time::Instant::now() < deadline,
            "manager did not acquire journal"
        );
        std::thread::yield_now();
    }
    // The full queue made the status send fail. Drain it and ensure no late
    // readiness appears: a blocking send would now have completed.
    receiver.set_nonblocking(true)?;
    let mut frame = [0; 8];
    loop {
        match receiver.recv(&mut frame) {
            Ok(count) => assert_eq!(&frame[..count], b"fill"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        matches!(receiver.recv(&mut frame), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    drop(receiver);
    assert!(owner.0.try_wait()?.is_none());
    assert_eq!(
        unsafe { ProtectedJournal::open(created.path()) }
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    owner.0.kill()?;
    owner.0.wait()?;
    Ok(())
}

#[test]
fn recovery_only_rejects_invalid_channel_descriptors_before_open() -> std::io::Result<()> {
    let parent = tempfile::tempdir()?;
    let created = unsafe { backwrap::recovery_journal::create(parent.path(), "journal") }?;
    let binary = env!("CARGO_BIN_EXE_backwrap-storage-manager");
    for fd in ["-1", "bad", "99999"] {
        let status = Command::new(binary)
            .arg("--recovery-only")
            .arg(fd)
            .arg(created.path())
            .status()?;
        assert_eq!(status.code(), Some(125));
    }
    let directory = std::fs::File::open(created.path())?;
    let fd = directory.as_raw_fd();
    let mut command = Command::new(binary);
    command
        .arg("--recovery-only")
        .arg(fd.to_string())
        .arg(created.path());
    // SAFETY: only the test-owned directory is inherited.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert_eq!(command.status()?.code(), Some(125));
    assert!(
        unsafe { backwrap::transaction_record::ProtectedJournal::open(created.path()) }.is_ok()
    );
    Ok(())
}

#[test]
fn executable_rejects_invalid_and_duplicate_descriptors() {
    let binary = env!("CARGO_BIN_EXE_backwrap-storage-manager");
    for descriptors in [["99999", "99998", "99997"], ["3", "3", "4"]] {
        let output = Command::new(binary)
            .args(descriptors)
            .args(["/", "/", "/", "/", "test"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125));
    }
}

#[test]
fn executable_rejects_wrong_descriptor_types() {
    let file = std::fs::File::open("/").unwrap();
    let fd = file.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .args([fd.to_string(), (fd + 1).to_string(), (fd + 2).to_string()])
        .args(["/", "/", "/", "/", "test"]);
    // SAFETY: this test transfers only its own directory descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert_eq!(command.output().unwrap().status.code(), Some(125));
}
