// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn manager_binary() -> std::ffi::OsString {
    std::env::var_os("BACKWRAP_TEST_STORAGE_MANAGER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-storage-manager").into())
}

struct Reap(Child);

struct ManagerReap(backwrap::manager_process::ManagerProcess);

impl Drop for ManagerReap {
    fn drop(&mut self) {
        let _ = self.0.child_mut().kill();
        let _ = self.0.child_mut().wait(Duration::from_secs(3));
    }
}

#[test]
#[ignore = "requires a private mount namespace"]
fn self_owned_manager_acquires_and_retains_journal() -> std::io::Result<()> {
    use backwrap::manager_process::{ManagerPaths, ManagerProcess};
    use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    let parent = tempfile::tempdir()?;
    let created = unsafe { backwrap::recovery_journal::create(parent.path(), "journal") }?;
    let binary = manager_binary();
    let paths = ManagerPaths {
        journal: created.path(),
        source: parent.path(),
        parent: parent.path(),
        target: parent.path(),
        transaction: "self-owned",
    };
    let spawn = || {
        unsafe {
            ManagerProcess::spawn_self_owned(Path::new(&binary), &paths, Duration::from_secs(5))
        }
        .map(ManagerReap)
        .map_err(|_| std::io::Error::other("manager spawn failed"))
    };
    let unrelated = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(parent.path().join("unrelated-open-fd"))?;
    let unrelated_metadata = unrelated.metadata()?;
    let original_flags = unsafe { libc::fcntl(unrelated.as_raw_fd(), libc::F_GETFD) };
    if original_flags < 0 || unsafe { libc::fcntl(unrelated.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let spawned = spawn();
    if unsafe { libc::fcntl(unrelated.as_raw_fd(), libc::F_SETFD, original_flags) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut manager = spawned?;
    assert!(manager.0.prepare_once().is_err());
    manager.0.self_owned_ready_once()?;
    assert!(manager.0.self_owned_ready_once().is_err());
    let lock = std::fs::metadata(created.path().join("lock"))?;
    let pid = manager.0.child_mut().identity().pid();
    let mut found = false;
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        match std::fs::metadata(entry?.path()) {
            Ok(metadata) => {
                assert_ne!(
                    (metadata.dev(), metadata.ino()),
                    (unrelated_metadata.dev(), unrelated_metadata.ino()),
                    "manager inherited an unrelated non-CLOEXEC descriptor"
                );
                found |= (metadata.dev(), metadata.ino()) == (lock.dev(), lock.ino());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    assert!(found, "manager does not hold the expected lock inode");
    assert_eq!(
        unsafe { ProtectedJournal::open(created.path()) }
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut competitor = spawn()?;
    assert!(competitor.0.self_owned_ready_once().is_err());
    assert!(competitor.0.prepare_once().is_err());
    manager.0.child_mut().kill()?;
    manager.0.child_mut().wait(Duration::from_secs(3))?;
    let journal = unsafe { ProtectedJournal::open(created.path()) }?;
    unsafe {
        journal.initialize(&Record {
            version: 1,
            transaction_id: "self-owned".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        })
    }
    .map_err(std::io::Error::other)?;
    drop(journal);
    let mut dirty = spawn()?;
    assert!(dirty.0.self_owned_ready_once().is_err());
    assert!(dirty.0.prepare_once().is_err());
    assert_eq!(
        unsafe { ProtectedJournal::open(created.path()) }
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    dirty.0.child_mut().kill()?;
    dirty.0.child_mut().wait(Duration::from_secs(3))?;
    assert!(unsafe { ProtectedJournal::open(created.path()) }.is_ok());
    eprintln!("MANAGER_SELF_OWNED_CUSTODY=passed");
    Ok(())
}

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
    let mut command = Command::new(manager_binary());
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
    let mut command = Command::new(manager_binary());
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
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut owner = Reap(command.spawn()?);
    drop(sender);
    let pid = owner.0.id() as libc::pid_t;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut pending_status_send = false;
    loop {
        let mut status = 0;
        let observed = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if observed < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted
                && std::time::Instant::now() < deadline
            {
                continue;
            }
            return Err(error);
        }
        if observed == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "manager syscall trace timed out"
            );
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        assert!(
            libc::WIFSTOPPED(status),
            "manager exited during syscall trace"
        );
        if libc::WSTOPSIG(status) == libc::SIGTRAP {
            assert_eq!(
                unsafe {
                    libc::ptrace(
                        libc::PTRACE_SETOPTIONS,
                        pid,
                        0,
                        libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL,
                    )
                },
                0
            );
        } else {
            assert_eq!(libc::WSTOPSIG(status), libc::SIGTRAP | 0x80);
            let mut info = std::mem::MaybeUninit::<libc::ptrace_syscall_info>::zeroed();
            let size = unsafe {
                libc::ptrace(
                    libc::PTRACE_GET_SYSCALL_INFO,
                    pid,
                    std::mem::size_of::<libc::ptrace_syscall_info>(),
                    info.as_mut_ptr(),
                )
            };
            assert!(size >= 0, "cannot inspect syscall information");
            let info = unsafe { info.assume_init() };
            let union_offset = std::mem::offset_of!(libc::ptrace_syscall_info, u);
            match info.op {
                libc::PTRACE_SYSCALL_INFO_ENTRY => {
                    assert!(
                        size as usize
                            >= union_offset
                                + std::mem::size_of::<libc::__c_anonymous_ptrace_syscall_info_entry>(
                                )
                    );
                    let entry = unsafe { info.u.entry };
                    pending_status_send = entry.nr == libc::SYS_sendto as u64
                        && entry.args[2] == 1
                        && entry.args[3] & libc::MSG_DONTWAIT as u64 != 0;
                }
                libc::PTRACE_SYSCALL_INFO_EXIT if pending_status_send => {
                    assert!(
                        size as usize
                            >= union_offset
                                + std::mem::offset_of!(
                                    libc::__c_anonymous_ptrace_syscall_info_exit,
                                    is_error
                                )
                                + std::mem::size_of::<u8>()
                    );
                    let exit = unsafe { info.u.exit };
                    assert_eq!(
                        exit.sval,
                        -(libc::EAGAIN as i64),
                        "full status send did not fail with EAGAIN"
                    );
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, 0) }, 0);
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
    assert_eq!(unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) }, 0);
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
    let binary = manager_binary();
    for fd in ["-1", "bad", "99999"] {
        let status = Command::new(&binary)
            .arg("--recovery-only")
            .arg(fd)
            .arg(created.path())
            .status()?;
        assert_eq!(status.code(), Some(125));
    }
    let directory = std::fs::File::open(created.path())?;
    let fd = directory.as_raw_fd();
    let mut command = Command::new(&binary);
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
    let binary = manager_binary();
    for descriptors in [["99999", "99998", "99997"], ["3", "3", "4"]] {
        let output = Command::new(&binary)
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
    let mut command = Command::new(manager_binary());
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
