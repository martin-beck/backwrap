// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::Duration;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if !matches!(self.0.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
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

#[test]
fn malformed_journal_transfer_stays_held_by_actual_manager() -> io::Result<()> {
    for (marker, count, parent_retains) in [
        (b'X', 1, false),
        (b'P', 2, false),
        (b'P', 80, false),
        (b'X', 1, true),
    ] {
        malformed_transfer_scenario(marker, count, parent_retains)?;
    }
    malformed_transfer_peer_disconnect()?;
    Ok(())
}

fn malformed_transfer_peer_disconnect() -> io::Result<()> {
    use backwrap::transaction_record::ProtectedJournal;
    let root = tempfile::tempdir()?;
    std::fs::create_dir(root.path().join("entries"))?;
    std::fs::create_dir(root.path().join("staging"))?;
    std::fs::write(root.path().join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(root.path()) }?;
    let lock = journal.duplicate_lock_for_guardian()?;
    let source = std::fs::File::open(root.path())?;
    let parent = std::fs::File::open(root.path())?;
    let (sender, receiver) = UnixDatagram::pair()?;
    let fds = [receiver.as_raw_fd(), source.as_raw_fd(), parent.as_raw_fd()];
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .args(fds.map(|fd| fd.to_string()))
        .args([root.path(), root.path(), root.path(), root.path()])
        .args(["test", "--initialized-journal"]);
    unsafe {
        command.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut manager = ChildGuard(command.spawn()?);
    drop(receiver);
    let mut byte = b'X';
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
        libc::CMSG_DATA(header)
            .cast::<libc::c_int>()
            .write_unaligned(lock.as_raw_fd());
        assert_eq!(
            libc::sendmsg(sender.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
            1
        );
    }
    drop(sender);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut held = false;
    while std::time::Instant::now() < deadline {
        assert!(manager.0.try_wait()?.is_none());
        let path = format!("/proc/{}/fd", manager.0.id());
        let count = std::fs::read_dir(path)?
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter(|path| path == &root.path().join("lock"))
            .count();
        if count > 0 {
            held = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(held, "manager did not retain the received lock");
    drop((journal, lock));
    assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    Ok(())
}

fn malformed_transfer_scenario(marker: u8, count: usize, parent_retains: bool) -> io::Result<()> {
    use backwrap::transaction_record::ProtectedJournal;
    let root = tempfile::tempdir()?;
    std::fs::create_dir(root.path().join("entries"))?;
    std::fs::create_dir(root.path().join("staging"))?;
    std::fs::write(root.path().join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(root.path()) }?;
    let lock = journal.duplicate_lock_for_guardian()?;
    let directory = std::fs::File::open(root.path())?;
    let (parent, child) = UnixDatagram::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(3)))?;
    let parent_directory = std::fs::File::open(root.path())?;
    let fds = [
        child.as_raw_fd(),
        directory.as_raw_fd(),
        parent_directory.as_raw_fd(),
    ];
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .arg(fds[0].to_string())
        .arg(fds[1].to_string())
        .arg(fds[2].to_string())
        .args([root.path(), root.path(), root.path(), root.path()])
        .args(["test", "--initialized-journal"]);
    unsafe {
        command.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut manager = ChildGuard(command.spawn()?);
    drop(child);
    let mut byte = marker;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = vec![0usize; 128];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen =
        unsafe { libc::CMSG_SPACE((count * std::mem::size_of::<libc::c_int>()) as u32) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len =
            libc::CMSG_LEN((count * std::mem::size_of::<libc::c_int>()) as u32) as usize;
        for index in 0..count {
            libc::CMSG_DATA(header)
                .cast::<libc::c_int>()
                .add(index)
                .write_unaligned(lock.as_raw_fd());
        }
        assert_eq!(
            libc::sendmsg(parent.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
            1
        );
    }
    let mut status = [0u8; 1];
    assert_eq!(parent.recv(&mut status)?, 1);
    assert_eq!(&status, b"U");
    drop(parent);
    drop(lock);
    let mut retained = Some(journal);
    if !parent_retains {
        drop(retained.take());
    }
    assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    assert!(manager.0.try_wait()?.is_none());
    manager.0.kill()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if manager.0.try_wait()?.is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "manager did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if parent_retains {
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(retained.take());
    }
    assert!(unsafe { ProtectedJournal::open(root.path()) }.is_ok());
    Ok(())
}
