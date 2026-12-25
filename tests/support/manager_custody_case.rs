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
    valid_transfer_custody_scenario(true, false, false)?;
    eprintln!("MANAGER_NAMESPACE_FAILURE_CUSTODY=passed");
    if std::env::var_os("BACKWRAP_CUSTODY_PRIVILEGED").is_some() {
        for initialized in [false, true] {
            valid_transfer_custody_scenario(false, false, initialized)?;
            valid_transfer_custody_scenario(false, true, initialized)?;
        }
        eprintln!("MANAGER_POST_ADOPTION_CUSTODY_BOTH_STATES=passed");
        owner_namespace_failure_retains_received_lock(b'P')?;
        owner_namespace_failure_retains_received_lock(b'X')?;
        eprintln!("OWNER_NAMESPACE_FAILURE_CUSTODY=passed");
    }
    Ok(())
}

fn owner_namespace_failure_retains_received_lock(marker: u8) -> io::Result<()> {
    use backwrap::transaction_record::ProtectedJournal;
    use std::os::fd::FromRawFd;
    let root = tempfile::tempdir()?;
    std::fs::create_dir(root.path().join("entries"))?;
    std::fs::create_dir(root.path().join("staging"))?;
    std::fs::write(root.path().join("lock"), b"")?;
    let group = tempfile::Builder::new()
        .prefix("owner-custody-")
        .tempdir_in(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
        )?;
    let journal = unsafe { ProtectedJournal::open(root.path()) }?;
    let lock = journal.duplicate_lock_for_guardian()?;
    let (parent, child) = UnixDatagram::pair()?;
    let mut pipe = [0; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let gate_read = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let gate_write = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let fds = [gate_read.as_raw_fd(), child.as_raw_fd()];
    let mut command = Command::new("/backwrap-transaction-owner");
    command
        .args(fds.map(|fd| fd.to_string()))
        .arg(root.path())
        .arg(group.path())
        .args(["test", "10000"])
        .args([root.path(), root.path(), root.path()]);
    unsafe {
        command.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            deny_unshare()
        });
    }
    let mut owner = ChildGuard(command.spawn()?);
    drop((child, gate_read));
    let mut byte = marker;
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
        if libc::sendmsg(parent.as_raw_fd(), &message, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        assert!(owner.0.try_wait()?.is_none());
        if std::fs::read_to_string(format!("/proc/{}/wchan", owner.0.id()))?
            .trim()
            .starts_with("futex")
        {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner did not enter custody hold",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    parent.set_nonblocking(true)?;
    assert_eq!(
        parent.recv(&mut [0u8; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop((parent, gate_write, journal, lock));
    assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    owner.0.kill()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if owner.0.try_wait()?.is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let after = unsafe { ProtectedJournal::open(root.path()) }?;
    assert!(after.head_position()?.is_none());
    assert!(after.pending_transition()?.is_none());
    Ok(())
}

fn valid_transfer_custody_scenario(
    deny_namespace: bool,
    disconnect: bool,
    initialized: bool,
) -> io::Result<()> {
    use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State};
    let root = tempfile::tempdir()?;
    std::fs::create_dir(root.path().join("entries"))?;
    std::fs::create_dir(root.path().join("staging"))?;
    std::fs::write(root.path().join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(root.path()) }?;
    if initialized {
        let record = Record {
            version: 1,
            transaction_id: "test".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&record) }.map_err(io::Error::other)?;
    }
    let lock = journal.duplicate_lock_for_guardian()?;
    let directory = std::fs::File::open(root.path())?;
    let parent_directory = std::fs::File::open(root.path())?;
    let (parent, child) = UnixDatagram::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(10)))?;
    let fds = [
        child.as_raw_fd(),
        directory.as_raw_fd(),
        parent_directory.as_raw_fd(),
    ];
    let mut command = manager_command();
    command
        .args(fds.map(|fd| fd.to_string()))
        .args([root.path(), root.path(), root.path(), root.path()])
        .args([
            "test",
            if initialized {
                "--initialized-journal"
            } else {
                "--managed-journal"
            },
        ]);
    unsafe {
        command.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if deny_namespace {
                deny_unshare()?;
            }
            Ok(())
        });
    }
    let mut manager = ChildGuard(command.spawn()?);
    drop(child);
    let mut marker = b'P';
    let mut iov = libc::iovec {
        iov_base: (&mut marker as *mut u8).cast(),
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
        if libc::sendmsg(parent.as_raw_fd(), &message, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut status = [0u8; 1];
    assert_eq!(parent.recv(&mut status)?, 1);
    assert_eq!(status[0], if deny_namespace { b'U' } else { b'A' });
    if !deny_namespace && !disconnect {
        assert_eq!(parent.send(b"X")?, 1);
    }
    drop(parent);
    drop((journal, lock));
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let wait_channel_path = format!("/proc/{}/wchan", manager.0.id());
    loop {
        assert!(manager.0.try_wait()?.is_none());
        let wait_channel = std::fs::read_to_string(&wait_channel_path)?;
        let expected = if disconnect {
            "__skb_wait_for_more_packets"
        } else {
            "futex"
        };
        if wait_channel.trim().starts_with(expected) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("manager did not enter custody hold: {wait_channel}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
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
    let after = unsafe { ProtectedJournal::open(root.path()) }?;
    let head = after.head_position()?;
    if initialized {
        let head = head.expect("initialized journal lost its record");
        assert_eq!(head.sequence, 0);
        assert_eq!(head.record.transaction_id, "test");
        assert_eq!(head.record.backend, Backend::BtrfsOverlay);
        assert_eq!(head.record.state, State::Preparing);
    } else {
        assert!(head.is_none());
    }
    assert!(after.pending_transition()?.is_none());
    assert_eq!(
        std::fs::read_dir(root.path().join("entries"))?.count(),
        usize::from(initialized)
    );
    assert_eq!(std::fs::read_dir(root.path().join("staging"))?.count(), 0);
    Ok(())
}

fn deny_unshare() -> io::Result<()> {
    let mut filter = [
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: libc::SYS_unshare as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x0005_0000 | libc::EPERM as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0
        || unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) } < 0
    {
        return Err(io::Error::last_os_error());
    }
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
    let mut command = manager_command();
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
    let mut command = manager_command();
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

fn manager_command() -> Command {
    Command::new(
        std::env::var_os("BACKWRAP_CUSTODY_TEST_MANAGER")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-storage-manager").into()),
    )
}
