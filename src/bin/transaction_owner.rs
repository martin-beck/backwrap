// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal transaction owner. It does not execute a payload or enforce isolation.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap-transaction-owner: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-transaction-owner requires Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::process_lifecycle::Cgroup;
    use backwrap::supervisor_recovery::{JournalHandoffError, receive_preparing_journal_and_ack};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::time::Duration;

    let mut args = std::env::args_os().skip(1);
    let parse_fd = |value: std::ffi::OsString| {
        value
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or("invalid owner descriptor")
    };
    let gate_fd = parse_fd(args.next().ok_or("missing gate descriptor")?)?;
    let socket_fd = parse_fd(args.next().ok_or("missing journal descriptor")?)?;
    let root = PathBuf::from(args.next().ok_or("missing journal path")?);
    let group_path = PathBuf::from(args.next().ok_or("missing cgroup path")?);
    let transaction = args
        .next()
        .ok_or("missing transaction id")?
        .into_string()
        .map_err(|_| "invalid transaction id")?;
    let timeout = args
        .next()
        .ok_or("missing timeout")?
        .into_string()
        .map_err(|_| "invalid timeout")?
        .parse::<u64>()?;
    let workspace = match args.next() {
        None => None,
        Some(source) => {
            let parent = PathBuf::from(args.next().ok_or("missing workspace parent")?);
            let target = PathBuf::from(args.next().ok_or("missing workspace target")?);
            let source = PathBuf::from(source);
            if !source.is_absolute() || !parent.is_absolute() || !target.is_absolute() {
                return Err("workspace paths must be absolute".into());
            }
            Some((source, parent, target))
        }
    };
    if gate_fd == socket_fd
        || !root.is_absolute()
        || !group_path.is_absolute()
        || transaction.is_empty()
        || timeout == 0
        || args.next().is_some()
    {
        return Err("invalid owner arguments".into());
    }
    // SAFETY: the trusted launcher owns and transfers these distinct descriptors.
    let (mut gate, socket) = unsafe {
        (
            std::fs::File::from_raw_fd(gate_fd),
            UnixDatagram::from_raw_fd(socket_fd),
        )
    };
    for fd in [gate.as_raw_fd(), socket.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let mut gate_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(gate.as_raw_fd(), gate_stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful fstat initialized this structure.
    let gate_stat = unsafe { gate_stat.assume_init() };
    let flags = unsafe { libc::fcntl(gate.as_raw_fd(), libc::F_GETFL) };
    if gate_stat.st_mode & libc::S_IFMT != libc::S_IFIFO
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || flags & libc::O_NONBLOCK != 0
    {
        return Err("owner gate must be a blocking readable pipe".into());
    }
    let timeout = Duration::from_millis(timeout);
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    // SAFETY: the launcher protects the selected cgroup and journal paths.
    let group = unsafe { Cgroup::open(&group_path) }?;
    let journal =
        match unsafe { receive_preparing_journal_and_ack(&socket, &root, &group, &transaction) } {
            Ok(journal) => journal,
            Err(JournalHandoffError::Receive(error)) => return Err(error.into()),
            Err(JournalHandoffError::Adopt(error)) => {
                eprintln!(
                    "journal adoption failed; retaining received lock: {}",
                    error.error
                );
                loop {
                    std::thread::park();
                    std::hint::black_box(&error.lock);
                }
            }
            Err(JournalHandoffError::Retained { error, journal }) => {
                eprintln!("journal acknowledgement failed; retaining journal: {error}");
                loop {
                    std::thread::park();
                    std::hint::black_box(&journal);
                }
            }
        };
    let mut byte = [0u8; 1];
    if let Err(error) = gate.read_exact(&mut byte) {
        eprintln!("owner gate closed: {error}; retaining journal");
        loop {
            std::thread::park();
            std::hint::black_box((&journal, &group));
        }
    }
    if byte != *b"G" {
        eprintln!("invalid owner gate token; retaining journal");
        loop {
            std::thread::park();
            std::hint::black_box((&journal, &group));
        }
    }
    if let Err(error) = socket.send(b"G") {
        eprintln!("owner gate acknowledgement failed: {error}; retaining journal");
        loop {
            std::thread::park();
            std::hint::black_box((&journal, &group));
        }
    }
    if let Some((source, parent, target)) = workspace {
        // SAFETY: the trusted launcher protects these paths and journal.
        let mut storage =
            unsafe { backwrap::storage::PreparingStorageOwner::new(journal, transaction) };
        if unsafe { storage.prepare(&source, &parent) }.is_err() {
            let _ = socket.send(b"F");
            loop {
                std::thread::park();
                std::hint::black_box((&storage, &group));
            }
        }
        let namespace = match backwrap::overlay_mount::PrivateMountNamespace::enter() {
            Ok(namespace) => namespace,
            Err(_) => {
                let _ = socket.send(b"F");
                loop {
                    std::thread::park();
                    std::hint::black_box((&storage, &group));
                }
            }
        };
        // SAFETY: the trusted launcher protects these paths and retains recovery.
        let mounted = unsafe {
            backwrap::storage_workspace::MountedWorkspace::mount(
                &mut storage,
                &namespace,
                &parent,
                &target,
            )
        };
        match mounted {
            Ok(mounted) => {
                let _ = socket.send(b"M");
                loop {
                    std::thread::park();
                    std::hint::black_box((&mounted, &group));
                }
            }
            Err(_) => {
                let _ = socket.send(b"F");
                loop {
                    std::thread::park();
                    std::hint::black_box((&storage, &group));
                }
            }
        }
    }
    // Keep ownership live; storage preparation and payload launch are not yet wired.
    loop {
        std::thread::park();
        std::hint::black_box((&journal, &group));
    }
}
