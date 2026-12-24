// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal transaction owner for a protected workspace and guarded launch.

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
    use std::os::unix::net::{UnixDatagram, UnixStream};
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
    let payload = match args.next() {
        None => None,
        Some(marker) => {
            if marker != "--payload" || workspace.is_none() {
                return Err("invalid payload marker or missing workspace".into());
            }
            let fd = parse_fd(args.next().ok_or("missing payload descriptor")?)?;
            let supervisor = PathBuf::from(args.next().ok_or("missing supervisor")?);
            let helper = PathBuf::from(args.next().ok_or("missing helper")?);
            let executable = PathBuf::from(args.next().ok_or("missing payload executable")?);
            let duration = args
                .next()
                .ok_or("missing payload timeout")?
                .into_string()
                .map_err(|_| "invalid payload timeout")?
                .parse::<u64>()?;
            let nonce = args
                .next()
                .ok_or("missing payload nonce")?
                .into_string()
                .map_err(|_| "invalid payload nonce")?;
            if fd == gate_fd
                || fd == socket_fd
                || duration == 0
                || nonce.len() != 32
                || !nonce.is_ascii()
            {
                return Err("invalid payload descriptor, timeout, or nonce".into());
            }
            let mut parsed = [0u8; 16];
            for (index, byte) in parsed.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&nonce[index * 2..index * 2 + 2], 16)?;
            }
            let spec = backwrap::offline_launch::OfflineLaunchSpec {
                supervisor,
                cgroup_path: group_path.clone(),
                helper,
                executable,
                arguments: args.by_ref().collect(),
                timeout: Duration::from_millis(duration),
                nonce: parsed,
                socket_policy: backwrap::isolation_plan::SocketPolicy::SeccompOffline,
            };
            Some((fd, spec))
        }
    };
    if gate_fd == socket_fd
        || !root.is_absolute()
        || !group_path.is_absolute()
        || transaction.is_empty()
        || timeout == 0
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
    for fd in [
        Some(gate.as_raw_fd()),
        Some(socket.as_raw_fd()),
        payload.as_ref().map(|(fd, _)| *fd),
    ]
    .into_iter()
    .flatten()
    {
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
            unsafe { backwrap::storage::PreparingStorageOwner::new(journal, transaction.clone()) };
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
            Ok(mut mounted) => {
                if !matches!(socket.send(b"M"), Ok(1)) {
                    loop {
                        std::thread::park();
                        std::hint::black_box((&mounted, &group));
                    }
                }
                if let Some((fd, spec)) = payload {
                    // SAFETY: the trusted launcher transfers this distinct stream descriptor.
                    let stream = unsafe { UnixStream::from_raw_fd(fd) };
                    // This endpoint must already be owned before receiving a pidfd:
                    // otherwise dropping the gate can recycle its numeric descriptor.
                    drop(gate);
                    // Entering the private mount namespace changes mount IDs for the
                    // same cgroup path; reopen its descriptor in that namespace before
                    // the guarded launcher compares the protected identity.
                    let launch_group = match unsafe { Cgroup::open(&group_path) } {
                        Ok(group) => group,
                        Err(_) => {
                            let _ = socket.send(b"U");
                            loop {
                                std::thread::park();
                                std::hint::black_box((&mounted, &group));
                            }
                        }
                    };
                    let launch = (|| -> Result<_, Box<dyn std::error::Error>> {
                        let pidfd = backwrap::supervisor_transfer::receive(&socket)?;
                        // SAFETY: the private channel is held only by the trusted outer owner,
                        // which sends the pidfd of its retained transaction guardian.
                        let guardian = unsafe {
                            backwrap::execution_authorization::Guardian::from_authenticated_pidfd(
                                pidfd,
                            )
                        }?;
                        let mut authorization =
                            backwrap::execution_authorization::AuthorizationReceiver::new(stream);
                        // SAFETY: the trusted outer owner retains recovery and protects all paths.
                        Ok(unsafe {
                            backwrap::offline_launch::OfflinePayloadLaunch::spawn_guarded(
                                &mut mounted,
                                spec,
                                &launch_group,
                                &transaction,
                                guardian,
                                &mut authorization,
                            )
                        }?)
                    })();
                    match launch {
                        Ok(mut launch) => {
                            let observation = match launch.exchange(timeout) {
                                Ok(()) => match launch.outcome() {
                                    Ok(outcome) if outcome.success() => b"S".as_slice(),
                                    Ok(_) => b"F".as_slice(),
                                    Err(_) => b"U".as_slice(),
                                },
                                Err(_) => b"U".as_slice(),
                            };
                            let _ = socket.send(observation);
                            loop {
                                std::thread::park();
                                std::hint::black_box((&launch, &group));
                            }
                        }
                        Err(_) => {
                            let _ = socket.send(b"U");
                            loop {
                                std::thread::park();
                                std::hint::black_box((&mounted, &group));
                            }
                        }
                    }
                }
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
    // Keep ownership live when no workspace was requested.
    loop {
        std::thread::park();
        std::hint::black_box((&journal, &group));
    }
}
