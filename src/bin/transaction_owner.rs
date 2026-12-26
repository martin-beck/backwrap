// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal transaction owner for a protected workspace and guarded launch.

#[cfg(target_os = "linux")]
macro_rules! run_mounted {
    ($mounted:ident, $payload:expr, $gate:ident, $socket:ident, $group:ident, $group_path:ident, $transaction:ident, $timeout:ident, $spawn:expr, $intent:expr) => {{
        if !matches!($socket.send(b"M"), Ok(1)) {
            loop {
                std::thread::park();
                std::hint::black_box((&$mounted, &$group));
            }
        }
        if let Some((fd, spec)) = $payload {
            let stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
            drop($gate);
            let launch_group =
                match unsafe { backwrap::process_lifecycle::Cgroup::open(&$group_path) } {
                    Ok(group) => group,
                    Err(_) => {
                        let _ = $socket.send(b"U");
                        loop {
                            std::thread::park();
                            std::hint::black_box((&$mounted, &$group));
                        }
                    }
                };
            let launch = (|| -> Result<_, Box<dyn std::error::Error>> {
                let pidfd = backwrap::supervisor_transfer::receive(&$socket)?;
                let guardian = unsafe {
                    backwrap::execution_authorization::Guardian::from_authenticated_pidfd(pidfd)
                }?;
                let mut authorization =
                    backwrap::execution_authorization::AuthorizationReceiver::new(stream);
                Ok(unsafe {
                    ($spawn)(
                        &mut $mounted,
                        spec,
                        &launch_group,
                        &$transaction,
                        guardian,
                        &mut authorization,
                        $intent,
                    )
                }?)
            })();
            match launch {
                Ok(mut launch) => {
                    let observation = match launch.exchange($timeout) {
                        // SAFETY: this internal owner relies on its trusted
                        // launcher to protect paths, cgroup and mount users.
                        Ok(()) => match unsafe { launch.finalize_retained(&launch_group) } {
                            Ok(true) => b"S".as_slice(),
                            Ok(false) => b"F".as_slice(),
                            Err(_) => b"U".as_slice(),
                        },
                        Err(_) => b"U".as_slice(),
                    };
                    let _ = $socket.send(observation);
                    loop {
                        std::thread::park();
                        std::hint::black_box((&launch, &$group));
                    }
                }
                Err(_) => {
                    let _ = $socket.send(b"U");
                    loop {
                        std::thread::park();
                        std::hint::black_box((&$mounted, &$group));
                    }
                }
            }
        }
        loop {
            std::thread::park();
            std::hint::black_box((&$mounted, &$group));
        }
    }};
}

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
    use backwrap::supervisor_recovery::{JournalHandoffError, adopt_preparing_journal_and_ack};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::time::Duration;

    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--manager-owned-no-journal"))
    {
        return backwrap::manager_observer::manager_owned_child_main().map_err(Into::into);
    }
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--manager-owned-custodian-observer"))
    {
        return backwrap::manager_observer::custodian_observer_child_main().map_err(Into::into);
    }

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
    let mut next = args.next();
    let descriptors = if next.as_deref() == Some(std::ffi::OsStr::new("--descriptor-workspace")) {
        let source = parse_fd(args.next().ok_or("missing source descriptor")?)?;
        let parent = parse_fd(args.next().ok_or("missing parent descriptor")?)?;
        if workspace.is_none()
            || source == parent
            || [gate_fd, socket_fd].contains(&source)
            || [gate_fd, socket_fd].contains(&parent)
        {
            return Err("invalid workspace descriptors".into());
        }
        next = args.next();
        Some((source, parent))
    } else {
        None
    };
    let external_intent =
        next.as_deref() == Some(std::ffi::OsStr::new("--external-intent-channel"));
    let intent_fd =
        if external_intent || next.as_deref() == Some(std::ffi::OsStr::new("--intent-channel")) {
            let fd = parse_fd(args.next().ok_or("missing intent channel descriptor")?)?;
            if descriptors.is_none()
                || [gate_fd, socket_fd].contains(&fd)
                || descriptors.is_some_and(|(source, parent)| fd == source || fd == parent)
            {
                return Err("invalid intent channel descriptor".into());
            }
            next = args.next();
            Some(fd)
        } else {
            None
        };
    let manager_fd = if next.as_deref() == Some(std::ffi::OsStr::new("--intent-manager-pidfd")) {
        let fd = parse_fd(args.next().ok_or("missing manager pidfd")?)?;
        if !external_intent
            || [gate_fd, socket_fd].contains(&fd)
            || intent_fd == Some(fd)
            || descriptors.is_some_and(|(source, parent)| fd == source || fd == parent)
        {
            return Err("invalid manager pidfd".into());
        }
        next = args.next();
        Some(fd)
    } else {
        None
    };
    if external_intent && manager_fd.is_none() {
        return Err("external intent requires a manager pidfd".into());
    }
    let payload = match next {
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
                || intent_fd == Some(fd)
                || manager_fd == Some(fd)
                || descriptors.is_some_and(|(source, parent)| fd == source || fd == parent)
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
        descriptors.map(|(source, _)| source),
        descriptors.map(|(_, parent)| parent),
        intent_fd,
        manager_fd,
    ]
    .into_iter()
    .flatten()
    {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let manager = manager_fd
        .map(|fd| unsafe {
            backwrap::execution_authorization::Guardian::from_authenticated_pidfd(
                std::os::fd::OwnedFd::from_raw_fd(fd),
            )
        })
        .transpose()?;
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
    let lock = match backwrap::supervisor_transfer::receive_descriptor_retaining(&socket) {
        Ok(lock) => lock,
        Err(failure) if failure.descriptors.is_empty() => return Err(failure.error.into()),
        Err(failure) => loop {
            std::thread::park();
            std::hint::black_box(&failure);
        },
    };
    let namespace = if workspace.is_some() {
        match backwrap::overlay_mount::PrivateMountNamespace::enter() {
            Ok(namespace) => Some(namespace),
            Err(error) => {
                eprintln!("owner namespace setup failed; retaining received lock: {error}");
                loop {
                    std::thread::park();
                    std::hint::black_box((&lock, &group));
                }
            }
        }
    } else {
        None
    };
    let journal = match unsafe {
        adopt_preparing_journal_and_ack(&socket, &root, &group, &transaction, lock)
    } {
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
        if let Some((source_fd, parent_fd)) = descriptors {
            // SAFETY: the launcher transfers distinct descriptors under its protected-path contract.
            let (source_handle, parent_handle) = unsafe {
                (
                    std::fs::File::from_raw_fd(source_fd),
                    std::fs::File::from_raw_fd(parent_fd),
                )
            };
            let namespace = namespace.as_ref().expect("workspace namespace is present");
            // Resolve caller-protected paths in this namespace and verify the
            // same objects remain associated with the inherited descriptors.
            let reopen = |path: &std::path::Path, old: &std::fs::File| {
                use rustix::fs::{self, Mode, OFlags, ResolveFlags};
                use std::os::unix::fs::MetadataExt;
                let new = std::fs::File::from(fs::openat2(
                    fs::CWD,
                    path,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::NO_SYMLINKS,
                )?);
                let a = old.metadata()?;
                let b = new.metadata()?;
                if !b.is_dir() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err(std::io::Error::other("workspace path identity changed"));
                }
                Ok(new)
            };
            let (source_handle, parent_handle) = match (
                reopen(&source, &source_handle),
                reopen(&parent, &parent_handle),
            ) {
                (Ok(source), Ok(parent)) => (source, parent),
                _ => {
                    let _ = socket.send(b"F");
                    loop {
                        std::thread::park();
                        std::hint::black_box((&journal, &group, &source_handle, &parent_handle));
                    }
                }
            };
            let mut storage = unsafe {
                backwrap::storage::DescriptorStorageOwner::new(journal, transaction.clone())
            };
            let prepared = unsafe { storage.prepare(&parent_handle, "overlay") }
                .and_then(|()| unsafe { storage.prepare_baseline(&source_handle, "baseline") });
            if let Err(error) = prepared {
                let result = match error {
                    backwrap::transaction_record::PublishError::BeforePublication(_) => b"F",
                    backwrap::transaction_record::PublishError::PublishedButNotDurable(_) => b"U",
                };
                let _ = socket.send(result);
                loop {
                    std::thread::park();
                    std::hint::black_box((&storage, &group, &source_handle, &parent_handle));
                }
            }
            let mounted = unsafe {
                backwrap::storage_workspace::MountedDescriptorWorkspace::mount(
                    &mut storage,
                    namespace,
                    &target,
                )
            };
            match mounted {
                Ok(mut mounted) => {
                    let mut intent_stream = intent_fd
                        .map(|fd| unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) });
                    run_mounted!(
                        mounted,
                        payload,
                        gate,
                        socket,
                        group,
                        group_path,
                        transaction,
                        timeout,
                        |workspace,
                         spec,
                         group,
                         transaction,
                         guardian,
                         authorization,
                         intent: &mut Option<std::os::unix::net::UnixStream>| {
                            match intent.take() {
                                Some(mut stream) => {
                                    if external_intent {
                                        let mut requester = backwrap::intent_exchange::IntentRequester::new(stream);
                                        let manager = manager.as_ref().ok_or_else(|| std::io::Error::other("manager unavailable"))?;
                                        return backwrap::offline_launch::OfflinePayloadLaunch::observe_guarded_descriptor_external_monitored_once(
                                            workspace, spec, group, transaction, guardian, authorization,
                                            &mut |proposal, guardian| requester.request_guarded(proposal, timeout, guardian, manager),
                                        );
                                    }
                                    let mut publish = |proposal: &backwrap::transaction_record::TransitionIntent| {
                                        use std::io::Write;
                                        let bytes = serde_json::to_vec(proposal)?;
                                        if bytes.len() > 16_384 {
                                            return Err(std::io::Error::other("intent exceeds limit"));
                                        }
                                        let deadline = std::time::Instant::now()
                                            .checked_add(timeout)
                                            .ok_or_else(|| std::io::Error::other("intent deadline overflow"))?;
                                        let mut frame = Vec::with_capacity(bytes.len() + 4);
                                        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                                        frame.extend_from_slice(&bytes);
                                        let mut written = 0;
                                        while written < frame.len() {
                                            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                                            if remaining.is_zero() {
                                                let _ = stream.shutdown(std::net::Shutdown::Write);
                                                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "intent write timed out"));
                                            }
                                            stream.set_write_timeout(Some(remaining))?;
                                            match stream.write(&frame[written..]) {
                                                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "intent peer closed")),
                                                Ok(count) => written += count,
                                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                                                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                                                    let _ = stream.shutdown(std::net::Shutdown::Write);
                                                    return Err(error);
                                                }
                                                Err(error) => return Err(error),
                                            }
                                        }
                                        stream.shutdown(std::net::Shutdown::Write)?;
                                        Err(std::io::Error::other("experimental intent receipt is not yet implemented"))
                                    };
                                    backwrap::offline_launch::OfflinePayloadLaunch::spawn_guarded_descriptor_authorized_once(
                                        workspace, spec, group, transaction, guardian, authorization, &mut publish,
                                    )
                                }
                                None => backwrap::offline_launch::OfflinePayloadLaunch::spawn_guarded_descriptor(
                                    workspace, spec, group, transaction, guardian, authorization,
                                ),
                            }
                        },
                        &mut intent_stream
                    );
                }
                Err(_) => {
                    let _ = socket.send(b"F");
                    loop {
                        std::thread::park();
                        std::hint::black_box((&storage, &group, &source_handle, &parent_handle));
                    }
                }
            }
        }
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
        let namespace = namespace.as_ref().expect("workspace namespace is present");
        // SAFETY: the trusted launcher protects these paths and retains recovery.
        let mounted = unsafe {
            backwrap::storage_workspace::MountedWorkspace::mount(
                &mut storage,
                namespace,
                &parent,
                &target,
            )
        };
        match mounted {
            Ok(mut mounted) => {
                run_mounted!(
                    mounted,
                    payload,
                    gate,
                    socket,
                    group,
                    group_path,
                    transaction,
                    timeout,
                    |workspace, spec, group, transaction, guardian, authorization, _: ()| {
                        backwrap::offline_launch::OfflinePayloadLaunch::spawn_guarded(
                            workspace,
                            spec,
                            group,
                            transaction,
                            guardian,
                            authorization,
                        )
                    },
                    ()
                );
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
