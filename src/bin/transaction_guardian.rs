// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal transaction guardian. It is not a durable recovery service.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap-transaction-guardian: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-transaction-guardian requires Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::process_lifecycle::Cgroup;
    use backwrap::supervisor_recovery::{
        GuardianLiveness, GuardianTransaction, fence_guardian_owner,
        receive_preparing_journal_for_owner_and_ack, wait_for_owner_or_launcher,
    };
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::path::PathBuf;
    use std::time::Duration;

    // Diagnostics are deliberately suppressed: a closed or full inherited
    // stderr must never panic or block while recovery authority is retained.
    macro_rules! report {
        ($($arg:tt)*) => {{ let _ = format_args!($($arg)*); }};
    }

    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or("missing guardian mode or socket")?;
    if first == "--manager-recovery-watchdog" {
        return manager_recovery_watchdog(args);
    }
    if first == "--manager-fence" {
        return manager_fence(args);
    }
    let parse_fd = |value: std::ffi::OsString| {
        value
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or("invalid guardian descriptor")
    };
    let socket_fd = parse_fd(first)?;
    let group_fd = parse_fd(args.next().ok_or("missing cgroup descriptor")?)?;
    let owner_fd = parse_fd(args.next().ok_or("missing owner descriptor")?)?;
    if socket_fd == group_fd || socket_fd == owner_fd || group_fd == owner_fd {
        return Err("guardian descriptors must differ".into());
    }
    let root = PathBuf::from(args.next().ok_or("missing journal path")?);
    let storage = PathBuf::from(args.next().ok_or("missing storage path")?);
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
    let launcher_fd = args.next().map(parse_fd).transpose()?;
    let status_fd = args.next().map(parse_fd).transpose()?;
    if launcher_fd.is_some_and(|fd| [socket_fd, group_fd, owner_fd].contains(&fd))
        || status_fd.is_some_and(|fd| {
            [socket_fd, group_fd, owner_fd].contains(&fd) || Some(fd) == launcher_fd
        })
        || status_fd.is_some() && launcher_fd.is_none()
        || args.next().is_some()
        || !root.is_absolute()
        || !storage.is_absolute()
        || transaction.is_empty()
        || timeout == 0
    {
        return Err("invalid guardian arguments".into());
    }
    let timeout = Duration::from_millis(timeout);
    // SAFETY: this dedicated internal process owns the explicitly inherited descriptors.
    let (socket, group, owner) = unsafe {
        (
            UnixDatagram::from_raw_fd(socket_fd),
            OwnedFd::from_raw_fd(group_fd),
            OwnedFd::from_raw_fd(owner_fd),
        )
    };
    // SAFETY: the optional inherited descriptor belongs to this process.
    let launcher = launcher_fd.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    // SAFETY: the trusted launcher owns and passes this listener descriptor.
    let status_listener = status_fd.map(|fd| unsafe { UnixListener::from_raw_fd(fd) });
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    // SAFETY: the trusted launcher must protect and authenticate the retained cgroup.
    let group = unsafe { Cgroup::from_owned_fd(group) }?;
    let monitor = if let Some(launcher) = &launcher {
        let monitor_group = group.try_clone()?;
        let monitor_owner = owner.try_clone()?;
        let monitor_launcher = launcher.try_clone()?;
        Some(
            std::thread::Builder::new()
                .name("guardian-startup-monitor".into())
                .spawn(move || {
                    loop {
                        match wait_for_owner_or_launcher(&monitor_owner, &monitor_launcher, timeout)
                        {
                            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
                            Ok(_) => {}
                            Err(error) => report!(
                                "guardian startup monitor failed: {error}; fencing conservatively"
                            ),
                        }
                        // SAFETY: the launcher authenticates these retained handles.
                        if let Err(error) =
                            unsafe { fence_guardian_owner(&monitor_group, &monitor_owner, timeout) }
                        {
                            report!(
                                "guardian startup fencing failed: {error}; retaining authority"
                            );
                        }
                        loop {
                            std::thread::park();
                            std::hint::black_box((
                                &monitor_group,
                                &monitor_owner,
                                &monitor_launcher,
                            ));
                        }
                    }
                })?,
        )
    } else {
        None
    };
    // SAFETY: the trusted launcher protects both endpoints and journal paths.
    let journal = match unsafe {
        receive_preparing_journal_for_owner_and_ack(&socket, &root, &group, &owner, &transaction)
    } {
        Ok(journal) => journal,
        Err(backwrap::supervisor_recovery::JournalHandoffError::Receive(error)) => {
            if monitor.is_some() {
                report!("journal reception failed: {error}; retaining recovery handles");
                loop {
                    std::thread::park();
                    std::hint::black_box((&socket, &group, &owner, &monitor));
                }
            }
            return Err(error.into());
        }
        Err(backwrap::supervisor_recovery::JournalHandoffError::Adopt(error)) => {
            report!(
                "journal adoption failed; retaining received lock: {}",
                error.error
            );
            loop {
                std::thread::park();
                std::hint::black_box((&socket, &error.lock));
            }
        }
        Err(backwrap::supervisor_recovery::JournalHandoffError::Retained { error, journal }) => {
            report!("journal acknowledgement failed; retaining adopted journal: {error}");
            loop {
                std::thread::park();
                std::hint::black_box((&socket, &journal));
            }
        }
    };
    // SAFETY: the launcher establishes the owner, cgroup and storage association.
    let mut guardian = unsafe { GuardianTransaction::new(journal, group, owner, storage) };
    loop {
        let observation = match &launcher {
            Some(launcher) => guardian.wait_for_owner_or_launcher(launcher, timeout),
            None => guardian
                .wait_for_owner_exit(timeout)
                .map(|()| GuardianLiveness::OwnerExited),
        };
        match observation {
            Ok(GuardianLiveness::OwnerExited) if launcher.is_some() => {
                // Owner and launcher may exit in either order. The owner could
                // have died during publication even while the launcher lives.
                // Fence the payload, but leave the journal for reconciliation.
                // SAFETY: the trusted launcher establishes the owner/cgroup contract.
                let fenced = unsafe { guardian.fence_owner_after_monitored_exit(timeout) };
                if let Err(error) = &fenced {
                    report!("owner-death fencing failed: {error}; retaining recovery authority");
                }
                hold_after_fencing(&guardian, status_listener.as_ref(), fenced.is_ok());
            }
            Ok(GuardianLiveness::OwnerExited) => break,
            Ok(GuardianLiveness::LauncherExited) => {
                // SAFETY: the trusted launcher establishes the owner/cgroup contract.
                let fenced = unsafe { guardian.fence_owner_after_monitored_exit(timeout) };
                if let Err(error) = &fenced {
                    report!("launcher-death fencing failed: {error}; retaining recovery authority");
                }
                // The owner could have died during publication. Never append
                // before an independent reconciliation of the journal.
                hold_after_fencing(&guardian, status_listener.as_ref(), fenced.is_ok());
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(error) => {
                report!("owner monitoring failed: {error}; retaining recovery authority");
                guardian.hold_recovery_authority();
            }
        }
    }
    // SAFETY: owner exit prevents further owner publication; the launcher retains external recovery.
    let outcome = unsafe { guardian.recover_and_record_unknown(timeout) };
    if let Err(error) = outcome.recovery {
        report!("process cleanup failed: {error}; retaining recovery authority");
    }
    if let Err(error) = outcome.publication {
        report!("unknown outcome publication failed: {error}; retaining recovery authority");
    }
    guardian.hold_recovery_authority();
}

#[cfg(target_os = "linux")]
fn manager_recovery_watchdog(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;
    let parse_fd = |value: std::ffi::OsString| {
        value
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or("invalid watchdog descriptor")
    };
    let socket = parse_fd(args.next().ok_or("missing socket")?)?;
    let group = parse_fd(args.next().ok_or("missing cgroup")?)?;
    let manager = parse_fd(args.next().ok_or("missing manager")?)?;
    let launcher = parse_fd(args.next().ok_or("missing launcher")?)?;
    let timeout = args
        .next()
        .ok_or("missing timeout")?
        .into_string()
        .map_err(|_| "invalid timeout")?
        .parse::<u64>()?;
    let fds = [socket, group, manager, launcher];
    if timeout == 0
        || args.next().is_some()
        || fds.iter().enumerate().any(|(i, fd)| fds[..i].contains(fd))
    {
        return Err("invalid watchdog arguments".into());
    }
    // SAFETY: this dedicated helper owns the distinct inherited descriptors.
    let (socket, group, manager, launcher) = unsafe {
        (
            UnixDatagram::from_raw_fd(socket),
            std::os::fd::OwnedFd::from_raw_fd(group),
            std::os::fd::OwnedFd::from_raw_fd(manager),
            std::os::fd::OwnedFd::from_raw_fd(launcher),
        )
    };
    let setup_failed = fds.into_iter().fold(false, |failed, fd| {
        // SAFETY: these are retained descriptors owned by this process.
        failed | ((unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }) < 0)
    });
    let timeout = Duration::from_millis(timeout);
    let group_copy = group.try_clone();
    if setup_failed || group_copy.is_err() {
        unsafe { fence_failed_manager_start(&manager, group_copy.ok(), timeout) };
        send_watchdog_status(&socket, b'U');
        loop {
            std::thread::park();
            std::hint::black_box((&socket, &group, &manager, &launcher));
        }
    }
    // SAFETY: the launcher authenticated the protected dedicated cgroup.
    let validated =
        unsafe { backwrap::process_lifecycle::Cgroup::from_owned_fd(group_copy.unwrap()) };
    let validated = match validated {
        Ok(group) => group,
        Err(_) => {
            unsafe { fence_failed_manager_start(&manager, None, timeout) };
            send_watchdog_status(&socket, b'U');
            loop {
                std::thread::park();
                std::hint::black_box((&socket, &group, &manager, &launcher));
            }
        }
    };
    // SAFETY: the launcher authenticates the descriptors and retains recovery.
    let fenced = unsafe {
        backwrap::manager_recovery_watchdog::monitor_and_fence(
            &socket, &validated, &manager, &launcher, timeout,
        )
    };
    send_watchdog_status(&socket, if fenced.is_ok() { b'F' } else { b'U' });
    loop {
        std::thread::park();
        std::hint::black_box((&socket, &group, &validated, &manager, &launcher));
    }
}

#[cfg(target_os = "linux")]
fn send_watchdog_status(socket: &std::os::unix::net::UnixDatagram, status: u8) {
    use std::os::fd::AsRawFd;
    // Never block recovery custody on a full or abandoned status channel.
    unsafe {
        libc::send(
            socket.as_raw_fd(),
            (&status as *const u8).cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
    }
}

/// Monitor a manager without receiving its journal or authorizing execution.
#[cfg(target_os = "linux")]
fn manager_fence(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::process_lifecycle::Cgroup;
    use backwrap::supervisor_recovery::{fence_guardian_owner, wait_for_owner_or_launcher};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    let parse_fd = |value: std::ffi::OsString| {
        value
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or("invalid manager guardian descriptor")
    };
    let socket_fd = parse_fd(args.next().ok_or("missing socket")?)?;
    let group_fd = parse_fd(args.next().ok_or("missing cgroup")?)?;
    let manager_fd = parse_fd(args.next().ok_or("missing manager")?)?;
    let launcher_fd = parse_fd(args.next().ok_or("missing launcher")?)?;
    let lock_fd = parse_fd(args.next().ok_or("missing lock custody")?)?;
    let timeout_ms = args
        .next()
        .ok_or("missing timeout")?
        .into_string()
        .map_err(|_| "invalid timeout")?
        .parse::<u64>()?;
    let fds = [socket_fd, group_fd, manager_fd, launcher_fd, lock_fd];
    if timeout_ms == 0
        || args.next().is_some()
        || fds.iter().enumerate().any(|(i, fd)| fds[..i].contains(fd))
    {
        return Err("invalid manager guardian arguments".into());
    }
    let timeout = Duration::from_millis(timeout_ms);
    // SAFETY: this dedicated helper owns the distinct inherited descriptors.
    let (socket, group, manager, launcher, lock) = unsafe {
        (
            UnixDatagram::from_raw_fd(socket_fd),
            OwnedFd::from_raw_fd(group_fd),
            OwnedFd::from_raw_fd(manager_fd),
            OwnedFd::from_raw_fd(launcher_fd),
            OwnedFd::from_raw_fd(lock_fd),
        )
    };
    // Future execs must not inherit these guardian custody descriptors.
    let descriptor_setup_failed = fds.into_iter().fold(false, |failed, fd| {
        // SAFETY: all descriptors are owned by this process and remain open.
        let current = (unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }) < 0;
        failed || current
    });
    let socket_setup_failed = socket.set_write_timeout(Some(timeout)).is_err();
    // Retain the original group descriptor even when validation fails.
    let group_copy = group.try_clone();
    if descriptor_setup_failed || socket_setup_failed || group_copy.is_err() {
        // SAFETY: the launcher authenticates the exact manager and group.
        unsafe { fence_failed_manager_start(&manager, group_copy.ok(), timeout) };
        loop {
            std::thread::park();
            std::hint::black_box((&socket, &group, &manager, &launcher, &lock));
        }
    }
    // SAFETY: the launcher must authenticate and protect the cgroup handle.
    let validated_group = unsafe { Cgroup::from_owned_fd(group_copy.unwrap()) };
    let group = match validated_group {
        Ok(validated) => validated,
        Err(_) => {
            // SAFETY: the launcher authenticates the exact manager identity.
            unsafe { fence_failed_manager_start(&manager, None, timeout) };
            loop {
                std::thread::park();
                std::hint::black_box((&socket, &group, &manager, &launcher, &lock));
            }
        }
    };
    match wait_for_owner_or_launcher(&manager, &launcher, Duration::from_millis(1)) {
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
        _ => {
            // SAFETY: the launcher authenticates the exact manager and group.
            let _fenced = unsafe { fence_guardian_owner(&group, &manager, timeout) };
            loop {
                std::thread::park();
                std::hint::black_box((&socket, &group, &manager, &launcher, &lock));
            }
        }
    }
    if !matches!(socket.send(b"M"), Ok(1)) {
        // A lost acknowledgement must not release custody or leave a manager live.
        let _fenced = unsafe { fence_guardian_owner(&group, &manager, timeout) };
        loop {
            std::thread::park();
            std::hint::black_box((&socket, &group, &manager, &launcher, &lock));
        }
    }
    loop {
        match wait_for_owner_or_launcher(&manager, &launcher, timeout) {
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
            _ => break,
        }
    }
    // SAFETY: the launcher authenticates the exact manager and dedicated group.
    let _fenced = unsafe { fence_guardian_owner(&group, &manager, timeout) };
    loop {
        std::thread::park();
        std::hint::black_box((&socket, &group, &manager, &launcher, &lock));
    }
}

/// Best-effort fencing before readiness; failures retain independent recovery.
#[cfg(target_os = "linux")]
unsafe fn fence_failed_manager_start(
    manager: &std::os::fd::OwnedFd,
    group: Option<std::os::fd::OwnedFd>,
    timeout: std::time::Duration,
) {
    use std::os::fd::AsRawFd;
    // SAFETY: the caller authenticated this exact manager pidfd.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            manager.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        );
    }
    if let Some(group) = group {
        // SAFETY: the caller authenticates and protects the dedicated cgroup.
        if let Ok(group) = unsafe { backwrap::process_lifecycle::Cgroup::from_owned_fd(group) } {
            let _ = group.terminate_and_wait(timeout);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod manager_start_tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn invalid_or_missing_group_still_signals_exact_manager() {
        for invalid_group in [false, true] {
            let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            let identity =
                unsafe { backwrap::pidfd_lifecycle::ChildIdentity::open(&child) }.unwrap();
            let manager = identity.as_fd().try_clone_to_owned().unwrap();
            let group = invalid_group.then(|| std::fs::File::open("/dev/null").unwrap().into());
            unsafe { super::fence_failed_manager_start(&manager, group, Duration::from_secs(1)) };
            let status = child.wait().unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup"]
    fn failed_start_fences_manager_and_populated_group() {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("guardian-start-failure-")
            .tempdir_in(parent)
            .unwrap();
        let group = unsafe { backwrap::process_lifecycle::Cgroup::open(directory.path()) }.unwrap();
        let mut manager = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        let identity = unsafe { backwrap::pidfd_lifecycle::ChildIdentity::open(&manager) }.unwrap();
        let manager_fd = identity.as_fd().try_clone_to_owned().unwrap();
        let mut payload = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        std::fs::write(
            directory.path().join("cgroup.procs"),
            payload.id().to_string(),
        )
        .unwrap();
        assert!(group.populated().unwrap());
        unsafe {
            super::fence_failed_manager_start(
                &manager_fd,
                Some(group.as_fd().try_clone_to_owned().unwrap()),
                Duration::from_secs(3),
            )
        };
        assert_eq!(manager.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(payload.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(!group.populated().unwrap());
    }
}

#[cfg(target_os = "linux")]
fn hold_after_fencing(
    guardian: &backwrap::supervisor_recovery::GuardianTransaction,
    listener: Option<&std::os::unix::net::UnixListener>,
    fenced: bool,
) -> ! {
    let Some(listener) = listener else {
        guardian.hold_recovery_authority();
    };
    let response = match (guardian.journal_head(), guardian.cgroup_populated()) {
        (Ok(Some(head)), Ok(populated)) => serde_json::json!({
            "version": 1,
            "journal": head,
                "cgroup_populated_at_fence": populated,
            "fence_observed": fenced,
            "recovery_authorized": false,
        }),
        _ => {
            serde_json::json!({"version": 1, "status": "unavailable", "recovery_authorized": false})
        }
    };
    loop {
        if status_iteration(listener, &response).is_err() {
            guardian.hold_recovery_authority();
        }
    }
}

#[cfg(target_os = "linux")]
fn status_iteration(
    listener: &std::os::unix::net::UnixListener,
    response: &serde_json::Value,
) -> std::io::Result<()> {
    match serve_status_once(listener, response) {
        Ok(()) => Ok(()),
        Err(error) if transient_accept_error(&error) => {
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn transient_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionAborted
    ) || matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

#[cfg(target_os = "linux")]
fn serve_status_once(
    listener: &std::os::unix::net::UnixListener,
    response: &serde_json::Value,
) -> std::io::Result<()> {
    use std::io::Write;
    let (mut stream, _) = listener.accept()?;
    if stream
        .set_write_timeout(Some(std::time::Duration::from_secs(1)))
        .is_err()
    {
        return Ok(());
    }
    let _ = serde_json::to_writer(&mut stream, &response);
    let _ = stream.write_all(b"\n");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Read;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::time::Duration;

    #[test]
    fn watchdog_status_is_best_effort_on_full_or_closed_socket() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        super::send_watchdog_status(&sender, b'F');
        let mut status = [0];
        receiver.recv(&mut status).unwrap();
        assert_eq!(status, *b"F");

        sender.set_nonblocking(true).unwrap();
        loop {
            match sender.send(b"x") {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("unexpected datagram error: {error}"),
            }
        }
        sender.set_nonblocking(false).unwrap();
        let started = std::time::Instant::now();
        super::send_watchdog_status(&sender, b'U');
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(receiver);
        super::send_watchdog_status(&sender, b'U');
    }

    #[test]
    fn status_listener_survives_disconnect_and_never_grants_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let response = serde_json::json!({"version": 1, "recovery_authorized": false});
        let server = std::thread::spawn(move || {
            super::serve_status_once(&listener, &response).unwrap();
            super::serve_status_once(&listener, &response).unwrap();
        });
        drop(UnixStream::connect(&path).unwrap());
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = String::new();
        client.read_to_string(&mut bytes).unwrap();
        let actual: serde_json::Value = serde_json::from_str(&bytes).unwrap();
        assert_eq!(actual["version"], 1);
        assert_eq!(actual["recovery_authorized"], false);
        server.join().unwrap();
    }

    #[test]
    fn nonblocking_listener_recovers_after_empty_accept() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let response = serde_json::json!({"version": 1, "recovery_authorized": false});
        let started = std::time::Instant::now();
        super::status_iteration(&listener, &response).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(40));
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        super::status_iteration(&listener, &response).unwrap();
        let mut bytes = String::new();
        client.read_to_string(&mut bytes).unwrap();
        let actual: serde_json::Value = serde_json::from_str(&bytes).unwrap();
        assert_eq!(actual["recovery_authorized"], false);
        assert!(!super::transient_accept_error(
            &std::io::Error::from_raw_os_error(libc::EBADF)
        ));
    }

    #[test]
    fn stalled_observer_does_not_prevent_later_client() {
        use std::os::fd::AsRawFd;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let size: libc::c_int = 4096;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    listener.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of_val(&size) as libc::socklen_t,
                )
            },
            0
        );
        let response = serde_json::json!({"large_test_value": "x".repeat(1_000_000)});
        let server = std::thread::spawn(move || {
            super::status_iteration(&listener, &response).unwrap();
            let normal = serde_json::json!({"recovery_authorized": false});
            super::status_iteration(&listener, &normal).unwrap();
        });
        let stalled = UnixStream::connect(&path).unwrap();
        let mut next = UnixStream::connect(&path).unwrap();
        next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut bytes = String::new();
        next.read_to_string(&mut bytes).unwrap();
        let actual: serde_json::Value = serde_json::from_str(&bytes).unwrap();
        assert_eq!(actual["recovery_authorized"], false);
        drop(stalled);
        server.join().unwrap();
    }
}
