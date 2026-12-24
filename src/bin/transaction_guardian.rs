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
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::time::Duration;

    // Diagnostics are deliberately suppressed: a closed or full inherited
    // stderr must never panic or block while recovery authority is retained.
    macro_rules! report {
        ($($arg:tt)*) => {{ let _ = format_args!($($arg)*); }};
    }

    let mut args = std::env::args_os().skip(1);
    let parse_fd = |value: std::ffi::OsString| {
        value
            .to_str()
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or("invalid guardian descriptor")
    };
    let socket_fd = parse_fd(args.next().ok_or("missing socket descriptor")?)?;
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
    if launcher_fd.is_some_and(|fd| [socket_fd, group_fd, owner_fd].contains(&fd))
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
                if let Err(error) = unsafe { guardian.fence_owner_after_monitored_exit(timeout) } {
                    report!("owner-death fencing failed: {error}; retaining recovery authority");
                }
                guardian.hold_recovery_authority();
            }
            Ok(GuardianLiveness::OwnerExited) => break,
            Ok(GuardianLiveness::LauncherExited) => {
                // SAFETY: the trusted launcher establishes the owner/cgroup contract.
                if let Err(error) = unsafe { guardian.fence_owner_after_monitored_exit(timeout) } {
                    report!("launcher-death fencing failed: {error}; retaining recovery authority");
                }
                // The owner could have died during publication. Never append
                // before an independent reconciliation of the journal.
                guardian.hold_recovery_authority();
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
