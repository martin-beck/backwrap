// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! A no-journal, non-executing observation process for a manager mount.
//!
//! Inputs are trusted and independently authenticated by the launcher. This
//! is an untrusted diagnostic: the caller must prevent inherited journal FDs,
//! and the protected journal path is not made inaccessible by this process.
//! It does not establish custody, fencing, recovery, or authorization.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::time::Duration;

use landlock::{ABI, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus};

use crate::execution_authorization::Guardian;
use crate::intent_exchange::IntentRequester;
use crate::transaction_record::TransitionIntent;

const MAX_BOOTSTRAP: u64 = 16_384;
// linux/nsfs.h: _IO(NSIO, 0x3), with NSIO = 0xb7.
const NS_GET_NSTYPE: libc::c_ulong = 0xb703;

fn validate_mount_namespace(namespace: &OwnedFd) -> io::Result<()> {
    let result = unsafe { libc::ioctl(namespace.as_raw_fd(), NS_GET_NSTYPE) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    if result != libc::CLONE_NEWNS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected mount namespace",
        ));
    }
    Ok(())
}

/// Observe one request from a trusted launcher without opening a journal.
/// No result authorizes payload execution or resource cleanup.
pub fn child_main() -> io::Result<()> {
    child_main_with_mode(false, false)
}

/// Run the internal manager-owned owner without a journal descriptor or path.
/// This denies the handled Landlock V5 filesystem mutation operations, not all
/// metadata changes. It does not fence other writers, revoke writable
/// descriptors, or authorize payload execution.
pub fn manager_owned_child_main() -> io::Result<()> {
    child_main_with_mode(true, false)
}

/// Observe a manager request while also watching a transferred custodian.
/// The trusted launcher must authenticate and protect all participants.
pub fn custodian_observer_child_main() -> io::Result<()> {
    child_main_with_mode(true, true)
}

fn deny_handled_mutations() -> io::Result<()> {
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_write(ABI::V5))
        .map_err(io::Error::other)?
        .create()
        .map_err(io::Error::other)?
        .restrict_self()
        .map_err(io::Error::other)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(io::Error::other(
            "filesystem write denial not fully enforced",
        ));
    }
    Ok(())
}

fn child_main_with_mode(manager_owned: bool, custodian_aware: bool) -> io::Result<()> {
    let mut args = std::env::args_os().skip(if manager_owned { 2 } else { 1 });
    let mut parse_fd = || -> io::Result<i32> {
        args.next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|value| *value >= 3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid descriptor"))
    };
    let mut fds = vec![
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
    ];
    if custodian_aware {
        fds.push(parse_fd()?);
    }
    let target = args
        .next()
        .ok_or_else(|| io::Error::other("missing target"))?;
    let probe = if manager_owned { args.next() } else { None };
    if args.next().is_some() || fds.iter().enumerate().any(|(i, fd)| fds[..i].contains(fd)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate or extra input",
        ));
    }
    let target = Path::new(&target);
    if !target.is_absolute()
        || target
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid target",
        ));
    }
    if let Some(probe) = &probe {
        let probe = Path::new(probe);
        if !probe.is_absolute()
            || probe
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(io::Error::other("invalid diagnostic probe"));
        }
    }
    for fd in &fds {
        if unsafe { libc::fcntl(*fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: this internal child accepts distinct descriptors from its trusted launcher.
    let mut fds = fds
        .into_iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let namespace = fds.next().unwrap();
    let root = fds.next().unwrap();
    let guardian = fds.next().unwrap();
    let manager = fds.next().unwrap();
    let channel = fds.next().unwrap();
    let bootstrap = fds.next().unwrap();
    let custodian_channel = fds.next().map(UnixDatagram::from);
    validate_mount_namespace(&namespace)?;
    crate::manager_process::validate_stream_descriptor(channel.as_fd())?;
    crate::manager_process::validate_stream_descriptor(bootstrap.as_fd())?;
    if let Some(channel) = &custodian_channel {
        crate::manager_process::validate_datagram_descriptor(channel.as_fd())?;
    }
    let guardian = unsafe { Guardian::from_authenticated_pidfd(guardian) }?;
    let manager = unsafe { Guardian::from_authenticated_pidfd(manager) }?;
    let mut bootstrap = UnixStream::from(bootstrap);
    bootstrap.set_read_timeout(Some(Duration::from_secs(8)))?;
    bootstrap.set_write_timeout(Some(Duration::from_secs(8)))?;
    bootstrap.write_all(b"R")?;
    let custodian = if let Some(channel) = custodian_channel {
        let custodian = unsafe { receive_custodian(&channel, Duration::from_secs(8)) }?;
        bootstrap.write_all(b"C")?;
        Some(custodian)
    } else {
        None
    };
    let mut bytes = Vec::new();
    Read::by_ref(&mut bootstrap)
        .take(MAX_BOOTSTRAP + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_BOOTSTRAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid bootstrap size",
        ));
    }
    let intent: TransitionIntent = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    intent.validate()?;
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let target = std::fs::File::open(target)?;
    if !crate::overlay_mount::same_live_directory(&root, &target)? {
        return Err(io::Error::other("manager root does not match target"));
    }
    guardian.check()?;
    manager.check()?;
    if manager_owned {
        deny_handled_mutations()?;
        if let Some(probe) = probe {
            if !matches!(std::fs::OpenOptions::new().write(true).open(probe), Err(error) if error.raw_os_error() == Some(libc::EACCES))
            {
                return Err(io::Error::other("diagnostic write probe was not denied"));
            }
        }
        bootstrap.write_all(b"L")?;
    }
    let mut requester = IntentRequester::new(UnixStream::from(channel));
    let observation = if let Some(custodian) = &custodian {
        requester.request_with_custodian(
            &intent,
            Duration::from_secs(8),
            &guardian,
            &manager,
            custodian,
        )
    } else {
        requester.request_guarded(&intent, Duration::from_secs(8), &guardian, &manager)
    };
    bootstrap.write_all(if observation.is_ok() { b"O" } else { b"U" })?;
    bootstrap.shutdown(Shutdown::Write)?;
    loop {
        std::thread::park();
        std::hint::black_box((
            &root, &namespace, &guardian, &manager, &custodian, &requester,
        ));
    }
}

/// The trusted caller authenticates the sole sender and transferred identity.
unsafe fn receive_custodian(channel: &UnixDatagram, timeout: Duration) -> io::Result<Guardian> {
    channel.set_read_timeout(Some(timeout))?;
    let pidfd = crate::supervisor_transfer::receive(channel)?;
    unsafe { Guardian::from_authenticated_pidfd(pidfd) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custodian_bootstrap_rejects_missing_malformed_and_dead_identity() -> io::Result<()> {
        use std::os::fd::AsFd;

        let (_sender, receiver) = UnixDatagram::pair()?;
        let error = unsafe { receive_custodian(&receiver, Duration::from_millis(30)) }
            .err()
            .expect("missing custodian accepted");
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));

        let (sender, receiver) = UnixDatagram::pair()?;
        sender.send(b"bad")?;
        assert!(unsafe { receive_custodian(&receiver, Duration::from_secs(1)) }.is_err());

        let (sender, receiver) = UnixDatagram::pair()?;
        let file = tempfile::tempfile()?;
        crate::supervisor_transfer::send_descriptor(&sender, file.as_fd())?;
        assert!(unsafe { receive_custodian(&receiver, Duration::from_secs(1)) }.is_err());

        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn()?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        assert!(raw >= 0);
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::send_descriptor(&sender, pidfd.as_fd())?;
        let custodian = unsafe { receive_custodian(&receiver, Duration::from_secs(1)) }?;
        custodian.check()?;
        child.kill()?;
        child.wait()?;
        assert!(custodian.check().is_err());
        let (sender, receiver) = UnixDatagram::pair()?;
        crate::supervisor_transfer::send_descriptor(&sender, pidfd.as_fd())?;
        assert!(unsafe { receive_custodian(&receiver, Duration::from_secs(1)) }.is_err());
        Ok(())
    }

    #[test]
    fn write_denial_blocks_aliases_and_rename_but_not_inherited_fd() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let original = parent.path().join("journal");
        let alias = parent.path().join("alias");
        let renamed = parent.path().join("renamed");
        std::fs::write(&original, b"before")?;
        std::fs::hard_link(&original, &alias)?;
        std::thread::spawn(move || -> io::Result<()> {
            let mut inherited = std::fs::OpenOptions::new().write(true).open(&original)?;
            match crate::landlock_probe::observe().classification {
                crate::isolation_plan::LandlockProbe::Abi(version) if version >= 5 => {}
                crate::isolation_plan::LandlockProbe::Abi(_)
                | crate::isolation_plan::LandlockProbe::Unavailable
                    if std::env::var_os("BACKWRAP_REQUIRE_LANDLOCK_V5").is_none() =>
                {
                    eprintln!("Landlock ABI V5 unavailable; no denial claimed");
                    return Ok(());
                }
                _ => {
                    return Err(io::Error::other(
                        "Landlock ABI V5 probe failed or unavailable",
                    ));
                }
            }
            deny_handled_mutations()?;
            assert_eq!(std::fs::read(&original)?, b"before");
            for path in [&original, &alias] {
                assert_eq!(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)
                        .unwrap_err()
                        .raw_os_error(),
                    Some(libc::EACCES)
                );
            }
            assert_eq!(
                std::fs::rename(&original, &renamed)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            inherited.write_all(b"after")?;
            assert_eq!(std::fs::read(&original)?, b"aftere");
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("write-denial thread panicked"))??;
        Ok(())
    }

    #[test]
    fn validates_mount_namespace_descriptor() -> io::Result<()> {
        let mount = std::fs::File::open("/proc/self/ns/mnt")?;
        validate_mount_namespace(&mount.into())?;
        let pid = std::fs::File::open("/proc/self/ns/pid")?;
        assert!(validate_mount_namespace(&pid.into()).is_err());
        let file = tempfile::tempfile()?;
        assert!(validate_mount_namespace(&file.into()).is_err());
        Ok(())
    }
}
