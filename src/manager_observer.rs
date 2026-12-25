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
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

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
    let mut args = std::env::args_os().skip(1);
    let mut parse_fd = || -> io::Result<i32> {
        args.next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|value| *value >= 3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid descriptor"))
    };
    let fds = [
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
        parse_fd()?,
    ];
    let target = args
        .next()
        .ok_or_else(|| io::Error::other("missing target"))?;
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
    for fd in fds {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: this internal child accepts distinct descriptors from its trusted launcher.
    let [namespace, root, guardian, manager, channel, bootstrap] =
        fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    validate_mount_namespace(&namespace)?;
    crate::manager_process::validate_stream_descriptor(channel.as_fd())?;
    crate::manager_process::validate_stream_descriptor(bootstrap.as_fd())?;
    let guardian = unsafe { Guardian::from_authenticated_pidfd(guardian) }?;
    let manager = unsafe { Guardian::from_authenticated_pidfd(manager) }?;
    let mut bootstrap = UnixStream::from(bootstrap);
    bootstrap.set_read_timeout(Some(Duration::from_secs(8)))?;
    bootstrap.set_write_timeout(Some(Duration::from_secs(8)))?;
    bootstrap.write_all(b"R")?;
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
    let mut requester = IntentRequester::new(UnixStream::from(channel));
    let observation =
        requester.request_guarded(&intent, Duration::from_secs(8), &guardian, &manager);
    bootstrap.write_all(if observation.is_ok() { b"O" } else { b"U" })?;
    bootstrap.shutdown(Shutdown::Write)?;
    loop {
        std::thread::park();
        std::hint::black_box((&root, &namespace, &guardian, &manager, &requester));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
