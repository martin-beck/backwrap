// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Diagnostic composition of the real guardian, manager and observer.
//!
//! This fixture deliberately does not enable payload execution. The caller
//! still protects journal paths and authenticates all participating processes.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::manager_process::ManagerProcess;

fn validate_paths(executable: &Path, target: &Path) -> io::Result<()> {
    if !executable.is_absolute() || !target.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute paths required",
        ));
    }
    Ok(())
}

/// Spawn a diagnostic observer with only its six explicitly passed descriptors.
/// The returned child remains the callers responsibility on every outcome.
///
/// # Safety
/// Authenticate the guardian and manager, their channels and retained paths;
/// ensure no inherited descriptor or accessible path can mutate the journal.
/// This launcher does not enforce those obligations or authorize execution.
pub(crate) unsafe fn spawn(
    executable: &Path,
    manager: &mut ManagerProcess,
    guardian: std::os::fd::BorrowedFd<'_>,
    channel: &UnixStream,
    bootstrap: &UnixStream,
    target: &Path,
    manager_owned: bool,
) -> io::Result<Child> {
    validate_paths(executable, target)?;
    let namespace = manager
        .namespace()
        .ok_or_else(|| io::Error::other("manager namespace unavailable"))?
        .try_clone_to_owned()?;
    let root = manager
        .root()
        .ok_or_else(|| io::Error::other("manager root unavailable"))?
        .try_clone_to_owned()?;
    let manager = manager
        .child_mut()
        .identity()
        .as_fd()
        .try_clone_to_owned()?;
    let guardian = guardian.try_clone_to_owned()?;
    let channel = channel.as_fd().try_clone_to_owned()?;
    let bootstrap = bootstrap.as_fd().try_clone_to_owned()?;
    use std::os::fd::AsRawFd;
    let fds = [
        namespace.as_raw_fd(),
        root.as_raw_fd(),
        guardian.as_raw_fd(),
        manager.as_raw_fd(),
        channel.as_raw_fd(),
        bootstrap.as_raw_fd(),
    ];
    let mut command = Command::new(executable);
    if manager_owned {
        command.arg("--manager-owned-no-journal");
    }
    for fd in fds {
        command.arg(fd.to_string());
    }
    command
        .arg(target)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    command.spawn()
}

#[cfg(test)]
#[test]
fn rejects_relative_executable_or_target() {
    assert!(validate_paths(Path::new("/helper"), Path::new("/target")).is_ok());
    assert!(validate_paths(Path::new("helper"), Path::new("/target")).is_err());
    assert!(validate_paths(Path::new("/helper"), Path::new("target")).is_err());
}
