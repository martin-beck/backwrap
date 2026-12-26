// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Diagnostic composition of the real guardian, manager and observer.
//!
//! This fixture deliberately does not enable payload execution. The caller
//! still protects journal paths and authenticates all participating processes.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::manager_process::ManagerProcess;

pub(crate) enum OwnerMode<'a> {
    #[cfg(test)]
    Observer,
    Restricted {
        probe: Option<&'a Path>,
    },
    Custodian {
        probe: Option<&'a Path>,
        channel: &'a UnixDatagram,
    },
    #[cfg(test)]
    Unavailable {
        probe: Option<&'a Path>,
    },
}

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
    mode: OwnerMode<'_>,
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
    let custodian = match &mode {
        OwnerMode::Custodian { channel, .. } => Some(channel.as_fd().try_clone_to_owned()?),
        _ => None,
    };
    let mut fds = vec![
        namespace.as_raw_fd(),
        root.as_raw_fd(),
        guardian.as_raw_fd(),
        manager.as_raw_fd(),
        channel.as_raw_fd(),
        bootstrap.as_raw_fd(),
    ];
    if let Some(custodian) = &custodian {
        fds.push(custodian.as_raw_fd());
    }
    let mut command = Command::new(executable);
    #[cfg(test)]
    let deny_landlock = matches!(mode, OwnerMode::Unavailable { .. });
    #[cfg(not(test))]
    let deny_landlock = false;
    match &mode {
        OwnerMode::Custodian { .. } => {
            command.arg("--manager-owned-custodian-observer");
        }
        OwnerMode::Restricted { .. } => {
            command.arg("--manager-owned-no-journal");
        }
        #[cfg(test)]
        OwnerMode::Unavailable { .. } => {
            command.arg("--manager-owned-no-journal");
        }
        #[cfg(test)]
        OwnerMode::Observer => {}
    }
    for fd in &fds {
        command.arg(fd.to_string());
    }
    command.arg(target);
    #[cfg(test)]
    let mode = match mode {
        OwnerMode::Unavailable { probe } => OwnerMode::Restricted { probe },
        other => other,
    };
    if let OwnerMode::Restricted { probe: Some(probe) }
    | OwnerMode::Custodian {
        probe: Some(probe), ..
    } = mode
    {
        command.arg(probe);
    }
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if deny_landlock {
                let filter = [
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
                        k: libc::SYS_landlock_create_ruleset as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x00050000 | libc::ENOSYS as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x7fff0000,
                    },
                ];
                let program = libc::sock_fprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr() as *mut _,
                };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                    || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in &fds {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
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
