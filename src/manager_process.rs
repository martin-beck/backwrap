// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Non-executing storage-manager diagnostic. This is not recovery authority.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::pidfd_lifecycle::OwnedChild;
use crate::storage_manager::StorageManager;

/// Protected paths for a single diagnostic manager. The caller must prevent
/// replacement and mutation throughout preparation and mount observation.
pub struct ManagerPaths<'a> {
    pub journal: &'a Path,
    pub source: &'a Path,
    pub parent: &'a Path,
    pub target: &'a Path,
    pub transaction: &'a str,
}

/// A failure either precedes spawning or returns the unreaped child.
#[must_use = "retain any child and resolve the transaction independently"]
pub enum StartError {
    BeforeSpawn(io::Error),
    Identity { error: io::Error, child: Child },
}

/// A retained diagnostic child and channel. Dropping this does not fence the
/// child or provide independent recovery; no payload may use its workspace.
#[must_use = "retain manager custody and independently resolve failures"]
pub struct ManagerProcess {
    child: OwnedChild,
    channel: UnixDatagram,
    attempted: bool,
    root: Option<OwnedFd>,
    pinned_source: std::fs::File,
    pinned_parent: std::fs::File,
}

impl ManagerProcess {
    /// Spawn a manager waiting on a private preconnected gate. No journal lock
    /// or payload authority is transferred to it.
    ///
    /// # Safety
    /// Authenticate the executable and all paths, protect all channel copies,
    /// exclude other journal writers and child waiters, and retain independent
    /// recovery for every error and manager death. This is not a sandbox.
    pub unsafe fn spawn(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        if timeout.is_zero()
            || !executable.is_absolute()
            || [paths.journal, paths.source, paths.parent, paths.target]
                .iter()
                .any(|path| !path.is_absolute())
            || paths.transaction.is_empty()
        {
            return Err(StartError::BeforeSpawn(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute paths, transaction and positive deadline required",
            )));
        }
        let pinned_source = open_directory(paths.source).map_err(StartError::BeforeSpawn)?;
        let pinned_parent = open_directory(paths.parent).map_err(StartError::BeforeSpawn)?;
        let (channel, peer) = UnixDatagram::pair().map_err(StartError::BeforeSpawn)?;
        channel
            .set_read_timeout(Some(timeout))
            .map_err(StartError::BeforeSpawn)?;
        channel
            .set_write_timeout(Some(timeout))
            .map_err(StartError::BeforeSpawn)?;
        let fd = peer.as_raw_fd();
        let source_fd = pinned_source.as_raw_fd();
        let parent_fd = pinned_parent.as_raw_fd();
        let mut command = Command::new(executable);
        command
            .arg(fd.to_string())
            .arg(source_fd.to_string())
            .arg(parent_fd.to_string())
            .arg(paths.journal)
            .arg(paths.source)
            .arg(paths.parent)
            .arg(paths.target)
            .arg(paths.transaction)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only the dedicated socket is explicitly inherited.
        unsafe {
            command.pre_exec(move || {
                for inherited in [fd, source_fd, parent_fd] {
                    if libc::fcntl(inherited, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(StartError::BeforeSpawn)?;
        drop(peer);
        // SAFETY: the caller accepts exclusive child and wait ownership.
        let child =
            unsafe { OwnedChild::acquire(child) }.map_err(|error| StartError::Identity {
                error: error.error,
                child: error.child,
            })?;
        Ok(Self {
            child,
            channel,
            attempted: false,
            root: None,
            pinned_source,
            pinned_parent,
        })
    }

    /// Attempt preparation once. Any error is unresolved and the child stays
    /// retained. A received root is an observation, never launch authority.
    pub fn prepare_once(&mut self) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other("manager preparation already attempted"));
        }
        self.attempted = true;
        if self.channel.send(b"G")? != 1 {
            return Err(io::Error::other("incomplete manager gate"));
        }
        let mut status = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                status.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count != 1 || status != *b"M" {
            return Err(io::Error::other("manager preparation unresolved"));
        }
        self.root = Some(crate::supervisor_transfer::receive_descriptor(
            &self.channel,
        )?);
        Ok(())
    }

    /// Borrow the observed root; it does not authenticate its origin.
    pub fn root(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.root.as_ref().map(AsFd::as_fd)
    }

    /// Retain the exact child and its pidfd for independent supervision.
    pub fn child_mut(&mut self) -> &mut OwnedChild {
        &mut self.child
    }

    /// Retained source and parent inputs do not authenticate their paths.
    pub fn inputs(&self) -> (&std::fs::File, &std::fs::File) {
        (&self.pinned_source, &self.pinned_parent)
    }
}

fn hold<T>(value: &T) -> ! {
    loop {
        std::thread::park();
        std::hint::black_box(value);
    }
}

fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    use rustix::fs::{self, Mode, OFlags, ResolveFlags};
    Ok(std::fs::File::from(fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?))
}

/// Entry point for the internal helper. It never launches a payload.
pub fn child_main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut parse_fd = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid manager descriptor")
            })
    };
    let fd = parse_fd()?;
    let source_fd = parse_fd()?;
    let parent_fd = parse_fd()?;
    if fd == source_fd || fd == parent_fd || source_fd == parent_fd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate manager descriptors",
        ));
    }
    let mut path = || {
        args.next()
            .map(PathBuf::from)
            .filter(|value| value.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid manager path"))
    };
    let journal = path()?;
    let source = path()?;
    let parent = path()?;
    let target = path()?;
    let transaction = args
        .next()
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid transaction"))?;
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected manager arguments",
        ));
    }
    // SAFETY: the trusted launcher supplies a unique connected socket.
    let channel = unsafe { UnixDatagram::from_raw_fd(fd) };
    // SAFETY: the launcher transfers three distinct descriptors.
    let (pinned_source, pinned_parent) = unsafe {
        (
            std::fs::File::from_raw_fd(source_fd),
            std::fs::File::from_raw_fd(parent_fd),
        )
    };
    for inherited in [fd, source_fd, parent_fd] {
        if unsafe { libc::fcntl(inherited, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut gate = [0u8; 1];
    let count = unsafe { libc::recv(fd, gate.as_mut_ptr().cast(), 1, libc::MSG_TRUNC) };
    if count != 1 || gate != *b"G" {
        return Err(io::Error::other("invalid manager gate"));
    }
    let namespace = match crate::overlay_mount::PrivateMountNamespace::enter() {
        Ok(namespace) => namespace,
        Err(_) => {
            let _ = channel.send(b"U");
            return Ok(());
        }
    };
    let source = match open_directory(&source) {
        Ok(source) => source,
        Err(_) => {
            let _ = channel.send(b"U");
            return Ok(());
        }
    };
    let parent = match open_directory(&parent) {
        Ok(parent) => parent,
        Err(_) => {
            let _ = channel.send(b"U");
            return Ok(());
        }
    };
    use std::os::unix::fs::MetadataExt;
    let same_input = |old: &std::fs::File, new: &std::fs::File| -> io::Result<bool> {
        let old = old.metadata()?;
        let new = new.metadata()?;
        Ok(old.is_dir() && new.is_dir() && (old.dev(), old.ino()) == (new.dev(), new.ino()))
    };
    if !same_input(&pinned_source, &source)? || !same_input(&pinned_parent, &parent)? {
        let _ = channel.send(b"U");
        return Ok(());
    }
    // SAFETY: this helper relies on the trusted caller path and recovery contract.
    let mut manager = match unsafe { StorageManager::open(&journal, transaction) } {
        Ok(manager) => manager,
        Err(_) => {
            let _ = channel.send(b"U");
            return Ok(());
        }
    };
    if manager.initialize().is_err()
        || unsafe { manager.prepare_layer(&parent, "overlay") }.is_err()
        || unsafe { manager.prepare_baseline(&source, "baseline") }.is_err()
    {
        let _ = channel.send(b"U");
        hold(&manager);
    }
    let mounted = match unsafe { manager.mount(&namespace, &target) } {
        Ok(mounted) => mounted,
        Err(_) => {
            let _ = channel.send(b"U");
            hold(&manager);
        }
    };
    if mounted.verify_active_root().is_err()
        || channel.send(b"M").ok() != Some(1)
        || mounted
            .mounted_root()
            .and_then(|root| crate::supervisor_transfer::send_descriptor(&channel, root))
            .is_err()
    {
        hold(&mounted);
    }
    hold(&mounted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(root: &Path) -> ManagerPaths<'_> {
        ManagerPaths {
            journal: root,
            source: root,
            parent: root,
            target: root,
            transaction: "diagnostic",
        }
    }

    #[test]
    fn invalid_paths_and_zero_deadline_fail_before_spawn() {
        let invalid = paths(Path::new("relative"));
        assert!(matches!(
            unsafe {
                ManagerProcess::spawn(Path::new("/bin/true"), &invalid, Duration::from_secs(1))
            },
            Err(StartError::BeforeSpawn(_))
        ));
        let valid = paths(Path::new("/"));
        assert!(matches!(
            unsafe { ManagerProcess::spawn(Path::new("/bin/true"), &valid, Duration::ZERO) },
            Err(StartError::BeforeSpawn(_))
        ));
    }

    #[test]
    fn early_child_exit_is_unresolved_and_attempt_is_not_retried() {
        let valid = paths(Path::new("/"));
        let mut manager = match unsafe {
            ManagerProcess::spawn(Path::new("/bin/true"), &valid, Duration::from_millis(100))
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager child could not be started"),
        };
        assert!(manager.prepare_once().is_err());
        assert!(manager.root().is_none());
        assert!(manager.prepare_once().is_err());
        assert!(
            manager
                .child_mut()
                .wait(Duration::from_secs(3))
                .unwrap()
                .success()
        );
    }
}
