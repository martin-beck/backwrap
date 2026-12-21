// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable controlled-fixture orchestration, not a general launcher.
//!
//! This module has no security or rollback guarantee and must never run untrusted
//! commands. It exists solely to exercise the existing primitives together.

use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::overlay_mount::PrivateMountNamespace;
use crate::storage::{OverlayStorage, StorageBackend};

/// Execute a fixed, controlled shell fixture in a disposable guest.
///
/// # Safety
/// The caller must invoke this in a dedicated single-threaded disposable process
/// with an unshared filesystem context, own the disposable VM and user namespace, ensure the
/// absolute tool paths, directory ancestors and system image are trusted and
/// stable, and ensure the fixture and all available executables are benign.
/// The kernel-interface profile and atomic cgroup ownership are not implemented;
/// never use this API for untrusted or general workloads. Errors may leave a
/// mounted layer without a recoverable handle; terminate the disposable process
/// and investigate retained files only after its namespace is destroyed.
pub unsafe fn run_controlled_fixture(
    bwrap: &Path,
    helper: &Path,
    parent: &Path,
    lower: &Path,
    merged: &Path,
) -> io::Result<()> {
    for path in [bwrap, helper, parent, lower, merged] {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture paths must be absolute",
            ));
        }
    }
    let mut layer = OverlayStorage.prepare(parent)?;
    let namespace = PrivateMountNamespace::enter()?;
    let mut mounted = namespace
        .mount_overlay(lower, &mut layer, merged)
        .map_err(|error| io::Error::new(error.kind(), format!("fixture overlay mount: {error}")))?;
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let status_reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let status_writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let fd = status_writer.as_raw_fd();
    let mut command = Command::new(bwrap);
    command
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--bind",
        ])
        .arg(merged)
        .arg("/work")
        .arg("--ro-bind")
        .arg(helper)
        .arg("/backwrap-helper")
        .args([
            "--",
            "/backwrap-helper",
            "--drop-capabilities",
            "offline-restricted",
            &fd.to_string(),
            "/bin/sh",
            "-c",
            "printf changed > /work/file; printf payload-ran",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only the dedicated status fd is altered in the child before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("bubblewrap spawn after overlay mount: {error}"),
        )
    })?;
    drop(status_writer);
    let output = child.wait_with_output()?;
    let mut status = String::new();
    status_reader.take(1024).read_to_string(&mut status)?;
    if !output.status.success() || status != "READY\n" || output.stdout != b"payload-ran" {
        return Err(io::Error::other(format!(
            "fixture failed: status={status:?}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    if std::fs::read(merged.join("file"))? != b"changed"
        || std::fs::read(lower.join("file"))? != b"before"
    {
        return Err(io::Error::other("fixture overlay verification failed"));
    }
    mounted.unmount()?;
    drop(mounted);
    layer.discard()?;
    Ok(())
}
