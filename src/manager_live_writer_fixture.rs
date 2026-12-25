// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable fixture for interruption inside manager preparation.

use std::io::{self, Write};
use std::os::fd::{AsFd, FromRawFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::pidfd_lifecycle::OwnedChild;
use crate::process_lifecycle::Cgroup;
use crate::storage_manager::StorageManager;
use crate::supervisor_recovery::{ManagerGuardianProcess, ManagerRecoveryWatchdog};
use crate::transaction_record::{Backend, ProtectedJournal, Record, Stage, State};

struct WriterCleanup(Option<OwnedChild>);

impl Drop for WriterCleanup {
    fn drop(&mut self) {
        if let Some(writer) = &mut self.0 {
            let _ = writer.kill();
            let _ = writer.wait(Duration::from_secs(3));
        }
    }
}

struct MonitorCleanup {
    guardian: Option<ManagerGuardianProcess>,
    watchdog: Option<ManagerRecoveryWatchdog>,
}

impl Drop for MonitorCleanup {
    fn drop(&mut self) {
        if let Some(guardian) = &mut self.guardian {
            let _ = stop(guardian.child_mut());
        }
        if let Some(watchdog) = &mut self.watchdog {
            let _ = stop(watchdog.child_mut());
        }
    }
}

fn stop(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    child.kill()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixture helper did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn fixture_writer(socket: UnixDatagram) -> io::Result<()> {
    let root = std::env::var_os("BACKWRAP_MANAGER_FIXTURE_ROOT")
        .ok_or_else(|| io::Error::other("missing fixture journal"))?;
    let parent = std::env::var_os("BACKWRAP_MANAGER_FIXTURE_PARENT")
        .ok_or_else(|| io::Error::other("missing fixture parent"))?;
    let requested = match std::env::var("BACKWRAP_MANAGER_FIXTURE_STAGE").as_deref() {
        Ok("file") => Stage::FileSync,
        Ok("directory") => Stage::DirectorySync,
        _ => return Err(io::Error::other("invalid fixture stage")),
    };
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    socket.set_write_timeout(Some(Duration::from_secs(8)))?;
    let lock = crate::supervisor_transfer::receive_descriptor(&socket)?;
    // The disposable parent exclusively protects both transferred lock and paths.
    let journal = unsafe { ProtectedJournal::adopt_lock(Path::new(&root), lock) }
        .map_err(|error| error.error)?;
    let mut manager =
        unsafe { StorageManager::from_initialized_journal(journal, "live-manager".into()) }
            .map_err(|error| error.error)?;
    if socket.send(b"A")? != 1 {
        return Err(io::Error::other("fixture handoff acknowledgement failed"));
    }
    let mut gate = [0; 1];
    if socket.recv(&mut gate)? != 1 || gate != *b"G" {
        return Err(io::Error::other("fixture gate invalid"));
    }
    let parent = std::fs::File::open(parent)?;
    unsafe {
        manager.prepare_layer_fixture(&parent, "overlay", &mut |stage| {
            if stage == requested {
                if socket.send(b"P")? != 1 {
                    return Err(io::Error::other("fixture stage acknowledgement failed"));
                }
                loop {
                    std::thread::park();
                }
            }
            Ok(())
        })
    }?;
    Err(io::Error::other("fixture did not reach requested stage"))
}

#[test]
#[ignore = "requires disposable Btrfs, cgroup and guardian executable"]
fn interrupted_manager_preparation_is_fenced_before_inspection() -> io::Result<()> {
    const TEST: &str =
        "manager_live_writer_fixture::interrupted_manager_preparation_is_fenced_before_inspection";
    if let Some(fd) = std::env::var_os("BACKWRAP_MANAGER_FIXTURE_SOCKET") {
        let fd: i32 = fd.to_string_lossy().parse().map_err(io::Error::other)?;
        // This execed fixture owns the descriptor inherited from its test parent.
        let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
        return fixture_writer(socket);
    }

    for (stage, published) in [("file", false), ("directory", true)] {
        let storage = tempfile::Builder::new()
            .prefix("manager-live-write-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs test parent"))?,
            )?;
        let group_dir = tempfile::Builder::new()
            .prefix("manager-live-write-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                    .ok_or_else(|| io::Error::other("missing cgroup test parent"))?,
            )?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let root = storage.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = Record {
            version: 1,
            transaction_id: "live-manager".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        unsafe { journal.publish_cgroup_identity("live-manager", &group) }
            .map_err(io::Error::other)?;

        let (socket, peer) = UnixDatagram::pair()?;
        socket.set_read_timeout(Some(Duration::from_secs(8)))?;
        socket.set_write_timeout(Some(Duration::from_secs(8)))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&peer);
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env("BACKWRAP_MANAGER_FIXTURE_SOCKET", fd.to_string())
            .env("BACKWRAP_MANAGER_FIXTURE_ROOT", &root)
            .env("BACKWRAP_MANAGER_FIXTURE_PARENT", storage.path())
            .env("BACKWRAP_MANAGER_FIXTURE_STAGE", stage)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let mut child = command.spawn()?;
        drop(peer);
        // The child is blocked on descriptor reception and cannot fork or publish.
        let identity = match unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) } {
            Ok(identity) => identity,
            Err(error) => {
                let _ = stop(&mut child);
                return Err(error);
            }
        };
        if let Err(error) = unsafe { group.attach_gated_child(&identity, &child) } {
            let _ = stop(&mut child);
            return Err(error);
        }
        let writer = match unsafe { OwnedChild::acquire(child) } {
            Ok(writer) => writer,
            Err(mut failure) => {
                let _ = stop(&mut failure.child);
                return Err(failure.error);
            }
        };
        let mut writer = WriterCleanup(Some(writer));
        let identity = writer.0.as_ref().expect("writer retained").identity();
        unsafe { group.verify_gated_process(identity.pid()) }?;
        assert!(group.populated()?);
        let executable = Path::new("/backwrap-transaction-guardian");
        let mut monitors = MonitorCleanup {
            guardian: None,
            watchdog: None,
        };
        monitors.watchdog = Some(unsafe {
            ManagerRecoveryWatchdog::spawn(
                executable,
                &group,
                identity.as_fd(),
                Duration::from_secs(8),
            )
        }?);
        unsafe {
            monitors
                .watchdog
                .as_mut()
                .expect("watchdog retained")
                .install_death_monitor_once(&group, identity.as_fd(), Duration::from_secs(8))
        }?;
        monitors
            .watchdog
            .as_mut()
            .expect("watchdog retained")
            .readiness_once()?;
        monitors.guardian = Some(unsafe {
            ManagerGuardianProcess::spawn(
                executable,
                &group,
                &journal,
                identity.as_fd(),
                Duration::from_secs(8),
            )
        }?);
        let guardian_identity = unsafe {
            crate::pidfd_lifecycle::ChildIdentity::open(
                monitors
                    .guardian
                    .as_mut()
                    .expect("guardian retained")
                    .child_mut(),
            )
        }?;
        unsafe {
            monitors
                .watchdog
                .as_mut()
                .expect("watchdog retained")
                .attach_guardian_once(guardian_identity.as_fd())
        }?;
        monitors
            .guardian
            .as_mut()
            .expect("guardian retained")
            .readiness_once()?;
        let lock = journal.duplicate_lock_for_guardian()?;
        crate::supervisor_transfer::send_descriptor(&socket, lock.as_fd())?;
        drop(lock);
        let mut reply = [0; 1];
        if socket.recv(&mut reply)? != 1 || reply != *b"A" {
            return Err(io::Error::other("writer did not adopt journal"));
        }
        if socket.send(b"G")? != 1 {
            return Err(io::Error::other("writer gate failed"));
        }
        if socket.recv(&mut reply)? != 1 || reply != *b"P" {
            return Err(io::Error::other("writer did not reach publication stage"));
        }
        unsafe { group.verify_gated_process(identity.pid()) }?;
        assert!(group.populated()?);

        let writer = writer.0.as_mut().expect("writer retained");
        writer.kill()?;
        writer.wait(Duration::from_secs(8))?;
        group.terminate_and_wait(Duration::from_secs(8))?;
        stop(
            monitors
                .guardian
                .as_mut()
                .expect("guardian retained")
                .child_mut(),
        )?;
        stop(
            monitors
                .watchdog
                .as_mut()
                .expect("watchdog retained")
                .child_mut(),
        )?;
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        assert_eq!(
            journal.head_position()?.expect("initial position").record,
            initial
        );
        let sidecar = journal.btrfs_identity();
        if published {
            let sidecar = sidecar?;
            let layer = std::fs::File::open(storage.path().join("overlay"))?;
            let actual = crate::storage_snapshot::subvolume_identity_fd(&layer)?;
            assert_eq!(sidecar.name, "overlay");
            assert_eq!(sidecar.filesystem_id, actual.filesystem_id);
            assert_eq!(sidecar.tree_id, actual.tree_id);
            assert_eq!(sidecar.uuid, actual.uuid);
            journal.sync_expected_btrfs_identity(&sidecar)?;
        } else {
            assert!(sidecar.is_err());
            assert!(storage.path().join("overlay").is_dir());
        }
        writeln!(io::stdout(), "MANAGER_LIVE_WRITE_SCENARIO_PASSED={stage}")?;
    }
    Ok(())
}
