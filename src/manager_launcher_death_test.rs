// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Real launcher-death custody test for the diagnostic manager composition.

use super::*;
use crate::process_lifecycle::Cgroup;
use crate::transaction_record::{Backend, JournalPosition, ProtectedJournal, Record, State};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TEST: &str = "manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock";
const CHILD_ENV: &str = "BACKWRAP_LAUNCHER_DEATH_CHILD";
const RECOVERY_ENV: &str = "BACKWRAP_LAUNCHER_RECOVERY_FD";
const NONCE: [u8; 16] = [42; 16];

struct TrackedChild(Child);

impl Drop for TrackedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !matches!(self.0.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            eprintln!("launcher fixture child cleanup unresolved");
        }
    }
}

fn stop_pidfd(fd: &OwnedFd) -> io::Result<()> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

struct StopOnDrop(Vec<OwnedFd>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        for fd in &self.0 {
            if let Err(error) = stop_pidfd(fd).and_then(|()| wait_pidfd(fd, Duration::from_secs(3)))
            {
                eprintln!("fixture pidfd cleanup unresolved: {error}");
            }
        }
    }
}

fn wait_pidfd(fd: &OwnedFd, timeout: Duration) -> io::Result<()> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::other("invalid timeout"))?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "process did not exit",
            ));
        }
        let millis = i32::try_from(remaining.as_millis().max(1)).map_err(io::Error::other)?;
        let result = unsafe { libc::poll(&mut pollfd, 1, millis) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "process did not exit",
            ));
        }
        if pollfd.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::other("invalid process identity"));
        }
        if pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
    }
}

fn ensure_live(fd: &OwnedFd) -> io::Result<()> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut pollfd, 1, 0) } != 0 {
        return Err(io::Error::other("expected process is not live"));
    }
    Ok(())
}

fn launcher(nested: bool, active: bool) -> io::Result<()> {
    let raw = std::env::var(CHILD_ENV)
        .map_err(io::Error::other)?
        .parse::<i32>()
        .map_err(io::Error::other)?;
    let channel = unsafe { UnixDatagram::from_raw_fd(raw) };
    let recovery_fd = std::env::var(RECOVERY_ENV)
        .map_err(io::Error::other)?
        .parse::<i32>()
        .map_err(io::Error::other)?;
    let recovery = unsafe { UnixDatagram::from_raw_fd(recovery_fd) };
    let root = std::path::PathBuf::from(
        std::env::var_os("BACKWRAP_DEATH_ROOT").ok_or_else(|| io::Error::other("missing root"))?,
    );
    let group_path = std::path::PathBuf::from(
        std::env::var_os("BACKWRAP_DEATH_GROUP")
            .ok_or_else(|| io::Error::other("missing group"))?,
    );
    let journal_path = root.join("journal");
    std::fs::create_dir(&journal_path)?;
    std::fs::create_dir(journal_path.join("entries"))?;
    std::fs::create_dir(journal_path.join("staging"))?;
    std::fs::write(journal_path.join("lock"), b"")?;
    let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
    let group = unsafe { Cgroup::open(&group_path) }?;
    let initial = Record {
        version: 1,
        transaction_id: "launcher-death".into(),
        backend: Backend::BtrfsOverlay,
        state: State::Preparing,
    };
    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
    unsafe { journal.publish_cgroup_identity("launcher-death", &group) }
        .map_err(io::Error::other)?;
    let source = root.join("source");
    let target = root.join("target");
    if !Command::new("/usr/bin/btrfs")
        .args(["subvolume", "create"])
        .arg(&source)
        .status()?
        .success()
    {
        return Err(io::Error::other("source subvolume creation failed"));
    }
    std::fs::write(source.join("file"), b"baseline")?;
    if nested {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            source.join("payload-fixture"),
            if active {
                "#!/bin/sh\nprintf executed > /work/payload-ran\nwhile :; do :; done\n"
            } else {
                "#!/bin/sh\nprintf executed > /work/payload-ran\n"
            },
        )?;
        std::fs::set_permissions(
            source.join("payload-fixture"),
            std::fs::Permissions::from_mode(0o700),
        )?;
    }
    std::fs::create_dir(&target)?;
    let paths = ManagerPaths {
        journal: &journal_path,
        source: &source,
        parent: &root,
        target: &target,
        transaction: "launcher-death",
    };
    let manager = unsafe {
        ManagerProcess::spawn_initialized(
            Path::new("/backwrap-storage-manager"),
            &paths,
            Duration::from_secs(10),
        )
    }
    .map_err(|_| io::Error::other("manager spawn failed"))?;
    let mut cleanup = super::tests::KillHandoffFixtureOnDrop(
        match unsafe { GuardedManager::new(journal, group, manager) } {
            Ok(guarded) => guarded,
            Err(mut failure) => {
                failure.manager.child_mut().kill()?;
                failure.manager.child_mut().wait(Duration::from_secs(3))?;
                return Err(io::Error::other(
                    "guarded manager rejected after manager cleanup",
                ));
            }
        },
    );
    let guarded = &mut cleanup.0;
    unsafe {
        guarded.handoff_once(
            Path::new("/backwrap-transaction-guardian"),
            Duration::from_secs(8),
        )
    }?;
    unsafe { guarded.prepare_gated_workspace_once() }?;
    let (owner_channel, owner_peer) = UnixStream::pair()?;
    if active {
        unsafe {
            guarded.retain_private_no_journal_owner_once(
                Path::new("/backwrap-transaction-owner"),
                &target,
                Some(&journal_path.join("lock")),
            )
        }?;
    } else {
        unsafe {
            guarded.retain_no_journal_owner_once(
                Path::new("/backwrap-transaction-owner"),
                &owner_channel,
                &target,
                None,
            )
        }?;
        let mut ready = [0];
        guarded
            .owner_bootstrap
            .as_mut()
            .ok_or_else(|| io::Error::other("owner bootstrap missing"))?
            .read_exact(&mut ready)?;
        if ready != *b"R" {
            return Err(io::Error::other("owner not ready"));
        }
    }
    let status_listener = UnixListener::bind(root.join("custodian-status.sock"))?;
    status_listener.set_nonblocking(true)?;
    let separate_owner = std::env::var_os("BACKWRAP_DEATH_SEPARATE_OWNER").is_some();
    let owner_loss = std::env::var_os("BACKWRAP_DEATH_OWNER_LOSS").is_some();
    let active_supervisor_loss =
        std::env::var_os("BACKWRAP_DEATH_ACTIVE_SUPERVISOR_LOSS").is_some();
    let mut recovery_owner = if separate_owner {
        Some(unsafe {
            crate::recovery_owner::RecoveryOwnerProcess::spawn(
                Path::new("/backwrap-recovery-owner"),
                &journal_path,
                NONCE,
                Duration::from_secs(1),
            )
        }?)
    } else {
        None
    };
    let mut recovery_owner_cleanup = None;
    let mut recovery_supervisor_cleanup = None;
    let recovery_endpoint = recovery_owner
        .as_ref()
        .map_or(&recovery, |owner| owner.handoff());
    unsafe {
        guarded.retain_custodian_with_recovery_once(
            Path::new("/backwrap-recovery-custodian"),
            &status_listener,
            recovery_endpoint,
            NONCE,
            Duration::from_secs(8),
        )
    }?;
    guarded.custodian_monitor_live()?;
    if let Some(owner) = &mut recovery_owner {
        let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(owner.child_mut()) }?
            .as_fd()
            .try_clone_to_owned()?;
        recovery_owner_cleanup = Some(StopOnDrop(vec![owner_id]));
        let identity = guarded
            .custodian_identity()
            .ok_or_else(|| io::Error::other("custodian missing"))?;
        owner.set_custodian(&identity.try_clone_to_owned()?)?;
        if owner.status()? != b"R"[0] {
            return Err(io::Error::other("owner setup unresolved"));
        }
        if owner_loss || active_supervisor_loss {
            unsafe {
                guarded.retain_recovery_owner_supervisor_once(
                    Path::new("/backwrap-recovery-custodian"),
                    &recovery_owner_cleanup
                        .as_ref()
                        .expect("owner identity retained")
                        .0[0],
                    Duration::from_secs(8),
                )
            }?;
            let identity = unsafe {
                guarded
                    .recovery_owner_supervisor
                    .as_ref()
                    .ok_or_else(|| io::Error::other("owner supervisor missing"))?
                    .identity()
            }?
            .as_fd()
            .try_clone_to_owned()?;
            recovery_supervisor_cleanup = Some(StopOnDrop(vec![identity]));
        }
    }
    let payload = if nested {
        unsafe {
            guarded.retain_nested_gated_worker_with_args_once(
                Path::new("/backwrap-fixture-supervisor"),
                Path::new("/backwrap-exec-helper"),
                Path::new("/work/payload-fixture"),
                &[],
                Path::new("/usr/bin/bwrap"),
                Duration::from_secs(8),
            )?;
            guarded.verify_worker_mount_once(Duration::from_secs(8))?;
            guarded.prepare_nested_worker_helper_once(Duration::from_secs(8))?;
        }
        None
    } else {
        let payload = TrackedChild(
            Command::new("/bin/busybox")
                .args(["sleep", "300"])
                .spawn()?,
        );
        std::fs::write(group_path.join("cgroup.procs"), payload.0.id().to_string())?;
        Some(payload)
    };
    if active {
        let expected = crate::transaction_record::TransitionIntent {
            version: 1,
            previous: JournalPosition {
                sequence: 0,
                record: initial.clone(),
            },
            target: JournalPosition {
                sequence: 1,
                record: initial.transition(State::Active)?,
            },
            recovery: false,
        };
        unsafe { guarded.exchange_retained_intent_once(&expected, Duration::from_secs(8)) }?;
        let (mut trace, _) = unsafe { guarded.take_nested_trace_once() }?;
        assert_eq!(
            unsafe {
                guarded.observe_guarded_nested_exec_once(
                    &mut trace,
                    [71; 16],
                    Duration::from_secs(8),
                )
            }
            .map_err(|error| error.error)?,
            crate::exec_observation::StartEvidence::KernelExecTransition
        );
        trace.detach_after_exec()?;
        let retained_root = guarded
            .manager
            .root()
            .ok_or_else(|| io::Error::other("manager root unavailable"))?;
        let marker = format!("/proc/self/fd/{}/payload-ran", retained_root.as_raw_fd());
        let deadline = Instant::now() + Duration::from_secs(8);
        while !Path::new(&marker).try_exists()? {
            if Instant::now() >= deadline {
                return Err(io::Error::other("released payload did not run"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(std::fs::read(marker)?, b"executed");
        eprintln!("GUARDED_ACTIVE_PAYLOAD_EXECUTED=passed");
    }
    if !guarded.cgroup.populated()? {
        return Err(io::Error::other("payload cgroup not populated"));
    }
    let payload_id = if let Some(payload) = &payload {
        unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&payload.0) }?
            .as_fd()
            .try_clone_to_owned()?
    } else {
        guarded
            .gated_worker_identity()
            .ok_or_else(|| io::Error::other("nested worker identity missing"))?
            .try_clone_to_owned()?
    };
    let injected = std::env::var_os("BACKWRAP_DEATH_FAIL_AFTER").is_some();
    crate::supervisor_transfer::send_descriptor(
        &channel,
        guarded.manager.child.identity().as_fd(),
    )?;
    if injected {
        channel.send(b"X")?;
        drop(payload);
        cleanup.cleanup_checked()?;
        channel.send(b"C")?;
        return Err(io::Error::other("injected partial identity transfer"));
    }
    for fd in [
        guarded
            .custodian_identity()
            .ok_or_else(|| io::Error::other("custodian missing"))?,
        payload_id.as_fd(),
        guarded
            .no_journal_owner_identity()
            .ok_or_else(|| io::Error::other("owner missing"))?,
    ] {
        crate::supervisor_transfer::send_descriptor(&channel, fd)?;
    }
    for pid in [
        guarded
            .guardian
            .as_mut()
            .ok_or_else(|| io::Error::other("guardian missing"))?
            .child_mut()
            .id(),
        guarded
            .watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .child_mut()
            .id(),
    ] {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::supervisor_transfer::send_descriptor(&channel, fd.as_fd())?;
    }
    channel.send(
        guarded
            .custodian
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian missing"))?
            .child_pid()
            .to_string()
            .as_bytes(),
    )?;
    if let Some(owner) = &mut recovery_owner {
        crate::supervisor_transfer::send_descriptor(
            &channel,
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(owner.child_mut())? }.as_fd(),
        )?;
        crate::supervisor_transfer::send_descriptor(&channel, owner.duplicate_status()?.as_fd())?;
        channel.send(owner.child_mut().id().to_string().as_bytes())?;
        if owner_loss || active_supervisor_loss {
            let supervisor = guarded
                .recovery_owner_supervisor
                .as_ref()
                .ok_or_else(|| io::Error::other("owner supervisor missing"))?;
            crate::supervisor_transfer::send_descriptor(
                &channel,
                unsafe { supervisor.identity()? }.as_fd(),
            )?;
        }
    }
    if nested {
        crate::supervisor_transfer::send_descriptor(
            &channel,
            guarded
                .helper_descriptors
                .last()
                .ok_or_else(|| io::Error::other("nested helper identity missing"))?
                .as_fd(),
        )?;
    }
    channel.send(b"R")?;
    if active_supervisor_loss {
        let evidence = guarded.recovery_owner_supervisor_loss_evidence(Duration::from_secs(30))?;
        let message = if evidence.observation.is_ok() && evidence.fencing.is_ok() {
            b"F"
        } else {
            b"E"
        };
        channel.send(message)?;
    }
    loop {
        std::thread::park();
        std::hint::black_box((
            &guarded,
            &payload,
            &owner_channel,
            &owner_peer,
            &recovery_owner,
            &recovery_owner_cleanup,
            &recovery_supervisor_cleanup,
        ));
    }
}

#[test]
#[ignore = "requires disposable Btrfs, cgroup-v2 and internal helper executables"]
fn real_guarded_launcher_death_retains_custodian_lock() -> io::Result<()> {
    if std::env::var_os(CHILD_ENV).is_some() {
        return launcher(
            std::env::var_os("BACKWRAP_DEATH_NESTED").is_some(),
            std::env::var_os("BACKWRAP_DEATH_ACTIVE").is_some(),
        );
    }
    let root = tempfile::Builder::new()
        .prefix("launcher-death-")
        .tempdir_in(
            std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
        )?;
    let group_dir = tempfile::Builder::new()
        .prefix("launcher-death-")
        .tempdir_in(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
        )?;
    let (channel, child_channel) = UnixDatagram::pair()?;
    let (recovery, child_recovery) = UnixDatagram::pair()?;
    crate::supervisor_transfer::enable_kernel_sender_credentials(&recovery)?;
    channel.set_read_timeout(Some(Duration::from_secs(45)))?;
    let raw = child_channel.as_raw_fd();
    let recovery_raw = child_recovery.as_raw_fd();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", TEST, "--ignored", "--nocapture"])
        .env(CHILD_ENV, raw.to_string())
        .env(RECOVERY_ENV, recovery_raw.to_string())
        .env("BACKWRAP_DEATH_ROOT", root.path())
        .env("BACKWRAP_DEATH_GROUP", group_dir.path())
        .stdout(Stdio::null());
    if std::env::var_os("BACKWRAP_DEATH_EXPECT_PARTIAL").is_some() {
        command.env("BACKWRAP_DEATH_FAIL_AFTER", "1");
    }
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(move || {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(recovery_raw, libc::F_GETFD);
            if flags < 0 || libc::fcntl(recovery_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut launcher = TrackedChild(command.spawn()?);
    let launcher_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, launcher.0.id(), 0) as i32 };
    if launcher_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let launcher_identity = unsafe { OwnedFd::from_raw_fd(launcher_fd) };
    drop(child_channel);
    drop(child_recovery);
    let mut identities = StopOnDrop(Vec::new());
    identities
        .0
        .push(crate::supervisor_transfer::receive(&channel)?);
    if std::env::var_os("BACKWRAP_DEATH_EXPECT_PARTIAL").is_some() {
        let error = crate::supervisor_transfer::receive(&channel).unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::TimedOut);
        let mut cleaned = [0];
        if channel.recv(&mut cleaned)? != 1 || cleaned != *b"C" {
            return Err(io::Error::other("partial cleanup not confirmed"));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = launcher.0.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "partial launcher did not exit",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(!status.success());
        wait_pidfd(&identities.0[0], Duration::from_secs(10))?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        assert!(!group.populated()?);
        assert!(unsafe { ProtectedJournal::open(&root.path().join("journal")) }.is_ok());
        eprintln!("GUARDED_LAUNCHER_PARTIAL_CLEANUP=passed");
        return Ok(());
    }
    for _ in 1..6 {
        identities
            .0
            .push(crate::supervisor_transfer::receive(&channel)?);
    }
    let nested = std::env::var_os("BACKWRAP_DEATH_NESTED").is_some();
    let active = std::env::var_os("BACKWRAP_DEATH_ACTIVE").is_some();
    if active && !nested {
        return Err(io::Error::other("active test requires nested launcher"));
    }
    let mut custodian_pid = [0; 32];
    let count = channel.recv(&mut custodian_pid)?;
    let custodian_pid: u32 = std::str::from_utf8(&custodian_pid[..count])
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let separate_owner = std::env::var_os("BACKWRAP_DEATH_SEPARATE_OWNER").is_some();
    let owner_loss = std::env::var_os("BACKWRAP_DEATH_OWNER_LOSS").is_some();
    let active_supervisor_loss =
        std::env::var_os("BACKWRAP_DEATH_ACTIVE_SUPERVISOR_LOSS").is_some();
    let mut owner_status = None;
    let owner_pid = if separate_owner {
        identities
            .0
            .push(crate::supervisor_transfer::receive(&channel)?);
        let status_fd = crate::supervisor_transfer::receive_descriptor_retaining(&channel)
            .map_err(|error| error.error)?;
        let status = UnixDatagram::from(status_fd);
        status.set_read_timeout(Some(Duration::from_secs(10)))?;
        owner_status = Some(status);
        let mut bytes = [0; 32];
        let count = channel.recv(&mut bytes)?;
        Some(
            std::str::from_utf8(&bytes[..count])
                .map_err(io::Error::other)?
                .parse::<u32>()
                .map_err(io::Error::other)?,
        )
    } else {
        None
    };
    if owner_loss || active_supervisor_loss {
        identities
            .0
            .push(crate::supervisor_transfer::receive(&channel)?);
    }
    if nested {
        identities
            .0
            .push(crate::supervisor_transfer::receive(&channel)?);
    }
    let mut ready = [0];
    if channel.recv(&mut ready)? != 1 || ready != *b"R" {
        return Err(io::Error::other("launcher did not report readiness"));
    }
    let group = unsafe { Cgroup::open(group_dir.path()) }?;
    assert!(group.populated()?);
    if nested {
        let helper = identities
            .0
            .last()
            .ok_or_else(|| io::Error::other("nested helper identity missing"))?;
        let helper_pid = crate::supervisor_transfer::pidfd_target(helper)?;
        let target_mount = format!("/proc/{helper_pid}/root/work");
        assert!(Path::new(&target_mount).join("payload-fixture").is_file());
        assert_eq!(
            Path::new(&target_mount).join("payload-ran").exists(),
            active
        );
        if active {
            ensure_live(helper)?;
        }
    }
    assert_eq!(
        unsafe { ProtectedJournal::open(&root.path().join("journal")) }
            .err()
            .ok_or_else(|| io::Error::other("lock unexpectedly available"))?
            .kind(),
        io::ErrorKind::WouldBlock
    );
    if active_supervisor_loss {
        if !active || !nested {
            return Err(io::Error::other(
                "active supervisor-loss scenario requires active nested payload",
            ));
        }
        ensure_live(&launcher_identity)?;
        ensure_live(&identities.0[8])?;
        stop_pidfd(&identities.0[7])?;
        wait_pidfd(&identities.0[7], Duration::from_secs(10))?;
        let mut observed = [0];
        if channel.recv(&mut observed)? != 1 || observed != *b"F" {
            return Err(io::Error::other(
                "launcher did not report successful supervisor-loss fence",
            ));
        }
        for id in [
            &identities.0[0],
            &identities.0[2],
            &identities.0[3],
            &identities.0[4],
            &identities.0[5],
            &identities.0[8],
        ] {
            wait_pidfd(id, Duration::from_secs(10))?;
        }
        assert!(!group.populated()?);
        ensure_live(&launcher_identity)?;
        assert_eq!(
            unsafe { ProtectedJournal::open(&root.path().join("journal")) }
                .err()
                .ok_or_else(|| io::Error::other("journal lock lost"))?
                .kind(),
            io::ErrorKind::WouldBlock
        );
        launcher.0.kill()?;
        assert_eq!(launcher.0.wait()?.signal(), Some(libc::SIGKILL));
        stop_pidfd(&identities.0[1])?;
        wait_pidfd(&identities.0[1], Duration::from_secs(10))?;
        stop_pidfd(&identities.0[6])?;
        wait_pidfd(&identities.0[6], Duration::from_secs(10))?;
        assert!(unsafe { ProtectedJournal::open(&root.path().join("journal")) }.is_ok());
        eprintln!("GUARDED_ACTIVE_SUPERVISOR_LOSS_FENCED=passed");
        return Ok(());
    }
    if owner_loss {
        ensure_live(&launcher_identity)?;
        ensure_live(&identities.0[7])?;
        stop_pidfd(&identities.0[6])?;
        wait_pidfd(&identities.0[6], Duration::from_secs(10))?;
        wait_pidfd(&launcher_identity, Duration::from_secs(10))?;
        let status = launcher.0.wait()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        for id in &identities.0[..6] {
            wait_pidfd(id, Duration::from_secs(10))?;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while group.populated()? {
            if Instant::now() >= deadline {
                return Err(io::Error::other("owner-loss cgroup remained populated"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        ensure_live(&identities.0[7])?;
        assert_eq!(
            unsafe { ProtectedJournal::open(&root.path().join("journal")) }
                .err()
                .ok_or_else(|| io::Error::other("journal lock lost"))?
                .kind(),
            io::ErrorKind::WouldBlock
        );
        stop_pidfd(&identities.0[7])?;
        wait_pidfd(&identities.0[7], Duration::from_secs(10))?;
        assert!(unsafe { ProtectedJournal::open(&root.path().join("journal")) }.is_ok());
        eprintln!("GUARDED_OWNER_LOSS_INDEPENDENT_FENCE=passed");
        return Ok(());
    }
    if separate_owner {
        std::thread::sleep(Duration::from_millis(2200));
    }
    launcher.0.kill()?;
    let status = launcher.0.wait()?;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    wait_pidfd(&identities.0[0], Duration::from_secs(10))?;
    wait_pidfd(&identities.0[2], Duration::from_secs(10))?;
    if nested {
        wait_pidfd(&identities.0[6], Duration::from_secs(10))?;
        assert!(!root.path().join("source/payload-ran").exists());
        assert_eq!(
            root.path().join("overlay/upper/payload-ran").exists(),
            active
        );
        eprintln!("GUARDED_NESTED_LAUNCHER_DEATH_FENCED=passed");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while group.populated()? {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "payload cgroup remained populated",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let stream = UnixStream::connect(root.path().join("custodian-status.sock"))?;
        match crate::custodian_recovery_status::observe(stream, Duration::from_millis(250)) {
            Ok(status) => break status,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) && Instant::now() < deadline =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    };
    assert!(status.manager_and_group_fenced);
    assert_eq!(
        status.handoff,
        Some(crate::custodian_recovery_status::HandoffStatus::Sent)
    );
    eprintln!("CUSTODIAN_STATUS_AFTER_LAUNCHER_DEATH=passed");
    wait_pidfd(&identities.0[3], Duration::from_secs(10))?;
    wait_pidfd(&identities.0[4], Duration::from_secs(10))?;
    wait_pidfd(&identities.0[5], Duration::from_secs(10))?;
    eprintln!("CUSTODIAN_KNOWN_WRITERS_FENCED=passed");
    if let Some(owner_pid) = owner_pid {
        let status = owner_status
            .as_ref()
            .ok_or_else(|| io::Error::other("owner status missing"))?;
        let mut observed = [0];
        if status.recv(&mut observed)? != 1 || observed != *b"O" {
            return Err(io::Error::other("owner handoff observation missing"));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let paths = [
            root.path().join("journal"),
            root.path().join("journal/entries"),
            root.path().join("journal/staging"),
        ];
        loop {
            let retained = std::fs::read_dir(format!("/proc/{owner_pid}/fd"))?
                .filter_map(|entry| {
                    entry
                        .ok()
                        .and_then(|entry| std::fs::metadata(entry.path()).ok())
                })
                .map(|metadata| (metadata.dev(), metadata.ino()))
                .collect::<Vec<_>>();
            if paths.iter().all(|path| {
                std::fs::metadata(path)
                    .is_ok_and(|metadata| retained.contains(&(metadata.dev(), metadata.ino())))
            }) {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("separate owner did not retain journal"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(2200));
        stop_pidfd(&identities.0[1])?;
        wait_pidfd(&identities.0[1], Duration::from_secs(10))?;
        if status.recv(&mut observed)? != 1 || observed != *b"D" {
            return Err(io::Error::other(
                "owner custodian-death observation missing",
            ));
        }
        assert_eq!(
            unsafe { ProtectedJournal::open(&root.path().join("journal")) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        stop_pidfd(&identities.0[6])?;
        wait_pidfd(&identities.0[6], Duration::from_secs(10))?;
        assert!(unsafe { ProtectedJournal::open(&root.path().join("journal")) }.is_ok());
        eprintln!("GUARDED_SEPARATE_OWNER_RETAINS_REAL_HANDOFF=passed");
        return Ok(());
    }
    let observed = match unsafe {
        crate::recovery_handoff::receive_checked_fenced(
            &recovery,
            NONCE,
            &identities.0[1],
            libc::geteuid(),
            Duration::from_secs(10),
        )
    } {
        crate::recovery_handoff::CheckedFencedHandoff::Observed(observed) => observed,
        crate::recovery_handoff::CheckedFencedHandoff::Rejected(error) => return Err(error.error),
    };
    assert_eq!(observed.sender.pid, custodian_pid as libc::pid_t);
    assert_eq!(observed.sender.uid, unsafe { libc::geteuid() });
    unsafe { observed.validate_boundary(&root.path().join("journal")) }?;
    eprintln!("GUARDED_RECEIVED_BOUNDARY_VALIDATED=passed");
    let transferred_group = unsafe { Cgroup::from_owned_fd(observed.group) }?;
    assert_eq!(
        transferred_group.observe_identity()?,
        group.observe_identity()?
    );
    for (received, expected) in observed.writers.iter().zip([
        &identities.0[0],
        &identities.0[4],
        &launcher_identity,
        &identities.0[3],
        &identities.0[5],
    ]) {
        crate::recovery_supervision::wait_exited(received, Duration::ZERO)?;
        crate::recovery_supervision::wait_exited(expected, Duration::ZERO)?;
        let received_metadata = std::fs::File::from(received.try_clone()?).metadata()?;
        let expected_metadata = std::fs::File::from(expected.try_clone()?).metadata()?;
        assert_eq!(
            (received_metadata.dev(), received_metadata.ino()),
            (expected_metadata.dev(), expected_metadata.ino())
        );
    }
    let transferred_writers = observed.writers;
    eprintln!("GUARDED_COMPLETE_RECOVERY_HANDOFF=passed");
    let received = observed.descriptors;
    eprintln!("GUARDED_RECOVERY_SENDER_OBSERVED=passed");
    assert_eq!(received.inspect_pending_transition()?, None);
    let [received_root, received_entries, received_staging, _] = received.as_fds();
    for (fd, path) in [received_root, received_entries, received_staging]
        .into_iter()
        .zip([
            root.path().join("journal"),
            root.path().join("journal/entries"),
            root.path().join("journal/staging"),
        ])
    {
        let actual = std::fs::File::from(fd.try_clone_to_owned()?).metadata()?;
        let expected = std::fs::metadata(path)?;
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
    }
    eprintln!("GUARDED_LAUNCHER_RECOVERY_HANDOFF=passed");
    // This fixture owns the protected journal and has fenced its known writers.
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(&root.path().join("journal"), received)
    }
    .map_err(|failure| failure.error)?;
    let another_bundle = recovered.duplicate_for_custodian()?;
    let mut live_process = TrackedChild(Command::new("sleep").arg("30").spawn()?);
    let launcher_id = unsafe { libc::syscall(libc::SYS_pidfd_open, live_process.0.id(), 0) as i32 };
    if launcher_id < 0 {
        return Err(io::Error::last_os_error());
    }
    let live_writer = unsafe { OwnedFd::from_raw_fd(launcher_id) };
    let identities_for = |first: &OwnedFd| -> io::Result<[OwnedFd; 5]> {
        Ok([
            first.try_clone()?,
            identities.0[2].try_clone()?,
            identities.0[3].try_clone()?,
            identities.0[4].try_clone()?,
            identities.0[5].try_clone()?,
        ])
    };
    let position = JournalPosition {
        sequence: usize::from(active),
        record: Record {
            version: 1,
            transaction_id: "launcher-death".into(),
            backend: Backend::BtrfsOverlay,
            state: if active {
                State::Active
            } else {
                State::Preparing
            },
        },
    };
    assert_eq!(recovered.head_position()?, Some(position.clone()));
    let mut live_recovery = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            group.try_clone()?,
            identities_for(&live_writer)?,
        )
    };
    let error = unsafe { live_recovery.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.kind() == io::ErrorKind::TimedOut)
    );
    assert_eq!(live_recovery.head_position()?, Some(position.clone()));
    let error = unsafe { live_recovery.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.kind() == io::ErrorKind::TimedOut)
    );
    let live_bundle = live_recovery.duplicate_for_test()?;
    drop(live_recovery);
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(
            &root.path().join("journal"),
            another_bundle,
        )
    }
    .map_err(|failure| failure.error)?;
    let another_bundle = recovered.duplicate_for_custodian()?;
    let mut invalid_writers = identities_for(&identities.0[0])?;
    invalid_writers[0] = std::fs::File::open("/dev/null")?.into();
    let mut invalid_recovery = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            group.try_clone()?,
            invalid_writers,
        )
    };
    let error = unsafe { invalid_recovery.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.raw_os_error() == Some(libc::EBADF))
    );
    assert_eq!(invalid_recovery.head_position()?, Some(position.clone()));
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(
            &root.path().join("journal"),
            another_bundle,
        )
    }
    .map_err(|failure| failure.error)?;
    let another_bundle = recovered.duplicate_for_custodian()?;
    let other_group_dir = tempfile::Builder::new()
        .prefix("launcher-other-")
        .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())?;
    let other_group = unsafe { Cgroup::open(other_group_dir.path()) }?;
    let mut wrong_group_recovery = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            other_group,
            identities_for(&identities.0[0])?,
        )
    };
    let error = unsafe { wrong_group_recovery.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert_eq!(
        wrong_group_recovery.head_position()?,
        Some(position.clone())
    );
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(
            &root.path().join("journal"),
            another_bundle,
        )
    }
    .map_err(|failure| failure.error)?;
    let another_bundle = recovered.duplicate_for_custodian()?;
    let mut extra = TrackedChild(Command::new("sleep").arg("30").spawn()?);
    std::fs::write(
        group_dir.path().join("cgroup.procs"),
        extra.0.id().to_string(),
    )?;
    assert!(group.populated()?);
    let mut populated_recovery = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            group.try_clone()?,
            identities_for(&identities.0[0])?,
        )
    };
    let error = unsafe { populated_recovery.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.to_string() == "recovery cgroup remains populated")
    );
    assert_eq!(populated_recovery.head_position()?, Some(position.clone()));
    extra.0.kill()?;
    extra.0.wait()?;
    assert!(!group.populated()?);
    drop(another_bundle);
    drop(transferred_group);
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(&root.path().join("journal"), live_bundle)
    }
    .map_err(|failure| failure.error)?;
    let mut retry = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            group.try_clone()?,
            identities_for(&live_writer)?,
        )
    };
    let error = unsafe { retry.record_unknown_once(&position) }.unwrap_err();
    assert!(
        matches!(error, crate::transaction_record::PublishError::BeforePublication(ref e) if e.kind() == io::ErrorKind::TimedOut)
    );
    live_process.0.kill()?;
    live_process.0.wait()?;
    let final_bundle = retry.duplicate_for_test()?;
    let recorded = unsafe { retry.record_unknown_once(&position) };
    if active {
        assert!(
            recorded
                .unwrap_err()
                .to_string()
                .contains("unresolved execution release intent")
        );
        assert_eq!(retry.head_position()?, Some(position.clone()));
    } else {
        assert_eq!(
            recorded.map_err(io::Error::other)?.state,
            State::ExecutionUnknown
        );
    }
    assert!(unsafe { retry.record_unknown_once(&position) }.is_err());
    drop(retry);
    let recovered = unsafe {
        crate::recovery_handoff::RetainedRecovery::adopt(&root.path().join("journal"), final_bundle)
    }
    .map_err(|failure| failure.error)?;
    let mut transferred_recovery = unsafe {
        crate::recovery_handoff::RetainedFencedRecovery::new(
            recovered,
            group.try_clone()?,
            transferred_writers,
        )
    };
    assert!(unsafe { transferred_recovery.record_unknown_once(&position) }.is_err());
    eprintln!("GUARDED_FENCED_RECOVERY_CHECKS=passed");
    if active {
        eprintln!("GUARDED_ACTIVE_LAUNCHER_DEATH_INTENT_FENCED=passed");
    } else {
        eprintln!("GUARDED_LAUNCHER_RECOVERY_UNKNOWN=passed");
    }
    eprintln!("GUARDED_LAUNCHER_RECOVERY_ADOPTED=passed");
    ensure_live(&identities.0[1])?;
    let retained = std::fs::read_dir(format!("/proc/{custodian_pid}/fd"))?
        .map(|entry| {
            let metadata = std::fs::metadata(entry?.path())?;
            Ok((
                metadata.dev(),
                metadata.ino(),
                metadata.mode() & libc::S_IFMT,
            ))
        })
        .collect::<io::Result<Vec<_>>>()?;
    for path in [
        root.path().join("journal"),
        root.path().join("journal/entries"),
        root.path().join("journal/staging"),
    ] {
        let metadata = std::fs::metadata(path)?;
        assert!(retained.contains(&(
            metadata.dev(),
            metadata.ino(),
            metadata.mode() & libc::S_IFMT
        )));
    }
    eprintln!("GUARDED_LAUNCHER_JOURNAL_DIRECTORIES_RETAINED=passed");
    assert_eq!(
        unsafe { ProtectedJournal::open(&root.path().join("journal")) }
            .err()
            .ok_or_else(|| io::Error::other("lock unexpectedly available"))?
            .kind(),
        io::ErrorKind::WouldBlock
    );
    stop_pidfd(&identities.0[1])?;
    wait_pidfd(&identities.0[1], Duration::from_secs(10))?;
    assert_eq!(
        unsafe { ProtectedJournal::open(&root.path().join("journal")) }
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(invalid_recovery);
    drop(wrong_group_recovery);
    drop(populated_recovery);
    drop(transferred_recovery);
    assert!(unsafe { ProtectedJournal::open(&root.path().join("journal")) }.is_ok());
    eprintln!("GUARDED_LAUNCHER_DEATH_CUSTODY=passed");
    Ok(())
}
