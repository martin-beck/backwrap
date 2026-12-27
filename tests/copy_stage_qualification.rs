// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable fixture only: callers remain responsible for storage ownership.
#![cfg(target_os = "linux")]

use backwrap::process_lifecycle::Cgroup;
use backwrap::result_image::{
    CopyResult, ExportPhase, FixtureExportOwner, FixtureImageCopy, IntentManagerExport,
    ManagerExportOwner, MountedImageCopy, MountedStagedCopy, PublishError, RsyncCopySpec,
    StagedLoop, classify_copy_result, create_stage, inspect_open_loop_image_view,
};
use backwrap::supervisor_recovery::TrustedCopyOwner;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
#[ignore = "requires a disposable Btrfs and ext4 guest with cgroup v2, loop and rsync"]
fn manager_export_records_intent_and_preserves_unresolved_finalization() -> io::Result<()> {
    manager_export_intent_case("conflict")
}

#[test]
#[ignore = "requires a disposable Btrfs and ext4 guest with cgroup v2, loop and rsync"]
fn manager_export_records_intent_before_successful_publication() -> io::Result<()> {
    manager_export_intent_case("success")
}

#[test]
#[ignore = "requires a disposable Btrfs and ext4 guest with cgroup v2, loop and rsync"]
fn manager_export_rejects_wrong_cgroup_before_publication() -> io::Result<()> {
    manager_export_intent_case("wrong-cgroup")
}

#[test]
#[ignore = "requires a disposable Btrfs and ext4 guest with cgroup v2, loop and rsync"]
fn manager_export_rejects_premature_completion() -> io::Result<()> {
    manager_export_intent_case("premature-completion")
}

fn manager_export_intent_case(scenario: &str) -> io::Result<()> {
    use backwrap::intent_exchange::{IntentRequester, IntentResponder};
    use backwrap::storage_manager::StorageManager;
    use backwrap::transaction_record::{
        Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
    };
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;

    let root_path = Path::new("/scratch").join(format!("manager-export-{scenario}"));
    let root = root_path.as_path();
    std::fs::create_dir(root)?;
    let btrfs_image = root.join("btrfs.img");
    let btrfs_mount = root.join("btrfs");
    let source = btrfs_mount.join("source");
    let merged = btrfs_mount.join("merged");
    let namespace = backwrap::overlay_mount::PrivateMountNamespace::enter()?;
    let backing = std::fs::File::create(&btrfs_image)?;
    backing.set_len(160 * 1024 * 1024)?;
    drop(backing);
    if !Command::new("/usr/sbin/mkfs.btrfs")
        .args(["-q", "-f"])
        .arg(&btrfs_image)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture Btrfs formatting failed"));
    }
    std::fs::create_dir(&btrfs_mount)?;
    if !Command::new("/bin/mount")
        .args(["-t", "btrfs", "-o", "loop"])
        .arg(&btrfs_image)
        .arg(&btrfs_mount)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture Btrfs mount failed"));
    }
    if !Command::new("/usr/bin/btrfs")
        .args(["subvolume", "create"])
        .arg(&source)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture source creation failed"));
    }
    std::fs::write(source.join("file"), b"baseline")?;
    let journal_path = btrfs_mount.join("journal");
    std::fs::create_dir(&journal_path)?;
    std::fs::create_dir(journal_path.join("entries"))?;
    std::fs::create_dir(journal_path.join("staging"))?;
    std::fs::write(journal_path.join("lock"), b"")?;
    let group = tempfile::Builder::new()
        .prefix("manager-export-payload-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the journal, cgroup and all paths.
    let cgroup = unsafe { Cgroup::open(group.path()) }?;
    let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
    let initial = Record {
        version: 1,
        transaction_id: "manager-export".into(),
        backend: Backend::BtrfsOverlay,
        state: State::Preparing,
    };
    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
    unsafe { journal.publish_cgroup_identity("manager-export", &cgroup) }
        .map_err(io::Error::other)?;
    let mut manager =
        unsafe { StorageManager::from_initialized_journal(journal, "manager-export".into()) }
            .map_err(|error| error.error)?;
    let parent_fd = std::fs::File::open(&btrfs_mount)?;
    let source_fd = std::fs::File::open(&source)?;
    unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
    unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
    std::fs::create_dir(&merged)?;
    let mut workspace = unsafe { manager.mount(&namespace, &merged) }?;
    let (request, response) = UnixStream::pair()?;
    let expected = TransitionIntent {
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
    let sender = std::thread::spawn(move || {
        IntentRequester::new(request).request(&expected, Duration::from_secs(3))
    });
    unsafe {
        workspace.respond_active_once(
            &mut IntentResponder::new(response),
            &cgroup,
            Duration::from_secs(3),
        )
    }?;
    sender
        .join()
        .map_err(|_| io::Error::other("manager requester panicked"))??;
    std::fs::write(merged.join("file"), b"manager result")?;
    let fixed = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
    ];
    for path in [&merged, &merged.join("file")] {
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: this disposable guest owns the paths and timespecs.
        if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), fixed.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let wrong = std::fs::File::open(&source)?;
    assert!(unsafe { ManagerExportOwner::create(&mut workspace, wrong, root) }.is_err());
    let mut session = unsafe { workspace.begin_result_publication(&cgroup) }?;
    assert!(
        unsafe { IntentManagerExport::create(&mut session, std::fs::File::open(&source)?, root) }
            .is_err()
    );
    let mut image =
        unsafe { IntentManagerExport::create(&mut session, std::fs::File::open(&merged)?, root) }?;
    unsafe {
        image.format_ext4(
            Path::new("/usr/sbin/mke2fs"),
            64 * 1024 * 1024,
            Duration::from_secs(30),
        )
    }?;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    unsafe { image.attach_loop(device) }.map_err(|(error, _)| error)?;
    let image_mount = root.join("image-mount");
    std::fs::create_dir(&image_mount)?;
    unsafe { image.mount_ext4(Path::new("/dev/loop7"), &image_mount) }?;
    let payload = image_mount.join("payload");
    std::fs::create_dir(&payload)?;
    let copy_group = tempfile::Builder::new()
        .prefix("manager-export-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    let copy_cgroup = unsafe { Cgroup::open(copy_group.path()) }?;
    let spec = RsyncCopySpec {
        supervisor: Path::new("/backwrap-copy-supervisor"),
        helper: Path::new("/backwrap-exec-helper"),
        rsync: Path::new("/usr/bin/rsync"),
        cgroup_path: copy_group.path(),
        source: &merged,
        destination: &payload,
        timeout: Duration::from_secs(20),
    };
    unsafe { image.spawn_bound_rsync(spec, &copy_cgroup, std::ffi::OsStr::new("payload")) }?;
    let result = image.wait_copy(Duration::from_secs(25))?;
    assert_eq!(classify_copy_result(&result), CopyResult::Completed);
    assert!(!copy_cgroup.populated()?);
    drop(unsafe { image.take_copy() }?);
    unsafe { image.unmount() }?;
    unsafe { image.detach_loop() }?;
    let stage_path = image.stage_path().to_owned();
    let readonly = root.join("readonly");
    std::fs::create_dir(&readonly)?;
    if !Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(&stage_path)
        .arg(&readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager export inspection mount failed"));
    }
    let image_root = std::fs::File::open(&readonly)?;
    let candidate = std::fs::File::open(readonly.join("payload"))?;
    assert_eq!(
        std::fs::read(readonly.join("payload/file"))?,
        b"manager result"
    );
    let device_number = candidate.metadata()?.dev();
    let device_path = root.join("readonly-loop");
    let device_c = std::ffi::CString::new(device_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the scratch device path.
    if unsafe { libc::mknod(device_c.as_ptr(), libc::S_IFBLK | 0o600, device_number) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_device = std::fs::File::open(&device_path)?;
    unsafe {
        image.inspect_bound_open_loop(
            &read_device,
            &image_root,
            backwrap::export_fidelity::Limits::default(),
        )
    }
    .map_err(|error| io::Error::other(format!("manager export inspection: {error:?}")))?;
    let publication_id = "0123456789abcdef0123456789abcdef";
    let wrong_group = tempfile::Builder::new()
        .prefix("manager-export-wrong-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    let wrong_cgroup = unsafe { Cgroup::open(wrong_group.path()) }?;
    if scenario == "premature-completion" {
        assert!(unsafe { image.complete_once(&cgroup) }.is_err());
        assert!(unsafe { image.complete_once(&cgroup) }.is_err());
        assert!(matches!(
            unsafe { image.publish_once(&cgroup, publication_id, "manager-result.ext4") },
            Err(backwrap::result_image::IntentPublicationError::AlreadyAttempted)
        ));
        assert!(image.stage_path().is_file());
    } else if scenario == "conflict" {
        std::fs::write(root.join("manager-result.ext4"), b"existing result")?;
        assert!(matches!(
            unsafe { image.publish_once(&cgroup, publication_id, "manager-result.ext4") },
            Err(backwrap::result_image::IntentPublicationError::AfterIntent(
                PublishError::BeforePublication(_)
            ))
        ));
        assert_eq!(
            std::fs::read(root.join("manager-result.ext4"))?,
            b"existing result"
        );
        assert!(image.stage_path().is_file());
    } else if scenario == "wrong-cgroup" {
        assert!(matches!(
            unsafe { image.publish_once(&wrong_cgroup, publication_id, "manager-result.ext4") },
            Err(backwrap::result_image::IntentPublicationError::IntentUnresolved(_))
        ));
        assert!(image.stage_path().is_file());
        assert!(!root.join("manager-result.ext4").exists());
    } else {
        let intent = unsafe { image.publish_once(&cgroup, publication_id, "manager-result.ext4") }
            .map_err(io::Error::other)?;
        assert!(!image.stage_path().exists());
        assert!(root.join("manager-result.ext4").is_file());
        assert_eq!(intent.publication_id, publication_id);
        unsafe { image.complete_once(&cgroup) }.map_err(io::Error::other)?;
        assert!(!journal_path.join("result-publication-intent.json").exists());
        assert!(unsafe { image.complete_once(&cgroup) }.is_err());
    }
    assert!(matches!(
        unsafe { image.publish_once(&cgroup, publication_id, "another.ext4") },
        Err(backwrap::result_image::IntentPublicationError::AlreadyAttempted)
    ));
    assert!(!root.join("another.ext4").exists());
    let intent_path = journal_path.join("result-publication-intent.json");
    if scenario == "wrong-cgroup" || scenario == "success" || scenario == "premature-completion" {
        assert!(!intent_path.exists());
    } else {
        let intent: backwrap::transaction_record::ResultPublicationIntent =
            serde_json::from_slice(&std::fs::read(intent_path)?)?;
        assert_eq!(intent.publication_id, publication_id);
        assert_eq!(intent.result_name, "manager-result.ext4");
        let image_path = if scenario == "success" {
            root.join("manager-result.ext4")
        } else {
            image.stage_path().to_owned()
        };
        assert_eq!(intent.image_inode, std::fs::metadata(image_path)?.ino());
    }
    drop(candidate);
    drop(image_root);
    drop(read_device);
    if !Command::new("/bin/umount")
        .arg(&readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager export inspection unmount failed"));
    }
    let (_session, export) = image.into_parts();
    drop(export);
    drop(session);
    if scenario == "success" || scenario == "premature-completion" {
        unsafe { workspace.finalize_retained_once(&cgroup, true) }.map_err(io::Error::other)?;
    } else {
        assert!(unsafe { workspace.finalize_retained_once(&cgroup, true) }.is_err());
    }
    assert_eq!(
        root.join("manager-result.ext4").is_file(),
        scenario != "wrong-cgroup" && scenario != "premature-completion"
    );
    assert_eq!(std::fs::read(source.join("file"))?, b"baseline");
    if scenario == "success" {
        eprintln!("MANAGER_EXPORT_COMPLETION=passed");
    } else if scenario == "premature-completion" {
        eprintln!("MANAGER_EXPORT_PREMATURE_COMPLETION_REJECTED=passed");
    } else {
        eprintln!("MANAGER_EXPORT_INTENT_RETAINS_UNRESOLVED=passed");
    }
    Ok(())
}

#[test]
#[ignore = "requires a disposable guest with cgroup v2 and rsync"]
fn supervised_copy_retains_both_directories_after_replacement() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    let root = Path::new("/scratch/copy-directory-replacement");
    std::fs::create_dir(root)?;
    let source = root.join("source");
    let destination = root.join("destination");
    let held_source = root.join("held-source");
    let held_destination = root.join("held-destination");
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&destination)?;
    std::fs::write(source.join("original"), b"original source")?;
    let source_handle = std::fs::File::open(&source)?;
    let destination_handle = std::fs::File::open(&destination)?;
    let group = tempfile::Builder::new()
        .prefix("backwrap-directory-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the dedicated cgroup and its children.
    let cgroup = unsafe { Cgroup::open(group.path()) }?;
    let ready = root.join("ready");
    let proceed = root.join("proceed");
    let delayed = root.join("delayed-copy");
    std::fs::write(
        &delayed,
        format!(
            "#!/bin/sh\n: > {}\nwhile [ ! -e {} ]; do /bin/busybox sleep 0.01; done\nexec /usr/bin/rsync \"$@\"\n",
            ready.display(),
            proceed.display()
        ),
    )?;
    std::fs::set_permissions(&delayed, std::fs::Permissions::from_mode(0o700))?;
    let mut command = Command::new("/backwrap-copy-supervisor");
    command
        .args([
            "--copy-directory-fds".to_owned(),
            source_handle.as_raw_fd().to_string(),
            destination_handle.as_raw_fd().to_string(),
            "watchdog".to_owned(),
        ])
        .arg(group.path())
        .arg("/backwrap-exec-helper")
        .arg(&delayed)
        .args(["12000", "-a", "--"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the guest protects the fresh command, cgroup, handles, and tool.
    let mut owner = unsafe {
        TrustedCopyOwner::spawn_with_copy_directories(
            command,
            &cgroup,
            [&source_handle, &destination_handle],
        )
    }?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("copy barrier did not become ready"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::rename(&source, &held_source)?;
    std::fs::rename(&destination, &held_destination)?;
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&destination)?;
    std::fs::write(source.join("replacement"), b"replacement source")?;
    std::fs::write(&proceed, b"continue")?;
    let result = owner.wait(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&result), CopyResult::Completed);
    assert_eq!(
        std::fs::read(held_destination.join("original"))?,
        b"original source"
    );
    assert!(!held_destination.join("replacement").exists());
    assert!(!destination.join("original").exists());
    assert!(!destination.join("replacement").exists());
    assert!(!cgroup.populated()?);
    Ok(())
}

#[test]
#[ignore = "requires a disposable ext4 guest with cgroup v2, loop and rsync"]
fn supervised_copy_populates_retained_stage() -> io::Result<()> {
    let root = Path::new("/scratch/copy-stage");
    std::fs::create_dir(root)?;
    let btrfs_image = root.join("btrfs.img");
    let btrfs_mount = root.join("btrfs");
    let lower = btrfs_mount.join("lower");
    let source = Path::new("/btrfs/image-source").to_owned();
    let target = root.join("target");
    let payload = target.join("payload");
    let namespace = backwrap::overlay_mount::PrivateMountNamespace::enter()?;
    let btrfs_file = std::fs::File::create(&btrfs_image)?;
    btrfs_file.set_len(160 * 1024 * 1024)?;
    drop(btrfs_file);
    if !Command::new("/usr/sbin/mkfs.btrfs")
        .args(["-q", "-f"])
        .arg(&btrfs_image)
        .status()?
        .success()
    {
        return Err(io::Error::other("fixture Btrfs formatting failed"));
    }
    std::fs::create_dir(&btrfs_mount)?;
    if !Command::new("/bin/mount")
        .args(["-t", "btrfs", "-o", "loop"])
        .arg(&btrfs_image)
        .arg(&btrfs_mount)
        .status()?
        .success()
    {
        return Err(io::Error::other("fixture Btrfs mount failed"));
    }
    let btrfs_source = btrfs_mount.join("baseline-source");
    if !Command::new("/usr/bin/btrfs")
        .args(["subvolume", "create"])
        .arg(&btrfs_source)
        .status()?
        .success()
    {
        return Err(io::Error::other("fixture Btrfs source creation failed"));
    }
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&target)?;
    std::fs::write(btrfs_source.join("file"), b"baseline")?;
    std::fs::write(btrfs_source.join("deleted"), b"remove")?;
    use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State};
    let journal_root = btrfs_mount.join("journal");
    std::fs::create_dir(&journal_root)?;
    std::fs::create_dir(journal_root.join("entries"))?;
    std::fs::create_dir(journal_root.join("staging"))?;
    std::fs::write(journal_root.join("lock"), b"")?;
    // SAFETY: this disposable guest owns the journal and its paths.
    let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
    let initial = Record {
        version: 1,
        transaction_id: "image-fixture".into(),
        backend: Backend::BtrfsOverlay,
        state: State::Preparing,
    };
    // SAFETY: this synthetic fixture is the only journal writer.
    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
    // SAFETY: this guest owns the quiescent source and protected paths.
    unsafe {
        backwrap::offline_fixture::prepare_guest_baseline(
            &btrfs_source,
            &lower,
            &mut journal,
            "image-fixture",
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: the guest exclusively owns the Btrfs parent and transaction name.
    let mut layer =
        unsafe { backwrap::storage::BtrfsOverlayStorage.prepare_named(&btrfs_mount, "overlay") }?;
    // SAFETY: this guest owns both identity-bound journal and layer.
    unsafe { layer.bind_btrfs_journal(&journal, "image-fixture") }.map_err(io::Error::other)?;
    // SAFETY: this guest protects the baseline and journal from replacement.
    let baseline =
        unsafe { backwrap::storage_snapshot::reopen_guest_baseline(&btrfs_mount, &mut journal) }?;
    // SAFETY: this guest owns the namespace and identity-bound components.
    let mut owner = unsafe {
        backwrap::offline_fixture::MountedFixtureOwner::mount_checked_btrfs(
            &namespace, baseline, &mut layer, &source,
        )
    }?;
    let payload_group = tempfile::Builder::new()
        .prefix("backwrap-image-payload-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the cgroup and all of its children.
    let payload_cgroup = unsafe { Cgroup::open(payload_group.path()) }?;
    let arguments = [
        "sh".into(),
        "-c".into(),
        "printf %s \"stage copy\" > \"$1/file\"; rm \"$1/deleted\"".into(),
        "fixture".into(),
        source.as_os_str().to_owned(),
    ];
    let spec = || backwrap::offline_fixture::FixtureWatchdogSpec {
        supervisor: Path::new("/backwrap-fixture-supervisor"),
        cgroup_path: payload_group.path(),
        helper: Path::new("/backwrap-exec-helper"),
        executable: Path::new("/bin/busybox"),
        arguments: &arguments,
        timeout: Duration::from_secs(3),
        nonce: [29; 16],
    };
    let wrong_group = tempfile::Builder::new()
        .prefix("backwrap-wrong-payload-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this guest owns both protected, empty cgroups and the fixture.
    assert!(
        unsafe {
            backwrap::offline_fixture::LaunchBoundFixture::spawn_fixture_watchdog(
                &mut owner,
                backwrap::offline_fixture::FixtureWatchdogSpec {
                    cgroup_path: wrong_group.path(),
                    ..spec()
                },
                &payload_cgroup,
                "image-fixture".into(),
            )
        }
        .is_err()
    );
    assert!(!payload_cgroup.populated()?);
    assert_eq!(owner.head()?.unwrap().state, State::Preparing);
    // Nested mode must retain the same cgroup identity check before launch.
    assert!(
        unsafe {
            backwrap::offline_fixture::LaunchBoundFixture::spawn_nested_fixture_watchdog(
                &mut owner,
                backwrap::offline_fixture::FixtureWatchdogSpec {
                    cgroup_path: wrong_group.path(),
                    ..spec()
                },
                &payload_cgroup,
                "image-fixture".into(),
            )
        }
        .is_err()
    );
    assert!(!payload_cgroup.populated()?);
    assert_eq!(owner.head()?.unwrap().state, State::Preparing);
    // SAFETY: the guest protects the channels, cgroup, journal and mount.
    let mut launch = unsafe {
        backwrap::offline_fixture::LaunchBoundFixture::spawn_nested_fixture_watchdog(
            &mut owner,
            spec(),
            &payload_cgroup,
            "image-fixture".into(),
        )
    }?;
    if let Err(error) = launch.exchange(Duration::from_secs(5)) {
        let evidence = launch
            .evidence()
            .expect("exchange retains its observations");
        return Err(io::Error::other(format!(
            "nested fixture exchange: {error}; exchange: {:?}; wait: {:?}; termination: {:?}; reaped: {:?}; cleanup: {:?}; result: {:?}",
            evidence.exchange,
            evidence.recovery.wait,
            evidence.recovery.termination_error,
            evidence.recovery.reaped_status,
            evidence.recovery.cgroup_cleanup,
            evidence.watchdog_result
        )));
    }
    assert_eq!(launch.head()?.unwrap().state, State::Active);
    let events = std::fs::read_to_string(payload_group.path().join("cgroup.events"))?;
    assert!(events.lines().any(|line| line == "populated 0"));
    let merged_root = std::fs::File::open(&source)?;
    assert!(launch.matches_merged_root(&merged_root)?);
    drop(merged_root);
    let mut teardown = backwrap::offline_fixture::FixtureTeardown::new(launch);
    assert!(
        teardown
            .recover_processes(Duration::from_secs(3))
            .reaped_status
            .is_some()
    );
    assert_eq!(std::fs::read(source.join("file"))?, b"stage copy");
    assert_eq!(std::fs::read(lower.join("file"))?, b"baseline");
    assert!(lower.join("deleted").is_file());
    assert!(!source.join("deleted").exists());
    let fixed = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
    ];
    let source_c = std::ffi::CString::new(source.as_os_str().as_encoded_bytes())?;
    let source_file_c = std::ffi::CString::new(source.join("file").as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the source directory and valid timespecs.
    if unsafe { libc::utimensat(libc::AT_FDCWD, source_c.as_ptr(), fixed.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this disposable guest owns the source file and valid timespecs.
    if unsafe { libc::utimensat(libc::AT_FDCWD, source_file_c.as_ptr(), fixed.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the guest protects the disjoint source and destination paths.
    // SAFETY: this guest owns both roots; the first is deliberately unrelated.
    assert!(
        unsafe { FixtureExportOwner::create(&mut teardown, std::fs::File::open(&lower)?, root) }
            .is_err()
    );
    assert_eq!(teardown.head()?.unwrap().state, State::Active);
    // SAFETY: the guest protects the matched source and independently stopped its users.
    let bound_export =
        unsafe { FixtureExportOwner::create(&mut teardown, std::fs::File::open(&source)?, root) }?;
    assert_eq!(bound_export.head()?.unwrap().state, State::Active);
    let mut bound_export = match bound_export.into_published() {
        Ok(_) => return Err(io::Error::other("unpublished export was accepted")),
        Err(owner) => *owner,
    };
    assert_eq!(bound_export.head()?.unwrap().state, State::Active);
    let export = bound_export.export();
    assert_eq!(export.phase(), ExportPhase::Staged);
    // SAFETY: this disposable guest owns the stage, paths and child wait state.
    unsafe {
        export.format_ext4(
            Path::new("/usr/sbin/mke2fs"),
            64 * 1024 * 1024,
            Duration::from_secs(30),
        )
    }?;
    assert_eq!(export.phase(), ExportPhase::Formatted);
    let spare_loop = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    // SAFETY: this disposable guest owns the stage and unused loop device.
    unsafe { export.attach_loop(spare_loop) }.map_err(|(error, _)| error)?;
    assert_eq!(export.phase(), ExportPhase::LoopAttached);
    let competing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop6")?;
    assert!(unsafe { export.attach_loop(competing) }.is_err());
    assert_eq!(export.phase(), ExportPhase::LoopAttached);
    let export_mount = root.join("export-owned-mount");
    std::fs::create_dir(&export_mount)?;
    std::fs::write(export_mount.join("occupied"), b"keep")?;
    assert!(unsafe { export.mount_ext4(Path::new("/dev/loop7"), &export_mount) }.is_err());
    assert_eq!(export.phase(), ExportPhase::LoopAttached);
    std::fs::remove_file(export_mount.join("occupied"))?;
    // SAFETY: this disposable guest protects the device and private mount namespace.
    unsafe { export.mount_ext4(Path::new("/dev/loop7"), &export_mount) }?;
    assert_eq!(export.phase(), ExportPhase::Mounted);
    assert!(export_mount.join("lost+found").is_dir());
    assert!(unsafe { export.detach_loop() }.is_err());
    let export_payload = export_mount.join("export-owner-payload");
    std::fs::create_dir(&export_payload)?;
    let sibling_payload = export_mount.join("sibling-payload");
    std::fs::create_dir(&sibling_payload)?;
    std::fs::write(sibling_payload.join("file"), b"stage copy")?;
    let export_group = tempfile::Builder::new()
        .prefix("backwrap-export-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the new cgroup.
    let export_cgroup = unsafe { Cgroup::open(export_group.path()) }?;
    let other_group = tempfile::Builder::new()
        .prefix("backwrap-other-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    assert!(export_cgroup.matches_path(export_group.path())?);
    assert!(!export_cgroup.matches_path(other_group.path())?);
    let export_spec = || RsyncCopySpec {
        supervisor: Path::new("/backwrap-copy-supervisor"),
        helper: Path::new("/backwrap-exec-helper"),
        rsync: Path::new("/usr/bin/rsync"),
        cgroup_path: export_group.path(),
        source: &source,
        destination: &export_payload,
        timeout: Duration::from_secs(12),
    };
    let unrelated = std::fs::File::open(&source)?;
    // SAFETY: guest paths and cgroup are protected; the view is intentionally wrong.
    assert!(unsafe { export.spawn_rsync(export_spec(), &export_cgroup, &unrelated) }.is_err());
    assert!(!export_cgroup.populated()?);
    drop(unrelated);
    let export_view = std::fs::File::open(&export_payload)?;
    let path_only_view = std::fs::File::from(rustix::fs::open(
        &export_payload,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    assert!(unsafe { export.spawn_rsync(export_spec(), &export_cgroup, &path_only_view) }.is_err());
    drop(path_only_view);
    assert_eq!(
        unsafe { libc::fcntl(export_view.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        libc::FD_CLOEXEC
    );
    let wrong_group = RsyncCopySpec {
        cgroup_path: other_group.path(),
        ..export_spec()
    };
    assert!(unsafe { export.spawn_rsync(wrong_group, &export_cgroup, &export_view) }.is_err());
    assert!(!export_cgroup.populated()?);
    let wrong_source = RsyncCopySpec {
        source: &lower,
        ..export_spec()
    };
    assert!(unsafe { export.spawn_rsync(wrong_source, &export_cgroup, &export_view) }.is_err());
    let wrong_destination = RsyncCopySpec {
        destination: &source,
        ..export_spec()
    };
    assert!(
        unsafe { export.spawn_rsync(wrong_destination, &export_cgroup, &export_view) }.is_err()
    );
    assert!(!export_cgroup.populated()?);
    // Hold the trusted copy tool before it resolves either directory descriptor.
    let copy_barrier = root.join("copy-barrier");
    let copy_ready = root.join("copy-ready");
    let leaked_marker = root.join("copy-leaked-fd");
    let delayed_copy = root.join("delayed-copy");
    let unrelated_file = std::fs::File::open(&lower)?;
    let leaked_fd = unsafe { libc::fcntl(unrelated_file.as_raw_fd(), libc::F_DUPFD, 200) };
    if leaked_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let unrelated_fd = unsafe { std::fs::File::from_raw_fd(leaked_fd) };
    std::fs::write(
        &delayed_copy,
        format!(
            "#!/bin/sh\n[ ! -e /proc/self/fd/{} ] || : > {}\n: > {}\nwhile [ ! -e {} ]; do /bin/busybox sleep 0.01; done\nexec /usr/bin/rsync \"$@\"\n",
            leaked_fd,
            leaked_marker.display(),
            copy_ready.display(),
            copy_barrier.display()
        ),
    )?;
    std::fs::set_permissions(&delayed_copy, std::fs::Permissions::from_mode(0o700))?;
    let delayed_spec = RsyncCopySpec {
        rsync: &delayed_copy,
        ..export_spec()
    };
    unsafe { export.spawn_rsync(delayed_spec, &export_cgroup, &export_view) }?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !copy_ready.exists() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("copy barrier did not become ready"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !leaked_marker.exists(),
        "unapproved descriptor reached copy payload"
    );
    drop(unrelated_fd);
    drop(unrelated_file);
    let moved_payload = export_mount.join("payload-held");
    std::fs::rename(&export_payload, &moved_payload)?;
    std::fs::create_dir(&export_payload)?;
    std::fs::write(&copy_barrier, b"continue")?;
    let pinned_result = export.wait_copy(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&pinned_result), CopyResult::Completed);
    assert_eq!(std::fs::read(moved_payload.join("file"))?, b"stage copy");
    assert!(!export_payload.join("file").exists());
    let pinned_owner = unsafe { export.take_copy() }?;
    drop(pinned_owner);
    std::fs::remove_dir(&export_payload)?;
    std::fs::rename(&moved_payload, &export_payload)?;
    std::fs::remove_file(&copy_barrier)?;
    std::fs::remove_file(&copy_ready)?;
    std::fs::remove_file(&delayed_copy)?;
    let failed_spec = RsyncCopySpec {
        rsync: Path::new("/bin/false"),
        ..export_spec()
    };
    // SAFETY: this guest owns the paths and intentionally failing trusted tool.
    unsafe { export.spawn_rsync(failed_spec, &export_cgroup, &export_view) }?;
    let failed = export.wait_copy(Duration::from_secs(20))?;
    assert_ne!(classify_copy_result(&failed), CopyResult::Completed);
    assert_eq!(export.phase(), ExportPhase::CopyStarted);
    assert!(unsafe { export.unmount() }.is_err());
    assert!(!export_cgroup.populated()?);
    let failed_view = std::fs::File::open(&source)?;
    assert!(
        unsafe {
            export.inspect_open_loop(
                &failed_view,
                &failed_view,
                backwrap::export_fidelity::Limits::default(),
            )
        }
        .is_err()
    );
    drop(failed_view);
    // SAFETY: the test retains failed-copy recovery authority through cleanup.
    let failed_owner = unsafe { export.take_copy() }?;
    assert_eq!(export.phase(), ExportPhase::Mounted);
    drop(failed_owner);
    // SAFETY: guest owns the source, image, mount, paths and recovery cgroup.
    unsafe {
        export.spawn_bound_rsync(
            export_spec(),
            &export_cgroup,
            std::ffi::OsStr::new("export-owner-payload"),
        )
    }?;
    let result = export.wait_copy(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&result), CopyResult::Completed);
    assert_eq!(export.phase(), ExportPhase::CopyStarted);
    assert!(unsafe { export.unmount() }.is_err());
    assert_eq!(std::fs::read(export_payload.join("file"))?, b"stage copy");
    assert!(!export_cgroup.populated()?);
    // A later attempted copy must invalidate the previous success, even when
    // that attempt fails validation before starting another supervisor.
    let bad_retry = RsyncCopySpec {
        rsync: Path::new("relative-rsync"),
        ..export_spec()
    };
    // SAFETY: the test retains the returned owner through independent cleanup.
    let copy_owner = unsafe { export.take_copy() }?;
    assert_eq!(export.phase(), ExportPhase::Mounted);
    assert!(unsafe { export.spawn_rsync(bad_retry, &export_cgroup, &export_view) }.is_err());
    drop(export_view);
    // SAFETY: this disposable guest owns the copy cgroup, mount and loop.
    unsafe { export.unmount() }?;
    unsafe { export.detach_loop() }?;
    let failed_view = std::fs::File::open(&source)?;
    let failure = unsafe {
        export.inspect_open_loop(
            &failed_view,
            &failed_view,
            backwrap::export_fidelity::Limits::default(),
        )
    };
    assert!(
        matches!(failure, Err(backwrap::result_image::InspectionFailure::Owner(error)) if error.to_string().contains("successful supervised copy"))
    );
    drop(failed_view);
    let export_device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    unsafe { export.attach_loop(export_device) }.map_err(|(error, _)| error)?;
    unsafe { export.mount_ext4(Path::new("/dev/loop7"), &export_mount) }?;
    let export_view = std::fs::File::open(&export_payload)?;
    // SAFETY: the guest protects the paths and reruns the trusted copy.
    unsafe {
        export.spawn_bound_rsync(
            export_spec(),
            &export_cgroup,
            std::ffi::OsStr::new("export-owner-payload"),
        )
    }?;
    let repeated = export.wait_copy(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&repeated), CopyResult::Completed);
    let repeated_owner = unsafe { export.take_copy() }?;
    let failed_retry = RsyncCopySpec {
        rsync: Path::new("/bin/false"),
        ..export_spec()
    };
    unsafe { export.spawn_rsync(failed_retry, &export_cgroup, &export_view) }?;
    let failed_again = export.wait_copy(Duration::from_secs(20))?;
    assert_ne!(classify_copy_result(&failed_again), CopyResult::Completed);
    let failed_again_owner = unsafe { export.take_copy() }?;
    drop(export_view);
    let held = std::fs::File::open(&export_mount)?;
    assert!(unsafe { export.unmount() }.is_err());
    assert_eq!(export.phase(), ExportPhase::Mounted);
    drop(held);
    // SAFETY: the guest has released all mount users.
    unsafe { export.unmount() }?;
    drop(copy_owner);
    drop(repeated_owner);
    drop(failed_again_owner);
    assert_eq!(export.phase(), ExportPhase::LoopAttached);
    // SAFETY: no mount or other user has used the retained loop device.
    unsafe { export.detach_loop() }?;
    assert_eq!(export.phase(), ExportPhase::Formatted);
    let failed_view = std::fs::File::open(&source)?;
    let failure = unsafe {
        export.inspect_open_loop(
            &failed_view,
            &failed_view,
            backwrap::export_fidelity::Limits::default(),
        )
    };
    assert!(
        matches!(failure, Err(backwrap::result_image::InspectionFailure::Owner(error)) if error.to_string().contains("successful supervised copy"))
    );
    drop(failed_view);
    let export_device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    unsafe { export.attach_loop(export_device) }.map_err(|(error, _)| error)?;
    unsafe { export.mount_ext4(Path::new("/dev/loop7"), &export_mount) }?;
    let export_view = std::fs::File::open(&export_payload)?;
    unsafe {
        export.spawn_bound_rsync(
            export_spec(),
            &export_cgroup,
            std::ffi::OsStr::new("export-owner-payload"),
        )
    }?;
    let recovered = export.wait_copy(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&recovered), CopyResult::Completed);
    let recovered_owner = unsafe { export.take_copy() }?;
    let sibling_spec = RsyncCopySpec {
        destination: &sibling_payload,
        ..export_spec()
    };
    assert!(
        unsafe {
            export.spawn_bound_rsync(
                sibling_spec,
                &export_cgroup,
                std::ffi::OsStr::new("export-owner-payload"),
            )
        }
        .is_err()
    );
    let failed_device = std::fs::File::open(&source)?;
    assert!(matches!(
        unsafe {
            export.inspect_bound_open_loop(&failed_device, &failed_device, backwrap::export_fidelity::Limits::default())
        },
        Err(backwrap::result_image::InspectionFailure::Owner(error)) if error.to_string().contains("no bound payload copy")
    ));
    drop(failed_device);
    unsafe {
        export.spawn_bound_rsync(
            export_spec(),
            &export_cgroup,
            std::ffi::OsStr::new("export-owner-payload"),
        )
    }?;
    assert!(
        unsafe {
            export.spawn_bound_rsync(
                export_spec(),
                &export_cgroup,
                std::ffi::OsStr::new("sibling-payload"),
            )
        }
        .is_err()
    );
    let final_copy = export.wait_copy(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&final_copy), CopyResult::Completed);
    let final_owner = unsafe { export.take_copy() }?;
    drop(export_view);
    unsafe { export.unmount() }?;
    drop(recovered_owner);
    drop(final_owner);
    unsafe { export.detach_loop() }?;
    let export_stage_path = export.stage_path().to_owned();
    let export_readonly = root.join("export-readonly");
    std::fs::create_dir(&export_readonly)?;
    if !Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(&export_stage_path)
        .arg(&export_readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("export inspection mount failed"));
    }
    let candidate = std::fs::File::open(export_readonly.join("export-owner-payload"))?;
    let image_root = std::fs::File::open(&export_readonly)?;
    let sibling_root = std::fs::File::open(export_readonly.join("sibling-payload"))?;
    let device_number = std::os::unix::fs::MetadataExt::dev(&candidate.metadata()?);
    let device_path = root.join("export-readonly-loop");
    let device_path_c = std::ffi::CString::new(device_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the scratch device path.
    if unsafe { libc::mknod(device_path_c.as_ptr(), libc::S_IFBLK | 0o600, device_number) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_device = std::fs::File::open(&device_path)?;
    let wrong_view = std::fs::File::open(&source)?;
    // SAFETY: the guest protects the stage and deliberately supplies a wrong view.
    assert!(
        unsafe {
            export.inspect_open_loop(
                &read_device,
                &wrong_view,
                backwrap::export_fidelity::Limits::default(),
            )
        }
        .is_err()
    );
    assert_eq!(export.phase(), ExportPhase::Formatted);
    assert!(matches!(
        unsafe {
            export.inspect_open_loop(&read_device, &candidate, backwrap::export_fidelity::Limits::default())
        },
        Err(backwrap::result_image::InspectionFailure::Owner(error)) if error.to_string().contains("bound payload requires bound inspection")
    ));
    assert!(
        unsafe {
            export.inspect_bound_open_loop(
                &read_device,
                &sibling_root,
                backwrap::export_fidelity::Limits::default(),
            )
        }
        .is_err()
    );
    // SAFETY: both trees and the read-only loop are protected in this guest.
    unsafe {
        export.inspect_bound_open_loop(
            &read_device,
            &image_root,
            backwrap::export_fidelity::Limits::default(),
        )
    }
    .map_err(|error| io::Error::other(format!("export inspection failed: {error:?}")))?;
    assert_eq!(export.phase(), ExportPhase::Inspected);
    std::fs::write(root.join("occupied-result.ext4"), b"preserve")?;
    assert!(unsafe { export.publish("occupied-result.ext4") }.is_err());
    assert_eq!(
        std::fs::read(root.join("occupied-result.ext4"))?,
        b"preserve"
    );
    assert_eq!(export.phase(), ExportPhase::Inspected);
    // SAFETY: the guest protects the verified image and publication directory.
    unsafe { export.publish("export-result.ext4") }
        .map_err(|error| io::Error::other(format!("export publication failed: {error:?}")))?;
    assert_eq!(export.phase(), ExportPhase::Published);
    assert!(unsafe { export.publish("another-result.ext4") }.is_err());
    drop(image_root);
    drop(sibling_root);
    drop(candidate);
    drop(wrong_view);
    drop(read_device);
    if !Command::new("/bin/umount")
        .arg(&export_readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("export inspection unmount failed"));
    }
    let held_merged_root = std::fs::File::open(&source)?;
    let published = match bound_export.into_published() {
        Ok(published) => published,
        Err(_) => return Err(io::Error::other("published export was rejected")),
    };
    let (_, stage, inspected) = published.into_parts();
    drop(inspected);
    drop(stage);
    let mut launch = teardown.into_launch();
    // Continue the remaining probes using a distinct copy of the published image.
    let mut stage = unsafe { create_stage(root) }?;
    std::fs::copy(root.join("export-result.ext4"), stage.path())?;
    let spare_loop = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    // SAFETY: this disposable guest owns the stage and unused loop device.
    let mut attached = unsafe { StagedLoop::attach(&mut stage, spare_loop) }?;
    let (device, image) = attached.parts();
    let mut info = [0_u8; 232];
    use std::os::fd::AsRawFd;
    // SAFETY: LOOP_GET_STATUS64 writes exactly the initialized output buffer.
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c05, info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    assert!(image.path().is_file());
    let spare_again = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    // SAFETY: this guest owns both stages and the loop device.
    let mut competing_stage = unsafe { create_stage(root) }?;
    // SAFETY: the already configured device is exclusively controlled by this guest.
    assert!(
        matches!(unsafe { StagedLoop::attach(&mut competing_stage, spare_again) }, Err(error) if error.raw_os_error() == Some(libc::EBUSY))
    );
    assert!(competing_stage.path().is_file());
    let internal_mount = root.join("internal-mount");
    std::fs::create_dir(&internal_mount)?;
    std::fs::write(internal_mount.join("occupied"), b"keep")?;
    // SAFETY: this guest owns the loop and all mount paths.
    assert!(
        matches!(unsafe { attached.mount_ext4(Path::new("/dev/loop7"), &internal_mount) }, Err(error) if error.kind() == io::ErrorKind::InvalidInput)
    );
    std::fs::remove_file(internal_mount.join("occupied"))?;
    // SAFETY: this guest owns the loop and all mount paths.
    assert!(unsafe { attached.mount_ext4(Path::new("/dev/loop6"), &internal_mount) }.is_err());
    // SAFETY: this guest owns the loop and mount target and excludes other users.
    let mut image_mount = unsafe { attached.mount_ext4(Path::new("/dev/loop7"), &internal_mount) }?;
    assert!(internal_mount.join("lost+found").is_dir());
    let internal_payload = internal_mount.join("owned-copy-payload");
    std::fs::create_dir(&internal_payload)?;
    let group = tempfile::Builder::new()
        .prefix("backwrap-owned-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the newly created cgroup.
    let cgroup = unsafe { Cgroup::open(group.path()) }?;
    let unrelated_view = std::fs::File::open(&source)?;
    let spec = || RsyncCopySpec {
        supervisor: Path::new("/backwrap-copy-supervisor"),
        helper: Path::new("/backwrap-exec-helper"),
        rsync: Path::new("/usr/bin/rsync"),
        cgroup_path: group.path(),
        source: &source,
        destination: &internal_payload,
        timeout: Duration::from_secs(12),
    };
    // SAFETY: this disposable guest owns the paths, image and cgroup.
    assert!(
        unsafe {
            MountedStagedCopy::spawn_rsync(spec(), &cgroup, &mut image_mount, &unrelated_view)
        }
        .is_err()
    );
    drop(unrelated_view);
    assert!(!cgroup.populated()?);
    let alias = root.join("alias");
    std::fs::create_dir(&alias)?;
    if !Command::new("/bin/mount")
        .arg("--bind")
        .arg(&internal_payload)
        .arg(&alias)
        .status()?
        .success()
    {
        return Err(io::Error::other("fixture bind mount failed"));
    }
    let alias_view = std::fs::File::open(&alias)?;
    // SAFETY: this disposable guest owns the same-filesystem bind mount.
    assert!(
        unsafe { MountedStagedCopy::spawn_rsync(spec(), &cgroup, &mut image_mount, &alias_view) }
            .is_err()
    );
    assert!(!cgroup.populated()?);
    drop(alias_view);
    if !Command::new("/bin/umount").arg(&alias).status()?.success() {
        return Err(io::Error::other("fixture bind unmount failed"));
    }
    let view = std::fs::File::open(&internal_payload)?;
    let wrong_source = std::fs::File::open(&lower)?;
    // SAFETY: the guest protects the source, destination and recovery handles.
    assert!(
        unsafe {
            FixtureImageCopy::spawn_rsync(
                &mut launch,
                &wrong_source,
                spec(),
                &cgroup,
                &mut image_mount,
                &view,
            )
        }
        .is_err()
    );
    assert!(!cgroup.populated()?);
    assert_eq!(launch.head()?.unwrap().state, State::Active);
    drop(wrong_source);
    let source_root = std::fs::File::open(&source)?;
    // SAFETY: the guest protects the source, destination and recovery handles.
    let mut copy = unsafe {
        FixtureImageCopy::spawn_rsync(
            &mut launch,
            &source_root,
            spec(),
            &cgroup,
            &mut image_mount,
            &view,
        )
    }?;
    let evidence = copy.wait(Duration::from_secs(20))?;
    assert_eq!(classify_copy_result(&evidence), CopyResult::Completed);
    assert!(!copy.populated()?);
    assert_eq!(copy.head()?.unwrap().state, State::Active);
    assert_eq!(std::fs::read(internal_payload.join("file"))?, b"stage copy");
    let (copy, _) = copy.into_parts();
    let (copy, _, _) = copy.into_parts();
    drop(copy);
    drop(source_root);
    let failed_spec = RsyncCopySpec {
        supervisor: Path::new("/backwrap-missing-copy-supervisor"),
        ..spec()
    };
    // SAFETY: this guest retains the mount and cgroup after failed spawn.
    assert!(
        matches!(unsafe { MountedStagedCopy::spawn_rsync(failed_spec, &cgroup, &mut image_mount, &view) }, Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
    assert!(!cgroup.populated()?);
    assert_eq!(std::fs::read(internal_payload.join("file"))?, b"stage copy");
    let copy_wrapper = root.join("slow-copy");
    std::fs::write(
        &copy_wrapper,
        b"#!/bin/sh\nprintf started > /scratch/copy-stage/slow-copy-started\nexec /bin/busybox sleep 30\n",
    )?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&copy_wrapper, std::fs::Permissions::from_mode(0o700))?;
    let timeout_spec = RsyncCopySpec {
        rsync: &copy_wrapper,
        ..spec()
    };
    // The test uses a trusted wrapper which ignores rsync arguments and waits.
    // SAFETY: this guest owns the wrapper, cgroup and all recovery authority.
    let retained_source = std::fs::File::open(&source)?;
    let mut timed = unsafe {
        FixtureImageCopy::spawn_rsync(
            &mut launch,
            &retained_source,
            timeout_spec,
            &cgroup,
            &mut image_mount,
            &view,
        )
    }?;
    let start_marker = root.join("slow-copy-started");
    let start_deadline = Instant::now() + Duration::from_secs(10);
    while !start_marker.exists() {
        if Instant::now() >= start_deadline {
            let recovery = timed.recover(Duration::from_secs(3));
            return Err(io::Error::other(format!(
                "slow copy did not start; cleanup: {:?}",
                recovery.cgroup_cleanup
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(std::fs::read(&start_marker)?, b"started");
    let evidence = timed.wait(Duration::from_millis(100))?;
    assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
    assert!(evidence.recovery.wait.is_err());
    assert!(evidence.recovery.cgroup_cleanup.is_ok());
    assert_eq!(timed.head()?.unwrap().state, State::Active);
    assert_eq!(std::fs::read(source.join("file"))?, b"stage copy");
    assert_eq!(std::fs::read(lower.join("file"))?, b"baseline");
    let recovery = timed.recover(Duration::from_secs(3));
    assert!(recovery.cgroup_cleanup.is_ok());
    assert!(!timed.populated()?);
    let (copy, fixture) = timed.into_parts();
    assert!(fixture.matches_merged_root(&retained_source)?);
    let (copy, mount, _) = copy.into_parts();
    assert!(mount.parts().1.path().is_file());
    assert_eq!(std::fs::read(internal_payload.join("file"))?, b"stage copy");
    drop(copy);
    drop(retained_source);
    drop(view);
    let internal_stage_path = image_mount.parts().1.path().to_owned();
    let internal_stage_name = internal_stage_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("invalid staged image name"))?
        .to_owned();
    let nested = internal_mount.join("nested");
    std::fs::create_dir(&nested)?;
    let nested_status = Command::new("/bin/mount")
        .args(["-t", "tmpfs", "tmpfs"])
        .arg(&nested)
        .status()?;
    if !nested_status.success() {
        return Err(io::Error::other("nested fixture mount failed"));
    }
    // SAFETY: only this guest controls the deliberately busy mount.
    assert!(unsafe { image_mount.unmount() }.is_err());
    let (device, image) = image_mount.parts();
    assert!(device.metadata()?.file_type().is_block_device());
    assert!(image.path().is_file());
    let status = Command::new("/bin/umount").arg(&nested).status()?;
    if !status.success() {
        return Err(io::Error::other("nested fixture unmount failed"));
    }
    // SAFETY: this guest has stopped all mount users.
    unsafe { image_mount.unmount() }?;
    // SAFETY: repeated unmount is a no-op.
    unsafe { image_mount.unmount() }?;
    drop(image_mount);
    // SAFETY: this guest has not mounted the loop device or given it to a user.
    unsafe { attached.detach() }?;
    // SAFETY: repeated detach is idempotent and no user was started.
    unsafe { attached.detach() }?;
    let (device, _) = attached.parts();
    // SAFETY: LOOP_GET_STATUS64 writes exactly the initialized output buffer.
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c05, info.as_mut_ptr()) } == 0 {
        return Err(io::Error::other("detached loop remains configured"));
    }
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ENXIO));
    drop(attached);
    stage.sync_for_reopen()?;
    let readonly_target = root.join("internal-readonly");
    std::fs::create_dir(&readonly_target)?;
    if !Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(&internal_stage_path)
        .arg(&readonly_target)
        .status()?
        .success()
    {
        return Err(io::Error::other("internal image read-only mount failed"));
    }
    let inspected_internal = (|| {
        // SAFETY: this disposable guest protects the stage and read-only view.
        let reopened = unsafe { backwrap::result_image::reopen_stage(root, &internal_stage_name) }?;
        let candidate = std::fs::File::open(readonly_target.join("owned-copy-payload"))?;
        let source_root = std::fs::File::open(&source)?;
        let number = std::os::unix::fs::MetadataExt::dev(&candidate.metadata()?);
        let device_path = root.join("internal-readonly-loop");
        let device_path_c = std::ffi::CString::new(device_path.as_os_str().as_encoded_bytes())?;
        // SAFETY: this guest owns the scratch device path.
        if unsafe { libc::mknod(device_path_c.as_ptr(), libc::S_IFBLK | 0o600, number) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let device = std::fs::File::open(device_path)?;
        // SAFETY: both stable trees and all image paths are guest-owned.
        let inspected = unsafe {
            inspect_open_loop_image_view(
                reopened,
                &device,
                &source_root,
                &candidate,
                backwrap::export_fidelity::Limits::default(),
            )
        }
        .map_err(|error| {
            io::Error::other(format!("internal image inspection failed: {error:?}"))
        })?;
        // SAFETY: the guest protects the image and excludes writable aliases.
        unsafe { inspected.publish(root, &internal_stage_name, "owned-result.ext4") }
            .map_err(|error| io::Error::other(format!("internal publication failed: {error:?}")))?;
        assert_eq!(
            std::fs::read(readonly_target.join("owned-copy-payload/file"))?,
            b"stage copy"
        );
        assert!(!readonly_target.join("owned-copy-payload/deleted").exists());
        Ok(())
    })();
    let readonly_unmount = Command::new("/bin/umount").arg(&readonly_target).status();
    match (inspected_internal, readonly_unmount) {
        (Ok(()), Ok(status)) if status.success() => {}
        (inspection, unmount) => {
            return Err(io::Error::other(format!(
                "internal inspection: {inspection:?}; unmount: {unmount:?}"
            )));
        }
    }
    assert!(root.join("owned-result.ext4").is_file());
    // Continue the remaining probes with a separate stage; publication consumed
    // the original name while its descriptor remains open.
    drop(stage);
    let mut stage = unsafe { create_stage(root) }?;
    std::fs::copy(root.join("owned-result.ext4"), stage.path())?;
    let status = Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,nodev"])
        .arg(stage.path())
        .arg(&target)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("fixture image mount failed"));
    }
    let mut mount_handle = std::fs::File::open(&target)?;
    let device_number = std::os::unix::fs::MetadataExt::dev(&mount_handle.metadata()?);
    let loop_node = root.join("loop-device");
    let loop_node_c = std::ffi::CString::new(loop_node.as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the scratch path and device node.
    if unsafe { libc::mknod(loop_node_c.as_ptr(), libc::S_IFBLK | 0o600, device_number) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let loop_device = std::fs::File::open(&loop_node)?;
    if !stage.matches_writable_loop_view(&loop_device, &mount_handle)? {
        return Err(io::Error::other("writable loop view did not match stage"));
    }
    let unrelated = std::fs::File::open(&source)?;
    if stage.matches_writable_loop_view(&loop_device, &unrelated)? {
        return Err(io::Error::other("unrelated view matched stage loop"));
    }
    let other_stage = unsafe { create_stage(root) }?;
    if other_stage.matches_writable_loop_view(&loop_device, &mount_handle)? {
        return Err(io::Error::other("unrelated stage matched loop"));
    }
    let remount = Command::new("/bin/mount")
        .args(["-o", "remount,ro"])
        .arg(&target)
        .status()?;
    if !remount.success() {
        return Err(io::Error::other("read-only remount failed"));
    }
    if stage.matches_writable_loop_view(&loop_device, &mount_handle)? {
        return Err(io::Error::other("read-only view matched writable stage"));
    }
    let remount = Command::new("/bin/mount")
        .args(["-o", "remount,rw"])
        .arg(&target)
        .status()?;
    if !remount.success() || !stage.matches_writable_loop_view(&loop_device, &mount_handle)? {
        return Err(io::Error::other(
            "writable remount did not restore observation",
        ));
    }
    std::fs::create_dir(&payload)?;
    std::fs::write(payload.join("file"), b"wrong data")?;
    let payload_file_c =
        std::ffi::CString::new(payload.join("file").as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the destination file and valid timespecs.
    if unsafe { libc::utimensat(libc::AT_FDCWD, payload_file_c.as_ptr(), fixed.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let distinct = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 456_000_000,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 456_000_000,
        },
    ];
    let payload_c = std::ffi::CString::new(payload.as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the destination and valid timespecs.
    if unsafe { libc::utimensat(libc::AT_FDCWD, payload_c.as_ptr(), distinct.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let parent = Path::new("/sys/fs/cgroup/backwrap-image-parent");
        let group = tempfile::Builder::new()
            .prefix("copy-stage-")
            .tempdir_in(parent)?;
        // SAFETY: this guest owns the disposable cgroup and all child waits.
        let cgroup = unsafe { Cgroup::open(group.path()) }?;
        for fail in [false, true] {
            let view = std::fs::File::open(&target)?;
            let mut command = Command::new("/backwrap-copy-supervisor");
            command
                .arg("watchdog")
                .arg(group.path())
                .arg("/backwrap-exec-helper")
                .arg("/usr/bin/rsync")
                .args(["12000", "-a", "--"])
                .arg(source.join(if fail { "missing" } else { "file" }))
                .arg(&target)
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            // SAFETY: the guest protects the stage, cgroup and all recovery authority.
            let copy = unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(command, &cgroup) }?;
            // SAFETY: the guest retains both objects and does not change the mount.
            let copy = match unsafe {
                MountedImageCopy::new_checked_loop(
                    copy,
                    &mut stage,
                    &mut mount_handle,
                    &loop_device,
                    &unrelated,
                )
            } {
                Err((copy, _)) => copy,
                Ok(mut owner) => {
                    let _recovery = owner.recover(Duration::from_secs(20));
                    return Err(io::Error::other("unrelated view accepted"));
                }
            };
            // SAFETY: the guest retains both objects and does not change the mount.
            let owner = match unsafe {
                MountedImageCopy::new_checked_loop(
                    copy,
                    &mut stage,
                    &mut mount_handle,
                    &loop_device,
                    &view,
                )
            } {
                Ok(owner) => owner,
                Err((mut copy, error)) => {
                    let _recovery = copy.recover(Duration::from_secs(20));
                    return Err(error);
                }
            };
            // SAFETY: this guest retains and protects the same dedicated cgroup.
            let mut owner = unsafe { owner.with_recovery_cgroup(&cgroup) };
            let evidence = owner.wait(Duration::from_secs(20))?;
            assert_eq!(
                classify_copy_result(&evidence),
                if fail {
                    CopyResult::Failed
                } else {
                    CopyResult::Completed
                }
            );
            let outcome = evidence
                .watchdog_result
                .ok_or_else(|| io::Error::other("missing watchdog outcome"))??;
            if !evidence.recovery.wait?.success()
                || evidence.recovery.cgroup_cleanup.is_err()
                || !outcome.worker_status.success()
                || outcome.payload_status.success() == fail
            {
                return Err(io::Error::other("unexpected supervised copy outcome"));
            }
            if owner.populated()? {
                return Err(io::Error::other("copy cgroup remains populated"));
            }
            let (owner, recovery_cgroup) = owner.into_parts();
            if recovery_cgroup.populated()? {
                return Err(io::Error::other("retained recovery cgroup populated"));
            }
            let (copy, stage, mount) = owner.into_parts();
            if std::fs::read(target.join("file"))? != b"stage copy" || !stage.path().is_file() {
                return Err(io::Error::other("stage or copied file not retained"));
            }
            if !mount.metadata()?.is_dir() {
                return Err(io::Error::other("mount descriptor was not retained"));
            }
            drop(copy);
            drop(view);
            stage.sync_for_reopen()?;
        }
        let never_started = root.join("never-started");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("touch \"$1\"")
            .arg("test")
            .arg(&never_started);
        // SAFETY: this guest owns all paths, handles and wait state.
        let mismatch = unsafe {
            MountedImageCopy::spawn_checked_loop(
                command,
                &cgroup,
                &mut stage,
                &mut mount_handle,
                &loop_device,
                &unrelated,
            )
        };
        assert!(mismatch.is_err());
        assert!(!never_started.exists());
        let view = std::fs::File::open(&target)?;
        // SAFETY: this guest owns all paths, handles and wait state.
        let failed_spawn = unsafe {
            MountedImageCopy::spawn_checked_loop(
                Command::new("/backwrap-missing-copy-supervisor"),
                &cgroup,
                &mut stage,
                &mut mount_handle,
                &loop_device,
                &view,
            )
        };
        assert!(matches!(failed_spawn, Err(ref error) if error.kind() == io::ErrorKind::NotFound));
        assert!(!cgroup.populated()?);
        assert!(stage.path().is_file());
        assert!(mount_handle.metadata()?.is_dir());
        assert_eq!(std::fs::read(target.join("file"))?, b"stage copy");
        // SAFETY: the guest protects the stage, cgroup and all recovery authority.
        let mut owner = unsafe {
            MountedImageCopy::spawn_rsync_checked_loop(
                RsyncCopySpec {
                    supervisor: Path::new("/backwrap-copy-supervisor"),
                    helper: Path::new("/backwrap-exec-helper"),
                    rsync: Path::new("/usr/bin/rsync"),
                    cgroup_path: group.path(),
                    source: &source,
                    destination: &payload,
                    timeout: Duration::from_secs(12),
                },
                &cgroup,
                &mut stage,
                &mut mount_handle,
                &loop_device,
                &view,
            )
        }?;
        let evidence = owner.wait(Duration::from_secs(20))?;
        assert_eq!(classify_copy_result(&evidence), CopyResult::Completed);
        assert!(!owner.populated()?);
        assert_eq!(std::fs::read(payload.join("file"))?, b"stage copy");
        let (owner, _) = owner.into_parts();
        let (copy, _, _) = owner.into_parts();
        drop(copy);
        drop(view);
        let marker = target.join("timeout-marker");
        let mut command = Command::new("/backwrap-copy-supervisor");
        command
            .arg("watchdog")
            .arg(group.path())
            .arg("/backwrap-exec-helper")
            .arg("/bin/sh")
            .args([
                "30000",
                "-c",
                "(printf started > \"$1\"; /bin/busybox sleep 30) & wait",
                "backwrap-test",
            ])
            .arg(&marker)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: this guest owns the stage, cgroup and all child waits.
        let copy = unsafe { TrustedCopyOwner::spawn_with_retained_cgroup(command, &cgroup) }?;
        // SAFETY: all borrowed handles and independent recovery authority remain protected.
        let owner = unsafe { MountedImageCopy::new(copy, &mut stage, &mut mount_handle) };
        // SAFETY: this guest retains and protects the same dedicated cgroup.
        let mut owner = unsafe { owner.with_recovery_cgroup(&cgroup) };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() {
            if Instant::now() >= deadline {
                return Err(io::Error::other("copy descendant did not become ready"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let evidence = owner.wait(Duration::from_millis(100))?;
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        assert_eq!(
            evidence.recovery.wait.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(evidence.recovery.termination_error.is_none());
        assert!(evidence.recovery.reaped_status.is_some());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.watchdog_result.is_none());
        assert!(owner.wait(Duration::from_secs(1)).is_err());
        let recovery = owner.recover(Duration::from_secs(3));
        assert!(recovery.reaped_status.is_some());
        assert!(recovery.cgroup_cleanup.is_ok());
        assert!(!owner.populated()?);
        let (owner, recovery_cgroup) = owner.into_parts();
        assert!(!recovery_cgroup.populated()?);
        let (copy, stage, mount) = owner.into_parts();
        assert_eq!(std::fs::read(&marker)?, b"started");
        assert!(stage.path().is_file());
        assert!(mount.metadata()?.is_dir());
        let events = std::fs::read_to_string(group.path().join("cgroup.events"))?;
        assert!(events.lines().any(|line| line == "populated 0"));
        drop(copy);
        cgroup.terminate_and_wait(Duration::from_secs(3))?;
        Ok(())
    })();
    // On failure the disposable guest exits without asserting that users stopped.
    result?;
    stage.sync_for_reopen()?;
    let image_path = stage.path().to_owned();
    let stage_name = image_path.file_name().unwrap().to_str().unwrap().to_owned();
    drop(stage);
    drop(mount_handle);
    drop(loop_device);
    let unmount = Command::new("/bin/umount").arg(&target).status()?;
    if !unmount.success() {
        return Err(io::Error::other("fixture unmount failed"));
    }
    let status = Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(&image_path)
        .arg(&target)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("read-only image mount failed"));
    }
    let inspection = (|| {
        // SAFETY: this disposable guest protects the stage and its read-only view.
        let reopened = unsafe { backwrap::result_image::reopen_stage(root, &stage_name) }?;
        let candidate = std::fs::File::open(&payload)?;
        let source_root = std::fs::File::open(&source)?;
        let number = std::os::unix::fs::MetadataExt::dev(&candidate.metadata()?);
        let device_path = root.join("readonly-loop-device");
        let device_path_c = std::ffi::CString::new(device_path.as_os_str().as_encoded_bytes())?;
        // SAFETY: this disposable guest owns the scratch device path.
        if unsafe { libc::mknod(device_path_c.as_ptr(), libc::S_IFBLK | 0o600, number) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let device = std::fs::File::open(device_path)?;
        // SAFETY: all guest paths and both stable trees are exclusively protected.
        let inspected = unsafe {
            inspect_open_loop_image_view(
                reopened,
                &device,
                &source_root,
                &candidate,
                backwrap::export_fidelity::Limits::default(),
            )
        }
        .map_err(|error| io::Error::other(format!("image inspection failed: {error:?}")))?;
        std::fs::write(root.join("occupied.ext4"), b"existing result")?;
        // SAFETY: this disposable guest protects both existing paths.
        match unsafe { inspected.publish(root, &stage_name, "occupied.ext4") } {
            Err(PublishError::BeforePublication(error))
                if error.kind() == io::ErrorKind::AlreadyExists => {}
            other => {
                return Err(io::Error::other(format!(
                    "expected publication collision: {other:?}"
                )));
            }
        }
        assert_eq!(
            std::fs::read(root.join("occupied.ext4"))?,
            b"existing result"
        );
        assert!(image_path.is_file());
        // SAFETY: the guest protects the image and no writable aliases remain.
        unsafe { inspected.publish(root, &stage_name, "result.ext4") }
            .map_err(|error| io::Error::other(format!("image publication failed: {error:?}")))?;
        assert!(!image_path.exists());
        assert!(root.join("result.ext4").is_file());
        assert_eq!(std::fs::read(payload.join("file"))?, b"stage copy");
        Ok(())
    })();
    let unmount = Command::new("/bin/umount").arg(&target).status();
    match (inspection, unmount) {
        (Ok(()), Ok(status)) if status.success() => {}
        (inspection, unmount) => {
            return Err(io::Error::other(format!(
                "read-only inspection: {inspection:?}; unmount: {unmount:?}"
            )));
        }
    }
    let status = Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(root.join("result.ext4"))
        .arg(&target)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("published result mount failed"));
    }
    let content = std::fs::read(payload.join("file"));
    let unmount = Command::new("/bin/umount").arg(&target).status();
    let result = match (content, unmount) {
        (Ok(bytes), Ok(status)) if bytes == b"stage copy" && status.success() => Ok(()),
        (content, unmount) => Err(io::Error::other(format!(
            "published image content: {content:?}; unmount: {unmount:?}"
        ))),
    };
    result?;
    drop(unrelated);
    // SAFETY: the retained descriptor deliberately causes a definite unmount error.
    assert!(unsafe { launch.finalize_retained() }.is_err());
    assert_eq!(launch.head()?.unwrap().state, State::Finalizing);
    drop(held_merged_root);
    // SAFETY: the guest has now closed its remaining merged-view descriptor.
    unsafe { launch.retry_retained_after_unmount_error() }.map_err(io::Error::other)?;
    assert_eq!(launch.head()?.unwrap().state, State::Retained);
    drop(launch);
    drop(owner);
    let status = Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(root.join("export-result.ext4"))
        .arg(&target)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("retained export mount failed"));
    }
    let content = std::fs::read(target.join("export-owner-payload/file"));
    let unmount = Command::new("/bin/umount").arg(&target).status();
    match (content, unmount) {
        (Ok(bytes), Ok(status)) if bytes == b"stage copy" && status.success() => {}
        (content, unmount) => {
            return Err(io::Error::other(format!(
                "retained export content: {content:?}; unmount: {unmount:?}"
            )));
        }
    }
    assert!(layer.discard().is_err());
    assert_eq!(std::fs::read(lower.join("file"))?, b"baseline");
    assert!(lower.join("deleted").is_file());
    drop(layer);
    drop(journal);
    if !Command::new("/bin/umount")
        .arg(&btrfs_mount)
        .status()?
        .success()
    {
        return Err(io::Error::other("fixture Btrfs unmount failed"));
    }
    Ok(())
}
#[test]
#[ignore = "requires a disposable Btrfs and ext4 guest with cgroup v2, loop and rsync"]
fn manager_export_is_published_before_retained_finalization() -> io::Result<()> {
    use backwrap::intent_exchange::{IntentRequester, IntentResponder};
    use backwrap::storage_manager::StorageManager;
    use backwrap::transaction_record::{
        Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
    };
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;

    let root = Path::new("/scratch/manager-export");
    std::fs::create_dir(root)?;
    let btrfs_image = root.join("btrfs.img");
    let btrfs_mount = root.join("btrfs");
    let source = btrfs_mount.join("source");
    let merged = btrfs_mount.join("merged");
    let namespace = backwrap::overlay_mount::PrivateMountNamespace::enter()?;
    let backing = std::fs::File::create(&btrfs_image)?;
    backing.set_len(160 * 1024 * 1024)?;
    drop(backing);
    if !Command::new("/usr/sbin/mkfs.btrfs")
        .args(["-q", "-f"])
        .arg(&btrfs_image)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture Btrfs formatting failed"));
    }
    std::fs::create_dir(&btrfs_mount)?;
    if !Command::new("/bin/mount")
        .args(["-t", "btrfs", "-o", "loop"])
        .arg(&btrfs_image)
        .arg(&btrfs_mount)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture Btrfs mount failed"));
    }
    if !Command::new("/usr/bin/btrfs")
        .args(["subvolume", "create"])
        .arg(&source)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager fixture source creation failed"));
    }
    std::fs::write(source.join("file"), b"baseline")?;
    let journal_path = btrfs_mount.join("journal");
    std::fs::create_dir(&journal_path)?;
    std::fs::create_dir(journal_path.join("entries"))?;
    std::fs::create_dir(journal_path.join("staging"))?;
    std::fs::write(journal_path.join("lock"), b"")?;
    let group = tempfile::Builder::new()
        .prefix("manager-export-payload-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    // SAFETY: this disposable guest owns the journal, cgroup and all paths.
    let cgroup = unsafe { Cgroup::open(group.path()) }?;
    let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
    let initial = Record {
        version: 1,
        transaction_id: "manager-export".into(),
        backend: Backend::BtrfsOverlay,
        state: State::Preparing,
    };
    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
    unsafe { journal.publish_cgroup_identity("manager-export", &cgroup) }
        .map_err(io::Error::other)?;
    let mut manager =
        unsafe { StorageManager::from_initialized_journal(journal, "manager-export".into()) }
            .map_err(|error| error.error)?;
    let parent_fd = std::fs::File::open(&btrfs_mount)?;
    let source_fd = std::fs::File::open(&source)?;
    unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
    unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
    std::fs::create_dir(&merged)?;
    let mut workspace = unsafe { manager.mount(&namespace, &merged) }?;
    let (request, response) = UnixStream::pair()?;
    let expected = TransitionIntent {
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
    let sender = std::thread::spawn(move || {
        IntentRequester::new(request).request(&expected, Duration::from_secs(3))
    });
    unsafe {
        workspace.respond_active_once(
            &mut IntentResponder::new(response),
            &cgroup,
            Duration::from_secs(3),
        )
    }?;
    sender
        .join()
        .map_err(|_| io::Error::other("manager requester panicked"))??;
    std::fs::write(merged.join("file"), b"manager result")?;
    let fixed = [
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
        libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_000_000,
        },
    ];
    for path in [&merged, &merged.join("file")] {
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: this disposable guest owns the paths and timespecs.
        if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), fixed.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let wrong = std::fs::File::open(&source)?;
    assert!(unsafe { ManagerExportOwner::create(&mut workspace, wrong, root) }.is_err());
    let export =
        unsafe { ManagerExportOwner::create(&mut workspace, std::fs::File::open(&merged)?, root) }?;
    let mut export = match export.into_published() {
        Ok(_) => return Err(io::Error::other("unpublished manager export was accepted")),
        Err(owner) => *owner,
    };
    let image = export.export();
    unsafe {
        image.format_ext4(
            Path::new("/usr/sbin/mke2fs"),
            64 * 1024 * 1024,
            Duration::from_secs(30),
        )
    }?;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop7")?;
    unsafe { image.attach_loop(device) }.map_err(|(error, _)| error)?;
    let image_mount = root.join("image-mount");
    std::fs::create_dir(&image_mount)?;
    unsafe { image.mount_ext4(Path::new("/dev/loop7"), &image_mount) }?;
    let payload = image_mount.join("payload");
    std::fs::create_dir(&payload)?;
    let copy_group = tempfile::Builder::new()
        .prefix("manager-export-copy-")
        .tempdir_in("/sys/fs/cgroup/backwrap-image-parent")?;
    let copy_cgroup = unsafe { Cgroup::open(copy_group.path()) }?;
    let spec = RsyncCopySpec {
        supervisor: Path::new("/backwrap-copy-supervisor"),
        helper: Path::new("/backwrap-exec-helper"),
        rsync: Path::new("/usr/bin/rsync"),
        cgroup_path: copy_group.path(),
        source: &merged,
        destination: &payload,
        timeout: Duration::from_secs(20),
    };
    unsafe { image.spawn_bound_rsync(spec, &copy_cgroup, std::ffi::OsStr::new("payload")) }?;
    let result = image.wait_copy(Duration::from_secs(25))?;
    assert_eq!(classify_copy_result(&result), CopyResult::Completed);
    assert!(!copy_cgroup.populated()?);
    drop(unsafe { image.take_copy() }?);
    unsafe { image.unmount() }?;
    unsafe { image.detach_loop() }?;
    let stage_path = image.stage_path().to_owned();
    let readonly = root.join("readonly");
    std::fs::create_dir(&readonly)?;
    if !Command::new("/bin/mount")
        .args(["-t", "ext4", "-o", "loop,ro,noload,nodev"])
        .arg(&stage_path)
        .arg(&readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager export inspection mount failed"));
    }
    let image_root = std::fs::File::open(&readonly)?;
    let candidate = std::fs::File::open(readonly.join("payload"))?;
    assert_eq!(
        std::fs::read(readonly.join("payload/file"))?,
        b"manager result"
    );
    let device_number = candidate.metadata()?.dev();
    let device_path = root.join("readonly-loop");
    let device_c = std::ffi::CString::new(device_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: this disposable guest owns the scratch device path.
    if unsafe { libc::mknod(device_c.as_ptr(), libc::S_IFBLK | 0o600, device_number) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_device = std::fs::File::open(&device_path)?;
    unsafe {
        image.inspect_bound_open_loop(
            &read_device,
            &image_root,
            backwrap::export_fidelity::Limits::default(),
        )
    }
    .map_err(|error| io::Error::other(format!("manager export inspection: {error:?}")))?;
    unsafe { image.publish("manager-result.ext4") }.map_err(io::Error::other)?;
    drop(candidate);
    drop(image_root);
    drop(read_device);
    if !Command::new("/bin/umount")
        .arg(&readonly)
        .status()?
        .success()
    {
        return Err(io::Error::other("manager export inspection unmount failed"));
    }
    let published = match export.into_published() {
        Ok(published) => published,
        Err(_) => return Err(io::Error::other("published manager export was rejected")),
    };
    let (workspace, stage, inspected) = published.into_parts();
    drop(stage);
    drop(inspected);
    unsafe { workspace.finalize_retained_once(&cgroup, true) }.map_err(io::Error::other)?;
    assert_eq!(
        manager.head_position()?.unwrap().record.state,
        State::Retained
    );
    assert!(root.join("manager-result.ext4").is_file());
    assert_eq!(std::fs::read(source.join("file"))?, b"baseline");
    eprintln!("MANAGER_EXPORT_PUBLISHED_BEFORE_RETAINED=passed");
    Ok(())
}
