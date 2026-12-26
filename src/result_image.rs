// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Publication of a caller-verified staged image, not image creation or export.
//!
//! The caller owns every path, verification step and recovery decision. This
//! module never removes transaction data and does not authorize rollback.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// A uniquely created, incomplete image that is never deleted automatically.
pub struct StagedImage {
    file: File,
    path: PathBuf,
    format_attempted: bool,
    formatter: Option<FormatterChild>,
}

/// Initial phases of a retained trusted-source image export.
/// These phases do not attest filesystem fidelity or authorize publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportPhase {
    /// An empty, uniquely named stage exists.
    Staged,
    /// Formatting succeeded; copying and verification have not been performed.
    Formatted,
    /// Formatting failed or was interrupted; preserve the stage for diagnosis.
    FormatFailed,
    /// The formatted image is bound to an exclusively protected loop device.
    LoopAttached,
    /// The retained loop device is mounted in a caller-protected namespace.
    Mounted,
    /// A supervised copy has started and its recovery owner is retained.
    CopyStarted,
    /// The detached image was inspected against the retained source.
    Inspected,
    /// The inspected image was published and its directory synced.
    Published,
    /// The result is visible but directory durability was not confirmed.
    PublicationUncertain,
}

/// Retains the source, stage and any loop device through initial export phases.
/// Dropping it does not terminate an unresolved formatter, unmount or delete data;
/// closing a retained loop descriptor requests kernel autoclear.
#[must_use = "retain independent formatter recovery authority"]
pub struct ExportOwner {
    source: File,
    stage: StagedImage,
    phase: ExportPhase,
    loop_device: Option<File>,
    mount_target: Option<PathBuf>,
    copy: Option<crate::supervisor_recovery::TrustedCopyOwner>,
    copy_completed: bool,
    bound_payload: Option<std::ffi::OsString>,
    inspected: Option<InspectedImage>,
    uncertain_result: Option<String>,
}

/// Retained handles returned without cleanup or publication authorization.
pub type ExportOwnerParts = (
    File,
    StagedImage,
    ExportPhase,
    Option<File>,
    Option<PathBuf>,
    Option<crate::supervisor_recovery::TrustedCopyOwner>,
    Option<InspectedImage>,
    Option<String>,
);

/// Keeps a fixture teardown owner borrowed while its protected source is exported.
/// This association is an observation, not proof of process quiescence.
///
/// ```compile_fail
/// # fn example(teardown: &mut backwrap::offline_fixture::FixtureTeardown<'_, '_>, source: std::fs::File, directory: &std::path::Path) {
/// let held = unsafe { backwrap::result_image::FixtureExportOwner::create(teardown, source, directory) }.unwrap();
/// teardown.head();
/// drop(held);
/// # }
/// ```
#[must_use = "retain fixture and independent recovery authority until safe"]
pub struct FixtureExportOwner<'a, 'b, 'c> {
    fixture: &'a mut crate::offline_fixture::FixtureTeardown<'b, 'c>,
    export: ExportOwner,
}

/// A durable export and its retained fixture after releasing the merged-root handle.
/// This association is not a quiescence proof or a production recovery authority.
#[must_use = "retain fixture and independent recovery authority until safe"]
pub struct PublishedFixtureExport<'a, 'b, 'c> {
    fixture: &'a mut crate::offline_fixture::FixtureTeardown<'b, 'c>,
    stage: StagedImage,
    inspected: InspectedImage,
}

impl<'a, 'b, 'c> FixtureExportOwner<'a, 'b, 'c> {
    /// Create an exporter after observing that the source is the fixture root.
    ///
    /// # Safety
    /// Meet all obligations of ExportOwner::create; independently establish
    /// source quiescence, prevent mount changes and retain recovery authority.
    pub unsafe fn create(
        fixture: &'a mut crate::offline_fixture::FixtureTeardown<'b, 'c>,
        source: File,
        directory: &Path,
    ) -> io::Result<Self> {
        if !fixture.matches_merged_root(&source)? {
            return Err(io::Error::other(
                "export source is not the fixture merged root",
            ));
        }
        // SAFETY: the caller accepts the same protected and quiescent source obligations.
        let export = unsafe { ExportOwner::create(source, directory) }?;
        Ok(Self { fixture, export })
    }

    /// Borrow the exporter while retaining the fixture owner.
    pub fn export(&mut self) -> &mut ExportOwner {
        &mut self.export
    }

    /// Observe the fixture journal without implying ownership or quiescence.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.fixture.head()
    }

    /// Release the merged-root handle only after durable image publication.
    /// An error returns the entire owner without releasing any handle.
    pub fn into_published(self) -> Result<PublishedFixtureExport<'a, 'b, 'c>, Box<Self>> {
        if self.export.phase != ExportPhase::Published
            || self.export.loop_device.is_some()
            || self.export.mount_target.is_some()
            || self.export.copy.is_some()
            || self.export.inspected.is_none()
        {
            return Err(Box::new(self));
        }
        let Self { fixture, export } = self;
        let ExportOwner {
            source,
            stage,
            inspected,
            ..
        } = export;
        drop(source);
        Ok(PublishedFixtureExport {
            fixture,
            stage,
            inspected: inspected.expect("published image has inspection evidence"),
        })
    }

    /// Return the fixture and exporter without cleanup or authorization.
    pub fn into_parts(
        self,
    ) -> (
        &'a mut crate::offline_fixture::FixtureTeardown<'b, 'c>,
        ExportOwner,
    ) {
        (self.fixture, self.export)
    }
}

impl<'a, 'b, 'c> PublishedFixtureExport<'a, 'b, 'c> {
    /// Observe the protected fixture journal without authorizing cleanup.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.fixture.head()
    }

    /// Return the retained fixture and publication evidence without cleanup.
    pub fn into_parts(
        self,
    ) -> (
        &'a mut crate::offline_fixture::FixtureTeardown<'b, 'c>,
        StagedImage,
        InspectedImage,
    ) {
        (self.fixture, self.stage, self.inspected)
    }
}

impl ExportOwner {
    /// Create a stage without changing the source or starting a formatter.
    ///
    /// # Safety
    /// The caller must protect the source, stage directory and their paths,
    /// exclude writable aliases and mount changes, ensure they are disjoint,
    /// and independently establish source quiescence. These are not verified.
    pub unsafe fn create(source: File, directory: &Path) -> io::Result<Self> {
        if !source.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "export source must be a directory",
            ));
        }
        // SAFETY: the caller protects the disjoint stage directory.
        let stage = unsafe { create_stage(directory) }?;
        Ok(Self {
            source,
            stage,
            phase: ExportPhase::Staged,
            loop_device: None,
            mount_target: None,
            copy: None,
            copy_completed: false,
            bound_payload: None,
            inspected: None,
            uncertain_result: None,
        })
    }

    /// Last completed phase; failure does not imply formatter quiescence.
    pub fn phase(&self) -> ExportPhase {
        self.phase
    }

    /// Path to preserve for diagnosis; no content verification is implied.
    pub fn stage_path(&self) -> &Path {
        self.stage.path()
    }

    /// Attempt formatting once while retaining both source and stage.
    ///
    /// # Safety
    /// Meet all obligations of `StagedImage::format_ext4` and `Self::create`
    /// until formatting and any necessary recovery have completed.
    pub unsafe fn format_ext4(
        &mut self,
        mke2fs: &Path,
        image_bytes: u64,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.phase != ExportPhase::Staged {
            return Err(io::Error::other("export formatting was already attempted"));
        }
        self.phase = ExportPhase::FormatFailed;
        // SAFETY: the caller retains the documented formatter obligations.
        unsafe { self.stage.format_ext4(mke2fs, image_bytes, timeout) }?;
        self.phase = ExportPhase::Formatted;
        Ok(())
    }

    /// Retry formatter recovery without advancing the export phase.
    pub fn recover_formatter(&mut self, timeout: Duration) -> io::Result<()> {
        self.stage.recover_formatter(timeout)
    }

    /// Bind the formatted stage to a loop device without relinquishing either.
    /// A rejected attachment returns the supplied device to its caller.
    ///
    /// # Safety
    /// The caller must satisfy `StagedLoop::attach` obligations, and preserve
    /// the protected source and stage until independent recovery is complete.
    pub unsafe fn attach_loop(&mut self, device: File) -> Result<(), (io::Error, File)> {
        if self.phase != ExportPhase::Formatted {
            return Err((
                io::Error::other("formatted stage required for loop attachment"),
                device,
            ));
        }
        if let Err(error) = configure_staged_loop(&self.stage, &device) {
            return Err((error, device));
        }
        self.loop_device = Some(device);
        self.phase = ExportPhase::LoopAttached;
        Ok(())
    }

    /// Request detachment after independently establishing all users stopped.
    /// Failure preserves the device and phase for recovery or retry.
    ///
    /// # Safety
    /// Meet all obligations of `StagedLoop::detach`; this is not proof of
    /// quiescence or of completed deferred kernel autoclear.
    pub unsafe fn detach_loop(&mut self) -> io::Result<()> {
        if self.mount_target.is_some() {
            return Err(io::Error::other(
                "unmount the retained image before detaching its loop device",
            ));
        }
        let device = self
            .loop_device
            .as_ref()
            .ok_or_else(|| io::Error::other("no retained loop device to detach"))?;
        detach_staged_loop(device)?;
        self.loop_device = None;
        self.phase = ExportPhase::Formatted;
        Ok(())
    }

    /// Mount the retained loop device without releasing the source or stage.
    ///
    /// # Safety
    /// Meet all obligations of `StagedLoop::mount_ext4`, protect the source,
    /// stage and mount namespace, and retain independent recovery authority.
    pub unsafe fn mount_ext4(&mut self, device_path: &Path, target: &Path) -> io::Result<()> {
        if self.phase != ExportPhase::LoopAttached {
            return Err(io::Error::other(
                "attached loop device required before mounting",
            ));
        }
        let device = self
            .loop_device
            .as_ref()
            .ok_or_else(|| io::Error::other("retained loop device missing"))?;
        mount_staged_loop(device, device_path, target)?;
        self.mount_target = Some(target.to_owned());
        self.phase = ExportPhase::Mounted;
        Ok(())
    }

    /// Request unmount after independently establishing all users stopped.
    /// Failure preserves the mount path, device and stage for recovery.
    ///
    /// # Safety
    /// Meet all obligations of `StagedImageMount::unmount`; success is not
    /// evidence of durable contents or safe publication.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        if self.copy.is_some() {
            return Err(io::Error::other(
                "retain the mount until copy ownership is explicitly released",
            ));
        }
        let target = self
            .mount_target
            .as_ref()
            .ok_or_else(|| io::Error::other("no retained image mount"))?;
        rustix::mount::unmount(target, rustix::mount::UnmountFlags::empty())?;
        self.mount_target = None;
        self.phase = ExportPhase::LoopAttached;
        Ok(())
    }

    /// Start a supervised copy while retaining source, stage and mount state.
    ///
    /// # Safety
    /// Meet MountedStagedCopy::spawn_rsync obligations. The caller must
    /// protect the executable and cgroup paths and preserve independent recovery
    /// authority. The procfs mount and mount namespace must remain trusted and
    /// stable; descriptor pinning does not protect contents or establish
    /// quiescence, mount integrity, or process recovery.
    pub unsafe fn spawn_rsync(
        &mut self,
        spec: RsyncCopySpec<'_>,
        cgroup: &crate::process_lifecycle::Cgroup,
        view: &File,
    ) -> io::Result<()> {
        if self.phase != ExportPhase::Mounted || self.copy.is_some() {
            return Err(io::Error::other(
                "mounted image without an active copy required",
            ));
        }
        self.copy_completed = false;
        self.bound_payload = None;
        let command = spec.pinned_command(self.source.as_raw_fd(), view.as_raw_fd())?;
        let mount = self
            .mount_target
            .as_ref()
            .ok_or_else(|| io::Error::other("retained mount missing"))?;
        let device = self
            .loop_device
            .as_ref()
            .ok_or_else(|| io::Error::other("retained loop device missing"))?;
        validate_copy_view(&self.stage, device, mount, view)?;
        validate_copy_paths(&self.source, view, spec.source, spec.destination)?;
        if !cgroup.matches_path(spec.cgroup_path)? {
            return Err(io::Error::other(
                "copy cgroup path does not match retained cgroup",
            ));
        }
        for descriptor in [&self.source, view] {
            let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & libc::O_PATH != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "copy directories require readable descriptors",
                ));
            }
        }
        // SAFETY: the caller accepts the trusted watchdog and recovery contract.
        self.copy = Some(unsafe {
            crate::supervisor_recovery::TrustedCopyOwner::spawn_with_copy_directories(
                command,
                cgroup,
                [&self.source, view],
            )
        }?);
        self.phase = ExportPhase::CopyStarted;
        Ok(())
    }

    /// Start a copy to one named directory beneath the retained image mount.
    /// This binds later inspection to that name, not to an arbitrary sibling.
    ///
    /// # Safety
    /// Meet `spawn_rsync` obligations and protect the root and payload from
    /// renames, replacement, mount changes and writable aliases until inspection.
    /// The caller must arrange an independently verified read-only root on
    /// remount. This is not a quiescence or complete-fidelity guarantee.
    pub unsafe fn spawn_bound_rsync(
        &mut self,
        spec: RsyncCopySpec<'_>,
        cgroup: &crate::process_lifecycle::Cgroup,
        payload: &std::ffi::OsStr,
    ) -> io::Result<()> {
        if self.phase != ExportPhase::Mounted || self.copy.is_some() {
            return Err(io::Error::other(
                "mounted image without an active copy required",
            ));
        }
        self.copy_completed = false;
        self.bound_payload = None;
        let mount = self
            .mount_target
            .as_ref()
            .ok_or_else(|| io::Error::other("retained mount missing"))?;
        let root = File::open(mount)?;
        let view = open_named_payload(&root, payload)?;
        // SAFETY: the caller accepts the same protected-copy obligations.
        unsafe { self.spawn_rsync(spec, cgroup, &view) }?;
        self.bound_payload = Some(payload.to_os_string());
        Ok(())
    }

    /// Observe one copy result without releasing the owner or storage.
    pub fn wait_copy(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogResultEvidence> {
        let evidence = self
            .copy
            .as_mut()
            .ok_or_else(|| io::Error::other("no retained copy"))?
            .wait(timeout)?;
        self.copy_completed = matches!(classify_copy_result(&evidence), CopyResult::Completed);
        Ok(evidence)
    }

    /// Retry process recovery without releasing the copy or storage.
    pub fn recover_copy(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogRecoveryEvidence> {
        Ok(self
            .copy
            .as_mut()
            .ok_or_else(|| io::Error::other("no retained copy"))?
            .recover(timeout))
    }

    /// Return the copy owner without authorizing cleanup or publication.
    ///
    /// # Safety
    /// The caller must retain the returned recovery authority, protect the
    /// mount and stage, and independently establish quiescence before unmount.
    pub unsafe fn take_copy(&mut self) -> io::Result<crate::supervisor_recovery::TrustedCopyOwner> {
        let copy = self
            .copy
            .take()
            .ok_or_else(|| io::Error::other("no retained copy"))?;
        self.phase = ExportPhase::Mounted;
        Ok(copy)
    }

    /// Sync and inspect the detached image against the retained source.
    /// Failures preserve the owner and stage; no publication is implied.
    ///
    /// # Safety
    /// Meet `reopen_stage` and `inspect_open_loop_image_view` requirements;
    /// independently establish a faithful copy and quiescence, and protect
    /// all paths and aliases. Copy success is not proof of those conditions.
    pub unsafe fn inspect_open_loop(
        &mut self,
        device: &File,
        candidate: &File,
        limits: crate::export_fidelity::Limits,
    ) -> Result<(), InspectionFailure> {
        if self.bound_payload.is_some() {
            return Err(InspectionFailure::Owner(io::Error::other(
                "bound payload requires bound inspection",
            )));
        }
        // SAFETY: the caller accepts the same protected-view obligations.
        unsafe { self.inspect_open_loop_inner(device, candidate, limits) }
    }

    unsafe fn inspect_open_loop_inner(
        &mut self,
        device: &File,
        candidate: &File,
        limits: crate::export_fidelity::Limits,
    ) -> Result<(), InspectionFailure> {
        if self.phase != ExportPhase::Formatted || self.copy.is_some() || !self.copy_completed {
            return Err(InspectionFailure::Owner(io::Error::other(
                "detached image and successful supervised copy required for inspection",
            )));
        }
        self.stage
            .sync_for_reopen()
            .map_err(InspectionFailure::Owner)?;
        let directory =
            self.stage.path.parent().ok_or_else(|| {
                InspectionFailure::Owner(io::Error::other("stage directory missing"))
            })?;
        let name = self
            .stage
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| InspectionFailure::Owner(io::Error::other("invalid stage name")))?;
        // SAFETY: the caller protects the stage and its directory.
        let image = unsafe { reopen_stage(directory, name) }.map_err(InspectionFailure::Owner)?;
        let expected = self
            .stage
            .file
            .metadata()
            .map_err(InspectionFailure::Owner)?;
        let actual = image.file.metadata().map_err(InspectionFailure::Owner)?;
        if (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
            return Err(InspectionFailure::Io {
                image,
                error: io::Error::other("reopened stage identity changed"),
            });
        }
        // SAFETY: the caller accepts the protected view and tree obligations.
        let inspected = unsafe {
            inspect_open_loop_image_view(image, device, &self.source, candidate, limits)
        }?;
        self.inspected = Some(inspected);
        self.phase = ExportPhase::Inspected;
        Ok(())
    }

    /// Inspect the same named payload beneath a separately verified read-only root.
    ///
    /// # Safety
    /// Meet `inspect_open_loop` obligations. The caller must authenticate that
    /// `image_root` is the filesystem root of this image, not a bind subtree,
    /// and keep it and all aliases protected throughout the operation.
    pub unsafe fn inspect_bound_open_loop(
        &mut self,
        device: &File,
        image_root: &File,
        limits: crate::export_fidelity::Limits,
    ) -> Result<(), InspectionFailure> {
        let payload = self
            .bound_payload
            .as_ref()
            .ok_or_else(|| InspectionFailure::Owner(io::Error::other("no bound payload copy")))?;
        let candidate =
            open_named_payload(image_root, payload).map_err(InspectionFailure::Owner)?;
        // SAFETY: the caller accepts the protected root, device and tree contract.
        unsafe { self.inspect_open_loop_inner(device, &candidate, limits) }
    }

    /// Publish the inspected image without replacing an existing result.
    ///
    /// # Safety
    /// Meet `InspectedImage::publish` obligations and keep the source and image
    /// stable. An uncertain publication must be inspected, never blindly retried.
    pub unsafe fn publish(&mut self, result_name: &str) -> Result<(), PublishError> {
        // SAFETY: the caller accepts the same publication obligations.
        unsafe { self.publish_with(result_name, &mut |_| Ok(())) }
    }

    unsafe fn publish_with(
        &mut self,
        result_name: &str,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.phase != ExportPhase::Inspected {
            return Err(io::Error::other("an inspected unpublished image is required").into());
        }
        let directory = self
            .stage
            .path
            .parent()
            .ok_or_else(|| io::Error::other("stage directory missing"))?;
        let name = self
            .stage
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("invalid stage name"))?;
        let inspected = self
            .inspected
            .as_ref()
            .ok_or_else(|| io::Error::other("inspection handle missing"))?;
        match publish_with_identity(
            directory,
            name,
            result_name,
            Some(&inspected.image.file),
            inject,
        ) {
            Ok(()) => {
                self.phase = ExportPhase::Published;
                Ok(())
            }
            Err(error @ PublishError::PublishedButNotDurable(_)) => {
                self.uncertain_result = Some(result_name.to_owned());
                self.phase = ExportPhase::PublicationUncertain;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Resolve a live-owner directory-sync failure without repeating the rename.
    /// Failure preserves the uncertain state and all retained handles.
    ///
    /// # Safety
    /// The caller must continue to protect the publication directory, its
    /// ancestors, both names and the image from mutation or writable aliases.
    /// The retained inspection and stage must still belong to this transaction.
    /// This does not recover after process death or authorize rollback.
    pub unsafe fn recover_publication(&mut self) -> io::Result<()> {
        // SAFETY: the caller accepts the same protected publication obligations.
        unsafe { self.recover_publication_with(&mut |_| Ok(())) }
    }

    unsafe fn recover_publication_with(
        &mut self,
        inject: &mut impl FnMut(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.phase != ExportPhase::PublicationUncertain {
            return Err(io::Error::other("publication is not awaiting recovery"));
        }
        let result_name = self
            .uncertain_result
            .as_deref()
            .ok_or_else(|| io::Error::other("uncertain result name is unavailable"))?;
        let directory = self
            .stage
            .path
            .parent()
            .ok_or_else(|| io::Error::other("stage directory missing"))?;
        let staged_name = self
            .stage
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("invalid stage name"))?;
        let inspected = self
            .inspected
            .as_ref()
            .ok_or_else(|| io::Error::other("inspection handle missing"))?;
        recover_published_directory(
            directory,
            staged_name,
            result_name,
            &inspected.image.file,
            inject,
        )?;
        self.uncertain_result = None;
        self.phase = ExportPhase::Published;
        Ok(())
    }

    /// Return retained handles without cleanup or authorization.
    pub fn into_parts(self) -> ExportOwnerParts {
        (
            self.source,
            self.stage,
            self.phase,
            self.loop_device,
            self.mount_target,
            self.copy,
            self.inspected,
            self.uncertain_result,
        )
    }
}

fn open_named_payload(root: &File, payload: &std::ffi::OsStr) -> io::Result<File> {
    let path = Path::new(payload);
    if !matches!(
        path.components().collect::<Vec<_>>().as_slice(),
        [std::path::Component::Normal(_)]
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload must be one directory name",
        ));
    }
    crate::export_fidelity::open_directory_beneath(root, path)
}

fn validate_copy_paths(
    source: &File,
    destination: &File,
    source_path: &Path,
    destination_path: &Path,
) -> io::Result<()> {
    for (expected, path, label) in [
        (source, source_path, "source"),
        (destination, destination_path, "destination"),
    ] {
        let opened = rustix::fs::open(
            path,
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        if !crate::overlay_mount::same_live_directory(expected, &opened)? {
            return Err(io::Error::other(format!(
                "copy {label} path does not match retained directory"
            )));
        }
    }
    Ok(())
}

/// Retains a stage, a caller-provided mount handle, and copy recovery together.
/// This wrapper does not authenticate their association or enforce quiescence.
/// Dropping or splitting it does not stop users or unmount the filesystem.
///
/// ```compile_fail
/// # fn example(copy: backwrap::supervisor_recovery::TrustedCopyOwner, stage: &mut backwrap::result_image::StagedImage, mount: &mut ()) {
/// let held = unsafe { backwrap::result_image::MountedImageCopy::new(copy, stage, mount) };
/// stage.file_mut();
/// drop(held);
/// # }
/// ```
#[must_use = "retain the stage, mount and copy recovery until independently safe"]
pub struct MountedImageCopy<'a, M> {
    copy: crate::supervisor_recovery::TrustedCopyOwner,
    stage: &'a mut StagedImage,
    mount: &'a mut M,
}

/// Trusted, caller-protected paths for a single supervised rsync copy.
pub struct RsyncCopySpec<'a> {
    pub supervisor: &'a Path,
    pub helper: &'a Path,
    pub rsync: &'a Path,
    pub cgroup_path: &'a Path,
    pub source: &'a Path,
    pub destination: &'a Path,
    pub timeout: Duration,
}

impl RsyncCopySpec<'_> {
    fn pinned_command(&self, source_fd: i32, destination_fd: i32) -> io::Result<Command> {
        if source_fd < 3 || destination_fd < 3 || source_fd == destination_fd {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "copy directory descriptors must be distinct and nonstandard",
            ));
        }
        if !self.source.is_absolute() || !self.destination.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute source and destination paths are required",
            ));
        }
        if rustix::fs::statfs("/proc/self/fd")?.f_type as u64 != libc::PROC_SUPER_MAGIC as u64 {
            return Err(io::Error::other(
                "copy requires a trusted procfs descriptor view",
            ));
        }
        self.command_with_directories(Some((source_fd, destination_fd)))
    }
    fn command(&self) -> io::Result<Command> {
        self.command_with_directories(None)
    }

    fn command_with_directories(&self, directories: Option<(i32, i32)>) -> io::Result<Command> {
        if [
            self.supervisor,
            self.helper,
            self.rsync,
            self.cgroup_path,
            self.source,
            self.destination,
        ]
        .iter()
        .any(|path| !path.is_absolute())
            || self.timeout.is_zero()
            || self.timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute paths and a positive millisecond timeout are required",
            ));
        }
        let milliseconds = self.timeout.as_millis();
        if milliseconds == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "copy timeout must be at least one millisecond",
            ));
        }
        let mut source_arg = self.source.as_os_str().to_os_string();
        source_arg.push("/.");
        let mut command = Command::new(self.supervisor);
        if let Some((source, destination)) = directories {
            command.args([
                "--copy-directory-fds",
                &source.to_string(),
                &destination.to_string(),
            ]);
        }
        command
            .arg("watchdog")
            .arg(self.cgroup_path)
            .arg(self.helper)
            .arg(self.rsync)
            .arg(milliseconds.to_string())
            .args(["-aHAXSI", "--numeric-ids", "--modify-window=-1", "--"]);
        if directories.is_none() {
            command.arg(source_arg).arg(self.destination);
        }
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }
}

impl<'a, M> MountedImageCopy<'a, M> {
    /// Start a trusted rsync copy through the dedicated watchdog after a
    /// point-in-time stage/view check. This does not verify copied fidelity.
    ///
    /// # Safety
    /// The caller must meet `spawn_checked_loop` requirements, protect the
    /// absolute executable and directory paths, and ensure the supplied cgroup
    /// path names the same protected cgroup handle throughout execution. Source
    /// and destination must be disjoint, stable and free of nested mounts or
    /// concurrent writers. The destination must be the intended image payload.
    pub unsafe fn spawn_rsync_checked_loop(
        spec: RsyncCopySpec<'_>,
        cgroup: &'a crate::process_lifecycle::Cgroup,
        stage: &'a mut StagedImage,
        mount: &'a mut M,
        loop_device: &File,
        view: &File,
    ) -> io::Result<MountedImageCopyRecovery<'a, M>> {
        let command = spec.command()?;
        // SAFETY: the caller accepts the same association and recovery contract.
        unsafe { Self::spawn_checked_loop(command, cgroup, stage, mount, loop_device, view) }
    }

    /// Validate the stage/view association before starting a trusted copy.
    /// On a spawn error the caller retains all borrowed storage and cgroup
    /// handles. This only observes the loop association at one instant.
    ///
    /// # Safety
    /// The caller must meet the requirements of `new_checked_loop` and
    /// `TrustedCopyOwner::spawn_with_retained_cgroup`, protect the command and
    /// paths, and ensure the command uses the selected view and cgroup. The
    /// caller must independently retain recovery authority and establish
    /// quiescence before storage cleanup or publication.
    pub unsafe fn spawn_checked_loop(
        command: Command,
        cgroup: &'a crate::process_lifecycle::Cgroup,
        stage: &'a mut StagedImage,
        mount: &'a mut M,
        loop_device: &File,
        view: &File,
    ) -> io::Result<MountedImageCopyRecovery<'a, M>> {
        if !stage.matches_writable_loop_view(loop_device, view)? {
            return Err(io::Error::other(
                "staged image and writable loop view do not match",
            ));
        }
        // SAFETY: the caller accepts the trusted watchdog and recovery contract.
        let copy = unsafe {
            crate::supervisor_recovery::TrustedCopyOwner::spawn_with_retained_cgroup(
                command, cgroup,
            )
        }?;
        // SAFETY: the caller maintains the documented association and protection.
        Ok(unsafe { Self::new(copy, stage, mount).with_recovery_cgroup(cgroup) })
    }

    /// Also borrow the caller's independent cgroup recovery authority while
    /// retaining this copy and its storage handles.
    ///
    /// # Safety
    /// The caller must protect the cgroup from migration and replacement and
    /// ensure it is the one used by this copy. Neither the borrow nor a cgroup
    /// observation proves mount quiescence or authorizes cleanup.
    pub unsafe fn with_recovery_cgroup(
        self,
        cgroup: &'a crate::process_lifecycle::Cgroup,
    ) -> MountedImageCopyRecovery<'a, M> {
        MountedImageCopyRecovery {
            inner: self,
            cgroup,
        }
    }
    /// Couple the handles after a point-in-time writable loop/view observation.
    ///
    /// # Safety
    /// The caller must meet the obligations of `new`, retain and protect the
    /// loop and namespace, and independently establish that the view is the
    /// intended image root. This check is not atomic and does not prove that the
    /// copy uses the view or that no other users or writable aliases exist.
    pub unsafe fn new_checked_loop(
        copy: crate::supervisor_recovery::TrustedCopyOwner,
        stage: &'a mut StagedImage,
        mount: &'a mut M,
        loop_device: &File,
        view: &File,
    ) -> Result<Self, (crate::supervisor_recovery::TrustedCopyOwner, io::Error)> {
        match stage.matches_writable_loop_view(loop_device, view) {
            Ok(true) => {
                // SAFETY: the caller accepts all obligations of the underlying constructor.
                Ok(unsafe { Self::new(copy, stage, mount) })
            }
            Ok(false) => Err((
                copy,
                io::Error::other("staged image and writable loop view do not match"),
            )),
            Err(error) => Err((copy, error)),
        }
    }

    /// Couple handles that the caller has independently associated and protected.
    ///
    /// # Safety
    /// The caller must protect the stage, mount, paths and cgroup; verify their
    /// correspondence; prevent process migration; retain independent recovery
    /// authority; and establish quiescence before unmount, sync or publication.
    pub unsafe fn new(
        copy: crate::supervisor_recovery::TrustedCopyOwner,
        stage: &'a mut StagedImage,
        mount: &'a mut M,
    ) -> Self {
        Self { copy, stage, mount }
    }

    /// Observe one result without releasing the borrowed handles.
    pub fn wait(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogResultEvidence> {
        self.copy.wait(timeout)
    }

    /// Retry process recovery without authorizing storage cleanup.
    pub fn recover(
        &mut self,
        timeout: Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.copy.recover(timeout)
    }

    /// Return all handles without authorizing cleanup or publication.
    pub fn into_parts(
        self,
    ) -> (
        crate::supervisor_recovery::TrustedCopyOwner,
        &'a mut StagedImage,
        &'a mut M,
    ) {
        (self.copy, self.stage, self.mount)
    }
}

/// Retains a separate cgroup recovery handle with the mounted copy handles.
/// Dropping or splitting this value does not terminate processes or unmount.
#[must_use = "retain recovery and storage until independently safe"]
pub struct MountedImageCopyRecovery<'a, M> {
    inner: MountedImageCopy<'a, M>,
    cgroup: &'a crate::process_lifecycle::Cgroup,
}

/// Diagnostic classification of one supervised copy result.
/// A completed copy is not proof of filesystem fidelity or quiescence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyResult {
    Completed,
    Failed,
    Unknown,
}

/// Classify all available observations without consuming the recovery evidence.
/// Callers must still retain recovery authority and independently establish
/// quiescence before unmount, inspection or publication.
pub fn classify_copy_result(
    evidence: &crate::supervisor_recovery::WatchdogResultEvidence,
) -> CopyResult {
    let recovery = &evidence.recovery;
    if !matches!((&recovery.wait, &recovery.reaped_status),
        (Ok(status), Some(reaped)) if status.success() && status == reaped)
        || recovery.termination_error.is_some()
        || recovery.cgroup_cleanup.is_err()
    {
        return CopyResult::Unknown;
    }
    match &evidence.watchdog_result {
        Some(Ok(outcome)) if outcome.success() => CopyResult::Completed,
        Some(Ok(_)) => CopyResult::Failed,
        Some(Err(_)) | None => CopyResult::Unknown,
    }
}

impl<'a, M> MountedImageCopyRecovery<'a, M> {
    /// Observe the copy outcome without releasing any borrowed handle.
    pub fn wait(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogResultEvidence> {
        self.inner.wait(timeout)
    }

    /// Retry process recovery without authorizing storage cleanup.
    pub fn recover(
        &mut self,
        timeout: Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.inner.recover(timeout)
    }

    /// Observe cgroup population at one instant; this is not quiescence proof.
    pub fn populated(&self) -> io::Result<bool> {
        self.cgroup.populated()
    }

    /// Return all handles without authorizing cleanup or publication.
    pub fn into_parts(
        self,
    ) -> (
        MountedImageCopy<'a, M>,
        &'a crate::process_lifecycle::Cgroup,
    ) {
        (self.inner, self.cgroup)
    }
}

enum FormatterChild {
    Identified(crate::pidfd_lifecycle::OwnedChild),
    Unidentified(std::process::Child),
}

impl StagedImage {
    /// Observe whether a writable loop device and directory view refer to this
    /// stage at this instant. This does not identify a filesystem root or prove
    /// immutability, exclusive ownership, or absence of other writable aliases.
    pub fn matches_writable_loop_view(&self, device: &File, view: &File) -> io::Result<bool> {
        use std::os::unix::fs::FileTypeExt;
        let device_metadata = device.metadata()?;
        if !device_metadata.file_type().is_block_device() || !view.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a block device and directory view",
            ));
        }
        let mut info = LoopInfo64::default();
        // SAFETY: LOOP_GET_STATUS64 writes exactly one Linux loop_info64.
        if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c05, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: the view descriptor and output structure remain valid.
        if unsafe { libc::fstatvfs(view.as_raw_fd(), &mut flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let image = self.file.metadata()?;
        Ok(info.device == image.dev()
            && info.inode == image.ino()
            && info.offset == 0
            && info.size_limit == 0
            && info.flags & 1 == 0
            && flags.f_flag & libc::ST_RDONLY == 0
            && view.metadata()?.dev() == device_metadata.rdev())
    }

    /// Path of the incomplete image; preserve it on failure for inspection.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The open file used to populate the image; no verification is implied.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Sync this incomplete file before closing for independent verification.
    /// On error the caller retains this handle and path for inspection.
    pub fn sync_for_reopen(&self) -> io::Result<()> {
        if self.formatter.is_some() {
            return Err(io::Error::other(
                "formatter recovery is unresolved; retain the stage and recover the child",
            ));
        }
        self.sync_with(|file| file.sync_all())
    }

    /// Populate the staged file with an empty ext4 filesystem.
    ///
    /// This does not copy a source tree, verify the resulting filesystem or
    /// authorize publication. A failed or timed-out image remains staged.
    /// The deadline is best effort; a task stuck in an uninterruptible kernel
    /// operation can delay termination and reaping.
    /// Keep this value alive after an error until `recover_formatter` succeeds;
    /// dropping it does not terminate an unresolved formatter.
    ///
    /// # Safety
    /// The caller must exclusively protect the staging directory and file,
    /// supply a trusted absolute mke2fs executable that does not daemonize,
    /// and keep the stage disjoint from all transaction and source data. The
    /// caller must prevent SIGCHLD auto-reaping and exclude all competing
    /// waiters and signal handlers before spawn through final child reaping.
    pub unsafe fn format_ext4(
        &mut self,
        mke2fs: &Path,
        image_bytes: u64,
        timeout: Duration,
    ) -> io::Result<()> {
        if !mke2fs.is_absolute()
            || !(16 * 1024 * 1024..=1024 * 1024 * 1024 * 1024).contains(&image_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute mke2fs path and image size between 16 MiB and 1 TiB required",
            ));
        }
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "format timeout must be nonzero",
            ));
        }
        crate::offline_fixture::ensure_exclusive_reaping_disposition()?;
        if self.format_attempted || self.file.metadata()?.len() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "stage is not empty or formatting was already attempted; preserve it and create a new stage",
            ));
        }
        self.format_attempted = true;
        self.file.set_len(image_bytes)?;
        let mut command = Command::new(mke2fs);
        command
            .args(["-q", "-t", "ext4", "-F"])
            .arg(&self.path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the caller maintains exclusive child wait ownership.
        unsafe { run_format(&mut self.formatter, &mut command, timeout) }
    }

    /// Attempt termination and reaping of a formatter retained after failure.
    /// An error retains ownership for another recovery attempt. The caller must
    /// keep the same exclusive wait and signal-disposition guarantees.
    pub fn recover_formatter(&mut self, timeout: Duration) -> io::Result<()> {
        recover_formatter(&mut self.formatter, timeout)
    }

    fn sync_with(&self, sync: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
        sync(&self.file)
    }
}

unsafe fn run_format(
    slot: &mut Option<FormatterChild>,
    command: &mut Command,
    timeout: Duration,
) -> io::Result<()> {
    let child = command.spawn()?;
    // SAFETY: caller excludes auto-reaping and competing waiters from spawn.
    let mut child = match unsafe { crate::pidfd_lifecycle::OwnedChild::acquire(child) } {
        Ok(child) => child,
        Err(failure) => {
            *slot = Some(FormatterChild::Unidentified(failure.child));
            let recovery = recover_formatter(slot, timeout);
            return Err(io::Error::other(format!(
                "mke2fs identity acquisition failed: {}; recovery: {recovery:?}",
                failure.error
            )));
        }
    };
    match child.wait(timeout) {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(io::Error::other(format!("mke2fs failed: {status}"))),
        Err(error) => {
            *slot = Some(FormatterChild::Identified(child));
            match recover_formatter(slot, timeout) {
                Ok(()) => Err(error),
                Err(recovery) => Err(io::Error::other(format!(
                    "mke2fs wait failed: {error}; recovery failed: {recovery}; retain stage and child for recovery"
                ))),
            }
        }
    }
}

fn recover_formatter(slot: &mut Option<FormatterChild>, timeout: Duration) -> io::Result<()> {
    recover_formatter_with(slot, |child| match child {
        FormatterChild::Identified(child) => (child.kill(), child.wait(timeout).map(|_| ())),
        FormatterChild::Unidentified(child) => (child.kill(), child.wait().map(|_| ())),
    })
}

fn recover_formatter_with(
    slot: &mut Option<FormatterChild>,
    attempt: impl FnOnce(&mut FormatterChild) -> (io::Result<()>, io::Result<()>),
) -> io::Result<()> {
    let Some(child) = slot.as_mut() else {
        return Ok(());
    };
    let (kill, wait) = attempt(child);
    if wait.is_ok() {
        *slot = None;
        return Ok(());
    }
    Err(io::Error::other(format!(
        "formatter termination: {kill:?}; reap: {wait:?}"
    )))
}

/// A reopened read-only handle; its contents have not yet been verified.
#[derive(Debug)]
pub struct ReopenedImage {
    file: File,
}

impl ReopenedImage {
    /// Access the read-only file for a separate verification step.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Observe whether an open loop block device references this exact file.
    /// This does not establish that any mount uses the loop device or that
    /// writable aliases cannot mutate its backing file.
    pub fn matches_read_only_loop(&self, device: &File) -> io::Result<bool> {
        use std::os::unix::fs::FileTypeExt;
        if !device.metadata()?.file_type().is_block_device() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "loop device must be a block device",
            ));
        }
        let mut info = LoopInfo64::default();
        // SAFETY: LOOP_GET_STATUS64 writes exactly one Linux loop_info64.
        if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c05, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let image = self.file.metadata()?;
        Ok(info.device == image.dev()
            && info.inode == image.ino()
            && info.offset == 0
            && info.size_limit == 0
            && info.flags & 1 != 0)
    }

    /// Observe that a directory is on the supplied read-only loop device.
    ///
    /// This is a point-in-time device identity check, not an immutable mount
    /// binding: a caller must protect the mount, loop configuration and image
    /// from replacement and writable aliases for the entire inspection. Any
    /// directory on the same filesystem, including a bind-mounted subtree,
    /// can match; this does not identify a particular root or payload path.
    pub fn matches_read_only_loop_view(&self, device: &File, view: &File) -> io::Result<bool> {
        use std::os::unix::fs::FileTypeExt;
        let metadata = device.metadata()?;
        if !metadata.file_type().is_block_device() || !view.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a block device and directory view",
            ));
        }
        let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: fd and output structure remain valid during this call.
        if unsafe { libc::fstatvfs(view.as_raw_fd(), &mut flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(view.metadata()?.dev() == metadata.rdev()
            && flags.f_flag & libc::ST_RDONLY != 0
            && self.matches_read_only_loop(device)?)
    }
}

// Linux uapi linux/loop.h loop_info64; no key material is interpreted.
#[repr(C)]
struct LoopInfo64 {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}

impl Default for LoopInfo64 {
    fn default() -> Self {
        // SAFETY: every field is an integer or integer array.
        unsafe { std::mem::zeroed() }
    }
}

// Linux uapi linux/loop.h loop_config; all reserved fields must be zero.
#[repr(C)]
#[derive(Default)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

/// A loop device configured against a borrowed staged image. Dropping this
/// handle requests kernel autoclear but does not unmount or prove detachment.
#[must_use = "explicitly detach after all mounts and users have stopped"]
pub struct StagedLoop<'a> {
    device: File,
    stage: &'a mut StagedImage,
    active: bool,
}

impl<'a> StagedLoop<'a> {
    /// Atomically bind an unused loop device to the stage using autoclear.
    /// This does not mount, validate filesystem contents, or prove quiescence.
    ///
    /// # Safety
    /// The caller must exclusively protect the loop device, stage, their
    /// paths and aliases; ensure the device is not shared or reconfigured;
    /// and retain independent recovery authority until every user has stopped.
    pub unsafe fn attach(stage: &'a mut StagedImage, device: File) -> io::Result<Self> {
        configure_staged_loop(stage, &device)?;
        Ok(Self {
            device,
            stage,
            active: true,
        })
    }

    /// Borrow the active device and its backing stage without releasing either.
    pub fn parts(&mut self) -> (&File, &mut StagedImage) {
        (&self.device, self.stage)
    }

    /// Mount this configured ext4 image on an empty directory in a private
    /// mount namespace. Dropping the returned value does not unmount.
    ///
    /// # Safety
    /// Protect both paths and their ancestors against replacement, ensure the
    /// device path names this retained device, and use a private namespace.
    /// Retain recovery authority and establish quiescence before cleanup.
    /// This does not validate image contents or prove exclusive ownership.
    pub unsafe fn mount_ext4<'b>(
        &'b mut self,
        device_path: &Path,
        target: &Path,
    ) -> io::Result<StagedImageMount<'b, 'a>> {
        if !self.active {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "active device and absolute mount paths required",
            ));
        }
        mount_staged_loop(&self.device, device_path, target)?;
        Ok(StagedImageMount {
            attached: self,
            target: target.to_owned(),
            active: true,
        })
    }

    /// Request detachment after every mount and user has stopped. An error
    /// retains this handle for inspection or retry. A successful ioctl alone
    /// is not proof that deferred kernel autoclear has completed.
    ///
    /// # Safety
    /// The caller must protect device identity and independently establish
    /// that no mount, open user, or competing reconfiguration remains.
    pub unsafe fn detach(&mut self) -> io::Result<()> {
        if self.active {
            detach_staged_loop(&self.device)?;
            self.active = false;
        }
        Ok(())
    }
}

fn configure_staged_loop(stage: &StagedImage, device: &File) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    if !device.metadata()?.file_type().is_block_device() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "loop device must be a block device",
        ));
    }
    if stage.formatter.is_some() {
        return Err(io::Error::other("formatter recovery is unresolved"));
    }
    let config = LoopConfig {
        fd: stage.file.as_raw_fd() as u32,
        info: LoopInfo64 {
            flags: 4,
            ..LoopInfo64::default()
        },
        ..LoopConfig::default()
    };
    // SAFETY: LOOP_CONFIGURE reads one initialized Linux loop_config.
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c0a, &config) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn detach_staged_loop(device: &File) -> io::Result<()> {
    // SAFETY: callers protect the configured device and exclude its users.
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c01) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mount_staged_loop(device: &File, device_path: &Path, target: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    if !device_path.is_absolute() || !target.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute mount paths required",
        ));
    }
    let metadata = std::fs::metadata(device_path)?;
    if !metadata.file_type().is_block_device() || metadata.rdev() != device.metadata()?.rdev() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device path does not match the retained loop device",
        ));
    }
    if std::fs::read_dir(target)?.next().transpose()?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image mount target must be empty",
        ));
    }
    rustix::mount::mount(
        device_path,
        target,
        "ext4",
        rustix::mount::MountFlags::NODEV
            | rustix::mount::MountFlags::NOSUID
            | rustix::mount::MountFlags::NOEXEC,
        None,
    )?;
    Ok(())
}

/// A caller-protected staged image mount. Drop does not unmount or detach it.
#[must_use = "explicitly unmount after all users have stopped"]
pub struct StagedImageMount<'a, 'b> {
    attached: &'a mut StagedLoop<'b>,
    target: PathBuf,
    active: bool,
}

impl StagedImageMount<'_, '_> {
    /// Borrow the attached device and staged image without releasing ownership.
    pub fn parts(&mut self) -> (&File, &mut StagedImage) {
        self.attached.parts()
    }

    /// Unmount after all users have stopped; failures retain this handle.
    ///
    /// # Safety
    /// Protect mount identity and independently establish quiescence; a
    /// successful unmount does not establish durable image data.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        if self.active {
            rustix::mount::unmount(&self.target, rustix::mount::UnmountFlags::empty())?;
            self.active = false;
        }
        Ok(())
    }
}

/// Keeps a supervised copy and its retained staged mount together. Dropping
/// or splitting this value does not stop processes or authorize cleanup.
#[must_use = "retain copy recovery and storage until independently safe"]
pub struct MountedStagedCopy<'a, 'b, 'c> {
    copy: crate::supervisor_recovery::TrustedCopyOwner,
    mount: &'a mut StagedImageMount<'b, 'c>,
    cgroup: &'a crate::process_lifecycle::Cgroup,
}

impl<'a, 'b, 'c> MountedStagedCopy<'a, 'b, 'c> {
    /// Start rsync only after observing that the retained stage and view match.
    /// On error the caller keeps the mount and cgroup handles.
    ///
    /// # Safety
    /// Protect all paths, handles and aliases, and satisfy the contracts of
    /// `RsyncCopySpec` and `TrustedCopyOwner::spawn_with_retained_cgroup`.
    /// The caller must protect the retained mount target and namespace, ensure
    /// the destination is reached through that same mount and names the view, the
    /// cgroup path names the retained cgroup, source and destination are stable
    /// and disjoint, and independent recovery authority remains available.
    /// This observation does not establish quiescence or exclusive ownership.
    pub unsafe fn spawn_rsync(
        spec: RsyncCopySpec<'_>,
        cgroup: &'a crate::process_lifecycle::Cgroup,
        mount: &'a mut StagedImageMount<'b, 'c>,
        view: &File,
    ) -> io::Result<Self> {
        let command = spec.command()?;
        if !mount.active {
            return Err(io::Error::other("staged image mount is not active"));
        }
        let mount_target = mount.target.clone();
        let (device, stage) = mount.parts();
        validate_copy_view(stage, device, &mount_target, view)?;
        // SAFETY: the caller accepts the retained watchdog recovery contract.
        let copy = unsafe {
            crate::supervisor_recovery::TrustedCopyOwner::spawn_with_retained_cgroup(
                command, cgroup,
            )
        }?;
        Ok(Self {
            copy,
            mount,
            cgroup,
        })
    }

    /// Observe one result without releasing recovery or storage handles.
    pub fn wait(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogResultEvidence> {
        self.copy.wait(timeout)
    }

    /// Retry process recovery without authorizing storage cleanup.
    pub fn recover(
        &mut self,
        timeout: Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.copy.recover(timeout)
    }

    /// Observe cgroup population at one instant, not proof of quiescence.
    pub fn populated(&self) -> io::Result<bool> {
        self.cgroup.populated()
    }

    /// Return handles without authorizing cleanup or publication.
    pub fn into_parts(
        self,
    ) -> (
        crate::supervisor_recovery::TrustedCopyOwner,
        &'a mut StagedImageMount<'b, 'c>,
        &'a crate::process_lifecycle::Cgroup,
    ) {
        (self.copy, self.mount, self.cgroup)
    }
}

fn validate_copy_view(
    stage: &StagedImage,
    device: &File,
    mount: &Path,
    view: &File,
) -> io::Result<()> {
    let mount_root = File::open(mount)?;
    let mount_id = |file: &File| -> io::Result<u64> {
        let stat = rustix::fs::statx(
            file,
            "",
            rustix::fs::AtFlags::EMPTY_PATH,
            rustix::fs::StatxFlags::TYPE | rustix::fs::StatxFlags::MNT_ID,
        )?;
        let required = rustix::fs::StatxFlags::TYPE | rustix::fs::StatxFlags::MNT_ID;
        if stat.stx_mask & required.bits() != required.bits()
            || stat.stx_mode & libc::S_IFMT as u16 != libc::S_IFDIR as u16
        {
            return Err(io::Error::other("directory mount identity is unavailable"));
        }
        Ok(stat.stx_mnt_id)
    };
    if mount_id(&mount_root)? != mount_id(view)? {
        return Err(io::Error::other("view is not on the retained mount"));
    }
    if !stage.matches_writable_loop_view(device, view)? {
        return Err(io::Error::other(
            "staged image and writable loop view do not match",
        ));
    }
    Ok(())
}

/// A copy retaining a mutable borrow of its launch-bound source fixture.
/// Dropping it does not stop processes, unmount storage, or prove quiescence.
#[must_use = "retain independent recovery authority until cleanup is verified"]
pub struct FixtureImageCopy<'a, 'b, 'c, 'd, 'e> {
    copy: MountedStagedCopy<'a, 'b, 'c>,
    fixture: &'a mut crate::offline_fixture::LaunchBoundFixture<'d, 'e>,
}

impl<'a, 'b, 'c, 'd, 'e> FixtureImageCopy<'a, 'b, 'c, 'd, 'e> {
    /// Start a supervised copy after checking the supplied source root.
    ///
    /// # Safety
    /// Meet all obligations of `MountedStagedCopy::spawn_rsync`; protect the
    /// source root and path, and ensure the spec names that exact stable root.
    /// Independently establish process and mount quiescence before copying and
    /// preserve recovery authority. This check is not ownership authentication.
    pub unsafe fn spawn_rsync(
        fixture: &'a mut crate::offline_fixture::LaunchBoundFixture<'d, 'e>,
        source_root: &File,
        spec: RsyncCopySpec<'_>,
        cgroup: &'a crate::process_lifecycle::Cgroup,
        mount: &'a mut StagedImageMount<'b, 'c>,
        view: &File,
    ) -> io::Result<Self> {
        if !fixture.matches_merged_root(source_root)? {
            return Err(io::Error::other("source is not the fixture merged root"));
        }
        // SAFETY: the caller accepts the complete copy and recovery contract.
        let copy = unsafe { MountedStagedCopy::spawn_rsync(spec, cgroup, mount, view) }?;
        Ok(Self { copy, fixture })
    }

    /// Observe the copy result while retaining the source and destination owners.
    pub fn wait(
        &mut self,
        timeout: Duration,
    ) -> io::Result<crate::supervisor_recovery::WatchdogResultEvidence> {
        self.copy.wait(timeout)
    }

    /// Retry process recovery without authorizing storage cleanup.
    pub fn recover(
        &mut self,
        timeout: Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.copy.recover(timeout)
    }

    /// Observe cgroup population at one instant, not proof of quiescence.
    pub fn populated(&self) -> io::Result<bool> {
        self.copy.populated()
    }

    /// Observe the source journal without releasing either owner.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.fixture.head()
    }

    /// Return all owners without cleanup or publication authorization.
    pub fn into_parts(
        self,
    ) -> (
        MountedStagedCopy<'a, 'b, 'c>,
        &'a mut crate::offline_fixture::LaunchBoundFixture<'d, 'e>,
    ) {
        (self.copy, self.fixture)
    }
}

/// A reopened image associated with a matching, caller-supplied tree view.
/// This association is not kernel-verified and is not publication authority.
pub struct InspectedImage {
    image: ReopenedImage,
}

/// A failed inspection retains both the image and actionable failure detail.
#[derive(Debug)]
pub enum InspectionFailure {
    /// Preparation failed while the original owner retains the stage.
    Owner(io::Error),
    /// The comparison could not be completed.
    Io {
        image: ReopenedImage,
        error: io::Error,
    },
    /// The comparison found differences or unsupported observations.
    Findings {
        image: ReopenedImage,
        report: crate::export_fidelity::Report,
    },
}

impl InspectedImage {
    /// Access the same read-only handle used during inspection.
    pub fn file_mut(&mut self) -> &mut File {
        self.image.file_mut()
    }

    /// Exercise journaled publication in tests only. A complete authenticated
    /// completion/recovery lifecycle is not implemented.
    ///
    /// # Safety
    /// Meet all obligations of `publish`, protect the journal and its lock,
    /// fence all writers, and retain independent recovery authority. The
    /// journal binding does not establish image fidelity or quiescence.
    #[cfg(test)]
    unsafe fn publish_with_journal(
        &self,
        journal: &crate::transaction_record::ProtectedJournal,
        directory: &Path,
        staged_name: &str,
        result_name: &str,
    ) -> Result<(), PublishError> {
        unsafe {
            self.publish_with_journal_faults(
                journal,
                directory,
                staged_name,
                result_name,
                &mut |_| Ok(()),
            )
        }
    }

    #[cfg(test)]
    unsafe fn publish_with_journal_faults(
        &self,
        journal: &crate::transaction_record::ProtectedJournal,
        directory: &Path,
        staged_name: &str,
        result_name: &str,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        let destination = open_publication_directory(directory)?;
        if observe_publication_location_at(
            &destination,
            staged_name,
            result_name,
            &self.image.file,
        )? != PublicationLocation::Staged
        {
            return Err(io::Error::other("expected image is not staged").into());
        }
        let destination_identity = destination.metadata()?;
        let image_identity = self.image.file.metadata()?;
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            position: journal
                .head_position()?
                .ok_or_else(|| io::Error::other("journal is empty"))?,
            staged_name: staged_name.to_owned(),
            result_name: result_name.to_owned(),
            destination_device: destination_identity.dev(),
            destination_inode: destination_identity.ino(),
            image_device: image_identity.dev(),
            image_inode: image_identity.ino(),
        };
        unsafe { journal.persist_result_publication_intent(&intent) }.map_err(
            |error| match error {
                crate::transaction_record::PublishError::BeforePublication(error) => {
                    PublishError::BeforePublication(error)
                }
                crate::transaction_record::PublishError::PublishedButNotDurable(error) => {
                    PublishError::IntentUncertain(error)
                }
            },
        )?;
        publish_with_identity(
            directory,
            staged_name,
            result_name,
            Some(&self.image.file),
            inject,
        )
        .map_err(|error| match error {
            PublishError::BeforePublication(error) => PublishError::IntentRetained(error),
            other => other,
        })
    }

    /// Publish only if the staged name still identifies this inspected file.
    ///
    /// # Safety
    /// The caller must uphold `publish_verified` requirements and keep the
    /// inspected image, its view, and all ancestors protected and quiescent
    /// throughout inspection and publication. The inspection does not prove
    /// full fidelity, image-view association, or absence of writable aliases.
    pub unsafe fn publish(
        &self,
        directory: &Path,
        staged_name: &str,
        result_name: &str,
    ) -> Result<(), PublishError> {
        publish_with_identity(
            directory,
            staged_name,
            result_name,
            Some(&self.image.file),
            &mut |_| Ok(()),
        )
    }
}

/// Compare a source tree against an image view and retain the image handle.
///
/// Any comparison finding, including unsupported metadata, rejects the image.
/// Matching covers only the comparator documented features and is not proof
/// of complete filesystem fidelity or a later publication of these bytes.
///
/// # Safety
/// The caller must exclusively protect the source, candidate and staged file
/// against changes, exclude nested mounts and writable aliases, and ensure the
/// candidate is a read-only mount of the filesystem in this exact image. The
/// association is not verified by this function. The caller must also meet
/// every requirement of `export_fidelity::compare` until inspection completes.
pub unsafe fn inspect_image_view(
    image: ReopenedImage,
    source: &Path,
    candidate: &Path,
    limits: crate::export_fidelity::Limits,
) -> Result<InspectedImage, InspectionFailure> {
    let report = match crate::export_fidelity::compare(source, candidate, limits) {
        Ok(report) => report,
        Err(error) => return Err(InspectionFailure::Io { image, error }),
    };
    if !report.is_match() {
        return Err(InspectionFailure::Findings { image, report });
    }
    Ok(InspectedImage { image })
}

/// Compare a caller-protected tree after observing that its open directory is
/// on the same read-only loop device as the image. This is not a root-path or
/// immutability proof, and a same-filesystem bind subtree can pass the check.
///
/// # Safety
/// In addition to `inspect_image_view` requirements, the caller must keep the
/// supplied device and view descriptors, their paths, the mount namespace and
/// loop configuration stable and protected throughout the comparison, and
/// ensure `candidate` denotes the same directory as `view` without races.
pub unsafe fn inspect_loop_image_view(
    image: ReopenedImage,
    device: &File,
    view: &File,
    source: &Path,
    candidate: &Path,
    limits: crate::export_fidelity::Limits,
) -> Result<InspectedImage, InspectionFailure> {
    match image.matches_read_only_loop_view(device, view) {
        Ok(true) => {
            // SAFETY: the caller supplies the protected-tree and view contract.
            unsafe { inspect_image_view(image, source, candidate, limits) }
        }
        Ok(false) => Err(InspectionFailure::Io {
            image,
            error: io::Error::new(
                io::ErrorKind::InvalidData,
                "candidate view does not match the read-only image loop device",
            ),
        }),
        Err(error) => Err(InspectionFailure::Io { image, error }),
    }
}

/// Compare open source and candidate roots after observing the candidate device.
/// This retains the image on failure and does not establish a payload root,
/// immutable storage, or exclusion of nested mounts.
///
/// # Safety
/// The caller must meet `compare_open_roots` requirements, protect the loop and
/// image from reconfiguration or writes, and ensure the selected candidate is
/// the intended tree. All conditions must hold throughout the comparison.
pub unsafe fn inspect_open_loop_image_view(
    image: ReopenedImage,
    device: &File,
    source: &File,
    candidate: &File,
    limits: crate::export_fidelity::Limits,
) -> Result<InspectedImage, InspectionFailure> {
    match image.matches_read_only_loop_view(device, candidate) {
        Ok(true) => {}
        Ok(false) => {
            return Err(InspectionFailure::Io {
                image,
                error: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "candidate view does not match the read-only image loop device",
                ),
            });
        }
        Err(error) => return Err(InspectionFailure::Io { image, error }),
    }
    // SAFETY: the caller maintains trusted procfs and protected stable trees.
    let report =
        match unsafe { crate::export_fidelity::compare_open_roots(source, candidate, limits) } {
            Ok(report) => report,
            Err(error) => return Err(InspectionFailure::Io { image, error }),
        };
    if !report.is_match() {
        return Err(InspectionFailure::Findings { image, report });
    }
    Ok(InspectedImage { image })
}

/// Reopen an existing staging file without following its final symlink.
///
/// # Safety
/// The caller must exclusively protect the absolute directory, its ancestors,
/// and the named file from replacement and mutation, and ensure the file is
/// disjoint from transaction state and has no writable aliases. A successful
/// reopen is not verification of image contents, ownership or quiescence.
pub unsafe fn reopen_stage(directory: &Path, name: &str) -> io::Result<ReopenedImage> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging directory must be absolute",
        ));
    }
    let name = component(name)?;
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    let name = std::ffi::OsStr::from_bytes(name.as_bytes());
    let inspected = File::from(
        rustix::fs::openat(
            &dir,
            name,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let prior = inspected.metadata()?;
    if !prior.is_file() || prior.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staged image must be a regular file with one link",
        ));
    }
    let file = File::from(
        rustix::fs::openat(
            &dir,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.nlink() != 1
        || (prior.dev(), prior.ino()) != (actual.dev(), actual.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged image changed during inspection",
        ));
    }
    Ok(ReopenedImage { file })
}

/// Create a uniquely named private staging file without replacing any entry.
///
/// The returned file is incomplete and is deliberately retained on drop.
/// Its mode is at most 0600; a restrictive umask can make it inaccessible
/// after closing, in which case verification must fail until repaired.
/// A caller must separately finish, close, reopen and verify its contents
/// before considering publication. This does not create an image filesystem.
///
/// # Safety
/// The caller must exclusively protect the absolute directory and its ancestors
/// from replacement and untrusted writes, and ensure the directory is disjoint
/// from transaction state and the source view, including bind mount aliases.
/// It must preserve ambiguous prior publications and manage abandoned staging
/// files without deleting transaction data. These obligations are not checked.
pub unsafe fn create_stage(directory: &Path) -> io::Result<StagedImage> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging directory must be absolute",
        ));
    }
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    for _ in 0..128 {
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let name = format!(".backwrap-image-{suffix}.partial");
        match rustix::fs::openat(
            &dir,
            name.as_str(),
            rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        ) {
            Ok(file) => {
                return Ok(StagedImage {
                    file: File::from(file),
                    path: directory.join(name),
                    format_attempted: false,
                    formatter: None,
                });
            }
            Err(error) if error == rustix::io::Errno::EXIST => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique staging name",
    ))
}

/// A publication error classified by whether the final name became visible.
#[derive(Debug)]
pub enum PublishError {
    /// The final name was not published by this call.
    BeforePublication(io::Error),
    /// Intent may exist but its durability is unresolved; image was not renamed.
    IntentUncertain(io::Error),
    /// Intent is durable, but publication did not complete successfully.
    IntentRetained(io::Error),
    /// The final name exists but the containing directory did not sync.
    PublishedButNotDurable(io::Error),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforePublication(error) => write!(f, "image not published: {error}"),
            Self::IntentUncertain(error) => write!(
                f,
                "publication intent may exist but its durability is unresolved; preserve and inspect: {error}"
            ),
            Self::IntentRetained(error) => write!(
                f,
                "publication intent remains; reconcile before retrying: {error}"
            ),
            Self::PublishedButNotDurable(error) => write!(
                f,
                "image published but directory sync failed; preserve and inspect before retrying: {error}"
            ),
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::BeforePublication(error)
            | Self::IntentUncertain(error)
            | Self::IntentRetained(error)
            | Self::PublishedButNotDurable(error) => error,
        })
    }
}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self::BeforePublication(error)
    }
}

/// Publish one complete staged image without replacing an existing entry.
///
/// Both names must be distinct single components within the same protected,
/// absolute directory. This syncs the staged file before renaming and the
/// directory after renaming. Before publication failures leave the staged name
/// intact. A directory-sync failure leaves the result name, not the staged name.
///
/// # Safety
/// The caller must exclusively protect the directory, its ancestors and both
/// names from replacement or mutation until the operation ends. The staged
/// image must have been independently reopened and verified after construction;
/// it must be quiescent, complete, disjoint from transaction-owned state and
/// free of other writable aliases. The caller must resolve any earlier
/// ambiguous publication before calling. None of these properties is proved
/// here, and a successful sync is not proof of hardware power-loss durability.
pub unsafe fn publish_verified(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
) -> Result<(), PublishError> {
    publish_with(directory, staged_name, result_name, &mut |_| Ok(()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    FileSync,
    Publish,
    DirectorySync,
}

fn component(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image name must be one path component",
        ));
    }
    CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "image name contains NUL"))
}

/// A point-in-time location of an image named in a publication intent.
/// This observation does not authorize publication or transaction cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationLocation {
    /// The expected object is present under the staging name only.
    Staged,
    /// The expected object is present under the result name only.
    Result,
}

/// Protected durable publication metadata; this is not verification evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultPublicationIntent {
    pub version: u32,
    pub publication_id: String,
    pub position: crate::transaction_record::JournalPosition,
    pub staged_name: String,
    pub result_name: String,
    pub destination_device: u64,
    pub destination_inode: u64,
    pub image_device: u64,
    pub image_inode: u64,
}

/// A durable record of an independently authorized, verified result. Its
/// contents alone do not authenticate the result or authorize cleanup.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
pub(crate) struct ResultPublicationReceipt {
    pub version: u32,
    pub intent: ResultPublicationIntent,
}

#[cfg(test)]
impl ResultPublicationReceipt {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid result receipt",
            ));
        }
        self.intent.validate()
    }
}

impl ResultPublicationIntent {
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.position.record.validate()?;
        if self.version != 1
            || self.publication_id.len() != 32
            || !self
                .publication_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b"a"[0]..=b"f"[0]).contains(&byte))
            || self.destination_inode == 0
            || self.image_inode == 0
            || self.staged_name.len() > 255
            || self.result_name.len() > 255
            || self.staged_name == self.result_name
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid result publication intent",
            ));
        }
        component(&self.staged_name)?;
        component(&self.result_name)?;
        Ok(())
    }

    /// Observe the named image beneath the recorded destination identity.
    /// This is evidence for an independently authorized recovery, not proof
    /// that the directory or image is authentic or survived a crash intact.
    ///
    /// # Safety
    /// Authenticate and protect the destination, expected image, journal and
    /// all aliases; fence writers and independently verify image contents.
    /// Device and inode numbers are not authentication and can be reused.
    pub unsafe fn observe_location(
        &self,
        directory: &Path,
        expected_image: &File,
    ) -> io::Result<PublicationLocation> {
        self.validate()?;
        let destination = open_publication_directory(directory)?;
        let identity = destination.metadata()?;
        let image_identity = expected_image.metadata()?;
        if (identity.dev(), identity.ino()) != (self.destination_device, self.destination_inode) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "publication destination identity changed",
            ));
        }
        if (image_identity.dev(), image_identity.ino()) != (self.image_device, self.image_inode) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "publication image identity changed",
            ));
        }
        observe_publication_location_at(
            &destination,
            &self.staged_name,
            &self.result_name,
            expected_image,
        )
    }

    #[cfg(test)]
    pub(crate) fn sync_published_result(
        &self,
        directory: &Path,
        expected_image: &File,
    ) -> io::Result<()> {
        self.validate()?;
        let destination = open_publication_directory(directory)?;
        let identity = destination.metadata()?;
        let image_identity = expected_image.metadata()?;
        if (identity.dev(), identity.ino()) != (self.destination_device, self.destination_inode)
            || (image_identity.dev(), image_identity.ino()) != (self.image_device, self.image_inode)
            || observe_publication_location_at(
                &destination,
                &self.staged_name,
                &self.result_name,
                expected_image,
            )? != PublicationLocation::Result
        {
            return Err(io::Error::other("published result identity changed"));
        }
        expected_image.sync_all()?;
        destination.sync_all()?;
        Ok(())
    }
}

/// Observe the stage and result names against a separately retained image fd.
/// Both-present, both-absent, substituted, linked and nonregular cases fail.
/// This does not sync, rename, delete, verify image contents, or prove that a
/// publication survived a crash. It only compares live object identities.
///
/// # Safety
/// The caller must exclusively protect the directory and all ancestors, names,
/// mounts, image aliases and the expected descriptor throughout observation.
/// A separately authenticated recovery owner must fence all writers, establish
/// quiescence and independently validate the image and durable intent. Reopened
/// inode numbers alone are not authentication or proof of prior verification.
pub unsafe fn observe_publication_location(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    expected_image: &File,
) -> io::Result<PublicationLocation> {
    let dir = open_publication_directory(directory)?;
    observe_publication_location_at(&dir, staged_name, result_name, expected_image)
}

fn open_publication_directory(directory: &Path) -> io::Result<File> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "publication directory must be absolute",
        ));
    }
    Ok(File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )?))
}

fn observe_publication_location_at(
    dir: &File,
    staged_name: &str,
    result_name: &str,
    expected_image: &File,
) -> io::Result<PublicationLocation> {
    if staged_name == result_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid publication paths",
        ));
    }
    let staged_name = component(staged_name)?;
    let result_name = component(result_name)?;
    let expected = expected_image.metadata()?;
    if !expected.is_file() || expected.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected image is not a single-link regular file",
        ));
    }
    let observe = |name: &CString| -> io::Result<Option<File>> {
        let name = std::ffi::OsStr::from_bytes(name.as_bytes());
        match rustix::fs::openat(
            dir,
            name,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(file) => Ok(Some(File::from(file))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    };
    let staged = observe(&staged_name)?;
    let result = observe(&result_name)?;
    let (observed, location) = match (staged, result) {
        (Some(file), None) => (file, PublicationLocation::Staged),
        (None, Some(file)) => (file, PublicationLocation::Result),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "publication names are ambiguous",
            ));
        }
    };
    let actual = observed.metadata()?;
    if !actual.is_file()
        || actual.nlink() != 1
        || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "publication image identity changed",
        ));
    }
    Ok(location)
}

fn recover_published_directory(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    inspected: &File,
    inject: &mut impl FnMut(&File) -> io::Result<()>,
) -> io::Result<()> {
    if !directory.is_absolute() || staged_name == result_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid publication paths",
        ));
    }
    let staged_name = component(staged_name)?;
    let result_name = component(result_name)?;
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )?;
    let staged = std::ffi::OsStr::from_bytes(staged_name.as_bytes());
    match rustix::fs::statat(&dir, staged, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => {}
        Ok(_) => {
            return Err(io::Error::other(
                "stage name reappeared; retain uncertain publication",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    let result = std::ffi::OsStr::from_bytes(result_name.as_bytes());
    let opened = File::from(rustix::fs::openat(
        &dir,
        result,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let actual = opened.metadata()?;
    let expected = inspected.metadata()?;
    if !actual.is_file()
        || !expected.is_file()
        || actual.nlink() != 1
        || expected.nlink() != 1
        || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino())
    {
        return Err(io::Error::other(
            "published result identity changed; retain uncertain publication",
        ));
    }
    let dir = File::from(dir);
    inject(&dir)?;
    dir.sync_all()
}

fn publish_with(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    publish_with_identity(directory, staged_name, result_name, None, inject)
}

fn publish_with_identity(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    expected_image: Option<&File>,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    if !directory.is_absolute() || staged_name == result_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image directory must be absolute and names distinct",
        )
        .into());
    }
    let staged_name = component(staged_name)?;
    let result_name = component(result_name)?;
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    let staged = std::ffi::OsStr::from_bytes(staged_name.as_bytes());
    let inspected = File::from(
        rustix::fs::openat(
            &dir,
            staged,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let prior = inspected.metadata()?;
    if !prior.is_file() || prior.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staged image must be a regular file with one link",
        )
        .into());
    }
    let file = File::from(
        rustix::fs::openat(
            &dir,
            staged,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.nlink() != 1
        || (prior.dev(), prior.ino()) != (actual.dev(), actual.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged image changed during inspection",
        )
        .into());
    }
    if let Some(inspected) = expected_image {
        let expected = inspected.metadata()?;
        if !expected.is_file()
            || expected.nlink() != 1
            || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged image does not match inspected file",
            )
            .into());
        }
    }
    inject(Stage::FileSync)?;
    file.sync_all()?;
    inject(Stage::Publish)?;
    // SAFETY: both names are valid C strings and dir is a live directory fd.
    let renamed = unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            staged_name.as_ptr(),
            dir.as_raw_fd(),
            result_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let directory = File::from(dir);
    inject(Stage::DirectorySync)
        .and_then(|()| directory.sync_all())
        .map_err(PublishError::PublishedButNotDurable)
}

#[cfg(test)]
mod tests {
    #[test]
    fn publication_location_observes_only_the_expected_single_name() {
        use super::{PublicationLocation, observe_publication_location};
        use std::{fs, io, os::unix::fs::symlink, path::Path};

        let parent = tempfile::tempdir().unwrap();
        let stage = parent.path().join("stage");
        let result = parent.path().join("result");
        fs::write(&stage, b"image").unwrap();
        let expected = fs::File::open(&stage).unwrap();
        let observe = |directory: &Path, staged: &str, published: &str| unsafe {
            observe_publication_location(directory, staged, published, &expected)
        };
        assert_eq!(
            observe(parent.path(), "stage", "result").unwrap(),
            PublicationLocation::Staged
        );
        fs::rename(&stage, &result).unwrap();
        assert_eq!(
            observe(parent.path(), "stage", "result").unwrap(),
            PublicationLocation::Result
        );
        fs::write(&stage, b"other").unwrap();
        assert_eq!(
            observe(parent.path(), "stage", "result")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(&stage).unwrap();
        fs::rename(&result, parent.path().join("other")).unwrap();
        assert!(observe(parent.path(), "stage", "result").is_err());
        fs::write(&stage, b"substitute").unwrap();
        assert!(observe(parent.path(), "stage", "result").is_err());
        fs::remove_file(&stage).unwrap();
        symlink("other", &stage).unwrap();
        assert!(observe(parent.path(), "stage", "result").is_err());
        fs::remove_file(&stage).unwrap();
        fs::hard_link(parent.path().join("other"), &stage).unwrap();
        assert!(observe(parent.path(), "stage", "result").is_err());
        assert!(observe(parent.path(), "stage", "stage").is_err());
        assert!(observe(parent.path(), "../other", "result").is_err());
        assert!(observe(Path::new("."), "stage", "result").is_err());
        assert_eq!(fs::read(parent.path().join("other")).unwrap(), b"image");
    }

    #[test]
    fn named_payload_stays_beneath_retained_root() {
        use super::open_named_payload;
        use std::{ffi::OsStr, fs, os::unix::fs::symlink};
        let parent = tempfile::tempdir().unwrap();
        fs::create_dir(parent.path().join("payload")).unwrap();
        fs::create_dir(parent.path().join("sibling")).unwrap();
        fs::write(parent.path().join("payload/file"), b"same").unwrap();
        fs::write(parent.path().join("sibling/file"), b"same").unwrap();
        symlink("payload", parent.path().join("alias")).unwrap();
        let root = fs::File::open(parent.path()).unwrap();
        let payload = open_named_payload(&root, OsStr::new("payload")).unwrap();
        let sibling = fs::File::open(parent.path().join("sibling")).unwrap();
        assert!(!crate::overlay_mount::same_live_directory(&payload, &sibling).unwrap());
        for invalid in [
            "",
            ".",
            "..",
            "../payload",
            "payload/../sibling",
            "/payload",
            "alias",
        ] {
            assert!(
                open_named_payload(&root, OsStr::new(invalid)).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn copy_paths_require_same_live_directories() {
        use super::validate_copy_paths;
        use std::{fs, os::unix::fs::symlink};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        let wrong = parent.path().join("wrong");
        for path in [&source, &destination, &wrong] {
            fs::create_dir(path).unwrap();
        }
        let source_handle = fs::File::open(&source).unwrap();
        let destination_handle = fs::File::open(&destination).unwrap();
        validate_copy_paths(&source_handle, &destination_handle, &source, &destination).unwrap();
        assert!(
            validate_copy_paths(&source_handle, &destination_handle, &wrong, &destination).is_err()
        );
        assert!(validate_copy_paths(&source_handle, &destination_handle, &source, &wrong).is_err());
        let alias = parent.path().join("alias");
        symlink(&source, &alias).unwrap();
        assert!(
            validate_copy_paths(&source_handle, &destination_handle, &alias, &destination).is_err()
        );
        assert!(
            validate_copy_paths(
                &source_handle,
                &destination_handle,
                &parent.path().join("missing"),
                &destination
            )
            .is_err()
        );
    }

    #[test]
    fn export_owner_retains_source_and_stage_on_format_failure() {
        use super::{ExportOwner, ExportPhase};
        use std::{fs, path::Path, time::Duration};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        fs::write(source.join("file"), b"source").unwrap();
        let source_file = fs::File::open(source.join("file")).unwrap();
        assert!(unsafe { ExportOwner::create(source_file, &destination) }.is_err());
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
        let source_dir = fs::File::open(&source).unwrap();
        // SAFETY: this test exclusively owns the disjoint temporary paths.
        let mut owner = unsafe { ExportOwner::create(source_dir, &destination) }.unwrap();
        assert_eq!(owner.phase(), ExportPhase::Staged);
        let path = owner.stage_path().to_owned();
        // SAFETY: no other thread waits for or changes the test formatter.
        assert!(
            unsafe {
                owner.format_ext4(
                    Path::new("/missing/mke2fs"),
                    16 << 20,
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert_eq!(owner.phase(), ExportPhase::FormatFailed);
        assert!(path.is_file());
        assert!(
            unsafe { owner.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::from_secs(1)) }
                .is_err()
        );
        owner.recover_formatter(Duration::from_secs(1)).unwrap();
        assert_eq!(owner.phase(), ExportPhase::FormatFailed);
        let (source_handle, stage, phase, device, mount, copy, inspected, uncertain) =
            owner.into_parts();
        assert!(uncertain.is_none());
        assert!(source_handle.metadata().unwrap().is_dir());
        assert_eq!(phase, ExportPhase::FormatFailed);
        assert_eq!(stage.path(), path);
        assert!(device.is_none());
        assert!(mount.is_none());
        assert!(copy.is_none());
        assert!(inspected.is_none());
        assert_eq!(fs::read(source.join("file")).unwrap(), b"source");
    }

    #[test]
    fn export_owner_records_successful_format_without_claiming_fidelity() {
        use super::{ExportOwner, ExportPhase};
        use std::{fs, path::Path, time::Duration};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both paths and exclusive child wait authority.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(source).unwrap(), &destination) }.unwrap();
        // A trusted stub tests phase handling, not ext4 validity.
        unsafe { owner.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::from_secs(1)) }
            .unwrap();
        assert_eq!(owner.phase(), ExportPhase::Formatted);
        assert_eq!(fs::metadata(owner.stage_path()).unwrap().len(), 16 << 20);
        assert!(
            unsafe { owner.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::from_secs(1)) }
                .is_err()
        );
    }

    #[test]
    fn export_owner_returns_rejected_loop_and_preserves_phase() {
        use super::{ExportOwner, ExportPhase};
        use std::{fs, path::Path, time::Duration};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both paths and exclusive child wait authority.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(&source).unwrap(), &destination) }.unwrap();
        let regular = fs::File::open(&source).unwrap();
        let (_, regular) = unsafe { owner.attach_loop(regular) }.unwrap_err();
        assert!(regular.metadata().unwrap().is_dir());
        assert_eq!(owner.phase(), ExportPhase::Staged);
        assert!(unsafe { owner.detach_loop() }.is_err());
        unsafe { owner.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::from_secs(1)) }
            .unwrap();
        let (error, regular) = unsafe { owner.attach_loop(regular) }.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(regular.metadata().unwrap().is_dir());
        assert_eq!(owner.phase(), ExportPhase::Formatted);
        let (_, stage, _, device, mount, copy, inspected, uncertain) = owner.into_parts();
        assert!(uncertain.is_none());
        assert!(stage.path().is_file());
        assert!(device.is_none());
        assert!(mount.is_none());
        assert!(copy.is_none());
        assert!(inspected.is_none());
    }

    #[test]
    fn export_owner_keeps_device_when_detachment_fails() {
        use super::{ExportOwner, ExportPhase};
        use std::fs;
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both disjoint temporary paths.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(&source).unwrap(), &destination) }.unwrap();
        // Inject a descriptor that cannot accept LOOP_CLR_FD.
        owner.loop_device = Some(fs::File::open(&source).unwrap());
        owner.phase = ExportPhase::LoopAttached;
        assert!(unsafe { owner.detach_loop() }.is_err());
        assert_eq!(owner.phase(), ExportPhase::LoopAttached);
        let (_, stage, _, device, mount, copy, inspected, uncertain) = owner.into_parts();
        assert!(uncertain.is_none());
        assert!(device.unwrap().metadata().unwrap().is_dir());
        assert!(stage.path().is_file());
        assert!(mount.is_none());
        assert!(copy.is_none());
        assert!(inspected.is_none());
    }

    #[test]
    fn export_owner_rejects_inspection_and_publication_out_of_order() {
        use super::{ExportOwner, ExportPhase, InspectionFailure};
        use std::fs;
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both disjoint temporary paths.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(&source).unwrap(), &destination) }.unwrap();
        let directory = fs::File::open(&source).unwrap();
        assert!(matches!(
            unsafe {
                owner.inspect_open_loop(
                    &directory,
                    &directory,
                    crate::export_fidelity::Limits::default(),
                )
            },
            Err(InspectionFailure::Owner(_))
        ));
        assert!(unsafe { owner.publish("result.ext4") }.is_err());
        assert_eq!(owner.phase(), ExportPhase::Staged);
        assert!(owner.stage_path().exists());
    }

    #[test]
    fn export_owner_refuses_inspection_without_completed_copy() {
        use super::{ExportOwner, ExportPhase, InspectionFailure};
        use std::{fs, path::Path, time::Duration};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both disjoint paths and formatter wait state.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(&source).unwrap(), &destination) }.unwrap();
        unsafe { owner.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::from_secs(1)) }
            .unwrap();
        let directory = fs::File::open(&source).unwrap();
        let result = unsafe {
            owner.inspect_open_loop(
                &directory,
                &directory,
                crate::export_fidelity::Limits::default(),
            )
        };
        assert!(
            matches!(result, Err(InspectionFailure::Owner(error)) if error.to_string().contains("successful supervised copy"))
        );
        assert_eq!(owner.phase(), ExportPhase::Formatted);
        assert!(owner.stage_path().exists());
        assert!(unsafe { owner.publish("result.ext4") }.is_err());
    }

    #[test]
    fn export_owner_fences_uncertain_publication() {
        use super::{ExportOwner, ExportPhase, InspectedImage, PublishError, Stage, reopen_stage};
        use std::{fs, io};
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source");
        let destination = parent.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        // SAFETY: this test owns both disjoint temporary paths.
        let mut owner =
            unsafe { ExportOwner::create(fs::File::open(&source).unwrap(), &destination) }.unwrap();
        let name = owner
            .stage_path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        // Inject a previously inspected handle to isolate the publication transition.
        owner.inspected = Some(InspectedImage {
            image: unsafe { reopen_stage(&destination, &name) }.unwrap(),
        });
        owner.phase = ExportPhase::Inspected;
        let error = unsafe {
            owner.publish_with("result.ext4", &mut |stage| {
                if stage == Stage::DirectorySync {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            })
        }
        .unwrap_err();
        assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
        assert_eq!(owner.phase(), ExportPhase::PublicationUncertain);
        assert!(destination.join("result.ext4").is_file());
        assert!(unsafe { owner.publish("another.ext4") }.is_err());
        assert!(!destination.join("another.ext4").exists());
        assert!(owner.inspected.is_some());
        fs::write(destination.join(&name), b"unexpected stage").unwrap();
        assert!(unsafe { owner.recover_publication() }.is_err());
        assert_eq!(owner.phase(), ExportPhase::PublicationUncertain);
        fs::remove_file(destination.join(&name)).unwrap();
        fs::rename(
            destination.join("result.ext4"),
            destination.join("original"),
        )
        .unwrap();
        assert!(unsafe { owner.recover_publication() }.is_err());
        fs::write(destination.join("result.ext4"), b"replacement").unwrap();
        assert!(unsafe { owner.recover_publication() }.is_err());
        assert_eq!(owner.phase(), ExportPhase::PublicationUncertain);
        fs::remove_file(destination.join("result.ext4")).unwrap();
        std::os::unix::fs::symlink(
            destination.join("original"),
            destination.join("result.ext4"),
        )
        .unwrap();
        assert!(unsafe { owner.recover_publication() }.is_err());
        fs::remove_file(destination.join("result.ext4")).unwrap();
        let fifo =
            std::ffi::CString::new(destination.join("result.ext4").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(unsafe { owner.recover_publication() }.is_err());
        fs::remove_file(destination.join("result.ext4")).unwrap();
        fs::rename(
            destination.join("original"),
            destination.join("result.ext4"),
        )
        .unwrap();
        fs::hard_link(destination.join("result.ext4"), destination.join("alias")).unwrap();
        assert!(unsafe { owner.recover_publication() }.is_err());
        fs::remove_file(destination.join("alias")).unwrap();
        assert!(
            unsafe {
                owner.recover_publication_with(&mut |_| {
                    Err(io::Error::other("injected recovery sync failure"))
                })
            }
            .is_err()
        );
        assert_eq!(owner.phase(), ExportPhase::PublicationUncertain);
        assert_eq!(owner.uncertain_result.as_deref(), Some("result.ext4"));
        unsafe { owner.recover_publication() }.unwrap();
        assert_eq!(owner.phase(), ExportPhase::Published);
        assert!(unsafe { owner.recover_publication() }.is_err());
        assert!(unsafe { owner.publish("another.ext4") }.is_err());
        assert!(destination.join("result.ext4").is_file());
    }

    #[test]
    fn staged_loop_rejects_regular_file_and_matches_linux_uapi_layout() {
        use super::{LoopConfig, LoopInfo64, StagedLoop, create_stage};
        assert_eq!(std::mem::size_of::<LoopInfo64>(), 232);
        assert_eq!(std::mem::size_of::<LoopConfig>(), 304);
        let directory = tempfile::tempdir().unwrap();
        // SAFETY: this test exclusively owns the temporary directory.
        let mut stage = unsafe { create_stage(directory.path()) }.unwrap();
        let file = std::fs::File::open(directory.path()).unwrap();
        // SAFETY: the test owns both descriptors and does not start other users.
        assert!(
            matches!(unsafe { StagedLoop::attach(&mut stage, file) }, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput)
        );
        assert!(stage.path().is_file());
    }

    #[test]
    fn rsync_spec_builds_bounded_numeric_identity_copy() {
        use super::RsyncCopySpec;
        use std::{path::Path, time::Duration};

        let spec = RsyncCopySpec {
            supervisor: Path::new("/supervisor"),
            helper: Path::new("/helper"),
            rsync: Path::new("/rsync"),
            cgroup_path: Path::new("/cgroup"),
            source: Path::new("/source"),
            destination: Path::new("/destination"),
            timeout: Duration::from_millis(42),
        };
        let command = spec.command().unwrap();
        assert_eq!(command.get_program(), "/supervisor");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "watchdog",
                "/cgroup",
                "/helper",
                "/rsync",
                "42",
                "-aHAXSI",
                "--numeric-ids",
                "--modify-window=-1",
                "--",
                "/source/.",
                "/destination"
            ]
        );
        assert_eq!(command.get_envs().count(), 0);

        let pinned = spec.pinned_command(40, 41).unwrap();
        assert_eq!(
            pinned.get_args().collect::<Vec<_>>(),
            [
                "--copy-directory-fds",
                "40",
                "41",
                "watchdog",
                "/cgroup",
                "/helper",
                "/rsync",
                "42",
                "-aHAXSI",
                "--numeric-ids",
                "--modify-window=-1",
                "--"
            ]
        );
        assert!(spec.pinned_command(40, 40).is_err());
        assert!(spec.pinned_command(2, 40).is_err());

        for index in 0..6 {
            let mut invalid = RsyncCopySpec { ..spec };
            match index {
                0 => invalid.supervisor = Path::new("relative"),
                1 => invalid.helper = Path::new("relative"),
                2 => invalid.rsync = Path::new("relative"),
                3 => invalid.cgroup_path = Path::new("relative"),
                4 => invalid.source = Path::new("relative"),
                _ => invalid.destination = Path::new("relative"),
            }
            assert_eq!(
                invalid.command().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::from_nanos(1), Duration::MAX] {
            let invalid = RsyncCopySpec { timeout, ..spec };
            assert_eq!(
                invalid.command().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn copy_result_requires_complete_successful_observations() {
        use super::{CopyResult, classify_copy_result};
        use crate::supervisor_recovery::{
            WatchdogOutcome, WatchdogRecoveryEvidence, WatchdogResultEvidence,
        };
        use std::os::unix::process::ExitStatusExt;
        let status = |code| std::process::ExitStatus::from_raw(code << 8);
        let mut evidence = WatchdogResultEvidence {
            recovery: WatchdogRecoveryEvidence {
                wait: Ok(status(0)),
                termination_error: None,
                reaped_status: Some(status(0)),
                cgroup_cleanup: Ok(()),
            },
            watchdog_result: Some(Ok(WatchdogOutcome {
                payload_status: status(0),
                worker_status: status(0),
            })),
        };
        assert_eq!(classify_copy_result(&evidence), CopyResult::Completed);
        evidence
            .watchdog_result
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .payload_status = status(1);
        assert_eq!(classify_copy_result(&evidence), CopyResult::Failed);
        evidence
            .watchdog_result
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .payload_status = status(0);
        evidence
            .watchdog_result
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .worker_status = status(1);
        assert_eq!(classify_copy_result(&evidence), CopyResult::Failed);
        evidence.watchdog_result = None;
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.watchdog_result = Some(Err(std::io::Error::other("bad frame")));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.watchdog_result = Some(Ok(WatchdogOutcome {
            payload_status: status(0),
            worker_status: status(0),
        }));
        evidence.recovery.wait = Err(std::io::Error::other("wait"));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.recovery.wait = Ok(status(1));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.recovery.wait = Ok(status(0));
        evidence.recovery.reaped_status = None;
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.recovery.reaped_status = Some(status(1));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.recovery.reaped_status = Some(status(0));
        evidence.recovery.termination_error = Some(std::io::Error::other("termination"));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
        evidence.recovery.termination_error = None;
        evidence.recovery.cgroup_cleanup = Err(std::io::Error::other("cleanup"));
        assert_eq!(classify_copy_result(&evidence), CopyResult::Unknown);
    }

    #[test]
    fn format_ext4_validates_inputs_and_preserves_failed_stage() {
        use super::create_stage;
        use std::{path::Path, time::Duration};
        let directory = tempfile::tempdir().unwrap();
        let mut stage = unsafe { create_stage(directory.path()) }.unwrap();
        let path = stage.path().to_owned();
        assert!(
            unsafe { stage.format_ext4(Path::new("relative"), 16 << 20, Duration::from_secs(1)) }
                .is_err()
        );
        assert!(
            unsafe { stage.format_ext4(Path::new("/bin/true"), 1, Duration::from_secs(1)) }
                .is_err()
        );
        assert!(
            unsafe { stage.format_ext4(Path::new("/bin/true"), 16 << 20, Duration::ZERO) }.is_err()
        );
        assert!(
            unsafe { stage.format_ext4(Path::new("/bin/false"), 16 << 20, Duration::from_secs(2)) }
                .is_err()
        );
        assert_eq!(std::fs::metadata(path).unwrap().len(), 16 << 20);
    }

    #[test]
    fn loop_identity_rejects_regular_file_and_matches_linux_layout() {
        use super::{LoopInfo64, create_stage, reopen_stage};
        assert_eq!(std::mem::size_of::<LoopInfo64>(), 232);
        let directory = tempfile::tempdir().unwrap();
        let stage = unsafe { create_stage(directory.path()) }.unwrap();
        let name = stage
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        drop(stage);
        let image = unsafe { reopen_stage(directory.path(), &name) }.unwrap();
        let regular = std::fs::File::open(directory.path().join(name)).unwrap();
        assert_eq!(
            image.matches_read_only_loop(&regular).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            image
                .matches_read_only_loop_view(&regular, &regular)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn format_timeout_terminates_and_reaps_trusted_child() {
        use super::run_format;
        use std::{process::Command, time::Duration};
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        // SAFETY: this test exclusively owns the spawned child wait.
        let mut slot = None;
        let error =
            unsafe { run_format(&mut slot, &mut command, Duration::from_millis(50)) }.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            slot.is_none(),
            "a completed recovery must reap the formatter"
        );
    }

    #[test]
    fn formatter_recovery_failure_keeps_child_and_stage_owned() {
        use super::{FormatterChild, create_stage, recover_formatter_with};
        use std::{io, process::Command};
        let directory = tempfile::tempdir().unwrap();
        let mut stage = unsafe { create_stage(directory.path()) }.unwrap();
        for identified in [false, true] {
            let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            stage.formatter = Some(if identified {
                // SAFETY: this test exclusively owns the spawned child wait.
                FormatterChild::Identified(
                    unsafe { crate::pidfd_lifecycle::OwnedChild::acquire(child) }
                        .ok()
                        .unwrap(),
                )
            } else {
                FormatterChild::Unidentified(child)
            });
            let error = recover_formatter_with(&mut stage.formatter, |_| {
                (
                    Err(io::Error::other("injected kill")),
                    Err(io::Error::other("injected wait")),
                )
            });
            assert!(error.is_err());
            assert!(stage.formatter.is_some());
            assert!(stage.sync_for_reopen().is_err());
            assert!(stage.path().exists());
            stage
                .recover_formatter(std::time::Duration::from_secs(2))
                .unwrap();
            assert!(stage.formatter.is_none());
            stage.sync_for_reopen().unwrap();
        }
    }

    #[test]
    fn formatter_rejects_inherited_autoreaping_before_touching_stage() {
        const CHILD: &str = "BACKWRAP_FORMAT_AUTOREAP_CHILD";
        if std::env::var_os(CHILD).is_some() {
            // SAFETY: this dedicated subprocess changes only its own signal disposition.
            unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
            let directory = tempfile::tempdir().unwrap();
            let mut stage = unsafe { super::create_stage(directory.path()) }.unwrap();
            let result = unsafe {
                stage.format_ext4(
                    std::path::Path::new("/bin/true"),
                    16 << 20,
                    std::time::Duration::from_secs(1),
                )
            };
            assert!(result.is_err());
            assert_eq!(std::fs::metadata(stage.path()).unwrap().len(), 0);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "result_image::tests::formatter_rejects_inherited_autoreaping_before_touching_stage"])
            .env(CHILD, "1")
            .output().unwrap();
        assert!(output.status.success(), "{:?}", output);
    }

    #[test]
    fn format_does_not_replace_existing_or_failed_stage_evidence() {
        use super::create_stage;
        use std::{io::Write, path::Path, time::Duration};
        let directory = tempfile::tempdir().unwrap();
        let mut existing = unsafe { create_stage(directory.path()) }.unwrap();
        existing.file_mut().write_all(b"evidence").unwrap();
        assert!(
            unsafe {
                existing.format_ext4(
                    Path::new("/missing/mke2fs"),
                    16 << 20,
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert_eq!(std::fs::read(existing.path()).unwrap(), b"evidence");

        let mut failed = unsafe { create_stage(directory.path()) }.unwrap();
        assert!(
            unsafe {
                failed.format_ext4(
                    Path::new("/missing/mke2fs"),
                    16 << 20,
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        failed.file_mut().write_all(b"failed-evidence").unwrap();
        assert!(
            unsafe { failed.format_ext4(Path::new("/bin/true"), 32 << 20, Duration::from_secs(1)) }
                .is_err()
        );
        assert_eq!(
            &std::fs::read(failed.path()).unwrap()[..15],
            b"failed-evidence"
        );
        assert_eq!(std::fs::metadata(failed.path()).unwrap().len(), 16 << 20);
    }

    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn stage(dir: &Path) {
        fs::write(dir.join("stage"), b"verified image").unwrap();
    }

    #[test]
    fn unique_staging_files_remain_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = unsafe { create_stage(dir.path()) }.unwrap();
        let second = unsafe { create_stage(dir.path()) }.unwrap();
        assert_ne!(first.path(), second.path());
        assert_eq!(first.file.metadata().unwrap().mode() & 0o177, 0);
        first.file_mut().write_all(b"partial").unwrap();
        let first_path = first.path().to_owned();
        let second_path = second.path().to_owned();
        drop(first);
        drop(second);
        assert_eq!(fs::read(first_path).unwrap(), b"partial");
        assert!(second_path.exists());
    }

    #[test]
    fn staging_rejects_relative_symlink_and_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        symlink(dir.path(), dir.path().join("alias")).unwrap();
        assert!(unsafe { create_stage(Path::new(".")) }.is_err());
        assert!(unsafe { create_stage(&dir.path().join("alias")) }.is_err());
        assert!(unsafe { create_stage(&dir.path().join("missing")) }.is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn finished_stage_reopens_read_only_without_claiming_verification() {
        let dir = tempfile::tempdir().unwrap();
        let mut image = unsafe { create_stage(dir.path()) }.unwrap();
        image.file_mut().write_all(b"candidate").unwrap();
        image.sync_for_reopen().unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let mut reopened = unsafe { reopen_stage(dir.path(), name) }.unwrap();
        let mut bytes = Vec::new();
        reopened.file_mut().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"candidate");
        assert!(reopened.file_mut().write_all(b"changed").is_err());
        assert_eq!(fs::read(path).unwrap(), b"candidate");
    }

    #[test]
    fn failed_sync_retains_staging_handle_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut image = unsafe { create_stage(dir.path()) }.unwrap();
        image.file_mut().write_all(b"partial").unwrap();
        assert!(
            image
                .sync_with(|_| Err(io::Error::other("injected sync failure")))
                .is_err()
        );
        assert_eq!(fs::read(image.path()).unwrap(), b"partial");
        image.file_mut().write_all(b" retained").unwrap();
        assert_eq!(fs::read(image.path()).unwrap(), b"partial retained");
    }

    #[test]
    fn reopen_rejects_invalid_entries_without_modifying_them() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), b"keep").unwrap();
        symlink("target", dir.path().join("link")).unwrap();
        fs::hard_link(dir.path().join("target"), dir.path().join("hardlink")).unwrap();
        fs::create_dir(dir.path().join("directory")).unwrap();
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "link",
            "hardlink",
            "directory",
            "missing",
        ] {
            assert!(unsafe { reopen_stage(dir.path(), name) }.is_err());
        }
        assert!(unsafe { reopen_stage(Path::new("."), "target") }.is_err());
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"keep");
    }

    #[test]
    fn image_inspection_rejects_mismatch_and_unsupported() {
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(stage_dir.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        fs::write(left.path().join("file"), b"left").unwrap();
        fs::write(right.path().join("file"), b"right").unwrap();
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits::default(),
            )
        } {
            Err(InspectionFailure::Findings { image, report }) => {
                assert!(report.findings.iter().any(
                    |finding| finding.path == Path::new("file") && finding.feature == "content"
                ));
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and mismatch findings"),
        }
        symlink("file", left.path().join("link")).unwrap();
        symlink("file", right.path().join("link")).unwrap();
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits::default(),
            )
        } {
            Err(InspectionFailure::Findings { image, report }) => {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.path == Path::new("link") && finding.unsupported)
                );
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and unsupported findings"),
        }
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits {
                    entries: 0,
                    depth: 1,
                    bytes: 1,
                },
            )
        } {
            Err(InspectionFailure::Io { image, error }) => {
                assert!(error.to_string().contains("limit"));
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and comparison error"),
        }
        assert!(path.exists());
    }

    #[test]
    fn synthetic_matching_view_retains_same_read_only_handle() {
        let root = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(root.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(root.path(), name) }.unwrap();
        let mut inspected = unsafe {
            inspect_image_view(
                image,
                root.path(),
                root.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .unwrap();
        assert!(inspected.file_mut().write_all(b"no").is_err());
    }

    #[test]
    fn inspected_publication_persists_intent_and_preserves_restart_evidence() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let run = crate::test_process::run_isolated(
            "result_image::tests::inspected_publication_persists_intent_and_preserves_restart_evidence",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-1".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let directory = tempfile::tempdir()?;
        let image = unsafe { create_stage(directory.path()) }?;
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(directory.path(), name) }?;
        let inspected = unsafe {
            inspect_image_view(
                image,
                directory.path(),
                directory.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .map_err(|_| io::Error::other("synthetic inspection failed"))?;
        unsafe { inspected.publish_with_journal(&journal, directory.path(), name, "result") }
            .map_err(io::Error::other)?;
        assert!(!path.exists());
        assert!(directory.path().join("result").exists());
        assert!(unsafe { journal.append(State::Active) }.is_err());
        drop(journal);
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let intent = journal.result_publication_intent()?.unwrap();
        assert_eq!(intent.staged_name, name);
        assert_eq!(intent.result_name, "result");
        assert_eq!(
            unsafe { intent.observe_location(directory.path(), &inspected.image.file) }?,
            PublicationLocation::Result
        );
        let wrong_directory = tempfile::tempdir()?;
        assert!(
            unsafe { intent.observe_location(wrong_directory.path(), &inspected.image.file) }
                .is_err()
        );
        let wrong_image = File::create(wrong_directory.path().join("other"))?;
        assert!(unsafe { intent.observe_location(directory.path(), &wrong_image) }.is_err());
        let link = wrong_directory.path().join("link");
        std::os::unix::fs::symlink(directory.path(), &link)?;
        assert!(unsafe { intent.observe_location(&link, &inspected.image.file) }.is_err());
        assert!(
            unsafe { inspected.publish_with_journal(&journal, directory.path(), name, "result") }
                .is_err()
        );
        assert!(directory.path().join("result").exists());
        unsafe {
            journal.complete_result_publication_with(
                &intent,
                directory.path(),
                &inspected.image.file,
                &mut |_| Ok(()),
            )
        }
        .map_err(io::Error::other)?;
        assert!(journal.result_publication_intent()?.is_none());
        unsafe {
            journal.complete_result_publication_with(
                &intent,
                directory.path(),
                &inspected.image.file,
                &mut |_| Ok(()),
            )
        }
        .map_err(io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
        run.finish()
    }

    #[test]
    fn publication_intent_survives_publisher_process_exit() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::process::Command;
        const CHILD_DIRECTORY: &str = "BACKWRAP_PUBLICATION_RESTART_TEST_DIRECTORY";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let directory = std::path::PathBuf::from(directory);
            let journal = unsafe { ProtectedJournal::open(&directory.join("journal")) }?;
            let image = unsafe { create_stage(&directory.join("output")) }?;
            let path = image.path().to_owned();
            drop(image);
            let name = path.file_name().unwrap().to_str().unwrap();
            let image = unsafe { reopen_stage(&directory.join("output"), name) }?;
            let inspected = unsafe {
                inspect_image_view(
                    image,
                    &directory.join("output"),
                    &directory.join("output"),
                    crate::export_fidelity::Limits::default(),
                )
            }
            .map_err(|_| io::Error::other("synthetic inspection failed"))?;
            unsafe {
                inspected.publish_with_journal(&journal, &directory.join("output"), name, "result")
            }
            .map_err(io::Error::other)?;
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        fs::create_dir(parent.path().join("output"))?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-restart".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        drop(journal);
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "result_image::tests::publication_intent_survives_publisher_process_exit",
                "--nocapture",
            ])
            .env(CHILD_DIRECTORY, parent.path())
            .env_remove("RUST_TEST_SKIP")
            .env_remove("RUST_TEST_INCLUDE_IGNORED")
            .status()?;
        assert!(status.success(), "publisher process failed");
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let intent = journal.result_publication_intent()?.unwrap();
        let result = File::open(parent.path().join("output/result"))?;
        assert_eq!(
            unsafe { intent.observe_location(&parent.path().join("output"), &result) }?,
            PublicationLocation::Result
        );
        assert!(unsafe { journal.append(State::Active) }.is_err());
        Ok(())
    }

    #[test]
    fn completion_does_not_confuse_receipts_or_accept_late_head() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-conflict".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let directory = tempfile::tempdir()?;
        let image = unsafe { create_stage(directory.path()) }?;
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(directory.path(), name) }?;
        let inspected = unsafe {
            inspect_image_view(
                image,
                directory.path(),
                directory.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .map_err(|_| io::Error::other("synthetic inspection failed"))?;
        unsafe { inspected.publish_with_journal(&journal, directory.path(), name, "result") }
            .map_err(io::Error::other)?;
        let intent = journal.result_publication_intent()?.unwrap();
        let receipt_path = root.join(format!(
            "result-publication-{}-{}.json",
            intent.position.sequence, intent.publication_id
        ));
        let mut different = intent.clone();
        different.result_name = "other".into();
        fs::write(
            &receipt_path,
            serde_json::to_vec(&ResultPublicationReceipt {
                version: 1,
                intent: different,
            })?,
        )?;
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &inspected.image.file,
                    &mut |_| Ok(()),
                )
            }
            .is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        fs::remove_file(receipt_path)?;
        unsafe {
            journal.complete_result_publication_with(
                &intent,
                directory.path(),
                &inspected.image.file,
                &mut |_| Ok(()),
            )
        }
        .map_err(io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &inspected.image.file,
                    &mut |_| Ok(()),
                )
            }
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn completion_reconciles_after_publisher_exits_during_intent_unlink() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::{cell::Cell, process::Command};
        const CHILD_DIRECTORY: &str = "BACKWRAP_COMPLETION_RESTART_TEST_DIRECTORY";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let directory = std::path::PathBuf::from(directory);
            let journal = unsafe { ProtectedJournal::open(&directory.join("journal")) }?;
            let intent = journal.result_publication_intent()?.unwrap();
            let image = File::open(directory.join("output/result"))?;
            let calls = Cell::new(0);
            let result = unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    &directory.join("output"),
                    &image,
                    &mut |_| {
                        let at = calls.get();
                        calls.set(at + 1);
                        if at == 6 { libc::_exit(73) } else { Ok(()) }
                    },
                )
            };
            assert!(result.is_err());
            assert_eq!(calls.get(), 7);
            assert!(journal.result_publication_intent()?.is_none());
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        let output = parent.path().join("output");
        fs::create_dir(&output)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-crash-window".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let image = unsafe { create_stage(&output) }?;
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(&output, name) }?;
        let inspected = unsafe {
            inspect_image_view(
                image,
                &output,
                &output,
                crate::export_fidelity::Limits::default(),
            )
        }
        .map_err(|_| io::Error::other("synthetic inspection failed"))?;
        unsafe { inspected.publish_with_journal(&journal, &output, name, "result") }
            .map_err(io::Error::other)?;
        let intent = journal.result_publication_intent()?.unwrap();
        drop(inspected);
        drop(journal);
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "result_image::tests::completion_reconciles_after_publisher_exits_during_intent_unlink", "--nocapture"])
            .env(CHILD_DIRECTORY, parent.path())
            .env_remove("RUST_TEST_SKIP")
            .env_remove("RUST_TEST_INCLUDE_IGNORED")
            .status()?;
        assert_eq!(
            status.code(),
            Some(73),
            "completion child did not exit at the fault boundary"
        );
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert!(journal.result_publication_intent()?.is_none());
        let image = File::open(output.join("result"))?;
        unsafe {
            journal.complete_result_publication_with(&intent, &output, &image, &mut |_| Ok(()))
        }
        .map_err(io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
        Ok(())
    }

    #[test]
    fn journaled_publication_faults_retain_intent_and_correct_name() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        for fault in [Stage::FileSync, Stage::Publish, Stage::DirectorySync] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            fs::create_dir(&root)?;
            fs::create_dir(root.join("entries"))?;
            fs::create_dir(root.join("staging"))?;
            fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "tx-fault".into(),
                    backend: Backend::Btrfs,
                    state: State::Preparing,
                })
            }
            .map_err(io::Error::other)?;
            let directory = tempfile::tempdir()?;
            let image = unsafe { create_stage(directory.path()) }?;
            let path = image.path().to_owned();
            drop(image);
            let name = path.file_name().unwrap().to_str().unwrap();
            let image = unsafe { reopen_stage(directory.path(), name) }?;
            let inspected = unsafe {
                inspect_image_view(
                    image,
                    directory.path(),
                    directory.path(),
                    crate::export_fidelity::Limits::default(),
                )
            }
            .map_err(|_| io::Error::other("synthetic inspection failed"))?;
            let error = unsafe {
                inspected.publish_with_journal_faults(
                    &journal,
                    directory.path(),
                    name,
                    "result",
                    &mut |at| {
                        if at == fault {
                            Err(io::Error::other("injected"))
                        } else {
                            Ok(())
                        }
                    },
                )
            }
            .unwrap_err();
            let intent = journal.result_publication_intent()?.unwrap();
            let expected = if fault == Stage::DirectorySync {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                PublicationLocation::Result
            } else {
                assert!(matches!(error, PublishError::IntentRetained(_)));
                PublicationLocation::Staged
            };
            assert_eq!(
                unsafe { intent.observe_location(directory.path(), &inspected.image.file) }?,
                expected
            );
            assert!(unsafe { journal.append(State::Active) }.is_err());
        }
        Ok(())
    }

    #[test]
    fn completion_faults_require_receipt_and_reconcile_after_reopen() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::cell::Cell;
        let run = crate::test_process::run_isolated(
            "result_image::tests::completion_faults_require_receipt_and_reconcile_after_reopen",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for failure in 0..7 {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            fs::create_dir(&root)?;
            fs::create_dir(root.join("entries"))?;
            fs::create_dir(root.join("staging"))?;
            fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "tx-completion".into(),
                    backend: Backend::Btrfs,
                    state: State::Preparing,
                })
            }
            .map_err(io::Error::other)?;
            let directory = tempfile::tempdir()?;
            let image = unsafe { create_stage(directory.path()) }?;
            let path = image.path().to_owned();
            drop(image);
            let name = path.file_name().unwrap().to_str().unwrap();
            let image = unsafe { reopen_stage(directory.path(), name) }?;
            let inspected = unsafe {
                inspect_image_view(
                    image,
                    directory.path(),
                    directory.path(),
                    crate::export_fidelity::Limits::default(),
                )
            }
            .map_err(|_| io::Error::other("synthetic inspection failed"))?;
            unsafe { inspected.publish_with_journal(&journal, directory.path(), name, "result") }
                .map_err(io::Error::other)?;
            let intent = journal.result_publication_intent()?.unwrap();
            let calls = Cell::new(0);
            let result = unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &inspected.image.file,
                    &mut |_| {
                        let at = calls.get();
                        calls.set(at + 1);
                        if at == failure {
                            Err(io::Error::other("injected completion fault"))
                        } else {
                            Ok(())
                        }
                    },
                )
            };
            assert!(result.is_err(), "fault {failure} was not exercised");
            assert_eq!(calls.get(), failure + 1);
            if journal.result_publication_intent()?.is_some() {
                assert!(unsafe { journal.append(State::Active) }.is_err());
            }
            drop(journal);
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let reopened = File::open(directory.path().join("result"))?;
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &reopened,
                    &mut |_| Ok(()),
                )
            }
            .map_err(io::Error::other)?;
            assert!(journal.result_publication_intent()?.is_none());
            unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
        }
        run.finish()
    }

    #[test]
    fn completion_rejects_replaced_result_and_changed_intent() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-substitution".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let directory = tempfile::tempdir()?;
        let image = unsafe { create_stage(directory.path()) }?;
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(directory.path(), name) }?;
        let inspected = unsafe {
            inspect_image_view(
                image,
                directory.path(),
                directory.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .map_err(|_| io::Error::other("synthetic inspection failed"))?;
        unsafe { inspected.publish_with_journal(&journal, directory.path(), name, "result") }
            .map_err(io::Error::other)?;
        let intent = journal.result_publication_intent()?.unwrap();
        let mut wrong = intent.clone();
        wrong.result_name = "other".into();
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &wrong,
                    directory.path(),
                    &inspected.image.file,
                    &mut |_| Ok(()),
                )
            }
            .is_err()
        );
        let wrong_directory = tempfile::tempdir()?;
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    wrong_directory.path(),
                    &inspected.image.file,
                    &mut |_| Ok(()),
                )
            }
            .is_err()
        );
        fs::rename(
            directory.path().join("result"),
            directory.path().join("preserved"),
        )?;
        fs::write(directory.path().join("result"), b"replacement")?;
        let replacement = File::open(directory.path().join("result"))?;
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &replacement,
                    &mut |_| Ok(()),
                )
            }
            .is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(intent));
        assert!(unsafe { journal.append(State::Active) }.is_err());
        Ok(())
    }

    #[test]
    fn indexed_receipts_preserve_distinct_publications_across_heads() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        fs::create_dir(&root)?;
        fs::create_dir(root.join("entries"))?;
        fs::create_dir(root.join("staging"))?;
        fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "tx-indexed".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        let directory = tempfile::tempdir()?;
        let mut previous_receipts = Vec::new();
        for output in ["first", "second", "third"] {
            let image = unsafe { create_stage(directory.path()) }?;
            let path = image.path().to_owned();
            drop(image);
            let name = path.file_name().unwrap().to_str().unwrap();
            let image = unsafe { reopen_stage(directory.path(), name) }?;
            let inspected = unsafe {
                inspect_image_view(
                    image,
                    directory.path(),
                    directory.path(),
                    crate::export_fidelity::Limits::default(),
                )
            }
            .map_err(|_| io::Error::other("synthetic inspection failed"))?;
            unsafe { inspected.publish_with_journal(&journal, directory.path(), name, output) }
                .map_err(io::Error::other)?;
            let intent = journal.result_publication_intent()?.unwrap();
            let receipt = root.join(format!(
                "result-publication-{}-{}.json",
                intent.position.sequence, intent.publication_id
            ));
            assert!(!receipt.exists());
            unsafe {
                journal.complete_result_publication_with(
                    &intent,
                    directory.path(),
                    &inspected.image.file,
                    &mut |_| Ok(()),
                )
            }
            .map_err(io::Error::other)?;
            assert!(receipt.is_file());
            assert!(
                previous_receipts
                    .iter()
                    .all(|previous: &std::path::PathBuf| previous.is_file())
            );
            previous_receipts.push(receipt);
            if output == "second" {
                unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
            }
        }
        assert_eq!(previous_receipts.len(), 3);
        Ok(())
    }

    #[test]
    fn inspected_publication_rejects_replaced_stage_and_preserves_both() {
        let root = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(root.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(root.path(), name) }.unwrap();
        // Synthetic same-tree comparison tests only handle identity plumbing.
        let inspected = unsafe {
            inspect_image_view(
                image,
                root.path(),
                root.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .unwrap();
        let original = root.path().join("original");
        fs::rename(&path, &original).unwrap();
        fs::write(&path, b"replacement").unwrap();
        assert!(unsafe { inspected.publish(root.path(), name, "result") }.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert!(original.exists());
        assert!(!root.path().join("result").exists());
        fs::remove_file(&path).unwrap();
        fs::rename(&original, &path).unwrap();
        unsafe { inspected.publish(root.path(), name, "result") }.unwrap();
        assert!(root.path().join("result").exists());
        assert!(!path.exists());
    }

    #[test]
    fn restrictive_umask_is_preserved_in_child() {
        const CHILD: &str = "BACKWRAP_STAGE_UMASK_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            // SAFETY: this test runs in a dedicated child process.
            unsafe { libc::umask(0o777) };
            let image = unsafe { create_stage(Path::new(&directory)) }.unwrap();
            assert_eq!(image.file.metadata().unwrap().mode() & 0o777, 0);
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "result_image::tests::restrictive_umask_is_preserved_in_child",
            ])
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn publishes_without_replacing_existing_output() {
        let dir = tempfile::tempdir().unwrap();
        stage(dir.path());
        unsafe { publish_verified(dir.path(), "stage", "result") }.unwrap();
        assert_eq!(
            fs::read(dir.path().join("result")).unwrap(),
            b"verified image"
        );
        assert!(!dir.path().join("stage").exists());
        stage(dir.path());
        assert!(matches!(
            unsafe { publish_verified(dir.path(), "stage", "result") },
            Err(PublishError::BeforePublication(_))
        ));
        assert_eq!(
            fs::read(dir.path().join("result")).unwrap(),
            b"verified image"
        );
        assert_eq!(
            fs::read(dir.path().join("stage")).unwrap(),
            b"verified image"
        );
    }

    #[test]
    fn distinguishes_errors_before_and_after_publication() {
        for fail in [Stage::FileSync, Stage::Publish, Stage::DirectorySync] {
            let dir = tempfile::tempdir().unwrap();
            stage(dir.path());
            let error = publish_with(dir.path(), "stage", "result", &mut |at| {
                if at == fail {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            if fail == Stage::DirectorySync {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                assert!(!dir.path().join("stage").exists());
                assert_eq!(
                    fs::read(dir.path().join("result")).unwrap(),
                    b"verified image"
                );
            } else {
                assert!(matches!(error, PublishError::BeforePublication(_)));
                assert_eq!(
                    fs::read(dir.path().join("stage")).unwrap(),
                    b"verified image"
                );
                assert!(!dir.path().join("result").exists());
            }
        }
    }

    #[test]
    fn rejects_invalid_names_and_relative_directory() {
        let dir = tempfile::tempdir().unwrap();
        stage(dir.path());
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(unsafe { publish_verified(dir.path(), name, "result") }.is_err());
            assert!(unsafe { publish_verified(dir.path(), "stage", name) }.is_err());
        }
        assert!(unsafe { publish_verified(dir.path(), "stage", "stage") }.is_err());
        assert!(unsafe { publish_verified(Path::new("."), "stage", "result") }.is_err());
        assert_eq!(
            fs::read(dir.path().join("stage")).unwrap(),
            b"verified image"
        );
    }

    #[test]
    fn rejects_symlinks_nonregular_and_multiple_links() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), b"untouched").unwrap();
        symlink("target", dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        fs::remove_file(dir.path().join("stage")).unwrap();
        fs::create_dir(dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        fs::remove_dir(dir.path().join("stage")).unwrap();
        fs::hard_link(dir.path().join("target"), dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"untouched");
        assert!(!dir.path().join("result").exists());
    }

    #[test]
    fn refuses_symlink_directory_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        stage(&real);
        symlink(&real, dir.path().join("alias")).unwrap();
        assert!(unsafe { publish_verified(&dir.path().join("alias"), "stage", "result") }.is_err());
        fs::write(real.join("other"), b"keep").unwrap();
        symlink("other", real.join("result")).unwrap();
        assert!(unsafe { publish_verified(&real, "stage", "result") }.is_err());
        assert_eq!(fs::read(real.join("other")).unwrap(), b"keep");
        assert_eq!(fs::read(real.join("stage")).unwrap(), b"verified image");
    }

    #[test]
    fn interrupted_publication_preserves_a_complete_named_file() {
        const CHILD: &str = "BACKWRAP_IMAGE_PUBLICATION_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            let stage = std::env::var("BACKWRAP_IMAGE_PUBLICATION_STAGE").unwrap();
            let _ = publish_with(Path::new(&directory), "stage", "result", &mut |at| {
                if (stage == "before" && at == Stage::Publish)
                    || (stage == "after" && at == Stage::DirectorySync)
                {
                    std::process::exit(42);
                }
                Ok(())
            });
            panic!("interruption point was not reached");
        }
        for stage_name in ["before", "after"] {
            let dir = tempfile::tempdir().unwrap();
            stage(dir.path());
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "result_image::tests::interrupted_publication_preserves_a_complete_named_file",
                ])
                .env(CHILD, dir.path())
                .env("BACKWRAP_IMAGE_PUBLICATION_STAGE", stage_name)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(42));
            let (present, absent) = if stage_name == "before" {
                ("stage", "result")
            } else {
                ("result", "stage")
            };
            assert_eq!(
                fs::read(dir.path().join(present)).unwrap(),
                b"verified image"
            );
            assert!(!dir.path().join(absent).exists());
        }
    }
}
