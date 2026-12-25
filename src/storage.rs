// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Private OverlayFS layer preparation, not a sandbox or a mounting API.
//!
//! The caller must prevent untrusted access to the layer parent, and must stop
//! all users of the overlay and unmount it before calling `discard`. Cleanup
//! must run in a user namespace able to access the kernel-created work files.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, ResolveFlags};

use crate::transaction_record::{
    Backend, BtrfsIdentityRecord, ProtectedJournal, PublishError, State,
};

/// A provider for transaction-owned writable filesystem layers.
pub trait StorageBackend {
    /// Prepare a new private transaction beneath a trusted parent directory.
    fn prepare(&self, parent: &Path) -> Result<OverlayTransaction, PrepareError>;
}

/// A preparation failure and any private directory created by this attempt.
/// The handle, when present, pins the live directory but does not prove
/// ownership, durable identity or permission to delete it.
#[derive(Debug)]
pub struct PrepareError {
    pub error: io::Error,
    pub partial_directory: Option<PathBuf>,
    pub partial_handle: Option<OwnedFd>,
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "overlay preparation failed: {}", self.error)?;
        if let Some(path) = &self.partial_directory {
            write!(formatter, "; preserve partial directory {}", path.display())?;
        }
        Ok(())
    }
}

impl std::error::Error for PrepareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<PrepareError> for io::Error {
    fn from(error: PrepareError) -> Self {
        io::Error::new(error.error.kind(), error)
    }
}

/// Creates empty upper and work directories suitable for an OverlayFS mount.
#[derive(Debug, Default)]
pub struct OverlayStorage;

/// Creates an overlay layer inside a dedicated Btrfs subvolume.
#[derive(Debug, Default)]
pub struct BtrfsOverlayStorage;

/// A live, descriptor-relative Btrfs layer, not a deletion authority.
#[derive(Debug)]
pub struct DescriptorBtrfsLayer {
    parent: OwnedFd,
    name: String,
    handle: OwnedFd,
    mounted: bool,
}

/// A failed layer creation retains parent/name if a subvolume was created.
#[derive(Debug)]
pub struct DescriptorLayerError {
    pub error: io::Error,
    pub partial: Option<DescriptorLayerPartial>,
}

/// Live location of an incomplete layer; not durable identity or permission to delete.
#[derive(Debug)]
pub struct DescriptorLayerPartial {
    pub parent: OwnedFd,
    pub name: String,
    pub handle: Option<OwnedFd>,
}

/// A preparing journal retained with a descriptor-relative layer.
/// This does not establish process quiescence or authorize cleanup.
#[must_use = "retain journal and storage after publication errors"]
pub struct DescriptorStorageOwner {
    journal: ProtectedJournal,
    transaction_id: String,
    layer: Option<DescriptorBtrfsLayer>,
    partial: Option<DescriptorLayerPartial>,
    attempted: bool,
    ready: bool,
    baseline_attempted: bool,
    baseline_parent: Option<OwnedFd>,
    baseline_ready: bool,
}

impl DescriptorStorageOwner {
    /// Retain the journal before creating the descriptor-relative layer.
    ///
    /// # Safety
    /// The caller must authenticate and protect the journal, exclude other
    /// writers, and retain independent recovery authority for partial state.
    pub unsafe fn new(journal: ProtectedJournal, transaction_id: String) -> Self {
        Self {
            journal,
            transaction_id,
            layer: None,
            partial: None,
            attempted: false,
            ready: false,
            baseline_attempted: false,
            baseline_parent: None,
            baseline_ready: false,
        }
    }

    /// Create a layer and publish its identity once, retaining it on failure.
    ///
    /// # Safety
    /// The caller must protect the parent, children, mounts and journal,
    /// authenticate their association, preserve failures and resolve any
    /// ambiguous publication independently. This is not launch authorization.
    pub unsafe fn prepare(&mut self, parent: &impl AsFd, name: &str) -> Result<(), PublishError> {
        // SAFETY: the caller accepts the same protected-storage obligations.
        unsafe { self.prepare_with(parent, name, &mut |_| Ok(()), &mut |_| Ok(())) }
    }

    unsafe fn prepare_with(
        &mut self,
        parent: &impl AsFd,
        name: &str,
        create: &mut impl FnMut(&str) -> io::Result<()>,
        publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.attempted {
            return Err(io::Error::other(
                "preparation already attempted; retain and inspect partial state",
            )
            .into());
        }
        self.attempted = true;
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != self.transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal does not identify a preparing Btrfs overlay",
            )
            .into());
        }
        // SAFETY: the caller protects the parent and preserves all partial state.
        let layer = match unsafe { BtrfsOverlayStorage.prepare_at_with(parent, name, create) } {
            Ok(layer) => layer,
            Err(error) => {
                self.partial = error.partial;
                return Err(error.error.into());
            }
        };
        self.layer = Some(layer);
        let layer = self.layer.as_ref().expect("created layer retained");
        let identity = layer.identity()?;
        let record = BtrfsIdentityRecord {
            version: 1,
            transaction_id: self.transaction_id.clone(),
            name: layer.name.clone(),
            filesystem_id: identity.filesystem_id,
            tree_id: identity.tree_id,
            uuid: identity.uuid,
        };
        self.journal.publish_btrfs_identity_with(&record, publish)?;
        self.ready = true;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) unsafe fn prepare_fixture(
        &mut self,
        parent: &impl AsFd,
        name: &str,
        publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        unsafe { self.prepare_with(parent, name, &mut |_| Ok(()), publish) }
    }

    pub fn journal(&self) -> &ProtectedJournal {
        &self.journal
    }
    pub fn layer(&self) -> Option<&DescriptorBtrfsLayer> {
        self.layer.as_ref()
    }
    pub fn partial_layer(&self) -> Option<&DescriptorLayerPartial> {
        self.partial.as_ref()
    }
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// Create a journal-associated baseline beneath the retained layer parent.
    /// A failed attempt is not retryable and any partial state must be retained.
    ///
    /// # Safety
    /// Authenticate and protect the source, layer parent and journal, exclude
    /// source writers and mount changes, and preserve ambiguous publications.
    /// This does not authorize launch, deletion, or crash recovery.
    pub unsafe fn prepare_baseline(
        &mut self,
        source: &impl AsFd,
        name: &str,
    ) -> Result<(), PublishError> {
        // SAFETY: the caller accepts the same protected, quiescent scope.
        unsafe { self.prepare_baseline_with(source, name, &mut || Ok(()), &mut |_| Ok(())) }
    }

    unsafe fn prepare_baseline_with(
        &mut self,
        source: &impl AsFd,
        name: &str,
        after_create: &mut impl FnMut() -> io::Result<()>,
        publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.baseline_attempted {
            return Err(io::Error::other("baseline preparation already attempted").into());
        }
        self.baseline_attempted = true;
        let layer = self
            .layer
            .as_ref()
            .filter(|_| self.ready)
            .ok_or_else(|| io::Error::other("descriptor layer is not ready"))?;
        layer.identity()?;
        let parent = layer.parent.as_fd().try_clone_to_owned()?;
        self.baseline_parent = Some(parent);
        // SAFETY: the caller accepts the same protected, quiescent scope.
        unsafe {
            crate::storage_snapshot::prepare_baseline_at_with(
                source,
                self.baseline_parent.as_ref().expect("retained parent"),
                name,
                &mut self.journal,
                &self.transaction_id,
                after_create,
                publish,
            )
        }?;
        self.baseline_ready = true;
        Ok(())
    }

    /// Observe the associated baseline while retaining the exclusive owner.
    ///
    /// # Safety
    /// Protect all resources and resolve any ambiguous publication separately.
    pub(crate) unsafe fn baseline_fd(&self) -> io::Result<OwnedFd> {
        if !self.baseline_ready {
            return Err(io::Error::other("baseline preparation is not complete"));
        }
        let parent = self
            .baseline_parent
            .as_ref()
            .ok_or_else(|| io::Error::other("baseline parent is not retained"))?;
        // SAFETY: the caller accepts the protected-baseline obligations.
        unsafe {
            crate::storage_snapshot::open_baseline_fd_at_states(
                parent,
                &self.journal,
                &[State::Preparing],
            )
        }
    }

    pub(crate) fn ready_layer_mut(&mut self) -> Option<&mut DescriptorBtrfsLayer> {
        if self.ready {
            self.layer.as_mut()
        } else {
            None
        }
    }

    pub(crate) fn ready_parts(
        &mut self,
    ) -> Option<(&mut ProtectedJournal, &mut DescriptorBtrfsLayer)> {
        if !self.ready || !self.baseline_ready {
            return None;
        }
        Some((&mut self.journal, self.layer.as_mut()?))
    }
}

impl DescriptorBtrfsLayer {
    /// Observe the retained layer after verifying its name still denotes its handle.
    /// The caller must protect the parent, children and mount namespace.
    pub fn identity(&self) -> io::Result<crate::storage_snapshot::SubvolumeIdentity> {
        let current = fs::openat2(
            &self.parent,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        if !crate::overlay_mount::same_live_directory(&self.handle, &current)? {
            return Err(io::Error::other(
                "layer name no longer matches retained handle",
            ));
        }
        crate::storage_snapshot::subvolume_identity_fd(&self.handle)
    }

    pub(crate) fn open_layers(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        self.identity()?;
        let open = |name| {
            fs::openat2(
                &self.handle,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
        };
        Ok((open("upper")?, open("work")?))
    }

    pub(crate) fn is_mounted(&self) -> bool {
        self.mounted
    }
    pub(crate) fn set_mounted(&mut self, mounted: bool) {
        self.mounted = mounted;
    }
}

/// Prepared layer paths. The transaction does not mount or unmount anything.
#[derive(Debug)]
pub struct OverlayTransaction {
    directory: PathBuf,
    handle: OwnedFd,
    mounted: bool,
    btrfs_container: bool,
}

/// A preparing journal retained together with any successfully created layer.
/// Dropping this value never deletes storage or authorizes a launch.
#[must_use = "retain transaction state and independently resolve failures"]
pub struct PreparingStorageOwner {
    journal: ProtectedJournal,
    transaction_id: String,
    layer: Option<OverlayTransaction>,
    partial_layer: Option<PrepareError>,
    attempted: bool,
    ready: bool,
}

impl PreparingStorageOwner {
    /// Retain the protected journal before creating any storage.
    ///
    /// # Safety
    /// The caller must protect and authenticate the journal, exclude other
    /// writers, and retain independent recovery authority for partial state.
    pub unsafe fn new(journal: ProtectedJournal, transaction_id: String) -> Self {
        Self {
            journal,
            transaction_id,
            layer: None,
            partial_layer: None,
            attempted: false,
            ready: false,
        }
    }

    /// Create and bind a baseline and layer once, retaining the journal and
    /// any completed layer even when a later operation fails.
    ///
    /// # Safety
    /// The caller must meet the protected path, filesystem, quiescence and
    /// ambiguity obligations of the underlying snapshot and layer APIs.
    /// Failure can leave additional partial state that must be preserved.
    pub unsafe fn prepare(&mut self, source: &Path, parent: &Path) -> Result<(), PublishError> {
        // SAFETY: the caller accepts the same preparation obligations.
        unsafe {
            self.prepare_with(
                source,
                parent,
                &mut || Ok(()),
                &mut |_| Ok(()),
                &mut |_| Ok(()),
                &mut |_| Ok(()),
            )
        }
    }

    unsafe fn prepare_with(
        &mut self,
        source: &Path,
        parent: &Path,
        after_baseline: &mut impl FnMut() -> io::Result<()>,
        baseline_publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
        layer_create: &mut impl FnMut(&str) -> io::Result<()>,
        layer_publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.attempted {
            return Err(io::Error::other(
                "preparation already attempted; retain and inspect partial state",
            )
            .into());
        }
        self.attempted = true;
        // SAFETY: the caller accepts the same protected and quiescent scope.
        unsafe {
            crate::storage_snapshot::prepare_baseline_with(
                source,
                &parent.join("baseline"),
                &mut self.journal,
                &self.transaction_id,
                after_baseline,
                baseline_publish,
            )
        }?;
        // SAFETY: the caller protects the target parent and preserves partial results.
        let layer =
            match BtrfsOverlayStorage.prepare_named_retaining_with(parent, "overlay", layer_create)
            {
                Ok(layer) => layer,
                Err(error) => {
                    let report = match error.error.raw_os_error() {
                        Some(code) => io::Error::from_raw_os_error(code),
                        None => io::Error::new(error.error.kind(), error.error.to_string()),
                    };
                    self.partial_layer = Some(error);
                    return Err(report.into());
                }
            };
        self.layer = Some(layer);
        // SAFETY: the caller protects the journal and retained layer association.
        self.layer
            .as_ref()
            .expect("layer retained")
            .bind_btrfs_journal_with(&self.journal, &self.transaction_id, layer_publish)?;
        self.ready = true;
        Ok(())
    }

    /// Retained journal for a separately coordinated guardian handoff.
    pub fn journal(&self) -> &ProtectedJournal {
        &self.journal
    }

    /// Whether a layer handle has been retained, not whether preparation completed.
    pub fn has_layer(&self) -> bool {
        self.layer.is_some()
    }

    /// A failed layer creation and any retained partial path or handle.
    /// A handle does not authorize deletion or prove durable identity.
    pub fn partial_layer(&self) -> Option<&PrepareError> {
        self.partial_layer.as_ref()
    }

    /// Whether any preparation attempt has started, including failed attempts.
    pub fn attempted(&self) -> bool {
        self.attempted
    }

    /// Borrow the completed preparing state for a separately supervised launch.
    /// This does not authenticate the guardian or authorize payload execution.
    pub fn prepared_parts(&mut self) -> Option<(&mut ProtectedJournal, &mut OverlayTransaction)> {
        if !self.ready {
            return None;
        }
        Some((&mut self.journal, self.layer.as_mut()?))
    }
}

/// A read-only view of the upper directory held with its original transaction
/// and journal lock. This does not interpret OverlayFS whiteouts or prove that
/// writers and mounts have stopped.
pub struct RetainedUpper<'a> {
    upper: OwnedFd,
    _transaction: &'a OverlayTransaction,
    _journal: &'a ProtectedJournal,
}

/// A checked Btrfs overlay upper held with an exclusive journal borrow.
/// This view does not interpret overlay metadata or prove quiescence.
pub struct RetainedBtrfsUpper<'a> {
    upper: OwnedFd,
    _container: OwnedFd,
    _journal: &'a mut ProtectedJournal,
}

/// A checked baseline and overlay upper sharing one exclusive journal borrow.
/// This is not a merged view and does not interpret overlay metadata.
pub struct PairedInspection<'a> {
    baseline: OwnedFd,
    upper: OwnedFd,
    _container: OwnedFd,
    _journal: &'a mut ProtectedJournal,
}

/// Inspect both recorded layers for a failed or unresolved finalization.
///
/// # Safety
/// The caller must meet the requirements of [`inspect_failed_btrfs_overlay`]
/// and [`crate::storage_snapshot::inspect_failed_baseline`], including trusted
/// procfs, protected paths and independently established quiescence. Identity
/// checks do not prove ownership or authorize mounting, retry, or recovery.
///
/// ```compile_fail
/// # fn example(parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal) {
/// let view = unsafe { backwrap::storage::inspect_btrfs_pair(parent, journal) }.unwrap();
/// let _ = journal.head();
/// drop(view);
/// # }
/// ```
pub unsafe fn inspect_btrfs_pair<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<PairedInspection<'a>> {
    const STATES: &[State] = &[
        State::PreparingFailed,
        State::ActiveFailed,
        State::FailedRetained,
        State::Finalizing,
        State::FailedFinalizing,
        State::FinalizingFailed,
    ];
    // SAFETY: the caller accepts the same protected and quiescent scope.
    let baseline =
        unsafe { crate::storage_snapshot::open_baseline_at_states(parent, journal, STATES) }?;
    // SAFETY: both checked layers are protected under the same journal lock.
    let (container, upper) = unsafe { open_btrfs_overlay_at_states(parent, journal, STATES) }?;
    Ok(PairedInspection {
        baseline,
        upper,
        _container: container,
        _journal: journal,
    })
}

/// Inspect recorded layers after the owner of a preparing or active overlay
/// has been lost, or its execution outcome was recorded as unknown. The
/// recorded state does not establish what actually ran.
///
/// # Safety
/// The caller must independently stop all process and mount users, protect
/// the journal, storage, procfs and their ancestors, prevent changes, select
/// the intended filesystem and resolve ambiguous prior publications. Cloned
/// filesystems can duplicate identities. This observation does not establish
/// ownership, quiescence, execution outcome or crash recovery, interpret the
/// overlay, or authorize a mount, transition, retry, deletion or rollback.
///
/// ```compile_fail
/// # fn example(parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal) {
/// let view = unsafe { backwrap::storage::inspect_interrupted_btrfs_pair(parent, journal) }.unwrap();
/// let _ = journal.head();
/// drop(view);
/// # }
/// ```
pub unsafe fn inspect_interrupted_btrfs_pair<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<PairedInspection<'a>> {
    const STATES: &[State] = &[State::Preparing, State::Active, State::ExecutionUnknown];
    // SAFETY: the caller accepts the same protected, quiescent inspection scope.
    let baseline =
        unsafe { crate::storage_snapshot::open_baseline_at_states(parent, journal, STATES) }?;
    // SAFETY: both checked layers are protected under the same journal lock.
    let (container, upper) = unsafe { open_btrfs_overlay_at_states(parent, journal, STATES) }?;
    Ok(PairedInspection {
        baseline,
        upper,
        _container: container,
        _journal: journal,
    })
}

impl PairedInspection<'_> {
    /// Read one bounded regular file from the baseline.
    pub fn read_baseline(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        read_upper(&self.baseline, path, max_bytes)
    }

    /// Read one bounded regular file from the upper, without overlay interpretation.
    pub fn read_upper(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        read_upper(&self.upper, path, max_bytes)
    }
}

/// Reopen a journal-associated retained Btrfs overlay for bounded reads.
///
/// # Safety
/// The caller must protect the parent, journal, procfs and their ancestors,
/// select the intended filesystem, prevent mount and content changes, resolve
/// ambiguous publications and independently establish quiescence. Cloned
/// filesystems can duplicate identities. This does not authenticate ownership,
/// interpret overlay metadata or authorize recovery, deletion or rollback.
/// Filesystem reads can have side effects other than access-time updates.
///
/// ```compile_fail
/// # fn example(parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal) {
/// let view = unsafe { backwrap::storage::reopen_retained_btrfs_overlay(parent, journal) }.unwrap();
/// unsafe { journal.append(backwrap::transaction_record::State::RollbackPending) }.unwrap();
/// drop(view);
/// # }
/// ```
pub unsafe fn reopen_retained_btrfs_overlay<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<RetainedBtrfsUpper<'a>> {
    // SAFETY: this wrapper retains the caller's inspection obligations.
    unsafe { reopen_btrfs_overlay_at_states(parent, journal, &[State::Retained]) }
}

/// Inspect the upper of a failed preparation, active or retained Btrfs overlay
/// without changing its state.
///
/// # Safety
/// The caller must meet all requirements of [`reopen_retained_btrfs_overlay`],
/// independently establish that every process and mount user has stopped, and
/// preserve the failed journal and storage for a separately authorized recovery.
/// This view is not proof of quiescence and does not authorize retries, deletion,
/// rollback, or interpretation of OverlayFS metadata.
pub unsafe fn inspect_failed_btrfs_overlay<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<RetainedBtrfsUpper<'a>> {
    // SAFETY: the caller accepts the same protected, quiescent inspection scope.
    unsafe {
        reopen_btrfs_overlay_at_states(
            parent,
            journal,
            &[
                State::PreparingFailed,
                State::ActiveFailed,
                State::FailedRetained,
            ],
        )
    }
}

/// Inspect the upper of an overlay whose finalization remains unresolved.
/// This preserves the journal state and does not infer the unmount outcome.
///
/// # Safety
/// The caller must meet all requirements of [`reopen_retained_btrfs_overlay`],
/// independently establish that every process and mount user has stopped, and
/// preserve the journal and storage for a separately authorized recovery.
/// This view is not proof of quiescence and does not authorize retries, deletion,
/// rollback, or interpretation of OverlayFS metadata.
pub unsafe fn inspect_finalizing_btrfs_overlay<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<RetainedBtrfsUpper<'a>> {
    // SAFETY: the caller accepts the same protected, quiescent inspection scope.
    unsafe {
        reopen_btrfs_overlay_at_states(
            parent,
            journal,
            &[
                State::Finalizing,
                State::FailedFinalizing,
                State::FinalizingFailed,
            ],
        )
    }
}

unsafe fn reopen_btrfs_overlay_at_states<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
    expected: &[State],
) -> io::Result<RetainedBtrfsUpper<'a>> {
    // SAFETY: the caller accepts the protected and quiescent inspection scope.
    let (container, upper) = unsafe { open_btrfs_overlay_at_states(parent, journal, expected) }?;
    Ok(RetainedBtrfsUpper {
        upper,
        _container: container,
        _journal: journal,
    })
}

unsafe fn open_btrfs_overlay_at_states(
    parent: &Path,
    journal: &ProtectedJournal,
    expected: &[State],
) -> io::Result<(OwnedFd, OwnedFd)> {
    if !parent.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Btrfs parent must be absolute",
        ));
    }
    let head = journal
        .head()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
    if head.backend != Backend::BtrfsOverlay || !expected.contains(&head.state) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal does not describe the expected Btrfs overlay state",
        ));
    }
    let recorded = journal.btrfs_identity()?;
    let root = fs::openat2(
        fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let container = fs::openat2(
        &root,
        &recorded.name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    let observed = crate::storage_snapshot::subvolume_identity_fd(&container)?;
    if observed.filesystem_id != recorded.filesystem_id
        || observed.tree_id != recorded.tree_id
        || observed.uuid != recorded.uuid
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Btrfs overlay identity does not match journal",
        ));
    }
    let upper = fs::openat2(
        &container,
        "upper",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    Ok((container, upper))
}

impl RetainedBtrfsUpper<'_> {
    /// Read a bounded regular file; see `RetainedUpper::read_file`.
    pub fn read_file(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        read_upper(&self.upper, path, max_bytes)
    }
}

impl RetainedUpper<'_> {
    /// Read a regular file beneath the upper directory without following
    /// symlinks, crossing mounts or updating access time. Requires a trusted
    /// procfs mounted at /proc and permission for O_NOATIME. Filesystems with
    /// other read side effects are unsupported. Overlay metadata is not interpreted.
    pub fn read_file(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        read_upper(&self.upper, path, max_bytes)
    }
}

pub(crate) fn read_upper(upper: &OwnedFd, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    if max_bytes > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "read limit exceeds 16 MiB",
        ));
    }
    let inspected = fs::openat2(
        upper,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    if fs::FileType::from_raw_mode(fs::fstat(&inspected)?.st_mode) != fs::FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "entry is not a regular file",
        ));
    }
    // Opening the already-inspected inode avoids a replacement race and
    // ensures a FIFO or device is never opened for reading.
    read_inspected(&inspected, Path::new("/proc/self/fd"), max_bytes)
}

fn read_inspected(inspected: &OwnedFd, proc_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let proc = fs::open(
        proc_path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fs::fstatfs(&proc)?.f_type as u64 != libc::PROC_SUPER_MAGIC as u64 {
        return Err(io::Error::other(
            "trusted procfs is required for retained inspection",
        ));
    }
    let file = fs::openat(
        &proc,
        inspected.as_raw_fd().to_string(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOATIME | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let expected = fs::fstat(inspected)?;
    let actual = fs::fstat(&file)?;
    if actual.st_dev != expected.st_dev
        || actual.st_ino != expected.st_ino
        || fs::FileType::from_raw_mode(actual.st_mode) != fs::FileType::RegularFile
    {
        return Err(io::Error::other("procfs reopened a different file"));
    }
    let file = std::fs::File::from(file);
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds read limit",
        ));
    }
    Ok(bytes)
}

impl StorageBackend for OverlayStorage {
    fn prepare(&self, parent: &Path) -> Result<OverlayTransaction, PrepareError> {
        self.prepare_with(parent, &mut |_| Ok(()))
    }
}

impl OverlayStorage {
    fn prepare_with(
        &self,
        parent: &Path,
        inject: &mut impl FnMut(&str) -> io::Result<()>,
    ) -> Result<OverlayTransaction, PrepareError> {
        // Retain the name before any fallible setup; never silently remove
        // partial state after creation.
        let temporary = tempfile::Builder::new()
            .prefix("backwrap-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(|error| PrepareError {
                error,
                partial_directory: None,
                partial_handle: None,
            })?;
        let directory = temporary.keep();
        let mut handle = None;
        let setup = (|| -> io::Result<()> {
            inject("created")?;
            handle = Some(fs::open(
                &directory,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let directory_handle = handle.as_ref().expect("directory was just opened");
            fs::fchmod(directory_handle, Mode::from_bits_truncate(0o700))?;
            inject("opened")?;
            for name in ["upper", "work"] {
                fs::mkdirat(directory_handle, name, Mode::from_bits_truncate(0o700))?;
                inject(name)?;
            }
            Ok(())
        })();
        if let Err(error) = setup {
            return Err(PrepareError {
                error,
                partial_directory: Some(directory),
                partial_handle: handle,
            });
        }
        Ok(OverlayTransaction {
            directory,
            handle: handle.expect("successful preparation opened the directory"),
            mounted: false,
            btrfs_container: false,
        })
    }
}

impl BtrfsOverlayStorage {
    /// Create a Btrfs layer beneath a retained parent directory.
    ///
    /// # Safety
    /// Authenticate and protect the parent, children and mounts, preserve all
    /// partial state on failure, and independently resolve recovery. A live
    /// descriptor is not durable identity or permission to delete.
    pub unsafe fn prepare_at(
        &self,
        parent: &impl AsFd,
        name: &str,
    ) -> Result<DescriptorBtrfsLayer, DescriptorLayerError> {
        // SAFETY: the caller accepts the same protected parent obligations.
        unsafe { self.prepare_at_with(parent, name, &mut |_| Ok(())) }
    }

    unsafe fn prepare_at_with(
        &self,
        parent: &impl AsFd,
        name: &str,
        inject: &mut impl FnMut(&str) -> io::Result<()>,
    ) -> Result<DescriptorBtrfsLayer, DescriptorLayerError> {
        let fail = |error| DescriptorLayerError {
            error,
            partial: None,
        };
        let parent = parent.as_fd().try_clone_to_owned().map_err(fail)?;
        let mut created = false;
        let mut handle = None;
        if let Err(error) = create_btrfs_layer_at(&parent, name, inject, &mut created, &mut handle)
        {
            return Err(DescriptorLayerError {
                error,
                partial: created.then(|| DescriptorLayerPartial {
                    parent,
                    name: name.into(),
                    handle,
                }),
            });
        }
        Ok(DescriptorBtrfsLayer {
            parent,
            name: name.into(),
            handle: handle.expect("successful setup retains handle"),
            mounted: false,
        })
    }

    /// Create a named, private Btrfs container and its upper/work directories.
    ///
    /// # Safety
    /// The caller must exclusively protect the absolute parent and its
    /// ancestors, select the intended filesystem and prevent mount changes.
    /// Failure can leave a partial subvolume; preserve it for inspection. This
    /// returns any created path or opened handle in the underlying
    /// [`PrepareError`] carried by the returned I/O error. It does not journal,
    /// mount, prove ownership or authorize deletion.
    pub unsafe fn prepare_named(
        &self,
        parent: &Path,
        name: &str,
    ) -> io::Result<OverlayTransaction> {
        self.prepare_named_retaining_with(parent, name, &mut |_| Ok(()))
            .map_err(io::Error::from)
    }

    #[cfg(test)]
    pub(crate) fn prepare_named_with(
        &self,
        parent: &Path,
        name: &str,
        inject: &mut impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<OverlayTransaction> {
        self.prepare_named_retaining_with(parent, name, inject)
            .map_err(io::Error::from)
    }

    pub(crate) fn prepare_named_retaining_with(
        &self,
        parent: &Path,
        name: &str,
        inject: &mut impl FnMut(&str) -> io::Result<()>,
    ) -> Result<OverlayTransaction, PrepareError> {
        let mut created = false;
        let mut handle = None;
        let result = self.prepare_named_inner(parent, name, inject, &mut created, &mut handle);
        result.map_err(|error| PrepareError {
            error,
            partial_directory: created.then(|| parent.join(name)),
            partial_handle: handle,
        })
    }

    fn prepare_named_inner(
        &self,
        parent: &Path,
        name: &str,
        inject: &mut impl FnMut(&str) -> io::Result<()>,
        created: &mut bool,
        retained: &mut Option<OwnedFd>,
    ) -> io::Result<OverlayTransaction> {
        if !parent.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Btrfs container requires an absolute parent and simple name",
            ));
        }
        let parent_fd = fs::openat2(
            fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        create_btrfs_layer_at(&parent_fd, name, inject, created, retained)?;
        Ok(OverlayTransaction {
            directory: parent.join(name),
            handle: retained
                .take()
                .expect("successful preparation retained handle"),
            mounted: false,
            btrfs_container: true,
        })
    }
}

fn create_btrfs_layer_at(
    parent: &impl AsFd,
    name: &str,
    inject: &mut impl FnMut(&str) -> io::Result<()>,
    created: &mut bool,
    retained: &mut Option<OwnedFd>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Btrfs ioctl encoding is unsupported on this architecture",
        ));
    }
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Btrfs container requires a simple name",
        ));
    }
    if fs::fstatfs(parent)?.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Btrfs container parent must be on Btrfs",
        ));
    }
    #[repr(C)]
    struct CreateArgs {
        fd: i64,
        transid: u64,
        flags: u64,
        unused: [u64; 4],
        name: [u8; 4040],
    }
    let mut args = CreateArgs {
        fd: 0,
        transid: 0,
        flags: 0,
        unused: [0; 4],
        name: [0; 4040],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    const _: () = assert!(std::mem::size_of::<CreateArgs>() == 4096);
    // SAFETY: args is the initialized Linux BTRFS_IOC_SUBVOL_CREATE_V2 ABI.
    if unsafe {
        libc::ioctl(
            parent.as_fd().as_raw_fd(),
            0x5000_9418_u64 as libc::c_ulong,
            &args,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    *created = true;
    inject("created")?;
    let handle = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    *retained = Some(handle);
    let handle = retained.as_ref().expect("created handle retained");
    crate::storage_snapshot::subvolume_identity_fd(handle)?;
    fs::fchmod(handle, Mode::from_bits_truncate(0o700))?;
    for child in ["upper", "work"] {
        fs::mkdirat(handle, child, Mode::from_bits_truncate(0o700))?;
        inject(child)?;
    }
    Ok(())
}

impl OverlayTransaction {
    pub(crate) fn check_btrfs_journal(&self, journal: &ProtectedJournal) -> io::Result<()> {
        if !self.btrfs_container || self.mounted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an unmounted Btrfs overlay container is required",
            ));
        }
        let head = journal.head()?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "transaction journal is empty")
        })?;
        if head.backend != Backend::BtrfsOverlay || head.state != State::Preparing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal is not preparing a Btrfs overlay",
            ));
        }
        let recorded = journal.btrfs_identity()?;
        let name = self
            .directory
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid container name"))?;
        let _layers = self.open_layers()?;
        let observed = crate::storage_snapshot::subvolume_identity_fd(&self.handle)?;
        if recorded.name != name
            || recorded.filesystem_id != observed.filesystem_id
            || recorded.tree_id != observed.tree_id
            || recorded.uuid != observed.uuid
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs overlay identity does not match journal",
            ));
        }
        Ok(())
    }

    /// Associate this actual Btrfs overlay container with a preparing journal.
    /// No-clobber publication can report an ambiguous post-publication sync
    /// failure; preserve the container and inspect the journal in that case.
    ///
    /// # Safety
    /// The caller must protect the container, journal and ancestors, select
    /// the intended filesystem, prevent mount or path changes, resolve prior
    /// ambiguous publications and ensure the journal identifies this intended
    /// transaction. This is not authentication or permission to delete data.
    pub unsafe fn bind_btrfs_journal(
        &self,
        journal: &ProtectedJournal,
        transaction_id: &str,
    ) -> Result<(), PublishError> {
        self.bind_btrfs_journal_with(journal, transaction_id, &mut |_| Ok(()))
    }

    pub(crate) fn bind_btrfs_journal_with(
        &self,
        journal: &ProtectedJournal,
        transaction_id: &str,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if !self.btrfs_container || self.mounted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an unmounted Btrfs overlay container is required",
            )
            .into());
        }
        let head = journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal does not identify a preparing Btrfs overlay",
            )
            .into());
        }
        // Check the protected path still denotes this handle and its layers.
        let _layers = self.open_layers()?;
        let identity = crate::storage_snapshot::subvolume_identity_fd(&self.handle)?;
        let name = self
            .directory
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid container name"))?;
        let record = BtrfsIdentityRecord {
            version: 1,
            transaction_id: transaction_id.into(),
            name: name.into(),
            filesystem_id: identity.filesystem_id,
            tree_id: identity.tree_id,
            uuid: identity.uuid,
        };
        journal.publish_btrfs_identity_with(&record, inject)
    }

    /// Open a retained upper directory while the original transaction and its
    /// journal lock are held. No storage is modified by this method.
    ///
    /// # Safety
    /// The caller must ensure this journal belongs to this transaction, resolve
    /// ambiguous journal writes, keep all paths private and stable, and stop
    /// all writers and mounts before interpreting the data. Procfs and its
    /// ancestors must remain trusted and stable while reading. A journal entry
    /// is not proof of those conditions or durable identity after owner exit.
    pub unsafe fn inspect_retained<'a>(
        &'a self,
        journal: &'a ProtectedJournal,
        transaction_id: &str,
    ) -> io::Result<RetainedUpper<'a>> {
        if self.mounted {
            return Err(io::Error::other("overlay layer is still mounted"));
        }
        let head = journal.head()?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "transaction journal is empty")
        })?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::Overlay
            || head.state != State::Retained
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transaction journal does not identify a retained overlay",
            ));
        }
        let (upper, _work) = self.open_layers()?;
        Ok(RetainedUpper {
            upper,
            _transaction: self,
            _journal: journal,
        })
    }

    /// Open the prepared upper and work directories relative to the retained
    /// transaction descriptor. The caller must still keep their names and
    /// contents protected against uncooperative mutation.
    pub(crate) fn open_layers(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        use std::os::unix::fs::MetadataExt;
        let current = fs::openat2(
            fs::CWD,
            &self.directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let stored = fs::fstat(&self.handle)?;
        let path = std::fs::metadata(&self.directory)?;
        let opened = fs::fstat(&current)?;
        if opened.st_dev != stored.st_dev
            || opened.st_ino != stored.st_ino
            || path.dev() != opened.st_dev
            || path.ino() != opened.st_ino
        {
            return Err(io::Error::other("transaction directory was replaced"));
        }
        let open = |name| {
            fs::openat2(
                &current,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
        };
        Ok((open("upper")?, open("work")?))
    }

    /// Transaction directory, which the caller must keep inaccessible to the workload.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Writable overlay layer.
    pub fn upper(&self) -> PathBuf {
        self.directory.join("upper")
    }

    /// Overlay work directory, on the same filesystem as the upper layer.
    pub fn work(&self) -> PathBuf {
        self.directory.join("work")
    }

    /// Delete layer contents after all processes have exited and mounts are gone.
    ///
    /// This does not prove quiescence. It refuses to cross mount points or follow
    /// symbolic links, and reports errors rather than silently abandoning data.
    /// Failure may leave partially deleted contents. The handle remains available
    /// so the caller can address the failure and retry.
    pub fn discard(&mut self) -> io::Result<()> {
        if self.btrfs_container {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Btrfs container cleanup is not implemented; preserve it",
            ));
        }
        if self.mounted {
            return Err(io::Error::other(
                "overlay mount is active; unmount before discard",
            ));
        }
        // The parent must remain trusted; compare identity before removing the name.
        let metadata = std::fs::symlink_metadata(&self.directory)?;
        use std::os::unix::fs::MetadataExt;
        let opened = fs::fstat(&self.handle)?;
        if !metadata.is_dir() || metadata.dev() != opened.st_dev || metadata.ino() != opened.st_ino
        {
            return Err(io::Error::other(
                "transaction directory was replaced; preserving it",
            ));
        }
        clear_directory(&self.handle)?;
        std::fs::remove_dir(&self.directory)
    }

    pub(crate) fn set_mounted(&mut self, mounted: bool) {
        self.mounted = mounted;
    }

    pub(crate) fn is_mounted(&self) -> bool {
        self.mounted
    }
}

fn clear_directory(directory: &impl AsFd) -> io::Result<()> {
    let entries = Dir::read_from(directory)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        match fs::openat2(
            directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(child) => {
                clear_directory(&child)?;
                fs::unlinkat(directory, name, AtFlags::REMOVEDIR)?;
            }
            Err(error)
                if error == rustix::io::Errno::NOTDIR || error == rustix::io::Errno::LOOP =>
            {
                fs::unlinkat(directory, name, AtFlags::empty())?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_layer_rejects_bad_names_before_creation() {
        let parent = tempfile::tempdir().unwrap();
        let handle = std::fs::File::open(parent.path()).unwrap();
        for name in ["", ".", "..", "a/b", "/absolute", "with space"] {
            // SAFETY: name validation rejects these before creation.
            let error = unsafe { BtrfsOverlayStorage.prepare_at(&handle, name) }.unwrap_err();
            assert_eq!(error.error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.partial.is_none());
        }
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem"]
    fn descriptor_owner_retains_layer_across_publication_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Record, Stage};
        let parent = tempfile::Builder::new()
            .prefix("descriptor-owner-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        for (index, failure) in [None, Some(Stage::Write), Some(Stage::DirectorySync)]
            .into_iter()
            .enumerate()
        {
            let root = parent.path().join(format!("case-{index}"));
            std::fs::create_dir(&root)?;
            let journal_path = root.join("journal");
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            // SAFETY: this test owns and protects the journal and storage.
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            // SAFETY: this isolated test owns the journal.
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "task".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }?;
            let layer_parent = root.join("layers");
            std::fs::create_dir(&layer_parent)?;
            let directory = std::fs::File::open(&layer_parent)?;
            let renamed = root.join("renamed-layers");
            std::fs::rename(&layer_parent, &renamed)?;
            std::fs::create_dir(&layer_parent)?;
            // SAFETY: journal, parent and mount namespace are test-owned.
            let mut owner = unsafe { DescriptorStorageOwner::new(journal, "task".into()) };
            // SAFETY: this test protects the descriptor and retains all failures.
            let result = unsafe {
                owner.prepare_with(&directory, "overlay", &mut |_| Ok(()), &mut |stage| {
                    if Some(stage) == failure {
                        Err(io::Error::other("injected publication failure"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert_eq!(result.is_ok(), failure.is_none());
            assert_eq!(owner.is_ready(), failure.is_none());
            let identity = owner
                .layer()
                .expect("created layer remains retained")
                .identity()?;
            assert!(renamed.join("overlay/upper").is_dir());
            assert!(!layer_parent.join("overlay").exists());
            if failure != Some(Stage::Write) {
                let record = owner.journal().btrfs_identity()?;
                assert_eq!(record.uuid, identity.uuid);
            }
            // SAFETY: retry is rejected without modifying the retained layer.
            assert!(unsafe { owner.prepare(&directory, "another") }.is_err());
            assert!(!renamed.join("another").exists());
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem"]
    fn descriptor_owner_rejects_ambiguous_baseline_publication()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Record, Stage};
        let parent = tempfile::Builder::new()
            .prefix("descriptor-baseline-owner-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        for (index, failure) in [Stage::Write, Stage::DirectorySync].into_iter().enumerate() {
            let root = parent.path().join(format!("case-{index}"));
            std::fs::create_dir(&root)?;
            let source = root.join("source");
            assert!(
                std::process::Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            let journal_path = root.join("journal");
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "task".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }?;
            let parent_fd = std::fs::File::open(&root)?;
            let source_fd = std::fs::File::open(&source)?;
            let mut owner = unsafe { DescriptorStorageOwner::new(journal, "task".into()) };
            unsafe { owner.prepare(&parent_fd, "overlay") }?;
            let error = unsafe {
                owner.prepare_baseline_with(&source_fd, "baseline", &mut || Ok(()), &mut |stage| {
                    if stage == failure {
                        Err(io::Error::other("injected publication failure"))
                    } else {
                        Ok(())
                    }
                })
            }
            .unwrap_err();
            assert_eq!(
                matches!(error, PublishError::PublishedButNotDurable(_)),
                failure == Stage::DirectorySync
            );
            assert!(root.join("baseline").is_dir());
            assert!(owner.layer().is_some());
            assert!(unsafe { owner.baseline_fd() }.is_err());
            assert!(unsafe { owner.prepare_baseline(&source_fd, "other") }.is_err());
            assert!(!root.join("other").exists());
            assert_eq!(
                owner.journal().baseline_identity().is_ok(),
                failure == Stage::DirectorySync
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem"]
    fn descriptor_layer_retains_parent_and_partial_creation() -> io::Result<()> {
        let root = tempfile::Builder::new()
            .prefix("layer-fd-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let original = root.path().join("parent");
        let retained = root.path().join("retained");
        std::fs::create_dir(&original)?;
        let parent = std::fs::File::open(&original)?;
        std::fs::rename(&original, &retained)?;
        std::fs::create_dir(&original)?;
        // SAFETY: this test owns and protects the disposable parent and children.
        let layer = unsafe { BtrfsOverlayStorage.prepare_at(&parent, "layer") }
            .map_err(|error| error.error)?;
        assert!(layer.identity().is_ok());
        assert!(retained.join("layer/upper").is_dir());
        assert!(!original.join("layer").exists());
        // SAFETY: duplicate creation cannot replace the existing subvolume.
        let duplicate = unsafe { BtrfsOverlayStorage.prepare_at(&parent, "layer") }.unwrap_err();
        assert!(duplicate.partial.is_none());
        // SAFETY: this guest controls the injected failure and retains partial state.
        let partial = unsafe {
            BtrfsOverlayStorage.prepare_at_with(&parent, "partial", &mut |stage| {
                if stage == "created" {
                    Err(io::Error::other("injected failure"))
                } else {
                    Ok(())
                }
            })
        }
        .unwrap_err()
        .partial
        .expect("created parent and name retained");
        assert_eq!(partial.name, "partial");
        assert!(partial.handle.is_none());
        let opened = fs::openat2(
            &partial.parent,
            partial.name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        assert!(crate::storage_snapshot::subvolume_identity_fd(&opened).is_ok());
        for stage in ["upper", "work"] {
            let name = format!("partial-{stage}");
            // SAFETY: this guest owns the parent and preserves every partial layer.
            let partial = unsafe {
                BtrfsOverlayStorage.prepare_at_with(&parent, &name, &mut |current| {
                    if current == stage {
                        Err(io::Error::other("injected failure"))
                    } else {
                        Ok(())
                    }
                })
            }
            .unwrap_err()
            .partial
            .expect("created parent, name and opened handle retained");
            assert_eq!(partial.name, name);
            let handle = partial.handle.as_ref().expect("opened layer retained");
            let current = fs::openat2(
                &partial.parent,
                partial.name.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )?;
            assert!(crate::overlay_mount::same_live_directory(handle, &current)?);
            assert!(retained.join(&name).join("upper").is_dir());
            assert_eq!(retained.join(&name).join("work").is_dir(), stage == "work");
        }
        std::fs::rename(retained.join("layer"), retained.join("old-layer"))?;
        std::fs::create_dir(retained.join("layer"))?;
        assert!(layer.identity().is_err());
        Ok(())
    }

    #[test]
    fn preparation_failures_preserve_partial_directory() -> io::Result<()> {
        for fail_at in ["created", "opened", "upper", "work"] {
            let parent = tempfile::tempdir()?;
            let result = OverlayStorage.prepare_with(parent.path(), &mut |stage| {
                if stage == fail_at {
                    Err(io::Error::other("injected preparation failure"))
                } else {
                    Ok(())
                }
            });
            let error = result.unwrap_err();
            let entries = std::fs::read_dir(parent.path())?.collect::<io::Result<Vec<_>>>()?;
            assert_eq!(entries.len(), 1, "{fail_at}");
            let path = entries[0].path();
            assert_eq!(error.partial_directory.as_ref(), Some(&path));
            assert_eq!(error.partial_handle.is_some(), fail_at != "created");
            if let Some(handle) = &error.partial_handle {
                let observed = fs::fstat(handle)?;
                let current = fs::lstat(&path)?;
                assert_eq!(
                    (observed.st_dev, observed.st_ino),
                    (current.st_dev, current.st_ino)
                );
            }
            assert!(path.is_dir());
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                path.join("upper").exists(),
                matches!(fail_at, "upper" | "work")
            );
            assert_eq!(path.join("work").exists(), fail_at == "work");
        }
        Ok(())
    }

    #[test]
    fn concurrent_partial_preparations_return_distinct_paths() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let path = parent.path().to_owned();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    OverlayStorage
                        .prepare_with(&path, &mut |stage| {
                            if stage == "created" {
                                barrier.wait();
                                Err(io::Error::other("injected"))
                            } else {
                                Ok(())
                            }
                        })
                        .unwrap_err()
                })
            })
            .collect();
        let mut paths = Vec::new();
        for thread in threads {
            paths.push(thread.join().unwrap().partial_directory.unwrap());
        }
        assert_ne!(paths[0], paths[1]);
        assert!(paths.iter().all(|path| path.is_dir()));
        Ok(())
    }

    #[test]
    fn partial_handle_survives_path_replacement_and_error_conversion() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let error = OverlayStorage
            .prepare_with(parent.path(), &mut |stage| {
                if stage == "upper" {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        let path = error.partial_directory.as_ref().unwrap();
        let original = fs::fstat(error.partial_handle.as_ref().unwrap())?;
        let renamed = parent.path().join("renamed");
        std::fs::rename(path, &renamed)?;
        std::fs::create_dir(path)?;
        let replacement = fs::lstat(path)?;
        assert_ne!(
            (original.st_dev, original.st_ino),
            (replacement.st_dev, replacement.st_ino)
        );
        let wrapped: io::Error = error.into();
        let retained = wrapped
            .get_ref()
            .unwrap()
            .downcast_ref::<PrepareError>()
            .unwrap();
        let held = fs::fstat(retained.partial_handle.as_ref().unwrap())?;
        let moved = fs::lstat(&renamed)?;
        assert_eq!((held.st_dev, held.st_ino), (moved.st_dev, moved.st_ino));
        Ok(())
    }
    use crate::transaction_record::Record;

    #[test]
    fn btrfs_container_rejects_bad_names_and_non_btrfs() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        for name in ["", ".", "..", "../escape", "nested/name"] {
            // SAFETY: this test owns the temporary directory.
            assert!(unsafe { BtrfsOverlayStorage.prepare_named(parent.path(), name) }.is_err());
        }
        // SAFETY: this test owns the temporary directory; non-Btrfs is rejected.
        assert!(unsafe { BtrfsOverlayStorage.prepare_named(parent.path(), "volume") }.is_err());
        assert!(!parent.path().join("volume").exists());
        Ok(())
    }
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    #[ignore = "requires a disposable Btrfs guest"]
    fn preparing_owner_retains_partial_storage_at_each_failure_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::Stage;
        let parent = tempfile::Builder::new()
            .prefix("backwrap-preparing-faults-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let stages = [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ];
        let mut cases = vec![
            ("baseline-created", None),
            ("created", None),
            ("upper", None),
            ("work", None),
        ];
        cases.extend(
            stages
                .into_iter()
                .map(|stage| ("baseline-publish", Some(stage))),
        );
        cases.extend(
            stages
                .into_iter()
                .map(|stage| ("layer-publish", Some(stage))),
        );
        for (index, (case, fail_stage)) in cases.into_iter().enumerate() {
            let root = parent.path().join(format!("case-{index}"));
            std::fs::create_dir(&root)?;
            let source = root.join("source");
            assert!(
                std::process::Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            let journal_path = root.join("journal");
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "task".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }?;
            let mut owner = unsafe { PreparingStorageOwner::new(journal, "task".into()) };
            let fault = || io::Error::other("injected preparation failure");
            let error = unsafe {
                owner.prepare_with(
                    &source,
                    &root,
                    &mut || {
                        if case == "baseline-created" {
                            Err(fault())
                        } else {
                            Ok(())
                        }
                    },
                    &mut |at| {
                        if case == "baseline-publish" && Some(at) == fail_stage {
                            Err(fault())
                        } else {
                            Ok(())
                        }
                    },
                    &mut |at| if case == at { Err(fault()) } else { Ok(()) },
                    &mut |at| {
                        if case == "layer-publish" && Some(at) == fail_stage {
                            Err(fault())
                        } else {
                            Ok(())
                        }
                    },
                )
            }
            .unwrap_err();
            let published = matches!(fail_stage, Some(Stage::DirectorySync | Stage::StagingSync));
            assert_eq!(
                matches!(error, PublishError::PublishedButNotDurable(_)),
                published,
                "case {index}"
            );
            assert!(owner.attempted());
            assert!(owner.prepared_parts().is_none());
            assert_eq!(owner.has_layer(), case == "layer-publish");
            let partial = owner.partial_layer();
            if matches!(case, "created" | "upper" | "work") {
                let partial = partial.expect("partial layer is retained");
                assert_eq!(
                    partial.partial_directory.as_deref(),
                    Some(root.join("overlay").as_path())
                );
                assert_eq!(partial.partial_handle.is_some(), case != "created");
                if let Some(handle) = &partial.partial_handle {
                    use std::os::unix::fs::MetadataExt;
                    let opened = std::fs::File::from(handle.try_clone()?).metadata()?;
                    let path = std::fs::metadata(root.join("overlay"))?;
                    assert_eq!((opened.dev(), opened.ino()), (path.dev(), path.ino()));
                }
            } else {
                assert!(partial.is_none());
            }
            assert!(root.join("baseline").exists());
            let baseline_visible =
                case != "baseline-created" && (case != "baseline-publish" || published);
            assert_eq!(
                journal_path.join("baseline-identity.json").exists(),
                baseline_visible,
                "case {index}"
            );
            assert_eq!(
                journal_path.join("btrfs-identity.json").exists(),
                case == "layer-publish" && published,
                "case {index}"
            );
            assert_eq!(
                root.join("overlay").exists(),
                matches!(case, "created" | "upper" | "work" | "layer-publish")
            );
            assert!(unsafe { owner.prepare(&source, &root) }.is_err());
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        }
        Ok(())
    }

    #[test]
    fn preparing_owner_retains_journal_after_failed_attempt()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively protects its synthetic journal.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "task".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let mut owner = unsafe { PreparingStorageOwner::new(journal, "wrong".into()) };
        assert!(!owner.attempted());
        assert!(owner.prepared_parts().is_none());
        assert!(unsafe { owner.prepare(&parent.path().join("missing"), parent.path()) }.is_err());
        assert!(owner.attempted());
        assert!(!owner.has_layer());
        assert!(owner.prepared_parts().is_none());
        assert!(unsafe { owner.prepare(&parent.path().join("missing"), parent.path()) }.is_err());
        assert_eq!(owner.journal().head()?.unwrap().state, State::Preparing);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        assert!(!parent.path().join("baseline").exists());
        Ok(())
    }

    #[test]
    fn ordinary_overlay_cannot_bind_btrfs_journal() -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test owns the journal and layer paths.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let layer = OverlayStorage.prepare(parent.path())?;
        let record = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this test owns the synthetic journal.
        unsafe { journal.initialize(&record) }?;
        // SAFETY: ordinary overlays must be rejected before publication.
        assert!(unsafe { layer.bind_btrfs_journal(&journal, "task") }.is_err());
        assert!(!root.join("btrfs-identity.json").exists());
        assert!(layer.directory().exists());
        Ok(())
    }

    #[test]
    fn retained_inspection_requires_matching_journal_and_live_layer()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the temporary paths.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let mut layer = OverlayStorage.prepare(parent.path())?;
        std::fs::write(layer.upper().join("file"), b"changed")?;
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(layer.upper().join("file"))?;
        file.set_times(std::fs::FileTimes::new().set_accessed(std::time::UNIX_EPOCH))?;
        let before = std::fs::metadata(layer.upper().join("file"))?;
        // SAFETY: the test owns both journal and layer.
        assert!(unsafe { layer.inspect_retained(&journal, "task") }.is_err());
        let record = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::Overlay,
            state: State::Preparing,
        };
        // SAFETY: this is a synthetic journal, exclusively owned by the test.
        unsafe { journal.initialize(&record) }?;
        for state in [State::Active, State::Finalizing, State::Retained] {
            // SAFETY: the test controls all synthetic state transitions.
            unsafe { journal.append(state) }?;
        }
        // SAFETY: this test owns and has quiesced the synthetic transaction.
        assert!(unsafe { layer.inspect_retained(&journal, "wrong") }.is_err());
        // SAFETY: this test owns and has quiesced the synthetic transaction.
        let view = unsafe { layer.inspect_retained(&journal, "task") }?;
        assert_eq!(view.read_file(Path::new("file"), 7)?, b"changed");
        let after = std::fs::metadata(layer.upper().join("file"))?;
        assert_eq!(
            (before.atime(), before.atime_nsec()),
            (after.atime(), after.atime_nsec())
        );
        assert!(view.read_file(Path::new("file"), 6).is_err());
        assert!(view.read_file(Path::new("../file"), 7).is_err());
        assert!(
            view.read_file(Path::new("file"), 16 * 1024 * 1024 + 1)
                .is_err()
        );
        symlink("file", layer.upper().join("link"))?;
        assert!(view.read_file(Path::new("link"), 7).is_err());
        let fifo = layer.upper().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            fs::FileType::Fifo,
            Mode::from_bits_truncate(0o600),
            0,
        )?;
        assert!(view.read_file(Path::new("fifo"), 7).is_err());
        drop(view);
        layer.set_mounted(true);
        // SAFETY: the mounted state is only simulated in this isolated test.
        assert!(unsafe { layer.inspect_retained(&journal, "task") }.is_err());
        layer.set_mounted(false);
        let upper = layer.upper();
        let moved = layer.directory().join("saved");
        std::fs::rename(&upper, &moved)?;
        symlink(&moved, &upper)?;
        // SAFETY: paths are test-owned; the symlink must be rejected.
        assert!(unsafe { layer.inspect_retained(&journal, "task") }.is_err());
        std::fs::remove_file(&upper)?;
        std::fs::rename(&moved, &upper)?;
        layer.discard()?;
        Ok(())
    }

    #[test]
    fn retained_read_rejects_missing_or_non_procfs() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let path = parent.path().join("file");
        std::fs::write(&path, b"evidence")?;
        let fd = fs::open(&path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
        assert!(read_inspected(&fd, parent.path(), 8).is_err());
        assert!(read_inspected(&fd, &parent.path().join("missing"), 8).is_err());
        assert_eq!(std::fs::read(path)?, b"evidence");
        Ok(())
    }

    #[test]
    #[ignore = "requires root to create a disposable permission-isolated child"]
    fn retained_read_refuses_noatime_permission_failure() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        const CHILD: &str = "BACKWRAP_RETAINED_NOATIME_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let fd = fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
            let error = read_inspected(&fd, Path::new("/proc/self/fd"), 8).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o755))?;
        let path = parent.path().join("file");
        std::fs::write(&path, b"evidence")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::tests::retained_read_refuses_noatime_permission_failure",
                "--ignored",
            ])
            .env(CHILD, path)
            .uid(65534)
            .gid(65534)
            .status()?;
        assert!(status.success());
        Ok(())
    }

    #[test]
    fn layer_open_rejects_replaced_symlink_and_missing_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let upper = transaction.upper();
        let moved = transaction.directory().join("upper-saved");
        std::fs::rename(&upper, &moved)?;
        symlink(&moved, &upper)?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_file(&upper)?;
        assert!(transaction.open_layers().is_err());
        std::fs::rename(&moved, &upper)?;
        assert!(transaction.open_layers().is_ok());
        let work = transaction.work();
        let work_saved = transaction.directory().join("work-saved");
        std::fs::rename(&work, &work_saved)?;
        symlink(&work_saved, &work)?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_file(&work)?;
        assert!(transaction.open_layers().is_err());
        std::fs::rename(&work_saved, &work)?;
        transaction.discard()
    }

    #[test]
    fn layer_open_rejects_replaced_transaction_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let original = transaction.directory().to_owned();
        let moved = parent.path().join("original");
        std::fs::rename(&original, &moved)?;
        std::fs::create_dir(&original)?;
        std::fs::create_dir(original.join("upper"))?;
        std::fs::create_dir(original.join("work"))?;
        assert!(transaction.open_layers().is_err());
        std::fs::remove_dir(original.join("upper"))?;
        std::fs::remove_dir(original.join("work"))?;
        std::fs::remove_dir(&original)?;
        std::fs::rename(&moved, &original)?;
        transaction.discard()
    }

    #[test]
    fn prepares_private_layers_and_discards_changes() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let path = transaction.directory().to_owned();
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o700
        );
        std::fs::create_dir(transaction.upper().join("nested"))?;
        std::fs::write(transaction.upper().join("nested/change"), "data")?;
        assert!(transaction.work().is_dir());
        transaction.discard()?;
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn discard_does_not_follow_symlinks() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("keep"), "original")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        symlink(outside.path(), transaction.upper().join("escape"))?;
        transaction.discard()?;
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep"))?,
            "original"
        );
        Ok(())
    }

    #[test]
    fn rejects_replaced_transaction_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        let original = transaction.directory().to_owned();
        let moved = parent.path().join("moved");
        std::fs::rename(&original, &moved)?;
        std::fs::create_dir(&original)?;
        std::fs::write(original.join("keep"), "original")?;
        assert!(transaction.discard().is_err());
        assert_eq!(std::fs::read_to_string(original.join("keep"))?, "original");
        Ok(())
    }

    #[test]
    fn missing_parent_is_reported() {
        let parent = tempfile::tempdir().unwrap();
        assert!(
            OverlayStorage
                .prepare(&parent.path().join("missing"))
                .is_err()
        );
    }

    #[test]
    fn a_replaced_layer_symlink_never_traverses_the_target() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("keep"), "original")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;
        std::fs::remove_dir(transaction.upper())?;
        symlink(outside.path(), transaction.upper())?;
        transaction.discard()?;
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep"))?,
            "original"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires unprivileged user namespaces and OverlayFS"]
    fn overlay_mount_in_isolated_namespace() -> io::Result<()> {
        use std::process::Command;

        if std::env::var_os("BACKWRAP_OVERLAY_TEST_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_OVERLAY_TEST_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "storage::tests::overlay_mount_in_isolated_namespace",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success(), "isolated OverlayFS test failed");
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let lower = parent.path().join("lower");
        let merged = parent.path().join("merged");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(&merged)?;
        std::fs::write(lower.join("original"), "before")?;
        let mut transaction = OverlayStorage.prepare(parent.path())?;

        let status = Command::new("sh")
            .arg("-ec")
            .arg("mount -t overlay overlay -o \"lowerdir=$1,upperdir=$2,workdir=$3\" \"$4\"; printf after > \"$4/original\"; test \"$(cat \"$1/original\")\" = before; umount \"$4\"")
            .arg("test-overlay")
            .arg(&lower)
            .arg(transaction.upper())
            .arg(transaction.work())
            .arg(&merged)
            .status()?;
        assert!(status.success(), "isolated OverlayFS mount failed");
        assert_eq!(std::fs::read_to_string(lower.join("original"))?, "before");
        transaction.discard()?;
        assert_eq!(std::fs::read_to_string(lower.join("original"))?, "before");
        Ok(())
    }

    #[test]
    #[ignore = "requires unprivileged user namespaces and bind mounts"]
    fn discard_rejects_nested_mounts() -> io::Result<()> {
        use std::process::Command;

        if std::env::var_os("BACKWRAP_MOUNT_TEST_CHILD").is_some() {
            let parent = tempfile::tempdir()?;
            let source = tempfile::tempdir()?;
            std::fs::write(source.path().join("keep"), "original")?;
            let mut transaction = OverlayStorage.prepare(parent.path())?;
            let nested = transaction.upper().join("nested");
            std::fs::create_dir(&nested)?;
            let status = Command::new("mount")
                .arg("--bind")
                .arg(source.path())
                .arg(&nested)
                .status()?;
            assert!(status.success(), "bind mount failed");
            assert!(transaction.discard().is_err());
            assert_eq!(
                std::fs::read_to_string(source.path().join("keep"))?,
                "original"
            );
            assert!(Command::new("umount").arg(nested).status()?.success());
            transaction.discard()?;
            return Ok(());
        }

        let status = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--fork"])
            .env("BACKWRAP_MOUNT_TEST_CHILD", "1")
            .arg(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::tests::discard_rejects_nested_mounts",
                "--ignored",
            ])
            .status()?;
        assert!(status.success(), "isolated mount-boundary test failed");
        Ok(())
    }
}
