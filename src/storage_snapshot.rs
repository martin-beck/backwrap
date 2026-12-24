// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Stable-tree snapshot backend. This module does not establish quiescence.
//!
//! A Btrfs snapshot is atomic for one subvolume, but does not include nested
//! subvolumes or mount points. The caller must prevent all writers and mount or
//! namespace changes during validation and snapshot creation, and keep the
//! destination parent private and stable. No result or rollback is implied.

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};

use crate::transaction_record::{Backend, ProtectedJournal, State};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const MAX_DEPTH: usize = 128;
const MAX_ENTRIES: usize = 1_000_000;

/// Identifiers observed on a Btrfs subvolume root. These identify an object
/// within a trusted filesystem, not an authenticated filesystem or backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubvolumeIdentity {
    pub filesystem_id: [u8; 16],
    pub tree_id: u64,
    pub uuid: [u8; 16],
}

/// A checked baseline observation, not proof of ownership or durability.
#[derive(Debug)]
pub struct PreparedBaseline {
    pub path: std::path::PathBuf,
    pub identity: SubvolumeIdentity,
}

/// Create and journal a baseline for a protected preparing transaction.
///
/// # Safety
/// The caller must exclusively protect the journal, source, destination and
/// ancestors; stop all source writers and mount changes; select the intended
/// filesystem; and prevent bind aliases between source and destination. Resolve
/// prior ambiguous publications and preserve all partial results on failure.
/// Journal publication does not prove snapshot durability or ownership.
pub unsafe fn prepare_baseline(
    source: &Path,
    destination: &Path,
    journal: &mut ProtectedJournal,
    transaction_id: &str,
) -> Result<PreparedBaseline, crate::transaction_record::PublishError> {
    // SAFETY: the caller accepts the same protected and quiescent scope.
    unsafe {
        prepare_baseline_with(
            source,
            destination,
            journal,
            transaction_id,
            &mut || Ok(()),
            &mut |_| Ok(()),
        )
    }
}

pub(crate) unsafe fn prepare_baseline_with(
    source: &Path,
    destination: &Path,
    journal: &mut ProtectedJournal,
    transaction_id: &str,
    after_create: &mut impl FnMut() -> io::Result<()>,
    publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
) -> Result<PreparedBaseline, crate::transaction_record::PublishError> {
    if !source.is_absolute() || !destination.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot paths must be absolute",
        )
        .into());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "baseline needs parent"))?;
    let name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "baseline needs simple name"))?;
    let source = fs::openat2(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    let parent = fs::openat2(
        fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    // SAFETY: the caller accepts the same protected and quiescent scope.
    let identity = unsafe {
        prepare_baseline_at_with(
            &source,
            &parent,
            name,
            journal,
            transaction_id,
            after_create,
            publish,
        )
    }?;
    Ok(PreparedBaseline {
        path: destination.to_owned(),
        identity,
    })
}

/// Create and journal a baseline using the same retained source and parent.
///
/// # Safety
/// Authenticate and protect both directories and the journal, quiesce the
/// source, prevent aliases and mount changes, and preserve partial state on
/// error, including ambiguous journal publication. No path or ownership is
/// authenticated by this operation.
pub unsafe fn prepare_baseline_at(
    source: &impl AsFd,
    parent: &impl AsFd,
    name: &str,
    journal: &mut ProtectedJournal,
    transaction_id: &str,
) -> Result<SubvolumeIdentity, crate::transaction_record::PublishError> {
    // SAFETY: the caller accepts the same protected and quiescent scope.
    unsafe {
        prepare_baseline_at_with(
            source,
            parent,
            name,
            journal,
            transaction_id,
            &mut || Ok(()),
            &mut |_| Ok(()),
        )
    }
}

pub(crate) unsafe fn prepare_baseline_at_with(
    source: &impl AsFd,
    parent: &impl AsFd,
    name: &str,
    journal: &mut ProtectedJournal,
    transaction_id: &str,
    after_create: &mut impl FnMut() -> io::Result<()>,
    publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
) -> Result<SubvolumeIdentity, crate::transaction_record::PublishError> {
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
    crate::transaction_record::BtrfsIdentityRecord {
        version: 1,
        transaction_id: transaction_id.into(),
        name: name.into(),
        filesystem_id: [1; 16],
        tree_id: 1,
        uuid: [1; 16],
    }
    .validate()?;
    match journal.baseline_identity() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "baseline identity already exists",
            )
            .into());
        }
    }
    // SAFETY: the caller accepts source quiescence and protected-path obligations.
    unsafe { create_baseline_at(source, parent, std::ffi::OsStr::new(name)) }?;
    after_create()?;
    let directory = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    let identity = subvolume_identity_fd(&directory)?;
    ensure_read_only(&directory)?;
    let record = crate::transaction_record::BtrfsIdentityRecord {
        version: 1,
        transaction_id: transaction_id.into(),
        name: name.into(),
        filesystem_id: identity.filesystem_id,
        tree_id: identity.tree_id,
        uuid: identity.uuid,
    };
    // SAFETY: the caller protects the actual baseline and journal.
    journal.publish_baseline_identity_with(&record, publish)?;
    Ok(identity)
}

/// A checked, live Btrfs directory held while its journal lock remains held.
/// No raw descriptor or destructive operations are exposed.
pub struct RetainedSubvolume<'a> {
    _directory: std::os::fd::OwnedFd,
    _journal: &'a mut ProtectedJournal,
}

/// A checked baseline held under exclusive journal ownership.
pub struct GuestBaselineView<'a> {
    directory: std::os::fd::OwnedFd,
    _journal: &'a mut ProtectedJournal,
}

/// A checked baseline observation that cannot be used to construct a mount.
pub struct FinalizingBaselineView<'a> {
    _directory: std::os::fd::OwnedFd,
    _journal: &'a mut ProtectedJournal,
}

impl FinalizingBaselineView<'_> {
    /// Read a bounded regular file without following links or crossing mounts.
    /// The caller must protect trusted procfs at /proc and permit O_NOATIME;
    /// filesystem read side effects other than access-time updates are possible.
    pub fn read_file(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        crate::storage::read_upper(&self._directory, path, max_bytes)
    }
}

/// Observe the recorded baseline of a failed overlay without changing state.
/// This view cannot be used to construct a mount or authorize recovery.
///
/// # Safety
/// The caller must meet all obligations of [`reopen_guest_baseline`],
/// independently establish that every process and mount user has stopped, and
/// preserve the journal and storage for a separately authorized recovery.
///
/// ```compile_fail
/// # fn example(ns: &backwrap::overlay_mount::PrivateMountNamespace, parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal, layer: &mut backwrap::storage::OverlayTransaction, target: &std::path::Path) {
/// let view = unsafe { backwrap::storage_snapshot::inspect_failed_baseline(parent, journal) }.unwrap();
/// let _ = unsafe { backwrap::offline_fixture::MountedFixtureOwner::mount_checked_baseline(ns, view, layer, target) };
/// # }
/// ```
pub unsafe fn inspect_failed_baseline<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<FinalizingBaselineView<'a>> {
    // SAFETY: the caller accepts the protected and quiescent inspection scope.
    let view = unsafe {
        reopen_baseline_at_states(
            parent,
            journal,
            &[
                State::PreparingFailed,
                State::ActiveFailed,
                State::FailedRetained,
            ],
        )
    }?;
    Ok(FinalizingBaselineView {
        _directory: view.directory,
        _journal: view._journal,
    })
}

impl<'a> GuestBaselineView<'a> {
    pub(crate) fn directory(&self) -> std::os::fd::BorrowedFd<'_> {
        self.directory.as_fd()
    }

    pub(crate) fn into_parts(self) -> (std::os::fd::OwnedFd, &'a mut ProtectedJournal) {
        (self.directory, self._journal)
    }
}

/// Observe a preparing overlay baseline without exposing a writable handle.
/// A checked mount can borrow this descriptor while the journal remains held.
///
/// # Safety
/// The caller must protect the parent, journal and ancestors, select the
/// intended filesystem, prevent mount, path and baseline changes, and resolve
/// ambiguous publications. Privileged actors can change read-only flags and
/// cloned filesystems can duplicate identities. This is not ownership proof.
pub unsafe fn reopen_guest_baseline<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<GuestBaselineView<'a>> {
    // SAFETY: the caller accepts the protected baseline obligations.
    unsafe { reopen_baseline_at_states(parent, journal, &[State::Preparing]) }
}

/// Observe the recorded baseline while finalization remains unresolved.
/// This does not infer that the overlay was unmounted or authorize recovery.
///
/// # Safety
/// The caller must meet all obligations of [`reopen_guest_baseline`],
/// independently establish that every process and mount user has stopped, and
/// preserve the journal and storage for a separately authorized recovery.
///
/// ```compile_fail
/// # fn example(ns: &backwrap::overlay_mount::PrivateMountNamespace, parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal, layer: &mut backwrap::storage::OverlayTransaction, target: &std::path::Path) {
/// let view = unsafe { backwrap::storage_snapshot::inspect_finalizing_baseline(parent, journal) }.unwrap();
/// let _ = unsafe { backwrap::offline_fixture::MountedFixtureOwner::mount_checked_baseline(ns, view, layer, target) };
/// # }
/// ```
pub unsafe fn inspect_finalizing_baseline<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<FinalizingBaselineView<'a>> {
    // SAFETY: the caller accepts the protected and quiescent inspection scope.
    let view = unsafe {
        reopen_baseline_at_states(
            parent,
            journal,
            &[
                State::Finalizing,
                State::FailedFinalizing,
                State::FinalizingFailed,
            ],
        )
    }?;
    Ok(FinalizingBaselineView {
        _directory: view.directory,
        _journal: view._journal,
    })
}

unsafe fn reopen_baseline_at_states<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
    expected: &[State],
) -> io::Result<GuestBaselineView<'a>> {
    // SAFETY: the caller accepts the protected baseline obligations.
    let directory = unsafe { open_baseline_at_states(parent, journal, expected) }?;
    Ok(GuestBaselineView {
        directory,
        _journal: journal,
    })
}

pub(crate) unsafe fn open_baseline_at_states(
    parent: &Path,
    journal: &ProtectedJournal,
    expected: &[State],
) -> io::Result<std::os::fd::OwnedFd> {
    if !parent.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Btrfs parent must be absolute",
        ));
    }
    let root = fs::openat2(
        fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    // SAFETY: the caller accepts the same protected-baseline obligations.
    unsafe { open_baseline_fd_at_states(&root, journal, expected) }
}

/// Observe a journal-associated baseline relative to a retained parent.
///
/// # Safety
/// The caller must authenticate and protect the parent, journal, baseline and
/// namespace, prevent mount changes and writers, and resolve ambiguous state.
pub(crate) unsafe fn open_baseline_fd_at_states(
    parent: &impl AsFd,
    journal: &ProtectedJournal,
    expected: &[State],
) -> io::Result<std::os::fd::OwnedFd> {
    let head = journal
        .head()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
    if head.backend != Backend::BtrfsOverlay || !expected.contains(&head.state) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal does not describe the expected Btrfs overlay baseline state",
        ));
    }
    let recorded = journal.baseline_identity()?;
    let directory = fs::openat2(
        parent,
        &recorded.name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    let observed = subvolume_identity_fd(&directory)?;
    if observed.filesystem_id != recorded.filesystem_id
        || observed.tree_id != recorded.tree_id
        || observed.uuid != recorded.uuid
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "baseline identity does not match journal",
        ));
    }
    ensure_read_only(&directory)?;
    Ok(directory)
}

pub(crate) fn ensure_read_only(directory: &impl AsFd) -> io::Result<()> {
    ensure_supported_architecture()?;
    let mut flags: u64 = 0;
    // SAFETY: BTRFS_IOC_SUBVOL_GETFLAGS writes one initialized u64.
    if unsafe {
        libc::ioctl(
            directory.as_fd().as_raw_fd(),
            0x8008_9419_u64 as libc::c_ulong,
            &mut flags,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if flags & 2 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "baseline subvolume is not read-only",
        ));
    }
    Ok(())
}

/// Reopen a journal-associated Btrfs subvolume without destructive operations.
///
/// # Safety
/// The caller must protect the parent, journal and ancestors, select the
/// intended filesystem, prevent mount changes and writers, resolve ambiguous
/// publications, and independently establish quiescence. Cloned filesystems
/// can duplicate identities; this does not authenticate ownership or allow
/// deletion, rollback or recovery. Filesystem read side effects are possible.
///
/// ```compile_fail
/// # fn example(parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal) {
/// let view = unsafe { backwrap::storage_snapshot::reopen_retained(parent, journal) }.unwrap();
/// unsafe { journal.append(backwrap::transaction_record::State::RollbackPending) }.unwrap();
/// drop(view);
/// # }
/// ```
pub unsafe fn reopen_retained<'a>(
    parent: &Path,
    journal: &'a mut ProtectedJournal,
) -> io::Result<RetainedSubvolume<'a>> {
    if !parent.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Btrfs parent must be absolute",
        ));
    }
    let head = journal
        .head()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
    if head.state != State::Retained || head.backend != Backend::Btrfs {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal does not describe retained storage",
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
    let directory = fs::openat2(
        &root,
        &recorded.name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    let observed = subvolume_identity_fd(&directory)?;
    if observed.filesystem_id != recorded.filesystem_id
        || observed.tree_id != recorded.tree_id
        || observed.uuid != recorded.uuid
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Btrfs subvolume identity does not match journal",
        ));
    }
    Ok(RetainedSubvolume {
        _directory: directory,
        _journal: journal,
    })
}

/// Observe identifiers of a Btrfs subvolume root.
///
/// The caller must protect the path and its ancestors, select the intended
/// filesystem, and prevent mount changes. This makes no claim about filesystem
/// read side effects. Identifiers may be duplicated by
/// filesystem clones; this is neither authentication nor rollback authority.
pub fn subvolume_identity(path: &Path) -> io::Result<SubvolumeIdentity> {
    ensure_supported_architecture()?;
    let root = fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    subvolume_identity_fd(&root)
}

pub(crate) fn subvolume_identity_fd(root: &impl AsFd) -> io::Result<SubvolumeIdentity> {
    ensure_supported_architecture()?;
    let stat = fs::fstat(root)?;
    if fs::fstatfs(root)?.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 || stat.st_ino != 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be a Btrfs subvolume root",
        ));
    }
    #[repr(C)]
    struct SubvolumeInfo {
        tree_id: u64,
        name: [u8; 256],
        parent_id: u64,
        directory_id: u64,
        generation: u64,
        flags: u64,
        uuid: [u8; 16],
        remaining: [u8; 192],
    }
    let mut info: SubvolumeInfo = unsafe { std::mem::zeroed() };
    const _: () = assert!(std::mem::size_of::<SubvolumeInfo>() == 504);
    // Linux UAPI BTRFS_IOC_GET_SUBVOL_INFO returns a 504-byte fixed ABI.
    // SAFETY: the aligned, zeroed structure matches the documented UAPI.
    if unsafe {
        libc::ioctl(
            root.as_fd().as_raw_fd(),
            0x81f8_943c_u64 as libc::c_ulong,
            &mut info,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let tree_id = info.tree_id;
    let uuid = info.uuid;
    let filesystem_id = btrfs_filesystem_id(root)?;
    if tree_id == 0
        || uuid == [0; 16]
        || filesystem_id == [0; 16]
        || tree_id != btrfs_tree_id(root)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Btrfs subvolume identity is incomplete or inconsistent",
        ));
    }
    Ok(SubvolumeIdentity {
        filesystem_id,
        tree_id,
        uuid,
    })
}

/// Verify that an otherwise trusted and quiescent subvolume has no nested
/// mounts, nested Btrfs subvolumes, or special filesystem objects.
///
/// Symlinks are not followed. This inspection is not a security boundary: the
/// caller must prevent concurrent path, mount and tree modifications.
pub fn inspect_subvolume(source: &Path) -> io::Result<()> {
    ensure_supported_architecture()?;
    let root = fs::openat2(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    inspect_open_subvolume(&root)
}

fn inspect_open_subvolume(root: &impl AsFd) -> io::Result<()> {
    let stat = fs::fstat(root)?;
    let filesystem = fs::fstatfs(root)?;
    if filesystem.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 || stat.st_ino != 256 {
        return Err(io::Error::other(
            "source must be the root of a Btrfs subvolume",
        ));
    }
    let mut count = 0;
    inspect_children(root, 0, &mut count)
}

fn inspect_children(directory: &impl AsFd, depth: usize, count: &mut usize) -> io::Result<()> {
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        *count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("entry count overflow"))?;
        if *count > MAX_ENTRIES || depth >= MAX_DEPTH {
            return Err(io::Error::other("snapshot inspection limit exceeded"));
        }
        let child = fs::openat2(
            directory,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        let stat = fs::fstat(&child)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile | FileType::Symlink => {}
            FileType::Directory => {
                if stat.st_ino == 256 {
                    return Err(io::Error::other(
                        "nested Btrfs subvolumes are not supported",
                    ));
                }
                let opened = fs::openat2(
                    &child,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOATIME,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )?;
                inspect_children(&opened, depth + 1, count)?;
            }
            _ => {
                return Err(io::Error::other(
                    "special filesystem objects are not supported",
                ));
            }
        }
    }
    Ok(())
}

/// Create a read-only Btrfs snapshot for a caller-stabilized subvolume.
///
/// The destination must be a nonexisting single child of a trusted private
/// parent on the same Btrfs filesystem. The caller must protect all ancestors
/// and prevent concurrent writers and mount
/// changes before inspection and until snapshot creation finishes. A failed
/// command may leave a snapshot; never delete it blindly.
///
/// # Safety
/// The caller must enforce source quiescence and path
/// stability, disjoint destination including bind aliases, and parent ownership
/// as described above. Directory inspection requires permission to use
/// `O_NOATIME` on every source directory. Kernel filesystem operations can
/// block and a failure may leave a snapshot whose state must be inspected.
pub unsafe fn create_baseline(source: &Path, destination: &Path) -> io::Result<()> {
    ensure_supported_architecture()?;
    if !source.is_absolute() || !destination.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot paths must be absolute",
        ));
    }
    let source = fs::openat2(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let parent_path = destination.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination needs a parent",
        )
    })?;
    let name = destination.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination needs a name",
        )
    })?;
    let parent = fs::openat2(
        fs::CWD,
        parent_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    // SAFETY: the caller accepts the same source and destination obligations.
    unsafe { create_baseline_at(&source, &parent, name) }
}

/// Create a read-only Btrfs baseline using retained source and parent handles.
///
/// # Safety
/// The caller must authenticate and protect both directories and their mounts,
/// quiesce the source, prevent aliases and retain partial state on failure.
/// A retained descriptor alone does not establish ownership or quiescence.
pub unsafe fn create_baseline_at(
    source: &impl AsFd,
    parent: &impl AsFd,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    ensure_supported_architecture()?;
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 4039
        || bytes.contains(&0)
        || bytes.contains(&b'/')
        || bytes == b"."
        || bytes == b".."
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Btrfs snapshot name",
        ));
    }
    let parent_fs = fs::fstatfs(parent)?;
    if parent_fs.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must be on Btrfs",
        ));
    }
    inspect_open_subvolume(&source)?;
    if btrfs_filesystem_id(&source)? != btrfs_filesystem_id(&parent)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must share the source Btrfs filesystem",
        ));
    }
    if is_ancestor(&source, &parent)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot destination must be outside the source",
        ));
    }
    // Never overwrite or reuse an existing destination.
    match fs::statat(parent, name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "snapshot destination already exists",
            ));
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    #[repr(C)]
    struct SnapshotArgs {
        fd: i64,
        transid: u64,
        flags: u64,
        unused: [u64; 4],
        name: [u8; 4040],
    }
    let mut args = SnapshotArgs {
        fd: i64::from(source.as_fd().as_raw_fd()),
        transid: 0,
        flags: 2,
        unused: [0; 4],
        name: [0; 4040],
    };
    args.name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: the initialized structure is the Linux btrfs_ioctl_vol_args_v2 ABI.
    if unsafe {
        libc::ioctl(
            parent.as_fd().as_raw_fd(),
            0x5000_9417_u64 as libc::c_ulong,
            &args,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn ensure_supported_architecture() -> io::Result<()> {
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Btrfs ioctl encoding is unsupported on this architecture",
        ))
    }
}

fn is_ancestor(ancestor: &impl AsFd, candidate: &impl AsFd) -> io::Result<bool> {
    let root = fs::fstat(ancestor)?;
    let root_tree = btrfs_tree_id(ancestor)?;
    let root_filesystem = btrfs_filesystem_id(ancestor)?;
    let mut current = fs::openat(
        candidate,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for _ in 0..4096 {
        let here = fs::fstat(&current)?;
        if btrfs_filesystem_id(&current)? == root_filesystem
            && here.st_ino == root.st_ino
            && btrfs_tree_id(&current)? == root_tree
        {
            return Ok(true);
        }
        let above = fs::openat(
            &current,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let parent = fs::fstat(&above)?;
        if fs::fstatfs(&above)?.f_type as u64 != libc::BTRFS_SUPER_MAGIC as u64
            || btrfs_filesystem_id(&above)? != root_filesystem
        {
            return Ok(false);
        }
        if btrfs_filesystem_id(&current)? == btrfs_filesystem_id(&above)?
            && here.st_ino == parent.st_ino
            && btrfs_tree_id(&current)? == btrfs_tree_id(&above)?
        {
            return Ok(false);
        }
        current = above;
    }
    Err(io::Error::other("ancestor chain exceeds supported depth"))
}

fn btrfs_tree_id(fd: &impl AsFd) -> io::Result<u64> {
    #[repr(C)]
    struct Lookup {
        tree_id: u64,
        object_id: u64,
        name: [u8; 4080],
    }
    let mut lookup = Lookup {
        tree_id: 0,
        object_id: 256,
        name: [0; 4080],
    };
    // Linux UAPI _IOWR(0x94, 18, struct btrfs_ioctl_ino_lookup_args).
    // SAFETY: BTRFS_IOC_INO_LOOKUP writes exactly this kernel ABI structure.
    let result = unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            0xd000_9412_u64 as libc::c_ulong,
            &mut lookup,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lookup.tree_id)
}

fn btrfs_filesystem_id(fd: &impl AsFd) -> io::Result<[u8; 16]> {
    #[repr(C)]
    struct Info {
        max_id: u64,
        devices: u64,
        fsid: [u8; 16],
        rest: [u8; 992],
    }
    let mut info = Info {
        max_id: 0,
        devices: 0,
        fsid: [0; 16],
        rest: [0; 992],
    };
    // Linux UAPI _IOR(0x94, 31, struct btrfs_ioctl_fs_info_args).
    // SAFETY: BTRFS_IOC_FS_INFO writes this fixed 1024-byte kernel ABI buffer.
    if unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            0x8400_941f_u64 as libc::c_ulong,
            &mut info,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.fsid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::process::Command;

    #[test]
    #[ignore = "requires a disposable Btrfs guest image and explicit two-boot phase"]
    fn retained_identity_survives_guest_reboot() -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, BtrfsIdentityRecord, Record};
        let parent = std::path::PathBuf::from(
            std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing test parent")?,
        );
        let phase = std::env::var("BACKWRAP_BTRFS_REBOOT_PHASE")?;
        let root = parent.join("reboot-fixture");
        let journal_root = root.join("journal");
        if phase == "prepare" {
            std::fs::create_dir(&root)?;
            std::fs::create_dir(&journal_root)?;
            std::fs::create_dir(journal_root.join("entries"))?;
            std::fs::create_dir(journal_root.join("staging"))?;
            std::fs::write(journal_root.join("lock"), b"")?;
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(root.join("volume"))
                    .status()?
                    .success()
            );
            std::fs::write(root.join("volume/evidence"), b"retained")?;
            let identity = subvolume_identity(&root.join("volume"))?;
            // SAFETY: this test owns the disposable guest filesystem.
            let journal = unsafe { ProtectedJournal::open(&journal_root) }?;
            // SAFETY: this synthetic journal belongs to the test volume.
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "reboot".into(),
                    backend: Backend::Btrfs,
                    state: State::Preparing,
                })
            }?;
            // SAFETY: the test binds its own volume and journal.
            unsafe {
                journal.publish_btrfs_identity(&BtrfsIdentityRecord {
                    version: 1,
                    transaction_id: "reboot".into(),
                    name: "volume".into(),
                    filesystem_id: identity.filesystem_id,
                    tree_id: identity.tree_id,
                    uuid: identity.uuid,
                })
            }?;
            for state in [State::Active, State::Finalizing, State::Retained] {
                // SAFETY: synthetic transitions are controlled in this guest.
                unsafe { journal.append(state) }?;
            }
        } else if phase == "verify" {
            // SAFETY: this test owns the same disposable guest filesystem.
            let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
            // SAFETY: the guest is quiescent and its filesystem is trusted.
            drop(unsafe { reopen_retained(&root, &mut journal) }?);
            assert_eq!(std::fs::read(root.join("volume/evidence"))?, b"retained");
            std::fs::rename(root.join("volume"), root.join("saved"))?;
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(root.join("volume"))
                    .status()?
                    .success()
            );
            // SAFETY: the replacement is guest-owned and must be rejected.
            assert!(unsafe { reopen_retained(&root, &mut journal) }.is_err());
            assert_eq!(std::fs::read(root.join("saved/evidence"))?, b"retained");
            std::fs::rename(root.join("volume"), root.join("replacement"))?;
            std::fs::rename(root.join("saved"), root.join("volume"))?;
            // SAFETY: the original guest-owned volume is restored.
            drop(unsafe { reopen_retained(&root, &mut journal) }?);
        } else {
            return Err("invalid test phase".into());
        }
        Ok(())
    }

    #[test]
    fn refuses_ordinary_directories_and_existing_destinations() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let parent = tempfile::tempdir()?;
        assert!(inspect_subvolume(source.path()).is_err());
        assert!(subvolume_identity(source.path()).is_err());
        // SAFETY: this test owns both trees and never reaches the executable.
        let error = unsafe { create_baseline(source.path(), parent.path()) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn rejects_relative_arguments_before_running_a_command() {
        // SAFETY: validation rejects the paths before any command runs.
        let result = unsafe { create_baseline(Path::new("source"), Path::new("dest")) };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn descriptor_baseline_rejects_non_component_names() {
        use std::os::unix::ffi::OsStrExt;
        let directory = tempfile::tempdir().unwrap();
        let handle = std::fs::File::open(directory.path()).unwrap();
        for name in [
            b"".as_slice(),
            b".",
            b"..",
            b"child/name",
            b"/absolute",
            b"nul\0byte",
        ] {
            // SAFETY: name validation rejects each input before filesystem mutation.
            let error =
                unsafe { create_baseline_at(&handle, &handle, std::ffi::OsStr::from_bytes(name)) }
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem"]
    fn descriptor_baseline_follows_handles_after_parent_rename() -> io::Result<()> {
        let root = tempfile::Builder::new()
            .prefix("baseline-fd-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let original = root.path().join("parent");
        std::fs::create_dir(&original)?;
        let source = root.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"baseline")?;
        let source_handle = std::fs::File::open(&source)?;
        let parent_handle = std::fs::File::open(&original)?;
        let retained = root.path().join("retained");
        std::fs::rename(&original, &retained)?;
        std::fs::create_dir(&original)?;
        // SAFETY: this test exclusively owns the disposable source and destination.
        unsafe {
            create_baseline_at(
                &source_handle,
                &parent_handle,
                std::ffi::OsStr::new("snapshot"),
            )
        }?;
        assert_eq!(std::fs::read(retained.join("snapshot/file"))?, b"baseline");
        assert!(!original.join("snapshot").exists());
        // SAFETY: the same retained destination must not be overwritten.
        let error = unsafe {
            create_baseline_at(
                &source_handle,
                &parent_handle,
                std::ffi::OsStr::new("snapshot"),
            )
        }
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem"]
    fn descriptor_baseline_publication_retains_parent_and_ambiguous_evidence() -> io::Result<()> {
        use crate::transaction_record::{PublishError, Stage};
        let root = tempfile::Builder::new()
            .prefix("baseline-journal-fd-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let source = root.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        let source_handle = std::fs::File::open(&source)?;
        let parent = root.path().join("parent");
        let retained = root.path().join("retained");
        std::fs::create_dir(&parent)?;
        let parent_handle = std::fs::File::open(&parent)?;
        let journal_root = root.path().join("journal");
        std::fs::create_dir(&journal_root)?;
        std::fs::create_dir(journal_root.join("entries"))?;
        std::fs::create_dir(journal_root.join("staging"))?;
        std::fs::write(journal_root.join("lock"), b"")?;
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
        unsafe {
            journal.initialize(&crate::transaction_record::Record {
                version: 1,
                transaction_id: "fd-test".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .map_err(io::Error::other)?;
        // SAFETY: this test exclusively owns the guest directories and journal.
        let error = unsafe {
            prepare_baseline_at_with(
                &source_handle,
                &parent_handle,
                "baseline",
                &mut journal,
                "fd-test",
                &mut || {
                    std::fs::rename(&parent, &retained)?;
                    std::fs::create_dir(&parent)
                },
                &mut |stage| {
                    if stage == Stage::DirectorySync {
                        Err(io::Error::other("injected sync failure"))
                    } else {
                        Ok(())
                    }
                },
            )
        }
        .unwrap_err();
        assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
        assert!(!parent.join("baseline").exists());
        let observed = subvolume_identity(&retained.join("baseline"))?;
        let recorded = journal.baseline_identity()?;
        assert_eq!(recorded.name, "baseline");
        assert_eq!(
            (recorded.filesystem_id, recorded.tree_id, recorded.uuid),
            (observed.filesystem_id, observed.tree_id, observed.uuid)
        );
        // SAFETY: a published association must never be replaced on retry.
        assert!(
            unsafe {
                prepare_baseline_at(
                    &source_handle,
                    &parent_handle,
                    "baseline",
                    &mut journal,
                    "fd-test",
                )
            }
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires root to create a disposable permission-isolated child"]
    fn noatime_permission_denial_is_reported() -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        const MODE: &str = "BACKWRAP_NOATIME_TEST_CHILD";
        if let Some(path) = std::env::var_os(MODE) {
            let error = inspect_subvolume(Path::new(&path)).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        std::fs::set_permissions(
            parent.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )?;
        let source = parent.path().join("source");
        std::fs::create_dir(&source)?;
        std::fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage_snapshot::tests::noatime_permission_denial_is_reported",
                "--ignored",
            ])
            .env(MODE, source)
            .uid(65534)
            .gid(65534)
            .status()?;
        assert!(status.success());
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable mounted Btrfs filesystem and privilege to create subvolumes"]
    fn btrfs_snapshot_retains_tree_and_rejects_nested_subvolume() -> io::Result<()> {
        let parent = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| io::Error::other("BACKWRAP_BTRFS_TEST_PARENT is required"))?;
        let source = parent.join("source");
        let baseline = parent.join("baseline");
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&source)
            .status()?;
        assert!(status.success());
        let source_identity = subvolume_identity(&source)?;
        assert_eq!(subvolume_identity(&source)?, source_identity);
        let sibling = parent.join("sibling");
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&sibling)
            .status()?;
        assert!(status.success());
        let sibling_identity = subvolume_identity(&sibling)?;
        assert_eq!(
            source_identity.filesystem_id,
            sibling_identity.filesystem_id
        );
        assert_ne!(source_identity.tree_id, sibling_identity.tree_id);
        assert_ne!(source_identity.uuid, sibling_identity.uuid);
        // SAFETY: this test owns and protects the disposable guest filesystem.
        let mut container = unsafe {
            crate::storage::BtrfsOverlayStorage.prepare_named(&parent, "overlay-container")
        }?;
        assert!(container.upper().is_dir());
        assert!(container.work().is_dir());
        let container_identity = subvolume_identity(container.directory())?;
        assert_eq!(
            container_identity.filesystem_id,
            source_identity.filesystem_id
        );
        assert_ne!(container_identity.uuid, source_identity.uuid);
        std::fs::write(container.upper().join("evidence"), b"preserve")?;
        let overlay_journal_root = parent.join("overlay-journal");
        std::fs::create_dir(&overlay_journal_root)?;
        std::fs::create_dir(overlay_journal_root.join("entries"))?;
        std::fs::create_dir(overlay_journal_root.join("staging"))?;
        std::fs::write(overlay_journal_root.join("lock"), b"")?;
        // SAFETY: this test owns and protects the disposable journal.
        let mut overlay_journal = unsafe { ProtectedJournal::open(&overlay_journal_root) }?;
        // SAFETY: an empty journal must fail without modifying the container.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }.is_err());
        // SAFETY: empty journals cannot reopen a retained overlay.
        assert!(
            unsafe { crate::storage::reopen_retained_btrfs_overlay(&parent, &mut overlay_journal) }
                .is_err()
        );
        let overlay_record = crate::transaction_record::Record {
            version: 1,
            transaction_id: "overlay-task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this synthetic journal is private to the test.
        unsafe { overlay_journal.initialize(&overlay_record) }.map_err(io::Error::other)?;
        // SAFETY: mismatched IDs are rejected in the protected fixture.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "other") }.is_err());
        container.set_mounted(true);
        // SAFETY: mounted containers must be rejected before publication.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }.is_err());
        container.set_mounted(false);
        std::fs::rename(container.directory(), parent.join("container-saved"))?;
        std::fs::create_dir(container.directory())?;
        // SAFETY: path replacement must be rejected before publication.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }.is_err());
        std::fs::remove_dir(container.directory())?;
        std::fs::rename(parent.join("container-saved"), container.directory())?;
        // SAFETY: this guest owns the container and journal and prevents mutation.
        unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }
            .map_err(io::Error::other)?;
        let binding = overlay_journal.btrfs_identity()?;
        assert_eq!(binding.name, "overlay-container");
        assert_eq!(binding.filesystem_id, container_identity.filesystem_id);
        assert_eq!(binding.tree_id, container_identity.tree_id);
        assert_eq!(binding.uuid, container_identity.uuid);
        // SAFETY: a duplicate binding must not replace the original.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }.is_err());
        let failed_root = parent.join("failed-overlay-journal");
        std::fs::create_dir(&failed_root)?;
        std::fs::create_dir(failed_root.join("entries"))?;
        std::fs::create_dir(failed_root.join("staging"))?;
        std::fs::write(failed_root.join("lock"), b"")?;
        // SAFETY: the guest exclusively owns this test journal.
        let failed_journal = unsafe { ProtectedJournal::open(&failed_root) }?;
        // SAFETY: this is a synthetic protected journal.
        unsafe { failed_journal.initialize(&overlay_record) }.map_err(io::Error::other)?;
        let error = container
            .bind_btrfs_journal_with(&failed_journal, "overlay-task", &mut |stage| {
                if stage == crate::transaction_record::Stage::DirectorySync {
                    Err(io::Error::other("injected directory sync failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(
            error,
            crate::transaction_record::PublishError::PublishedButNotDurable(_)
        ));
        assert_eq!(failed_journal.btrfs_identity()?, binding);
        let inspection_root = parent.join("inspection-failed-journal");
        std::fs::create_dir(&inspection_root)?;
        std::fs::create_dir(inspection_root.join("entries"))?;
        std::fs::create_dir(inspection_root.join("staging"))?;
        std::fs::write(inspection_root.join("lock"), b"")?;
        // SAFETY: this disposable guest owns the inspection journal and container.
        let mut inspection_journal = unsafe { ProtectedJournal::open(&inspection_root) }?;
        unsafe { inspection_journal.initialize(&overlay_record) }.map_err(io::Error::other)?;
        unsafe { container.bind_btrfs_journal(&inspection_journal, "overlay-task") }
            .map_err(io::Error::other)?;
        // SAFETY: preparing is not an unresolved finalization state.
        assert!(
            unsafe {
                crate::storage::inspect_finalizing_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        // SAFETY: preparing is not a failed active state.
        assert!(
            unsafe {
                crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        for state in [State::Active, State::ActiveFailed] {
            // SAFETY: these are synthetic transitions in the protected test journal.
            unsafe { inspection_journal.append(state) }.map_err(io::Error::other)?;
        }
        // SAFETY: the guest owns and quiesces the container and protects procfs.
        let failed_view = unsafe {
            crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
        }?;
        assert_eq!(
            failed_view.read_file(Path::new("evidence"), 8)?,
            b"preserve"
        );
        assert!(failed_view.read_file(Path::new("../evidence"), 8).is_err());
        drop(failed_view);
        assert_eq!(
            inspection_journal.head()?.unwrap().state,
            State::ActiveFailed
        );
        // SAFETY: a failed journal must not pass the retained-only API.
        assert!(
            unsafe {
                crate::storage::reopen_retained_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        let preparing_root = parent.join("inspection-preparing-failed-journal");
        std::fs::create_dir(&preparing_root)?;
        std::fs::create_dir(preparing_root.join("entries"))?;
        std::fs::create_dir(preparing_root.join("staging"))?;
        std::fs::write(preparing_root.join("lock"), b"")?;
        // SAFETY: this disposable guest owns the journal and container.
        let mut preparing_journal = unsafe { ProtectedJournal::open(&preparing_root) }?;
        unsafe { preparing_journal.initialize(&overlay_record) }.map_err(io::Error::other)?;
        unsafe { container.bind_btrfs_journal(&preparing_journal, "overlay-task") }
            .map_err(io::Error::other)?;
        unsafe { preparing_journal.append(State::PreparingFailed) }.map_err(io::Error::other)?;
        // SAFETY: the guest independently protects and quiesces this container.
        let preparing_view = unsafe {
            crate::storage::inspect_failed_btrfs_overlay(&parent, &mut preparing_journal)
        }?;
        assert_eq!(
            preparing_view.read_file(Path::new("evidence"), 8)?,
            b"preserve"
        );
        drop(preparing_view);
        assert_eq!(
            preparing_journal.head()?.unwrap().state,
            State::PreparingFailed
        );
        // SAFETY: failed preparation must not pass the successful-retention API.
        assert!(
            unsafe {
                crate::storage::reopen_retained_btrfs_overlay(&parent, &mut preparing_journal)
            }
            .is_err()
        );
        let finalizing_root = parent.join("inspection-finalizing-journal");
        std::fs::create_dir(&finalizing_root)?;
        std::fs::create_dir(finalizing_root.join("entries"))?;
        std::fs::create_dir(finalizing_root.join("staging"))?;
        std::fs::write(finalizing_root.join("lock"), b"")?;
        // SAFETY: this disposable guest owns the journal and container.
        let mut finalizing_journal = unsafe { ProtectedJournal::open(&finalizing_root) }?;
        unsafe { finalizing_journal.initialize(&overlay_record) }.map_err(io::Error::other)?;
        unsafe { container.bind_btrfs_journal(&finalizing_journal, "overlay-task") }
            .map_err(io::Error::other)?;
        for state in [State::Active, State::Finalizing, State::FinalizingFailed] {
            // SAFETY: these are synthetic transitions in the protected guest journal.
            unsafe { finalizing_journal.append(state) }.map_err(io::Error::other)?;
            if matches!(state, State::Finalizing | State::FinalizingFailed) {
                // SAFETY: the guest independently protects and quiesces the container.
                let view = unsafe {
                    crate::storage::inspect_finalizing_btrfs_overlay(
                        &parent,
                        &mut finalizing_journal,
                    )
                }?;
                assert_eq!(view.read_file(Path::new("evidence"), 8)?, b"preserve");
                drop(view);
                assert_eq!(finalizing_journal.head()?.unwrap().state, state);
            }
        }
        std::fs::rename(container.directory(), parent.join("inspection-saved"))?;
        std::fs::rename(&sibling, container.directory())?;
        // SAFETY: the replacement must fail identity validation in this state too.
        assert!(
            unsafe {
                crate::storage::inspect_failed_btrfs_overlay(&parent, &mut preparing_journal)
            }
            .is_err()
        );
        // SAFETY: the replacement is test-owned and must fail identity validation.
        let replacement = unsafe {
            crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
        };
        assert!(replacement.is_err());
        std::fs::rename(container.directory(), &sibling)?;
        std::fs::rename(parent.join("inspection-saved"), container.directory())?;
        // SAFETY: synthetic transitions model a completed failed finalization.
        unsafe { inspection_journal.append(State::FailedFinalizing) }.map_err(io::Error::other)?;
        // SAFETY: an unfinished unmount is not an inspectable retained state.
        assert!(
            unsafe {
                crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        // SAFETY: this guest independently protects and quiesces the container.
        let unresolved = unsafe {
            crate::storage::inspect_finalizing_btrfs_overlay(&parent, &mut inspection_journal)
        }?;
        assert_eq!(unresolved.read_file(Path::new("evidence"), 8)?, b"preserve");
        drop(unresolved);
        assert_eq!(
            inspection_journal.head()?.unwrap().state,
            State::FailedFinalizing
        );
        std::fs::rename(container.directory(), parent.join("inspection-saved"))?;
        std::fs::rename(&sibling, container.directory())?;
        // SAFETY: the test-owned replacement must fail identity validation.
        assert!(
            unsafe {
                crate::storage::inspect_finalizing_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        std::fs::rename(container.directory(), &sibling)?;
        std::fs::rename(parent.join("inspection-saved"), container.directory())?;
        unsafe { inspection_journal.append(State::FailedRetained) }.map_err(io::Error::other)?;
        // SAFETY: a completed failed retention is not an unresolved finalization.
        assert!(
            unsafe {
                crate::storage::inspect_finalizing_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        // SAFETY: the guest owns and quiesces the container and protects procfs.
        let failed_retained = unsafe {
            crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
        }?;
        assert_eq!(
            failed_retained.read_file(Path::new("evidence"), 8)?,
            b"preserve"
        );
        drop(failed_retained);
        assert_eq!(
            inspection_journal.head()?.unwrap().state,
            State::FailedRetained
        );
        // SAFETY: failed retention must not pass the successful-retention API.
        assert!(
            unsafe {
                crate::storage::reopen_retained_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        std::fs::rename(container.directory(), parent.join("inspection-saved"))?;
        std::fs::rename(&sibling, container.directory())?;
        // SAFETY: identity substitution must also fail after failed retention.
        assert!(
            unsafe {
                crate::storage::inspect_failed_btrfs_overlay(&parent, &mut inspection_journal)
            }
            .is_err()
        );
        std::fs::rename(container.directory(), &sibling)?;
        std::fs::rename(parent.join("inspection-saved"), container.directory())?;
        let wrong_root = parent.join("wrong-overlay-journal");
        std::fs::create_dir(&wrong_root)?;
        std::fs::create_dir(wrong_root.join("entries"))?;
        std::fs::create_dir(wrong_root.join("staging"))?;
        std::fs::write(wrong_root.join("lock"), b"")?;
        // SAFETY: the guest exclusively owns this test journal.
        let wrong_journal = unsafe { ProtectedJournal::open(&wrong_root) }?;
        let mut wrong_record = overlay_record.clone();
        wrong_record.backend = Backend::Btrfs;
        // SAFETY: this is a synthetic protected journal.
        unsafe { wrong_journal.initialize(&wrong_record) }.map_err(io::Error::other)?;
        // SAFETY: snapshot journals must reject overlay association.
        assert!(unsafe { container.bind_btrfs_journal(&wrong_journal, "overlay-task") }.is_err());
        for state in [State::Active, State::Finalizing, State::Retained] {
            // SAFETY: synthetic state transitions do not claim real recovery.
            unsafe { overlay_journal.append(state) }.map_err(io::Error::other)?;
        }
        // SAFETY: non-preparing journals must reject new association.
        assert!(unsafe { container.bind_btrfs_journal(&overlay_journal, "overlay-task") }.is_err());
        // SAFETY: the snapshot-only API must reject overlay storage.
        assert!(unsafe { reopen_retained(&parent, &mut overlay_journal) }.is_err());
        // SAFETY: this disposable guest owns and quiesces the container and journal.
        let view = unsafe {
            crate::storage::reopen_retained_btrfs_overlay(&parent, &mut overlay_journal)
        }?;
        assert_eq!(view.read_file(Path::new("evidence"), 8)?, b"preserve");
        assert!(view.read_file(Path::new("evidence"), 7).is_err());
        assert!(view.read_file(Path::new("../evidence"), 8).is_err());
        drop(view);
        // SAFETY: retained is not an active failure, even for this owned fixture.
        assert!(
            unsafe { crate::storage::inspect_failed_btrfs_overlay(&parent, &mut overlay_journal) }
                .is_err()
        );
        std::fs::rename(container.directory(), parent.join("container-saved"))?;
        std::fs::rename(&sibling, container.directory())?;
        // SAFETY: substituted subvolumes must be rejected.
        assert!(
            unsafe { crate::storage::reopen_retained_btrfs_overlay(&parent, &mut overlay_journal) }
                .is_err()
        );
        std::fs::rename(container.directory(), &sibling)?;
        std::fs::rename(parent.join("container-saved"), container.directory())?;
        std::fs::rename(container.upper(), container.directory().join("upper-saved"))?;
        std::os::unix::fs::symlink("upper-saved", container.upper())?;
        // SAFETY: a substituted upper symlink must be rejected.
        assert!(
            unsafe { crate::storage::reopen_retained_btrfs_overlay(&parent, &mut overlay_journal) }
                .is_err()
        );
        std::fs::remove_file(container.upper())?;
        std::fs::rename(container.directory().join("upper-saved"), container.upper())?;
        assert_eq!(
            std::fs::read(container.upper().join("evidence"))?,
            b"preserve"
        );
        assert!(container.discard().is_err());
        assert_eq!(
            std::fs::read(container.upper().join("evidence"))?,
            b"preserve"
        );
        // SAFETY: an existing container must never be replaced.
        assert!(
            unsafe {
                crate::storage::BtrfsOverlayStorage.prepare_named(&parent, "overlay-container")
            }
            .is_err()
        );
        for stage in ["created", "upper", "work"] {
            let name = format!("partial-{stage}");
            let result =
                crate::storage::BtrfsOverlayStorage.prepare_named_with(&parent, &name, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected failure"))
                    } else {
                        Ok(())
                    }
                });
            assert!(result.is_err());
            let partial = parent.join(&name);
            assert!(subvolume_identity(&partial).is_ok());
            assert_eq!(partial.join("upper").exists(), stage != "created");
            assert_eq!(partial.join("work").exists(), stage == "work");
            // SAFETY: existing partial containers must never be reused.
            assert!(
                unsafe { crate::storage::BtrfsOverlayStorage.prepare_named(&parent, &name) }
                    .is_err()
            );
        }
        let journal_root = parent.join("journal");
        std::fs::create_dir(&journal_root)?;
        std::fs::create_dir(journal_root.join("entries"))?;
        std::fs::create_dir(journal_root.join("staging"))?;
        std::fs::write(journal_root.join("lock"), b"")?;
        // SAFETY: this guest owns the disposable filesystem and journal.
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
        let record = crate::transaction_record::Record {
            version: 1,
            transaction_id: "task".into(),
            backend: crate::transaction_record::Backend::Btrfs,
            state: State::Preparing,
        };
        // SAFETY: the synthetic journal is private to this test.
        unsafe { journal.initialize(&record) }.map_err(io::Error::other)?;
        let identity = crate::transaction_record::BtrfsIdentityRecord {
            version: 1,
            transaction_id: "task".into(),
            name: "source".into(),
            filesystem_id: source_identity.filesystem_id,
            tree_id: source_identity.tree_id,
            uuid: source_identity.uuid,
        };
        // SAFETY: the guest owns and binds the source and journal.
        unsafe { journal.publish_btrfs_identity(&identity) }.map_err(io::Error::other)?;
        // SAFETY: preparing is not retained and must fail closed.
        assert!(unsafe { reopen_retained(&parent, &mut journal) }.is_err());
        for state in [State::Active, State::Finalizing, State::Retained] {
            // SAFETY: these are synthetic transitions in a disposable guest.
            unsafe { journal.append(state) }.map_err(io::Error::other)?;
        }
        // SAFETY: this guest owns and has quiesced the source.
        drop(unsafe { reopen_retained(&parent, &mut journal) }?);
        std::fs::rename(&source, parent.join("source-saved"))?;
        std::fs::rename(&sibling, &source)?;
        // SAFETY: replacement is test-owned and must be rejected.
        assert!(unsafe { reopen_retained(&parent, &mut journal) }.is_err());
        std::fs::rename(&source, &sibling)?;
        std::fs::rename(parent.join("source-saved"), &source)?;
        std::fs::create_dir(sibling.join("child"))?;
        assert!(subvolume_identity(&sibling.join("child")).is_err());
        if let Some(other) = std::env::var_os("BACKWRAP_BTRFS_TEST_OTHER") {
            // SAFETY: the test owns both disposable filesystems.
            let error = unsafe {
                create_baseline(&source, &std::path::PathBuf::from(other).join("snapshot"))
            }
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        // SAFETY: this test owns and quiesces its disposable filesystem.
        let denied = unsafe { create_baseline(&source, &parent.join("missing/snapshot")) };
        assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!parent.join("missing").exists());
        // SAFETY: this test owns and quiesces its disposable filesystem.
        unsafe {
            create_baseline(&source, &sibling.join("child/snapshot"))?;
        }
        // SAFETY: this test owns and quiesces its disposable filesystem.
        let nested_destination = unsafe { create_baseline(&source, &source.join("invalid")) };
        assert_eq!(
            nested_destination.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        std::fs::write(source.join("file"), b"baseline")?;
        std::fs::create_dir(source.join("directory"))?;
        std::fs::hard_link(source.join("file"), source.join("hard"))?;
        symlink("file", source.join("link"))?;
        let file = std::fs::File::open(source.join("file"))?;
        fs::fsetxattr(
            &file,
            "user.backwrap",
            b"attribute",
            fs::XattrFlags::empty(),
        )?;
        drop(file);
        for path in [&source, &source.join("directory")] {
            let file = std::fs::File::open(path)?;
            let times = [
                rustix::fs::Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                },
                rustix::fs::Timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                },
            ];
            rustix::fs::futimens(
                &file,
                &rustix::fs::Timestamps {
                    last_access: times[0],
                    last_modification: times[1],
                },
            )?;
        }
        // SAFETY: this test owns and quiesces its disposable filesystem.
        unsafe {
            create_baseline(&source, &baseline)?;
        }
        let baseline_identity = subvolume_identity(&baseline)?;
        assert_eq!(
            source_identity.filesystem_id,
            baseline_identity.filesystem_id
        );
        assert_ne!(source_identity.tree_id, baseline_identity.tree_id);
        assert_ne!(source_identity.uuid, baseline_identity.uuid);
        for path in [&source, &source.join("directory")] {
            let metadata = std::fs::metadata(path)?;
            assert_eq!((metadata.atime(), metadata.atime_nsec()), (1, 0));
        }
        std::fs::write(source.join("file"), b"changed")?;
        assert_eq!(std::fs::read(baseline.join("file"))?, b"baseline");
        assert_eq!(
            std::fs::read_link(baseline.join("link"))?,
            Path::new("file")
        );
        assert_eq!(
            std::fs::metadata(baseline.join("file"))?.ino(),
            std::fs::metadata(baseline.join("hard"))?.ino()
        );
        assert!(std::fs::write(baseline.join("file"), b"no").is_err());
        let checked_root = parent.join("checked-baseline-journal");
        std::fs::create_dir(&checked_root)?;
        std::fs::create_dir(checked_root.join("entries"))?;
        std::fs::create_dir(checked_root.join("staging"))?;
        std::fs::write(checked_root.join("lock"), b"")?;
        // SAFETY: this disposable guest exclusively owns the test journal.
        let mut checked_journal = unsafe { ProtectedJournal::open(&checked_root) }?;
        let checked_record = crate::transaction_record::Record {
            version: 1,
            transaction_id: "checked-baseline".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: the test owns this synthetic journal and baseline identity.
        unsafe { checked_journal.initialize(&checked_record) }.map_err(io::Error::other)?;
        unsafe {
            checked_journal.publish_baseline_identity(
                &crate::transaction_record::BtrfsIdentityRecord {
                    version: 1,
                    transaction_id: "checked-baseline".into(),
                    name: "baseline".into(),
                    filesystem_id: baseline_identity.filesystem_id,
                    tree_id: baseline_identity.tree_id,
                    uuid: baseline_identity.uuid,
                },
            )
        }
        .map_err(io::Error::other)?;
        // SAFETY: preparing is not an unresolved finalization state.
        assert!(unsafe { inspect_finalizing_baseline(&parent, &mut checked_journal) }.is_err());
        // SAFETY: this test is a dedicated single-threaded disposable guest.
        let namespace = crate::overlay_mount::PrivateMountNamespace::enter()?;
        let mut layer =
            crate::storage::StorageBackend::prepare(&crate::storage::OverlayStorage, &parent)?;
        let target = parent.join("checked-target");
        std::fs::create_dir(&target)?;
        std::fs::write(target.join("occupied"), b"preserve")?;
        // SAFETY: the guest protects the baseline and journal in this namespace.
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        // SAFETY: the guest owns the target, layer and namespace.
        let result = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_baseline(
                &namespace, checked, &mut layer, &target,
            )
        };
        assert!(matches!(result, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput));
        drop(result);
        assert_eq!(checked_journal.head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read(target.join("occupied"))?, b"preserve");
        std::fs::remove_file(target.join("occupied"))?;
        // SAFETY: this disposable guest owns the Btrfs parent and container.
        let mut bound = unsafe {
            crate::storage::BtrfsOverlayStorage.prepare_named(&parent, "checked-container")
        }?;
        // SAFETY: a missing upper association must fail without mounting.
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        let result = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_btrfs(
                &namespace, checked, &mut bound, &target,
            )
        };
        assert!(result.is_err());
        drop(result);
        assert_eq!(checked_journal.head()?.unwrap().state, State::Preparing);
        // SAFETY: the guest protects the actual container and its journal.
        unsafe { bound.bind_btrfs_journal(&checked_journal, "checked-baseline") }
            .map_err(io::Error::other)?;
        // SAFETY: the guest owns a second, unassociated Btrfs container.
        let mut wrong = unsafe {
            crate::storage::BtrfsOverlayStorage.prepare_named(&parent, "wrong-container")
        }?;
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        // SAFETY: mismatched identity must be rejected before mounting.
        let result = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_btrfs(
                &namespace, checked, &mut wrong, &target,
            )
        };
        assert!(matches!(result, Err(ref e) if e.kind() == io::ErrorKind::InvalidData));
        drop(result);
        assert_eq!(checked_journal.head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read_dir(&target)?.count(), 0);
        // Btrfs cleanup is deliberately unsupported; preserve the rejected container.
        drop(wrong);
        // The name must not hide a different container identity.
        let other_parent = parent.join("same-name-other-parent");
        std::fs::create_dir(&other_parent)?;
        // SAFETY: the guest protects both independent containers and parents.
        let mut same_name = unsafe {
            crate::storage::BtrfsOverlayStorage.prepare_named(&other_parent, "checked-container")
        }?;
        let expected = subvolume_identity(&parent.join("checked-container"))?;
        let observed = subvolume_identity(&other_parent.join("checked-container"))?;
        assert_eq!(expected.filesystem_id, observed.filesystem_id);
        assert_ne!(expected.tree_id, observed.tree_id);
        assert_ne!(expected.uuid, observed.uuid);
        // SAFETY: both names and the journal are protected by this guest.
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        let result = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_btrfs(
                &namespace,
                checked,
                &mut same_name,
                &target,
            )
        };
        assert!(matches!(result, Err(ref e) if e.kind() == io::ErrorKind::InvalidData));
        drop(result);
        assert_eq!(checked_journal.head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read_dir(&target)?.count(), 0);
        // Btrfs cleanup is deliberately unsupported; retain the rejected container.
        drop(same_name);
        // SAFETY: the real container and baseline share the protected journal.
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        let mut bound_owner = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_btrfs(
                &namespace, checked, &mut bound, &target,
            )
        }?;
        let merged = std::fs::File::open(&target)?;
        let unrelated = std::fs::File::open(&baseline)?;
        assert!(bound_owner.matches_merged_root(&merged)?);
        assert!(!bound_owner.matches_merged_root(&unrelated)?);
        let child = target.join("nested-view");
        std::fs::create_dir(&child)?;
        let child_view = std::fs::File::open(&child)?;
        assert!(!bound_owner.matches_merged_root(&child_view)?);
        drop(child_view);
        let alias = parent.join("merged-alias");
        std::fs::create_dir(&alias)?;
        rustix::mount::mount_bind(&target, &alias)?;
        let alias_view = std::fs::File::open(&alias)?;
        assert!(!bound_owner.matches_merged_root(&alias_view)?);
        drop(alias_view);
        rustix::mount::unmount(&alias, rustix::mount::UnmountFlags::empty())?;
        drop(merged);
        assert_eq!(std::fs::read(target.join("file"))?, b"baseline");
        // SAFETY: this synthetic fixture owns the event and has no users.
        unsafe { bound_owner.record_exec_observed("checked-baseline") }
            .map_err(io::Error::other)?;
        unsafe { bound_owner.finalize_retained("checked-baseline") }.map_err(io::Error::other)?;
        assert_eq!(bound_owner.head()?.unwrap().state, State::Retained);
        drop(bound_owner);
        // SAFETY: completed retention is not an unresolved finalization state.
        assert!(unsafe { inspect_finalizing_baseline(&parent, &mut checked_journal) }.is_err());
        assert!(unsafe { inspect_failed_baseline(&parent, &mut checked_journal) }.is_err());
        assert!(
            unsafe { crate::storage::inspect_btrfs_pair(&parent, &mut checked_journal) }.is_err()
        );
        std::fs::write(
            parent.join("checked-container/upper/pair-evidence"),
            b"upper",
        )?;
        for (index, states) in [
            vec![],
            vec![State::Active],
            vec![State::Active, State::ExecutionUnknown],
        ]
        .into_iter()
        .enumerate()
        {
            let root = parent.join(format!("interrupted-journal-{index}"));
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let mut journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&checked_record) }.map_err(io::Error::other)?;
            let identity = checked_journal.baseline_identity()?;
            let overlay_identity = checked_journal.btrfs_identity()?;
            assert!(
                unsafe { crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal) }
                    .is_err()
            );
            unsafe { journal.publish_baseline_identity(&identity) }.map_err(io::Error::other)?;
            assert!(
                unsafe { crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal) }
                    .is_err()
            );
            unsafe { journal.publish_btrfs_identity(&overlay_identity) }
                .map_err(io::Error::other)?;
            for state in &states {
                unsafe { journal.append(*state) }.map_err(io::Error::other)?;
            }
            let expected = journal.head()?;
            let view =
                unsafe { crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal) }?;
            assert_eq!(view.read_baseline(Path::new("file"), 8)?, b"baseline");
            assert_eq!(view.read_upper(Path::new("pair-evidence"), 5)?, b"upper");
            assert!(view.read_upper(Path::new("pair-evidence"), 4).is_err());
            assert!(view.read_baseline(Path::new("../file"), 8).is_err());
            drop(view);
            assert_eq!(journal.head()?, expected);
            let saved = parent.join("interrupted-baseline-saved");
            std::fs::rename(&baseline, &saved)?;
            std::fs::rename(&sibling, &baseline)?;
            assert!(
                unsafe { crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal) }
                    .is_err()
            );
            std::fs::rename(&baseline, &sibling)?;
            std::fs::rename(&saved, &baseline)?;
            let container = parent.join("checked-container");
            let saved = parent.join("interrupted-container-saved");
            std::fs::rename(&container, &saved)?;
            std::fs::rename(other_parent.join("checked-container"), &container)?;
            assert!(
                unsafe { crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal) }
                    .is_err()
            );
            std::fs::rename(&container, other_parent.join("checked-container"))?;
            std::fs::rename(&saved, &container)?;
            if states.last() == Some(&State::ExecutionUnknown) {
                assert!(unsafe { journal.append(State::ActiveFailed) }.is_err());
            } else {
                unsafe {
                    journal.append(if states.is_empty() {
                        State::PreparingFailed
                    } else {
                        State::ActiveFailed
                    })
                }
                .map_err(io::Error::other)?;
                assert!(
                    unsafe {
                        crate::storage::inspect_interrupted_btrfs_pair(&parent, &mut journal)
                    }
                    .is_err()
                );
            }
        }
        for (index, states) in [
            vec![State::PreparingFailed],
            vec![State::Active, State::ActiveFailed],
            vec![
                State::Active,
                State::ActiveFailed,
                State::FailedFinalizing,
                State::FailedRetained,
            ],
        ]
        .into_iter()
        .enumerate()
        {
            let root = parent.join(format!("failed-baseline-journal-{index}"));
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: the guest protects the synthetic journal and baseline.
            let mut journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&checked_record) }.map_err(io::Error::other)?;
            let identity = checked_journal.baseline_identity()?;
            unsafe { journal.publish_baseline_identity(&identity) }.map_err(io::Error::other)?;
            let overlay_identity = checked_journal.btrfs_identity()?;
            unsafe { journal.publish_btrfs_identity(&overlay_identity) }
                .map_err(io::Error::other)?;
            assert!(unsafe { inspect_failed_baseline(&parent, &mut journal) }.is_err());
            assert!(unsafe { crate::storage::inspect_btrfs_pair(&parent, &mut journal) }.is_err());
            for state in &states {
                unsafe { journal.append(*state) }.map_err(io::Error::other)?;
            }
            // SAFETY: the guest independently protects and quiesces the baseline.
            let view = unsafe { inspect_failed_baseline(&parent, &mut journal) }?;
            assert_eq!(view.read_file(Path::new("file"), 8)?, b"baseline");
            assert!(view.read_file(Path::new("file"), 7).is_err());
            assert!(view.read_file(Path::new("../file"), 8).is_err());
            drop(view);
            let pair = unsafe { crate::storage::inspect_btrfs_pair(&parent, &mut journal) }?;
            assert_eq!(pair.read_baseline(Path::new("file"), 8)?, b"baseline");
            assert_eq!(pair.read_upper(Path::new("pair-evidence"), 5)?, b"upper");
            assert!(pair.read_upper(Path::new("pair-evidence"), 4).is_err());
            assert!(pair.read_baseline(Path::new("../file"), 8).is_err());
            drop(pair);
            assert_eq!(journal.head()?.unwrap().state, *states.last().unwrap());
            let saved = parent.join("failed-baseline-saved");
            std::fs::rename(&baseline, &saved)?;
            std::fs::rename(&sibling, &baseline)?;
            assert!(unsafe { inspect_failed_baseline(&parent, &mut journal) }.is_err());
            assert!(unsafe { crate::storage::inspect_btrfs_pair(&parent, &mut journal) }.is_err());
            std::fs::rename(&baseline, &sibling)?;
            std::fs::rename(&saved, &baseline)?;
            let container = parent.join("checked-container");
            let saved = parent.join("checked-container-saved");
            std::fs::rename(&container, &saved)?;
            std::fs::rename(other_parent.join("checked-container"), &container)?;
            assert!(unsafe { crate::storage::inspect_btrfs_pair(&parent, &mut journal) }.is_err());
            std::fs::rename(&container, other_parent.join("checked-container"))?;
            std::fs::rename(&saved, &container)?;
        }
        for (index, states) in [
            vec![State::Active, State::Finalizing],
            vec![State::Active, State::Finalizing, State::FinalizingFailed],
            vec![State::PreparingFailed, State::FailedFinalizing],
        ]
        .into_iter()
        .enumerate()
        {
            let root = parent.join(format!("unresolved-baseline-journal-{index}"));
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: the guest protects the synthetic journal and baseline.
            let mut journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&checked_record) }.map_err(io::Error::other)?;
            let identity = checked_journal.baseline_identity()?;
            unsafe { journal.publish_baseline_identity(&identity) }.map_err(io::Error::other)?;
            for state in &states {
                unsafe { journal.append(*state) }.map_err(io::Error::other)?;
            }
            // SAFETY: the guest independently protects and quiesces the baseline.
            let view = unsafe { inspect_finalizing_baseline(&parent, &mut journal) }?;
            assert_eq!(view.read_file(Path::new("file"), 8)?, b"baseline");
            assert!(view.read_file(Path::new("file"), 7).is_err());
            assert!(view.read_file(Path::new("../file"), 8).is_err());
            drop(view);
            assert_eq!(journal.head()?.unwrap().state, *states.last().unwrap());
            let saved = parent.join("unresolved-baseline-saved");
            std::fs::rename(&baseline, &saved)?;
            std::fs::rename(&sibling, &baseline)?;
            // SAFETY: the test-owned replacement must fail identity validation.
            assert!(unsafe { inspect_finalizing_baseline(&parent, &mut journal) }.is_err());
            std::fs::rename(&baseline, &sibling)?;
            std::fs::rename(&saved, &baseline)?;
        }
        // A separate journal is needed for the pre-existing descriptor test.
        let checked_root2 = parent.join("checked-baseline-journal-2");
        std::fs::create_dir(&checked_root2)?;
        std::fs::create_dir(checked_root2.join("entries"))?;
        std::fs::create_dir(checked_root2.join("staging"))?;
        std::fs::write(checked_root2.join("lock"), b"")?;
        let mut checked_journal = unsafe { ProtectedJournal::open(&checked_root2) }?;
        unsafe { checked_journal.initialize(&checked_record) }.map_err(io::Error::other)?;
        unsafe {
            checked_journal.publish_baseline_identity(
                &crate::transaction_record::BtrfsIdentityRecord {
                    version: 1,
                    transaction_id: "checked-baseline".into(),
                    name: "baseline".into(),
                    filesystem_id: baseline_identity.filesystem_id,
                    tree_id: baseline_identity.tree_id,
                    uuid: baseline_identity.uuid,
                },
            )
        }
        .map_err(io::Error::other)?;
        // SAFETY: the guest protects the baseline and journal in this namespace.
        let checked = unsafe { reopen_guest_baseline(&parent, &mut checked_journal) }?;
        // The guest owns both paths; replace the name after opening to verify
        // mount construction uses the pinned descriptor, not a fresh lookup.
        let saved_baseline = parent.join("checked-baseline-saved");
        std::fs::rename(&baseline, &saved_baseline)?;
        std::fs::create_dir(&baseline)?;
        std::fs::write(baseline.join("file"), b"substitute")?;
        // SAFETY: the same trusted namespace and protected layer are used.
        let mut owner = unsafe {
            crate::offline_fixture::MountedFixtureOwner::mount_checked_baseline(
                &namespace, checked, &mut layer, &target,
            )
        }?;
        assert_eq!(owner.head()?.unwrap().state, State::Preparing);
        assert!(unsafe { owner.record_exec_observed("wrong") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::Preparing);
        // SAFETY: this test simulates a trusted launch observation.
        unsafe { owner.record_exec_observed("checked-baseline") }.map_err(io::Error::other)?;
        assert_eq!(std::fs::read(target.join("file"))?, b"baseline");
        std::fs::write(target.join("file"), b"overlay")?;
        assert_eq!(std::fs::read(target.join("file"))?, b"overlay");
        assert_eq!(std::fs::read(saved_baseline.join("file"))?, b"baseline");
        assert_eq!(std::fs::read(baseline.join("file"))?, b"substitute");
        // SAFETY: no process uses this disposable fixture mount.
        unsafe { owner.finalize_retained("checked-baseline") }.map_err(io::Error::other)?;
        assert_eq!(owner.head()?.unwrap().state, State::Retained);
        drop(owner);
        layer.discard()?;
        std::fs::remove_file(baseline.join("file"))?;
        std::fs::remove_dir(&baseline)?;
        std::fs::rename(saved_baseline, &baseline)?;
        // SAFETY: this test owns and quiesces its disposable filesystem.
        let error = unsafe { create_baseline(&source, &baseline) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let file = std::fs::File::open(baseline.join("file"))?;
        let mut value = [0; 32];
        let length = fs::fgetxattr(&file, "user.backwrap", &mut value[..])?;
        assert_eq!(&value[..length], b"attribute");
        let nested = source.join("nested");
        let mount_target = source.join("mount");
        std::fs::create_dir(&mount_target)?;
        rustix::mount::mount_bind(&parent, &mount_target)?;
        assert!(inspect_subvolume(&source).is_err());
        rustix::mount::unmount(&mount_target, rustix::mount::UnmountFlags::empty())?;
        std::fs::remove_dir(&mount_target)?;
        let status = Command::new("/usr/bin/btrfs")
            .args(["subvolume", "create"])
            .arg(&nested)
            .status()?;
        assert!(status.success());
        assert!(
            inspect_subvolume(&source)
                .unwrap_err()
                .to_string()
                .contains("nested")
        );
        Ok(())
    }
}
