// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Trusted OverlayFS mount setup, not a launcher or sandbox.
//!
//! The caller must use a dedicated single-threaded helper and trusted paths,
//! prevent untrusted access to the layer directories, and stop all users before
//! unmounting. This module does not validate lower filesystem objects or nested
//! mounts, manage descendants, or prevent access to the original lower tree.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self, Mode, OFlags};
use rustix::mount::{
    self, FsMountFlags, FsOpenFlags, MountAttrFlags, MountPropagationFlags, MoveMountFlags,
    UnmountFlags,
};
use rustix::thread::{self, UnshareFlags};

use crate::storage::{DescriptorBtrfsLayer, DescriptorStorageOwner, OverlayTransaction};

enum MountLayer<'a> {
    Path(&'a mut OverlayTransaction),
    Descriptor(&'a mut DescriptorBtrfsLayer),
}

impl MountLayer<'_> {
    fn is_mounted(&self) -> bool {
        match self {
            Self::Path(layer) => layer.is_mounted(),
            Self::Descriptor(layer) => layer.is_mounted(),
        }
    }
    fn open_layers(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        match self {
            Self::Path(layer) => layer.open_layers(),
            Self::Descriptor(layer) => layer.open_layers(),
        }
    }
    fn set_mounted(&mut self, mounted: bool) {
        match self {
            Self::Path(layer) => layer.set_mounted(mounted),
            Self::Descriptor(layer) => layer.set_mounted(mounted),
        }
    }
}

/// A mount namespace created and made recursively private by this helper.
///
/// Entering the namespace changes the calling thread permanently. No other
/// thread may share its filesystem context; use only in a dedicated helper.
pub struct PrivateMountNamespace {
    _not_send_or_sync: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PrivateMountNamespace {
    /// Create a new mount namespace and prevent propagation in either direction.
    /// If propagation setup fails, the caller remains in the new namespace and
    /// must abort rather than proceed with mounting.
    pub fn enter() -> io::Result<Self> {
        // SAFETY: NEWNS does not request FILES, and this API requires a dedicated helper.
        unsafe { thread::unshare_unsafe(UnshareFlags::NEWNS) }?;
        mount::mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )?;
        Ok(Self {
            _not_send_or_sync: std::marker::PhantomData,
        })
    }

    /// Mount one prepared transaction over an existing trusted empty directory.
    ///
    /// Requires kernel OverlayFS fd-layer support (Linux 6.13 or newer). All
    /// paths and their ancestors must remain trusted and stable until unmount.
    /// Dropping an active handle leaves the layer marked mounted and prevents
    /// discard; a recovery path must be provided by a future supervisor.
    pub fn mount_overlay<'a>(
        &'a self,
        lower: &Path,
        layer: &'a mut OverlayTransaction,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        let lower_fd = fs::open(
            lower,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        self.mount_overlay_fd(&lower_fd, layer, target)
    }

    /// Mount with a previously checked baseline held through construction.
    ///
    /// # Safety
    /// The caller must uphold the baseline view and mount path obligations,
    /// keep the filesystem and mount namespace stable, and independently
    /// prevent changes to the baseline. This does not prove ownership or
    /// quiescence. The checked descriptor must be from this mount namespace.
    pub unsafe fn mount_checked_baseline<'a>(
        &'a self,
        lower: &crate::storage_snapshot::GuestBaselineView<'_>,
        layer: &'a mut OverlayTransaction,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        self.mount_overlay_fd(&lower.directory(), layer, target)
    }

    pub(crate) fn mount_overlay_fd<'a>(
        &'a self,
        lower: &impl AsFd,
        layer: &'a mut OverlayTransaction,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        self.mount_with_layer(lower, MountLayer::Path(layer), target)
    }

    /// Mount a ready descriptor-owned layer with a caller-protected lower fd.
    ///
    /// # Safety
    /// Authenticate and protect the owner, lower, target and namespace. Prepare
    /// the layer and open its parent, lower and target in this private mount
    /// namespace; descriptors from another namespace are not supported.
    /// Independently establish baseline quiescence and stop all users before
    /// unmount. This mount does not authorize launch or crash recovery.
    pub unsafe fn mount_descriptor_layer<'a>(
        &'a self,
        lower: &impl AsFd,
        owner: &'a mut DescriptorStorageOwner,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        let layer = owner
            .ready_layer_mut()
            .ok_or_else(|| io::Error::other("descriptor layer is not ready"))?;
        self.mount_with_layer(lower, MountLayer::Descriptor(layer), target)
    }

    pub(crate) fn mount_descriptor_fd<'a>(
        &'a self,
        lower: &impl AsFd,
        layer: &'a mut DescriptorBtrfsLayer,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        self.mount_with_layer(lower, MountLayer::Descriptor(layer), target)
    }

    fn mount_with_layer<'a>(
        &'a self,
        lower: &impl AsFd,
        mut layer: MountLayer<'a>,
        target: &Path,
    ) -> io::Result<OverlayMount<'a>> {
        if layer.is_mounted() {
            return Err(io::Error::other(
                "overlay layer already has an active mount",
            ));
        }
        if std::fs::read_dir(target)?.next().transpose()?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "overlay target must be empty",
            ));
        }
        let open_directory = |path: &Path| {
            fs::open(
                path,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        let (upper_fd, work_fd) = layer.open_layers()?;
        let target_fd = open_directory(target)?;
        let context = mount::fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)?;
        mount::fsconfig_set_fd(&context, "lowerdir+", lower)?;
        mount::fsconfig_set_fd(&context, "upperdir", &upper_fd)?;
        mount::fsconfig_set_fd(&context, "workdir", &work_fd)?;
        mount::fsconfig_create(&context)?;
        let mounted = mount::fsmount(
            &context,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV,
        )?;
        mount::move_mount(
            &mounted,
            "",
            &target_fd,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )?;
        layer.set_mounted(true);
        Ok(OverlayMount {
            target: target.to_owned(),
            active: true,
            root: Some(mounted),
            unmount_failed: false,
            layer,
            _not_send_or_sync: std::marker::PhantomData,
        })
    }
}

/// A mount in the calling thread's private namespace. Dropping does not unmount.
#[must_use = "explicitly unmount before discarding the storage layer"]
pub struct OverlayMount<'a> {
    target: std::path::PathBuf,
    active: bool,
    root: Option<OwnedFd>,
    unmount_failed: bool,
    layer: MountLayer<'a>,
    _not_send_or_sync: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl OverlayMount<'_> {
    pub(crate) fn root(&self) -> io::Result<BorrowedFd<'_>> {
        if !self.active {
            return Err(io::Error::other("overlay mount is not active"));
        }
        self.root
            .as_ref()
            .map(AsFd::as_fd)
            .ok_or_else(|| io::Error::other("mount root unavailable after unmount attempt"))
    }

    /// Observe whether an open directory is this active mount root.
    ///
    /// The caller must protect the target and namespace throughout mounting and
    /// observation. Mount IDs and inode values do not authenticate ownership,
    /// prove quiescence, or authorize export or cleanup. This comparison is
    /// valid only for the current live mount; it is not a durable identity.
    pub fn matches_root(&self, candidate: &impl AsFd) -> io::Result<bool> {
        if !self.active {
            return Err(io::Error::other("overlay mount is not active"));
        }
        let current = self.root.as_ref().ok_or_else(|| {
            io::Error::other("mount root observation unavailable after unmount attempt")
        })?;
        same_live_directory(current, candidate)
    }

    /// Unmount after all users have stopped. Errors preserve the handle for retry.
    pub fn unmount(&mut self) -> io::Result<()> {
        if self.active {
            self.root.take();
            if let Err(error) = mount::unmount(&self.target, UnmountFlags::empty()) {
                self.unmount_failed = true;
                return Err(error.into());
            }
            self.active = false;
            self.unmount_failed = false;
            self.layer.set_mounted(false);
        }
        Ok(())
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    pub(crate) fn observed_unmount_failure(&self) -> bool {
        self.active && self.unmount_failed
    }

    pub(crate) fn clear_unmount_failure(&mut self) {
        self.unmount_failed = false;
    }
}

pub(crate) fn same_live_directory(left: &impl AsFd, right: &impl AsFd) -> io::Result<bool> {
    let inspect = |fd: &dyn AsFd| -> io::Result<_> {
        let stat = fs::statx(
            fd.as_fd(),
            "",
            fs::AtFlags::EMPTY_PATH,
            fs::StatxFlags::TYPE | fs::StatxFlags::INO | fs::StatxFlags::MNT_ID,
        )?;
        let required = fs::StatxFlags::TYPE | fs::StatxFlags::INO | fs::StatxFlags::MNT_ID;
        if stat.stx_mask & required.bits() != required.bits() {
            return Err(io::Error::other("mount identity is unavailable"));
        }
        Ok(stat)
    };
    let a = inspect(left)?;
    let b = inspect(right)?;
    Ok(a.stx_mode & libc::S_IFMT as u16 == libc::S_IFDIR as u16
        && b.stx_mode & libc::S_IFMT as u16 == libc::S_IFDIR as u16
        && (a.stx_mnt_id, a.stx_dev_major, a.stx_dev_minor, a.stx_ino)
            == (b.stx_mnt_id, b.stx_dev_major, b.stx_dev_minor, b.stx_ino))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{OverlayStorage, StorageBackend};
    use std::process::Command;

    #[test]
    #[ignore = "requires a disposable Btrfs guest and mount namespace"]
    fn descriptor_owner_mount_retains_layer_and_rejects_reuse()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::Builder::new()
            .prefix("descriptor-mount-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let journal_path = parent.path().join("journal");
        std::fs::create_dir(&journal_path)?;
        std::fs::create_dir(journal_path.join("entries"))?;
        std::fs::create_dir(journal_path.join("staging"))?;
        std::fs::write(journal_path.join("lock"), b"")?;
        let ns = PrivateMountNamespace::enter()?;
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
        let layers = parent.path().join("layers");
        std::fs::create_dir(&layers)?;
        let parent_fd = std::fs::File::open(&layers)?;
        let retained = parent.path().join("retained");
        std::fs::rename(&layers, &retained)?;
        std::fs::create_dir(&layers)?;
        // SAFETY: this guest owns all paths and retains errors.
        let mut owner = unsafe { DescriptorStorageOwner::new(journal, "task".into()) };
        let lower = parent.path().join("lower");
        let target = parent.path().join("target");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(&target)?;
        std::fs::write(lower.join("file"), "before")?;
        let lower_fd = std::fs::File::open(&lower)?;
        // SAFETY: the unready owner must fail before touching the target.
        assert!(unsafe { ns.mount_descriptor_layer(&lower_fd, &mut owner, &target) }.is_err());
        // SAFETY: this guest protects the retained parent and journal.
        unsafe { owner.prepare(&parent_fd, "overlay") }?;
        std::fs::write(target.join("keep"), "preserve")?;
        // SAFETY: a nonempty target must be rejected without modification.
        assert!(unsafe { ns.mount_descriptor_layer(&lower_fd, &mut owner, &target) }.is_err());
        assert_eq!(std::fs::read_to_string(target.join("keep"))?, "preserve");
        std::fs::remove_file(target.join("keep"))?;
        let invalid_lower = std::fs::File::open(lower.join("file"))?;
        // SAFETY: an invalid lower descriptor must not mount the layer.
        assert!(unsafe { ns.mount_descriptor_layer(&invalid_lower, &mut owner, &target) }.is_err());
        // SAFETY: the isolated guest protects lower, owner, target and namespace.
        let mut mounted = unsafe { ns.mount_descriptor_layer(&lower_fd, &mut owner, &target) }?;
        std::fs::write(target.join("file"), "after")?;
        assert_eq!(std::fs::read_to_string(lower.join("file"))?, "before");
        assert_eq!(std::fs::read_to_string(target.join("file"))?, "after");
        let nested = target.join("nested");
        std::fs::create_dir(&nested)?;
        rustix::mount::mount_bind(&lower, &nested)?;
        let mounted_fd = std::fs::File::open(&target)?;
        assert!(mounted.matches_root(&mounted_fd)?);
        drop(mounted_fd);
        assert!(mounted.unmount().is_err());
        let after_failed_unmount = std::fs::File::open(&target)?;
        assert!(mounted.matches_root(&after_failed_unmount).is_err());
        drop(after_failed_unmount);
        rustix::mount::unmount(&nested, UnmountFlags::empty())?;
        mounted.unmount()?;
        drop(mounted);
        assert!(retained.join("overlay/upper/file").is_file());
        assert!(!layers.join("overlay").exists());
        // SAFETY: the same protected test resources remain valid after unmount.
        let abandoned = unsafe { ns.mount_descriptor_layer(&lower_fd, &mut owner, &target) }?;
        drop(abandoned);
        // SAFETY: duplicate mount must be rejected while the abandoned mount is active.
        assert!(unsafe { ns.mount_descriptor_layer(&lower_fd, &mut owner, &target) }.is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires unprivileged user namespaces and fd-based OverlayFS mounts"]
    fn mount_and_discard_inside_disposable_namespace() -> io::Result<()> {
        if std::env::var_os("BACKWRAP_FD_OVERLAY_TEST_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--fork"])
                .env("BACKWRAP_FD_OVERLAY_TEST_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "overlay_mount::tests::mount_and_discard_inside_disposable_namespace",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success(), "isolated overlay test failed");
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let lower = parent.path().join("lower");
        let target = parent.path().join("target");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(&target)?;
        std::fs::write(lower.join("file"), "before")?;
        let mut layer = OverlayStorage.prepare(parent.path())?;
        let namespace = PrivateMountNamespace::enter()?;
        std::fs::write(target.join("keep"), "not empty")?;
        assert!(
            namespace
                .mount_overlay(&lower, &mut layer, &target)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(target.join("keep"))?, "not empty");
        std::fs::remove_file(target.join("keep"))?;
        assert!(
            namespace
                .mount_overlay(&parent.path().join("missing"), &mut layer, &target)
                .is_err()
        );
        let link = parent.path().join("link");
        std::os::unix::fs::symlink(&lower, &link)?;
        assert!(namespace.mount_overlay(&link, &mut layer, &target).is_err());
        let mut mounted = namespace.mount_overlay(&lower, &mut layer, &target)?;
        std::fs::write(target.join("file"), "after")?;
        assert_eq!(std::fs::read_to_string(lower.join("file"))?, "before");
        assert_eq!(std::fs::read_to_string(target.join("file"))?, "after");
        let nested = target.join("nested");
        std::fs::create_dir(&nested)?;
        rustix::mount::mount_bind(&lower, &nested)?;
        assert!(
            mounted.unmount().is_err(),
            "nested mount must prevent unmount"
        );
        rustix::mount::unmount(&nested, UnmountFlags::empty())?;
        mounted.unmount()?;
        mounted.unmount()?;
        drop(mounted);
        layer.discard()?;
        assert_eq!(std::fs::read_to_string(lower.join("file"))?, "before");

        let mut abandoned = OverlayStorage.prepare(parent.path())?;
        let mounted = namespace.mount_overlay(&lower, &mut abandoned, &target)?;
        drop(mounted);
        assert!(abandoned.discard().is_err());
        assert!(
            namespace
                .mount_overlay(&lower, &mut abandoned, &target)
                .is_err()
        );
        // The namespace is disposable. This cleanup is test-only; the current
        // API intentionally does not clear an abandoned layer's mount state.
        rustix::mount::unmount(&target, UnmountFlags::empty())?;
        abandoned.set_mounted(false);
        abandoned.discard()?;
        Ok(())
    }
}
