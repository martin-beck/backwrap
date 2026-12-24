// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Retained storage composition for a trusted transaction owner.
//!
//! This is not a sandbox, an execution authorization, or crash recovery.

use std::io;
use std::path::Path;

use crate::overlay_mount::{OverlayMount, PrivateMountNamespace};
use crate::storage::{DescriptorStorageOwner, PreparingStorageOwner};
use crate::transaction_record::ProtectedJournal;

/// A checked mount borrowing the preparing owner and its journal exclusively.
///
/// Dropping this value does not unmount, stop users, or resolve failures.
/// A live mounted workspace prevents borrowing or discarding its storage:
///
/// ```compile_fail
/// # fn example<'a>(owner: &'a mut backwrap::storage::PreparingStorageOwner, ns: &'a backwrap::overlay_mount::PrivateMountNamespace, parent: &std::path::Path, target: &std::path::Path) {
/// let mounted = unsafe { backwrap::storage_workspace::MountedWorkspace::mount(owner, ns, parent, target) }.unwrap();
/// let _ = owner.prepared_parts();
/// drop(mounted);
/// # }
/// ```
#[must_use = "retain the mount until its users have stopped and unmount succeeds"]
pub struct MountedWorkspace<'a> {
    journal: &'a mut ProtectedJournal,
    mount: OverlayMount<'a>,
    target: std::path::PathBuf,
}

/// A checked baseline and descriptor-owned writable layer held together.
/// This retains neither independent recovery nor process quiescence authority.
///
/// ```compile_fail
/// # fn example<'a>(owner: &'a mut backwrap::storage::DescriptorStorageOwner, ns: &'a backwrap::overlay_mount::PrivateMountNamespace, target: &std::path::Path) {
/// let mounted = unsafe { backwrap::storage_workspace::MountedDescriptorWorkspace::mount(owner, ns, target) }.unwrap();
/// let _ = owner.journal();
/// drop(mounted);
/// # }
/// ```
#[must_use = "retain the mount until its users have stopped and unmount succeeds"]
pub struct MountedDescriptorWorkspace<'a> {
    journal: &'a mut ProtectedJournal,
    mount: OverlayMount<'a>,
    target: std::path::PathBuf,
}

impl<'a> MountedDescriptorWorkspace<'a> {
    /// Mount the journal-associated baseline against its retained layer.
    ///
    /// # Safety
    /// Authenticate and protect the source, parent, journal, target and private
    /// namespace; resolve partial publications and stop users before unmount.
    /// Prepare all descriptors in this mount namespace. No launch, cleanup,
    /// quiescence or crash-recovery authorization follows from this operation.
    pub unsafe fn mount(
        owner: &'a mut DescriptorStorageOwner,
        namespace: &'a PrivateMountNamespace,
        target: &Path,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the protected-baseline obligations.
        let baseline = unsafe { owner.baseline_fd() }?;
        let (journal, layer) = owner
            .ready_parts()
            .ok_or_else(|| io::Error::other("descriptor workspace is not ready"))?;
        let mount = namespace.mount_descriptor_fd(&baseline, layer, target)?;
        Ok(Self {
            journal,
            mount,
            target: target.to_owned(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.target
    }

    pub fn journal(&self) -> &ProtectedJournal {
        self.journal
    }

    /// Borrow the root descriptor retained by this mount operation.
    ///
    /// A borrow prevents safe mutable access to this workspace until it ends,
    /// but duplicated or transferred descriptors may outlive that borrow.
    /// This does not authenticate the mount, establish quiescence, or grant
    /// launch, publication, unmount, or recovery authority.
    ///
    /// ```compile_fail
    /// # fn example(mounted: &mut backwrap::storage_workspace::MountedDescriptorWorkspace<'_>) {
    /// let root = mounted.mounted_root().unwrap();
    /// unsafe { mounted.unmount() }.unwrap();
    /// let _ = root;
    /// # }
    /// ```
    pub fn mounted_root(&self) -> io::Result<std::os::fd::BorrowedFd<'_>> {
        self.mount.root()
    }

    /// Observe that the protected path still denotes this active overlay root.
    /// This point-in-time check does not establish ownership or quiescence.
    pub fn verify_active_root(&self) -> io::Result<()> {
        let current = rustix::fs::open(
            &self.target,
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        if !self.mount.matches_root(&current)? {
            return Err(io::Error::other(
                "workspace path does not match the retained overlay root",
            ));
        }
        Ok(())
    }

    /// Borrow the journal for a separately authorized lifecycle transition.
    ///
    /// # Safety
    /// The caller must enforce every journal obligation and must not finalize,
    /// roll back, clean up, or publish results while the workspace is mounted.
    pub unsafe fn journal_mut(&mut self) -> &mut ProtectedJournal {
        self.journal
    }

    /// Record lifecycle intent without unmounting or changing the layer.
    ///
    /// # Safety
    /// The caller must exclusively own the journal, establish the requested
    /// execution outcome and exclude other writers. This does not establish
    /// quiescence, authorize unmount, or perform a filesystem operation.
    pub(crate) unsafe fn append_mounted_intent(
        &mut self,
        state: crate::transaction_record::State,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same intent obligations.
        unsafe { append_mounted_intent(self.journal, state) }
    }

    #[cfg(test)]
    pub(crate) unsafe fn append_mounted_intent_with(
        &mut self,
        state: crate::transaction_record::State,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same intent obligations.
        unsafe { append_mounted_intent_with(self.journal, state, inject) }
    }

    /// Borrow the journal only after this owner successfully unmounted.
    ///
    /// # Safety
    /// The caller must protect the layer and journal and exclude all other
    /// writers or remounts until its publication is resolved.
    pub(crate) unsafe fn unmounted_journal_mut(&mut self) -> io::Result<&mut ProtectedJournal> {
        if self.mount.is_active() {
            return Err(io::Error::other("workspace remains mounted"));
        }
        Ok(self.journal)
    }

    /// Unmount only after independently stopping all mount users.
    ///
    /// # Safety
    /// The caller must protect the namespace and target, and stop all users.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        self.mount.unmount()
    }
}

impl<'a> MountedWorkspace<'a> {
    /// Mount the prepared, journal-associated baseline and overlay.
    ///
    /// # Safety
    /// The caller must protect the journal, storage and mount paths, resolve
    /// ambiguous publications, keep the namespace and filesystem stable, and
    /// independently establish all ownership and lifecycle requirements of
    /// the underlying mount and baseline APIs. Do not execute untrusted code
    /// on the basis of these identity checks. Before unmount, independently
    /// stop all users. Dropping this owner does not provide crash recovery.
    pub unsafe fn mount(
        owner: &'a mut PreparingStorageOwner,
        namespace: &'a PrivateMountNamespace,
        parent: &Path,
        target: &Path,
    ) -> io::Result<Self> {
        let (journal, layer) = owner
            .prepared_parts()
            .ok_or_else(|| io::Error::other("transaction storage preparation is incomplete"))?;
        // SAFETY: the caller accepts the baseline and mount obligations.
        let baseline = unsafe { crate::storage_snapshot::reopen_guest_baseline(parent, journal) }?;
        let (directory, journal) = baseline.into_parts();
        layer.check_btrfs_journal(journal)?;
        let mount = namespace.mount_overlay_fd(&directory, layer, target)?;
        Ok(Self {
            journal,
            mount,
            target: target.to_owned(),
        })
    }

    /// Inspect the retained journal without releasing the mount.
    pub fn journal(&self) -> &ProtectedJournal {
        self.journal
    }

    /// The caller-protected workspace path in the owner's mount namespace.
    pub fn path(&self) -> &Path {
        &self.target
    }

    /// Check that the protected path still names this live overlay root.
    ///
    /// This is a point-in-time observation, not ownership or quiescence
    /// evidence. The caller must protect the path, mount and namespace through
    /// every later use. An attempted unmount invalidates this observation even
    /// when unmount failed, because the retained root descriptor was released.
    pub fn verify_active_root(&self) -> io::Result<()> {
        use rustix::fs::{self, Mode, OFlags};

        let current = fs::open(
            &self.target,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if !self.mount.matches_root(&current)? {
            return Err(io::Error::other(
                "workspace path does not match the retained overlay root",
            ));
        }
        Ok(())
    }

    /// Borrow the journal for a separately authorized lifecycle transition.
    ///
    /// # Safety
    /// The caller must enforce every obligation of the journal operation;
    /// retaining this mount does not establish process or mount quiescence,
    /// or authorize finalization, rollback, cleanup, or result publication.
    /// The caller must not perform those actions while the workspace is mounted.
    pub unsafe fn journal_mut(&mut self) -> &mut ProtectedJournal {
        self.journal
    }

    /// Record lifecycle intent without unmounting or changing the layer.
    ///
    /// # Safety
    /// The caller must exclusively own the journal, establish the requested
    /// execution outcome and exclude other writers. This does not establish
    /// quiescence, authorize unmount, or perform a filesystem operation.
    pub(crate) unsafe fn append_mounted_intent(
        &mut self,
        state: crate::transaction_record::State,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same intent obligations.
        unsafe { append_mounted_intent(self.journal, state) }
    }

    #[cfg(test)]
    pub(crate) unsafe fn append_mounted_intent_with(
        &mut self,
        state: crate::transaction_record::State,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same intent obligations.
        unsafe { append_mounted_intent_with(self.journal, state, inject) }
    }

    /// Borrow the journal only after this owner successfully unmounted.
    ///
    /// # Safety
    /// The caller must protect the layer and journal and exclude all other
    /// writers or remounts until its publication is resolved.
    pub(crate) unsafe fn unmounted_journal_mut(&mut self) -> io::Result<&mut ProtectedJournal> {
        if self.mount.is_active() {
            return Err(io::Error::other("workspace remains mounted"));
        }
        Ok(self.journal)
    }

    /// Unmount after independently establishing that all users have stopped.
    /// An error keeps this owner available for inspection and retry.
    ///
    /// # Safety
    /// The caller must protect the namespace and paths and stop all mount users.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        self.mount.unmount()
    }
}

unsafe fn append_mounted_intent(
    journal: &mut ProtectedJournal,
    state: crate::transaction_record::State,
) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
    // SAFETY: the caller accepts the same intent obligations.
    unsafe { append_mounted_intent_with(journal, state, &mut |_| Ok(())) }
}

unsafe fn append_mounted_intent_with(
    journal: &mut ProtectedJournal,
    state: crate::transaction_record::State,
    inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
    use crate::transaction_record::State;
    if !matches!(
        state,
        State::ActiveFailed | State::Finalizing | State::FailedFinalizing
    ) {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported mounted intent").into(),
        );
    }
    // SAFETY: the caller accepts the protected, exclusive journal contract.
    unsafe { journal.append_with(state, inject) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction_record::{Backend, Record, State};
    use rustix::fs::{self, Mode, OFlags};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    #[test]
    #[ignore = "helper for the disposable mount descriptor guest"]
    fn mount_descriptor_peer() -> Result<(), Box<dyn std::error::Error>> {
        let fd: i32 = std::env::var("BACKWRAP_MOUNT_PEER_FD")?.parse()?;
        // SAFETY: the isolated test launcher passes this private socket fd.
        let channel = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
        channel.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        let descriptor = crate::supervisor_transfer::receive_descriptor(&channel)?;
        let expected = std::fs::File::open(std::env::var_os("BACKWRAP_MOUNT_PEER_PATH").unwrap())?;
        let matches = crate::overlay_mount::same_live_directory(&descriptor, &expected)?;
        channel.send(if matches { b"M" } else { b"X" })?;
        Ok(())
    }

    fn launch_mount_peer(
        channel: &std::os::unix::net::UnixDatagram,
        expected: &Path,
    ) -> io::Result<std::process::Child> {
        let fd = channel.as_raw_fd();
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--ignored",
                "--exact",
                "storage_workspace::tests::mount_descriptor_peer",
            ])
            .env("BACKWRAP_MOUNT_PEER_FD", fd.to_string())
            .env("BACKWRAP_MOUNT_PEER_PATH", expected);
        // SAFETY: only this test socket is inherited by the isolated helper.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn()
    }

    struct PeerCleanup(std::process::Child);

    impl Drop for PeerCleanup {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable Btrfs filesystem and mount namespace"]
    fn descriptor_workspace_retains_associated_baseline() -> Result<(), Box<dyn std::error::Error>>
    {
        let parent = tempfile::Builder::new()
            .prefix("descriptor-workspace-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"before")?;
        let journal_root = tempfile::tempdir()?;
        std::fs::create_dir(journal_root.path().join("entries"))?;
        std::fs::create_dir(journal_root.path().join("staging"))?;
        std::fs::write(journal_root.path().join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(journal_root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "descriptor-workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let namespace = PrivateMountNamespace::enter()?;
        let open = |path: &Path| {
            fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        let parent_fd = open(parent.path())?;
        let source_fd = open(&source)?;
        let mut owner =
            unsafe { DescriptorStorageOwner::new(journal, "descriptor-workspace".into()) };
        unsafe { owner.prepare(&parent_fd, "overlay") }?;
        let target = tempfile::tempdir()?;
        assert!(
            unsafe { MountedDescriptorWorkspace::mount(&mut owner, &namespace, target.path()) }
                .is_err()
        );
        unsafe { owner.prepare_baseline(&source_fd, "baseline") }?;
        assert!(unsafe { owner.prepare_baseline(&source_fd, "other") }.is_err());
        let moved = parent.path().with_extension("moved");
        std::fs::rename(parent.path(), &moved)?;
        let mut mount =
            unsafe { MountedDescriptorWorkspace::mount(&mut owner, &namespace, target.path()) }?;
        mount.verify_active_root()?;
        for (expected, answer) in [(target.path(), b"M"), (moved.as_path(), b"X")] {
            let (manager, peer) = std::os::unix::net::UnixDatagram::pair()?;
            manager.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
            let mut child = PeerCleanup(launch_mount_peer(&peer, expected)?);
            drop(peer);
            crate::supervisor_transfer::send_descriptor(&manager, mount.mounted_root()?)?;
            let mut reply = [0; 1];
            assert_eq!(manager.recv(&mut reply)?, 1);
            assert_eq!(&reply, answer);
            assert!(child.0.wait()?.success());
            mount.verify_active_root()?;
        }
        let (manager, peer) = std::os::unix::net::UnixDatagram::pair()?;
        drop(peer);
        assert!(
            crate::supervisor_transfer::send_descriptor(&manager, mount.mounted_root()?).is_err()
        );
        mount.verify_active_root()?;
        assert_eq!(mount.journal().head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read(mount.path().join("file"))?, b"before");
        std::fs::write(mount.path().join("file"), b"changed")?;
        assert_eq!(std::fs::read(moved.join("source/file"))?, b"before");
        let nested = mount.path().join("nested");
        std::fs::create_dir(&nested)?;
        rustix::mount::mount(
            "tmpfs",
            &nested,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )?;
        assert!(unsafe { mount.unmount() }.is_err());
        assert!(mount.verify_active_root().is_err());
        assert!(mount.mounted_root().is_err());
        assert_eq!(mount.journal().head()?.unwrap().state, State::Preparing);
        rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
        unsafe { mount.unmount() }?;
        assert!(mount.mounted_root().is_err());
        drop(mount);
        assert_eq!(std::fs::read(moved.join("overlay/upper/file"))?, b"changed");
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable Btrfs filesystem and mount namespace"]
    fn prepared_workspace_runs_and_retains_changes() -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::Builder::new()
            .prefix("workspace-owner-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"before")?;
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        // SAFETY: this disposable guest owns and protects the journal.
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let mut owner = unsafe { PreparingStorageOwner::new(journal, "workspace".into()) };
        let namespace = PrivateMountNamespace::enter()?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        assert!(
            unsafe { MountedWorkspace::mount(&mut owner, &namespace, parent.path(), &target) }
                .is_err()
        );
        unsafe { owner.prepare(&source, parent.path()) }?;
        let wrong_parent = tempfile::tempdir()?;
        assert!(
            unsafe {
                MountedWorkspace::mount(&mut owner, &namespace, wrong_parent.path(), &target)
            }
            .is_err()
        );
        std::fs::write(target.join("occupied"), b"preserve")?;
        assert!(
            unsafe { MountedWorkspace::mount(&mut owner, &namespace, parent.path(), &target) }
                .is_err()
        );
        std::fs::remove_file(target.join("occupied"))?;
        let mut mounted =
            unsafe { MountedWorkspace::mount(&mut owner, &namespace, parent.path(), &target) }?;
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read(mounted.path().join("file"))?, b"before");
        assert!(
            Command::new("/bin/busybox")
                .args(["sh", "-c", "printf changed > file"])
                .current_dir(mounted.path())
                .status()?
                .success()
        );
        assert_eq!(std::fs::read(mounted.path().join("file"))?, b"changed");
        assert_eq!(std::fs::read(source.join("file"))?, b"before");
        let nested = mounted.path().join("nested");
        std::fs::create_dir(&nested)?;
        rustix::mount::mount(
            "tmpfs",
            &nested,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )?;
        assert!(unsafe { mounted.unmount() }.is_err());
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Preparing);
        assert_eq!(std::fs::read(mounted.path().join("file"))?, b"changed");
        rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
        unsafe { mounted.unmount() }?;
        drop(mounted);
        assert_eq!(
            std::fs::read(parent.path().join("overlay/upper/file"))?,
            b"changed"
        );
        assert_eq!(owner.journal().head()?.unwrap().state, State::Preparing);
        Ok(())
    }

    #[test]
    fn failed_preparation_retains_journal_and_disallows_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let mut owner = unsafe { PreparingStorageOwner::new(journal, "workspace".into()) };
        let parent = tempfile::tempdir()?;
        assert!(unsafe { owner.prepare(&parent.path().join("missing"), parent.path()) }.is_err());
        assert!(owner.attempted());
        assert!(owner.prepared_parts().is_none());
        assert_eq!(owner.journal().head()?.unwrap().state, State::Preparing);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert!(unsafe { owner.prepare(&parent.path().join("missing"), parent.path()) }.is_err());
        Ok(())
    }
}
