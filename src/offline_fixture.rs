// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable controlled-fixture orchestration, not a general launcher.
//!
//! This module has no security or rollback guarantee and must never run untrusted
//! commands. It exists solely to exercise the existing primitives together.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::overlay_mount::{OverlayMount, PrivateMountNamespace};
use crate::storage::{OverlayStorage, StorageBackend};

/// Execute a fixed, controlled shell fixture in a disposable guest.
///
/// # Safety
/// The caller must invoke this in a dedicated single-threaded disposable process
/// with an unshared filesystem context, own the disposable VM and user namespace, ensure the
/// absolute tool paths, directory ancestors and system image are trusted and
/// stable, and ensure the fixture and all available executables are benign.
/// No other thread, signal handler, or library may change the SIGCHLD disposition
/// or wait for or reap the fixture child from before spawn through its reaping.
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
    // SAFETY: the caller accepts the same disposable-fixture obligations.
    unsafe {
        run_fixture(
            bwrap,
            helper,
            parent,
            lower,
            merged,
            FixtureStorage::Discard,
            None,
        )
    }
    .map(|_| ())
}

/// Retain the completed fixture overlay layers for inspection in a disposable guest.
///
/// This retains only private OverlayFS upper and work directories; it is not an
/// independent result image, crash recovery, or a production execution API.
///
/// # Safety
/// The caller must satisfy all requirements of [`run_controlled_fixture`] and
/// protect and eventually remove the returned directory in the disposable guest.
pub unsafe fn run_retained_fixture(
    bwrap: &Path,
    helper: &Path,
    parent: &Path,
    lower: &Path,
    merged: &Path,
) -> io::Result<std::path::PathBuf> {
    // SAFETY: the caller accepts the same disposable-fixture obligations.
    unsafe {
        run_fixture(
            bwrap,
            helper,
            parent,
            lower,
            merged,
            FixtureStorage::Retain,
            None,
        )
    }
}

/// Run the retained controlled fixture using a dedicated Btrfs container.
///
/// # Safety
/// The caller must meet all requirements of [`run_retained_fixture`], own the
/// disposable Btrfs filesystem, and preserve partial containers on failure.
pub unsafe fn run_btrfs_retained_fixture(
    bwrap: &Path,
    helper: &Path,
    parent: &Path,
    lower: &Path,
    merged: &Path,
) -> io::Result<std::path::PathBuf> {
    // SAFETY: the caller accepts the same disposable-fixture obligations.
    unsafe {
        run_fixture(
            bwrap,
            helper,
            parent,
            lower,
            merged,
            FixtureStorage::Btrfs(None),
            None,
        )
    }
}

/// Bind the actual fixture container before mounting and retain it afterwards.
///
/// # Safety
/// The caller must meet [`run_btrfs_retained_fixture`] requirements and protect
/// the journal and its ancestors, and open it in the supplied private mount
/// namespace. This is a controlled fixture, not a lifecycle.
pub unsafe fn run_bound_btrfs_fixture(
    bwrap: &Path,
    helper: &Path,
    parent: &Path,
    lower: &Path,
    merged: &Path,
    binding: (
        &PrivateMountNamespace,
        &mut crate::transaction_record::ProtectedJournal,
    ),
    transaction_id: &str,
) -> io::Result<std::path::PathBuf> {
    // SAFETY: the caller accepts the same fixture and journal obligations.
    unsafe {
        run_fixture(
            bwrap,
            helper,
            parent,
            lower,
            merged,
            FixtureStorage::Btrfs(Some((binding.1, transaction_id))),
            Some(binding.0),
        )
    }
}

enum FixtureStorage<'a> {
    Discard,
    Retain,
    Btrfs(Option<(&'a mut crate::transaction_record::ProtectedJournal, &'a str)>),
}

/// Compatibility name for a checked baseline observation.
pub type GuestBaseline = crate::storage_snapshot::PreparedBaseline;

/// A controlled fixture that keeps its journal and mount borrowed together.
/// This does not verify process quiescence, ownership or durable recovery.
pub struct MountedFixtureOwner<'a> {
    journal: &'a mut crate::transaction_record::ProtectedJournal,
    mount: OverlayMount<'a>,
    retained_before_publication: bool,
    failed_retained_before_publication: bool,
}

/// Inputs for the internal controlled-fixture watchdog.
pub struct FixtureWatchdogSpec<'a> {
    pub supervisor: &'a Path,
    pub cgroup_path: &'a Path,
    pub helper: &'a Path,
    pub executable: &'a Path,
    pub arguments: &'a [std::ffi::OsString],
    pub timeout: std::time::Duration,
    pub nonce: [u8; 16],
}

impl FixtureWatchdogSpec<'_> {
    fn command(&self) -> io::Result<Command> {
        self.command_with_mode("watchdog")
    }

    fn command_with_mode(&self, mode: &'static str) -> io::Result<Command> {
        use std::fmt::Write as _;
        if [
            self.supervisor,
            self.cgroup_path,
            self.helper,
            self.executable,
        ]
        .iter()
        .any(|path| !path.is_absolute())
            || self.nonce == [0; 16]
            || self.timeout.as_millis() == 0
            || self.timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture watchdog requires absolute paths, nonzero nonce and positive millisecond timeout",
            ));
        }
        let mut nonce = String::with_capacity(32);
        for byte in self.nonce {
            write!(&mut nonce, "{byte:02x}").expect("writing to String cannot fail");
        }
        let mut command = Command::new(self.supervisor);
        command
            .arg(mode)
            .arg(self.cgroup_path)
            .arg(self.helper)
            .arg(self.executable)
            .arg(self.timeout.as_millis().to_string())
            .arg(nonce)
            .args(self.arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }
}

/// A single trusted watchdog exchange bound to a borrowed fixture owner.
/// Dropping this value does not stop processes or unmount the fixture.
#[must_use = "retain independent recovery authority until cleanup is verified"]
pub struct LaunchBoundFixture<'a, 'mount> {
    fixture: &'a mut MountedFixtureOwner<'mount>,
    watchdog: crate::supervisor_recovery::WatchdogProcess,
    event: std::os::unix::net::UnixStream,
    result: std::os::unix::net::UnixStream,
    lifetime: std::os::unix::net::UnixStream,
    transaction_id: String,
    nonce: [u8; 16],
    evidence: Option<crate::supervisor_recovery::WatchdogExchangeEvidence>,
    attempted: bool,
    finalization_attempted: bool,
}

/// A trusted teardown attempt retaining the original launch and mount owner.
/// Dropping it does not stop processes, unmount or discard transaction storage.
#[must_use = "retain this owner until process and mount recovery is resolved"]
pub struct FixtureTeardown<'a, 'mount> {
    launch: LaunchBoundFixture<'a, 'mount>,
    recovery: Option<crate::supervisor_recovery::WatchdogRecoveryEvidence>,
    unmounted: bool,
}

impl<'a, 'mount> FixtureTeardown<'a, 'mount> {
    /// Retain the launch owner without initiating cleanup.
    pub fn new(launch: LaunchBoundFixture<'a, 'mount>) -> Self {
        Self {
            launch,
            recovery: None,
            unmounted: false,
        }
    }

    /// Attempt watchdog recovery and cgroup cleanup, preserving both outcomes.
    pub fn recover_processes(
        &mut self,
        timeout: std::time::Duration,
    ) -> &crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.recovery = Some(self.launch.recover(timeout));
        self.recovery.as_ref().expect("recovery was just stored")
    }

    /// Inspect the most recent recovery attempt without consuming its evidence.
    pub fn recovery(&self) -> Option<&crate::supervisor_recovery::WatchdogRecoveryEvidence> {
        self.recovery.as_ref()
    }

    /// Observe the protected journal while retaining all teardown handles.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.launch.head()
    }

    /// Compare a directory handle to this fixture's current merged root.
    /// This point-in-time observation is not ownership or quiescence proof.
    pub fn matches_merged_root(&self, root: &std::fs::File) -> io::Result<bool> {
        self.launch.matches_merged_root(root)
    }

    /// Inspect interrupted layers while retaining the launch and recovery handles.
    /// This does not interpret overlay metadata or alter the journal.
    ///
    /// # Safety
    /// The caller must meet inspect_interrupted_btrfs_pair obligations,
    /// independently establish all process and mount users have stopped, and
    /// protect the journal, storage, paths and cgroup against changes. The
    /// recovery observation is not proof of those conditions or authorization
    /// to unmount, finalize, retry, delete, or roll back.
    pub unsafe fn inspect_interrupted_layers<'b>(
        &'b mut self,
        parent: &Path,
    ) -> io::Result<crate::storage::PairedInspection<'b>> {
        self.require_recovery()?;
        // SAFETY: the caller accepts the same protected, quiescent scope.
        unsafe {
            crate::storage::inspect_interrupted_btrfs_pair(parent, self.launch.fixture.journal)
        }
    }

    /// Unmount after a complete process cleanup observation and independent
    /// confirmation that all mount users stopped. This does not discard storage
    /// or change the journal, and a failure retains the owner for inspection.
    ///
    /// # Safety
    /// The caller must protect the fixture, journal, cgroup and namespace,
    /// prevent migration, new users and mount changes, independently establish
    /// quiescence and resolve ambiguous prior operations. Recovery observations
    /// are not proof of those conditions or authority to discard storage.
    pub unsafe fn unmount_after_recovery(&mut self) -> io::Result<()> {
        if self.unmounted {
            return Ok(());
        }
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| io::Error::other("process recovery has not been attempted"))?;
        if !complete_process_recovery(recovery) {
            return Err(io::Error::other(
                "process recovery is incomplete; retain fixture ownership",
            ));
        }
        require_classified_fixture_outcome(
            self.launch.attempted,
            self.launch.evidence.as_ref(),
            self.launch.watchdog.unwind_recovery_evidence().is_some(),
        )?;
        if matches!(
            self.launch.head()?.map(|record| record.state),
            Some(crate::transaction_record::State::ExecutionUnknown)
        ) {
            return Err(io::Error::other(
                "execution outcome is unknown; retain fixture ownership and storage",
            ));
        }
        // SAFETY: the caller independently establishes quiescence and ownership.
        unsafe { self.launch.fixture.unmount() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Finalize a successful fixture after a complete process recovery
    /// observation. The original owner remains available on every error.
    ///
    /// # Safety
    /// The caller must meet `unmount_after_recovery` and
    /// `LaunchBoundFixture::finalize_retained` obligations. Neither observation
    /// proves quiescence, launch association or durable ownership.
    pub unsafe fn finalize_retained_after_recovery(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        if self.unmounted {
            return Err(
                io::Error::other("fixture was already unmounted without finalization").into(),
            );
        }
        // SAFETY: the caller accepts the same fixture and quiescence obligations.
        unsafe { self.launch.finalize_retained() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Retry after this live owner observed a definite unmount error.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::retry_retained_after_unmount_error`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn retry_retained_after_unmount_error(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe { self.launch.retry_retained_after_unmount_error() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Retry a definitely unpublished retained record without repeating unmount.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::retry_retained_after_unpublished_record`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn retry_retained_after_unpublished_record(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe { self.launch.retry_retained_after_unpublished_record() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Record a completed failed payload while retaining process and mount state.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::record_active_failed`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn record_active_failed_after_recovery(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        if self.unmounted {
            return Err(io::Error::other("fixture was already unmounted").into());
        }
        // SAFETY: the caller accepts the same fixture and quiescence obligations.
        unsafe { self.launch.record_active_failed() }
    }

    /// Record an inconclusive execution outcome while retaining this owner.
    ///
    /// # Safety
    /// The caller must protect the fixture, journal, cgroup and channels,
    /// independently establish all users are stopped, preserve side effects,
    /// and resolve ambiguous prior publications. Recovery observations are not
    /// proof of quiescence, ownership, or authorization to clean up.
    pub unsafe fn record_execution_unknown_after_recovery(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        if self.unmounted {
            return Err(io::Error::other("fixture was already unmounted").into());
        }
        // SAFETY: the caller accepts the same protected and quiescent scope.
        unsafe { self.launch.record_execution_unknown() }
    }

    /// Record an interrupted exchange as an unknown outcome, retaining all handles.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::record_failed_exchange`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn record_failed_exchange_after_recovery(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        if self.unmounted {
            return Err(io::Error::other("fixture was already unmounted").into());
        }
        // SAFETY: the caller accepts the same failure and ownership obligations.
        unsafe { self.launch.record_failed_exchange() }
    }

    /// Finalize an independently observed failed payload without releasing the
    /// teardown owner. An interrupted exchange is not a failed payload result.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::finalize_failed_retained`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn finalize_failed_retained_after_recovery(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        if self.unmounted {
            return Err(
                io::Error::other("fixture was already unmounted without finalization").into(),
            );
        }
        // SAFETY: the caller accepts the failed-finalization obligations.
        unsafe { self.launch.finalize_failed_retained() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Retry after this live owner observed a definite failed-output unmount error.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::retry_failed_retained_after_unmount_error`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn retry_failed_retained_after_unmount_error(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe { self.launch.retry_failed_retained_after_unmount_error() }?;
        self.unmounted = true;
        Ok(())
    }

    /// Retry a definitely unpublished failed-retention record without unmounting again.
    ///
    /// # Safety
    /// The caller must meet `LaunchBoundFixture::retry_failed_retained_after_unpublished_record`
    /// obligations and independently maintain quiescence and protected paths.
    pub unsafe fn retry_failed_retained_after_unpublished_record(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_recovery()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe { self.launch.retry_failed_retained_after_unpublished_record() }?;
        self.unmounted = true;
        Ok(())
    }

    fn require_recovery(&self) -> io::Result<()> {
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| io::Error::other("process recovery has not been attempted"))?;
        if !complete_process_recovery(recovery) {
            return Err(io::Error::other(
                "process recovery is incomplete; retain fixture ownership",
            ));
        }
        Ok(())
    }

    /// Return all original handles without further cleanup or authority claims.
    pub fn into_launch(self) -> LaunchBoundFixture<'a, 'mount> {
        self.launch
    }
}

fn complete_process_recovery(
    recovery: &crate::supervisor_recovery::WatchdogRecoveryEvidence,
) -> bool {
    recovery.reaped_status.is_some()
        && recovery.termination_error.is_none()
        && recovery.cgroup_cleanup.is_ok()
}

impl<'a, 'mount> LaunchBoundFixture<'a, 'mount> {
    #[cfg(test)]
    pub(crate) unsafe fn test_record_active(
        &mut self,
    ) -> Result<crate::transaction_record::Record, crate::transaction_record::PublishError> {
        // SAFETY: this is limited to disposable, exclusively owned guest tests.
        unsafe {
            self.fixture
                .journal
                .append(crate::transaction_record::State::Active)
        }
    }

    /// Start the internal fixture watchdog with the retained cgroup identity.
    /// The caller still selects and protects the executable, payload and mount.
    ///
    /// # Safety
    /// Meet all `spawn` obligations. Paths and the cgroup hierarchy must stay
    /// protected through execution; the identity comparison is point-in-time.
    /// This does not establish process or mount quiescence or crash recovery.
    pub unsafe fn spawn_fixture_watchdog(
        fixture: &'a mut MountedFixtureOwner<'mount>,
        spec: FixtureWatchdogSpec<'_>,
        cgroup: &crate::process_lifecycle::Cgroup,
        transaction_id: String,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the direct watchdog ownership obligations.
        unsafe { Self::spawn_fixture_mode(fixture, spec, cgroup, transaction_id, false) }
    }

    /// Start a nested-helper watchdog while retaining fixture recovery authority.
    ///
    /// # Safety
    /// Meet all `spawn_fixture_watchdog` obligations, and protect the trusted
    /// nested launcher, helper, tracing thread, channels and process identities.
    /// A wrapper status does not independently establish nested payload status.
    /// This does not establish quiescence or crash recovery.
    pub unsafe fn spawn_nested_fixture_watchdog(
        fixture: &'a mut MountedFixtureOwner<'mount>,
        spec: FixtureWatchdogSpec<'_>,
        cgroup: &crate::process_lifecycle::Cgroup,
        transaction_id: String,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the nested watchdog ownership obligations.
        unsafe { Self::spawn_fixture_mode(fixture, spec, cgroup, transaction_id, true) }
    }

    unsafe fn spawn_fixture_mode(
        fixture: &'a mut MountedFixtureOwner<'mount>,
        spec: FixtureWatchdogSpec<'_>,
        cgroup: &crate::process_lifecycle::Cgroup,
        transaction_id: String,
        nested: bool,
    ) -> io::Result<Self> {
        let command = if nested {
            spec.command_with_mode("nested-watchdog")?
        } else {
            spec.command()?
        };
        if !cgroup.matches_path(spec.cgroup_path)? {
            return Err(io::Error::other(
                "fixture watchdog cgroup path does not match retained cgroup",
            ));
        }
        // SAFETY: the caller accepts the trusted watchdog ownership obligations.
        unsafe { Self::spawn(fixture, command, cgroup, transaction_id, spec.nonce) }
    }

    /// Spawn one trusted watchdog and retain its channels with the fixture.
    ///
    /// # Safety
    /// The caller must satisfy `WatchdogProcess::spawn_with_result_and_exec_channel`
    /// requirements and protect the fixture, journal, cgroup and all paths.
    /// The trusted command must launch the intended fixture in that cgroup,
    /// use this fresh nonzero nonce, and not leak either private channel. The
    /// caller must prevent migration and mount changes and retain independent
    /// recovery authority. This does not authenticate peers or establish process
    /// or mount-user quiescence. The consumed command must be fresh and have no
    /// stale pre-exec hooks.
    pub unsafe fn spawn(
        fixture: &'a mut MountedFixtureOwner<'mount>,
        command: Command,
        cgroup: &crate::process_lifecycle::Cgroup,
        transaction_id: String,
        nonce: [u8; 16],
    ) -> io::Result<Self> {
        if nonce == [0; 16] || transaction_id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture launch requires an id and nonzero nonce",
            ));
        }
        let head = fixture
            .head()?
            .ok_or_else(|| io::Error::other("fixture journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != crate::transaction_record::Backend::BtrfsOverlay
            || head.state != crate::transaction_record::State::Preparing
        {
            return Err(io::Error::other(
                "fixture journal is not the requested preparing overlay",
            ));
        }
        let owned_cgroup = cgroup.try_clone()?;
        // SAFETY: the caller accepts the watchdog and cgroup ownership obligations.
        let (watchdog, result, event, lifetime) = unsafe {
            crate::supervisor_recovery::WatchdogProcess::spawn_with_lifetime_channel(
                command,
                owned_cgroup,
            )
        }?;
        Ok(Self {
            fixture,
            watchdog,
            event,
            result,
            lifetime,
            transaction_id,
            nonce,
            evidence: None,
            attempted: false,
            finalization_attempted: false,
        })
    }

    /// Return the current journal head without releasing the fixture borrow.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.fixture.head()
    }

    /// Observe the exact journal position while retaining the fixture borrow.
    pub fn head_position(&self) -> io::Result<Option<crate::transaction_record::JournalPosition>> {
        self.fixture.head_position()
    }

    /// Re-sync an expected journal position while retaining this owner.
    /// The caller must protect the paths and independently identify the position.
    /// Success does not establish quiescence or authorize another operation.
    pub fn sync_expected_position(
        &self,
        expected: &crate::transaction_record::JournalPosition,
    ) -> io::Result<()> {
        self.fixture.sync_expected_position(expected)
    }

    /// Observe whether a directory is the currently mounted merged root.
    ///
    /// This point-in-time comparison does not establish quiescence, prevent
    /// mount replacement, or authenticate the caller-supplied descriptor.
    pub fn matches_merged_root(&self, root: &std::fs::File) -> io::Result<bool> {
        self.fixture.matches_merged_root(root)
    }

    /// Read the retained exchange observations, if an exchange returned normally.
    pub fn evidence(&self) -> Option<&crate::supervisor_recovery::WatchdogExchangeEvidence> {
        self.evidence.as_ref()
    }

    /// Read observations retained by watchdog cleanup when a callback unwound.
    pub fn unwind_recovery_evidence(
        &self,
    ) -> Option<&crate::supervisor_recovery::WatchdogUnwindRecoveryEvidence> {
        self.watchdog.unwind_recovery_evidence()
    }

    /// Retry process recovery without retrying an ambiguous channel exchange.
    pub fn recover(
        &mut self,
        timeout: std::time::Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.watchdog.wait_and_recover_evidence(timeout)
    }

    /// Return the fixture, watchdog and all channels without cleanup.
    ///
    /// This does not resolve a partial exchange, terminate a process, or
    /// authorize publication or unmount. The caller must retain and inspect
    /// all returned recovery authority before deciding how to proceed. Keep
    /// the returned lifetime channel open while nested execution should run.
    pub fn into_parts(
        self,
    ) -> (
        &'a mut MountedFixtureOwner<'mount>,
        crate::supervisor_recovery::WatchdogProcess,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    ) {
        (
            self.fixture,
            self.watchdog,
            self.event,
            self.result,
            self.lifetime,
        )
    }

    /// Exchange once, publish Active before acknowledging, and retain observations.
    /// A callback panic still requires independent recovery; no retry is allowed.
    pub fn exchange(&mut self, timeout: std::time::Duration) -> io::Result<()> {
        self.exchange_with(timeout, || Ok(()))
    }

    #[cfg(test)]
    pub(crate) fn exchange_with_lifetime_test_fault(
        &mut self,
        timeout: std::time::Duration,
        after_publish: impl FnOnce(&std::os::unix::net::UnixStream) -> io::Result<()>,
    ) -> io::Result<()> {
        let lifetime = self.lifetime.try_clone()?;
        self.exchange_with(timeout, || after_publish(&lifetime))
    }

    #[cfg(test)]
    pub(crate) fn exchange_with_watchdog_test_fault(
        &mut self,
        timeout: std::time::Duration,
        after_publish: impl FnOnce(u32, std::os::unix::net::UnixStream) -> io::Result<()>,
    ) -> io::Result<()> {
        let watchdog = self.watchdog.test_child_id();
        let event = self.event.try_clone()?;
        self.exchange_with(timeout, || after_publish(watchdog, event))
    }

    fn exchange_with(
        &mut self,
        timeout: std::time::Duration,
        after_publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "fixture exchange already attempted; retain recovery authority",
            ));
        }
        self.attempted = true;
        let fixture = &mut self.fixture;
        let transaction_id = &self.transaction_id;
        let evidence = self.watchdog.exchange_exec_and_wait_result_evidence(
            &mut self.event,
            &mut self.result,
            self.nonce,
            timeout,
            || {
                unsafe { fixture.record_exec_observed(transaction_id) }
                    .map_err(io::Error::other)?;
                after_publish()
            },
        );
        let valid = validate_successful_fixture_observations(&evidence);
        self.evidence = Some(evidence);
        valid
    }

    #[cfg(test)]
    pub(crate) fn exchange_with_test_fault(
        &mut self,
        timeout: std::time::Duration,
        after_publish: impl FnOnce(&std::os::unix::net::UnixStream) -> io::Result<()>,
    ) -> io::Result<()> {
        let event = self.event.try_clone()?;
        self.exchange_with(timeout, || after_publish(&event))
    }

    /// Finalize only after a successful exchange and independently verified quiescence.
    ///
    /// # Safety
    /// The caller must satisfy [`MountedFixtureOwner::finalize_retained`] and
    /// independently establish every process and mount user has stopped. The
    /// retained observations are not proof of mount quiescence or crash recovery.
    pub unsafe fn finalize_retained(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if self.finalization_attempted {
            return Err(io::Error::other(
                "fixture finalization already attempted; inspect retained state",
            )
            .into());
        }
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        self.finalization_attempted = true;
        // SAFETY: the caller accepts the remaining quiescence obligations.
        unsafe {
            self.fixture
                .finalize_retained_after_watchdog(&self.transaction_id, evidence)
        }
    }

    #[cfg(test)]
    pub(crate) unsafe fn finalize_retained_with_test_fault(
        &mut self,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if self.finalization_attempted {
            return Err(io::Error::other("fixture finalization already attempted").into());
        }
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_successful_fixture_observations(evidence)?;
        self.finalization_attempted = true;
        // SAFETY: the test caller accepts the same live-owner obligations.
        unsafe {
            self.fixture
                .finalize_retained_with(&self.transaction_id, inject)
        }
    }

    /// Retry after this live fixture owner observed a definite unmount error.
    /// The launch observations remain attached to this owner. An ambiguous
    /// publication, lost owner, or crash is not resolved by this operation.
    ///
    /// # Safety
    /// The caller must meet `MountedFixtureOwner::retry_retained_after_unmount_error`
    /// obligations, independently establish all users are stopped, and exclude
    /// intervening remounts or writes. The observations do not authenticate the
    /// launch or establish mount quiescence.
    pub unsafe fn retry_retained_after_unmount_error(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if !self.finalization_attempted {
            return Err(io::Error::other("fixture finalization was not attempted").into());
        }
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_successful_fixture_observations(evidence)?;
        // SAFETY: the caller accepts the same retry and quiescence obligations.
        unsafe {
            self.fixture
                .retry_retained_after_unmount_error(&self.transaction_id)
        }
    }

    /// Retry a definitely unpublished retained record without releasing the
    /// launch observations or repeating the completed unmount.
    ///
    /// # Safety
    /// The caller must meet `MountedFixtureOwner::retry_retained_after_unpublished_record`
    /// obligations. Observations do not prove quiescence or ownership.
    pub unsafe fn retry_retained_after_unpublished_record(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if !self.finalization_attempted {
            return Err(io::Error::other("fixture finalization was not attempted").into());
        }
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_successful_fixture_observations(evidence)?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe {
            self.fixture
                .retry_retained_after_unpublished_record(&self.transaction_id)
        }
    }

    /// Record a completed failed payload while retaining launch observations.
    ///
    /// # Safety
    /// The caller must protect the fixture, journal, cgroup and channels,
    /// independently establish the observed launch association and quiescence,
    /// and resolve prior ambiguous publications. Observations do not prove any
    /// of these properties or authorize cleanup.
    pub unsafe fn record_active_failed(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_failed_fixture_observations(evidence)?;
        // SAFETY: the caller accepts the same failure and ownership obligations.
        unsafe { self.fixture.record_active_failed(&self.transaction_id) }
    }

    /// Record an inconclusive watchdog result without classifying the payload.
    /// This retains the mount and journal and does not permit cleanup.
    ///
    /// # Safety
    /// The caller must protect this launch and independently establish its
    /// association, stopped users and resolution of prior ambiguous writes.
    pub unsafe fn record_execution_unknown(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_unknown_fixture_observations(evidence)?;
        // SAFETY: the caller accepts the same failure and ownership obligations.
        unsafe { self.fixture.record_execution_unknown(&self.transaction_id) }
    }

    /// Record an interrupted exchange as an unknown execution outcome without
    /// dropping its launch owner. The journal phase cannot establish whether
    /// release occurred or whether the payload failed.
    ///
    /// # Safety
    /// The caller must protect the fixture, journal, cgroup and channels,
    /// independently establish the outcome is unresolved and all users are stopped,
    /// preserve side effects, and resolve all ambiguous journal publications.
    /// Observations do not establish association, quiescence or authorization.
    pub unsafe fn record_failed_exchange(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_failed_exchange()?;
        let head = self
            .fixture
            .head()?
            .ok_or_else(|| io::Error::other("fixture journal is empty"))?;
        if !matches!(
            head.state,
            crate::transaction_record::State::Preparing | crate::transaction_record::State::Active
        ) {
            return Err(io::Error::other("fixture journal is not preparing or active").into());
        }
        // SAFETY: the caller accepts the unknown-outcome obligations.
        unsafe { self.fixture.record_execution_unknown(&self.transaction_id) }
    }

    /// Retain failed output after an observed failed payload, without releasing
    /// this launch owner. An interrupted exchange cannot establish failure.
    ///
    /// # Safety
    /// The caller must independently verify a failed outcome and meet the
    /// obligations of `record_active_failed` and
    /// `MountedFixtureOwner::finalize_failed_retained`.
    /// Observations do not establish quiescence, durable ownership or recovery.
    pub unsafe fn finalize_failed_retained(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_failed_outcome()?;
        // SAFETY: the caller accepts the failed-finalization obligations.
        unsafe { self.fixture.finalize_failed_retained(&self.transaction_id) }
    }

    /// Retry after this owner observed a definite failed-output unmount error.
    ///
    /// # Safety
    /// The caller must meet `MountedFixtureOwner::retry_failed_retained_after_unmount_error`
    /// obligations and independently establish the launch association and quiescence.
    pub unsafe fn retry_failed_retained_after_unmount_error(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_failed_outcome()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe {
            self.fixture
                .retry_failed_retained_after_unmount_error(&self.transaction_id)
        }
    }

    /// Retry an unpublished failed-output record without repeating unmount.
    ///
    /// # Safety
    /// The caller must meet `MountedFixtureOwner::retry_failed_retained_after_unpublished_record`
    /// obligations and independently establish the launch association and quiescence.
    pub unsafe fn retry_failed_retained_after_unpublished_record(
        &mut self,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.require_failed_outcome()?;
        // SAFETY: the caller accepts the same live-owner obligations.
        unsafe {
            self.fixture
                .retry_failed_retained_after_unpublished_record(&self.transaction_id)
        }
    }

    fn require_failed_exchange(&self) -> io::Result<()> {
        if !self.attempted {
            return Err(io::Error::other("fixture exchange was not attempted"));
        }
        if self.evidence.as_ref().is_none_or(|e| e.exchange.is_ok())
            && self.watchdog.unwind_recovery_evidence().is_none()
        {
            return Err(io::Error::other(
                "fixture exchange failure was not observed",
            ));
        }
        Ok(())
    }

    fn require_failed_outcome(&self) -> io::Result<()> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| io::Error::other("fixture exchange has no retained evidence"))?;
        validate_failed_fixture_observations(evidence)
    }
}

impl<'a> MountedFixtureOwner<'a> {
    /// Finalize a controlled successful fixture after checking watchdog observations.
    /// These observations do not authenticate the launch or prove mount quiescence.
    ///
    /// # Safety
    /// The caller must meet all requirements of [`Self::finalize_retained`],
    /// ensure the evidence comes from this exact launch and protected cgroup,
    /// and prevent concurrent migration, new users and mount changes. Public
    /// evidence structures can be fabricated and are not an authorization.
    pub unsafe fn finalize_retained_after_watchdog(
        &mut self,
        transaction_id: &str,
        evidence: &crate::supervisor_recovery::WatchdogExchangeEvidence,
    ) -> Result<(), crate::transaction_record::PublishError> {
        validate_successful_fixture_observations(evidence)?;
        // SAFETY: the caller independently accepts all finalization obligations.
        unsafe { self.finalize_retained(transaction_id) }
    }
    /// Mount a checked baseline with a journal-associated Btrfs overlay layer.
    /// The association is an identity check, not ownership authentication.
    ///
    /// # Safety
    /// The caller must meet the checked baseline and mount obligations, select
    /// the intended filesystem, protect paths and identities against changes,
    /// resolve ambiguous publications, and independently establish quiescence.
    /// Cloned filesystems may duplicate identities. Dropping an active owner
    /// does not unmount it or provide crash recovery.
    pub unsafe fn mount_checked_btrfs(
        namespace: &'a crate::overlay_mount::PrivateMountNamespace,
        baseline: crate::storage_snapshot::GuestBaselineView<'a>,
        layer: &'a mut crate::storage::OverlayTransaction,
        target: &std::path::Path,
    ) -> io::Result<Self> {
        let (directory, journal) = baseline.into_parts();
        layer.check_btrfs_journal(journal)?;
        let mount = namespace.mount_overlay_fd(&directory, layer, target)?;
        Ok(Self {
            journal,
            mount,
            retained_before_publication: false,
            failed_retained_before_publication: false,
        })
    }

    /// Mount a checked guest baseline and transfer its journal into the owner.
    /// The mount pins the baseline; no payload is started by this operation.
    ///
    /// # Safety
    /// The caller must meet the checked baseline and mount obligations, protect
    /// the namespace, paths, journal and layer, and prevent outside mutations.
    /// The layer is not checked against the journal. Keep the owner alive until
    /// all users stop and unmount succeeds; this does not establish quiescence,
    /// crash recovery, baseline ownership, or layer durability.
    ///
    /// The owner keeps the journal exclusively borrowed while it is live:
    ///
    /// ```compile_fail
    /// # fn example(ns: &backwrap::overlay_mount::PrivateMountNamespace, parent: &std::path::Path, journal: &mut backwrap::transaction_record::ProtectedJournal, layer: &mut backwrap::storage::OverlayTransaction, target: &std::path::Path) {
    /// let baseline = unsafe { backwrap::storage_snapshot::reopen_guest_baseline(parent, journal) }.unwrap();
    /// let owner = unsafe { backwrap::offline_fixture::MountedFixtureOwner::mount_checked_baseline(ns, baseline, layer, target) }.unwrap();
    /// let _ = journal.head();
    /// drop(owner);
    /// # }
    /// ```
    pub unsafe fn mount_checked_baseline(
        namespace: &'a crate::overlay_mount::PrivateMountNamespace,
        baseline: crate::storage_snapshot::GuestBaselineView<'a>,
        layer: &'a mut crate::storage::OverlayTransaction,
        target: &std::path::Path,
    ) -> io::Result<Self> {
        let (directory, journal) = baseline.into_parts();
        let mount = namespace.mount_overlay_fd(&directory, layer, target)?;
        Ok(Self {
            journal,
            mount,
            retained_before_publication: false,
            failed_retained_before_publication: false,
        })
    }

    /// Couple already-created fixture handles; no payload is started.
    ///
    /// # Safety
    /// The caller must own a disposable fixture, protect the journal and mount
    /// paths, prevent outside mutations and resolve earlier ambiguous writes.
    /// The handles are not checked to refer to the same transaction. The caller
    /// must keep the owner alive until all users have stopped and unmount succeeds.
    pub unsafe fn new(
        journal: &'a mut crate::transaction_record::ProtectedJournal,
        mount: OverlayMount<'a>,
    ) -> Self {
        Self {
            journal,
            mount,
            retained_before_publication: false,
            failed_retained_before_publication: false,
        }
    }

    /// Inspect the protected journal while retaining the mount handle.
    pub fn head(&self) -> io::Result<Option<crate::transaction_record::Record>> {
        self.journal.head()
    }

    /// Observe the exact journal position without releasing the mount.
    pub fn head_position(&self) -> io::Result<Option<crate::transaction_record::JournalPosition>> {
        self.journal.head_position()
    }

    /// Re-sync an expected position without releasing the journal or mount.
    /// The caller must protect the paths and independently identify the position.
    /// This does not resolve operation completion, prove quiescence, or permit
    /// a retry, unmount, transition, or cleanup.
    pub fn sync_expected_position(
        &self,
        expected: &crate::transaction_record::JournalPosition,
    ) -> io::Result<()> {
        self.journal.sync_expected_position(expected)
    }

    /// Compare a candidate directory with the live merged mount root while
    /// retaining this owner and its journal. This observation does not prove
    /// quiescence, ownership, or suitability for result publication.
    pub fn matches_merged_root(&self, candidate: &impl AsFd) -> io::Result<bool> {
        self.mount.matches_root(candidate)
    }

    /// Record the exec observation for a controlled fixture before its ACK.
    /// Publication errors can leave the journal in an indeterminate state.
    ///
    /// # Safety
    /// The caller must exclusively own the trusted launch channel and mount,
    /// verify that the launch-bound event represents the intended fixture,
    /// prevent other mutations, and resolve any earlier ambiguous publication.
    /// The journal and mount are not automatically checked for correspondence.
    pub unsafe fn record_exec_observed(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture exec does not match preparing journal",
            )
            .into());
        }
        // SAFETY: the caller accepts the launch and journal obligations.
        unsafe { self.journal.append(State::Active) }?;
        Ok(())
    }

    /// Record a failed launch while the journal still says Preparing.
    /// This does not imply that the payload had no side effects: an exec
    /// event or its acknowledgement may have been lost after execution began.
    ///
    /// # Safety
    /// The caller must exclusively own the trusted fixture and journal,
    /// confirm the launch failed, preserve the mount and any side effects,
    /// prevent other mutations, and resolve earlier ambiguous publications.
    /// The journal and mount are not automatically checked for correspondence.
    pub unsafe fn record_preparing_failed(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture failure does not match preparing journal",
            )
            .into());
        }
        // SAFETY: the caller accepts the launch and journal obligations.
        unsafe { self.journal.append(State::PreparingFailed) }?;
        Ok(())
    }

    /// Record a failed launch or execution after Active was published.
    /// This preserves the mount; it does not establish process quiescence or
    /// imply that the payload had no side effects.
    ///
    /// # Safety
    /// The caller must exclusively own the trusted fixture and journal,
    /// confirm the failure, preserve the mount and any side effects, prevent
    /// other mutations, and resolve earlier ambiguous publications. The journal
    /// and mount are not automatically checked for correspondence.
    pub unsafe fn record_active_failed(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Active
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture failure does not match active journal",
            )
            .into());
        }
        // SAFETY: the caller accepts the failure and journal obligations.
        unsafe { self.journal.append(State::ActiveFailed) }?;
        Ok(())
    }

    /// Record an unknown execution outcome while preserving the mount.
    ///
    /// # Safety
    /// The caller must own and protect the fixture and journal, establish
    /// that the outcome is unresolved, stop all users, preserve side effects,
    /// and resolve all prior ambiguous publications. This is not recovery.
    pub unsafe fn record_execution_unknown(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || !matches!(head.state, State::Preparing | State::Active)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture outcome does not match preparing or active journal",
            )
            .into());
        }
        // SAFETY: the caller accepts the outcome and journal obligations.
        unsafe { self.journal.append(State::ExecutionUnknown) }?;
        Ok(())
    }

    /// Retain the output of a failed launch or execution after an independently checked
    /// unmount, without reporting the execution as successful. A publication
    /// error can be indeterminate; an unmount error leaves FailedFinalizing.
    /// Neither case permits a blind retry or implies crash recovery.
    ///
    /// # Safety
    /// The caller must exclusively own the trusted fixture and journal,
    /// establish that every process and mount user has stopped, prevent new
    /// users or mounts, and resolve prior ambiguous publications. The owner
    /// does not verify correspondence of the mount and journal, layer
    /// durability, or namespace survival.
    pub unsafe fn finalize_failed_retained(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same fixture ownership obligations.
        unsafe { self.finalize_failed_retained_with(transaction_id, &mut |_| Ok(())) }
    }

    unsafe fn finalize_failed_retained_with(
        &mut self,
        transaction_id: &str,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || !matches!(head.state, State::PreparingFailed | State::ActiveFailed)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture failed finalization does not match failed journal",
            )
            .into());
        }
        self.mount.clear_unmount_failure();
        // SAFETY: the caller independently verified quiescence and ownership.
        unsafe { self.journal.append(State::FailedFinalizing) }?;
        // SAFETY: the caller independently verified all mount users stopped.
        unsafe { self.unmount() }?;
        // SAFETY: the unmount completed and the caller protects the layer.
        let result = unsafe { self.journal.append_with(State::FailedRetained, inject) };
        self.failed_retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Resume failed-output finalization after a confirmed unmount error.
    /// This does not resolve an ambiguous publication, a lost owner, or a crash.
    ///
    /// # Safety
    /// The caller must meet all obligations of `finalize_failed_retained`,
    /// establish that this live owner previously published FailedFinalizing
    /// and received a definite unmount error, and exclude all intervening
    /// remounts or writes. Never call after an ambiguous publication, lost
    /// handle, or process crash. The owner-local check is necessary but does
    /// not verify quiescence, mount identity, or resolve ambiguous publication.
    pub unsafe fn retry_failed_retained_after_unmount_error(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::FailedFinalizing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture retry does not match failed-finalizing journal",
            )
            .into());
        }
        if !self.mount.observed_unmount_failure() {
            return Err(
                io::Error::other("fixture owner has not observed an unmount failure").into(),
            );
        }
        // SAFETY: the caller independently verified quiescence and the prior error.
        unsafe { self.unmount() }?;
        // SAFETY: the unmount completed and the caller protects the layer.
        let result = unsafe { self.journal.append(State::FailedRetained) };
        self.failed_retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Retry a definitely unpublished failed-retention record after this owner
    /// observed a successful unmount. The failed outcome remains unchanged.
    ///
    /// # Safety
    /// The caller must protect the layer and journal, resolve all unrelated
    /// ambiguity, independently ensure users remain stopped, and exclude any
    /// intervening mount, write, or journal mutation. This does not resolve a
    /// lost owner, crash, or ambiguous publication.
    pub unsafe fn retry_failed_retained_after_unpublished_record(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        if !self.failed_retained_before_publication {
            return Err(io::Error::other("no definite unpublished failed-retained record").into());
        }
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::other("journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::FailedFinalizing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture retry does not match failed-finalizing journal",
            )
            .into());
        }
        self.failed_retained_before_publication = false;
        // SAFETY: the caller accepts the live-owner and quiescence obligations.
        let result = unsafe { self.journal.append(State::FailedRetained) };
        self.failed_retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Publish finalization, unmount, then retain the controlled layer record.
    /// Errors preserve this owner; a publication error may be indeterminate and
    /// must be resolved separately before another transition is attempted.
    ///
    /// # Safety
    /// The caller must exclusively own the trusted fixture and journal,
    /// independently establish that every process and mount user has stopped,
    /// prevent new users or mounts, and resolve earlier ambiguous publications.
    /// The owner does not verify that its mount and journal correspond, that
    /// its backing layer is durable, or that its namespace survives failure.
    pub unsafe fn finalize_retained(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        // SAFETY: the caller accepts the same fixture ownership obligations.
        unsafe { self.finalize_retained_with(transaction_id, &mut |_| Ok(())) }
    }

    unsafe fn finalize_retained_with(
        &mut self,
        transaction_id: &str,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Active
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture finalization does not match active journal",
            )
            .into());
        }
        self.mount.clear_unmount_failure();
        // SAFETY: the caller independently verified quiescence and ownership.
        unsafe { self.journal.append(State::Finalizing) }?;
        // SAFETY: the caller independently verified all mount users stopped.
        unsafe { self.unmount() }?;
        // SAFETY: the unmount completed and the caller protects the layer.
        let result = unsafe { self.journal.append_with(State::Retained, inject) };
        self.retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Retry the retained record only after this owner observed a successful
    /// unmount followed by a definite pre-publication failure. No unmount is
    /// repeated. Indeterminate publication, owner loss and crash are excluded.
    ///
    /// # Safety
    /// The caller must protect the layer and journal, resolve all unrelated
    /// ambiguity, independently ensure users remain stopped, and exclude any
    /// intervening mount, write, or journal mutation.
    pub unsafe fn retry_retained_after_unpublished_record(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        if !self.retained_before_publication {
            return Err(io::Error::other("no definite unpublished retained record").into());
        }
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::other("journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Finalizing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture retry does not match finalizing journal",
            )
            .into());
        }
        // Clear first so an ambiguous or unexpected retry cannot be repeated.
        self.retained_before_publication = false;
        // SAFETY: the caller accepts the live-owner and quiescence obligations.
        let result = unsafe { self.journal.append(State::Retained) };
        self.retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Resume controlled finalization after a previously confirmed unmount error.
    /// This does not resolve an ambiguous journal publication or a crash.
    ///
    /// # Safety
    /// The caller must meet all obligations of finalize_retained, establish
    /// that this live owner previously published Finalizing and received a
    /// definite unmount error, and exclude all intervening remounts or writes.
    /// Never call after an ambiguous publication, lost handle, or process crash.
    /// The owner-local check does not verify quiescence or mount identity.
    pub unsafe fn retry_retained_after_unmount_error(
        &mut self,
        transaction_id: &str,
    ) -> Result<(), crate::transaction_record::PublishError> {
        use crate::transaction_record::{Backend, State};
        let head = self
            .journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Finalizing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture retry does not match finalizing journal",
            )
            .into());
        }
        if !self.mount.observed_unmount_failure() {
            return Err(
                io::Error::other("fixture owner has not observed an unmount failure").into(),
            );
        }
        // SAFETY: the caller independently verified quiescence and the prior error.
        unsafe { self.unmount() }?;
        // SAFETY: the unmount completed and the caller protects the layer.
        let result = unsafe { self.journal.append(State::Retained) };
        self.retained_before_publication = matches!(
            result,
            Err(crate::transaction_record::PublishError::BeforePublication(
                _
            ))
        );
        result.map(|_| ())
    }

    /// Attempt unmount after all fixture users have stopped.
    ///
    /// # Safety
    /// The caller must independently verify that every user has stopped and no
    /// other thread or process can use, replace or remount the protected target.
    /// An error keeps this owner and its handles available for investigation.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        self.mount.unmount()
    }
}

fn validate_unknown_fixture_observations(
    evidence: &crate::supervisor_recovery::WatchdogExchangeEvidence,
) -> io::Result<()> {
    if evidence.exchange.is_err() || matches!(&evidence.watchdog_result, Some(Ok(_))) {
        return Err(io::Error::other(
            "fixture execution outcome is not observed as inconclusive",
        ));
    }
    Ok(())
}

fn require_classified_fixture_outcome(
    attempted: bool,
    evidence: Option<&crate::supervisor_recovery::WatchdogExchangeEvidence>,
    unwound: bool,
) -> io::Result<()> {
    if attempted && !unwound {
        if let Some(evidence) = evidence {
            if validate_successful_fixture_observations(evidence).is_ok()
                || validate_failed_fixture_observations(evidence).is_ok()
            {
                return Ok(());
            }
        }
    }
    Err(io::Error::other(
        "fixture outcome is unclassified; retain fixture ownership and storage",
    ))
}

fn validate_successful_fixture_observations(
    evidence: &crate::supervisor_recovery::WatchdogExchangeEvidence,
) -> io::Result<()> {
    let recovery = &evidence.recovery;
    if evidence.exchange.is_err()
        || !matches!((&recovery.wait, &recovery.reaped_status),
            (Ok(wait), Some(reaped)) if wait.success() && wait == reaped)
        || recovery.termination_error.is_some()
        || recovery.cgroup_cleanup.is_err()
        || !matches!(&evidence.watchdog_result, Some(Ok(outcome)) if outcome.success())
    {
        return Err(io::Error::other(
            "fixture watchdog observations are incomplete or unsuccessful; retain recovery authority",
        ));
    }
    Ok(())
}

fn validate_failed_fixture_observations(
    evidence: &crate::supervisor_recovery::WatchdogExchangeEvidence,
) -> io::Result<()> {
    let recovery = &evidence.recovery;
    if evidence.exchange.is_err()
        || !matches!((&recovery.wait, &recovery.reaped_status),
            (Ok(wait), Some(reaped)) if wait.success() && wait == reaped)
        || recovery.termination_error.is_some()
        || recovery.cgroup_cleanup.is_err()
        || !matches!(&evidence.watchdog_result, Some(Ok(outcome)) if !outcome.payload_status.success())
    {
        return Err(io::Error::other(
            "fixture failed-payload observations are incomplete or inconsistent; retain recovery authority",
        ));
    }
    Ok(())
}

enum FixtureMount<'a> {
    Bound(MountedFixtureOwner<'a>),
    Unbound(OverlayMount<'a>),
}

impl FixtureMount<'_> {
    /// The caller must independently stop all fixture users before unmount.
    unsafe fn unmount(&mut self) -> io::Result<()> {
        match self {
            // SAFETY: the caller accepts the same fixture-user obligations.
            Self::Bound(owner) => unsafe { owner.unmount() },
            Self::Unbound(mount) => mount.unmount(),
        }
    }
}

/// A synthetic lifecycle exercise, not a process or mount owner.
/// Any publication error makes it terminal until an independent recovery.
#[cfg(test)]
struct SyntheticLifecycle<'a> {
    journal: &'a mut crate::transaction_record::ProtectedJournal,
    nonce: [u8; 16],
    phase: SyntheticPhase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(test)]
enum SyntheticPhase {
    Preparing,
    Active,
    Retained,
    Indeterminate,
}

#[cfg(test)]
impl<'a> SyntheticLifecycle<'a> {
    /// Begin an in-process fixture with a fresh test-supplied launch nonce.
    ///
    /// # Safety
    /// The caller must use a disposable synthetic journal, protect it and
    /// resolve earlier ambiguous publications. This does not verify a baseline, mount, process,
    /// channel, launch identity or ownership and must not run a real payload.
    pub unsafe fn new(
        journal: &'a mut crate::transaction_record::ProtectedJournal,
        transaction_id: &str,
        nonce: [u8; 16],
    ) -> io::Result<Self> {
        use crate::transaction_record::{Backend, State};
        let head = journal
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if nonce == [0; 16]
            || head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture launch does not match preparing journal",
            ));
        }
        Ok(Self {
            journal,
            nonce,
            phase: SyntheticPhase::Preparing,
        })
    }

    /// Inject a test event; it is not evidence that an exec occurred.
    pub fn exec_observed(
        &mut self,
        nonce: [u8; 16],
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.exec_observed_with(nonce, &mut |_| Ok(()))
    }

    fn exec_observed_with(
        &mut self,
        nonce: [u8; 16],
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if self.phase != SyntheticPhase::Preparing || nonce != self.nonce {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected fixture exec event",
            )
            .into());
        }
        self.phase = SyntheticPhase::Indeterminate;
        // SAFETY: this test-only journal represents no real operation.
        unsafe {
            self.journal
                .append_with(crate::transaction_record::State::Active, inject)
        }?;
        self.phase = SyntheticPhase::Active;
        Ok(())
    }

    /// Inject test-only quiescence and unmount observations, then retain.
    pub fn finish(
        &mut self,
        quiescent: bool,
        unmounted: bool,
    ) -> Result<(), crate::transaction_record::PublishError> {
        self.finish_with(quiescent, unmounted, &mut |_, _| Ok(()))
    }

    fn finish_with(
        &mut self,
        quiescent: bool,
        unmounted: bool,
        inject: &mut impl FnMut(
            crate::transaction_record::State,
            crate::transaction_record::Stage,
        ) -> io::Result<()>,
    ) -> Result<(), crate::transaction_record::PublishError> {
        if self.phase != SyntheticPhase::Active || !quiescent || !unmounted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture cleanup prerequisites are incomplete",
            )
            .into());
        }
        self.phase = SyntheticPhase::Indeterminate;
        // SAFETY: this test-only journal represents no real operation.
        unsafe {
            self.journal
                .append_with(crate::transaction_record::State::Finalizing, &mut |stage| {
                    inject(crate::transaction_record::State::Finalizing, stage)
                })
        }?;
        // SAFETY: this test-only journal represents no real operation.
        unsafe {
            self.journal
                .append_with(crate::transaction_record::State::Retained, &mut |stage| {
                    inject(crate::transaction_record::State::Retained, stage)
                })
        }?;
        self.phase = SyntheticPhase::Retained;
        Ok(())
    }
}

/// Prepare a baseline for a controlled guest fixture without starting a payload.
///
/// # Safety
/// The test harness must own the disposable Btrfs filesystem and journal,
/// stop all source writers, prevent path, mount, source and new baseline
/// changes (including its read-only flag) until this function returns, and
/// ensure the destination is disjoint from the source including bind aliases.
/// Earlier ambiguous journal publications must be resolved. Preserve every
/// partial result on failure. This function cannot detect arbitrary writers or
/// establish ownership. Syncing the journal does not establish snapshot
/// durability or ordering across filesystems.
pub unsafe fn prepare_guest_baseline(
    source: &Path,
    destination: &Path,
    journal: &mut crate::transaction_record::ProtectedJournal,
    transaction_id: &str,
) -> Result<GuestBaseline, crate::transaction_record::PublishError> {
    // SAFETY: the fixture caller accepts the same preparation obligations.
    unsafe {
        crate::storage_snapshot::prepare_baseline(source, destination, journal, transaction_id)
    }
}

unsafe fn run_fixture(
    bwrap: &Path,
    helper: &Path,
    parent: &Path,
    lower: &Path,
    merged: &Path,
    mut storage: FixtureStorage<'_>,
    namespace: Option<&PrivateMountNamespace>,
) -> io::Result<std::path::PathBuf> {
    ensure_exclusive_reaping_disposition()?;
    for path in [bwrap, helper, parent, lower, merged] {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture paths must be absolute",
            ));
        }
    }
    let mut layer = if matches!(storage, FixtureStorage::Btrfs(_)) {
        // SAFETY: the caller owns the disposable filesystem and paths.
        unsafe { crate::storage::BtrfsOverlayStorage.prepare_named(parent, "fixture-container") }?
    } else {
        OverlayStorage.prepare(parent)?
    };
    if let FixtureStorage::Btrfs(Some((journal, transaction_id))) = &mut storage {
        // SAFETY: the caller owns the protected disposable journal and container.
        unsafe { layer.bind_btrfs_journal(journal, transaction_id) }.map_err(io::Error::other)?;
    }
    let owned_namespace;
    let namespace = match namespace {
        Some(namespace) => namespace,
        None => {
            owned_namespace = PrivateMountNamespace::enter()?;
            &owned_namespace
        }
    };
    let mounted = namespace
        .mount_overlay(lower, &mut layer, merged)
        .map_err(|error| io::Error::new(error.kind(), format!("fixture overlay mount: {error}")))?;
    let mut mounted = match &mut storage {
        FixtureStorage::Btrfs(Some((journal, _))) => {
            // SAFETY: this disposable fixture protects both handles.
            FixtureMount::Bound(unsafe { MountedFixtureOwner::new(journal, mounted) })
        }
        _ => FixtureMount::Unbound(mounted),
    };
    run_mounted_fixture(bwrap, helper, lower, merged, &mut mounted)?;
    // SAFETY: this controlled fixture has waited for its direct child.
    unsafe { mounted.unmount() }?;
    drop(mounted);
    let path = layer.directory().to_owned();
    if matches!(storage, FixtureStorage::Discard) {
        layer.discard()?;
    }
    Ok(path)
}

/// Run a controlled fixture while the caller retains its mount handle.
/// An error does not establish process quiescence or authorize unmount.
fn run_mounted_fixture(
    bwrap: &Path,
    helper: &Path,
    lower: &Path,
    merged: &Path,
    _mounted: &mut FixtureMount<'_>,
) -> io::Result<()> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let status_reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let status_writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let fd = status_writer.as_raw_fd();
    let (gate_reader, mut gate_writer) = crate::supervisor::create_gate()?;
    let gate_fd = gate_reader.as_raw_fd();
    let (receiver, sender) = UnixDatagram::pair()?;
    receiver.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    receiver.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    let identity_fd = sender.as_raw_fd();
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
            "--identity-fd",
            &identity_fd.to_string(),
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-restricted",
            &fd.to_string(),
            "/bin/sh",
            "-c",
            "printf changed > /work/file; printf payload-ran",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only the dedicated fixture descriptors are altered before exec.
    unsafe {
        command.pre_exec(move || {
            for descriptor in [fd, gate_fd, identity_fd] {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("bubblewrap spawn after overlay mount: {error}"),
        )
    })?;
    drop((status_writer, gate_reader, sender));
    // SAFETY: the disposable fixture owns the channel and trusts bubblewrap
    // and the fixed helper. This is not a production sender authentication.
    let mut status_reader = status_reader;
    let handshake = (|| {
        let identity =
            unsafe { crate::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }?;
        release_after_readiness(
            &mut status_reader,
            &mut gate_writer,
            std::time::Duration::from_secs(5),
        )?;
        Ok::<_, io::Error>(identity)
    })();
    let identity = match handshake {
        Ok(identity) => identity,
        Err(error) => {
            drop(gate_writer);
            return Err(cleanup_failed_handshake(&mut child, error));
        }
    };
    drop(gate_writer);
    let output = child.wait_with_output()?;
    drop(identity);
    let mut status = String::from("READY\n");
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
    Ok(())
}

pub(crate) fn ensure_exclusive_reaping_disposition() -> io::Result<()> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: sigaction initializes the supplied output on success and does not change it.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful sigaction call initialized the output.
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "child ownership requires default SIGCHLD disposition without SA_NOCLDWAIT",
        ));
    }
    Ok(())
}

// This only owns the direct child; it does not establish descendant quiescence.
fn cleanup_failed_handshake(child: &mut Child, error: io::Error) -> io::Error {
    let kill = child.kill();
    let wait = child.wait();
    match (kill, wait) {
        (_, Ok(_)) => error,
        (kill, Err(wait)) => io::Error::other(format!(
            "{error}; direct fixture child cleanup failed (kill: {kill:?}, wait: {wait})"
        )),
    }
}

fn release_after_readiness(
    status: &mut std::fs::File,
    gate: &mut std::fs::File,
    timeout: std::time::Duration,
) -> io::Result<()> {
    let started = std::time::Instant::now();
    let mut ready = [0; 6];
    let mut offset = 0;
    while offset < ready.len() {
        let left = timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixture helper readiness timed out",
                )
            })?;
        let mut poll = libc::pollfd {
            fd: status.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll references one initialized descriptor while the file remains open.
        let result = unsafe {
            libc::poll(
                &mut poll,
                1,
                left.as_millis().clamp(1, i32::MAX as u128) as i32,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            continue;
        }
        let read = status.read(&mut ready[offset..])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fixture helper closed readiness channel",
            ));
        }
        offset += read;
    }
    if ready != *b"READY\n" {
        return Err(io::Error::other("fixture helper failed before readiness"));
    }
    gate.write_all(b"G")
}

#[cfg(test)]
mod tests {
    #[test]
    fn fixture_watchdog_spec_builds_bounded_launch_and_rejects_bad_inputs() {
        use super::FixtureWatchdogSpec;
        use std::{ffi::OsString, path::Path, time::Duration};
        let args = [
            OsString::from("payload"),
            OsString::from("argument with spaces"),
        ];
        let spec = FixtureWatchdogSpec {
            supervisor: Path::new("/watchdog"),
            cgroup_path: Path::new("/group"),
            helper: Path::new("/helper"),
            executable: Path::new("/payload"),
            arguments: &args,
            timeout: Duration::from_secs(3),
            nonce: [29; 16],
        };
        let command = spec.command().unwrap();
        assert_eq!(command.get_program(), "/watchdog");
        let nested = spec.command_with_mode("nested-watchdog").unwrap();
        assert_eq!(nested.get_args().next().unwrap(), "nested-watchdog");
        let actual: Vec<_> = command.get_args().collect();
        assert_eq!(
            actual,
            [
                "watchdog",
                "/group",
                "/helper",
                "/payload",
                "3000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "payload",
                "argument with spaces"
            ]
        );
        assert!(
            FixtureWatchdogSpec {
                nonce: [0; 16],
                ..spec
            }
            .command()
            .is_err()
        );
        assert!(
            FixtureWatchdogSpec {
                nonce: [0; 16],
                ..spec
            }
            .command_with_mode("nested-watchdog")
            .is_err()
        );
        assert!(
            FixtureWatchdogSpec {
                timeout: Duration::ZERO,
                ..spec
            }
            .command()
            .is_err()
        );
        assert!(
            FixtureWatchdogSpec {
                helper: Path::new("relative"),
                ..spec
            }
            .command()
            .is_err()
        );
    }

    #[test]
    fn teardown_requires_reap_and_cleanup_without_termination_error() {
        use crate::supervisor_recovery::WatchdogRecoveryEvidence;
        use std::{io, os::unix::process::ExitStatusExt};
        let status = std::process::ExitStatus::from_raw(0);
        let mut evidence = WatchdogRecoveryEvidence {
            wait: Ok(status),
            termination_error: None,
            reaped_status: Some(status),
            cgroup_cleanup: Ok(()),
        };
        assert!(super::complete_process_recovery(&evidence));
        evidence.reaped_status = None;
        assert!(!super::complete_process_recovery(&evidence));
        evidence.reaped_status = Some(status);
        evidence.termination_error = Some(io::Error::other("termination"));
        assert!(!super::complete_process_recovery(&evidence));
        evidence.termination_error = None;
        evidence.cgroup_cleanup = Err(io::Error::other("cleanup"));
        assert!(!super::complete_process_recovery(&evidence));
        evidence.cgroup_cleanup = Ok(());
        evidence.wait = Err(io::Error::other("original wait timed out"));
        assert!(super::complete_process_recovery(&evidence));
    }

    #[test]
    fn unknown_fixture_observations_require_an_inconclusive_acknowledged_exchange() {
        use crate::supervisor_recovery::{
            WatchdogExchangeEvidence, WatchdogOutcome, WatchdogRecoveryEvidence,
        };
        use std::{io, os::unix::process::ExitStatusExt};
        let status = |code| std::process::ExitStatus::from_raw(code << 8);
        let mut evidence = WatchdogExchangeEvidence {
            exchange: Ok(()),
            recovery: WatchdogRecoveryEvidence {
                wait: Ok(status(0)),
                termination_error: None,
                reaped_status: Some(status(0)),
                cgroup_cleanup: Ok(()),
            },
            watchdog_result: None,
        };
        assert!(super::validate_unknown_fixture_observations(&evidence).is_ok());
        evidence.watchdog_result = Some(Err(io::Error::other("missing frame")));
        assert!(super::validate_unknown_fixture_observations(&evidence).is_ok());
        for code in [0, 1] {
            evidence.watchdog_result = Some(Ok(WatchdogOutcome {
                payload_status: status(code),
                worker_status: status(0),
            }));
            assert!(super::validate_unknown_fixture_observations(&evidence).is_err());
        }
        evidence.watchdog_result = None;
        evidence.exchange = Err(io::Error::other("exchange"));
        assert!(super::validate_unknown_fixture_observations(&evidence).is_err());
    }

    #[test]
    fn successful_fixture_observations_reject_missing_or_inconsistent_evidence() {
        use crate::supervisor_recovery::{
            WatchdogExchangeEvidence, WatchdogOutcome, WatchdogRecoveryEvidence,
        };
        use std::{io, os::unix::process::ExitStatusExt};
        let status = |code| std::process::ExitStatus::from_raw(code << 8);
        let mut evidence = WatchdogExchangeEvidence {
            exchange: Ok(()),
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
        assert!(super::validate_successful_fixture_observations(&evidence).is_ok());
        assert!(super::require_classified_fixture_outcome(false, None, false).is_err());
        assert!(super::require_classified_fixture_outcome(true, None, false).is_err());
        assert!(super::require_classified_fixture_outcome(false, Some(&evidence), false).is_err());
        assert!(super::require_classified_fixture_outcome(true, Some(&evidence), true).is_err());
        assert!(super::require_classified_fixture_outcome(true, Some(&evidence), false).is_ok());
        evidence.recovery.reaped_status = None;
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        evidence.recovery.reaped_status = Some(status(1));
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        evidence.recovery.reaped_status = Some(status(0));
        evidence.recovery.cgroup_cleanup = Err(io::Error::other("cleanup"));
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        evidence.recovery.cgroup_cleanup = Ok(());
        evidence.exchange = Err(io::Error::other("exchange"));
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        evidence.exchange = Ok(());
        evidence.watchdog_result = None;
        assert!(super::require_classified_fixture_outcome(true, Some(&evidence), false).is_err());
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        evidence.watchdog_result = Some(Ok(WatchdogOutcome {
            payload_status: status(1),
            worker_status: status(0),
        }));
        assert!(super::validate_successful_fixture_observations(&evidence).is_err());
        assert!(super::validate_failed_fixture_observations(&evidence).is_ok());
        assert!(super::require_classified_fixture_outcome(true, Some(&evidence), false).is_ok());
        evidence.recovery.reaped_status = None;
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
        evidence.recovery.reaped_status = Some(status(1));
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
        evidence.recovery.reaped_status = Some(status(0));
        evidence.recovery.cgroup_cleanup = Err(io::Error::other("cleanup"));
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
        evidence.recovery.cgroup_cleanup = Ok(());
        evidence.exchange = Err(io::Error::other("exchange"));
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
        evidence.exchange = Ok(());
        evidence.watchdog_result = None;
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
        evidence.watchdog_result = Some(Ok(WatchdogOutcome {
            payload_status: status(0),
            worker_status: status(1),
        }));
        assert!(super::validate_failed_fixture_observations(&evidence).is_err());
    }
    use super::*;

    #[test]
    #[ignore = "requires a disposable user and mount namespace"]
    fn mounted_fixture_owner_retains_handles_after_busy_unmount()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        if std::env::var_os("BACKWRAP_OWNER_TEST_CHILD").is_none() {
            let status = Command::new("unshare").args(["--user", "--map-root-user", "--fork"]).env("BACKWRAP_OWNER_TEST_CHILD", "1").arg(std::env::current_exe()?).args(["--exact", "offline_fixture::tests::mounted_fixture_owner_retains_handles_after_busy_unmount", "--ignored", "--nocapture"]).status()?;
            assert!(status.success());
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path();
        let lower = root.join("lower");
        let target = root.join("target");
        let nested = target.join("nested");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(lower.join("nested"))?;
        std::fs::create_dir(&target)?;
        let journal_root = root.join("journal");
        std::fs::create_dir(&journal_root)?;
        std::fs::create_dir(journal_root.join("entries"))?;
        std::fs::create_dir(journal_root.join("staging"))?;
        std::fs::write(journal_root.join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        // SAFETY: this test owns the disposable journal and namespace.
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
        let initial = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this is a private synthetic journal.
        unsafe { journal.initialize(&initial) }?;
        let mut layer = OverlayStorage.prepare(root)?;
        let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
        // SAFETY: all paths and users are private to the disposable test.
        let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
        let missing = root.join("missing-bwrap");
        let helper = root.join("helper");
        let mut mounted = FixtureMount::Bound(owner);
        let error = run_mounted_fixture(&missing, &helper, &lower, &target, &mut mounted)
            .expect_err("missing executable must fail after the mount");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error
                .to_string()
                .contains("bubblewrap spawn after overlay mount")
        );
        owner = match mounted {
            FixtureMount::Bound(owner) => owner,
            FixtureMount::Unbound(_) => panic!("fixture owner was lost"),
        };
        assert_eq!(owner.head()?.unwrap().state, State::Preparing);
        assert!(target.join("nested").is_dir());
        // Model a write before an ambiguous launch acknowledgement; this is
        // not an actual watchdog or lost-ack protocol exercise.
        std::fs::write(target.join("preparing-evidence"), b"preserve")?;
        // SAFETY: this test observed a definite pre-spawn error.
        assert!(unsafe { owner.record_preparing_failed("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::Preparing);
        // SAFETY: the test preserves the failed fixture and its mount.
        unsafe { owner.record_preparing_failed("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::PreparingFailed);
        assert_eq!(
            std::fs::read(target.join("preparing-evidence"))?,
            b"preserve"
        );
        assert!(!lower.join("preparing-evidence").exists());
        // SAFETY: a failed preparation cannot be recorded twice.
        assert!(unsafe { owner.record_preparing_failed("task") }.is_err());
        assert!(target.join("nested").is_dir());
        let held_view = std::fs::File::open(&target)?;
        assert!(owner.matches_merged_root(&held_view)?);
        rustix::mount::mount_bind(&nested, &nested)?;
        // SAFETY: no processes use the mount; the nested mount forces failure.
        assert!(unsafe { owner.finalize_failed_retained("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::PreparingFailed);
        // SAFETY: the nested mount forces a definite unmount error.
        assert!(unsafe { owner.finalize_failed_retained("task") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::FailedFinalizing);
        let candidate = std::fs::File::open(&target)?;
        assert!(owner.matches_merged_root(&candidate).is_err());
        drop(candidate);
        assert!(unsafe { owner.retry_failed_retained_after_unmount_error("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::FailedFinalizing);
        rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
        // SAFETY: the retained view deliberately keeps this fixture mount busy.
        let error = unsafe { owner.retry_failed_retained_after_unmount_error("task") }
            .expect_err("held view must prevent unmount");
        assert!(matches!(
            error,
            crate::transaction_record::PublishError::BeforePublication(error)
                if error.raw_os_error() == Some(libc::EBUSY)
        ));
        assert_eq!(owner.head()?.unwrap().state, State::FailedFinalizing);
        assert_eq!(
            std::fs::read(target.join("preparing-evidence"))?,
            b"preserve"
        );
        drop(held_view);
        // SAFETY: all fixture users have stopped and the nested mount is gone.
        unsafe { owner.retry_failed_retained_after_unmount_error("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::FailedRetained);
        drop(owner);
        assert_eq!(
            std::fs::read(layer.upper().join("preparing-evidence"))?,
            b"preserve"
        );
        layer.discard()?;

        let target2 = root.join("target2");
        std::fs::create_dir(&target2)?;
        let mut layer2 = OverlayStorage.prepare(root)?;
        let mount2 = namespace.mount_overlay(&lower, &mut layer2, &target2)?;
        // SAFETY: this test deliberately demonstrates the caller obligation.
        let owner2 = unsafe { MountedFixtureOwner::new(&mut journal, mount2) };
        drop(owner2);
        assert!(layer2.discard().is_err());
        rustix::mount::unmount(&target2, rustix::mount::UnmountFlags::empty())?;

        let next_journal_root = root.join("next-journal");
        std::fs::create_dir(&next_journal_root)?;
        std::fs::create_dir(next_journal_root.join("entries"))?;
        std::fs::create_dir(next_journal_root.join("staging"))?;
        std::fs::write(next_journal_root.join("lock"), b"")?;
        // SAFETY: this private test owns the independent journal.
        let mut next_journal = unsafe { ProtectedJournal::open(&next_journal_root) }?;
        // SAFETY: no other writer accesses this synthetic journal.
        unsafe { next_journal.initialize(&initial) }?;
        let target3 = root.join("target3");
        let nested3 = target3.join("nested");
        std::fs::create_dir(&target3)?;
        let mut layer3 = OverlayStorage.prepare(root)?;
        let mount3 = namespace.mount_overlay(&lower, &mut layer3, &target3)?;
        // SAFETY: this test owns the journal, namespace and synthetic launch.
        let mut owner3 = unsafe { MountedFixtureOwner::new(&mut next_journal, mount3) };
        // SAFETY: this test exclusively owns the synthetic observation.
        unsafe { owner3.record_exec_observed("task") }?;
        let held_success_view = std::fs::File::open(&target3)?;
        assert!(owner3.matches_merged_root(&held_success_view)?);
        rustix::mount::mount_bind(&nested3, &nested3)?;
        // SAFETY: no processes use the mount; the nested mount forces failure.
        assert!(unsafe { owner3.finalize_retained("task") }.is_err());
        assert_eq!(owner3.head()?.unwrap().state, State::Finalizing);
        // SAFETY: the incorrect ID must not unmount or publish.
        assert!(unsafe { owner3.retry_retained_after_unmount_error("other") }.is_err());
        assert_eq!(owner3.head()?.unwrap().state, State::Finalizing);
        // SAFETY: the nested mount still forces the same definite unmount error.
        assert!(unsafe { owner3.retry_retained_after_unmount_error("task") }.is_err());
        assert_eq!(owner3.head()?.unwrap().state, State::Finalizing);
        rustix::mount::unmount(&nested3, rustix::mount::UnmountFlags::empty())?;
        // SAFETY: this controlled retry intentionally tests a retained mount user.
        let error = unsafe { owner3.retry_retained_after_unmount_error("task") }
            .expect_err("held view must prevent unmount");
        assert!(matches!(
            error,
            crate::transaction_record::PublishError::BeforePublication(error)
                if error.raw_os_error() == Some(libc::EBUSY)
        ));
        assert_eq!(owner3.head()?.unwrap().state, State::Finalizing);
        drop(held_success_view);
        // SAFETY: the test owns the prior error and establishes no users remain.
        unsafe { owner3.retry_retained_after_unmount_error("task") }?;
        assert_eq!(owner3.head()?.unwrap().state, State::Retained);
        // SAFETY: a retained journal cannot be retried again.
        assert!(unsafe { owner3.retry_retained_after_unmount_error("task") }.is_err());
        drop(owner3);
        layer3.discard()?;

        // A failed retained-record publication must not hide an already
        // completed unmount or allow the unmount retry to guess at durability.
        // A pre-existing intent must not enable an owner-local retry either.
        for failed in [false, true] {
            let journal_path = root.join(format!("preexisting-intent-{failed}"));
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            let mut journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe { journal.initialize(&initial) }?;
            let inherited = journal.duplicate_lock_for_guardian()?;
            let other = unsafe { ProtectedJournal::adopt_lock(&journal_path, inherited) }
                .map_err(|error| error.error)?;
            let target = root.join(format!("preexisting-intent-target-{failed}"));
            std::fs::create_dir(&target)?;
            let mut layer = OverlayStorage.prepare(root)?;
            let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
            let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
            if failed {
                unsafe { owner.record_preparing_failed("task") }?;
            } else {
                unsafe { owner.record_exec_observed("task") }?;
            }
            let result = if failed {
                unsafe {
                    owner.finalize_failed_retained_with("task", &mut |stage| {
                        if stage == crate::transaction_record::Stage::Write {
                            assert!(matches!(
                                other.append(State::FailedRetained),
                                Err(
                                    crate::transaction_record::PublishError::PublishedButNotDurable(
                                        _
                                    )
                                )
                            ));
                            return Err(io::Error::other("held intent"));
                        }
                        Ok(())
                    })
                }
            } else {
                unsafe {
                    owner.finalize_retained_with("task", &mut |stage| {
                        if stage == crate::transaction_record::Stage::Write {
                            assert!(matches!(
                                other.append(State::Retained),
                                Err(
                                    crate::transaction_record::PublishError::PublishedButNotDurable(
                                        _
                                    )
                                )
                            ));
                            return Err(io::Error::other("held intent"));
                        }
                        Ok(())
                    })
                }
            };
            assert!(matches!(
                result,
                Err(crate::transaction_record::PublishError::PublishedButNotDurable(_))
            ));
            assert!(!owner.retained_before_publication);
            assert!(!owner.failed_retained_before_publication);
            assert!(unsafe { owner.retry_retained_after_unpublished_record("task") }.is_err());
            assert!(
                unsafe { owner.retry_failed_retained_after_unpublished_record("task") }.is_err()
            );
            drop(owner);
            assert!(journal.pending_transition()?.is_some());
            layer.discard()?;
        }
        for (index, failure) in [
            crate::transaction_record::Stage::Write,
            crate::transaction_record::Stage::DirectorySync,
        ]
        .into_iter()
        .enumerate()
        {
            let journal_path = root.join(format!("post-unmount-journal-{index}"));
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            // SAFETY: this test owns the journal and namespace.
            let mut journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe { journal.initialize(&initial) }?;
            let target = root.join(format!("post-unmount-target-{index}"));
            std::fs::create_dir(&target)?;
            let mut layer = OverlayStorage.prepare(root)?;
            let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
            let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
            unsafe { owner.record_exec_observed("task") }?;
            std::fs::write(target.join("evidence"), b"preserve")?;
            // SAFETY: the fixture is quiescent and this fault is test-only.
            let error = unsafe {
                owner.finalize_retained_with("task", &mut |stage| {
                    if stage == failure {
                        Err(io::Error::other("injected retained publication failure"))
                    } else {
                        Ok(())
                    }
                })
            }
            .expect_err("retained publication must fail");
            assert!(matches!(
                error,
                crate::transaction_record::PublishError::PublishedButNotDurable(_)
            ));
            assert_eq!(
                owner.head()?.unwrap().state,
                if index == 0 {
                    State::Finalizing
                } else {
                    State::Retained
                }
            );
            let visible = owner.head_position()?.unwrap();
            let mut mismatch = visible.clone();
            mismatch.record.state = State::Active;
            assert_eq!(
                owner.sync_expected_position(&mismatch).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            let mut wrong_sequence = visible.clone();
            wrong_sequence.sequence += 1;
            assert_eq!(
                owner
                    .sync_expected_position(&wrong_sequence)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(owner.head_position()?, Some(visible.clone()));
            owner.sync_expected_position(&visible)?;
            assert_eq!(owner.head_position()?, Some(visible));
            assert!(!owner.mount.observed_unmount_failure());
            assert!(unsafe { owner.retry_retained_after_unmount_error("task") }.is_err());
            assert!(unsafe { owner.retry_retained_after_unpublished_record("other") }.is_err());
            // Both cases retained an intent, so neither is retryable here.
            assert!(unsafe { owner.retry_retained_after_unpublished_record("task") }.is_err());
            drop(owner);
            assert!(journal.pending_transition()?.is_some());
            assert_eq!(std::fs::read(layer.upper().join("evidence"))?, b"preserve");
            layer.discard()?;
        }

        // Failed output must retain its failed state across the same boundary.
        for (index, failure) in [
            crate::transaction_record::Stage::Write,
            crate::transaction_record::Stage::DirectorySync,
        ]
        .into_iter()
        .enumerate()
        {
            let journal_path = root.join(format!("failed-post-unmount-journal-{index}"));
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            // SAFETY: this test owns the journal and namespace.
            let mut journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe { journal.initialize(&initial) }?;
            let target = root.join(format!("failed-post-unmount-target-{index}"));
            std::fs::create_dir(&target)?;
            let mut layer = OverlayStorage.prepare(root)?;
            let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
            let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
            unsafe { owner.record_preparing_failed("task") }?;
            std::fs::write(target.join("evidence"), b"failed output")?;
            // SAFETY: the fixture is quiescent and this fault is test-only.
            let error = unsafe {
                owner.finalize_failed_retained_with("task", &mut |stage| {
                    if stage == failure {
                        Err(io::Error::other(
                            "injected failed-retained publication failure",
                        ))
                    } else {
                        Ok(())
                    }
                })
            }
            .expect_err("failed-retained publication must fail");
            assert!(matches!(
                error,
                crate::transaction_record::PublishError::PublishedButNotDurable(_)
            ));
            assert_eq!(
                owner.head()?.unwrap().state,
                if index == 0 {
                    State::FailedFinalizing
                } else {
                    State::FailedRetained
                }
            );
            assert!(unsafe { owner.retry_retained_after_unpublished_record("task") }.is_err());
            assert!(
                unsafe { owner.retry_failed_retained_after_unpublished_record("other") }.is_err()
            );
            assert!(
                unsafe { owner.retry_failed_retained_after_unpublished_record("task") }.is_err()
            );
            drop(owner);
            assert!(journal.pending_transition()?.is_some());
            assert_eq!(
                std::fs::read(layer.upper().join("evidence"))?,
                b"failed output"
            );
            layer.discard()?;
        }

        // A finalizing record alone is not evidence that this live mount owner
        // observed the unmount failure required for a retry.
        for failed in [false, true] {
            let journal_path = root.join(if failed {
                "unobserved-failed"
            } else {
                "unobserved-success"
            });
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            // SAFETY: this test owns the journal and mount namespace.
            let mut journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            unsafe { journal.initialize(&initial) }?;
            unsafe { journal.append(State::Active) }?;
            if failed {
                unsafe { journal.append(State::ActiveFailed) }?;
                unsafe { journal.append(State::FailedFinalizing) }?;
            } else {
                unsafe { journal.append(State::Finalizing) }?;
            }
            let target = root.join(if failed {
                "unobserved-failed-target"
            } else {
                "unobserved-success-target"
            });
            std::fs::create_dir(&target)?;
            let mut layer = OverlayStorage.prepare(root)?;
            let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
            let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
            let nested = target.join("nested");
            rustix::mount::mount_bind(&nested, &nested)?;
            // SAFETY: this test deliberately induces a prior unrelated failure.
            assert!(unsafe { owner.unmount() }.is_err());
            assert!(owner.mount.observed_unmount_failure());
            // The finalization boundary invalidates earlier failure evidence.
            owner.mount.clear_unmount_failure();
            rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
            let error = if failed {
                unsafe { owner.retry_failed_retained_after_unmount_error("task") }
            } else {
                unsafe { owner.retry_retained_after_unmount_error("task") }
            }
            .expect_err("unobserved unmount must not be retried");
            assert!(
                error
                    .to_string()
                    .contains("has not observed an unmount failure")
            );
            assert!(target.join("nested").is_dir());
            assert_eq!(
                owner.head()?.unwrap().state,
                if failed {
                    State::FailedFinalizing
                } else {
                    State::Finalizing
                }
            );
            unsafe { owner.unmount() }?;
            drop(owner);
            layer.discard()?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable user and mount namespace"]
    fn mounted_fixture_exec_event_publishes_before_ack() -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        if std::env::var_os("BACKWRAP_EXEC_OWNER_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--fork"])
                .env("BACKWRAP_EXEC_OWNER_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "offline_fixture::tests::mounted_fixture_exec_event_publishes_before_ack",
                    "--ignored",
                    "--nocapture",
                ])
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path();
        let lower = root.join("lower");
        let target = root.join("target");
        let journal_root = root.join("journal");
        std::fs::create_dir(&lower)?;
        std::fs::create_dir(&target)?;
        std::fs::create_dir(&journal_root)?;
        std::fs::create_dir(journal_root.join("entries"))?;
        std::fs::create_dir(journal_root.join("staging"))?;
        std::fs::write(journal_root.join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        // SAFETY: this test owns the journal and the disposable namespace.
        let mut journal = unsafe { ProtectedJournal::open(&journal_root) }?;
        let initial = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this test owns the synthetic journal.
        unsafe { journal.initialize(&initial) }?;
        let mut layer = OverlayStorage.prepare(root)?;
        let mount = namespace.mount_overlay(&lower, &mut layer, &target)?;
        // SAFETY: both handles are protected by this disposable test.
        let mut owner = unsafe { MountedFixtureOwner::new(&mut journal, mount) };
        // SAFETY: the negative check cannot publish for another transaction.
        assert!(unsafe { owner.record_exec_observed("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::Preparing);
        let (mut receive, mut send) = UnixStream::pair()?;
        let sender = std::thread::spawn(move || {
            crate::supervisor_recovery::send_exec_observed_and_wait_ack(
                &mut send,
                [7; 16],
                Duration::from_secs(5),
            )
        });
        crate::supervisor_recovery::receive_exec_observed_and_ack(
            &mut receive,
            [7; 16],
            Duration::from_secs(5),
            || {
                // SAFETY: this synthetic event is exclusively owned by the test.
                unsafe { owner.record_exec_observed("task") }.map_err(io::Error::other)?;
                assert_eq!(owner.head()?.unwrap().state, State::Active);
                Ok(())
            },
        )?;
        sender.join().expect("event sender panicked")?;
        // SAFETY: the incorrect ID must not change the journal or mount.
        assert!(unsafe { owner.finalize_retained("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::Active);
        // SAFETY: the completed test sender has no access to the mount.
        unsafe { owner.finalize_retained("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::Retained);
        // SAFETY: a retained transaction cannot be finalized twice.
        assert!(unsafe { owner.finalize_retained("task") }.is_err());
        drop(owner);
        layer.discard()?;

        let failed_root = root.join("failed");
        let failed_target = root.join("failed-target");
        std::fs::create_dir(&failed_root)?;
        std::fs::create_dir(failed_root.join("entries"))?;
        std::fs::create_dir(failed_root.join("staging"))?;
        std::fs::write(failed_root.join("lock"), b"")?;
        std::fs::create_dir(&failed_target)?;
        // SAFETY: this test owns a separate disposable journal.
        let mut failed_journal = unsafe { ProtectedJournal::open(&failed_root) }?;
        // SAFETY: this is a private synthetic record.
        unsafe { failed_journal.initialize(&initial) }?;
        let mut failed_layer = OverlayStorage.prepare(root)?;
        let failed_mount = namespace.mount_overlay(&lower, &mut failed_layer, &failed_target)?;
        // SAFETY: the test exclusively owns the fixture handles.
        let mut owner = unsafe { MountedFixtureOwner::new(&mut failed_journal, failed_mount) };
        // SAFETY: this test exclusively owns the synthetic observation.
        unsafe { owner.record_exec_observed("task") }?;
        std::fs::write(failed_target.join("marker"), b"side-effect")?;
        // SAFETY: the incorrect ID must not publish a failure.
        assert!(unsafe { owner.record_active_failed("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::Active);
        // SAFETY: this test simulates a confirmed failure and retains the mount.
        unsafe { owner.record_active_failed("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::ActiveFailed);
        // SAFETY: a failed active phase cannot be recorded twice.
        assert!(unsafe { owner.record_active_failed("task") }.is_err());
        assert_eq!(std::fs::read(failed_target.join("marker"))?, b"side-effect");
        assert!(!lower.join("marker").exists());
        // SAFETY: a wrong ID must not unmount or publish a transition.
        assert!(unsafe { owner.finalize_failed_retained("other") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::ActiveFailed);
        assert_eq!(std::fs::read(failed_target.join("marker"))?, b"side-effect");
        // SAFETY: this test owns the quiescent synthetic mount and journal.
        unsafe { owner.finalize_failed_retained("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::FailedRetained);
        assert!(!failed_target.join("marker").exists());
        // SAFETY: failed retention cannot be repeated or treated as success.
        assert!(unsafe { owner.finalize_failed_retained("task") }.is_err());
        assert!(unsafe { owner.finalize_retained("task") }.is_err());
        drop(owner);
        assert_eq!(
            std::fs::read(failed_layer.upper().join("marker"))?,
            b"side-effect"
        );
        failed_layer.discard()?;

        let busy_root = root.join("busy-journal");
        let busy_target = root.join("busy-target");
        std::fs::create_dir(&busy_root)?;
        std::fs::create_dir(busy_root.join("entries"))?;
        std::fs::create_dir(busy_root.join("staging"))?;
        std::fs::write(busy_root.join("lock"), b"")?;
        std::fs::create_dir(&busy_target)?;
        // SAFETY: this test owns a separate disposable journal.
        let mut busy_journal = unsafe { ProtectedJournal::open(&busy_root) }?;
        // SAFETY: this is a private synthetic record.
        unsafe { busy_journal.initialize(&initial) }?;
        let mut busy_layer = OverlayStorage.prepare(root)?;
        let busy_mount = namespace.mount_overlay(&lower, &mut busy_layer, &busy_target)?;
        // SAFETY: the test exclusively owns the fixture handles.
        let mut owner = unsafe { MountedFixtureOwner::new(&mut busy_journal, busy_mount) };
        // SAFETY: the test supplies a synthetic observation and failure.
        unsafe { owner.record_exec_observed("task") }?;
        unsafe { owner.record_active_failed("task") }?;
        // SAFETY: the retry must reject a journal that is not finalizing.
        assert!(unsafe { owner.retry_failed_retained_after_unmount_error("task") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::ActiveFailed);
        std::fs::write(busy_target.join("evidence"), b"retained-failure")?;
        let busy_nested = busy_target.join("nested");
        std::fs::create_dir(&busy_nested)?;
        rustix::mount::mount_bind(&busy_nested, &busy_nested)?;
        // SAFETY: the nested mount forces a definite unmount error.
        assert!(unsafe { owner.finalize_failed_retained("task") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::FailedFinalizing);
        // SAFETY: the failed transition cannot be blindly repeated.
        assert!(unsafe { owner.finalize_failed_retained("task") }.is_err());
        assert!(unsafe { owner.finalize_retained("task") }.is_err());
        // SAFETY: wrong IDs and a still-busy mount must preserve the state.
        assert!(unsafe { owner.retry_failed_retained_after_unmount_error("other") }.is_err());
        assert!(unsafe { owner.retry_failed_retained_after_unmount_error("task") }.is_err());
        assert_eq!(owner.head()?.unwrap().state, State::FailedFinalizing);
        assert_eq!(
            std::fs::read(busy_target.join("evidence"))?,
            b"retained-failure"
        );
        rustix::mount::unmount(&busy_nested, rustix::mount::UnmountFlags::empty())?;
        // SAFETY: this live owner observed the definite unmount error, all
        // users stopped, and no remount, write or ambiguous publication occurred.
        unsafe { owner.retry_failed_retained_after_unmount_error("task") }?;
        assert_eq!(owner.head()?.unwrap().state, State::FailedRetained);
        assert!(unsafe { owner.retry_failed_retained_after_unmount_error("task") }.is_err());
        assert!(!busy_target.join("evidence").exists());
        drop(owner);
        assert_eq!(
            std::fs::read(busy_layer.upper().join("evidence"))?,
            b"retained-failure"
        );
        busy_layer.discard()?;
        Ok(())
    }

    #[test]
    fn synthetic_lifecycle_orders_events_and_preserves_ambiguity()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the synthetic journal.
        let mut journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this is a private synthetic record.
        unsafe { journal.initialize(&initial) }?;
        // SAFETY: invalid inputs cannot start a real payload.
        assert!(unsafe { SyntheticLifecycle::new(&mut journal, "wrong", [1; 16]) }.is_err());
        // SAFETY: invalid inputs cannot start a real payload.
        assert!(unsafe { SyntheticLifecycle::new(&mut journal, "task", [0; 16]) }.is_err());
        // SAFETY: the fixture owns and protects this synthetic journal.
        let mut fixture = unsafe { SyntheticLifecycle::new(&mut journal, "task", [1; 16]) }?;
        assert!(fixture.finish(true, true).is_err());
        assert!(fixture.exec_observed([2; 16]).is_err());
        fixture.exec_observed([1; 16])?;
        assert!(fixture.exec_observed([1; 16]).is_err());
        assert!(fixture.finish(false, true).is_err());
        assert!(fixture.finish(true, false).is_err());
        fixture.finish(true, true)?;
        assert!(fixture.finish(true, true).is_err());
        assert_eq!(journal.head()?.unwrap().state, State::Retained);

        let root = parent.path().join("failed-journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this second synthetic journal is private to the test.
        let mut journal = unsafe { ProtectedJournal::open(&root) }?;
        // SAFETY: no external operation is represented.
        unsafe { journal.initialize(&initial) }?;
        // SAFETY: the fixture owns and protects this synthetic journal.
        let mut fixture = unsafe { SyntheticLifecycle::new(&mut journal, "task", [1; 16]) }?;
        std::fs::write(root.join("entries/00000000000000000001.json"), b"invalid")?;
        assert!(fixture.exec_observed([1; 16]).is_err());
        assert!(fixture.exec_observed([1; 16]).is_err());
        assert!(fixture.finish(true, true).is_err());
        Ok(())
    }

    #[test]
    fn synthetic_lifecycle_stops_after_partial_and_ambiguous_publication()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the disposable synthetic journal.
        let mut journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: no real operation is represented.
        unsafe { journal.initialize(&initial) }?;
        // SAFETY: this fixture uses a private synthetic journal.
        let mut fixture = unsafe { SyntheticLifecycle::new(&mut journal, "task", [1; 16]) }?;
        fixture.exec_observed([1; 16])?;
        let error = fixture
            .finish_with(true, true, &mut |state, stage| {
                if state == State::Retained && stage == crate::transaction_record::Stage::Publish {
                    Err(io::Error::other("injected retained publication failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(
            error,
            crate::transaction_record::PublishError::PublishedButNotDurable(_)
        ));
        assert!(fixture.finish(true, true).is_err());
        let finalizing: Record = serde_json::from_slice(&std::fs::read(
            root.join("entries/00000000000000000002.json"),
        )?)?;
        assert_eq!(finalizing.state, State::Finalizing);

        let root = parent.path().join("ambiguous-journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the disposable synthetic journal.
        let mut journal = unsafe { ProtectedJournal::open(&root) }?;
        // SAFETY: no real operation is represented.
        unsafe { journal.initialize(&initial) }?;
        // SAFETY: this fixture uses a private synthetic journal.
        let mut fixture = unsafe { SyntheticLifecycle::new(&mut journal, "task", [1; 16]) }?;
        let error = fixture
            .exec_observed_with([1; 16], &mut |stage| {
                if stage == crate::transaction_record::Stage::DirectorySync {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(
            error,
            crate::transaction_record::PublishError::PublishedButNotDurable(_)
        ));
        assert!(fixture.exec_observed([1; 16]).is_err());
        assert!(fixture.finish(true, true).is_err());
        let active: Record = serde_json::from_slice(&std::fs::read(
            root.join("entries/00000000000000000001.json"),
        )?)?;
        assert_eq!(active.state, State::Active);
        Ok(())
    }

    #[test]
    fn inherited_auto_reaping_is_rejected_before_setup() {
        const CHILD: &str = "BACKWRAP_TEST_AUTO_REAP_CHILD";
        if let Ok(mode) = std::env::var(CHILD) {
            // SAFETY: this isolated test subprocess changes only its own disposition.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_sigaction = if mode == "ignored" {
                    libc::SIG_IGN
                } else {
                    libc::SIG_DFL
                };
                action.sa_flags = if mode == "nocldwait" {
                    libc::SA_NOCLDWAIT
                } else {
                    0
                };
                assert_eq!(
                    libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()),
                    0
                );
                let error = run_controlled_fixture(
                    Path::new("/missing-bwrap"),
                    Path::new("/missing-helper"),
                    Path::new("/missing-parent"),
                    Path::new("/missing-lower"),
                    Path::new("/missing-merged"),
                )
                .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert!(error.to_string().contains("SIGCHLD"));
            }
            return;
        }
        for mode in ["ignored", "nocldwait"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "offline_fixture::tests::inherited_auto_reaping_is_rejected_before_setup",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn stalled_readiness_does_not_release_gate() {
        use std::os::unix::process::CommandExt;
        let (mut status_reader, stalled_status_writer) = crate::supervisor::create_gate().unwrap();
        let (mut gate_reader, mut gate_writer) = crate::supervisor::create_gate().unwrap();
        let fd = stalled_status_writer.as_raw_fd();
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        // SAFETY: the child changes only the test-owned descriptor flag before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut stalled_helper = command.spawn().unwrap();
        drop(stalled_status_writer);
        let error = release_after_readiness(
            &mut status_reader,
            &mut gate_writer,
            std::time::Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(gate_writer);
        let error = cleanup_failed_handshake(&mut stalled_helper, error);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(stalled_helper.try_wait().unwrap().is_some());
        let mut byte = [0];
        assert_eq!(gate_reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn identity_failure_reaps_direct_child() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let error = cleanup_failed_handshake(
            &mut child,
            io::Error::new(io::ErrorKind::InvalidData, "invalid helper identity"),
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn fragmented_readiness_releases_once() {
        let (mut status_reader, mut status_writer) = crate::supervisor::create_gate().unwrap();
        let (mut gate_reader, mut gate_writer) = crate::supervisor::create_gate().unwrap();
        let writer = std::thread::spawn(move || {
            status_writer.write_all(b"REA").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(10));
            status_writer.write_all(b"DY\n").unwrap();
        });
        release_after_readiness(
            &mut status_reader,
            &mut gate_writer,
            std::time::Duration::from_secs(2),
        )
        .unwrap();
        drop(gate_writer);
        let mut bytes = Vec::new();
        gate_reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"G");
        writer.join().unwrap();
    }

    #[test]
    fn invalid_readiness_does_not_release_gate() {
        let (mut status_reader, mut status_writer) = crate::supervisor::create_gate().unwrap();
        let (mut gate_reader, mut gate_writer) = crate::supervisor::create_gate().unwrap();
        status_writer.write_all(b"ERROR\n").unwrap();
        assert!(
            release_after_readiness(
                &mut status_reader,
                &mut gate_writer,
                std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        drop(gate_writer);
        let mut byte = [0];
        assert_eq!(gate_reader.read(&mut byte).unwrap(), 0);
    }
}
