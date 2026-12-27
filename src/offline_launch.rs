// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Restricted offline payload launch primitives for a retained workspace.
//!
//! These APIs require independently protected storage, cgroup, trusted binaries,
//! paths, channels, and recovery authority. They do not establish crash recovery,
//! mount quiescence, or a complete rollback sandbox.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::isolation_plan::SocketPolicy;
use crate::process_lifecycle::Cgroup;
use crate::storage_workspace::{MountedDescriptorWorkspace, MountedWorkspace};
use crate::supervisor_recovery::{WatchdogExchangeEvidence, WatchdogProcess};
use crate::transaction_record::{Backend, PublishError, State};

type IntentCallback<'a> =
    dyn FnMut(&crate::transaction_record::TransitionIntent) -> io::Result<()> + 'a;
type GuardedIntentCallback<'a> = dyn FnMut(
        &crate::transaction_record::TransitionIntent,
        &crate::execution_authorization::Guardian,
    ) -> io::Result<()>
    + 'a;

enum ActivePublication<'a> {
    Owner,
    Authorized(&'a mut IntentCallback<'a>),
    ExternalObservation(&'a mut IntentCallback<'a>),
    ExternalGuardedObservation(&'a mut GuardedIntentCallback<'a>),
}

// Diagnostic only: a matching observation is not authentication, durability,
// a fence, or permission to launch. The caller retains all recovery authority.
fn observe_external_active_once(
    journal: &crate::transaction_record::ProtectedJournal,
    transaction: &str,
    publish: &mut IntentCallback<'_>,
) -> io::Result<()> {
    use crate::transaction_record::{JournalPosition, TransitionIntent};

    if journal.pending_transition()?.is_some() {
        return Err(io::Error::other("unresolved transition; retain authority"));
    }
    let previous = journal
        .head_position()?
        .ok_or_else(|| io::Error::other("transaction journal is empty"))?;
    if previous.record.transaction_id != transaction
        || previous.record.backend != Backend::BtrfsOverlay
        || previous.record.state != State::Preparing
    {
        return Err(io::Error::other("unexpected preparing transaction"));
    }
    let target = JournalPosition {
        sequence: previous
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("journal sequence overflow"))?,
        record: previous.record.transition(State::Active)?,
    };
    let intent = TransitionIntent {
        version: 1,
        previous,
        target,
        recovery: false,
    };
    intent.validate()?;
    publish(&intent)?;
    if journal.pending_transition()?.is_some()
        || journal.head_position()?.as_ref() != Some(&intent.target)
        || journal.pending_transition()?.is_some()
    {
        return Err(io::Error::other(
            "external publication unresolved; retain authority",
        ));
    }
    Err(io::Error::other(
        "external publication observed; payload remains gated pending manager custody and fencing",
    ))
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalizationFault {
    Precheck,
    ActiveFailed,
    Finalizing,
    Unmount,
    Retained,
    FinalizingSync,
    RetainedSync,
    FailedFinalizing,
    BusyUnmount,
}

/// A fixed offline seccomp launch profile. Other socket policies are rejected.
pub struct OfflineLaunchSpec {
    pub supervisor: PathBuf,
    pub cgroup_path: PathBuf,
    pub helper: PathBuf,
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub timeout: Duration,
    pub nonce: [u8; 16],
    pub socket_policy: SocketPolicy,
}

impl OfflineLaunchSpec {
    pub(crate) fn command(&self, workspace: &Path) -> io::Result<Command> {
        use std::fmt::Write as _;
        if self.socket_policy != SocketPolicy::SeccompOffline {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "offline launch supports only the selected offline seccomp policy",
            ));
        }
        if [
            &self.supervisor,
            &self.cgroup_path,
            &self.helper,
            &self.executable,
        ]
        .iter()
        .any(|path| !path.is_absolute())
            || !workspace.is_absolute()
            || self.nonce == [0; 16]
            || self.timeout.as_millis() == 0
            || self.timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offline launch requires absolute paths, nonzero nonce and positive millisecond timeout",
            ));
        }
        let mut nonce = String::with_capacity(32);
        for byte in self.nonce {
            write!(&mut nonce, "{byte:02x}").expect("writing to String cannot fail");
        }
        let mut command = Command::new(&self.supervisor);
        command.args([
            OsStr::new("watchdog"),
            self.cgroup_path.as_os_str(),
            self.helper.as_os_str(),
            workspace.as_os_str(),
            self.executable.as_os_str(),
        ]);
        command
            .arg(self.timeout.as_millis().to_string())
            .arg(nonce)
            .args(&self.arguments);
        command.stdin(std::process::Stdio::null());
        Ok(command)
    }
}

/// Owns the launch and its observations while retaining the workspace borrow.
#[must_use = "retain independent recovery authority until all users are stopped"]
pub struct OfflinePayloadLaunch<'a, 'mount> {
    workspace: LaunchWorkspace<'a, 'mount>,
    execution: RetainedWatchdog,
    active_record: crate::transaction_record::Record,
    finalization_attempted: bool,
    #[cfg(test)]
    finalization_fault: Option<FinalizationFault>,
}

/// Owns one watchdog exchange independently of journal publication.
/// Completion is observation only and does not authorize finalization.
#[must_use = "retain independent recovery authority on every outcome"]
pub(crate) struct RetainedWatchdog {
    watchdog: WatchdogProcess,
    result: std::os::unix::net::UnixStream,
    event: std::os::unix::net::UnixStream,
    lifetime: Lifetime,
    nonce: [u8; 16],
    evidence: Option<WatchdogExchangeEvidence>,
    attempted: bool,
}

enum LaunchWorkspace<'a, 'mount> {
    Path(&'a mut MountedWorkspace<'mount>),
    Descriptor(&'a mut MountedDescriptorWorkspace<'mount>),
}

impl LaunchWorkspace<'_, '_> {
    fn path(&self) -> &Path {
        match self {
            Self::Path(workspace) => workspace.path(),
            Self::Descriptor(workspace) => workspace.path(),
        }
    }

    fn verify_active_root(&self) -> io::Result<()> {
        match self {
            Self::Path(workspace) => workspace.verify_active_root(),
            Self::Descriptor(workspace) => workspace.verify_active_root(),
        }
    }

    fn journal(&self) -> &crate::transaction_record::ProtectedJournal {
        match self {
            Self::Path(workspace) => workspace.journal(),
            Self::Descriptor(workspace) => workspace.journal(),
        }
    }

    unsafe fn unmount(&mut self) -> io::Result<()> {
        match self {
            // SAFETY: the caller accepts the underlying unmount obligations.
            Self::Path(workspace) => unsafe { workspace.unmount() },
            Self::Descriptor(workspace) => unsafe { workspace.unmount() },
        }
    }

    unsafe fn append_mounted_intent(&mut self, state: State) -> Result<(), PublishError> {
        match self {
            // SAFETY: the caller accepts the journal intent obligations.
            Self::Path(workspace) => unsafe { workspace.append_mounted_intent(state) },
            Self::Descriptor(workspace) => unsafe { workspace.append_mounted_intent(state) },
        }
        .map(|_| ())
    }

    #[cfg(test)]
    unsafe fn append_mounted_intent_with(
        &mut self,
        state: State,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        match self {
            // SAFETY: the caller accepts the journal intent obligations.
            Self::Path(workspace) => unsafe { workspace.append_mounted_intent_with(state, inject) },
            Self::Descriptor(workspace) => unsafe {
                workspace.append_mounted_intent_with(state, inject)
            },
        }
        .map(|_| ())
    }

    unsafe fn unmounted_journal_mut(
        &mut self,
    ) -> io::Result<&mut crate::transaction_record::ProtectedJournal> {
        match self {
            // SAFETY: the caller accepts the protected unmounted obligations.
            Self::Path(workspace) => unsafe { workspace.unmounted_journal_mut() },
            Self::Descriptor(workspace) => unsafe { workspace.unmounted_journal_mut() },
        }
    }

    unsafe fn journal_mut(&mut self) -> &mut crate::transaction_record::ProtectedJournal {
        match self {
            // SAFETY: the caller accepts the underlying journal obligations.
            Self::Path(workspace) => unsafe { workspace.journal_mut() },
            // SAFETY: the caller accepts the underlying journal obligations.
            Self::Descriptor(workspace) => unsafe { workspace.journal_mut() },
        }
    }
}

enum Lifetime {
    Owner(std::os::unix::net::UnixStream),
    Guardian(crate::execution_authorization::GuardianMonitor),
}

impl RetainedWatchdog {
    /// The caller must retain the watchdog and cgroup recovery obligations
    /// associated with the already-created handles.
    pub(crate) unsafe fn from_owner(
        watchdog: WatchdogProcess,
        result: std::os::unix::net::UnixStream,
        event: std::os::unix::net::UnixStream,
        lifetime: std::os::unix::net::UnixStream,
        nonce: [u8; 16],
    ) -> Self {
        Self::new(watchdog, result, event, Lifetime::Owner(lifetime), nonce)
    }

    fn new(
        watchdog: WatchdogProcess,
        result: std::os::unix::net::UnixStream,
        event: std::os::unix::net::UnixStream,
        lifetime: Lifetime,
        nonce: [u8; 16],
    ) -> Self {
        Self {
            watchdog,
            result,
            event,
            lifetime,
            nonce,
            evidence: None,
            attempted: false,
        }
    }

    pub(crate) fn exchange(
        &mut self,
        timeout: Duration,
        check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "launch exchange already attempted; retain recovery authority",
            ));
        }
        self.attempted = true;
        let evidence = self.watchdog.exchange_exec_and_wait_result_evidence(
            &mut self.event,
            &mut self.result,
            self.nonce,
            timeout,
            check,
        );
        let complete = evidence.completed_outcome().is_ok();
        self.evidence = Some(evidence);
        if complete {
            Ok(())
        } else {
            Err(io::Error::other(
                "launch observations are incomplete; retain recovery authority",
            ))
        }
    }

    pub(crate) fn evidence(&self) -> Option<&WatchdogExchangeEvidence> {
        self.evidence.as_ref()
    }
}

impl<'a, 'mount> OfflinePayloadLaunch<'a, 'mount> {
    /// Start a watchdog for an already-prepared workspace and retained cgroup.
    ///
    /// # Safety
    /// The caller must protect every path and identity from substitution, retain
    /// independent journal/cgroup recovery before launch, exclusively own wait
    /// state, and satisfy `WatchdogProcess::spawn_with_lifetime_channel`. The
    /// trusted supervisor, helper, system roots and their dependencies must not
    /// be replaced. No success here proves crash recovery or mount quiescence.
    pub unsafe fn spawn(
        workspace: &'a mut MountedWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the same launch and recovery obligations.
        unsafe {
            Self::spawn_inner(
                LaunchWorkspace::Path(workspace),
                spec,
                cgroup,
                transaction_id,
            )
        }
    }

    unsafe fn spawn_inner(
        mut workspace: LaunchWorkspace<'a, 'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
    ) -> io::Result<Self> {
        let command = spec.command(workspace.path())?;
        workspace.verify_active_root()?;
        let head = workspace
            .journal()
            .head()?
            .ok_or_else(|| io::Error::other("transaction journal is empty"))?;
        if transaction_id.is_empty()
            || head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::other(
                "workspace is not the requested preparing transaction",
            ));
        }
        if !cgroup.matches_path(&spec.cgroup_path)? {
            return Err(io::Error::other(
                "cgroup path does not match retained cgroup",
            ));
        }
        workspace.journal().verify_cgroup_identity(cgroup)?;
        let owned_cgroup = cgroup.try_clone()?;
        // SAFETY: the caller retains exclusive publication and recovery authority.
        let active_record =
            unsafe { workspace.journal_mut().append(State::Active) }.map_err(io::Error::other)?;
        // SAFETY: the caller accepts exclusive watchdog and recovery obligations.
        let (watchdog, result, event, lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, owned_cgroup) }?;
        Ok(Self {
            workspace,
            // SAFETY: this wrapper retains the caller watchdog obligations.
            execution: unsafe {
                RetainedWatchdog::from_owner(watchdog, result, event, lifetime, spec.nonce)
            },
            active_record,
            finalization_attempted: false,
            #[cfg(test)]
            finalization_fault: None,
        })
    }

    /// Receive one-shot authorization, then monitor the guardian before spawn.
    ///
    /// # Safety
    /// In addition to `spawn` obligations, `guardian` must be authenticated as
    /// the guardian holding this transaction, the authorization channel must be
    /// exclusive and authenticated to the trusted authorizer, the nonce must
    /// bind this exact launch, the caller must retain external guardian-death
    /// recovery, and no lifetime descriptor may be duplicated or
    /// inherited by a payload. Guardian death can still race any operation.
    pub unsafe fn spawn_guarded(
        workspace: &'a mut MountedWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the same guarded launch obligations.
        unsafe {
            Self::spawn_guarded_inner(
                LaunchWorkspace::Path(workspace),
                spec,
                cgroup,
                transaction_id,
                guardian,
                authorization,
                ActivePublication::Owner,
            )
        }
    }

    /// Start a guarded payload with the descriptor-owned workspace.
    ///
    /// # Safety
    /// The caller must satisfy all obligations of [`Self::spawn_guarded`],
    /// including independent recovery and protected descriptor associations.
    pub unsafe fn spawn_guarded_descriptor(
        workspace: &'a mut MountedDescriptorWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
    ) -> io::Result<Self> {
        // SAFETY: the caller accepts the same guarded launch obligations.
        unsafe {
            Self::spawn_guarded_inner(
                LaunchWorkspace::Descriptor(workspace),
                spec,
                cgroup,
                transaction_id,
                guardian,
                authorization,
                ActivePublication::Owner,
            )
        }
    }

    /// Attempt the Active publication through a single-use external callback.
    ///
    /// Denial or ambiguity must retain the workspace and recovery authority.
    /// The callback does not protect other journal writers.
    ///
    /// # Safety
    /// The caller must satisfy guarded-launch obligations and protect the
    /// callback, receipt, journal and all other publication paths. Ambiguous
    /// operations must not be retried without independent recovery.
    pub unsafe fn spawn_guarded_descriptor_authorized_once(
        workspace: &'a mut MountedDescriptorWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
        publish: &mut IntentCallback<'_>,
    ) -> io::Result<Self> {
        unsafe {
            Self::spawn_guarded_inner(
                LaunchWorkspace::Descriptor(workspace),
                spec,
                cgroup,
                transaction_id,
                guardian,
                authorization,
                ActivePublication::Authorized(publish),
            )
        }
    }

    /// Observe an externally published Active transition but never release a payload.
    ///
    /// # Safety
    /// Protect and authenticate all paths, processes and callback; retain and
    /// fence all possible writers after every outcome. The observed head does
    /// not prove durability, single-writer authority or crash recovery.
    pub unsafe fn observe_guarded_descriptor_external_once(
        workspace: &'a mut MountedDescriptorWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
        publish: &mut IntentCallback<'_>,
    ) -> io::Result<Self> {
        unsafe {
            Self::spawn_guarded_inner(
                LaunchWorkspace::Descriptor(workspace),
                spec,
                cgroup,
                transaction_id,
                guardian,
                authorization,
                ActivePublication::ExternalObservation(publish),
            )
        }
    }

    /// Observe external publication while making the authenticated guardian
    /// available to the callback. This is diagnostic and never releases a payload.
    ///
    /// # Safety
    /// The caller must satisfy `observe_guarded_descriptor_external_once` and
    /// authenticate every additional process identity used by the callback.
    /// Liveness checks alone do not provide independent fencing or recovery.
    pub unsafe fn observe_guarded_descriptor_external_monitored_once(
        workspace: &'a mut MountedDescriptorWorkspace<'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
        publish: &mut GuardedIntentCallback<'_>,
    ) -> io::Result<Self> {
        unsafe {
            Self::spawn_guarded_inner(
                LaunchWorkspace::Descriptor(workspace),
                spec,
                cgroup,
                transaction_id,
                guardian,
                authorization,
                ActivePublication::ExternalGuardedObservation(publish),
            )
        }
    }

    unsafe fn spawn_guarded_inner(
        mut workspace: LaunchWorkspace<'a, 'mount>,
        spec: OfflineLaunchSpec,
        cgroup: &Cgroup,
        transaction_id: &str,
        guardian: crate::execution_authorization::Guardian,
        authorization: &mut crate::execution_authorization::AuthorizationReceiver,
        publication: ActivePublication<'_>,
    ) -> io::Result<Self> {
        let command = spec.command(workspace.path())?;
        workspace.verify_active_root()?;
        let head = workspace
            .journal()
            .head()?
            .ok_or_else(|| io::Error::other("transaction journal is empty"))?;
        if transaction_id.is_empty()
            || head.transaction_id != transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::other(
                "workspace is not the requested preparing transaction",
            ));
        }
        if !cgroup.matches_path(&spec.cgroup_path)? {
            return Err(io::Error::other(
                "cgroup path does not match retained cgroup",
            ));
        }
        workspace.journal().verify_cgroup_identity(cgroup)?;
        let owned_cgroup = cgroup.try_clone()?;
        // The sender must grant this exact launch before any watchdog exists.
        // Failure is terminal in the receiver; retain outer recovery authority.
        authorization.receive(&guardian, spec.nonce, spec.timeout)?;
        // Record a conservative active state before any watchdog can release a
        // payload. A failed or ambiguous publication forbids spawn and must be
        // reconciled by independently retained recovery authority.
        let active_record = match publication {
            ActivePublication::ExternalObservation(callback) => {
                observe_external_active_once(workspace.journal(), transaction_id, callback)?;
                unreachable!("external observation always retains the payload gate");
            }
            ActivePublication::ExternalGuardedObservation(callback) => {
                observe_external_active_once(workspace.journal(), transaction_id, &mut |intent| {
                    callback(intent, &guardian)
                })?;
                unreachable!("external observation always retains the payload gate");
            }
            ActivePublication::Authorized(callback) => {
                let mut authorizer =
                    crate::transaction_record::OneShotTransitionAuthorizer::new(callback);
                unsafe {
                    workspace
                        .journal_mut()
                        .append_authorized_once(State::Active, &mut authorizer)
                }
            }
            ActivePublication::Owner => unsafe { workspace.journal_mut().append(State::Active) },
        }
        .map_err(io::Error::other)?;
        let (writer, reader) = std::os::unix::net::UnixStream::pair()?;
        let monitor = crate::execution_authorization::GuardianMonitor::start(guardian, writer)?;
        // SAFETY: the monitor owns the sole writer before the watchdog starts.
        let (watchdog, result, event) = unsafe {
            WatchdogProcess::spawn_with_supplied_lifetime_channel(command, owned_cgroup, reader)
        }?;
        Ok(Self {
            workspace,
            execution: RetainedWatchdog::new(
                watchdog,
                result,
                event,
                Lifetime::Guardian(monitor),
                spec.nonce,
            ),
            active_record,
            finalization_attempted: false,
            #[cfg(test)]
            finalization_fault: None,
        })
    }

    /// Exchange once after checking the prepublished Active record value.
    ///
    /// `Ok` means the observations are complete, not that the payload succeeded;
    /// inspect the terminal outcome in [`Self::evidence`]. A nonzero payload exit
    /// is retained as an observed failure. On any error, keep this value and
    /// independent recovery authority alive. Value equality does not identify
    /// a particular journal sequence; the caller must exclude other writers.
    pub fn exchange(&mut self, timeout: Duration) -> io::Result<()> {
        let workspace = &mut self.workspace;
        let active_record = &self.active_record;
        self.execution.exchange(timeout, || {
            if workspace.journal().head()?.as_ref() != Some(active_record) {
                return Err(io::Error::other(
                    "launch journal head changed; retain recovery authority",
                ));
            }
            Ok(())
        })
    }

    /// The complete observations must be inspected before any cleanup decision.
    pub fn evidence(&self) -> Option<&WatchdogExchangeEvidence> {
        self.execution.evidence()
    }

    /// Return the wrapper outcome after a completed exchange.
    ///
    /// The nested wrapper maps signal death to 128 plus the signal number. Its
    /// status cannot distinguish that from an ordinary exit with the same code.
    /// It is not an independently observed wait status of the nested payload.
    pub fn outcome(&self) -> io::Result<&crate::supervisor_recovery::WatchdogOutcome> {
        match self
            .execution
            .evidence()
            .and_then(|evidence| evidence.watchdog_result.as_ref())
        {
            Some(Ok(outcome)) => Ok(outcome),
            Some(Err(error)) => Err(io::Error::other(error.to_string())),
            None => Err(io::Error::other("no complete payload outcome is available")),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_finalization_fault(&mut self, fault: FinalizationFault) {
        self.finalization_fault = Some(fault);
    }

    #[cfg(test)]
    fn fail_finalization_at(&self, point: FinalizationFault) -> io::Result<()> {
        if self.finalization_fault == Some(point) {
            return Err(io::Error::other("injected finalization failure"));
        }
        Ok(())
    }

    /// Retain the completed payload changes after an independently checked unmount.
    /// This operation is attempted at most once, even when publication fails.
    ///
    /// # Safety
    /// The caller must protect the transaction, paths and namespace, exclude
    /// all other journal writers and mount users, ensure no process can join
    /// the cgroup or access the mount, and retain independent recovery. The
    /// observations below do not establish these conditions or crash recovery.
    pub unsafe fn finalize_retained(&mut self, cgroup: &Cgroup) -> Result<bool, PublishError> {
        if self.finalization_attempted {
            return Err(
                io::Error::other("finalization already attempted; retain authority").into(),
            );
        }
        self.finalization_attempted = true;
        #[cfg(test)]
        self.fail_finalization_at(FinalizationFault::Precheck)?;
        let evidence = self.execution.evidence().ok_or_else(|| {
            io::Error::other("launch observations are unavailable; retain authority")
        })?;
        let succeeded = evidence.completed_outcome()?.success();
        if self.workspace.journal().head()?.as_ref() != Some(&self.active_record) {
            return Err(io::Error::other("active journal changed; retain authority").into());
        }
        self.workspace.journal().verify_cgroup_identity(cgroup)?;
        if cgroup.populated()? {
            return Err(
                io::Error::other("payload cgroup remains populated; retain authority").into(),
            );
        }
        self.workspace.verify_active_root()?;
        if !succeeded {
            #[cfg(test)]
            self.fail_finalization_at(FinalizationFault::ActiveFailed)?;
            // SAFETY: the caller establishes exclusive journal ownership.
            unsafe { self.workspace.append_mounted_intent(State::ActiveFailed) }?;
        }
        #[cfg(test)]
        self.fail_finalization_at(if succeeded {
            FinalizationFault::Finalizing
        } else {
            FinalizationFault::FailedFinalizing
        })?;
        let intent = if succeeded {
            State::Finalizing
        } else {
            State::FailedFinalizing
        };
        #[cfg(test)]
        if self.finalization_fault == Some(FinalizationFault::FinalizingSync) {
            // SAFETY: the caller establishes exclusive journal ownership.
            unsafe {
                self.workspace
                    .append_mounted_intent_with(intent, &mut |stage| {
                        if stage == crate::transaction_record::Stage::DirectorySync {
                            Err(io::Error::other("injected journal sync failure"))
                        } else {
                            Ok(())
                        }
                    })
            }?;
        } else {
            // SAFETY: the caller establishes exclusive journal ownership.
            unsafe { self.workspace.append_mounted_intent(intent) }?;
        }
        #[cfg(not(test))]
        // SAFETY: the caller establishes exclusive journal ownership.
        unsafe { self.workspace.append_mounted_intent(intent) }?;
        #[cfg(test)]
        self.fail_finalization_at(FinalizationFault::Unmount)?;
        // SAFETY: the caller independently excludes all mount users.
        unsafe { self.workspace.unmount() }?;
        #[cfg(test)]
        self.fail_finalization_at(FinalizationFault::Retained)?;
        let retained = if succeeded {
            State::Retained
        } else {
            State::FailedRetained
        };
        #[cfg(test)]
        if self.finalization_fault == Some(FinalizationFault::RetainedSync) {
            // SAFETY: the caller keeps the unmounted layer and journal protected.
            unsafe {
                self.workspace
                    .unmounted_journal_mut()?
                    .append_with(retained, &mut |stage| {
                        if stage == crate::transaction_record::Stage::DirectorySync {
                            Err(io::Error::other("injected journal sync failure"))
                        } else {
                            Ok(())
                        }
                    })
            }?;
        } else {
            // SAFETY: the caller keeps the unmounted layer and journal protected.
            unsafe { self.workspace.unmounted_journal_mut()?.append(retained) }?;
        }
        #[cfg(not(test))]
        // SAFETY: the caller keeps the unmounted layer and journal protected.
        unsafe { self.workspace.unmounted_journal_mut()?.append(retained) }?;
        Ok(succeeded)
    }

    /// Retry process recovery without retrying an ambiguous launch exchange.
    pub fn recover(
        &mut self,
        timeout: Duration,
    ) -> crate::supervisor_recovery::WatchdogRecoveryEvidence {
        self.execution.watchdog.wait_and_recover_evidence(timeout)
    }

    /// Keep the owner lifetime stream available for explicit recovery handling.
    pub fn lifetime(&self) -> Option<&std::os::unix::net::UnixStream> {
        match &self.execution.lifetime {
            Lifetime::Owner(lifetime) => Some(lifetime),
            Lifetime::Guardian(monitor) => {
                std::hint::black_box(monitor);
                None
            }
        }
    }
}

/// Internal entry point for the trusted offline watchdog and worker.
pub fn supervisor_main() -> Result<(), Box<dyn std::error::Error>> {
    use crate::supervisor_recovery::{
        WorkerLaunchSpec, run_nested_watchdog_with_event,
        send_exec_observed_and_wait_ack_with_owner, send_watchdog_outcome,
        take_watchdog_exec_channel, take_watchdog_lifetime_channel, take_watchdog_result_channel,
    };

    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    let group = args.next().ok_or("missing cgroup path")?;
    let helper = args.next().ok_or("missing helper path")?;
    let workspace = args.next().ok_or("missing workspace path")?;
    let executable = args.next().ok_or("missing executable")?;
    let timeout = args.next().ok_or("missing timeout")?;
    let nonce_arg = args.next().ok_or("missing nonce")?;
    let nonce = parse_nonce(&nonce_arg)?;
    let timeout = timeout
        .to_str()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("timeout must be positive milliseconds")?;
    let timeout = Duration::from_millis(timeout);
    let trailing: Vec<OsString> = args.collect();
    if [&group, &helper, &workspace, &executable]
        .iter()
        .any(|path| !Path::new(path).is_absolute())
    {
        return Err("cgroup, helper, workspace and executable paths must be absolute".into());
    }
    if mode == "worker" {
        return nested_worker(&helper, &workspace, &executable, &trailing, timeout);
    }
    if mode != "watchdog" {
        return Err("mode must be watchdog or worker".into());
    }
    // SAFETY: the trusted owner uniquely supplies these private channels.
    let mut result = unsafe { take_watchdog_result_channel() }?;
    let mut event = unsafe { take_watchdog_exec_channel() }?;
    let lifetime = unsafe { take_watchdog_lifetime_channel() }?;
    // SAFETY: the owner protects this cgroup and independent recovery authority.
    let cgroup = unsafe { Cgroup::open(Path::new(&group)) }?;
    let mut spec = WorkerLaunchSpec::new(std::env::current_exe()?)?;
    spec.args([
        OsString::from("worker"),
        group,
        helper,
        workspace,
        executable,
        OsString::from(timeout.as_millis().to_string()),
        nonce_arg,
    ]);
    spec.args(trailing);
    // SAFETY: this dedicated watchdog and its trusted worker own the launch.
    let outcome = unsafe {
        run_nested_watchdog_with_event(&cgroup, &spec, timeout, &lifetime, || {
            send_exec_observed_and_wait_ack_with_owner(&mut event, nonce, timeout, &lifetime)
        })
    }?;
    send_watchdog_outcome(&mut result, &outcome)?;
    Ok(())
}

fn parse_nonce(value: &OsStr) -> Result<[u8; 16], &str> {
    let text = value.to_str().ok_or("nonce must be lowercase hex")?;
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b"a"[0]..=b"f"[0]).contains(&b))
    {
        return Err("nonce must be 32 lowercase hexadecimal characters");
    }
    let mut nonce = [0; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| "invalid nonce")?;
    }
    if nonce == [0; 16] {
        return Err("nonce must be nonzero");
    }
    Ok(nonce)
}

fn nested_worker(
    helper: &OsStr,
    workspace: &OsStr,
    executable: &OsStr,
    args: &[OsString],
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    // SAFETY: this trusted worker receives uniquely owned watchdog channels.
    let (gate, mut control, transfer) =
        unsafe { crate::supervisor_recovery::receive_worker_setup(timeout) }?;
    transfer.set_read_timeout(Some(timeout))?;
    transfer.set_write_timeout(Some(timeout))?;
    let mut pipe = [0; 2];
    // SAFETY: pipe contains space for two descriptors.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: pipe2 returned distinct owned descriptors.
    let (mut reader, writer) = unsafe {
        (
            std::fs::File::from_raw_fd(pipe[0]),
            std::fs::File::from_raw_fd(pipe[1]),
        )
    };
    control.write_all(&gate.as_raw_fd().to_be_bytes())?;
    let gate_fd = gate.as_raw_fd();
    let identity_fd = transfer.as_raw_fd();
    let status_fd = writer.as_raw_fd();
    let mut command = Command::new("/usr/bin/bwrap");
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
        .arg(workspace)
        .arg("/work")
        .args(["--chdir", "/work", "--ro-bind"])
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
            &status_fd.to_string(),
        ])
        .arg(executable)
        .args(args);
    // SAFETY: this dedicated worker changes flags only on owned descriptors.
    unsafe {
        command.pre_exec(move || {
            for fd in [gate_fd, identity_fd, status_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut wrapper = command.spawn()?;
    drop((gate, transfer, writer));
    let mut ready = [0; 6];
    reader.read_exact(&mut ready)?;
    control.write_all(&ready)?;
    drop(control);
    let status = wrapper.wait()?;
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> OfflineLaunchSpec {
        OfflineLaunchSpec {
            supervisor: "/supervisor".into(),
            cgroup_path: "/group".into(),
            helper: "/helper".into(),
            executable: "/bin/true".into(),
            arguments: vec![],
            timeout: Duration::from_secs(5),
            nonce: [1; 16],
            socket_policy: SocketPolicy::SeccompOffline,
        }
    }

    #[test]
    fn launch_profile_rejects_policy_substitution_and_invalid_identity() {
        let mut spec = spec();
        assert!(spec.command(Path::new("/workspace")).is_ok());
        spec.socket_policy = SocketPolicy::Landlock;
        assert_eq!(
            spec.command(Path::new("/workspace")).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        spec.socket_policy = SocketPolicy::SeccompOffline;
        spec.nonce = [0; 16];
        assert!(spec.command(Path::new("/workspace")).is_err());
        spec.nonce = [1; 16];
        assert!(spec.command(Path::new("relative")).is_err());
    }

    #[test]
    fn nonce_requires_nonzero_lowercase_hex() {
        assert_eq!(
            parse_nonce(OsStr::new("01010101010101010101010101010101")).unwrap(),
            [1; 16]
        );
        for invalid in [
            "",
            "00000000000000000000000000000000",
            "ABCDEF01010101010101010101010101",
            "gg010101010101010101010101010101",
        ] {
            assert!(parse_nonce(OsStr::new(invalid)).is_err());
        }
    }

    #[test]
    fn external_active_observation_never_publishes_or_opens_the_payload_gate() {
        use crate::transaction_record::{ProtectedJournal, Record};

        fn new_journal() -> (tempfile::TempDir, ProtectedJournal) {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "case".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            (root, journal)
        }

        let (_root, journal) = new_journal();
        let before = journal.head_position().unwrap().unwrap();
        let mut calls = 0;
        let error = observe_external_active_once(&journal, "case", &mut |intent| {
            calls += 1;
            assert_eq!(intent.previous, before);
            assert_eq!(intent.target.record.state, State::Active);
            unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("payload remains gated"));
        assert_eq!(calls, 1);
        assert_eq!(
            journal.head_position().unwrap().unwrap().sequence,
            before.sequence + 1
        );
        assert!(journal.pending_transition().unwrap().is_none());

        let (_root, journal) = new_journal();
        let error = observe_external_active_once(&journal, "case", &mut |_| Ok(())).unwrap_err();
        assert!(error.to_string().contains("publication unresolved"));
        assert_eq!(
            journal.head_position().unwrap().unwrap().record.state,
            State::Preparing
        );
        let error =
            observe_external_active_once(&journal, "other", &mut |_| panic!("called")).unwrap_err();
        assert!(error.to_string().contains("unexpected preparing"));
    }

    #[test]
    fn external_active_callback_failure_is_not_retried_or_treated_as_denial() {
        use crate::transaction_record::{ProtectedJournal, Record};

        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "case".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let mut calls = 0;
        assert!(
            observe_external_active_once(&journal, "case", &mut |_| {
                calls += 1;
                unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
                Err(io::Error::other("lost external response"))
            })
            .is_err()
        );
        assert_eq!(calls, 1);
        assert_eq!(
            journal.head_position().unwrap().unwrap().record.state,
            State::Active
        );
        assert!(observe_external_active_once(&journal, "case", &mut |_| panic!("called")).is_err());
    }

    #[test]
    fn external_active_rejects_pending_stale_and_panicking_publications() {
        use crate::transaction_record::{ProtectedJournal, Record};

        for scenario in ["pending-before", "pending-after", "stale", "panic"] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "case".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let intent_path = root.path().join("transition-intent.json");
            if scenario == "pending-before" {
                let previous = journal.head_position().unwrap().unwrap();
                let intent = crate::transaction_record::TransitionIntent {
                    version: 1,
                    target: crate::transaction_record::JournalPosition {
                        sequence: previous.sequence + 1,
                        record: previous.record.transition(State::Active).unwrap(),
                    },
                    previous,
                    recovery: false,
                };
                std::fs::write(&intent_path, serde_json::to_vec(&intent).unwrap()).unwrap();
            }
            let mut calls = 0;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                observe_external_active_once(&journal, "case", &mut |intent| {
                    calls += 1;
                    if scenario == "panic" {
                        panic!("publisher lost during response");
                    }
                    unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
                    if scenario == "stale" {
                        unsafe { journal.append(State::Finalizing) }.map_err(io::Error::other)?;
                    }
                    if scenario == "pending-after" {
                        std::fs::write(&intent_path, serde_json::to_vec(intent)?)?;
                    }
                    Ok(())
                })
            }));
            if scenario == "panic" {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_err());
            }
            assert_eq!(calls, usize::from(scenario != "pending-before"));
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn guardian_exit_before_watchdog_spawn_denies_payload() {
        use std::os::fd::FromRawFd;
        use std::process::Stdio;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-pre-monitor-")
            .tempdir_in(parent)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let mut guardian = Command::new("/bin/busybox")
            .args(["sleep", "30"])
            .spawn()
            .unwrap();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, guardian.id(), 0) as i32 };
        assert!(raw >= 0);
        // SAFETY: this test owns and authenticates the direct guardian child.
        let guardian_identity = unsafe {
            crate::execution_authorization::Guardian::from_authenticated_pidfd(
                std::os::fd::OwnedFd::from_raw_fd(raw),
            )
        }
        .unwrap();
        let (writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
        let monitor =
            crate::execution_authorization::GuardianMonitor::start(guardian_identity, writer)
                .unwrap();
        guardian.kill().unwrap();
        guardian.wait().unwrap();
        // EOF must come from guardian death while the monitor remains retained.
        let mut probe = reader.try_clone().unwrap();
        probe
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(std::io::Read::read(&mut probe, &mut [0]).unwrap(), 0);
        drop(probe);
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut command = Command::new("/backwrap-offline-supervisor");
        command
            .args([
                "watchdog",
                group.path().to_str().unwrap(),
                "/backwrap-exec-helper",
                workspace.path().to_str().unwrap(),
                "/bin/busybox",
                "12000",
                "21212121212121212121212121212121",
                "sh",
                "-c",
                "touch /work/marker",
            ])
            .stdout(Stdio::null());
        // SAFETY: this disposable guest owns the cgroup and all descriptors.
        let (mut watchdog, mut result, mut event) = unsafe {
            WatchdogProcess::spawn_with_supplied_lifetime_channel(command, cgroup, reader)
        }
        .unwrap();
        let evidence = watchdog.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [33; 16],
            Duration::from_secs(12),
            || Ok(()),
        );
        assert!(evidence.exchange.is_err());
        assert!(!workspace.path().join("marker").exists());
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        monitor.stop().unwrap();
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn offline_watchdog_reports_nonzero_and_encoded_signal_exit_status() {
        use std::process::Stdio;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        for (index, script) in ["exit 37", "kill -TERM $$"].iter().enumerate() {
            let group = tempfile::Builder::new()
                .prefix("backwrap-offline-exit-")
                .tempdir_in(&parent)
                .unwrap();
            let workspace = tempfile::tempdir().unwrap();
            // SAFETY: this disposable guest protects the cgroup and all launch paths.
            let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
            let mut command = Command::new("/backwrap-offline-supervisor");
            command.args([
                "watchdog",
                group.path().to_str().unwrap(),
                "/backwrap-exec-helper",
                workspace.path().to_str().unwrap(),
                "/bin/busybox",
                "12000",
                "1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e",
                "sh",
                "-c",
                script,
            ]);
            command.stdout(Stdio::null());
            // SAFETY: this test owns the watchdog and private channels.
            let (mut watchdog, mut result, mut event, lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [30; 16],
                Duration::from_secs(12),
                || Ok(()),
            );
            assert!(evidence.exchange.is_ok());
            assert!(evidence.recovery.wait.as_ref().unwrap().success());
            assert!(evidence.recovery.cgroup_cleanup.is_ok());
            let outcome = evidence.watchdog_result.unwrap().unwrap();
            assert!(!outcome.success());
            if index == 0 {
                assert_eq!(outcome.payload_status.code(), Some(37));
            } else {
                assert_eq!(outcome.payload_status.code(), Some(128 + libc::SIGTERM));
            }
            drop(lifetime);
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn offline_watchdog_rejects_lost_exec_ack_and_recovers() {
        use std::process::Stdio;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-offline-lost-ack-")
            .tempdir_in(parent)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        // SAFETY: this disposable guest protects the cgroup and all launch paths.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut command = Command::new("/backwrap-offline-supervisor");
        command.args([
            "watchdog",
            group.path().to_str().unwrap(),
            "/backwrap-exec-helper",
            workspace.path().to_str().unwrap(),
            "/bin/busybox",
            "12000",
            "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f",
            "sleep",
            "30",
        ]);
        command.stdout(Stdio::null());
        // SAFETY: this test owns the watchdog and private channels.
        let (mut watchdog, mut result, mut event, lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut published = false;
        let evidence = watchdog.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [31; 16],
            Duration::from_secs(12),
            || {
                published = true;
                Err(io::Error::other("injected publication failure"))
            },
        );
        assert!(published);
        assert!(evidence.exchange.is_err());
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.termination_error.is_none());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.watchdog_result.is_none());
        drop(lifetime);
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn offline_watchdog_helper_setup_failure_never_executes() {
        use std::process::Stdio;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-offline-setup-failure-")
            .tempdir_in(parent)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        // SAFETY: this disposable guest protects the cgroup and all launch paths.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut command = Command::new("/backwrap-offline-supervisor");
        command.args([
            "watchdog",
            group.path().to_str().unwrap(),
            "/missing-exec-helper",
            workspace.path().to_str().unwrap(),
            "/bin/busybox",
            "12000",
            "20202020202020202020202020202020",
            "sh",
            "-c",
            "echo bad > /work/started",
        ]);
        command.stdout(Stdio::null());
        // SAFETY: this test owns the watchdog and private channels.
        let (mut watchdog, mut result, mut event, lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut published = false;
        let evidence = watchdog.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [32; 16],
            Duration::from_secs(12),
            || {
                published = true;
                Ok(())
            },
        );
        assert!(!published);
        assert!(evidence.exchange.is_err());
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(!workspace.path().join("started").exists());
        drop(lifetime);
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn offline_watchdog_seccomp_install_failure_never_executes() {
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-offline-seccomp-failure-")
            .tempdir_in(parent)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        // SAFETY: this disposable guest protects the cgroup and all launch paths.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
            [(libc::SYS_seccomp, vec![])].into_iter().collect(),
            seccompiler::SeccompAction::Allow,
            seccompiler::SeccompAction::Errno(libc::EPERM as u32),
            std::env::consts::ARCH.try_into().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let mut command = Command::new("/backwrap-offline-supervisor");
        command.args([
            "watchdog",
            group.path().to_str().unwrap(),
            "/backwrap-exec-helper",
            workspace.path().to_str().unwrap(),
            "/bin/busybox",
            "12000",
            "21212121212121212121212121212121",
            "sh",
            "-c",
            "echo bad > /work/started",
        ]);
        command.stdout(Stdio::null());
        // SAFETY: this test-owned filter only denies further seccomp installation;
        // it is inherited by the real helper and cannot weaken any policy.
        unsafe {
            command.pre_exec(move || seccompiler::apply_filter(&program).map_err(io::Error::other));
        }
        // SAFETY: this test owns the watchdog and private channels.
        let (mut watchdog, mut result, mut event, lifetime) =
            unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
        let mut published = false;
        let evidence = watchdog.exchange_exec_and_wait_result_evidence(
            &mut event,
            &mut result,
            [33; 16],
            Duration::from_secs(12),
            || {
                published = true;
                Ok(())
            },
        );
        assert!(!published);
        assert!(evidence.exchange.is_err());
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.termination_error.is_none());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        assert!(evidence.watchdog_result.is_none());
        assert!(!workspace.path().join("started").exists());
        drop(lifetime);
    }

    #[test]
    #[ignore = "requires disposable cgroup, bubblewrap and offline supervisor in the guest"]
    fn offline_watchdog_stops_payload_after_owner_death() {
        use std::io::{Read, Write};
        use std::process::Stdio;
        use std::time::Instant;
        const MODE: &str = "BACKWRAP_OFFLINE_DEATH_OWNER";
        const TEST: &str =
            "offline_launch::tests::offline_watchdog_stops_payload_after_owner_death";
        if std::env::var_os(MODE).is_some() {
            let group = PathBuf::from(std::env::var_os("BACKWRAP_TEST_CGROUP").unwrap());
            let workspace = PathBuf::from(std::env::var_os("BACKWRAP_TEST_WORKSPACE").unwrap());
            // SAFETY: this disposable guest protects the cgroup and launch paths.
            let cgroup = unsafe { Cgroup::open(&group) }.unwrap();
            let mut command = Command::new("/backwrap-offline-supervisor");
            command.args([
                "watchdog",
                group.to_str().unwrap(),
                "/backwrap-exec-helper",
                workspace.to_str().unwrap(),
                "/bin/busybox",
                "12000",
                "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d",
                "sh",
                "-c",
                "echo started > /work/started; exec /bin/busybox sleep 30",
            ]);
            // SAFETY: this child owns the watchdog and private channels.
            let (mut watchdog, mut result, mut event, lifetime) =
                unsafe { WatchdogProcess::spawn_with_lifetime_channel(command, cgroup) }.unwrap();
            let evidence = watchdog.exchange_exec_and_wait_result_evidence(
                &mut event,
                &mut result,
                [29; 16],
                Duration::from_secs(12),
                || {
                    std::io::stderr().write_all(b"A")?;
                    Ok(())
                },
            );
            drop(lifetime);
            panic!("owner unexpectedly completed: {:?}", evidence.exchange);
        }
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group = tempfile::Builder::new()
            .prefix("backwrap-offline-death-")
            .tempdir_in(parent)
            .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        // SAFETY: this observer independently owns the disposable cgroup recovery handle.
        let cgroup = unsafe { Cgroup::open(group.path()) }.unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored", "--nocapture"])
            .env(MODE, "1")
            .env("BACKWRAP_TEST_CGROUP", group.path())
            .env("BACKWRAP_TEST_WORKSPACE", workspace.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut acknowledgment = [0];
        owner
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut acknowledgment)
            .unwrap();
        if acknowledgment != *b"A" {
            let mut diagnostic = Vec::from(acknowledgment);
            owner
                .stderr
                .as_mut()
                .unwrap()
                .read_to_end(&mut diagnostic)
                .unwrap();
            let status = owner.wait().unwrap();
            panic!(
                "owner failed before acknowledgment ({status}): {}",
                String::from_utf8_lossy(&diagnostic)
            );
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !workspace.path().join("started").exists() {
            assert!(Instant::now() < deadline, "payload did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cgroup.populated().unwrap());
        owner.kill().unwrap();
        assert!(!owner.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while cgroup.populated().unwrap() {
            if Instant::now() >= deadline {
                let _ = cgroup.terminate_and_wait(Duration::from_secs(3));
                panic!("offline watchdog failed to clean up after owner death");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn restricted_workspace_payload_executes_without_host_workspace_changes()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::PreparingStorageOwner;
        use crate::transaction_record::{ProtectedJournal, Record};

        let parent = tempfile::Builder::new()
            .prefix("offline-payload-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"before")?;
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        // SAFETY: this disposable guest owns and protects the journal and cgroup.
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "offline-payload".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let group_path = PathBuf::from(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
        )
        .join("offline-payload");
        std::fs::create_dir(&group_path)?;
        let mut storage = unsafe { PreparingStorageOwner::new(journal, "offline-payload".into()) };
        unsafe { storage.prepare(&source, parent.path()) }?;
        // Open and associate the cgroup in the same mount namespace as the launcher.
        let group = unsafe { Cgroup::open(&group_path) }?;
        unsafe {
            storage
                .journal()
                .publish_cgroup_identity("offline-payload", &group)
        }?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted =
            unsafe { MountedWorkspace::mount(&mut storage, &namespace, parent.path(), &target) }?;
        let mut launch = unsafe {
            OfflinePayloadLaunch::spawn(
                &mut mounted,
                OfflineLaunchSpec {
                    supervisor: "/backwrap-offline-supervisor".into(),
                    cgroup_path: group_path.clone(),
                    helper: "/backwrap-exec-helper".into(),
                    executable: "/work/restricted-payload".into(),
                    arguments: vec!["--probe".into(), "/work/file".into()],
                    timeout: Duration::from_secs(12),
                    nonce: [4; 16],
                    socket_policy: SocketPolicy::SeccompOffline,
                },
                &group,
                "offline-payload",
            )
        }?;
        assert_eq!(
            launch.workspace.journal().head()?.unwrap().state,
            State::Active
        );
        launch.exchange(Duration::from_secs(15))?;
        let evidence = launch.evidence().ok_or("missing observations")?;
        assert!(matches!(&evidence.watchdog_result, Some(Ok(outcome)) if outcome.success()));
        assert!(launch.exchange(Duration::from_secs(1)).is_err());
        drop(launch);
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Active);
        assert_eq!(
            std::fs::read(mounted.path().join("file"))?,
            b"RESTRICTED_PAYLOAD_PASSED"
        );
        assert_eq!(std::fs::read(source.join("file"))?, b"before");
        unsafe { mounted.unmount() }?;
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn finalization_failures_preserve_workspace_authority() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::PreparingStorageOwner;
        use crate::transaction_record::{ProtectedJournal, Record};

        let parent = tempfile::Builder::new()
            .prefix("finalize-faults-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"before")?;
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        let namespace = PrivateMountNamespace::enter()?;
        for (index, fault) in [
            FinalizationFault::Precheck,
            FinalizationFault::ActiveFailed,
            FinalizationFault::Finalizing,
            FinalizationFault::Unmount,
            FinalizationFault::Retained,
            FinalizationFault::FinalizingSync,
            FinalizationFault::RetainedSync,
            FinalizationFault::FailedFinalizing,
            FinalizationFault::BusyUnmount,
        ]
        .into_iter()
        .enumerate()
        {
            let root = tempfile::tempdir()?;
            std::fs::create_dir(root.path().join("entries"))?;
            std::fs::create_dir(root.path().join("staging"))?;
            std::fs::write(root.path().join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "fault".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }?;
            let storage_path = parent.path().join(format!("storage-{index}"));
            std::fs::create_dir(&storage_path)?;
            let group_path = PathBuf::from(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
            )
            .join(format!("finalize-fault-{index}"));
            std::fs::create_dir(&group_path)?;
            let group = unsafe { Cgroup::open(&group_path) }?;
            unsafe { journal.publish_cgroup_identity("fault", &group) }?;
            let mut storage = unsafe { PreparingStorageOwner::new(journal, "fault".into()) };
            unsafe { storage.prepare(&source, &storage_path) }?;
            let target = storage_path.join("merged");
            std::fs::create_dir(&target)?;
            let mut mounted = unsafe {
                MountedWorkspace::mount(&mut storage, &namespace, &storage_path, &target)
            }?;
            let mut launch = unsafe {
                OfflinePayloadLaunch::spawn(
                    &mut mounted,
                    OfflineLaunchSpec {
                        supervisor: "/backwrap-offline-supervisor".into(),
                        cgroup_path: group_path.clone(),
                        helper: "/backwrap-exec-helper".into(),
                        executable: "/work/restricted-payload".into(),
                        arguments: vec![
                            "--probe".into(),
                            if matches!(
                                fault,
                                FinalizationFault::ActiveFailed
                                    | FinalizationFault::FailedFinalizing
                            ) {
                                "/work/missing/file".into()
                            } else {
                                "/work/file".into()
                            },
                        ],
                        timeout: Duration::from_secs(12),
                        nonce: [4; 16],
                        socket_policy: SocketPolicy::SeccompOffline,
                    },
                    &group,
                    "fault",
                )
            }?;
            launch.exchange(Duration::from_secs(15))?;
            let busy = if fault == FinalizationFault::BusyUnmount {
                Some(
                    Command::new("/bin/sleep")
                        .arg("30")
                        .current_dir(&target)
                        .spawn()?,
                )
            } else {
                None
            };
            launch.set_finalization_fault(fault);
            let failure = unsafe { launch.finalize_retained(&group) }.unwrap_err();
            if matches!(
                fault,
                FinalizationFault::FinalizingSync | FinalizationFault::RetainedSync
            ) {
                assert!(matches!(failure, PublishError::PublishedButNotDurable(_)));
            }
            assert!(unsafe { launch.finalize_retained(&group) }.is_err());
            let expected = match fault {
                FinalizationFault::Unmount
                | FinalizationFault::Retained
                | FinalizationFault::FinalizingSync
                | FinalizationFault::BusyUnmount => State::Finalizing,
                FinalizationFault::RetainedSync => State::Retained,
                FinalizationFault::FailedFinalizing => State::ActiveFailed,
                _ => State::Active,
            };
            assert_eq!(launch.workspace.journal().head()?.unwrap().state, expected);
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            assert!(!group.populated()?);
            if matches!(
                fault,
                FinalizationFault::Retained
                    | FinalizationFault::RetainedSync
                    | FinalizationFault::BusyUnmount
            ) {
                assert!(launch.workspace.verify_active_root().is_err());
            } else {
                launch.workspace.verify_active_root()?;
            }
            drop(launch);
            if let Some(mut child) = busy {
                child.kill()?;
                child.wait()?;
            }
            if !matches!(
                fault,
                FinalizationFault::Retained | FinalizationFault::RetainedSync
            ) {
                unsafe { mounted.unmount() }?;
            }
            assert_eq!(std::fs::read(source.join("file"))?, b"before");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn finalization_rejects_unavailable_or_unprotected_execution()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::PreparingStorageOwner;
        use crate::transaction_record::{ProtectedJournal, Record};

        let parent = tempfile::Builder::new()
            .prefix("finalize-invalid-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        let namespace = PrivateMountNamespace::enter()?;
        for scenario in ["unavailable", "mismatch", "populated"] {
            let root = tempfile::tempdir()?;
            std::fs::create_dir(root.path().join("entries"))?;
            std::fs::create_dir(root.path().join("staging"))?;
            std::fs::write(root.path().join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "invalid".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }?;
            let group_path = PathBuf::from(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
            )
            .join(format!("finalize-invalid-{scenario}"));
            let other_path = group_path.with_extension("other");
            std::fs::create_dir(&group_path)?;
            std::fs::create_dir(&other_path)?;
            let group = unsafe { Cgroup::open(&group_path) }?;
            let other = unsafe { Cgroup::open(&other_path) }?;
            unsafe { journal.publish_cgroup_identity("invalid", &group) }?;
            let storage_path = parent.path().join(scenario);
            std::fs::create_dir(&storage_path)?;
            let mut storage = unsafe { PreparingStorageOwner::new(journal, "invalid".into()) };
            unsafe { storage.prepare(&source, &storage_path) }?;
            let target = storage_path.join("merged");
            std::fs::create_dir(&target)?;
            let mut mounted = unsafe {
                MountedWorkspace::mount(&mut storage, &namespace, &storage_path, &target)
            }?;
            let mut launch = unsafe {
                OfflinePayloadLaunch::spawn(
                    &mut mounted,
                    OfflineLaunchSpec {
                        supervisor: "/backwrap-offline-supervisor".into(),
                        cgroup_path: group_path.clone(),
                        helper: "/backwrap-exec-helper".into(),
                        executable: "/work/restricted-payload".into(),
                        arguments: vec!["--probe".into()],
                        timeout: Duration::from_secs(12),
                        nonce: [4; 16],
                        socket_policy: SocketPolicy::SeccompOffline,
                    },
                    &group,
                    "invalid",
                )
            }?;
            if scenario != "unavailable" {
                launch.exchange(Duration::from_secs(15))?;
            }
            let mut child = if scenario == "populated" {
                let child = Command::new("/bin/sleep").arg("30").spawn()?;
                std::fs::write(group_path.join("cgroup.procs"), child.id().to_string())?;
                assert!(group.populated()?);
                Some(child)
            } else {
                None
            };
            assert!(
                unsafe {
                    launch.finalize_retained(if scenario == "mismatch" {
                        &other
                    } else {
                        &group
                    })
                }
                .is_err()
            );
            assert!(unsafe { launch.finalize_retained(&group) }.is_err());
            assert_eq!(
                launch.workspace.journal().head()?.unwrap().state,
                State::Active
            );
            launch.workspace.verify_active_root()?;
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            if let Some(ref mut child) = child {
                child.kill()?;
                child.wait()?;
            }
            if scenario == "unavailable" {
                let _ = launch.recover(Duration::from_secs(5));
            }
            drop(launch);
            unsafe { mounted.unmount() }?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and mount namespace in the guest"]
    fn inactive_or_uncertain_mount_never_authorizes_launch()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::execution_authorization::{AuthorizationReceiver, AuthorizationState, Guardian};
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::PreparingStorageOwner;
        use crate::transaction_record::{ProtectedJournal, Record};
        use std::os::fd::FromRawFd;

        let parent = tempfile::Builder::new()
            .prefix("offline-inactive-mount-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"baseline")?;
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "inactive-mount".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let group_path = PathBuf::from(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
        )
        .join("inactive-mount");
        std::fs::create_dir(&group_path)?;
        let mut storage = unsafe { PreparingStorageOwner::new(journal, "inactive-mount".into()) };
        unsafe { storage.prepare(&source, parent.path()) }?;
        let group = unsafe { Cgroup::open(&group_path) }?;
        unsafe {
            storage
                .journal()
                .publish_cgroup_identity("inactive-mount", &group)
        }?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted =
            unsafe { MountedWorkspace::mount(&mut storage, &namespace, parent.path(), &target) }?;
        mounted.verify_active_root()?;

        let make_spec = || OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_path.clone(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/bin/busybox".into(),
            arguments: vec!["sh".into(), "-c".into(), "touch /work/unexpected".into()],
            timeout: Duration::from_secs(2),
            nonce: [35; 16],
            socket_policy: SocketPolicy::SeccompOffline,
        };
        let mut guardian = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        let make_guardian = |child: &std::process::Child| -> io::Result<Guardian> {
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe { Guardian::from_authenticated_pidfd(std::os::fd::OwnedFd::from_raw_fd(raw)) }
        };
        let nested = target.join("nested");
        std::fs::create_dir(&nested)?;
        rustix::mount::mount(
            "tmpfs",
            &nested,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )?;
        assert!(unsafe { mounted.unmount() }.is_err());
        assert!(mounted.verify_active_root().is_err());

        // A failed unmount invalidates the retained root observation, then a
        // later successful unmount exposes the original host directory.
        for inactive in [false, true] {
            if inactive {
                rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
                unsafe { mounted.unmount() }?;
                std::fs::write(target.join("host-sentinel"), b"preserve")?;
                assert!(mounted.verify_active_root().is_err());
            }
            assert!(
                unsafe {
                    OfflinePayloadLaunch::spawn(&mut mounted, make_spec(), &group, "inactive-mount")
                }
                .is_err()
            );
            let (_sender, receiver) = std::os::unix::net::UnixStream::pair()?;
            let mut authorization = AuthorizationReceiver::new(receiver);
            assert!(
                unsafe {
                    OfflinePayloadLaunch::spawn_guarded(
                        &mut mounted,
                        make_spec(),
                        &group,
                        "inactive-mount",
                        make_guardian(&guardian)?,
                        &mut authorization,
                    )
                }
                .is_err()
            );
            assert_eq!(authorization.state(), AuthorizationState::Pending);
            assert_eq!(mounted.journal().head()?.unwrap().state, State::Preparing);
            assert!(!group.populated()?);
            assert!(!target.join("unexpected").exists());
            assert_eq!(std::fs::read(source.join("file"))?, b"baseline");
        }
        assert_eq!(std::fs::read(target.join("host-sentinel"))?, b"preserve");
        guardian.kill()?;
        guardian.wait()?;
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn guarded_mounted_launch_retains_workspace_after_guardian_death()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::PreparingStorageOwner;
        use crate::transaction_record::{ProtectedJournal, Record};
        use std::os::fd::FromRawFd;
        use std::time::Instant;

        let parent = tempfile::Builder::new()
            .prefix("guarded-mounted-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").ok_or("missing Btrfs parent")?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "guarded-mounted".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let group_path = PathBuf::from(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
        )
        .join("guarded-mounted");
        std::fs::create_dir(&group_path)?;
        let mut storage = unsafe { PreparingStorageOwner::new(journal, "guarded-mounted".into()) };
        unsafe { storage.prepare(&source, parent.path()) }?;
        let group = unsafe { Cgroup::open(&group_path) }?;
        unsafe {
            storage
                .journal()
                .publish_cgroup_identity("guarded-mounted", &group)
        }?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted =
            unsafe { MountedWorkspace::mount(&mut storage, &namespace, parent.path(), &target) }?;
        let make_guardian =
            |child: &std::process::Child| -> io::Result<crate::execution_authorization::Guardian> {
                let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe {
                    crate::execution_authorization::Guardian::from_authenticated_pidfd(
                        std::os::fd::OwnedFd::from_raw_fd(raw),
                    )
                }
            };
        let make_spec = || OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_path.clone(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/bin/busybox".into(),
            arguments: vec![
                "sh".into(),
                "-c".into(),
                "touch /work/started; sleep 30".into(),
            ],
            timeout: Duration::from_secs(12),
            nonce: [34; 16],
            socket_policy: SocketPolicy::SeccompOffline,
        };
        let mut dead = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        let identity = make_guardian(&dead)?;
        dead.kill()?;
        dead.wait()?;
        let (_sender, receiver) = std::os::unix::net::UnixStream::pair()?;
        let mut authorization =
            crate::execution_authorization::AuthorizationReceiver::new(receiver);
        assert!(
            unsafe {
                OfflinePayloadLaunch::spawn_guarded(
                    &mut mounted,
                    make_spec(),
                    &group,
                    "guarded-mounted",
                    identity,
                    &mut authorization,
                )
            }
            .is_err()
        );
        assert!(!mounted.path().join("started").exists());
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Preparing);
        let mut denied_guardian = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        let denied_identity = make_guardian(&denied_guardian)?;
        let (_sender, receiver) = std::os::unix::net::UnixStream::pair()?;
        let mut denied = crate::execution_authorization::AuthorizationReceiver::new(receiver);
        let mut denied_spec = make_spec();
        denied_spec.timeout = Duration::from_millis(100);
        assert!(
            unsafe {
                OfflinePayloadLaunch::spawn_guarded(
                    &mut mounted,
                    denied_spec,
                    &group,
                    "guarded-mounted",
                    denied_identity,
                    &mut denied,
                )
            }
            .is_err()
        );
        denied_guardian.kill()?;
        denied_guardian.wait()?;
        assert!(!mounted.path().join("started").exists());
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Preparing);
        let marker = target.join("started");
        let mut guardian = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        let identity = make_guardian(&guardian)?;
        let sender_guardian = make_guardian(&guardian)?;
        let (sender, receiver) = std::os::unix::net::UnixStream::pair()?;
        let mut authorization =
            crate::execution_authorization::AuthorizationReceiver::new(receiver);
        let authorizer = std::thread::spawn(move || {
            let mut sender = crate::execution_authorization::AuthorizationSender::new(sender);
            sender.authorize(&sender_guardian, [34; 16], Duration::from_secs(12))
        });
        let mut launch = unsafe {
            OfflinePayloadLaunch::spawn_guarded(
                &mut mounted,
                make_spec(),
                &group,
                "guarded-mounted",
                identity,
                &mut authorization,
            )
        }?;
        authorizer
            .join()
            .map_err(|_| "authorization thread panicked")??;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() {
            if Instant::now() >= deadline {
                let _ = guardian.kill();
                let _ = guardian.wait();
                let _ = launch.recover(Duration::from_secs(3));
                return Err("payload did not start".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            launch.workspace.journal().head()?.unwrap().state,
            State::Active
        );
        guardian.kill()?;
        guardian.wait()?;
        assert!(launch.exchange(Duration::from_secs(15)).is_err());
        let evidence = launch.evidence().ok_or("missing recovery evidence")?;
        assert!(evidence.recovery.wait.is_ok());
        assert!(evidence.recovery.cgroup_cleanup.is_ok());
        drop(launch);
        assert!(mounted.path().join("started").exists());
        assert!(!source.join("started").exists());
        // Independent transaction recovery is not proven by this fixture.
        unsafe { mounted.unmount() }?;
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and offline supervisor in the guest"]
    fn guarded_descriptor_workspace_executes_and_retains_changes()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::execution_authorization::{
            AuthorizationReceiver, AuthorizationSender, Guardian,
        };
        use crate::overlay_mount::PrivateMountNamespace;
        use crate::storage::DescriptorStorageOwner;
        use crate::storage_workspace::MountedDescriptorWorkspace;
        use crate::transaction_record::{ProtectedJournal, Record};
        use std::os::fd::FromRawFd;

        let parent = tempfile::Builder::new()
            .prefix("guarded-descriptor-")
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
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )?;
        assert!(source.join("restricted-payload").is_file());
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        let namespace = PrivateMountNamespace::enter()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "guarded-descriptor".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }?;
        let group_path = PathBuf::from(
            std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").ok_or("missing cgroup parent")?,
        )
        .join("guarded-descriptor");
        std::fs::create_dir(&group_path)?;
        let parent_fd = std::fs::File::open(parent.path())?;
        let source_fd = std::fs::File::open(&source)?;
        let mut storage =
            unsafe { DescriptorStorageOwner::new(journal, "guarded-descriptor".into()) };
        unsafe { storage.prepare(&parent_fd, "overlay") }?;
        unsafe { storage.prepare_baseline(&source_fd, "baseline") }?;
        let group = unsafe { Cgroup::open(&group_path) }?;
        unsafe {
            storage
                .journal()
                .publish_cgroup_identity("guarded-descriptor", &group)
        }?;
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted =
            unsafe { MountedDescriptorWorkspace::mount(&mut storage, &namespace, &target) }?;
        let mut guardian = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        let make_guardian = |child: &std::process::Child| -> io::Result<Guardian> {
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe { Guardian::from_authenticated_pidfd(std::os::fd::OwnedFd::from_raw_fd(raw)) }
        };
        let identity = make_guardian(&guardian)?;
        let sender_guardian = make_guardian(&guardian)?;
        let (sender, receiver) = std::os::unix::net::UnixStream::pair()?;
        let mut authorization = AuthorizationReceiver::new(receiver);
        let authorizer = std::thread::spawn(move || {
            AuthorizationSender::new(sender).authorize(
                &sender_guardian,
                [43; 16],
                Duration::from_secs(12),
            )
        });
        let mut launch = unsafe {
            OfflinePayloadLaunch::spawn_guarded_descriptor(
                &mut mounted,
                OfflineLaunchSpec {
                    supervisor: "/backwrap-offline-supervisor".into(),
                    cgroup_path: group_path.clone(),
                    helper: "/backwrap-exec-helper".into(),
                    executable: "/work/restricted-payload".into(),
                    arguments: vec!["--probe".into(), "/work/file".into()],
                    timeout: Duration::from_secs(12),
                    nonce: [43; 16],
                    socket_policy: SocketPolicy::SeccompOffline,
                },
                &group,
                "guarded-descriptor",
                identity,
                &mut authorization,
            )
        }?;
        authorizer
            .join()
            .map_err(|_| "authorization thread panicked")??;
        launch.exchange(Duration::from_secs(15))?;
        assert!(launch.outcome()?.success());
        drop(launch);
        assert_eq!(mounted.journal().head()?.unwrap().state, State::Active);
        assert_eq!(
            std::fs::read(mounted.path().join("file"))?,
            b"RESTRICTED_PAYLOAD_PASSED"
        );
        assert_eq!(std::fs::read(source.join("file"))?, b"before");
        guardian.kill()?;
        guardian.wait()?;
        unsafe { mounted.unmount() }?;
        Ok(())
    }
}
