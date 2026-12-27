// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Narrow manager-owned preparation; this is not execution or crash recovery.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use crate::intent_exchange::IntentResponder;
use crate::overlay_mount::PrivateMountNamespace;
use crate::process_lifecycle::Cgroup;
use crate::storage::DescriptorStorageOwner;
use crate::storage_workspace::MountedDescriptorWorkspace;
use crate::transaction_record::{
    Backend, JournalPosition, OneShotTransitionAuthorizer, ProtectedJournal, PublishError, Record,
    ResultPublicationIntent, State, TransitionIntent,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Uninitialized,
    Initialized,
    LayerReady,
    Ready,
    Uncertain,
}

/// Owns the sole journal handle used by this manager without transferring it.
/// External writers and duplicated lock descriptions remain caller obligations.
#[must_use = "retain the manager and resolve any partial publication independently"]
pub struct StorageManager {
    owner: DescriptorStorageOwner,
    transaction: String,
    phase: Phase,
}

/// A rejected manager construction retains the protected journal.
#[must_use = "retain journal authority after construction failure"]
pub struct ManagerConstructionError {
    pub error: io::Error,
    pub journal: ProtectedJournal,
}

/// A terminal finalization failure with its last attempted stage.
#[derive(Debug)]
pub struct ManagerFinalizationError {
    pub stage: ManagerFinalizationStage,
    pub source: Box<dyn std::error::Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagerFinalizationStage {
    Precheck,
    ActiveFailed,
    Finalizing,
    Unmount,
    Retained,
}

impl std::fmt::Display for ManagerFinalizationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "manager finalization failed at {:?}; retain authority and reconcile: {}",
            self.stage, self.source
        )
    }
}

impl std::error::Error for ManagerFinalizationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

fn finalization_error(
    stage: ManagerFinalizationStage,
    source: impl std::error::Error + Send + Sync + 'static,
) -> ManagerFinalizationError {
    ManagerFinalizationError {
        stage,
        source: Box::new(source),
    }
}

impl StorageManager {
    /// Retain an existing journal as the sole manager writer.
    ///
    /// # Safety
    /// Authenticate and protect the journal and its paths. Exclude all other
    /// writers while this manager may mutate; a shared lock description does
    /// not serialize its holders. Preserve independent custody and fence all
    /// writers before any subsequent reconciliation or publication.
    pub unsafe fn from_protected_journal(
        journal: ProtectedJournal,
        transaction: String,
    ) -> Result<Self, ManagerConstructionError> {
        let record = Record {
            version: 1,
            transaction_id: transaction.clone(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        if let Err(error) = record
            .validate()
            .and_then(|()| journal.require_pristine_layout())
        {
            return Err(ManagerConstructionError { error, journal });
        }
        let owner = unsafe { DescriptorStorageOwner::new(journal, transaction.clone()) };
        Ok(Self {
            owner,
            transaction,
            phase: Phase::Uninitialized,
        })
    }

    /// Adopt an independently initialized preparing journal without publishing.
    ///
    /// # Safety
    /// The caller must meet `from_protected_journal` obligations, establish
    /// durable initialization and cgroup association, and independently resolve
    /// every previous ambiguous publication before transferring this journal.
    /// The guardian must retain independent custody and fence all writers on
    /// failure. The observed head alone is not proof of those requirements.
    /// Root and staging artifacts are not reconciled by this constructor.
    pub unsafe fn from_initialized_journal(
        journal: ProtectedJournal,
        transaction: String,
    ) -> Result<Self, ManagerConstructionError> {
        let expected = JournalPosition {
            sequence: 0,
            record: Record {
                version: 1,
                transaction_id: transaction.clone(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            },
        };
        let validation = expected.record.validate().and_then(|()| {
            if journal.head_position()?.as_ref() != Some(&expected)
                || journal.pending_transition()?.is_some()
            {
                return Err(io::Error::other(
                    "journal is not the expected initial position",
                ));
            }
            Ok(())
        });
        if let Err(error) = validation {
            return Err(ManagerConstructionError { error, journal });
        }
        let owner = unsafe { DescriptorStorageOwner::new(journal, transaction.clone()) };
        Ok(Self {
            owner,
            transaction,
            phase: Phase::Initialized,
        })
    }

    /// Open an existing private journal for one new transaction.
    ///
    /// Opening does not inspect recovery evidence or authorize publication.
    /// `initialize` checks for existing evidence and becomes terminal on error;
    /// retain this manager and independently reconcile before continuing.
    ///
    /// # Safety
    /// The caller must protect the journal paths, exclude all other writers and
    /// lock-description holders, and retain independent recovery across death.
    /// This does not authenticate the process or establish crash recovery.
    pub unsafe fn open(root: &Path, transaction: String) -> io::Result<Self> {
        let record = Record {
            version: 1,
            transaction_id: transaction.clone(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        record.validate()?;
        let journal = unsafe { ProtectedJournal::open(root) }?;
        let owner = unsafe { DescriptorStorageOwner::new(journal, transaction.clone()) };
        Ok(Self {
            owner,
            transaction,
            phase: Phase::Uninitialized,
        })
    }

    /// Publish the initial inventory once; any failure requires reconciliation.
    pub fn initialize(&mut self) -> io::Result<()> {
        self.initialize_with(&mut |_| Ok(()))
    }

    fn initialize_with(
        &mut self,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        self.require(Phase::Uninitialized)?;
        self.phase = Phase::Uncertain;
        self.owner.journal().require_pristine_layout()?;
        let record = Record {
            version: 1,
            transaction_id: self.transaction.clone(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { self.owner.journal().initialize_with(&record, inject) }
            .map_err(io::Error::other)?;
        self.phase = Phase::Initialized;
        Ok(())
    }

    /// Create the transaction layer and its journal identity once.
    ///
    /// # Safety
    /// Protect and authenticate the parent and all aliases through operation;
    /// preserve partial state and resolve ambiguous publication independently.
    pub unsafe fn prepare_layer(&mut self, parent: &impl AsFd, name: &str) -> io::Result<()> {
        self.require(Phase::Initialized)?;
        self.phase = Phase::Uncertain;
        unsafe { self.owner.prepare(parent, name) }.map_err(io::Error::other)?;
        self.phase = Phase::LayerReady;
        Ok(())
    }

    /// Exercise the actual preparation path with deterministic fixture faults.
    #[cfg(test)]
    pub(crate) unsafe fn prepare_layer_fixture(
        &mut self,
        parent: &impl AsFd,
        name: &str,
        publish: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        self.require(Phase::Initialized)?;
        self.phase = Phase::Uncertain;
        unsafe { self.owner.prepare_fixture(parent, name, publish) }.map_err(io::Error::other)?;
        self.phase = Phase::LayerReady;
        Ok(())
    }

    /// Create the baseline and publish its identity once.
    ///
    /// # Safety
    /// Authenticate and quiesce the source, protect mounts and paths, and
    /// preserve every partial or ambiguous result for independent recovery.
    pub unsafe fn prepare_baseline(&mut self, source: &impl AsFd, name: &str) -> io::Result<()> {
        self.require(Phase::LayerReady)?;
        self.phase = Phase::Uncertain;
        unsafe { self.owner.prepare_baseline(source, name) }.map_err(io::Error::other)?;
        self.phase = Phase::Ready;
        Ok(())
    }

    /// Observe the journal without exposing its lock or mutation interface.
    pub fn head_position(&self) -> io::Result<Option<JournalPosition>> {
        self.owner.journal().head_position()
    }

    /// This means only preparation succeeded; it is not launch authorization.
    pub fn is_prepared(&self) -> bool {
        self.phase == Phase::Ready
    }

    /// Mount the prepared workspace while retaining the manager and journal.
    ///
    /// # Safety
    /// The caller must protect the namespace, target and all storage paths,
    /// resolve ambiguous mount outcomes and independently stop all users before
    /// unmount. This mount does not establish process or recovery authority.
    /// Attempting this operation is terminal even after a successful unmount;
    /// independent reconciliation is required before any later operation.
    pub unsafe fn mount<'a>(
        &'a mut self,
        namespace: &'a PrivateMountNamespace,
        target: &Path,
    ) -> io::Result<ManagedWorkspace<'a>> {
        self.require(Phase::Ready)?;
        self.phase = Phase::Uncertain;
        let mounted =
            unsafe { MountedDescriptorWorkspace::mount(&mut self.owner, namespace, target) }?;
        Ok(ManagedWorkspace {
            mounted,
            active_attempted: false,
            active_responded: false,
            finalization_attempted: false,
            result_publication: ResultPublicationState::NotStarted,
        })
    }

    fn require(&self, phase: Phase) -> io::Result<()> {
        if self.phase != phase {
            return Err(io::Error::other(
                "manager phase invalid or unresolved; retain authority",
            ));
        }
        Ok(())
    }
}

/// A manager-retained mount with no journal lock transfer API.
#[must_use = "retain the workspace until all users stop and unmount succeeds"]
pub struct ManagedWorkspace<'a> {
    mounted: MountedDescriptorWorkspace<'a>,
    active_attempted: bool,
    active_responded: bool,
    finalization_attempted: bool,
    result_publication: ResultPublicationState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultPublicationState {
    NotStarted,
    Unresolved,
    Completed,
}

/// A manager-owned, one-shot publication attempt. Dropping this session does
/// not resolve it or authorize finalization. The latch is in memory only and
/// does not survive manager death; it is not durable restart protection.
#[must_use = "retain the session and independent recovery authority"]
pub struct ManagerResultPublication<'workspace, 'manager> {
    _workspace: &'workspace mut ManagedWorkspace<'manager>,
    position: JournalPosition,
    intent_attempted: bool,
    intent_persisted: bool,
    completion_attempted: bool,
}

impl ManagerResultPublication<'_, '_> {
    /// Return the exact observed starting position; it is not authorization.
    pub fn position(&self) -> &JournalPosition {
        &self.position
    }

    pub(crate) fn workspace(&self) -> &ManagedWorkspace<'_> {
        self._workspace
    }

    /// Persist one intent using the retained manager journal. Any failure
    /// consumes the attempt and leaves the workspace unresolved. This does
    /// not publish an image or establish a durable completion receipt.
    ///
    /// # Safety
    /// Authenticate and protect all participants, mount, journal, directory
    /// names and writable aliases; independently establish image identity and
    /// quiescence, exclude every competing writer, and retain independent
    /// fencing and recovery across every failure.
    pub unsafe fn persist_intent_once(
        &mut self,
        cgroup: &Cgroup,
        intent: &ResultPublicationIntent,
    ) -> Result<(), PublishError> {
        if self.intent_attempted || self.completion_attempted {
            return Err(io::Error::other("intent already attempted; retain authority").into());
        }
        self.intent_attempted = true;
        self.recheck(cgroup)?;
        if intent.position != self.position {
            return Err(io::Error::other("intent does not match manager position").into());
        }
        // SAFETY: the caller accepts and must enforce the writer obligations.
        unsafe {
            self._workspace
                .mounted
                .journal()
                .persist_result_publication_intent(intent)
        }?;
        self.intent_persisted = true;
        Ok(())
    }

    /// Complete one published result and retain its durable receipt. Every
    /// error leaves the session unresolved and requires independent recovery.
    /// A receipt is not authorization for cleanup or proof against power loss.
    ///
    /// # Safety
    /// Protect and authenticate the journal, image, destination and all
    /// aliases; exclude competing writers and new cgroup members, establish
    /// quiescence and independently verify image contents. Retain fencing and
    /// recovery authority across all failures.
    pub unsafe fn complete_once(
        &mut self,
        cgroup: &Cgroup,
        expected: &ResultPublicationIntent,
        destination: &std::fs::File,
        image: &std::fs::File,
    ) -> Result<(), PublishError> {
        unsafe { self.complete_once_with(cgroup, expected, destination, image, &mut |_| Ok(())) }
    }

    pub(crate) unsafe fn complete_once_with(
        &mut self,
        cgroup: &Cgroup,
        expected: &ResultPublicationIntent,
        destination: &std::fs::File,
        image: &std::fs::File,
        inject: &mut impl FnMut(crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.completion_attempted {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "result completion already attempted; retain authority",
            )));
        }
        self.completion_attempted = true;
        self.recheck(cgroup)
            .map_err(PublishError::PublishedButNotDurable)?;
        let journal = self._workspace.mounted.journal();
        if !self.intent_persisted
            || expected.position != self.position
            || journal
                .result_publication_intent()
                .map_err(PublishError::PublishedButNotDurable)?
                .as_ref()
                != Some(expected)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "exact pending result intent required; retain authority",
            )));
        }
        // SAFETY: the caller accepts and enforces the completion obligations.
        unsafe { journal.complete_result_publication_with(expected, destination, image, inject) }
            .map_err(|error| PublishError::PublishedButNotDurable(io::Error::other(error)))?;
        self.recheck(cgroup)
            .map_err(PublishError::PublishedButNotDurable)?;
        self._workspace.result_publication = ResultPublicationState::Completed;
        Ok(())
    }

    /// Recheck the retained mount, cgroup and journal before a publication
    /// step. This observation does not authenticate peers or exclude writers.
    pub fn recheck(&self, cgroup: &Cgroup) -> io::Result<()> {
        self._workspace.verify_active_root()?;
        let journal = self._workspace.mounted.journal();
        journal.verify_cgroup_identity(cgroup)?;
        if cgroup.populated()?
            || journal.pending_transition()?.is_some()
            || journal.head_position()?.as_ref() != Some(&self.position)
        {
            return Err(io::Error::other(
                "publication prerequisites changed; retain authority",
            ));
        }
        Ok(())
    }
}

impl<'manager> ManagedWorkspace<'manager> {
    /// Start a manager-owned publication attempt. An error consumes the
    /// attempt because prior I/O and external side effects may be ambiguous.
    /// This initial boundary does not publish an image or establish a receipt.
    /// An absent durable intent is not proof of completion or authorization.
    ///
    /// # Safety
    /// Authenticate and protect all participants, mount, journal, and paths;
    /// independently establish quiescence, exclude all other journal writers,
    /// and retain independent fencing and recovery across every failure.
    pub unsafe fn begin_result_publication(
        &mut self,
        cgroup: &Cgroup,
    ) -> io::Result<ManagerResultPublication<'_, 'manager>> {
        if self.result_publication != ResultPublicationState::NotStarted {
            return Err(io::Error::other(
                "result publication already attempted; retain authority",
            ));
        }
        self.result_publication = ResultPublicationState::Unresolved;
        if !self.active_responded || self.finalization_attempted {
            return Err(io::Error::other(
                "active manager is not ready for result publication",
            ));
        }
        let position = self.active_position(cgroup)?;
        if self
            .mounted
            .journal()
            .result_publication_intent()?
            .is_some()
        {
            return Err(io::Error::other(
                "unresolved result publication intent requires recovery",
            ));
        }
        if cgroup.populated()? {
            return Err(io::Error::other(
                "result publication requires an empty cgroup",
            ));
        }
        Ok(ManagerResultPublication {
            _workspace: self,
            position,
            intent_attempted: false,
            intent_persisted: false,
            completion_attempted: false,
        })
    }

    /// Observe the exact active journal position without exposing its writer.
    /// This point-in-time check grants no execution or recovery authority.
    pub fn active_position(&self, cgroup: &Cgroup) -> io::Result<JournalPosition> {
        if !self.active_responded {
            return Err(io::Error::other("active response unresolved"));
        }
        self.verify_active_root()?;
        let journal = self.mounted.journal();
        journal.verify_cgroup_identity(cgroup)?;
        if journal.pending_transition()?.is_some() {
            return Err(io::Error::other("pending transition requires recovery"));
        }
        journal
            .head_position()?
            .filter(|head| head.sequence == 1 && head.record.state == State::Active)
            .ok_or_else(|| io::Error::other("active journal position unavailable"))
    }

    /// Borrow the active root for a caller-protected transfer. A duplicate may
    /// outlive the borrow and does not prove custody or authorize execution.
    pub fn mounted_root(&self) -> io::Result<std::os::fd::BorrowedFd<'_>> {
        self.mounted.mounted_root()
    }

    /// Observe the retained overlay root, without authorizing execution.
    pub fn verify_active_root(&self) -> io::Result<()> {
        self.mounted.verify_active_root()
    }

    /// Attempt the owner request once while retaining the mount and journal.
    /// An error or panic consumes the attempt and requires independent recovery.
    /// A response is not authority to execute, clean up, or release custody.
    ///
    /// # Safety
    /// Authenticate and protect the peer, cgroup, journal, mount and paths;
    /// establish operation completion and authorization independently, exclude
    /// all other journal writers, and retain independent fencing and recovery
    /// across all failures, including manager or responder death. Observations
    /// of the mount and cgroup do not establish these obligations.
    pub unsafe fn respond_active_once(
        &mut self,
        responder: &mut IntentResponder,
        cgroup: &Cgroup,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.active_attempted {
            return Err(io::Error::other("active publication already attempted"));
        }
        self.active_attempted = true;
        self.verify_active_root()?;
        let journal = self.mounted.journal();
        journal.verify_cgroup_identity(cgroup)?;
        if journal.pending_transition()?.is_some() {
            return Err(io::Error::other("pending transition requires recovery"));
        }
        let previous = journal
            .head_position()?
            .ok_or_else(|| io::Error::other("missing preparing journal"))?;
        if previous.sequence != 0 || previous.record.state != State::Preparing {
            return Err(io::Error::other("unexpected preparing journal position"));
        }
        let expected = TransitionIntent {
            version: 1,
            target: JournalPosition {
                sequence: previous.sequence + 1,
                record: previous.record.transition(State::Active)?,
            },
            previous,
            recovery: false,
        };
        responder.respond(&expected, timeout, &mut |proposal| {
            self.mounted.verify_active_root()?;
            let journal = self.mounted.journal();
            journal.verify_cgroup_identity(cgroup)?;
            let mut authorizer = OneShotTransitionAuthorizer::new(|actual: &TransitionIntent| {
                if actual != proposal {
                    return Err(io::Error::other("journal transition differs from proposal"));
                }
                Ok(())
            });
            // SAFETY: this method retains the caller publication obligations.
            unsafe { journal.append_authorized_once(State::Active, &mut authorizer) }
                .map_err(io::Error::other)?;
            if journal.head_position()?.as_ref() != Some(&expected.target)
                || journal.pending_transition()?.is_some()
            {
                return Err(io::Error::other("active publication remains uncertain"));
            }
            Ok(())
        })?;
        self.active_responded = true;
        Ok(())
    }

    /// Retain the completed workspace through the manager-owned journal.
    /// Any failed or interrupted attempt requires independent reconciliation.
    /// This does not establish outcome, quiescence, or recovery authority.
    /// An absent durable intent is not proof of publication or authorization.
    ///
    /// # Safety
    /// Independently establish the outcome, authenticate all participants and
    /// paths, exclude all other journal writers and mount users, prevent new
    /// cgroup members, and retain independent fencing and recovery.
    pub unsafe fn finalize_retained_once(
        &mut self,
        cgroup: &Cgroup,
        succeeded: bool,
    ) -> Result<(), ManagerFinalizationError> {
        // SAFETY: this wrapper retains the caller's full obligations.
        unsafe { self.finalize_retained_with(cgroup, succeeded, &mut |_, _| Ok(())) }
    }

    unsafe fn finalize_retained_with(
        &mut self,
        cgroup: &Cgroup,
        succeeded: bool,
        inject: &mut impl FnMut(State, crate::transaction_record::Stage) -> io::Result<()>,
    ) -> Result<(), ManagerFinalizationError> {
        if self.finalization_attempted {
            return Err(finalization_error(
                ManagerFinalizationStage::Precheck,
                io::Error::other("manager finalization already attempted"),
            ));
        }
        self.finalization_attempted = true;
        if self
            .mounted
            .journal()
            .result_publication_intent()
            .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?
            .is_some()
        {
            return Err(finalization_error(
                ManagerFinalizationStage::Precheck,
                io::Error::other("durable result publication intent requires recovery"),
            ));
        }
        if self.result_publication == ResultPublicationState::Unresolved {
            return Err(finalization_error(
                ManagerFinalizationStage::Precheck,
                io::Error::other("result publication remains unresolved; retain authority"),
            ));
        }
        if !self.active_responded {
            return Err(finalization_error(
                ManagerFinalizationStage::Precheck,
                io::Error::other("active publication response is unresolved"),
            ));
        }
        let journal = self.mounted.journal();
        journal
            .verify_cgroup_identity(cgroup)
            .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?;
        if journal
            .pending_transition()
            .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?
            .is_some()
            || journal
                .head_position()
                .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?
                .is_none_or(|head| head.sequence != 1 || head.record.state != State::Active)
            || cgroup
                .populated()
                .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?
        {
            return Err(finalization_error(
                ManagerFinalizationStage::Precheck,
                io::Error::other("manager finalization preconditions unresolved"),
            ));
        }
        self.verify_active_root()
            .map_err(|error| finalization_error(ManagerFinalizationStage::Precheck, error))?;
        if !succeeded {
            // SAFETY: the caller accepts the same exclusive-writer obligations.
            unsafe {
                self.mounted
                    .append_mounted_intent_with(State::ActiveFailed, &mut |stage| {
                        inject(State::ActiveFailed, stage)
                    })
            }
            .map_err(|error| finalization_error(ManagerFinalizationStage::ActiveFailed, error))?;
        }
        let finalizing = if succeeded {
            State::Finalizing
        } else {
            State::FailedFinalizing
        };
        // SAFETY: the caller independently excludes writers and mount users.
        unsafe {
            self.mounted
                .append_mounted_intent_with(finalizing, &mut |stage| inject(finalizing, stage))
        }
        .map_err(|error| finalization_error(ManagerFinalizationStage::Finalizing, error))?;
        // SAFETY: the caller independently established mount quiescence.
        unsafe { self.mounted.unmount() }
            .map_err(|error| finalization_error(ManagerFinalizationStage::Unmount, error))?;
        let retained = if succeeded {
            State::Retained
        } else {
            State::FailedRetained
        };
        // SAFETY: the caller protects the unmounted layer and journal.
        unsafe {
            self.mounted
                .unmounted_journal_mut()
                .map_err(|error| finalization_error(ManagerFinalizationStage::Retained, error))?
                .append_with(retained, &mut |stage| inject(retained, stage))
        }
        .map_err(|error| finalization_error(ManagerFinalizationStage::Retained, error))?;
        Ok(())
    }

    /// Unmount after independently establishing all users have stopped.
    /// An absent durable intent is not proof of publication or authorization.
    ///
    /// # Safety
    /// The caller must protect the mount and namespace and stop all users.
    pub unsafe fn unmount(&mut self) -> io::Result<()> {
        if self
            .mounted
            .journal()
            .result_publication_intent()?
            .is_some()
        {
            return Err(io::Error::other(
                "durable result publication intent requires recovery",
            ));
        }
        if self.result_publication == ResultPublicationState::Unresolved {
            return Err(io::Error::other(
                "result publication remains unresolved; retain authority",
            ));
        }
        unsafe { self.mounted.unmount() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> io::Result<tempfile::TempDir> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("entries"))?;
        std::fs::create_dir(root.path().join("staging"))?;
        std::fs::write(root.path().join("lock"), b"")?;
        Ok(root)
    }

    #[test]
    fn initialization_faults_retain_lock_and_require_reconciliation() -> io::Result<()> {
        use crate::transaction_record::Stage;
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::initialization_faults_retain_lock_and_require_reconciliation",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT");
        for fault in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let root = if let Some(parent) = &parent {
                let root = tempfile::tempdir_in(parent)?;
                std::fs::create_dir(root.path().join("entries"))?;
                std::fs::create_dir(root.path().join("staging"))?;
                std::fs::write(root.path().join("lock"), b"")?;
                root
            } else {
                root()?
            };
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            let mut manager =
                unsafe { StorageManager::from_protected_journal(journal, "managed".into()) }
                    .map_err(|failure| failure.error)?;
            let mut reached = false;
            let result = manager.initialize_with(&mut |stage| {
                if stage == fault {
                    reached = true;
                    return Err(io::Error::other("injected initialization failure"));
                }
                Ok(())
            });
            assert!(reached && result.is_err(), "fault {fault:?} not observed");
            let published = matches!(fault, Stage::DirectorySync | Stage::StagingSync);
            assert_eq!(manager.head_position()?.is_some(), published);
            assert!(manager.initialize().is_err());
            assert!(
                matches!(unsafe { ProtectedJournal::open(root.path()) }, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
            drop(manager);
            let restarted = unsafe { ProtectedJournal::open(root.path()) }?;
            assert_eq!(restarted.head_position()?.is_some(), published);
        }
        if parent.is_some() {
            println!("\nBTRFS_MANAGER_INITIALIZATION_FAULTS=passed");
        }
        run.finish()
    }

    #[test]
    fn adopted_manager_writes_while_outer_retains_lock() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::adopted_manager_writes_while_outer_retains_lock",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let root = root()?;
        let outer = unsafe { ProtectedJournal::open(root.path()) }?;
        let duplicate = outer.duplicate_lock_for_guardian()?;
        let adopted = unsafe { ProtectedJournal::adopt_lock(root.path(), duplicate) }
            .map_err(|error| error.error)?;
        let mut manager =
            unsafe { StorageManager::from_protected_journal(adopted, "managed".into()) }
                .map_err(|failure| failure.error)?;
        manager.initialize()?;
        assert_eq!(outer.head()?.unwrap().state, State::Preparing);
        drop(manager);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(outer);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_ok());
        run.finish()
    }

    #[test]
    fn rejected_manager_construction_returns_locked_journal() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::rejected_manager_construction_returns_locked_journal",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let root = root()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        let failure = match unsafe { StorageManager::from_protected_journal(journal, "".into()) } {
            Ok(_) => panic!("invalid transaction accepted"),
            Err(failure) => failure,
        };
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(failure.journal);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_ok());
        run.finish()
    }

    #[test]
    fn initialized_manager_adopts_exact_initial_position_without_republication() -> io::Result<()> {
        let root = root()?;
        let journal = unsafe { ProtectedJournal::open(root.path()) }?;
        let initial = Record {
            version: 1,
            transaction_id: "managed".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        let mut manager =
            unsafe { StorageManager::from_initialized_journal(journal, "managed".into()) }
                .map_err(|failure| failure.error)?;
        assert_eq!(manager.head_position()?.unwrap().record, initial);
        assert!(manager.initialize().is_err());
        assert_eq!(manager.head_position()?.unwrap().sequence, 0);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(manager);
        Ok(())
    }

    #[test]
    fn uninitialized_adoption_rejects_recovery_evidence_and_retains_lock() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::uninitialized_adoption_rejects_recovery_evidence_and_retains_lock",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for scenario in [
            "head",
            "bad-entry",
            "intent",
            "valid-intent",
            "stage",
            "root",
            "root-dir",
        ] {
            let parent = tempfile::tempdir()?;
            let created = unsafe { crate::recovery_journal::create(parent.path(), "journal") }?;
            let root = created.path();
            let journal = unsafe { ProtectedJournal::open(root) }?;
            let initial = Record {
                version: 1,
                transaction_id: "managed".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            let evidence = match scenario {
                "head" => {
                    unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
                    root.join("entries/00000000000000000000.json")
                }
                "bad-entry" => root.join("entries/unexpected"),
                "intent" | "valid-intent" => root.join("transition-intent.json"),
                "stage" => root.join("staging/partial"),
                "root" => root.join("result-publication-intent.json"),
                "root-dir" => root.join("unknown-dir"),
                _ => unreachable!(),
            };
            if scenario == "valid-intent" {
                let intent = TransitionIntent {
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
                std::fs::write(&evidence, serde_json::to_vec(&intent)?)?;
            } else if scenario == "root-dir" {
                std::fs::create_dir(&evidence)?;
            } else if scenario != "head" {
                std::fs::write(&evidence, b"evidence")?;
            }
            let before = if evidence.is_file() {
                Some(std::fs::read(&evidence)?)
            } else {
                None
            };
            let failure = match unsafe {
                StorageManager::from_protected_journal(journal, "managed".into())
            } {
                Ok(_) => panic!("accepted {scenario}"),
                Err(failure) => failure,
            };
            if let Some(before) = before {
                assert_eq!(std::fs::read(&evidence)?, before);
            } else {
                assert!(evidence.is_dir());
            }
            assert_eq!(
                unsafe { ProtectedJournal::open(root) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            drop(failure.journal);
        }
        run.finish()
    }

    #[test]
    fn initialization_rechecks_layout_and_retains_uncertain_manager() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::initialization_rechecks_layout_and_retains_uncertain_manager",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for relative in [
            "staging/partial",
            "result-publication-intent.json",
            "entries/unexpected",
        ] {
            let root = root()?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            let mut manager = match unsafe {
                StorageManager::from_protected_journal(journal, "managed".into())
            } {
                Ok(manager) => manager,
                Err(failure) => panic!("pristine journal rejected: {}", failure.error),
            };
            let evidence = root.path().join(relative);
            std::fs::write(&evidence, b"evidence")?;
            assert!(manager.initialize().is_err());
            assert!(manager.initialize().is_err());
            assert_eq!(std::fs::read(&evidence)?, b"evidence");
            assert_eq!(
                unsafe { ProtectedJournal::open(root.path()) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        }
        run.finish()
    }

    #[test]
    fn path_open_does_not_authorize_dirty_journal_initialization() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "storage_manager::tests::path_open_does_not_authorize_dirty_journal_initialization",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let root = root()?;
        let evidence = root.path().join("staging/partial");
        std::fs::write(&evidence, b"unresolved")?;
        let mut manager = unsafe { StorageManager::open(root.path(), "managed".into()) }?;
        assert!(manager.initialize().is_err());
        assert!(manager.initialize().is_err());
        assert_eq!(std::fs::read(evidence)?, b"unresolved");
        assert_eq!(
            unsafe { ProtectedJournal::open(root.path()) }
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(manager);
        run.finish()
    }

    #[test]
    fn initialized_manager_rejects_mismatches_and_retains_lock() -> io::Result<()> {
        for scenario in [
            "empty",
            "transaction",
            "backend",
            "state",
            "intent",
            "valid-intent",
        ] {
            let root = root()?;
            let journal = unsafe { ProtectedJournal::open(root.path()) }?;
            let initial = Record {
                version: 1,
                transaction_id: "managed".into(),
                backend: if scenario == "backend" {
                    Backend::Btrfs
                } else {
                    Backend::BtrfsOverlay
                },
                state: State::Preparing,
            };
            if scenario != "empty" {
                unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            }
            if scenario == "state" {
                unsafe { journal.append(State::Active) }.map_err(io::Error::other)?;
            }
            if scenario == "intent" {
                std::fs::write(root.path().join("transition-intent.json"), b"malformed")?;
            }
            if scenario == "valid-intent" {
                let intent = crate::transaction_record::TransitionIntent {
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
                std::fs::write(
                    root.path().join("transition-intent.json"),
                    serde_json::to_vec(&intent)?,
                )?;
            }
            let name = if scenario == "transaction" {
                "other"
            } else {
                "managed"
            };
            let failure =
                match unsafe { StorageManager::from_initialized_journal(journal, name.into()) } {
                    Ok(_) => panic!("accepted {scenario}"),
                    Err(failure) => failure,
                };
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            drop(failure.journal);
        }
        Ok(())
    }

    #[test]
    fn manager_retains_lock_and_rejects_out_of_order_preparation() -> io::Result<()> {
        let root = root()?;
        let mut manager = unsafe { StorageManager::open(root.path(), "managed".into()) }?;
        let source = std::fs::File::open(root.path())?;
        assert!(unsafe { manager.prepare_baseline(&source, "baseline") }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        manager.initialize()?;
        assert_eq!(
            manager.head_position()?.unwrap().record.state,
            State::Preparing
        );
        assert!(manager.initialize().is_err());
        assert!(!manager.is_prepared());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        Ok(())
    }

    #[test]
    fn failed_initial_publication_is_terminal_and_retains_lock() -> io::Result<()> {
        let root = root()?;
        let mut manager = unsafe { StorageManager::open(root.path(), "managed".into()) }?;
        std::fs::write(
            root.path()
                .join("entries")
                .join("00000000000000000000.json"),
            b"malformed",
        )?;
        assert!(manager.initialize().is_err());
        assert!(manager.initialize().is_err());
        assert!(!manager.is_prepared());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs and cgroup-v2 guest"]
    fn manager_finalizes_retained_workspace_once() -> io::Result<()> {
        use crate::intent_exchange::{IntentRequester, IntentResponder};
        use std::os::unix::net::UnixStream;
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let namespace = PrivateMountNamespace::enter()?;
        let mut completed_scenarios = Vec::new();
        for scenario in [
            "success",
            "failed",
            "wrong-cgroup",
            "lost-response",
            "finalizing-sync",
            "retained-sync",
            "populated",
            "busy-unmount",
            "publication-drop",
            "publication-panic",
            "publication-wrong-cgroup",
            "publication-persist",
            "publication-persist-mismatch",
            "publication-complete-success",
            "publication-complete-mismatch",
            "publication-complete-wrong-cgroup",
            "publication-complete-no-intent",
            "publication-complete-ambiguous-intent",
            "publication-complete-receipt-fault",
            "publication-complete-unlink-fault",
            "publication-complete-wrong-image",
            "publication-image-sync-failure",
            "publication-stage-file-sync-failure",
            "publication-stage-directory-sync-failure",
            "publication-stage-file-replaced",
            "publication-stage-symlink-replaced",
            "publication-stage-hardlink-replaced",
            "publication-durable-begin",
            "publication-durable-unmount",
            "publication-durable-finalize",
            "publication-malformed-begin",
            "publication-malformed-unmount",
            "publication-malformed-finalize",
        ] {
            let parent = tempfile::Builder::new()
                .prefix("manager-finalize-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                )?;
            let group_parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
            let group_dir = tempfile::Builder::new()
                .prefix("manager-finalize-")
                .tempdir_in(&group_parent)?;
            let other_dir = tempfile::Builder::new()
                .prefix("manager-other-")
                .tempdir_in(&group_parent)?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let other = unsafe { Cgroup::open(other_dir.path()) }?;
            let source = parent.path().join("source");
            assert!(
                std::process::Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"baseline")?;
            let journal_path = parent.path().join("journal");
            std::fs::create_dir(&journal_path)?;
            std::fs::create_dir(journal_path.join("entries"))?;
            std::fs::create_dir(journal_path.join("staging"))?;
            std::fs::write(journal_path.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "finalize".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("finalize", &group) }
                .map_err(io::Error::other)?;
            let mut manager =
                unsafe { StorageManager::from_initialized_journal(journal, "finalize".into()) }
                    .map_err(|failure| failure.error)?;
            let parent_fd = std::fs::File::open(parent.path())?;
            let source_fd = std::fs::File::open(&source)?;
            unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
            unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
            let target = parent.path().join("target");
            std::fs::create_dir(&target)?;
            let mut mounted = unsafe { manager.mount(&namespace, &target) }?;
            assert!(mounted.active_position(&group).is_err());
            let (request, response) = UnixStream::pair()?;
            let previous = JournalPosition {
                sequence: 0,
                record: initial.clone(),
            };
            let expected = TransitionIntent {
                version: 1,
                previous,
                target: JournalPosition {
                    sequence: 1,
                    record: initial.transition(State::Active)?,
                },
                recovery: false,
            };
            if scenario == "lost-response" {
                use std::io::Write;
                use std::net::Shutdown;
                let mut request = request;
                let bytes = serde_json::to_vec(&expected).map_err(io::Error::other)?;
                request.write_all(&(bytes.len() as u32).to_be_bytes())?;
                request.write_all(&bytes)?;
                request.shutdown(Shutdown::Both)?;
                assert!(
                    unsafe {
                        mounted.respond_active_once(
                            &mut IntentResponder::new(response),
                            &group,
                            Duration::from_secs(3),
                        )
                    }
                    .is_err()
                );
            } else {
                let sender = std::thread::spawn(move || {
                    IntentRequester::new(request).request(&expected, Duration::from_secs(3))
                });
                unsafe {
                    mounted.respond_active_once(
                        &mut IntentResponder::new(response),
                        &group,
                        Duration::from_secs(3),
                    )
                }?;
                sender
                    .join()
                    .map_err(|_| io::Error::other("requester panicked"))??;
                assert_eq!(mounted.active_position(&group)?.record.state, State::Active);
                assert!(mounted.active_position(&other).is_err());
            }
            assert_eq!(
                unsafe { ProtectedJournal::open(&journal_path) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            let mut child = if scenario == "populated" || scenario == "busy-unmount" {
                let mut command = std::process::Command::new("/bin/busybox");
                command.args(["sleep", "30"]);
                if scenario == "busy-unmount" {
                    command.current_dir(&target);
                }
                Some(ChildGuard(command.spawn()?))
            } else {
                None
            };
            if scenario == "populated" {
                let child = &child.as_ref().unwrap().0;
                let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(child) }?;
                unsafe { group.attach_gated_child(&identity, child) }?;
                assert!(group.populated()?);
            }
            if scenario.starts_with("publication-") {
                match scenario {
                    scenario if scenario.starts_with("publication-complete-") => {
                        use std::os::unix::fs::MetadataExt;
                        let destination = std::fs::File::open(parent.path())?;
                        let result_path = parent.path().join("completed-result");
                        std::fs::write(&result_path, b"verified image")?;
                        let image = std::fs::File::open(&result_path)?;
                        let wrong_path = parent.path().join("wrong-image");
                        std::fs::write(&wrong_path, b"other image")?;
                        let wrong_image = std::fs::File::open(&wrong_path)?;
                        let destination_meta = destination.metadata()?;
                        let image_meta = image.metadata()?;
                        let mut session = unsafe { mounted.begin_result_publication(&group) }?;
                        let intent = ResultPublicationIntent {
                            version: 1,
                            publication_id: "0123456789abcdef0123456789abcdef".into(),
                            position: session.position().clone(),
                            staged_name: "completed-stage".into(),
                            result_name: "completed-result".into(),
                            destination_device: destination_meta.dev(),
                            destination_inode: destination_meta.ino(),
                            image_device: image_meta.dev(),
                            image_inode: image_meta.ino(),
                        };
                        if scenario == "publication-complete-ambiguous-intent" {
                            assert!(
                                unsafe { session.persist_intent_once(&other, &intent) }.is_err()
                            );
                            unsafe {
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .persist_result_publication_intent(&intent)
                            }
                            .map_err(io::Error::other)?;
                        } else if scenario != "publication-complete-no-intent" {
                            unsafe { session.persist_intent_once(&group, &intent) }
                                .map_err(io::Error::other)?;
                        }
                        let mut expected = intent.clone();
                        if scenario == "publication-complete-mismatch" {
                            expected.publication_id = "fedcba9876543210fedcba9876543210".into();
                        }
                        let selected_group = if scenario == "publication-complete-wrong-cgroup" {
                            &other
                        } else {
                            &group
                        };
                        let selected_image = if scenario == "publication-complete-wrong-image" {
                            &wrong_image
                        } else {
                            &image
                        };
                        let completion = if scenario == "publication-complete-receipt-fault"
                            || scenario == "publication-complete-unlink-fault"
                        {
                            let fail_at = if scenario == "publication-complete-receipt-fault" {
                                10
                            } else {
                                11
                            };
                            let mut count = 0;
                            unsafe {
                                session.complete_once_with(
                                    selected_group,
                                    &expected,
                                    &destination,
                                    selected_image,
                                    &mut |_| {
                                        let current = count;
                                        count += 1;
                                        if current == fail_at {
                                            Err(io::Error::other("injected completion fault"))
                                        } else {
                                            Ok(())
                                        }
                                    },
                                )
                            }
                        } else {
                            unsafe {
                                session.complete_once(
                                    selected_group,
                                    &expected,
                                    &destination,
                                    selected_image,
                                )
                            }
                        };
                        if scenario == "publication-complete-success" {
                            completion.map_err(io::Error::other)?;
                            assert_eq!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_intent()?,
                                None
                            );
                            assert_eq!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_receipts()?
                                    .len(),
                                1
                            );
                            assert!(
                                unsafe {
                                    session.complete_once(&group, &intent, &destination, &image)
                                }
                                .is_err()
                            );
                            drop(session);
                            assert!(unsafe { mounted.begin_result_publication(&group) }.is_err());
                            unsafe { mounted.finalize_retained_once(&group, true) }
                                .map_err(io::Error::other)?;
                            assert_eq!(
                                mounted.mounted.journal().head()?.unwrap().state,
                                State::Retained
                            );
                            assert_eq!(std::fs::read(&result_path)?, b"verified image");
                            completed_scenarios
                                .push(format!("MANAGER_FINALIZE_SCENARIO={scenario}\n"));
                            continue;
                        }
                        assert!(completion.is_err());
                        if scenario == "publication-complete-no-intent" {
                            assert!(
                                unsafe { session.persist_intent_once(&group, &intent) }.is_err()
                            );
                        }
                        assert!(
                            unsafe { session.complete_once(&group, &intent, &destination, &image) }
                                .is_err()
                        );
                        if scenario == "publication-complete-receipt-fault"
                            || scenario == "publication-complete-unlink-fault"
                        {
                            let journal = session._workspace.mounted.journal();
                            assert_eq!(journal.result_publication_receipts()?.len(), 1);
                            assert_eq!(
                                journal.result_publication_intent()?.is_some(),
                                scenario == "publication-complete-receipt-fault"
                            );
                        } else if scenario != "publication-complete-no-intent" {
                            assert_eq!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_intent()?,
                                Some(intent)
                            );
                        }
                        if scenario != "publication-complete-receipt-fault"
                            && scenario != "publication-complete-unlink-fault"
                        {
                            assert!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_receipts()?
                                    .is_empty()
                            );
                        }
                        drop(session);
                    }
                    "publication-drop" => {
                        let session = unsafe { mounted.begin_result_publication(&group) }?;
                        assert_eq!(session.position().record.state, State::Active);
                        session.recheck(&group)?;
                        assert!(session.recheck(&other).is_err());
                        let competing = std::process::Command::new("/bin/busybox")
                            .args(["sleep", "30"])
                            .spawn()?;
                        let mut competing = ChildGuard(competing);
                        let identity =
                            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&competing.0) }?;
                        unsafe { group.attach_gated_child(&identity, &competing.0) }?;
                        assert!(session.recheck(&group).is_err());
                        competing.0.kill()?;
                        competing.0.wait()?;
                        drop(session);
                    }
                    "publication-panic" => {
                        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let _session = unsafe { mounted.begin_result_publication(&group) }
                                .expect("begin publication");
                            panic!("injected publication panic");
                        }));
                        assert!(unwind.is_err());
                    }
                    "publication-wrong-cgroup" => {
                        assert!(unsafe { mounted.begin_result_publication(&other) }.is_err());
                    }
                    "publication-image-sync-failure" => {
                        let source = std::fs::File::open(&target)?;
                        let mut session = unsafe { mounted.begin_result_publication(&group) }?;
                        unsafe {
                            crate::result_image::test_intent_sync_failure(
                                &mut session,
                                source,
                                parent.path(),
                                &group,
                            )
                        }?;
                        let intent = session
                            ._workspace
                            .mounted
                            .journal()
                            .result_publication_intent()?
                            .expect("intent retained after sync failure");
                        assert_eq!(intent.result_name, "intent-sync-result");
                        drop(session);
                    }
                    "publication-stage-file-sync-failure"
                    | "publication-stage-directory-sync-failure" => {
                        let source = std::fs::File::open(&target)?;
                        let mut session = unsafe { mounted.begin_result_publication(&group) }?;
                        unsafe {
                            crate::result_image::test_pre_intent_sync_failure(
                                &mut session,
                                source,
                                parent.path(),
                                &group,
                                scenario == "publication-stage-file-sync-failure",
                            )
                        }?;
                        assert!(
                            session
                                ._workspace
                                .mounted
                                .journal()
                                .result_publication_intent()?
                                .is_none()
                        );
                        drop(session);
                    }
                    "publication-stage-file-replaced"
                    | "publication-stage-symlink-replaced"
                    | "publication-stage-hardlink-replaced" => {
                        let source = std::fs::File::open(&target)?;
                        let mut session = unsafe { mounted.begin_result_publication(&group) }?;
                        let kind = match scenario {
                            "publication-stage-file-replaced" => "file",
                            "publication-stage-symlink-replaced" => "symlink",
                            _ => "hardlink",
                        };
                        unsafe {
                            crate::result_image::test_pre_intent_name_replacement(
                                &mut session,
                                source,
                                parent.path(),
                                &group,
                                kind,
                            )
                        }?;
                        assert!(
                            session
                                ._workspace
                                .mounted
                                .journal()
                                .result_publication_intent()?
                                .is_none()
                        );
                        drop(session);
                    }
                    "publication-persist" | "publication-persist-mismatch" => {
                        let mut session = unsafe { mounted.begin_result_publication(&group) }?;
                        let mut intent = crate::transaction_record::ResultPublicationIntent {
                            version: 1,
                            publication_id: "0123456789abcdef0123456789abcdef".into(),
                            position: session.position().clone(),
                            staged_name: "stage".into(),
                            result_name: "result".into(),
                            destination_device: 1,
                            destination_inode: 1,
                            image_device: 1,
                            image_inode: 2,
                        };
                        if scenario == "publication-persist-mismatch" {
                            intent.position.sequence += 1;
                            assert!(
                                unsafe { session.persist_intent_once(&group, &intent) }.is_err()
                            );
                            intent.position = session.position().clone();
                            assert!(
                                unsafe { session.persist_intent_once(&group, &intent) }.is_err()
                            );
                            assert!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_intent()?
                                    .is_none()
                            );
                        } else {
                            unsafe { session.persist_intent_once(&group, &intent) }
                                .map_err(io::Error::other)?;
                            assert_eq!(
                                session
                                    ._workspace
                                    .mounted
                                    .journal()
                                    .result_publication_intent()?,
                                Some(intent.clone())
                            );
                            assert!(
                                unsafe { session.persist_intent_once(&group, &intent) }.is_err()
                            );
                        }
                        drop(session);
                    }
                    scenario
                        if scenario.starts_with("publication-durable-")
                            || scenario.starts_with("publication-malformed-") =>
                    {
                        let bytes = if scenario.starts_with("publication-durable-") {
                            serde_json::to_vec(
                                &crate::transaction_record::ResultPublicationIntent {
                                    version: 1,
                                    publication_id: "0123456789abcdef0123456789abcdef".into(),
                                    position: mounted.mounted.journal().head_position()?.unwrap(),
                                    staged_name: "stage".into(),
                                    result_name: "result".into(),
                                    destination_device: 1,
                                    destination_inode: 1,
                                    image_device: 1,
                                    image_inode: 2,
                                },
                            )?
                        } else {
                            b"malformed".to_vec()
                        };
                        std::fs::write(journal_path.join("result-publication-intent.json"), bytes)?;
                        if scenario.ends_with("-begin") {
                            assert!(unsafe { mounted.begin_result_publication(&group) }.is_err());
                        } else if scenario.ends_with("-unmount") {
                            assert!(unsafe { mounted.unmount() }.is_err());
                        } else {
                            assert!(
                                unsafe { mounted.finalize_retained_once(&group, true) }.is_err()
                            );
                        }
                    }
                    _ => unreachable!(),
                }
                assert!(unsafe { mounted.begin_result_publication(&group) }.is_err());
                assert!(unsafe { mounted.unmount() }.is_err());
                assert!(unsafe { mounted.finalize_retained_once(&group, true) }.is_err());
                assert_eq!(
                    mounted.mounted.journal().head()?.unwrap().state,
                    State::Active
                );
                assert!(mounted.mounted.journal().pending_transition()?.is_none());
                assert_eq!(
                    unsafe { ProtectedJournal::open(&journal_path) }
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::WouldBlock
                );
                // This test-only cleanup bypasses the manager latch after verifying it.
                unsafe { mounted.mounted.unmount() }?;
                completed_scenarios.push(format!("MANAGER_FINALIZE_SCENARIO={scenario}\n"));
                continue;
            }
            let result = unsafe {
                mounted.finalize_retained_with(
                    if scenario == "wrong-cgroup" {
                        &other
                    } else {
                        &group
                    },
                    scenario != "failed",
                    &mut |state, stage| {
                        if stage == crate::transaction_record::Stage::DirectorySync
                            && ((scenario == "finalizing-sync" && state == State::Finalizing)
                                || (scenario == "retained-sync" && state == State::Retained))
                        {
                            Err(io::Error::other("injected journal sync failure"))
                        } else {
                            Ok(())
                        }
                    },
                )
            };
            assert_eq!(
                result.is_ok(),
                matches!(scenario, "success" | "failed"),
                "{scenario}"
            );
            if scenario == "busy-unmount" {
                let error = result.as_ref().unwrap_err();
                assert_eq!(error.stage, ManagerFinalizationStage::Unmount);
                assert_eq!(
                    error
                        .source
                        .downcast_ref::<io::Error>()
                        .and_then(io::Error::raw_os_error),
                    Some(libc::EBUSY)
                );
                assert!(error.to_string().contains("retain authority and reconcile"));
                let mountinfo = std::fs::read_to_string("/proc/thread-self/mountinfo")?;
                assert!(
                    mountinfo
                        .lines()
                        .any(|line| line.split_whitespace().nth(4) == target.to_str())
                );
            }
            assert!(unsafe { mounted.finalize_retained_once(&group, true) }.is_err());
            let expected_state = match scenario {
                "success" => State::Retained,
                "failed" => State::FailedRetained,
                "finalizing-sync" => State::Finalizing,
                "busy-unmount" => State::Finalizing,
                "retained-sync" => State::Retained,
                _ => State::Active,
            };
            assert_eq!(
                mounted.mounted.journal().head()?.unwrap().state,
                expected_state
            );
            let pending = mounted.mounted.journal().pending_transition()?;
            assert_eq!(
                pending.is_some(),
                matches!(scenario, "finalizing-sync" | "retained-sync")
            );
            if let Some(intent) = pending {
                assert_eq!(intent.target.record.state, expected_state);
                assert_eq!(
                    mounted.mounted.journal().inspect_pending_transition()?,
                    Some(crate::transaction_record::InterruptedTransition::Target)
                );
            }
            assert_eq!(
                unsafe { ProtectedJournal::open(&journal_path) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            if matches!(
                scenario,
                "wrong-cgroup" | "lost-response" | "finalizing-sync" | "populated"
            ) {
                mounted.verify_active_root()?;
            }
            if scenario == "busy-unmount" {
                assert!(mounted.verify_active_root().is_err());
            }
            if let Some(child) = child.as_mut() {
                child.0.kill()?;
                child.0.wait()?;
            }
            if matches!(
                scenario,
                "wrong-cgroup" | "lost-response" | "finalizing-sync" | "populated" | "busy-unmount"
            ) {
                unsafe { mounted.unmount() }?;
            }
            completed_scenarios.push(format!("MANAGER_FINALIZE_SCENARIO={scenario}\n"));
        }
        if let Some(path) = std::env::var_os("BACKWRAP_FINALIZATION_MARKERS") {
            std::fs::write(path, completed_scenarios.concat())?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs guest"]
    fn manager_prepares_real_storage_without_transferring_journal() -> io::Result<()> {
        let parent = tempfile::Builder::new()
            .prefix("manager-storage-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let source = parent.path().join("source");
        assert!(
            std::process::Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"original")?;
        let namespace = PrivateMountNamespace::enter()?;
        let root = root()?;
        let mut manager = unsafe { StorageManager::open(root.path(), "managed".into()) }?;
        manager.initialize()?;
        let parent_fd = std::fs::File::open(parent.path())?;
        let source_fd = std::fs::File::open(&source)?;
        unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
        unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
        assert!(manager.is_prepared());
        assert_eq!(
            manager.head_position()?.unwrap().record.state,
            State::Preparing
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert!(unsafe { manager.prepare_layer(&parent_fd, "other") }.is_err());
        assert!(unsafe { manager.prepare_baseline(&source_fd, "other") }.is_err());
        assert_eq!(std::fs::read(source.join("file"))?, b"original");
        let target = parent.path().join("merged");
        std::fs::create_dir(&target)?;
        let mut mounted = unsafe { manager.mount(&namespace, &target) }?;
        mounted.verify_active_root()?;
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert_eq!(std::fs::read(target.join("file"))?, b"original");
        let export_directory = parent.path().join("exports");
        std::fs::create_dir(&export_directory)?;
        let unrelated = std::fs::File::open(&source)?;
        assert!(
            unsafe {
                crate::result_image::ManagerExportOwner::create(
                    &mut mounted,
                    unrelated,
                    &export_directory,
                )
            }
            .is_err()
        );
        assert_eq!(std::fs::read_dir(&export_directory)?.count(), 0);
        mounted.verify_active_root()?;
        let export = unsafe {
            crate::result_image::ManagerExportOwner::create(
                &mut mounted,
                std::fs::File::open(&target)?,
                &export_directory,
            )
        }?;
        let mut export = match export.into_published() {
            Ok(_) => return Err(io::Error::other("unpublished manager export was accepted")),
            Err(owner) => *owner,
        };
        assert_eq!(
            export.export().phase(),
            crate::result_image::ExportPhase::Staged
        );
        let (held_mount, exporter) = export.into_parts();
        assert_eq!(exporter.phase(), crate::result_image::ExportPhase::Staged);
        held_mount.verify_active_root()?;
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        drop(exporter);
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
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        rustix::mount::unmount(&nested, rustix::mount::UnmountFlags::empty())?;
        unsafe { mounted.unmount() }?;
        drop(mounted);
        assert!(!manager.is_prepared());
        assert!(unsafe { manager.mount(&namespace, &target) }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());

        let failed_root = self::root()?;
        let mut failed =
            unsafe { StorageManager::open(failed_root.path(), "failed-mount".into()) }?;
        failed.initialize()?;
        unsafe { failed.prepare_layer(&parent_fd, "failed-overlay") }?;
        unsafe { failed.prepare_baseline(&source_fd, "failed-baseline") }?;
        assert!(
            unsafe { failed.mount(&namespace, &parent.path().join("missing-target")) }.is_err()
        );
        assert!(!failed.is_prepared());
        assert!(unsafe { failed.mount(&namespace, &target) }.is_err());
        assert!(unsafe { ProtectedJournal::open(failed_root.path()) }.is_err());
        assert!(parent.path().join("failed-overlay").exists());
        assert!(parent.path().join("failed-baseline").exists());
        Ok(())
    }
}
