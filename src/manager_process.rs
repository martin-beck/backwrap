// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Non-executing storage-manager diagnostic. This is not recovery authority.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;
use std::time::Instant;

use crate::pidfd_lifecycle::OwnedChild;
use crate::storage_manager::StorageManager;

const MAX_COMPLETION_FRAME: usize = 4096;

/// A point-in-time completion report, not evidence of authority or quiescence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagerCompletionObservation {
    pub version: u32,
    pub position: crate::transaction_record::JournalPosition,
    pub payload_status: i32,
    pub worker_status: i32,
}

impl ManagerCompletionObservation {
    fn validate(&self) -> io::Result<()> {
        self.position.record.validate()?;
        if self.version != 1
            || self.position.sequence != 1
            || self.position.record.state != crate::transaction_record::State::Active
            || [self.payload_status, self.worker_status]
                .into_iter()
                .any(|status| !libc::WIFEXITED(status) && !libc::WIFSIGNALED(status))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid completion observation",
            ));
        }
        Ok(())
    }
}

/// Protected paths for a single diagnostic manager. The caller must prevent
/// replacement and mutation throughout preparation and mount observation.
pub struct ManagerPaths<'a> {
    pub journal: &'a Path,
    pub source: &'a Path,
    pub parent: &'a Path,
    pub target: &'a Path,
    pub transaction: &'a str,
}

/// A failure either precedes spawning or returns the unreaped child.
#[must_use = "retain any child and resolve the transaction independently"]
pub enum StartError {
    BeforeSpawn(io::Error),
    Identity { error: io::Error, child: Child },
}

/// A retained diagnostic child and channel. Dropping this does not fence the
/// child or provide independent recovery; no payload may use its workspace.
#[must_use = "retain manager custody and independently resolve failures"]
pub struct ManagerProcess {
    child: OwnedChild,
    channel: UnixDatagram,
    attempted: bool,
    root: Option<OwnedFd>,
    namespace: Option<std::fs::File>,
    target: PathBuf,
    pinned_source: std::fs::File,
    pinned_parent: std::fs::File,
    managed: bool,
    initialized: bool,
    handoff_attempted: bool,
    adopted: bool,
    publication_attempted: bool,
    publication_confirmation_attempted: bool,
    publication_confirmed: bool,
    completion_attempted: bool,
    self_owned: bool,
}

/// Retains the launcher-owned manager, guardian, cgroup and journal together.
/// This diagnostic composition does not authorize a payload or cleanup.
#[must_use = "retain all manager recovery authority on every outcome"]
pub struct GuardedManager {
    journal: crate::transaction_record::ProtectedJournal,
    cgroup: crate::process_lifecycle::Cgroup,
    manager: ManagerProcess,
    guardian: Option<crate::supervisor_recovery::ManagerGuardianProcess>,
    guardian_identity: Option<crate::pidfd_lifecycle::ChildIdentity>,
    watchdog: Option<crate::supervisor_recovery::ManagerRecoveryWatchdog>,
    attempted: bool,
    handed_off: bool,
    preparation_attempted: bool,
    preparation_succeeded: bool,
    fence_attempted: bool,
    fenced: bool,
    guardian_fence_attempted: bool,
    guardian_fenced: bool,
    owner: Option<OwnedChild>,
    owner_without_identity: Option<Child>,
    owner_fenced: bool,
    owner_bootstrap: Option<UnixStream>,
    owner_responder: Option<UnixStream>,
    owner_custodian_sender: Option<UnixDatagram>,
    owner_attempted: bool,
    worker_attempted: bool,
    worker_setup_attempted: bool,
    worker_setup_succeeded: bool,
    helper_attempted: bool,
    helper_descriptors: Vec<OwnedFd>,
    nested_helper: Option<(u32, i32)>,
    nested_helper_prepared: bool,
    nested_trace_attempted: bool,
    nested_gate_observation_attempted: bool,
    nested_gate_observed: bool,
    nested_release_attempted: bool,
    nested_release_succeeded: bool,
    nested_exec_observation_attempted: bool,
    #[cfg(test)]
    nested_exec_monitor_fault: bool,
    #[cfg(test)]
    nested_exec_test_action: Option<NestedExecTestAction>,
    #[cfg(test)]
    nested_release_test_fault: bool,
    #[cfg(test)]
    nested_intent_test_fault: Option<crate::transaction_record::Stage>,
    #[cfg(test)]
    nested_gate_transfer_test_attempted: bool,
    gated_worker: Option<crate::supervisor_recovery::GatedWorker>,
    #[cfg(test)]
    worker_before_placement_fault: bool,
    #[cfg(test)]
    worker_bad_mount: Option<bool>,
    #[cfg(test)]
    worker_setup_kill_after_authorization: bool,
    retained_exchange_attempted: bool,
    #[cfg(test)]
    retained_exchange_fault: Option<RetainedExchangeFault>,
    custodian: Option<crate::recovery_custodian::CustodianProcess>,
    custodian_identity: Option<crate::pidfd_lifecycle::ChildIdentity>,
    custodian_attempted: bool,
    recovery_owner_supervisor: Option<crate::recovery_custodian::CustodianProcess>,
    recovery_owner_supervisor_attempted: bool,
    recovery_owner_supervisor_monitor: Option<Receiver<CustodianLossEvidence>>,
    recovery_owner_supervisor_evidence: Option<CustodianLossEvidence>,
    custodian_monitor: Option<Receiver<CustodianLossEvidence>>,
    custodian_evidence: Option<CustodianLossEvidence>,
    custodian_monitor_attempted: bool,
    #[cfg(test)]
    custodian_monitor_fault: Option<Receiver<()>>,
    #[cfg(test)]
    custodian_after_observation_disconnect: Option<Receiver<()>>,
    #[cfg(test)]
    custodian_monitor_before_observe_fault: Option<Receiver<()>>,
    #[cfg(test)]
    custodian_monitor_fail_spawn: bool,
    #[cfg(test)]
    preparation_post_fault: bool,
    #[cfg(test)]
    custodian_die_before_monitor: bool,
    #[cfg(test)]
    custodian_fail_after_spawn: bool,
    recovery_attempted: bool,
    #[cfg(test)]
    transfer_probe: Option<TransferProbe>,
}

/// Observation and fencing outcomes remain distinct, including on failure.
#[derive(Debug)]
pub struct CustodianLossEvidence {
    pub observation: io::Result<()>,
    pub fencing: io::Result<()>,
}

fn observe_custodian_exit(identity: &OwnedFd) -> io::Result<()> {
    crate::supervisor_recovery::validate_owner_pidfd(identity)?;
    loop {
        let mut descriptor = libc::pollfd {
            fd: identity.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, -1) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::other("invalid custodian pidfd"));
        }
        if descriptor.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
    }
}

fn exchange_remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "retained intent timed out",
        ))
    } else {
        Ok(remaining)
    }
}

#[cfg(test)]
fn wait_for_test_stop(child: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PIDFD,
                child.as_raw_fd() as libc::id_t,
                &mut info,
                libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { info.si_pid() } != 0 {
            return Ok(());
        }
        exchange_remaining(deadline)?;
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
struct TransferProbe {
    at: TransferProbePoint,
    reached: std::sync::mpsc::SyncSender<std::sync::mpsc::Sender<std::sync::mpsc::SyncSender<()>>>,
    resume: Option<std::sync::mpsc::Receiver<()>>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferProbePoint {
    BeforeDelivery,
    BeforeAdoptionAck,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedExchangeFault {
    OwnerStall,
    ManagerStall,
    PartialWrite,
    LostAck,
    MonitorLoss,
    CustodianBeforeIntent,
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum NestedExecTestAction {
    KillCustodian,
    KillManager,
    KillOwner,
    KillWorker,
    Timeout,
}

/// A rejected composition returns all original custody to the caller.
#[must_use = "retain journal, cgroup and manager after rejected composition"]
pub struct GuardedManagerError {
    pub journal: crate::transaction_record::ProtectedJournal,
    pub cgroup: crate::process_lifecycle::Cgroup,
    pub manager: ManagerProcess,
}

/// Identifies the step that failed while retaining the caller-owned trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedExecStage {
    ObserveGate,
    ReleaseGate,
    ObserveExec,
}

/// A failed guarded exec does not resolve tracing or recovery authority.
#[derive(Debug)]
pub struct GuardedExecError {
    pub stage: GuardedExecStage,
    pub error: io::Error,
}

impl GuardedManager {
    /// Retain the handles before any journal handoff.
    ///
    /// # Safety
    /// Authenticate all handles and paths; ensure the manager is gated, the
    /// journal is durably initialized and cgroup-bound, and no other writer or
    /// reaper exists. Retain independent recovery for guardian death.
    pub unsafe fn new(
        journal: crate::transaction_record::ProtectedJournal,
        cgroup: crate::process_lifecycle::Cgroup,
        manager: ManagerProcess,
    ) -> Result<Self, Box<GuardedManagerError>> {
        if !manager.initialized || manager.handoff_attempted || manager.attempted {
            return Err(Box::new(GuardedManagerError {
                journal,
                cgroup,
                manager,
            }));
        }
        Ok(Self {
            journal,
            cgroup,
            manager,
            guardian: None,
            guardian_identity: None,
            watchdog: None,
            attempted: false,
            handed_off: false,
            preparation_attempted: false,
            preparation_succeeded: false,
            fence_attempted: false,
            fenced: false,
            guardian_fence_attempted: false,
            guardian_fenced: false,
            owner: None,
            owner_without_identity: None,
            owner_fenced: false,
            owner_bootstrap: None,
            owner_responder: None,
            owner_custodian_sender: None,
            owner_attempted: false,
            worker_attempted: false,
            worker_setup_attempted: false,
            worker_setup_succeeded: false,
            helper_attempted: false,
            helper_descriptors: Vec::new(),
            nested_helper: None,
            nested_helper_prepared: false,
            nested_trace_attempted: false,
            nested_gate_observation_attempted: false,
            nested_gate_observed: false,
            nested_release_attempted: false,
            nested_release_succeeded: false,
            nested_exec_observation_attempted: false,
            #[cfg(test)]
            nested_exec_monitor_fault: false,
            #[cfg(test)]
            nested_exec_test_action: None,
            #[cfg(test)]
            nested_release_test_fault: false,
            #[cfg(test)]
            nested_intent_test_fault: None,
            #[cfg(test)]
            nested_gate_transfer_test_attempted: false,
            gated_worker: None,
            #[cfg(test)]
            worker_before_placement_fault: false,
            #[cfg(test)]
            worker_bad_mount: None,
            #[cfg(test)]
            worker_setup_kill_after_authorization: false,
            retained_exchange_attempted: false,
            #[cfg(test)]
            retained_exchange_fault: None,
            custodian: None,
            custodian_identity: None,
            custodian_attempted: false,
            recovery_owner_supervisor: None,
            recovery_owner_supervisor_attempted: false,
            recovery_owner_supervisor_monitor: None,
            recovery_owner_supervisor_evidence: None,
            custodian_monitor: None,
            custodian_evidence: None,
            custodian_monitor_attempted: false,
            #[cfg(test)]
            custodian_monitor_fault: None,
            #[cfg(test)]
            custodian_after_observation_disconnect: None,
            #[cfg(test)]
            custodian_monitor_before_observe_fault: None,
            #[cfg(test)]
            custodian_monitor_fail_spawn: false,
            #[cfg(test)]
            preparation_post_fault: false,
            #[cfg(test)]
            custodian_die_before_monitor: false,
            #[cfg(test)]
            custodian_fail_after_spawn: false,
            recovery_attempted: false,
            #[cfg(test)]
            transfer_probe: None,
        })
    }

    /// Establish watchdog and guardian custody before handing off the journal.
    /// An error is ambiguous and retains all handles; this is never retried.
    ///
    /// # Safety
    /// Satisfy the constructor and guardian spawn contracts; protect the exact
    /// executable, channel and cgroup, exclude migration and all other writers,
    /// and independently recover if either child or launcher dies.
    pub unsafe fn handoff_once(&mut self, executable: &Path, timeout: Duration) -> io::Result<()> {
        if self.attempted {
            return Err(io::Error::other(
                "guarded manager handoff already attempted",
            ));
        }
        self.attempted = true;
        let handoff = unsafe { self.handoff_inner(executable, timeout) };
        if let Err(error) = handoff {
            let fencing = unsafe { self.fence_once(timeout) };
            return match fencing {
                Ok(()) => Err(error),
                Err(fence) => Err(io::Error::other(format!(
                    "manager handoff failed: {error}; manager fencing failed: {fence}"
                ))),
            };
        }
        Ok(())
    }

    unsafe fn handoff_inner(&mut self, executable: &Path, timeout: Duration) -> io::Result<()> {
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        let watchdog = unsafe {
            crate::supervisor_recovery::ManagerRecoveryWatchdog::spawn(
                executable,
                &self.cgroup,
                self.manager.child.identity().as_fd(),
                timeout,
            )
        }?;
        self.watchdog = Some(watchdog);
        unsafe {
            self.watchdog
                .as_mut()
                .expect("watchdog retained")
                .install_death_monitor_once(
                    &self.cgroup,
                    self.manager.child.identity().as_fd(),
                    timeout,
                )
        }?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .readiness_once()?;
        let guardian = unsafe {
            crate::supervisor_recovery::ManagerGuardianProcess::spawn(
                executable,
                &self.cgroup,
                &self.journal,
                self.manager.child.identity().as_fd(),
                timeout,
            )
        }?;
        self.guardian = Some(guardian);
        let identity = unsafe {
            crate::pidfd_lifecycle::ChildIdentity::open(
                self.guardian
                    .as_mut()
                    .expect("guardian retained")
                    .child_mut(),
            )
        }?;
        self.guardian_identity = Some(identity);
        unsafe {
            self.watchdog
                .as_mut()
                .expect("watchdog retained")
                .attach_guardian_once(
                    self.guardian_identity
                        .as_ref()
                        .expect("identity retained")
                        .as_fd(),
                )
        }?;
        self.guardian
            .as_mut()
            .expect("guardian retained")
            .readiness_once()?;
        #[cfg(test)]
        self.transfer_probe(TransferProbePoint::BeforeDelivery)?;
        #[cfg(test)]
        self.transfer_probe(TransferProbePoint::BeforeAdoptionAck)?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        unsafe { self.manager.handoff_journal_once(&self.journal) }?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        self.handed_off = true;
        Ok(())
    }

    #[cfg(test)]
    fn transfer_probe(&mut self, at: TransferProbePoint) -> io::Result<()> {
        if self
            .transfer_probe
            .as_ref()
            .is_some_and(|probe| probe.at == at)
        {
            let probe = self.transfer_probe.take().expect("probe present");
            let fault = self
                .watchdog
                .as_ref()
                .expect("watchdog retained")
                .test_monitor_fault_sender()?;
            probe.reached.send(fault).map_err(io::Error::other)?;
            if let Some(resume) = probe.resume {
                resume
                    .recv_timeout(Duration::from_secs(8))
                    .map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    /// Prepare and observe the retained workspace once, without permitting
    /// owner intents, payload execution, recovery or cleanup. A failed gate,
    /// preparation, or observation leaves the retained state unresolved and
    /// consumes the sole attempt, including calls made before handoff.
    ///
    /// # Safety
    /// Preserve the constructor and handoff contracts, including independent
    /// fencing, authenticated custody and protection of every journal path.
    /// Liveness observations here are not launch authorization or proof that
    /// any participant cannot fail immediately after observation.
    pub unsafe fn prepare_gated_workspace_once(&mut self) -> io::Result<()> {
        if self.preparation_attempted {
            return Err(io::Error::other(
                "guarded workspace preparation already attempted",
            ));
        }
        self.preparation_attempted = true;
        unsafe { self.prepare_gated_workspace_inner() }?;
        self.preparation_succeeded = true;
        Ok(())
    }

    unsafe fn prepare_gated_workspace_inner(&mut self) -> io::Result<()> {
        if !self.handed_off || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded manager handoff incomplete"));
        }
        let watchdog = self
            .watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog unavailable"))?;
        watchdog.death_monitor_live()?;
        let guardian = self
            .guardian
            .as_mut()
            .ok_or_else(|| io::Error::other("guardian unavailable"))?;
        if guardian.child_mut().try_wait()?.is_some() {
            return Err(io::Error::other("guardian exited before preparation"));
        }
        self.manager.prepare_once()?;
        #[cfg(test)]
        if self.preparation_post_fault {
            return Err(io::Error::other(
                "injected post-preparation observation failure",
            ));
        }
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        if self
            .guardian
            .as_mut()
            .expect("guardian retained")
            .child_mut()
            .try_wait()?
            .is_some()
        {
            return Err(io::Error::other("guardian exited during preparation"));
        }
        Ok(())
    }

    /// Fixture-only observer launch; it conveys no recovery or execution authority.
    #[cfg(test)]
    unsafe fn spawn_fixture_observer(
        &mut self,
        channel: &UnixStream,
        bootstrap: &UnixStream,
        target: &Path,
    ) -> io::Result<Child> {
        unsafe {
            self.spawn_no_journal_child(
                Path::new("/backwrap-manager-observer"),
                channel,
                bootstrap,
                target,
                crate::manager_observer_composition::OwnerMode::Observer,
            )
        }
    }

    /// Spawn a non-executing owner that never receives a journal descriptor.
    /// Retaining and fencing the returned child remains the callers obligation.
    ///
    /// # Safety
    /// Authenticate the executable and all inputs, protect the channels and
    /// journal, exclude other writers, and retain independent recovery. This
    /// does not authorize payload execution or establish complete fencing.
    /// An optional diagnostic probe is opened for write only after Landlock is
    /// installed, and must fail with EACCES before any intent is sent.
    #[cfg(test)]
    unsafe fn spawn_no_journal_owner(
        &mut self,
        executable: &Path,
        channel: &UnixStream,
        bootstrap: &UnixStream,
        target: &Path,
        probe: Option<&Path>,
    ) -> io::Result<Child> {
        unsafe {
            self.spawn_no_journal_child(
                executable,
                channel,
                bootstrap,
                target,
                crate::manager_observer_composition::OwnerMode::Restricted { probe },
            )
        }
    }

    /// Retain the exact no-journal owner, pidfd and private bootstrap stream.
    /// Identity acquisition failure retains the raw child and bootstrap, never
    /// an empty slot. This does not start the independent custodian or
    /// authorize an intent or payload.
    ///
    /// # Safety
    /// In addition to the spawn contract, exclude SIGCHLD auto-reaping and all
    /// competing waiters from before spawn until the retained child is reaped.
    pub unsafe fn retain_no_journal_owner_once(
        &mut self,
        executable: &Path,
        channel: &UnixStream,
        target: &Path,
        probe: Option<&Path>,
    ) -> io::Result<()> {
        unsafe {
            self.retain_no_journal_owner_with(executable, channel, target, probe, |child| {
                OwnedChild::acquire(child)
            })
        }
    }

    /// Create and retain both private endpoints for a no-journal owner.
    /// Once launch begins, failure preserves every started child and consumes
    /// the owner attempt. Failure to create the private pair starts no child.
    ///
    /// # Safety
    /// Satisfy the no-journal owner launch contract and protect all endpoints;
    /// this establishes neither authentication nor execution authority.
    pub unsafe fn retain_private_no_journal_owner_once(
        &mut self,
        executable: &Path,
        target: &Path,
        probe: Option<&Path>,
    ) -> io::Result<()> {
        if self.owner_attempted || self.owner_responder.is_some() {
            return Err(io::Error::other(
                "no-journal owner launch already attempted",
            ));
        }
        let (owner, responder) = UnixStream::pair()?;
        let (sender, receiver) = UnixDatagram::pair()?;
        self.owner_responder = Some(responder);
        self.owner_custodian_sender = Some(sender);
        unsafe {
            self.retain_no_journal_owner_with_channel(
                executable,
                &owner,
                target,
                probe,
                Some(&receiver),
                |child| OwnedChild::acquire(child),
            )
        }
    }

    unsafe fn retain_no_journal_owner_with(
        &mut self,
        executable: &Path,
        channel: &UnixStream,
        target: &Path,
        probe: Option<&Path>,
        acquire: impl FnOnce(Child) -> Result<OwnedChild, crate::pidfd_lifecycle::AcquireError>,
    ) -> io::Result<()> {
        unsafe {
            self.retain_no_journal_owner_with_channel(
                executable, channel, target, probe, None, acquire,
            )
        }
    }

    unsafe fn retain_no_journal_owner_with_channel(
        &mut self,
        executable: &Path,
        channel: &UnixStream,
        target: &Path,
        probe: Option<&Path>,
        custodian: Option<&UnixDatagram>,
        acquire: impl FnOnce(Child) -> Result<OwnedChild, crate::pidfd_lifecycle::AcquireError>,
    ) -> io::Result<()> {
        if self.owner_attempted {
            return Err(io::Error::other(
                "no-journal owner launch already attempted",
            ));
        }
        self.owner_attempted = true;
        let (bootstrap, child_bootstrap) = UnixStream::pair()?;
        bootstrap.set_read_timeout(Some(Duration::from_secs(8)))?;
        bootstrap.set_write_timeout(Some(Duration::from_secs(8)))?;
        let child = unsafe {
            self.spawn_no_journal_child(
                executable,
                channel,
                &child_bootstrap,
                target,
                if let Some(channel) = custodian {
                    crate::manager_observer_composition::OwnerMode::Custodian { probe, channel }
                } else {
                    crate::manager_observer_composition::OwnerMode::Restricted { probe }
                },
            )
        }?;
        self.owner_bootstrap = Some(bootstrap);
        match acquire(child) {
            Ok(child) => {
                self.owner = Some(child);
                Ok(())
            }
            Err(error) => {
                self.owner_without_identity = Some(error.child);
                Err(error.error)
            }
        }
    }

    /// Borrow the exact retained owner pidfd for a separately authenticated custodian.
    pub fn no_journal_owner_identity(&self) -> Option<BorrowedFd<'_>> {
        self.owner.as_ref().map(|child| child.identity().as_fd())
    }

    /// Retain a cgroup-placed worker with manager mount descriptors and both
    /// setup and execution gates closed. This never authorizes payload launch.
    ///
    /// # Safety
    /// Authenticate the executable and all inputs, protect the cgroup, mount,
    /// namespace and journal aliases, exclude competing waiters and writers,
    /// and retain independent recovery across every failure, including this
    /// launcher dying. The trusted worker must not fork before setup approval.
    pub unsafe fn retain_gated_worker_once(
        &mut self,
        executable: &Path,
        helper: &Path,
        payload: &Path,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe {
            self.retain_gated_worker_with_args_once(executable, helper, payload, &[], timeout)
        }
    }

    /// Retain the same gated worker while forwarding an exact argument vector.
    /// Arguments are not interpreted by a shell, and do not open the gate.
    ///
    /// # Safety
    /// The caller must satisfy every obligation of `retain_gated_worker_once`.
    pub unsafe fn retain_gated_worker_with_args_once(
        &mut self,
        executable: &Path,
        helper: &Path,
        payload: &Path,
        arguments: &[std::ffi::OsString],
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe {
            self.retain_gated_worker_inner(executable, helper, payload, arguments, None, timeout)
        }
    }

    /// Retain a worker configured for the experimental nested layout.
    ///
    /// # Safety
    /// All `retain_gated_worker_once` obligations apply; additionally the
    /// caller authenticates and protects the absolute bubblewrap executable.
    pub unsafe fn retain_nested_gated_worker_with_args_once(
        &mut self,
        executable: &Path,
        helper: &Path,
        payload: &Path,
        arguments: &[std::ffi::OsString],
        bwrap: &Path,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe {
            self.retain_gated_worker_inner(
                executable,
                helper,
                payload,
                arguments,
                Some(bwrap),
                timeout,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn retain_gated_worker_inner(
        &mut self,
        executable: &Path,
        helper: &Path,
        payload: &Path,
        arguments: &[std::ffi::OsString],
        bwrap: Option<&Path>,
        timeout: Duration,
    ) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        if self.worker_attempted {
            return Err(io::Error::other("gated worker already attempted"));
        }
        self.worker_attempted = true;
        if !self.preparation_succeeded
            || !self.handed_off
            || self.fence_attempted
            || self.guardian_fence_attempted
        {
            return Err(io::Error::other("guarded workspace unavailable"));
        }
        if !helper.is_absolute()
            || !payload.is_absolute()
            || bwrap.is_some_and(|path| !path.is_absolute())
            || arguments.iter().any(|arg| arg.as_bytes().contains(&0))
            || timeout.is_zero()
            || timeout.as_millis() > u64::MAX as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute helper and payload paths and a positive timeout are required",
            ));
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        let namespace = self
            .manager
            .namespace()
            .ok_or_else(|| io::Error::other("manager namespace unavailable"))?;
        let root = self
            .manager
            .root()
            .ok_or_else(|| io::Error::other("manager root unavailable"))?;
        let mut spec = crate::supervisor_recovery::WorkerLaunchSpec::new(executable)?;
        #[cfg(test)]
        let invalid = if self.worker_bad_mount.is_some() {
            Some(std::fs::File::open("/")?)
        } else {
            None
        };
        #[cfg(test)]
        let (namespace, root) = match self.worker_bad_mount {
            Some(true) => (invalid.as_ref().unwrap().as_fd(), root),
            Some(false) => (namespace, invalid.as_ref().unwrap().as_fd()),
            None => (namespace, root),
        };
        spec.retain_manager_mount(namespace, root)?;
        let (namespace_fd, root_fd) = spec.manager_mount_fds().expect("mount retained");
        spec.args([
            std::ffi::OsString::from(if bwrap.is_some() {
                "manager-nested-worker"
            } else {
                "manager-worker"
            }),
            helper.as_os_str().to_owned(),
            payload.as_os_str().to_owned(),
            std::ffi::OsString::from(timeout.as_millis().to_string()),
            std::ffi::OsString::from(namespace_fd.to_string()),
            std::ffi::OsString::from(root_fd.to_string()),
            self.manager.target.as_os_str().to_owned(),
        ]);
        if let Some(bwrap) = bwrap {
            spec.args([bwrap.as_os_str().to_owned()]);
        }
        #[cfg(test)]
        if self.worker_setup_kill_after_authorization {
            spec.args(["pause-after-authorization"]);
        }
        spec.args(["--"]);
        spec.args(arguments.iter().cloned());
        #[cfg(test)]
        let spawned = if self.worker_before_placement_fault {
            unsafe {
                crate::supervisor_recovery::spawn_gated_worker_before_placement_fault(
                    &self.cgroup,
                    &spec,
                )
            }
        } else {
            unsafe { crate::supervisor_recovery::spawn_gated_worker(&self.cgroup, &spec) }
        };
        #[cfg(not(test))]
        let spawned =
            unsafe { crate::supervisor_recovery::spawn_gated_worker(&self.cgroup, &spec) };
        match spawned {
            Ok(worker) => self.gated_worker = Some(worker),
            Err(crate::supervisor_recovery::WorkerLaunchError::BeforeSpawn(error)) => {
                return Err(error);
            }
            Err(crate::supervisor_recovery::WorkerLaunchError::AfterSpawn { error, worker }) => {
                self.gated_worker = Some(worker);
                return Err(error);
            }
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)
    }

    /// Borrow the attached worker identity without granting gate access.
    pub fn gated_worker_identity(&self) -> Option<BorrowedFd<'_>> {
        self.gated_worker
            .as_ref()
            .and_then(|worker| worker.identity())
    }

    fn gated_worker_live(&mut self) -> io::Result<()> {
        let worker = self
            .gated_worker
            .as_mut()
            .filter(|worker| worker.identity().is_some())
            .ok_or_else(|| io::Error::other("placed worker unavailable"))?;
        let mut poll = libc::pollfd {
            fd: worker.identity().expect("worker identified").as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result != 0 {
            return Err(io::Error::other(
                "gated worker exited or identity unavailable",
            ));
        }
        Ok(())
    }

    /// Ask the retained worker to enter and verify the manager mount. This
    /// exchanges setup messages only and never opens its payload gate.
    ///
    /// # Safety
    /// All obligations of `retain_gated_worker_once` must remain satisfied;
    /// the authenticated worker must implement the setup-only protocol.
    /// Independent recovery remains required even if this method succeeds.
    /// Monitor and child liveness checks are observations only, not a
    /// continuous execution or recovery authorization barrier.
    pub unsafe fn verify_worker_mount_once(&mut self, timeout: Duration) -> io::Result<()> {
        if self.worker_setup_attempted {
            return Err(io::Error::other("worker setup already attempted"));
        }
        self.worker_setup_attempted = true;
        if timeout.is_zero() || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("worker setup unavailable"));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::other("worker setup deadline overflow"))?;
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        let worker = self
            .gated_worker
            .as_mut()
            .filter(|worker| worker.identity().is_some())
            .ok_or_else(|| io::Error::other("placed worker unavailable"))?;
        let mut status = [0];
        worker
            .channel
            .set_read_timeout(Some(exchange_remaining(deadline)?))?;
        worker.channel.read_exact(&mut status)?;
        if status != *b"R" {
            return Err(io::Error::other("invalid worker readiness"));
        }
        worker
            .channel
            .set_write_timeout(Some(exchange_remaining(deadline)?))?;
        worker.channel.write_all(b"S")?;
        #[cfg(test)]
        if self.worker_setup_kill_after_authorization {
            worker
                .channel
                .set_read_timeout(Some(exchange_remaining(deadline)?))?;
            worker.channel.read_exact(&mut status)?;
            if status != *b"P" {
                return Err(io::Error::other("post-authorization barrier missing"));
            }
            wait_for_test_stop(worker.identity().expect("worker identified"), deadline)?;
            eprintln!("GUARDED_WORKER_POST_AUTHORIZATION_STOP=passed");
            let fd = worker.identity().expect("worker identified").as_raw_fd();
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        worker
            .channel
            .set_read_timeout(Some(exchange_remaining(deadline)?))?;
        worker.channel.read_exact(&mut status)?;
        match status {
            [b'V'] => {}
            [b'N'] => return Err(io::Error::other("worker rejected mount namespace")),
            [b'M'] => return Err(io::Error::other("worker rejected mount root")),
            _ => return Err(io::Error::other("worker mount verification unresolved")),
        }
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        let worker = self.gated_worker.as_ref().expect("worker retained");
        let mut descriptor = libc::pollfd {
            fd: worker.identity().expect("worker identified").as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result != 0 {
            return Err(io::Error::other("worker exited or identity unavailable"));
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        self.worker_setup_succeeded = true;
        Ok(())
    }

    /// Ask the mount-verified worker to prepare its restricted helper while
    /// retaining the execution gate closed. Success is a point-in-time
    /// observation, not authority to execute a payload or release the gate.
    ///
    /// # Safety
    /// All `retain_gated_worker_once` obligations remain in force, including
    /// protected paths, exclusive channels and independent failure recovery.
    pub unsafe fn prepare_worker_helper_once(&mut self, timeout: Duration) -> io::Result<u32> {
        unsafe { self.prepare_worker_helper_inner(timeout, false) }
    }

    /// Prepare a bubblewrap-isolated helper in the retained manager mount.
    /// This does not open the gate, attach an observer, or authorize execution.
    ///
    /// # Safety
    /// All `retain_gated_worker_once` obligations remain in force. The caller
    /// must authenticate bubblewrap and the helper, protect mount and journal
    /// aliases, and retain independent recovery for the complete process tree.
    pub unsafe fn prepare_nested_worker_helper_once(
        &mut self,
        timeout: Duration,
    ) -> io::Result<u32> {
        unsafe { self.prepare_worker_helper_inner(timeout, true) }
    }

    unsafe fn prepare_worker_helper_inner(
        &mut self,
        timeout: Duration,
        nested: bool,
    ) -> io::Result<u32> {
        if self.helper_attempted {
            return Err(io::Error::other("helper preparation already attempted"));
        }
        self.helper_attempted = true;
        if !self.worker_setup_succeeded
            || timeout.is_zero()
            || self.fence_attempted
            || self.guardian_fence_attempted
        {
            return Err(io::Error::other("worker helper preparation unavailable"));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::other("helper preparation deadline overflow"))?;
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        let worker = self
            .gated_worker
            .as_mut()
            .filter(|worker| worker.identity().is_some())
            .ok_or_else(|| io::Error::other("placed worker unavailable"))?;
        worker
            .channel
            .set_write_timeout(Some(exchange_remaining(deadline)?))?;
        worker.channel.write_all(if nested { b"B" } else { b"H" })?;
        let pid = if nested {
            unsafe {
                crate::supervisor_recovery::receive_nested_helper_identity_retaining(
                    &self.cgroup,
                    worker,
                    exchange_remaining(deadline)?,
                    &mut self.helper_descriptors,
                )
            }?
        } else {
            unsafe {
                crate::supervisor_recovery::receive_helper_identity_retaining(
                    &self.cgroup,
                    worker,
                    exchange_remaining(deadline)?,
                    &mut self.helper_descriptors,
                )
            }?
        };
        if nested {
            let gate_fd = unsafe {
                crate::supervisor_recovery::observe_nested_helper_ready(
                    worker,
                    pid,
                    exchange_remaining(deadline)?,
                )
            }?;
            self.nested_helper = Some((pid, gate_fd));
        } else {
            unsafe {
                crate::supervisor_recovery::observe_helper_ready(
                    worker,
                    pid,
                    exchange_remaining(deadline)?,
                )
            }?;
        };
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        self.nested_helper_prepared = nested;
        Ok(pid)
    }

    /// Retain a same-thread tracing owner for an already prepared nested helper.
    /// This does not attach, release the gate, or authorize payload execution.
    ///
    /// # Safety
    /// Authenticate the sender and helper, exclude reapers and descriptor or
    /// cgroup mutation, and retain independent recovery across all outcomes.
    pub unsafe fn take_nested_trace_once(
        &mut self,
    ) -> io::Result<(crate::exec_observation::NestedTracee, i32)> {
        if self.nested_trace_attempted {
            return Err(io::Error::other("nested trace already attempted"));
        }
        self.nested_trace_attempted = true;
        if !self.nested_helper_prepared || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded workspace unavailable"));
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        let (pid, gate_fd) = self
            .nested_helper
            .ok_or_else(|| io::Error::other("nested helper not prepared"))?;
        let identity = self
            .helper_descriptors
            .last()
            .ok_or_else(|| io::Error::other("nested helper identity missing"))?;
        let retained =
            crate::supervisor_transfer::RetainedHelper::duplicate_for_trace(identity.as_fd(), pid)?;
        Ok((
            unsafe { crate::exec_observation::NestedTracee::new(retained) },
            gate_fd,
        ))
    }

    /// Observe the prepared helper at its closed gate while checking retained
    /// participants. An error retains the trace and all recovery authority.
    /// Point-in-time liveness does not authorize release or prove recovery.
    /// An attached tracee can prevent cgroup fencing from completing; on error
    /// the same tracing thread must resolve it before awaiting fence evidence.
    ///
    /// # Safety
    /// Satisfy the obligations of `take_nested_trace_once` and
    /// `observe_nested_gate`, including exclusive same-thread trace ownership,
    /// authenticated participants, and independently retained recovery.
    pub unsafe fn observe_retained_nested_gate(
        &mut self,
        trace: &mut crate::exec_observation::NestedTracee,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe { self.observe_retained_nested_gate_with(trace, timeout, &mut |_| Ok(())) }
    }

    unsafe fn observe_retained_nested_gate_with(
        &mut self,
        trace: &mut crate::exec_observation::NestedTracee,
        timeout: Duration,
        probe: &mut impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.nested_gate_observation_attempted {
            return Err(io::Error::other(
                "nested gate observation already attempted",
            ));
        }
        self.nested_gate_observation_attempted = true;
        if !self.nested_trace_attempted || !self.nested_helper_prepared {
            return Err(io::Error::other("nested trace unavailable"));
        }
        probe(self)?;
        self.custodian_process_live()?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::other("nested observation deadline overflow"))?;
        let (pid, gate_fd) = self
            .nested_helper
            .ok_or_else(|| io::Error::other("nested helper not prepared"))?;
        let writer = self
            .gated_worker
            .as_ref()
            .ok_or_else(|| io::Error::other("gated worker unavailable"))?
            .gate
            .as_ref()
            .ok_or_else(|| io::Error::other("gate unavailable"))?
            .try_clone()?;
        let cgroup = self.cgroup.try_clone()?;
        unsafe {
            crate::supervisor_recovery::observe_nested_gate_with_check(
                &cgroup,
                trace,
                pid,
                gate_fd,
                &writer,
                exchange_remaining(deadline)?,
                &mut || {
                    exchange_remaining(deadline)?;
                    probe(self)?;
                    self.custodian_process_live()?;
                    self.custodian_monitor_live()?;
                    self.watchdog
                        .as_mut()
                        .ok_or_else(|| io::Error::other("watchdog missing"))?
                        .death_monitor_live()?;
                    ensure_manager_live(&self.manager.child)?;
                    ensure_manager_live(
                        self.owner
                            .as_ref()
                            .ok_or_else(|| io::Error::other("owner missing"))?,
                    )?;
                    self.gated_worker_live()
                },
            )
        }?;
        exchange_remaining(deadline)?;
        self.custodian_process_live()?;
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        self.nested_gate_observed = true;
        Ok(())
    }

    /// Attempt a single release of the previously observed nested helper.
    /// An immutable execution intent is persisted before gate transfer or
    /// writing. A successful write is not evidence of execution or continuous
    /// custody. An error retains the manager and trace; any publication or
    /// write failure is unresolved and must not be retried.
    ///
    /// # Safety
    /// Authenticate all participants and executable inputs, protect the gate,
    /// journal, cgroup and mount, exclude competing waiters and writers, and
    /// retain independently supervised recovery across launcher or custodian
    /// death and every outcome. Supply a fresh, nonzero attempt nonce and do
    /// not reuse it across transactions. The caller must fence before
    /// reconciliation. Existing participant checks can race the gate write.
    pub unsafe fn release_observed_nested_gate_once(
        &mut self,
        trace: &crate::exec_observation::NestedTracee,
        attempt_nonce: [u8; 16],
    ) -> io::Result<()> {
        if self.nested_release_attempted {
            return Err(io::Error::other("nested gate release already attempted"));
        }
        self.nested_release_attempted = true;
        if !self.nested_gate_observed || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("observed nested gate unavailable"));
        }
        trace.require_observed_gate()?;
        let (pid, gate_fd) = self
            .nested_helper
            .ok_or_else(|| io::Error::other("nested helper not prepared"))?;
        crate::supervisor_transfer::verify_pidfd_target(&trace.identity(), pid)?;
        self.custodian_process_live()?;
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(&self.manager.child)?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        self.gated_worker_live()?;
        if !self.manager.publication_confirmed
            || self.journal.pending_transition()?.is_some()
            || !matches!(
                self.journal.head_position()?,
                Some(crate::transaction_record::JournalPosition {
                    sequence: 1,
                    record: crate::transaction_record::Record {
                        state: crate::transaction_record::State::Active,
                        ..
                    },
                })
            )
        {
            return Err(io::Error::other("active journal publication not confirmed"));
        }
        let gate = self
            .gated_worker
            .as_ref()
            .and_then(|worker| worker.gate.as_ref())
            .ok_or_else(|| io::Error::other("gate unavailable"))?;
        #[cfg(test)]
        if self.nested_intent_test_fault.is_some() {
            unsafe {
                crate::supervisor_recovery::persist_nested_release_intent_faulted(
                    &self.cgroup,
                    &self.journal,
                    trace,
                    pid,
                    gate_fd,
                    gate,
                    attempt_nonce,
                    self.nested_intent_test_fault,
                )
            }?;
        } else {
            unsafe {
                crate::supervisor_recovery::persist_nested_release_intent(
                    &self.cgroup,
                    &self.journal,
                    trace,
                    pid,
                    gate_fd,
                    gate,
                    attempt_nonce,
                )
            }?;
        }
        #[cfg(not(test))]
        unsafe {
            crate::supervisor_recovery::persist_nested_release_intent(
                &self.cgroup,
                &self.journal,
                trace,
                pid,
                gate_fd,
                gate,
                attempt_nonce,
            )
        }?;
        let worker = self
            .gated_worker
            .as_mut()
            .ok_or_else(|| io::Error::other("gated worker unavailable"))?;
        if self.recovery_owner_supervisor_attempted {
            #[cfg(test)]
            {
                self.nested_gate_transfer_test_attempted = true;
            }
            let gate = worker
                .gate
                .take()
                .ok_or_else(|| io::Error::other("gate unavailable"))?;
            let supervisor = self
                .recovery_owner_supervisor
                .as_ref()
                .ok_or_else(|| io::Error::other("supervisor unavailable"))?;
            if let Err(error) = supervisor.transfer_gate(gate.as_fd()) {
                let _ = supervisor.revoke_gate_request_channel();
                return Err(error);
            }
            drop(gate);
            if let Err(error) = supervisor.request_gate_release() {
                let _ = supervisor.revoke_gate_request_channel();
                return Err(error);
            }
        } else {
            worker
                .gate
                .as_mut()
                .ok_or_else(|| io::Error::other("gate unavailable"))?
                .write_all(b"G")?;
        }
        // Model a write whose effect is possible even though confirmation fails.
        #[cfg(test)]
        if self.nested_release_test_fault {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected post-write failure",
            ));
        }
        self.nested_release_succeeded = true;
        Ok(())
    }

    /// Observe the released helper reaching its exec stop while retaining the
    /// manager, worker, custodian and tracing authority. This does not detach
    /// the tracee, prove payload initialization, or establish continuous custody.
    /// A timeout or liveness failure leaves execution and tracing unresolved;
    /// the caller must retain and explicitly reconcile both handles.
    ///
    /// # Safety
    /// All obligations of `release_observed_nested_gate_once` remain in force.
    /// No other thread or handler may change tracing or consume wait status.
    pub unsafe fn observe_released_nested_exec(
        &mut self,
        trace: &mut crate::exec_observation::NestedTracee,
        timeout: Duration,
    ) -> io::Result<crate::exec_observation::StartEvidence> {
        if self.nested_exec_observation_attempted {
            return Err(io::Error::other(
                "nested exec observation already attempted",
            ));
        }
        self.nested_exec_observation_attempted = true;
        if !self.nested_release_succeeded || !self.nested_gate_observed {
            return Err(io::Error::other("nested release was not confirmed"));
        }
        if self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("nested execution is being fenced"));
        }
        let (pid, _) = self
            .nested_helper
            .ok_or_else(|| io::Error::other("nested helper not prepared"))?;
        crate::supervisor_transfer::verify_pidfd_target(&trace.identity(), pid)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid exec timeout"))?;
        let evidence = trace.wait_for_exec_with_check(timeout, &mut || {
            #[cfg(test)]
            if let Some(action) = self.nested_exec_test_action.take() {
                if matches!(action, NestedExecTestAction::Timeout) {
                    std::thread::sleep(timeout.saturating_add(Duration::from_millis(10)));
                } else {
                    let identity = match action {
                        NestedExecTestAction::KillCustodian => {
                            self.custodian_identity.as_ref().unwrap().as_fd()
                        }
                        NestedExecTestAction::KillManager => self.manager.child.identity().as_fd(),
                        NestedExecTestAction::KillOwner => {
                            self.owner.as_ref().unwrap().identity().as_fd()
                        }
                        NestedExecTestAction::KillWorker => {
                            self.gated_worker.as_ref().unwrap().identity().unwrap()
                        }
                        NestedExecTestAction::Timeout => unreachable!(),
                    };
                    let result = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            identity.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        )
                    };
                    if result != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let mut watched = libc::pollfd {
                        fd: identity.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    if unsafe { libc::poll(&mut watched, 1, 2000) } <= 0 {
                        return Err(io::Error::other(
                            "injected participant death was not observed",
                        ));
                    }
                }
            }
            exchange_remaining(deadline)?;
            #[cfg(test)]
            if self.nested_exec_monitor_fault {
                return Err(io::Error::other("injected exec monitor failure"));
            }
            self.custodian_process_live()?;
            self.custodian_monitor_live()?;
            self.watchdog
                .as_mut()
                .ok_or_else(|| io::Error::other("watchdog missing"))?
                .death_monitor_live()?;
            ensure_manager_live(&self.manager.child)?;
            ensure_manager_live(
                self.owner
                    .as_ref()
                    .ok_or_else(|| io::Error::other("owner missing"))?,
            )?;
            self.gated_worker_live()
        })?;
        Ok(evidence)
    }

    /// Observe the gate, attempt release once, and observe the kernel exec
    /// transition while retaining this manager and the caller-owned trace.
    /// Success leaves the tracee stopped; errors require explicit recovery.
    /// Timeout is shared across the bounded observation steps, but does not
    /// bound arbitrary filesystem or kernel operations during gate release.
    ///
    /// # Safety
    /// The caller must meet all obligations of `observe_retained_nested_gate`,
    /// `release_observed_nested_gate_once` and `observe_released_nested_exec`,
    /// retain independent recovery, and preserve same-thread trace ownership.
    /// Neither success nor failure proves continuous custody or quiescence.
    pub unsafe fn observe_guarded_nested_exec_once(
        &mut self,
        trace: &mut crate::exec_observation::NestedTracee,
        attempt_nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<crate::exec_observation::StartEvidence, GuardedExecError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or_else(|| GuardedExecError {
                stage: GuardedExecStage::ObserveGate,
                error: io::Error::new(io::ErrorKind::InvalidInput, "invalid guarded exec timeout"),
            })?;
        let remaining = exchange_remaining(deadline).map_err(|error| GuardedExecError {
            stage: GuardedExecStage::ObserveGate,
            error,
        })?;
        unsafe { self.observe_retained_nested_gate(trace, remaining) }.map_err(|error| {
            GuardedExecError {
                stage: GuardedExecStage::ObserveGate,
                error,
            }
        })?;
        exchange_remaining(deadline).map_err(|error| GuardedExecError {
            stage: GuardedExecStage::ReleaseGate,
            error,
        })?;
        unsafe { self.release_observed_nested_gate_once(trace, attempt_nonce) }.map_err(
            |error| GuardedExecError {
                stage: GuardedExecStage::ReleaseGate,
                error,
            },
        )?;
        let remaining = exchange_remaining(deadline).map_err(|error| GuardedExecError {
            stage: GuardedExecStage::ObserveExec,
            error,
        })?;
        unsafe { self.observe_released_nested_exec(trace, remaining) }.map_err(|error| {
            GuardedExecError {
                stage: GuardedExecStage::ObserveExec,
                error,
            }
        })
    }

    fn custodian_process_live(&self) -> io::Result<()> {
        let identity = self
            .custodian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian identity missing"))?;
        let mut watched = libc::pollfd {
            fd: identity.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut watched, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result != 0 {
            return Err(io::Error::other("custodian exited or identity unavailable"));
        }
        Ok(())
    }

    /// Attempt bounded termination and reaping of the retained worker only.
    /// Closing its gate writer does not prove helper or descendant fencing;
    /// retained helper descriptors and cgroup authority remain with the caller.
    /// Failure preserves the worker for recovery.
    pub fn fence_gated_worker(&mut self, timeout: Duration) -> io::Result<()> {
        let worker = self
            .gated_worker
            .as_mut()
            .ok_or_else(|| io::Error::other("gated worker unavailable"))?;
        if let Some(identity) = worker.identity() {
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    identity.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        } else {
            match worker.child.kill() {
                Ok(()) => {}
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                Err(error) => return Err(error),
            }
        }
        let started = Instant::now();
        loop {
            if worker.child.try_wait()?.is_some() {
                self.gated_worker = None;
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "gated worker reap timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Attempt one manager publication through the retained no-journal owner.
    /// Every error is unresolved and consumes the attempt; success is only an
    /// observed response and does not authorize payload execution or recovery.
    ///
    /// # Safety
    /// Authenticate and protect all participants, channels, cgroup and journal
    /// aliases; exclude every competing writer and retain independent recovery
    /// across all failures, including launcher, monitor and custodian death.
    /// Observed liveness is not a continuous custody or authorization barrier.
    pub unsafe fn exchange_retained_intent_once(
        &mut self,
        intent: &crate::transaction_record::TransitionIntent,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.retained_exchange_attempted {
            return Err(io::Error::other("retained intent already attempted"));
        }
        self.retained_exchange_attempted = true;
        intent.validate()?;
        if timeout.is_zero() || timeout > Duration::from_secs(8) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "intent timeout must be at most 8 seconds",
            ));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::other("intent deadline overflow"))?;
        if !self.preparation_succeeded
            || !self.handed_off
            || self.fence_attempted
            || self.guardian_fence_attempted
        {
            return Err(io::Error::other("guarded workspace unavailable"));
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        ensure_manager_live(
            self.owner
                .as_ref()
                .ok_or_else(|| io::Error::other("owner missing"))?,
        )?;
        let bootstrap = self
            .owner_bootstrap
            .as_mut()
            .ok_or_else(|| io::Error::other("owner bootstrap missing"))?;
        bootstrap.set_read_timeout(Some(exchange_remaining(deadline)?))?;
        bootstrap.set_write_timeout(Some(exchange_remaining(deadline)?))?;
        let mut status = [0];
        bootstrap.read_exact(&mut status)?;
        if status != *b"R" {
            return Err(io::Error::other("invalid owner readiness"));
        }
        if let Some(sender) = self.owner_custodian_sender.as_ref() {
            sender.set_write_timeout(Some(exchange_remaining(deadline)?))?;
            let custodian = self
                .custodian_identity
                .as_ref()
                .ok_or_else(|| io::Error::other("custodian identity missing"))?;
            crate::supervisor_transfer::send_descriptor(sender, custodian.as_fd())?;
            bootstrap.set_read_timeout(Some(exchange_remaining(deadline)?))?;
            bootstrap.read_exact(&mut status)?;
            if status != *b"C" {
                return Err(io::Error::other("invalid custodian readiness"));
            }
        }
        #[cfg(test)]
        if self.retained_exchange_fault == Some(RetainedExchangeFault::CustodianBeforeIntent) {
            self.custodian_identity.as_ref().unwrap().kill()?;
            self.custodian_loss_evidence(exchange_remaining(deadline)?)?;
        }
        self.custodian_monitor_live()?;
        #[cfg(test)]
        if self.retained_exchange_fault == Some(RetainedExchangeFault::OwnerStall) {
            let owner = self.owner.as_ref().expect("owner retained");
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    owner.identity().as_fd().as_raw_fd(),
                    libc::SIGSTOP,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            wait_for_test_stop(owner.identity().as_fd(), deadline)?;
        }
        #[cfg(test)]
        if self.retained_exchange_fault == Some(RetainedExchangeFault::ManagerStall) {
            let manager = &self.manager.child;
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    manager.identity().as_fd().as_raw_fd(),
                    libc::SIGSTOP,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            wait_for_test_stop(manager.identity().as_fd(), deadline)?;
        }
        let responder = self
            .owner_responder
            .as_ref()
            .ok_or_else(|| io::Error::other("private responder missing"))?;
        unsafe {
            self.manager
                .begin_active_response_with_deadline(responder, &self.cgroup, deadline)
        }?;
        self.owner_responder = None;
        let bootstrap = self.owner_bootstrap.as_mut().expect("bootstrap retained");
        let encoded = serde_json::to_vec(intent).map_err(io::Error::other)?;
        let mut written = 0;
        while written < encoded.len() {
            bootstrap.set_write_timeout(Some(exchange_remaining(deadline)?))?;
            #[cfg(test)]
            let end = if self.retained_exchange_fault == Some(RetainedExchangeFault::PartialWrite) {
                1
            } else {
                encoded.len()
            };
            #[cfg(not(test))]
            let end = encoded.len();
            match bootstrap.write(&encoded[written..end]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "owner bootstrap closed",
                    ));
                }
                Ok(count) => {
                    written += count;
                    #[cfg(test)]
                    if self.retained_exchange_fault == Some(RetainedExchangeFault::PartialWrite) {
                        bootstrap.shutdown(Shutdown::Write)?;
                        return Err(io::Error::other("injected partial bootstrap write"));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        bootstrap.shutdown(Shutdown::Write)?;
        bootstrap.set_read_timeout(Some(exchange_remaining(deadline)?))?;
        bootstrap.read_exact(&mut status)?;
        if status != *b"L" {
            return Err(io::Error::other("owner write-denial observation missing"));
        }
        #[cfg(test)]
        if self.retained_exchange_fault == Some(RetainedExchangeFault::MonitorLoss) {
            let identity = self
                .custodian_identity
                .as_ref()
                .expect("custodian retained");
            identity.kill()?;
            observe_custodian_exit(&identity.as_fd().try_clone_to_owned()?)?;
            self.custodian_loss_evidence(exchange_remaining(deadline)?)?;
            return Err(io::Error::other("custodian lost during exchange"));
        }
        bootstrap.set_read_timeout(Some(exchange_remaining(deadline)?))?;
        bootstrap.read_exact(&mut status)?;
        if status != *b"O" {
            return Err(io::Error::other("owner intent response unresolved"));
        }
        #[cfg(test)]
        if self.retained_exchange_fault == Some(RetainedExchangeFault::LostAck) {
            self.manager.child.kill()?;
            self.manager.child.wait(exchange_remaining(deadline)?)?;
            return Err(io::Error::other("injected lost manager acknowledgment"));
        }
        let mut eof = [0];
        bootstrap.set_read_timeout(Some(exchange_remaining(deadline)?))?;
        if bootstrap.read(&mut eof)? != 0 {
            return Err(io::Error::other("unexpected owner response bytes"));
        }
        self.manager
            .channel
            .set_read_timeout(Some(exchange_remaining(deadline)?))?;
        self.manager.publication_confirmation_attempted = true;
        let count = unsafe {
            libc::recv(
                self.manager.channel.as_raw_fd(),
                status.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count != 1 || status != *b"S" {
            return Err(io::Error::other("manager publication unresolved"));
        }
        self.custodian_monitor_live()?;
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        ensure_manager_live(self.owner.as_ref().expect("owner retained"))?;
        self.manager.publication_confirmed = true;
        Ok(())
    }

    /// Recover the raw child when pidfd acquisition failed. The caller must
    /// retain wait ownership and independently resolve its lifecycle; the
    /// bootstrap stream remains retained here and cannot deliver an intent.
    pub fn take_unidentified_no_journal_owner(&mut self) -> Option<Child> {
        self.owner_without_identity.take()
    }

    /// Retain the independent custodian and exact child identity. Its initial
    /// readiness is not continuous supervision and cannot authorize intent or
    /// payload delivery. Every post-spawn error retains the custodian here.
    ///
    /// # Safety
    /// Authenticate executables, cgroup and all retained identities; protect
    /// every channel and journal alias; exclude migration and competing waiters;
    /// independently fence and recover on any participant or launcher death.
    pub unsafe fn retain_custodian_once(
        &mut self,
        executable: &Path,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe { self.retain_custodian_inner(executable, None, None, timeout) }
    }

    /// Retain the custodian with a protected status-only reconnection listener.
    ///
    /// # Safety
    /// Satisfy `retain_custodian_once` and protect/authenticate the listener
    /// and clients. The status never authorizes recovery or execution.
    pub unsafe fn retain_custodian_with_status_once(
        &mut self,
        executable: &Path,
        listener: &std::os::unix::net::UnixListener,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe { self.retain_custodian_inner(executable, Some(listener), None, timeout) }
    }

    /// Retain a protected, prearranged recovery transfer endpoint. Receipt
    /// conveys descriptors only, never recovery or execution authority.
    ///
    /// # Safety
    /// Satisfy `retain_custodian_with_status_once`, authenticate the separate
    /// recovery process and both endpoints, protect all aliases and separately
    /// fence every possible writer before any recovery operation.
    pub unsafe fn retain_custodian_with_recovery_once(
        &mut self,
        executable: &Path,
        listener: &std::os::unix::net::UnixListener,
        handoff: &std::os::unix::net::UnixDatagram,
        nonce: [u8; 16],
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe {
            self.retain_custodian_inner(executable, Some(listener), Some((handoff, nonce)), timeout)
        }
    }

    unsafe fn retain_custodian_inner(
        &mut self,
        executable: &Path,
        listener: Option<&std::os::unix::net::UnixListener>,
        handoff: Option<(&std::os::unix::net::UnixDatagram, [u8; 16])>,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.custodian_attempted {
            return Err(io::Error::other("custodian launch already attempted"));
        }
        self.custodian_attempted = true;
        if !self.handed_off || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded manager unavailable"));
        }
        let manager = self.manager.child.identity().as_fd().try_clone_to_owned()?;
        let guardian = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| io::Error::other("identified owner missing"))?
            .identity()
            .as_fd()
            .try_clone_to_owned()?;
        let watchdog = self
            .watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?;
        watchdog.death_monitor_live()?;
        let watchdog_identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(watchdog.child_mut()) }?;
        let watchdog = watchdog_identity.as_fd().try_clone_to_owned()?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let launcher = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        let identities = crate::recovery_custodian::MonitoredIdentities {
            manager: &manager,
            guardian: &guardian,
            launcher: &launcher,
            owner: &owner,
            watchdog: &watchdog,
        };
        let started = unsafe {
            if let (Some(listener), Some((handoff, nonce))) = (listener, handoff) {
                crate::recovery_custodian::CustodianProcess::spawn_with_recovery_handoff(
                    executable,
                    &self.cgroup,
                    &identities,
                    &self.journal,
                    listener,
                    handoff,
                    nonce,
                    timeout,
                )
            } else if let Some(listener) = listener {
                crate::recovery_custodian::CustodianProcess::spawn_with_journal_descriptors_status(
                    executable,
                    &self.cgroup,
                    &identities,
                    &self.journal,
                    listener,
                    timeout,
                )
            } else {
                crate::recovery_custodian::CustodianProcess::spawn_with_journal_descriptors(
                    executable,
                    &self.cgroup,
                    &identities,
                    &self.journal,
                    timeout,
                )
            }
        };
        #[cfg(test)]
        let started = if self.custodian_fail_after_spawn {
            started.and_then(|process| {
                Err(Box::new(
                    crate::recovery_custodian::StartError::AfterSpawn {
                        error: io::Error::other("injected post-spawn readiness failure"),
                        process,
                    },
                ))
            })
        } else {
            started
        };
        let process = match started {
            Ok(process) => process,
            Err(error) => match *error {
                crate::recovery_custodian::StartError::BeforeSpawn(error) => return Err(error),
                crate::recovery_custodian::StartError::AfterSpawn { error, mut process } => {
                    // Closing the sole endpoint wakes any started custodian;
                    // retaining the child does not imply fencing succeeded.
                    drop(process.take_control());
                    self.custodian = Some(process);
                    return Err(error);
                }
            },
        };
        self.custodian = Some(process);
        // Take control before pidfd acquisition: any subsequent error closes
        // the only endpoint while the custodian child itself remains retained.
        let control = self
            .custodian
            .as_mut()
            .expect("custodian retained")
            .take_control()?;
        let identity = unsafe {
            self.custodian
                .as_ref()
                .expect("custodian retained")
                .identity()
        }?;
        self.custodian_identity = Some(identity);
        #[cfg(test)]
        if self.custodian_die_before_monitor {
            let identity = self.custodian_identity.as_ref().expect("identity retained");
            identity.kill()?;
            observe_custodian_exit(&identity.as_fd().try_clone_to_owned()?)?;
        }
        self.watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_monitor_live()?;
        unsafe { self.install_custodian_monitor_once(control, timeout) }?;
        self.custodian_monitor_live()?;
        Ok(())
    }

    /// Borrow the exact retained custodian identity for independent monitoring.
    pub fn custodian_identity(&self) -> Option<BorrowedFd<'_>> {
        self.custodian_identity
            .as_ref()
            .map(|identity| identity.as_fd())
    }

    /// Retain a separate supervisor that fences the launcher and all known
    /// writers when the recovery owner, custodian, or another participant dies.
    /// This does not authorize execution or establish exclusive journal custody.
    ///
    /// # Safety
    /// Authenticate and protect the executable, identities, journal and cgroup;
    /// exclude migration, unknown writers and competing waiters. Independently
    /// handle loss of this supervisor and every ambiguous startup outcome.
    pub unsafe fn retain_recovery_owner_supervisor_once(
        &mut self,
        executable: &Path,
        recovery_owner: &OwnedFd,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.recovery_owner_supervisor_attempted {
            return Err(io::Error::other(
                "recovery owner supervisor already attempted",
            ));
        }
        if self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded manager unavailable"));
        }
        self.custodian_monitor_live()?;
        self.recovery_owner_supervisor_attempted = true;
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        let manager = self.manager.child.identity().as_fd().try_clone_to_owned()?;
        let guardian = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| io::Error::other("owner identity missing"))?
            .identity()
            .as_fd()
            .try_clone_to_owned()?;
        let watchdog = unsafe {
            crate::pidfd_lifecycle::ChildIdentity::open(
                self.watchdog
                    .as_mut()
                    .ok_or_else(|| io::Error::other("watchdog missing"))?
                    .child_mut(),
            )
        }?
        .as_fd()
        .try_clone_to_owned()?;
        let custodian = self
            .custodian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let launcher = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let identities = crate::recovery_custodian::MonitoredIdentities {
            manager: &manager,
            guardian: &guardian,
            launcher: &launcher,
            owner: &owner,
            watchdog: &watchdog,
        };
        let started = unsafe {
            crate::recovery_custodian::CustodianProcess::spawn_owner_supervisor(
                executable,
                &self.cgroup,
                &identities,
                &[recovery_owner, &custodian],
                &self.journal,
                timeout,
            )
        };
        match started {
            Ok(process) => self.recovery_owner_supervisor = Some(process),
            Err(error) => match *error {
                crate::recovery_custodian::StartError::BeforeSpawn(error) => return Err(error),
                crate::recovery_custodian::StartError::AfterSpawn { error, process } => {
                    let _ = process.shutdown_control();
                    self.recovery_owner_supervisor = Some(process);
                    return Err(error);
                }
            },
        }
        if let Err(error) = unsafe { self.install_owner_supervisor_monitor(timeout) } {
            if let Some(process) = &self.recovery_owner_supervisor {
                let _ = process.shutdown_control();
            }
            return Err(error);
        }
        self.recovery_owner_supervisor_live()?;
        Ok(())
    }

    unsafe fn install_owner_supervisor_monitor(&mut self, timeout: Duration) -> io::Result<()> {
        if timeout.is_zero() {
            return Err(io::Error::other("zero owner supervisor timeout"));
        }
        let process = self
            .recovery_owner_supervisor
            .as_ref()
            .ok_or_else(|| io::Error::other("recovery owner supervisor missing"))?;
        let supervisor = unsafe { process.identity() }?
            .as_fd()
            .try_clone_to_owned()?;
        match crate::recovery_supervision::wait_exited(&supervisor, Duration::ZERO) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => (),
            Ok(()) => return Err(io::Error::other("owner supervisor exited during startup")),
            Err(error) => return Err(error),
        }
        let watcher = supervisor.try_clone()?;
        let manager = self.manager.child.identity().as_fd().try_clone_to_owned()?;
        let guardian = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| io::Error::other("owner identity missing"))?
            .identity()
            .as_fd()
            .try_clone_to_owned()?;
        let watchdog = unsafe {
            crate::pidfd_lifecycle::ChildIdentity::open(
                self.watchdog
                    .as_mut()
                    .ok_or_else(|| io::Error::other("watchdog missing"))?
                    .child_mut(),
            )
        }?
        .as_fd()
        .try_clone_to_owned()?;
        let retained = unsafe {
            crate::recovery_supervision::RetainedCustodianSet::new(
                supervisor,
                manager,
                guardian,
                owner,
                watchdog,
                self.cgroup.try_clone()?,
            )
        };
        let control = self
            .recovery_owner_supervisor
            .as_mut()
            .expect("supervisor retained")
            .clone_and_release_control()?;
        let thread_control = match control.try_clone() {
            Ok(control) => control,
            Err(error) => {
                let _ = control.shutdown(std::net::Shutdown::Both);
                return Err(error);
            }
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        let started = std::thread::Builder::new()
            .name("owner-supervisor-loss-monitor".into())
            .spawn(move || {
                let _control = thread_control;
                let observation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    observe_custodian_exit(&watcher)
                }))
                .unwrap_or_else(|_| Err(io::Error::other("owner supervisor monitor panicked")));
                let fencing = unsafe { retained.fence_after_custodian_loss(timeout) };
                let _ = sender.send(CustodianLossEvidence {
                    observation,
                    fencing,
                });
            });
        if let Err(error) = started {
            let _ = control.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
        drop(control);
        self.recovery_owner_supervisor_monitor = Some(receiver);
        Ok(())
    }

    /// Retain the observation and fencing result after supervisor loss.
    /// Failure, timeout and success are not execution or recovery authority.
    pub fn recovery_owner_supervisor_loss_evidence(
        &mut self,
        timeout: Duration,
    ) -> io::Result<&CustodianLossEvidence> {
        if self.recovery_owner_supervisor_evidence.is_none() {
            let receiver = self
                .recovery_owner_supervisor_monitor
                .as_ref()
                .ok_or_else(|| io::Error::other("owner supervisor monitor unavailable"))?;
            self.recovery_owner_supervisor_evidence = Some(
                receiver
                    .recv_timeout(timeout)
                    .map_err(|error| match error {
                        mpsc::RecvTimeoutError::Timeout => io::Error::new(
                            io::ErrorKind::TimedOut,
                            "owner supervisor monitor did not report",
                        ),
                        mpsc::RecvTimeoutError::Disconnected => {
                            io::Error::other("owner supervisor monitor disconnected")
                        }
                    })?,
            );
        }
        Ok(self
            .recovery_owner_supervisor_evidence
            .as_ref()
            .expect("evidence retained"))
    }

    fn recovery_owner_supervisor_live(&mut self) -> io::Result<()> {
        if !self.recovery_owner_supervisor_attempted {
            return Ok(());
        }
        if self.recovery_owner_supervisor_evidence.is_some() {
            return Err(io::Error::other("owner supervisor loss already observed"));
        }
        let receiver = self
            .recovery_owner_supervisor_monitor
            .as_ref()
            .ok_or_else(|| io::Error::other("owner supervisor monitor unavailable"))?;
        match receiver.try_recv() {
            Err(TryRecvError::Empty) => Ok(()),
            Err(TryRecvError::Disconnected) => {
                Err(io::Error::other("owner supervisor monitor disconnected"))
            }
            Ok(evidence) => {
                self.recovery_owner_supervisor_evidence = Some(evidence);
                Err(io::Error::other("owner supervisor loss already observed"))
            }
        }
    }

    /// Continuously watch the retained custodian and fence retained processes on
    /// death or observation failure. This launcher-owned thread is diagnostic:
    /// its loss, launcher loss and journal reconciliation require independent
    /// recovery and it cannot authorize delivery of an intent or payload.
    /// An unwinding panic during observation attempts fencing, but aborts,
    /// panics during fencing itself and launcher death are not covered.
    ///
    /// # Safety
    /// Authenticate all distinct identities and cgroup handles, prevent cgroup
    /// migration, exclude other reapers, protect journal aliases and retain
    /// independent recovery throughout startup and every failure outcome.
    unsafe fn install_custodian_monitor_once(
        &mut self,
        control: UnixStream,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.custodian_monitor_attempted || timeout.is_zero() {
            return Err(io::Error::other(
                "custodian monitor already attempted or invalid",
            ));
        }
        self.custodian_monitor_attempted = true;
        if self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded manager already fenced"));
        }
        let custodian = self
            .custodian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let watcher = custodian.try_clone()?;
        let manager = self.manager.child.identity().as_fd().try_clone_to_owned()?;
        let guardian = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity missing"))?
            .as_fd()
            .try_clone_to_owned()?;
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| io::Error::other("owner identity missing"))?
            .identity()
            .as_fd()
            .try_clone_to_owned()?;
        let watchdog = self
            .watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?;
        watchdog.death_monitor_live()?;
        let watchdog =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(watchdog.child_mut()) }?
                .as_fd()
                .try_clone_to_owned()?;
        self.journal.verify_cgroup_identity(&self.cgroup)?;
        let group = self.cgroup.try_clone()?;
        let retained = unsafe {
            crate::recovery_supervision::RetainedCustodianSet::new(
                custodian, manager, guardian, owner, watchdog, group,
            )
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        #[cfg(test)]
        let fault = self.custodian_monitor_fault.take();
        #[cfg(test)]
        let after_observation_disconnect = self.custodian_after_observation_disconnect.take();
        #[cfg(test)]
        let before_observe_fault = self.custodian_monitor_before_observe_fault.take();
        #[cfg(test)]
        if self.custodian_monitor_fail_spawn {
            return Err(io::Error::other("injected custodian monitor spawn failure"));
        }
        std::thread::Builder::new()
            .name("custodian-loss-monitor".into())
            .spawn(move || {
                let _control = control;
                #[cfg(test)]
                if let Some(resume) = before_observe_fault {
                    let _ = resume.recv();
                    return;
                }
                let observation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let result = observe_custodian_exit(&watcher);
                    #[cfg(test)]
                    if let Some(resume) = fault {
                        let _ = resume.recv();
                        panic!("injected monitor failure after observation");
                    }
                    result
                }))
                .unwrap_or_else(|_| Err(io::Error::other("custodian monitor panicked")));
                #[cfg(test)]
                if let Some(resume) = after_observation_disconnect {
                    let _ = resume.recv();
                    return;
                }
                // SAFETY: caller authenticates and protects the retained handles.
                let fencing = unsafe { retained.fence_after_custodian_loss(timeout) };
                let _ = sender.send(CustodianLossEvidence {
                    observation,
                    fencing,
                });
            })?;
        self.custodian_monitor = Some(receiver);
        Ok(())
    }

    /// Wait for and retain the actual observation and fencing result. Timeout
    /// or monitor disconnection is unresolved, not evidence of fencing.
    pub fn custodian_loss_evidence(
        &mut self,
        timeout: Duration,
    ) -> io::Result<&CustodianLossEvidence> {
        if self.custodian_evidence.is_none() {
            let receiver = self
                .custodian_monitor
                .as_ref()
                .ok_or_else(|| io::Error::other("custodian monitor unavailable"))?;
            self.custodian_evidence =
                Some(
                    receiver
                        .recv_timeout(timeout)
                        .map_err(|error| match error {
                            mpsc::RecvTimeoutError::Timeout => io::Error::new(
                                io::ErrorKind::TimedOut,
                                "custodian monitor did not report",
                            ),
                            mpsc::RecvTimeoutError::Disconnected => {
                                io::Error::other("custodian monitor disconnected")
                            }
                        })?,
                );
        }
        Ok(self.custodian_evidence.as_ref().expect("evidence retained"))
    }

    /// Check only current channel state. An empty channel does not establish
    /// that observation has started, cannot exclude a later failure and must
    /// never be used as a readiness or execution authorization barrier.
    pub fn custodian_monitor_live(&mut self) -> io::Result<()> {
        self.recovery_owner_supervisor_live()?;
        if self.custodian_evidence.is_some() {
            return Err(io::Error::other("custodian loss already observed"));
        }
        let receiver = self
            .custodian_monitor
            .as_ref()
            .ok_or_else(|| io::Error::other("custodian monitor unavailable"))?;
        match receiver.try_recv() {
            Err(TryRecvError::Empty) => Ok(()),
            Err(TryRecvError::Disconnected) => {
                Err(io::Error::other("custodian monitor disconnected"))
            }
            Ok(evidence) => {
                self.custodian_evidence = Some(evidence);
                Err(io::Error::other("custodian loss already observed"))
            }
        }
    }

    /// Fence and reap the retained owner without discarding it on failure.
    /// This does not fence any other journal writer or its descendants.
    pub fn fence_no_journal_owner(&mut self, timeout: Duration) -> io::Result<()> {
        self.fence_no_journal_owner_with(
            timeout,
            |owner| owner.kill(),
            |owner, timeout| owner.wait(timeout).map(|_| ()),
        )
    }

    fn fence_no_journal_owner_with(
        &mut self,
        timeout: Duration,
        kill: impl FnOnce(&OwnedChild) -> io::Result<()>,
        wait: impl FnOnce(&mut OwnedChild, Duration) -> io::Result<()>,
    ) -> io::Result<()> {
        let owner = self
            .owner
            .as_mut()
            .ok_or_else(|| io::Error::other("identified owner unavailable"))?;
        if let Err(error) = kill(owner) {
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        wait(owner, timeout)?;
        self.owner = None;
        self.owner_fenced = true;
        self.owner_bootstrap = None;
        self.owner_responder = None;
        self.owner_custodian_sender = None;
        Ok(())
    }

    unsafe fn spawn_no_journal_child(
        &mut self,
        executable: &Path,
        channel: &UnixStream,
        bootstrap: &UnixStream,
        target: &Path,
        mode: crate::manager_observer_composition::OwnerMode<'_>,
    ) -> io::Result<Child> {
        if !self.handed_off || self.fence_attempted || self.guardian_fence_attempted {
            return Err(io::Error::other("guarded manager unavailable"));
        }
        self.watchdog
            .as_mut()
            .ok_or_else(|| io::Error::other("watchdog missing"))?
            .death_monitor_live()?;
        let guardian = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity missing"))?;
        unsafe {
            crate::manager_observer_composition::spawn(
                executable,
                &mut self.manager,
                guardian.as_fd(),
                channel,
                bootstrap,
                target,
                mode,
            )
        }
    }

    /// Attempt to fence the exact manager and associated cgroup even when
    /// handoff is ambiguous. Any failure is terminal and retains authority.
    ///
    /// # Safety
    /// Protect all journal and cgroup paths and aliases, prevent migration and
    /// competing reapers or writers, and retain independent recovery if this
    /// process or either monitor dies. This does not authorize journal writes,
    /// payload execution, cleanup or release of retained authority.
    pub unsafe fn fence_once(&mut self, timeout: Duration) -> io::Result<()> {
        if self.fence_attempted {
            return Err(io::Error::other("manager fencing already attempted"));
        }
        self.fence_attempted = true;
        let worker = if self.gated_worker.is_some() {
            self.fence_gated_worker(timeout)
        } else {
            Ok(())
        };
        let association = self.journal.verify_cgroup_identity(&self.cgroup);
        let signal = self.manager.child.kill();
        let cleanup = match &association {
            Ok(()) => self.cgroup.terminate_and_wait(timeout),
            Err(error) => Err(io::Error::new(
                error.kind(),
                "cgroup association unresolved",
            )),
        };
        let exited = self.manager.child.wait(timeout);
        if let Err(error) = signal {
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        worker?;
        association?;
        cleanup?;
        exited?;
        self.helper_descriptors.clear();
        self.fenced = true;
        Ok(())
    }

    /// Attempt to stop the exact guardian which retained a duplicate lock.
    /// Failure remains unresolved and retains every handle. Even success does
    /// not exclude unknown lock holders or authorize journal recovery.
    ///
    /// # Safety
    /// Authenticate the retained child and pidfd, exclude all other waiters
    /// and reapers, protect journal paths and all other writers, and retain
    /// independent recovery across manager, guardian, watchdog or launcher
    /// death. The caller must independently fence any additional writers.
    pub unsafe fn fence_guardian_once(&mut self, timeout: Duration) -> io::Result<()> {
        if self.guardian_fence_attempted || timeout.is_zero() {
            return Err(io::Error::other(
                "guardian fence unavailable or already attempted",
            ));
        }
        self.guardian_fence_attempted = true;
        let guardian = self
            .guardian
            .as_mut()
            .ok_or_else(|| io::Error::other("guardian unavailable"))?;
        let identity = self
            .guardian_identity
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity unavailable"))?;
        match identity.kill() {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
        identity.wait(guardian.child_mut(), timeout)?;
        self.guardian_fenced = true;
        Ok(())
    }

    /// Resolve an independently authenticated transition after the tracked
    /// manager, cgroup, and retained guardian have been fenced. This does not
    /// fence the owner, watchdog, or unknown writers, establish outcome, or
    /// authorize cleanup. Once fencing preconditions hold, an attempted
    /// resolution consumes the handle even on error and retains authority.
    ///
    /// # Safety
    /// Maintain all `fence_once` and `fence_guardian_once` obligations,
    /// independently fence every other writer, authenticate the journal and
    /// expected intent, and resolve its represented operation and all earlier
    /// ambiguous publications. Protect all paths and aliases through the
    /// attempt and retain independent recovery on every error or owner loss.
    /// Observation alone is not recovery authority.
    pub unsafe fn resolve_fenced_intent_once(
        &mut self,
        expected: &crate::transaction_record::TransitionIntent,
    ) -> io::Result<crate::transaction_record::InterruptedTransition> {
        if self.recovery_attempted
            || !self.fenced
            || (self.guardian.is_some() && !self.guardian_fenced)
            || (self.owner_attempted && !self.owner_fenced)
        {
            return Err(io::Error::other(
                "manager, guardian, or attempted owner not fenced, or recovery already attempted",
            ));
        }
        self.recovery_attempted = true;
        unsafe { self.journal.resolve_pending_transition(expected) }
    }
}

fn send_status(channel: &UnixDatagram) -> io::Result<()> {
    if channel.send(b"M")? != 1 {
        return Err(io::Error::other("incomplete manager status"));
    }
    Ok(())
}

fn send_root(channel: &UnixDatagram, root: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    crate::supervisor_transfer::send_descriptor(channel, root)
}

impl ManagerProcess {
    /// Spawn a manager waiting on a private preconnected gate. No journal lock
    /// or payload authority is transferred to it.
    ///
    /// # Safety
    /// Authenticate the executable and all paths, protect all channel copies,
    /// exclude other journal writers and child waiters, and retain independent
    /// recovery for every error and manager death. Protect procfs and the
    /// manager namespace and target against replacement, prevent SIGCHLD
    /// auto-reaping and all external waiters throughout observation. This is
    /// not a sandbox or proof of a constructed mount.
    pub unsafe fn spawn(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        unsafe { Self::spawn_inner(executable, paths, timeout, false, false, false) }
    }

    /// Spawn a manager waiting for an independently guarded journal lock.
    ///
    /// # Safety
    /// Satisfy the spawn contract and establish guardian custody and fencing
    /// before transferring the journal descriptor.
    pub unsafe fn spawn_managed(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        unsafe { Self::spawn_inner(executable, paths, timeout, true, false, false) }
    }

    /// Spawn a manager for a guardian-held, already initialized journal.
    ///
    /// # Safety
    /// Satisfy `spawn_managed` and `StorageManager::from_initialized_journal`.
    /// The caller must fence all writers on any ambiguous handoff.
    pub unsafe fn spawn_initialized(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        unsafe { Self::spawn_inner(executable, paths, timeout, true, true, false) }
    }

    /// Spawn a manager that opens its own pristine journal without inheriting
    /// a journal descriptor. Readiness is an observation, not authorization.
    ///
    /// # Safety
    /// Satisfy the spawn contract, protect all journal paths and exclude every
    /// existing writer and descriptor alias. Independently supervise and
    /// recover from child or launcher death; an advisory lock is not fencing.
    pub unsafe fn spawn_self_owned(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        unsafe { Self::spawn_inner(executable, paths, timeout, true, false, true) }
    }

    unsafe fn spawn_inner(
        executable: &Path,
        paths: &ManagerPaths<'_>,
        timeout: Duration,
        managed: bool,
        initialized: bool,
        self_owned: bool,
    ) -> Result<Self, StartError> {
        if timeout.is_zero()
            || !executable.is_absolute()
            || [paths.journal, paths.source, paths.parent, paths.target]
                .iter()
                .any(|path| !path.is_absolute())
            || paths
                .target
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
            || paths.transaction.is_empty()
        {
            return Err(StartError::BeforeSpawn(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute paths, transaction and positive deadline required",
            )));
        }
        let pinned_source = open_directory(paths.source).map_err(StartError::BeforeSpawn)?;
        let pinned_parent = open_directory(paths.parent).map_err(StartError::BeforeSpawn)?;
        let (channel, peer) = UnixDatagram::pair().map_err(StartError::BeforeSpawn)?;
        channel
            .set_read_timeout(Some(timeout))
            .map_err(StartError::BeforeSpawn)?;
        channel
            .set_write_timeout(Some(timeout))
            .map_err(StartError::BeforeSpawn)?;
        let fd = peer.as_raw_fd();
        let source_fd = pinned_source.as_raw_fd();
        let parent_fd = pinned_parent.as_raw_fd();
        let mut command = Command::new(executable);
        command
            .arg(fd.to_string())
            .arg(source_fd.to_string())
            .arg(parent_fd.to_string())
            .arg(paths.journal)
            .arg(paths.source)
            .arg(paths.parent)
            .arg(paths.target)
            .arg(paths.transaction)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the private socket and the two pinned inputs are inherited.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for inherited in [fd, source_fd, parent_fd] {
                    if libc::fcntl(inherited, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        if self_owned {
            command.arg("--self-owned-journal");
        } else if initialized {
            command.arg("--initialized-journal");
        } else if managed {
            command.arg("--managed-journal");
        }
        let child = command.spawn().map_err(StartError::BeforeSpawn)?;
        drop(peer);
        // SAFETY: the caller accepts exclusive child and wait ownership.
        let child =
            unsafe { OwnedChild::acquire(child) }.map_err(|error| StartError::Identity {
                error: error.error,
                child: error.child,
            })?;
        Ok(Self {
            child,
            channel,
            attempted: false,
            root: None,
            namespace: None,
            target: paths.target.to_owned(),
            pinned_source,
            pinned_parent,
            managed,
            initialized,
            handoff_attempted: false,
            adopted: false,
            publication_attempted: false,
            publication_confirmation_attempted: false,
            publication_confirmed: false,
            completion_attempted: false,
            self_owned,
        })
    }

    /// Observe the self-owned journal acquisition once; an error is unresolved
    /// and keeps the child retained. This does not authorize preparation.
    pub fn self_owned_ready_once(&mut self) -> io::Result<()> {
        if !self.self_owned || self.handoff_attempted || self.attempted {
            return Err(io::Error::other("manager journal readiness unavailable"));
        }
        self.handoff_attempted = true;
        ensure_manager_live(&self.child)?;
        let mut acknowledgement = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                acknowledgement.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count != 1 || acknowledgement != *b"A" {
            return Err(io::Error::other("manager journal acquisition unresolved"));
        }
        ensure_manager_live(&self.child)?;
        self.adopted = true;
        Ok(())
    }

    /// Send a duplicate lock and wait for adoption once. Failure is ambiguous;
    /// retain this process and journal for independent fencing.
    ///
    /// # Safety
    /// The guardian must already hold the same lock, manager identity and
    /// cgroup. Exclude every other writer until fencing and reconciliation.
    /// An acknowledgement is not launch authorization.
    pub unsafe fn handoff_journal_once(
        &mut self,
        journal: &crate::transaction_record::ProtectedJournal,
    ) -> io::Result<()> {
        if !self.managed || self.self_owned || self.handoff_attempted || self.attempted {
            return Err(io::Error::other("manager journal handoff unavailable"));
        }
        self.handoff_attempted = true;
        ensure_manager_live(&self.child)?;
        let lock = journal.duplicate_lock_for_guardian()?;
        crate::supervisor_transfer::send_descriptor(&self.channel, lock.as_fd())?;
        let mut acknowledgement = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                acknowledgement.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count != 1 || acknowledgement != *b"A" {
            return Err(io::Error::other("manager journal handoff unresolved"));
        }
        ensure_manager_live(&self.child)?;
        self.adopted = true;
        Ok(())
    }

    /// Attempt preparation once. Any error is unresolved and the child stays
    /// retained. Observations are sequential, not an atomic namespace snapshot
    /// or proof of construction, and never confer launch or cleanup authority.
    pub fn prepare_once(&mut self) -> io::Result<()> {
        if self.managed && !self.adopted {
            return Err(io::Error::other("manager journal handoff not acknowledged"));
        }
        if self.attempted {
            return Err(io::Error::other("manager preparation already attempted"));
        }
        self.attempted = true;
        if self.channel.send(b"G")? != 1 {
            return Err(io::Error::other("incomplete manager gate"));
        }
        let mut status = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                status.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count != 1 || status != *b"M" {
            return Err(io::Error::other("manager preparation unresolved"));
        }
        self.root = Some(crate::supervisor_transfer::receive_descriptor(
            &self.channel,
        )?);
        self.observe_mount(Path::new("/proc"))
    }

    /// Send a private responder endpoint and cgroup to the retained manager.
    /// Any outcome consumes this attempt and does not authorize execution.
    ///
    /// # Safety
    /// Authenticate and protect the peer, cgroup, journal, manager and paths;
    /// exclude all competing writers and retain independent fencing and
    /// recovery across manager, launcher or peer failure. A successful send
    /// is not evidence that publication occurred or that a peer is trusted.
    pub unsafe fn begin_active_response_once(
        &mut self,
        peer: &UnixStream,
        cgroup: &crate::process_lifecycle::Cgroup,
    ) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .ok_or_else(|| io::Error::other("response deadline overflow"))?;
        unsafe { self.begin_active_response_with_deadline(peer, cgroup, deadline) }
    }

    /// Consume the manager publication disposition exactly once. This confirms
    /// only the manager response, never authorization or durable recovery.
    pub fn confirm_active_response_once(&mut self, timeout: Duration) -> io::Result<()> {
        if self.publication_confirmation_attempted {
            return Err(io::Error::other("publication response unavailable"));
        }
        self.publication_confirmation_attempted = true;
        if !self.publication_attempted || timeout.is_zero() || timeout > Duration::from_secs(8) {
            return Err(io::Error::other("publication response unavailable"));
        }
        ensure_manager_live(&self.child)?;
        self.channel.set_read_timeout(Some(timeout))?;
        let mut response = [0u8; 1];
        let count = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                response.as_mut_ptr().cast(),
                1,
                libc::MSG_TRUNC,
            )
        };
        if count != 1 || response != *b"S" {
            return Err(io::Error::other("manager publication unresolved"));
        }
        ensure_manager_live(&self.child)?;
        self.publication_confirmed = true;
        Ok(())
    }

    unsafe fn begin_active_response_with_deadline(
        &mut self,
        peer: &UnixStream,
        cgroup: &crate::process_lifecycle::Cgroup,
        deadline: Instant,
    ) -> io::Result<()> {
        if self.publication_attempted {
            return Err(io::Error::other("manager publication already attempted"));
        }
        self.publication_attempted = true;
        validate_stream_descriptor(peer.as_fd())?;
        if !self.initialized || !self.adopted || self.root.is_none() || self.namespace.is_none() {
            return Err(io::Error::other("manager workspace not observed"));
        }
        self.channel
            .set_read_timeout(Some(exchange_remaining(deadline)?))?;
        self.channel
            .set_write_timeout(Some(exchange_remaining(deadline)?))?;
        ensure_manager_live(&self.child)?;
        crate::supervisor_transfer::send_descriptor(&self.channel, cgroup.as_fd())?;
        self.channel
            .set_write_timeout(Some(exchange_remaining(deadline)?))?;
        crate::supervisor_transfer::send_descriptor(&self.channel, peer.as_fd())?;
        ensure_manager_live(&self.child)
    }

    /// Send one bounded observation to the retained manager. A reply is only
    /// a point-in-time comparison, not completion or recovery authority.
    ///
    /// # Safety
    /// Authenticate and protect the private channel and all identities, retain
    /// independent fencing and recovery, and never authorize cleanup or payload
    /// release solely from this observation. Every error is unresolved.
    pub unsafe fn observe_completion_once(
        &mut self,
        position: crate::transaction_record::JournalPosition,
        evidence: &crate::supervisor_recovery::WatchdogExchangeEvidence,
        timeout: Duration,
    ) -> io::Result<()> {
        if self.completion_attempted {
            return Err(io::Error::other("completion observation already attempted"));
        }
        self.completion_attempted = true;
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero() && timeout <= Duration::from_secs(8))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid completion timeout")
            })?;
        if !self.publication_confirmed || self.root.is_none() || self.namespace.is_none() {
            return Err(io::Error::other("manager publication unavailable"));
        }
        let outcome = evidence.completed_outcome()?;
        let report = ManagerCompletionObservation {
            version: 1,
            position,
            payload_status: outcome.payload_status.into_raw(),
            worker_status: outcome.worker_status.into_raw(),
        };
        report.validate()?;
        let frame = serde_json::to_vec(&report).map_err(io::Error::other)?;
        if frame.len() > MAX_COMPLETION_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "completion frame too large",
            ));
        }
        ensure_manager_live(&self.child)?;
        let (mut client, manager_peer) = UnixStream::pair()?;
        self.channel
            .set_write_timeout(Some(exchange_remaining(deadline)?))?;
        crate::supervisor_transfer::send_descriptor(&self.channel, manager_peer.as_fd())?;
        drop(manager_peer);
        client.set_nonblocking(true)?;
        crate::intent_exchange::write_frame_guarded(&mut client, &frame, deadline, &[])?;
        client.shutdown(Shutdown::Write)?;
        let response = crate::intent_exchange::read_frame_guarded(&mut client, deadline, &[])?;
        if response != frame {
            return Err(io::Error::other("completion response unresolved"));
        }
        crate::intent_exchange::require_eof_guarded(&mut client, deadline, &[])?;
        ensure_manager_live(&self.child)
    }

    fn observe_mount(&mut self, proc_path: &Path) -> io::Result<()> {
        if self.root.is_none() || self.namespace.is_some() {
            return Err(io::Error::other("manager observation is not available"));
        }
        ensure_manager_live(&self.child)?;
        let pid = self.child.unreaped_pid()?;
        let proc = open_trusted_proc(proc_path)?;
        ensure_manager_live(&self.child)?;
        let process = PathBuf::from(pid.to_string());
        self.namespace = Some(std::fs::File::from(rustix::fs::openat(
            &proc,
            process.join("ns/mnt"),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?));
        ensure_manager_live(&self.child)?;
        let relative = self.target.strip_prefix("/").map_err(io::Error::other)?;
        let observed = rustix::fs::openat(
            &proc,
            process.join("root").join(relative),
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        ensure_manager_live(&self.child)?;
        if !crate::overlay_mount::same_live_directory(
            self.root.as_ref().expect("root retained"),
            &observed,
        )? {
            return Err(io::Error::other(
                "manager target does not match retained root",
            ));
        }
        ensure_manager_live(&self.child)?;
        Ok(())
    }

    /// Borrow the observed root; it does not authenticate its origin.
    pub fn root(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.root.as_ref().map(AsFd::as_fd)
    }

    /// Borrow the observed namespace handle. It can outlive manager death but
    /// does not establish a safe recovery, quiescence, or cleanup decision.
    pub fn namespace(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.namespace.as_ref().map(AsFd::as_fd)
    }

    /// Retain the exact child and its pidfd for independent supervision.
    pub fn child_mut(&mut self) -> &mut OwnedChild {
        &mut self.child
    }

    /// Retained source and parent inputs do not authenticate their paths.
    pub fn inputs(&self) -> (&std::fs::File, &std::fs::File) {
        (&self.pinned_source, &self.pinned_parent)
    }
}

fn open_trusted_proc(path: &Path) -> io::Result<OwnedFd> {
    use rustix::fs::{self, Mode, OFlags};
    let proc = fs::open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fs::fstatfs(&proc)?.f_type as u64 != libc::PROC_SUPER_MAGIC as u64 {
        return Err(io::Error::other(
            "trusted procfs is required for manager observation",
        ));
    }
    Ok(proc)
}

fn ensure_manager_live(child: &OwnedChild) -> io::Result<()> {
    let mut descriptor = libc::pollfd {
        fd: child.identity().as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return if result == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "manager is not live",
            ))
        };
    }
}

fn hold<T>(value: &T) -> ! {
    loop {
        std::thread::park();
        std::hint::black_box(value);
    }
}

// spawn_inner creates the socket pair in the launcher immediately before
// spawning. SO_PEERCRED identifies that creator, not an authenticated current
// holder; callers must prevent descriptor handoff and PID-namespace changes.
fn completion_launcher(channel: &UnixDatagram) -> io::Result<OwnedFd> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&credentials) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            channel.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of_val(&credentials)
        || credentials.pid <= 1
        || unsafe { libc::getppid() } != credentials.pid
    {
        return Err(io::Error::other("completion launcher identity unavailable"));
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, credentials.pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let identity = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if unsafe { libc::getppid() } != credentials.pid {
        return Err(io::Error::other("completion launcher changed"));
    }
    Ok(identity)
}

fn observe_manager_completion(
    channel: &UnixDatagram,
    mounted: &crate::storage_manager::ManagedWorkspace<'_>,
    group: &crate::process_lifecycle::Cgroup,
) -> Result<ManagerCompletionObservation, (io::Error, Vec<OwnedFd>)> {
    fn plain(error: io::Error) -> (io::Error, Vec<OwnedFd>) {
        (error, Vec::new())
    }
    // Payload duration is not bounded by the completion-exchange deadline.
    // Detect a vanished launcher rather than waiting silently on a datagram.
    let parent = completion_launcher(channel).map_err(plain)?;
    let mut fds = [
        libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: parent.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(plain(error));
        }
        if fds[1].revents != 0 {
            return Err(plain(io::Error::other("completion launcher exited")));
        }
        if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(plain(io::Error::other("completion channel failed")));
        }
        if fds[0].revents & libc::POLLIN != 0 {
            break;
        }
    }
    let descriptor = crate::supervisor_transfer::receive_descriptor_retaining(channel)
        .map_err(|failure| (failure.error, failure.descriptors))?;
    if let Err(error) = validate_stream_descriptor(descriptor.as_fd()) {
        return Err((error, vec![descriptor]));
    }
    let mut peer = UnixStream::from(descriptor);
    let result = (|| {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(8))
            .ok_or_else(|| io::Error::other("completion deadline overflow"))?;
        peer.set_nonblocking(true)?;
        let frame = crate::intent_exchange::read_frame_guarded(&mut peer, deadline, &[])?;
        if frame.len() > MAX_COMPLETION_FRAME {
            return Err(io::Error::other("completion frame oversized"));
        }
        crate::intent_exchange::require_eof_guarded(&mut peer, deadline, &[])?;
        let report: ManagerCompletionObservation =
            serde_json::from_slice(&frame).map_err(io::Error::other)?;
        report.validate()?;
        if mounted.active_position(group)? != report.position {
            return Err(io::Error::other("completion journal position differs"));
        }
        crate::intent_exchange::write_frame_guarded(&mut peer, &frame, deadline, &[])?;
        peer.shutdown(Shutdown::Write)?;
        Ok(report)
    })();
    result.map_err(|error| (error, vec![peer.into()]))
}

fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    use rustix::fs::{self, Mode, OFlags, ResolveFlags};
    Ok(std::fs::File::from(fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?))
}

fn duplicate_input(fd: i32, expected_type: libc::mode_t) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a fresh descriptor owned by this process.
    let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(duplicate.as_raw_fd(), metadata.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the metadata.
    let metadata = unsafe { metadata.assume_init() };
    if metadata.st_mode & libc::S_IFMT != expected_type {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "manager descriptor has wrong type",
        ));
    }
    Ok(duplicate)
}

fn duplicate_channel(fd: i32) -> io::Result<UnixDatagram> {
    let descriptor = duplicate_input(fd, libc::S_IFSOCK)?;
    validate_datagram_descriptor(descriptor.as_fd())?;
    Ok(UnixDatagram::from(descriptor))
}

pub(crate) fn validate_datagram_descriptor(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut socket_type: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of_val(&socket_type) || socket_type != libc::SOCK_DGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "manager channel is not a datagram",
        ));
    }
    // SAFETY: zero is a valid initial sockaddr storage buffer.
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd.as_raw_fd(),
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut peer_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if (peer_len as usize) < std::mem::size_of::<libc::sa_family_t>()
        || peer.ss_family as libc::c_int != libc::AF_UNIX
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "manager channel is not local",
        ));
    }
    Ok(())
}

pub(crate) fn validate_stream_descriptor(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut socket_type: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of_val(&socket_type) || socket_type != libc::SOCK_STREAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected stream socket",
        ));
    }
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd.as_raw_fd(),
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if (length as usize) < std::mem::size_of::<libc::sa_family_t>()
        || peer.ss_family as libc::c_int != libc::AF_UNIX
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected connected local socket",
        ));
    }
    Ok(())
}

/// Entry point for the internal helper. It never launches a payload.
///
/// Input descriptors are duplicated before being converted to owned handles.
/// Correct operation still depends on a trusted launcher and protected paths.
pub fn child_main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--recovery-only")) {
        return recovery_only_child();
    }
    let mut args = std::env::args_os().skip(1);
    let mut parse_fd = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|v| *v >= 3)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid manager descriptor")
            })
    };
    let fd = parse_fd()?;
    let source_fd = parse_fd()?;
    let parent_fd = parse_fd()?;
    if fd == source_fd || fd == parent_fd || source_fd == parent_fd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate manager descriptors",
        ));
    }
    let mut path = || {
        args.next()
            .map(PathBuf::from)
            .filter(|value| value.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid manager path"))
    };
    let journal = path()?;
    let source = path()?;
    let parent = path()?;
    let target = path()?;
    let transaction = args
        .next()
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid transaction"))?;
    let (managed, initialized, self_owned) = match args.next() {
        None => (false, false, false),
        Some(value) if value == "--managed-journal" => (true, false, false),
        Some(value) if value == "--initialized-journal" => (true, true, false),
        Some(value) if value == "--self-owned-journal" => (true, false, true),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected manager arguments",
            ));
        }
    };
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected manager arguments",
        ));
    }
    let channel = duplicate_channel(fd)?;
    let pinned_source = std::fs::File::from(duplicate_input(source_fd, libc::S_IFDIR)?);
    let pinned_parent = std::fs::File::from(duplicate_input(parent_fd, libc::S_IFDIR)?);
    for inherited in [fd, source_fd, parent_fd] {
        if unsafe { libc::fcntl(inherited, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut namespace = None;
    let mut managed_journal = if managed {
        let lock = if self_owned {
            None
        } else {
            Some(
                match crate::supervisor_transfer::receive_descriptor_retaining(&channel) {
                    Ok(lock) => lock,
                    Err(failure) if failure.descriptors.is_empty() => return Err(failure.error),
                    Err(failure) => {
                        let _ = channel.send(b"U");
                        hold(&failure);
                    }
                },
            )
        };
        let private_namespace = match crate::overlay_mount::PrivateMountNamespace::enter() {
            Ok(namespace) => namespace,
            Err(_) => {
                let _ = channel.send(b"U");
                if let Some(lock) = lock {
                    hold(&lock);
                }
                return Ok(());
            }
        };
        let adopted = if let Some(lock) = lock {
            match unsafe { crate::transaction_record::ProtectedJournal::adopt_lock(&journal, lock) }
            {
                Ok(journal) => journal,
                Err(failure) => {
                    let _ = channel.send(b"U");
                    hold(&failure);
                }
            }
        } else {
            match unsafe { crate::transaction_record::ProtectedJournal::open(&journal) } {
                Ok(journal) => journal,
                Err(_) => {
                    let _ = channel.send(b"U");
                    return Ok(());
                }
            }
        };
        let manager = match if initialized {
            unsafe { StorageManager::from_initialized_journal(adopted, transaction.clone()) }
        } else {
            unsafe { StorageManager::from_protected_journal(adopted, transaction.clone()) }
        } {
            Ok(manager) => manager,
            Err(failure) => {
                let _ = channel.send(b"U");
                hold(&failure);
            }
        };
        if !matches!(channel.send(b"A"), Ok(1)) {
            hold(&manager);
        }
        namespace = Some(private_namespace);
        Some(manager)
    } else {
        None
    };
    let mut gate = [0u8; 1];
    let count = unsafe {
        libc::recv(
            channel.as_raw_fd(),
            gate.as_mut_ptr().cast(),
            1,
            libc::MSG_TRUNC,
        )
    };
    if count != 1 || gate != *b"G" {
        if let Some(manager) = &managed_journal {
            hold(manager);
        }
        return Err(io::Error::other("invalid manager gate"));
    }
    let namespace = match namespace {
        Some(namespace) => namespace,
        None => match crate::overlay_mount::PrivateMountNamespace::enter() {
            Ok(namespace) => namespace,
            Err(_) => {
                let _ = channel.send(b"U");
                return Ok(());
            }
        },
    };
    let source = match open_directory(&source) {
        Ok(source) => source,
        Err(_) => {
            let _ = channel.send(b"U");
            if let Some(manager) = &managed_journal {
                hold(manager);
            }
            return Ok(());
        }
    };
    let parent = match open_directory(&parent) {
        Ok(parent) => parent,
        Err(_) => {
            let _ = channel.send(b"U");
            if let Some(manager) = &managed_journal {
                hold(manager);
            }
            return Ok(());
        }
    };
    use std::os::unix::fs::MetadataExt;
    let same_input = |old: &std::fs::File, new: &std::fs::File| -> io::Result<bool> {
        let old = old.metadata()?;
        let new = new.metadata()?;
        Ok(old.is_dir() && new.is_dir() && (old.dev(), old.ino()) == (new.dev(), new.ino()))
    };
    let inputs_match = same_input(&pinned_source, &source)
        .and_then(|source_matches| {
            same_input(&pinned_parent, &parent)
                .map(|parent_matches| source_matches && parent_matches)
        })
        .unwrap_or(false);
    if !inputs_match {
        let _ = channel.send(b"U");
        if let Some(manager) = &managed_journal {
            hold(manager);
        }
        return Ok(());
    }
    // SAFETY: this helper relies on the trusted caller path and recovery contract.
    let mut manager = match managed_journal.take() {
        Some(manager) => manager,
        None => match unsafe { StorageManager::open(&journal, transaction) } {
            Ok(manager) => manager,
            Err(_) => {
                let _ = channel.send(b"U");
                return Ok(());
            }
        },
    };
    if (!initialized && manager.initialize().is_err())
        || unsafe { manager.prepare_layer(&parent, "overlay") }.is_err()
        || unsafe { manager.prepare_baseline(&source, "baseline") }.is_err()
    {
        let _ = channel.send(b"U");
        hold(&manager);
    }
    let mut mounted = match unsafe { manager.mount(&namespace, &target) } {
        Ok(mounted) => mounted,
        Err(_) => {
            let _ = channel.send(b"U");
            hold(&manager);
        }
    };
    if mounted.verify_active_root().is_err() || send_status(&channel).is_err() {
        hold(&mounted);
    }
    if mounted
        .mounted_root()
        .and_then(|root| send_root(&channel, root))
        .is_err()
    {
        hold(&mounted);
    }
    if initialized {
        let group = match crate::supervisor_transfer::receive_descriptor_retaining(&channel) {
            Ok(group) => group,
            Err(failure) => hold(&(mounted, failure)),
        };
        let peer = match crate::supervisor_transfer::receive_descriptor_retaining(&channel) {
            Ok(peer) => peer,
            Err(failure) => hold(&(mounted, group, failure)),
        };
        let retained_group = match group.try_clone() {
            Ok(retained) => retained,
            Err(_) => hold(&(mounted, group, peer)),
        };
        // SAFETY: the launcher must authenticate and protect both descriptors.
        let group = match unsafe { crate::process_lifecycle::Cgroup::from_owned_fd(group) } {
            Ok(group) => group,
            Err(_) => hold(&(mounted, retained_group, peer)),
        };
        if validate_stream_descriptor(peer.as_fd()).is_err() {
            hold(&(mounted, group, retained_group, peer));
        }
        let peer = UnixStream::from(peer);
        let mut responder = crate::intent_exchange::IntentResponder::new(peer);
        // SAFETY: these obligations are imposed on the trusted launcher.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            mounted.respond_active_once(&mut responder, &group, Duration::from_secs(30))
        }));
        let disposition = match result {
            Ok(Ok(())) => b"S",
            Ok(Err(_)) => b"E",
            Err(_) => b"P",
        };
        if !matches!(channel.send(disposition), Ok(1)) || disposition != b"S" {
            hold(&(mounted, group, retained_group, responder));
        }
        let observation = observe_manager_completion(&channel, &mounted, &group);
        hold(&(mounted, group, retained_group, responder, observation));
    }
    hold(&mounted)
}

/// Acquire fresh process-owned journal custody without authorizing any writes.
/// This diagnostic mode assumes trusted paths and a protected parent channel;
/// it does not fence other writers or establish restart recovery authority.
fn recovery_only_child() -> io::Result<()> {
    let mut args = std::env::args_os().skip(2);
    let fd = args
        .next()
        .and_then(|value| value.into_string().ok())
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|value| *value >= 3)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid recovery channel"))?;
    let root = args
        .next()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid journal path"))?;
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected recovery arguments",
        ));
    }
    let channel = duplicate_channel(fd)?;
    // The launcher gives this mode sole ownership of the inherited endpoint.
    // Keep only the validated duplicate, which is already close-on-exec.
    if unsafe { libc::close(fd) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this internal diagnostic entrypoint requires a trusted launcher
    // to protect the journal paths and exclude unrelated writers.
    let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&root) }?;
    // The status conveys no authority; loss or hostile input retains custody.
    let _ = unsafe {
        libc::send(
            channel.as_raw_fd(),
            b"R".as_ptr().cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    hold(&journal)
}

#[cfg(test)]
#[path = "manager_launcher_death_test.rs"]
mod manager_launcher_death_test;

#[cfg(test)]
mod tests {
    #[test]
    fn completion_frame_rejects_nonterminal_or_invalid_binding() {
        use crate::transaction_record::{Backend, JournalPosition, Record, State};
        let mut report = super::ManagerCompletionObservation {
            version: 1,
            position: JournalPosition {
                sequence: 1,
                record: Record {
                    version: 1,
                    transaction_id: "case".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Active,
                },
            },
            payload_status: 0,
            worker_status: 0,
        };
        assert!(report.validate().is_ok());
        report.payload_status = 0x7f;
        assert!(report.validate().is_err());
        report.payload_status = 0;
        report.worker_status = 0xffff;
        assert!(report.validate().is_err());
        report.worker_status = 0;
        report.position.sequence = 2;
        assert!(report.validate().is_err());
        report.position.sequence = 1;
        report.position.record.state = State::Preparing;
        assert!(report.validate().is_err());
    }

    #[test]
    fn completion_wait_detects_dropped_sender() -> io::Result<()> {
        let (mut receiver, sender) = UnixStream::pair()?;
        drop(sender);
        let started = Instant::now();
        receiver.set_nonblocking(true)?;
        assert!(
            crate::intent_exchange::read_frame_guarded(
                &mut receiver,
                Instant::now() + Duration::from_secs(2),
                &[]
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn completion_frame_rejects_trailing_data_and_bounded_trickle() -> io::Result<()> {
        let (mut receiver, mut sender) = UnixStream::pair()?;
        receiver.set_nonblocking(true)?;
        sender.write_all(&[0, 0, 0, 1, b'x', b'y'])?;
        sender.shutdown(Shutdown::Write)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            crate::intent_exchange::read_frame_guarded(&mut receiver, deadline, &[])?,
            b"x"
        );
        assert!(crate::intent_exchange::require_eof_guarded(&mut receiver, deadline, &[]).is_err());

        let (mut receiver, mut sender) = UnixStream::pair()?;
        receiver.set_nonblocking(true)?;
        sender.write_all(&[0, 0])?;
        let started = Instant::now();
        assert!(
            crate::intent_exchange::read_frame_guarded(
                &mut receiver,
                started + Duration::from_millis(100),
                &[]
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }
    use super::*;

    #[test]
    fn custodian_monitor_rejects_non_pidfd() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(observe_custodian_exit(&file.into()).is_err());
    }

    #[test]
    fn custodian_monitor_observes_an_exited_child() -> io::Result<()> {
        let mut child = Command::new("/bin/true").spawn()?;
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&child) }?;
        let descriptor = identity.as_fd().try_clone_to_owned()?;
        observe_custodian_exit(&descriptor)?;
        assert!(child.wait()?.success());
        Ok(())
    }

    #[test]
    fn monitor_control_shutdown_reaches_peer_despite_other_alias() -> io::Result<()> {
        use std::io::Read;
        let (control, mut peer) = UnixStream::pair()?;
        let inherited_alias = control.try_clone()?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        control.shutdown(std::net::Shutdown::Both)?;
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte)?, 0);
        drop(inherited_alias);
        Ok(())
    }

    struct KillOnDrop(ManagerProcess);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.child_mut().kill();
            let _ = self.0.child_mut().wait(Duration::from_secs(3));
        }
    }

    struct KillGuardedOnDrop(GuardedManager);

    impl Drop for KillGuardedOnDrop {
        fn drop(&mut self) {
            let _ = self.0.manager.child.kill();
            let _ = self.0.manager.child.wait(Duration::from_secs(3));
        }
    }

    pub(super) struct KillHandoffFixtureOnDrop(pub(super) GuardedManager);

    struct GroupMember(Child);
    impl Drop for GroupMember {
        fn drop(&mut self) {
            stop_test_child(&mut self.0);
        }
    }

    impl KillHandoffFixtureOnDrop {
        pub(super) fn cleanup_checked(&mut self) -> io::Result<()> {
            if self.0.gated_worker.is_some() {
                self.0.fence_gated_worker(Duration::from_secs(3))?;
            }
            if self.0.owner.is_some() {
                self.0.fence_no_journal_owner(Duration::from_secs(3))?;
            }
            if let Some(custodian) = self.0.custodian.take() {
                let (mut child, channel) = custodian.into_parts();
                drop(channel);
                stop_and_reap_test_child(&mut child)?;
            }
            if let Err(error) = self.0.manager.child.kill() {
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            self.0.manager.child.wait(Duration::from_secs(3))?;
            self.0.cgroup.terminate_and_wait(Duration::from_secs(3))?;
            if let Some(guardian) = self.0.guardian.as_mut() {
                stop_and_reap_test_child(guardian.child_mut())?;
            }
            if let Some(watchdog) = self.0.watchdog.as_mut() {
                stop_and_reap_test_child(watchdog.child_mut())?;
            }
            Ok(())
        }
    }

    impl Drop for KillHandoffFixtureOnDrop {
        fn drop(&mut self) {
            if self.0.gated_worker.is_some() {
                let _ = self.0.fence_gated_worker(Duration::from_secs(3));
            }
            if self.0.owner.is_some() {
                let _ = self.0.fence_no_journal_owner(Duration::from_secs(3));
            }
            if let Some(custodian) = self.0.custodian.take() {
                let (mut child, channel) = custodian.into_parts();
                drop(channel);
                stop_test_child(&mut child);
            }
            let _ = self.0.manager.child.kill();
            let _ = self.0.manager.child.wait(Duration::from_secs(3));
            let _ = self.0.cgroup.terminate_and_wait(Duration::from_secs(3));
            if let Some(guardian) = self.0.guardian.as_mut() {
                stop_test_child(guardian.child_mut());
            }
            if let Some(watchdog) = self.0.watchdog.as_mut() {
                stop_test_child(watchdog.child_mut());
            }
        }
    }

    fn stop_test_child(child: &mut Child) {
        let _ = child.kill();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => return,
            }
        }
    }

    fn wait_test_child_bounded(
        child: &mut Child,
        timeout: Duration,
    ) -> io::Result<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "group member did not exit",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop_and_reap_test_child(child: &mut Child) -> io::Result<()> {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if let Err(error) = child.kill() {
            if error.kind() != io::ErrorKind::InvalidInput
                && error.raw_os_error() != Some(libc::ESRCH)
            {
                return Err(error);
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other("test child did not exit"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    struct KillChildOnDrop(Child);

    impl Drop for KillChildOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn new_journal(parent: &Path, name: &str) -> io::Result<PathBuf> {
        let root = parent.join(name);
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        Ok(root)
    }

    fn paths(root: &Path) -> ManagerPaths<'_> {
        ManagerPaths {
            journal: root,
            source: root,
            parent: root,
            target: root,
            transaction: "diagnostic",
        }
    }

    #[test]
    #[ignore = "fixture child started only by the controlled guest test"]
    fn handoff_fixture_child() -> io::Result<()> {
        use std::os::fd::FromRawFd;
        let channel_fd: i32 = std::env::var("BACKWRAP_FIXTURE_CHANNEL")
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        let barrier_fd: i32 = std::env::var("BACKWRAP_FIXTURE_BARRIER")
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        if channel_fd < 3 || barrier_fd < 3 || channel_fd == barrier_fd {
            return Err(io::Error::other("invalid fixture descriptors"));
        }
        let journal_path = PathBuf::from(
            std::env::var_os("BACKWRAP_FIXTURE_JOURNAL")
                .ok_or_else(|| io::Error::other("missing fixture journal"))?,
        );
        // SAFETY: the isolated test launcher passes distinct owned socket descriptors.
        let channel = unsafe { UnixDatagram::from_raw_fd(channel_fd) };
        let barrier = unsafe { UnixDatagram::from_raw_fd(barrier_fd) };
        channel.set_read_timeout(Some(Duration::from_secs(8)))?;
        barrier.set_read_timeout(Some(Duration::from_secs(8)))?;
        let lock = crate::supervisor_transfer::receive_descriptor(&channel)?;
        let journal =
            unsafe { crate::transaction_record::ProtectedJournal::adopt_lock(&journal_path, lock) }
                .map_err(|error| error.error)?;
        if barrier.send(b"R")? != 1 {
            return Err(io::Error::other("fixture barrier report incomplete"));
        }
        let mut resume = [0u8; 1];
        if barrier.recv(&mut resume)? != 1 || resume != *b"C" {
            return Err(io::Error::other("fixture barrier unresolved"));
        }
        if channel.send(b"A")? != 1 {
            return Err(io::Error::other("fixture acknowledgement incomplete"));
        }
        hold(&journal)
    }

    fn spawn_handoff_fixture(
        journal_path: &Path,
        root: &Path,
    ) -> io::Result<(ManagerProcess, UnixDatagram)> {
        use std::os::unix::process::CommandExt;
        let (channel, child_channel) = UnixDatagram::pair()?;
        let (barrier, child_barrier) = UnixDatagram::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(8)))?;
        barrier.set_read_timeout(Some(Duration::from_secs(8)))?;
        let fds = [child_channel.as_raw_fd(), child_barrier.as_raw_fd()];
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--ignored",
                "--exact",
                "manager_process::tests::handoff_fixture_child",
            ])
            .env_clear()
            .env("BACKWRAP_FIXTURE_CHANNEL", fds[0].to_string())
            .env("BACKWRAP_FIXTURE_BARRIER", fds[1].to_string())
            .env("BACKWRAP_FIXTURE_JOURNAL", journal_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the isolated helper inherits only the two test socket endpoints.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop((child_channel, child_barrier));
        let child = unsafe { OwnedChild::acquire(child) }.map_err(|error| error.error)?;
        let source = open_directory(root)?;
        let parent = open_directory(root)?;
        Ok((
            ManagerProcess {
                child,
                channel,
                attempted: false,
                root: None,
                namespace: None,
                target: root.to_owned(),
                pinned_source: source,
                pinned_parent: parent,
                managed: true,
                initialized: true,
                handoff_attempted: false,
                adopted: false,
                publication_attempted: false,
                publication_confirmation_attempted: false,
                publication_confirmed: false,
                completion_attempted: false,
                self_owned: false,
            },
            barrier,
        ))
    }

    #[test]
    fn invalid_paths_and_zero_deadline_fail_before_spawn() {
        let invalid = paths(Path::new("relative"));
        assert!(matches!(
            unsafe {
                ManagerProcess::spawn(Path::new("/bin/true"), &invalid, Duration::from_secs(1))
            },
            Err(StartError::BeforeSpawn(_))
        ));
        let valid = paths(Path::new("/"));
        assert!(matches!(
            unsafe { ManagerProcess::spawn(Path::new("/bin/true"), &valid, Duration::ZERO) },
            Err(StartError::BeforeSpawn(_))
        ));
    }

    #[test]
    fn early_child_exit_is_unresolved_and_attempt_is_not_retried() {
        let valid = paths(Path::new("/"));
        let mut manager = match unsafe {
            ManagerProcess::spawn(Path::new("/bin/true"), &valid, Duration::from_millis(100))
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager child could not be started"),
        };
        assert!(manager.prepare_once().is_err());
        assert!(manager.root().is_none());
        assert!(manager.prepare_once().is_err());
        assert!(
            manager
                .child_mut()
                .wait(Duration::from_secs(3))
                .unwrap()
                .success()
        );
    }

    #[test]
    fn managed_handoff_is_required_and_failed_transfer_is_not_retried() -> io::Result<()> {
        let journal_root = tempfile::tempdir()?;
        let journal_path = new_journal(journal_root.path(), "journal")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }?;
        let valid = paths(Path::new("/"));
        let mut manager = match unsafe {
            ManagerProcess::spawn_managed(Path::new("/bin/true"), &valid, Duration::from_secs(1))
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager child could not be started"),
        };
        assert!(manager.prepare_once().is_err());
        assert!(unsafe { manager.handoff_journal_once(&journal) }.is_err());
        assert!(unsafe { manager.handoff_journal_once(&journal) }.is_err());
        assert!(manager.prepare_once().is_err());
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_err()
        );
        manager.child_mut().wait(Duration::from_secs(3))?;
        Ok(())
    }

    #[test]
    fn managed_handoff_waits_for_ack_before_preparation() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "manager_process::tests::managed_handoff_waits_for_ack_before_preparation",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        use std::sync::mpsc;
        let journal_root = tempfile::tempdir()?;
        let journal_path = new_journal(journal_root.path(), "journal")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }?;
        let mut manager = observation_manager(Path::new("/"))?;
        let (channel, peer) = UnixDatagram::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(3)))?;
        manager.0.channel = channel;
        manager.0.managed = true;
        manager.0.attempted = false;
        let (finished, result) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let lock = crate::supervisor_transfer::receive_descriptor(&peer).unwrap();
            peer.send(b"A").unwrap();
            let mut gate = [0u8; 1];
            peer.recv(&mut gate).unwrap();
            finished.send((gate, lock)).unwrap();
        });
        unsafe { manager.0.handoff_journal_once(&journal) }?;
        assert!(unsafe { manager.0.handoff_journal_once(&journal) }.is_err());
        assert!(manager.0.prepare_once().is_err());
        let (gate, lock) = result.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(gate, *b"G");
        thread.join().unwrap();
        drop(journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_err()
        );
        drop(lock);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_ok()
        );
        run.finish()
    }

    #[test]
    fn managed_handoff_rejects_malformed_ack_without_sending_gate() -> io::Result<()> {
        let journal_root = tempfile::tempdir()?;
        let journal_path = new_journal(journal_root.path(), "journal")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }?;
        let mut manager = observation_manager(Path::new("/"))?;
        let (channel, peer) = UnixDatagram::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(1)))?;
        peer.set_read_timeout(Some(Duration::from_millis(100)))?;
        manager.0.channel = channel;
        manager.0.managed = true;
        manager.0.attempted = false;
        let thread = std::thread::spawn(move || {
            let lock = crate::supervisor_transfer::receive_descriptor(&peer).unwrap();
            peer.send(b"AA").unwrap();
            let mut gate = [0u8; 1];
            assert!(peer.recv(&mut gate).is_err());
            lock
        });
        assert!(unsafe { manager.0.handoff_journal_once(&journal) }.is_err());
        assert!(manager.0.prepare_once().is_err());
        assert!(unsafe { manager.0.handoff_journal_once(&journal) }.is_err());
        let lock = thread.join().unwrap();
        drop(journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_err()
        );
        drop(lock);
        Ok(())
    }

    #[test]
    fn parent_traversal_target_is_rejected_before_spawn() {
        let mut valid = paths(Path::new("/"));
        valid.target = Path::new("/tmp/../other");
        assert!(matches!(
            unsafe {
                ManagerProcess::spawn(Path::new("/bin/true"), &valid, Duration::from_secs(1))
            },
            Err(StartError::BeforeSpawn(_))
        ));
    }

    #[test]
    fn silent_child_times_out_without_losing_child_custody() {
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let child = match unsafe { OwnedChild::acquire(child) } {
            Ok(child) => child,
            Err(_) => panic!("child identity unavailable"),
        };
        let (channel, _peer) = UnixDatagram::pair().unwrap();
        channel
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        channel
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut manager = KillOnDrop(ManagerProcess {
            child,
            channel,
            attempted: false,
            root: None,
            namespace: None,
            target: PathBuf::from("/"),
            pinned_source: std::fs::File::open("/").unwrap(),
            pinned_parent: std::fs::File::open("/").unwrap(),
            managed: false,
            initialized: false,
            handoff_attempted: false,
            adopted: false,
            publication_attempted: false,
            publication_confirmation_attempted: false,
            publication_confirmed: false,
            completion_attempted: false,
            self_owned: false,
        });
        assert!(manager.0.prepare_once().is_err());
        assert!(manager.0.root().is_none());
        assert!(manager.0.prepare_once().is_err());
        assert_eq!(
            manager
                .0
                .child_mut()
                .wait(Duration::from_millis(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn publication_confirmation_failure_consumes_the_attempt() -> io::Result<()> {
        for malformed in [false, true] {
            let child = Command::new("/bin/sleep").arg("30").spawn()?;
            let child = unsafe { OwnedChild::acquire(child) }
                .unwrap_or_else(|_| panic!("child identity unavailable"));
            let (channel, peer) = UnixDatagram::pair()?;
            let mut manager = KillOnDrop(ManagerProcess {
                child,
                channel,
                attempted: false,
                root: None,
                namespace: None,
                target: PathBuf::from("/"),
                pinned_source: std::fs::File::open("/")?,
                pinned_parent: std::fs::File::open("/")?,
                managed: true,
                initialized: true,
                handoff_attempted: true,
                adopted: true,
                publication_attempted: true,
                publication_confirmation_attempted: false,
                publication_confirmed: false,
                completion_attempted: false,
                self_owned: false,
            });
            if malformed {
                peer.send(b"SS")?;
            }
            assert!(
                manager
                    .0
                    .confirm_active_response_once(Duration::from_millis(50))
                    .is_err()
            );
            peer.send(b"S")?;
            assert!(
                manager
                    .0
                    .confirm_active_response_once(Duration::from_millis(50))
                    .is_err()
            );
            assert!(!manager.0.publication_confirmed);
            let mut queued = [0];
            assert_eq!(manager.0.channel.recv(&mut queued)?, 1);
            assert_eq!(queued, *b"S");
        }
        Ok(())
    }

    #[test]
    fn completion_launcher_rejects_pair_created_by_current_process() -> io::Result<()> {
        let (channel, _peer) = UnixDatagram::pair()?;
        assert!(completion_launcher(&channel).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "execed child for completion launcher identity test"]
    fn completion_launcher_fixture_child() -> io::Result<()> {
        let fd: i32 = std::env::var("BACKWRAP_LAUNCHER_TEST_FD")
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        let channel = unsafe { UnixDatagram::from_raw_fd(fd) };
        let parent = completion_launcher(&channel)?;
        channel.send(b"R")?;
        let mut pollfd = libc::pollfd {
            fd: parent.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pollfd, 1, 50) } != 0 || pollfd.revents != 0 {
            return Err(io::Error::other("live launcher not retained"));
        }
        Ok(())
    }

    #[test]
    fn completion_launcher_matches_creator_and_live_parent() -> io::Result<()> {
        let (channel, peer) = UnixDatagram::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(3)))?;
        let fd = peer.as_raw_fd();
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--ignored",
                "--exact",
                "manager_process::tests::completion_launcher_fixture_child",
            ])
            .env("BACKWRAP_LAUNCHER_TEST_FD", fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = KillChildOnDrop(command.spawn()?);
        drop(peer);
        let mut ready = [0];
        assert_eq!(channel.recv(&mut ready)?, 1);
        assert_eq!(ready, *b"R");
        assert!(child.0.wait()?.success());
        Ok(())
    }

    #[test]
    fn responder_requires_a_connected_local_stream() -> io::Result<()> {
        let (stream, _other) = UnixStream::pair()?;
        validate_stream_descriptor(stream.as_fd())?;
        let (datagram, _other) = UnixDatagram::pair()?;
        assert!(validate_stream_descriptor(datagram.as_fd()).is_err());
        let file = std::fs::File::open("/")?;
        assert!(validate_stream_descriptor(file.as_fd()).is_err());
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let tcp = std::net::TcpStream::connect(listener.local_addr()?)?;
        let (_accepted, _) = listener.accept()?;
        assert!(validate_stream_descriptor(tcp.as_fd()).is_err());
        Ok(())
    }

    #[test]
    fn custodian_channel_requires_a_connected_local_datagram() -> io::Result<()> {
        let (datagram, _peer) = UnixDatagram::pair()?;
        validate_datagram_descriptor(datagram.as_fd())?;
        let unconnected = UnixDatagram::unbound()?;
        assert!(validate_datagram_descriptor(unconnected.as_fd()).is_err());
        let (stream, _peer) = UnixStream::pair()?;
        assert!(validate_datagram_descriptor(stream.as_fd()).is_err());
        let file = std::fs::File::open("/")?;
        assert!(validate_datagram_descriptor(file.as_fd()).is_err());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        udp.connect(udp.local_addr()?)?;
        assert!(validate_datagram_descriptor(udp.as_fd()).is_err());
        Ok(())
    }

    fn observation_manager(target: &Path) -> io::Result<KillOnDrop> {
        let root = std::fs::File::open(target)?;
        let pinned_source = std::fs::File::open("/")?;
        let pinned_parent = std::fs::File::open("/")?;
        let (channel, _peer) = UnixDatagram::pair()?;
        let child = Command::new("/bin/sleep").arg("30").spawn()?;
        let child = match unsafe { OwnedChild::acquire(child) } {
            Ok(child) => child,
            Err(mut failure) => {
                let _ = failure.child.kill();
                let _ = failure.child.wait();
                return Err(failure.error);
            }
        };
        Ok(KillOnDrop(ManagerProcess {
            child,
            channel,
            attempted: true,
            root: Some(root.into()),
            namespace: None,
            target: target.to_owned(),
            pinned_source,
            pinned_parent,
            managed: false,
            initialized: false,
            handoff_attempted: false,
            adopted: false,
            publication_attempted: false,
            publication_confirmation_attempted: false,
            publication_confirmed: false,
            completion_attempted: false,
            self_owned: false,
        }))
    }

    #[test]
    fn observation_rejects_untrusted_proc_and_retains_root() -> io::Result<()> {
        let mut manager = observation_manager(Path::new("/"))?;
        let fake = tempfile::tempdir()?;
        assert!(manager.0.observe_mount(fake.path()).is_err());
        assert!(manager.0.root().is_some());
        assert!(manager.0.namespace().is_none());
        Ok(())
    }

    #[test]
    fn observation_rejects_missing_or_mismatched_target_and_retains_handles() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let mut manager = observation_manager(&target)?;
        std::fs::rename(&target, parent.path().join("original"))?;
        assert!(manager.0.observe_mount(Path::new("/proc")).is_err());
        assert!(manager.0.root().is_some());
        assert!(manager.0.namespace().is_some());
        let retained_namespace = manager.0.namespace().unwrap().as_raw_fd();
        assert!(manager.0.observe_mount(Path::new("/proc")).is_err());
        assert_eq!(
            manager.0.namespace().unwrap().as_raw_fd(),
            retained_namespace
        );
        drop(manager);
        std::fs::create_dir(&target)?;
        let mut manager = observation_manager(&target)?;
        std::fs::rename(&target, parent.path().join("replacement"))?;
        std::fs::create_dir(&target)?;
        assert!(manager.0.observe_mount(Path::new("/proc")).is_err());
        assert!(manager.0.root().is_some());
        assert!(manager.0.namespace().is_some());
        Ok(())
    }

    #[test]
    fn observation_rejects_dead_unreaped_manager_and_retains_root() -> io::Result<()> {
        let mut manager = observation_manager(Path::new("/"))?;
        manager.0.child.kill()?;
        let mut descriptor = libc::pollfd {
            fd: manager.0.child.identity().as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut descriptor, 1, 3000) }, 1);
        assert!(manager.0.observe_mount(Path::new("/proc")).is_err());
        assert!(manager.0.root().is_some());
        assert!(manager.0.namespace().is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn managed_manager_adopts_lock_before_gate_and_outer_retains_it_after_death() -> io::Result<()>
    {
        let parent = tempfile::Builder::new()
            .prefix("managed-lock-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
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
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let journal_path = new_journal(parent.path(), "journal")?;
        let journal = unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }?;
        let guardian_lock = journal.duplicate_lock_for_guardian()?;
        let paths = ManagerPaths {
            journal: &journal_path,
            source: &source,
            parent: parent.path(),
            target: &target,
            transaction: "managed-lock",
        };
        let mut manager = KillOnDrop(
            match unsafe {
                ManagerProcess::spawn_managed(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(10),
                )
            } {
                Ok(manager) => manager,
                Err(_) => panic!("managed manager spawn failed"),
            },
        );
        assert!(manager.0.prepare_once().is_err());
        unsafe { manager.0.handoff_journal_once(&journal) }?;
        assert!(journal.head()?.is_none());
        manager.0.prepare_once()?;
        assert_eq!(
            journal.head()?.unwrap().state,
            crate::transaction_record::State::Preparing
        );
        assert!(unsafe { manager.0.handoff_journal_once(&journal) }.is_err());
        manager.0.child_mut().kill()?;
        manager.0.child_mut().wait(Duration::from_secs(3))?;
        drop(journal);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_err()
        );
        drop(guardian_lock);
        assert!(
            unsafe { crate::transaction_record::ProtectedJournal::open(&journal_path) }.is_ok()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn initialized_manager_prepares_after_adopting_existing_journal() -> io::Result<()> {
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::Builder::new()
            .prefix("initialized-manager-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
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
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let journal_path = new_journal(parent.path(), "journal")?;
        let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
        let initial = Record {
            version: 1,
            transaction_id: "initialized".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        let guardian_lock = journal.duplicate_lock_for_guardian()?;
        let paths = ManagerPaths {
            journal: &journal_path,
            source: &source,
            parent: parent.path(),
            target: &target,
            transaction: "initialized",
        };
        let mut manager = KillOnDrop(
            match unsafe {
                ManagerProcess::spawn_initialized(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(10),
                )
            } {
                Ok(manager) => manager,
                Err(_) => panic!("initialized manager spawn failed"),
            },
        );
        unsafe { manager.0.handoff_journal_once(&journal) }?;
        manager.0.prepare_once()?;
        assert_eq!(journal.head_position()?.unwrap().record, initial);
        assert_eq!(journal.head_position()?.unwrap().sequence, 0);
        manager.0.child_mut().kill()?;
        manager.0.child_mut().wait(Duration::from_secs(3))?;
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        drop(guardian_lock);
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_ok());
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn initialized_manager_responds_once_and_retains_workspace() -> io::Result<()> {
        use crate::intent_exchange::IntentRequester;
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
        };
        use std::io::Write;
        use std::net::Shutdown;

        for scenario in [
            "success",
            "completion-mismatch",
            "mismatch",
            "wrong-cgroup",
            "disconnect",
            "lost-response",
            "partial-transfer",
        ] {
            let parent = tempfile::Builder::new()
                .prefix("manager-response-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                )?;
            let cgroup_parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
            let group_dir = tempfile::Builder::new()
                .prefix("manager-response-")
                .tempdir_in(&cgroup_parent)?;
            let other_dir = tempfile::Builder::new()
                .prefix("manager-other-")
                .tempdir_in(&cgroup_parent)?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let other = unsafe { Cgroup::open(other_dir.path()) }?;
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"baseline")?;
            let target = parent.path().join("target");
            std::fs::create_dir(&target)?;
            let journal_path = new_journal(parent.path(), "journal")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "response".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("response", &group) }
                .map_err(io::Error::other)?;
            let previous = JournalPosition {
                sequence: 0,
                record: initial.clone(),
            };
            let expected = TransitionIntent {
                version: 1,
                target: JournalPosition {
                    sequence: 1,
                    record: initial.transition(State::Active)?,
                },
                previous,
                recovery: false,
            };
            let paths = ManagerPaths {
                journal: &journal_path,
                source: &source,
                parent: parent.path(),
                target: &target,
                transaction: "response",
            };
            let mut manager = KillOnDrop(
                match unsafe {
                    ManagerProcess::spawn_initialized(
                        Path::new("/backwrap-storage-manager"),
                        &paths,
                        Duration::from_secs(10),
                    )
                } {
                    Ok(manager) => manager,
                    Err(_) => panic!("initialized manager spawn failed"),
                },
            );
            unsafe { manager.0.handoff_journal_once(&journal) }?;
            manager.0.prepare_once()?;
            let (owner, manager_peer) = UnixStream::pair()?;
            let selected_group = if scenario == "wrong-cgroup" {
                &other
            } else {
                &group
            };
            if scenario == "partial-transfer" {
                crate::supervisor_transfer::send_descriptor(&manager.0.channel, group.as_fd())?;
                drop(journal);
                assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
                assert_eq!(
                    manager
                        .0
                        .child_mut()
                        .wait(Duration::from_millis(10))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::TimedOut
                );
                manager.0.child_mut().kill()?;
                manager.0.child_mut().wait(Duration::from_secs(3))?;
                assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_ok());
                eprintln!("MANAGER_RESPONSE_SCENARIO_PASSED={scenario}");
                continue;
            }
            unsafe {
                manager
                    .0
                    .begin_active_response_once(&manager_peer, selected_group)
            }?;
            assert!(
                unsafe { manager.0.begin_active_response_once(&manager_peer, &group) }.is_err()
            );
            drop(manager_peer);
            if scenario == "disconnect" {
                drop(owner);
            } else if scenario == "lost-response" {
                let mut owner = owner;
                let encoded = serde_json::to_vec(&expected).map_err(io::Error::other)?;
                owner.write_all(&(encoded.len() as u32).to_be_bytes())?;
                owner.write_all(&encoded)?;
                owner.shutdown(Shutdown::Both)?;
            } else {
                let mut proposal = expected.clone();
                if scenario == "mismatch" {
                    proposal.previous.record.transaction_id = "different".into();
                    proposal.target.record.transaction_id = "different".into();
                }
                let result = IntentRequester::new(owner).request(&proposal, Duration::from_secs(3));
                assert_eq!(
                    result.is_ok(),
                    matches!(scenario, "success" | "completion-mismatch"),
                    "{scenario}"
                );
            }
            assert_eq!(
                manager
                    .0
                    .confirm_active_response_once(Duration::from_secs(3))
                    .is_ok(),
                matches!(scenario, "success" | "completion-mismatch")
            );
            assert!(
                manager
                    .0
                    .confirm_active_response_once(Duration::from_secs(3))
                    .is_err()
            );
            if matches!(scenario, "success" | "completion-mismatch") {
                use std::os::unix::process::ExitStatusExt;
                let zero = std::process::ExitStatus::from_raw(0);
                let evidence = crate::supervisor_recovery::WatchdogExchangeEvidence {
                    exchange: Ok(()),
                    recovery: crate::supervisor_recovery::WatchdogRecoveryEvidence {
                        wait: Ok(zero),
                        termination_error: None,
                        reaped_status: Some(zero),
                        cgroup_cleanup: Ok(()),
                    },
                    watchdog_result: Some(Ok(crate::supervisor_recovery::WatchdogOutcome {
                        payload_status: zero,
                        worker_status: zero,
                    })),
                };
                let mut position = expected.target.clone();
                if scenario == "completion-mismatch" {
                    position.record.transaction_id = "other".into();
                }
                assert_eq!(
                    unsafe {
                        manager.0.observe_completion_once(
                            position.clone(),
                            &evidence,
                            Duration::from_secs(3),
                        )
                    }
                    .is_ok(),
                    scenario == "success"
                );
                assert!(
                    unsafe {
                        manager.0.observe_completion_once(
                            position,
                            &evidence,
                            Duration::from_secs(3),
                        )
                    }
                    .is_err()
                );
                eprintln!("MANAGER_COMPLETION_SCENARIO_PASSED={scenario}");
            }
            assert_eq!(
                journal.head_position()?,
                Some(
                    if matches!(
                        scenario,
                        "success" | "completion-mismatch" | "lost-response"
                    ) {
                        expected.target
                    } else {
                        expected.previous
                    }
                )
            );
            assert!(journal.pending_transition()?.is_none());
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            assert_eq!(
                manager
                    .0
                    .child_mut()
                    .wait(Duration::from_millis(10))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            drop(journal);
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            manager.0.child_mut().kill()?;
            manager.0.child_mut().wait(Duration::from_secs(3))?;
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_ok());
            eprintln!("MANAGER_RESPONSE_SCENARIO_PASSED={scenario}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper, cgroup and disposable Btrfs guest"]
    fn execed_observer_exchanges_with_initialized_manager() -> io::Result<()> {
        use crate::pidfd_lifecycle::ChildIdentity;
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
        };
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::process::CommandExt;

        struct BoundedChild(Child);
        impl Drop for BoundedChild {
            fn drop(&mut self) {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                if let Err(error) = stop_and_reap_test_child(&mut self.0) {
                    eprintln!("fixture child cleanup incomplete: {error}");
                }
            }
        }

        for scenario in ["success", "mismatch", "wrong-root"] {
            let parent = tempfile::Builder::new()
                .prefix("observer-manager-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                )?;
            let group_dir = tempfile::Builder::new()
                .prefix("observer-manager-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                        .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
                )?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"baseline")?;
            let target = parent.path().join("target");
            std::fs::create_dir(&target)?;
            let journal_path = new_journal(parent.path(), "journal")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "observer".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("observer", &group) }
                .map_err(io::Error::other)?;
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
            let paths = ManagerPaths {
                journal: &journal_path,
                source: &source,
                parent: parent.path(),
                target: &target,
                transaction: "observer",
            };
            let mut manager = KillOnDrop(
                unsafe {
                    ManagerProcess::spawn_initialized(
                        Path::new("/backwrap-storage-manager"),
                        &paths,
                        Duration::from_secs(10),
                    )
                }
                .map_err(|_| io::Error::other("manager spawn failed"))?,
            );
            unsafe { manager.0.handoff_journal_once(&journal) }?;
            manager.0.prepare_once()?;
            let mut guardian = BoundedChild(Command::new("/bin/sleep").arg("120").spawn()?);
            let guardian_identity = unsafe { ChildIdentity::open(&guardian.0) }?;
            let manager_pidfd = manager
                .0
                .child_mut()
                .identity()
                .as_fd()
                .try_clone_to_owned()?;
            let namespace = manager.0.namespace().unwrap().try_clone_to_owned()?;
            let root = manager.0.root().unwrap().try_clone_to_owned()?;
            let (observer_channel, manager_peer) = UnixStream::pair()?;
            let (mut launcher, observer_bootstrap) = UnixStream::pair()?;
            launcher.set_read_timeout(Some(Duration::from_secs(12)))?;
            let fds = [
                namespace.as_raw_fd(),
                root.as_raw_fd(),
                guardian_identity.as_fd().as_raw_fd(),
                manager_pidfd.as_raw_fd(),
                observer_channel.as_raw_fd(),
                observer_bootstrap.as_raw_fd(),
            ];
            let mut command = Command::new("/backwrap-manager-observer");
            for fd in fds {
                command.arg(fd.to_string());
            }
            command
                .arg(if scenario == "wrong-root" {
                    &source
                } else {
                    &target
                })
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    if libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    for fd in fds {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let mut observer = BoundedChild(command.spawn()?);
            let mut ready = [0u8; 1];
            launcher.read_exact(&mut ready)?;
            assert_eq!(&ready, b"R");
            assert!(observer.0.try_wait()?.is_none());
            let lock = std::fs::metadata(journal_path.join("lock"))?;
            use std::os::unix::fs::MetadataExt;
            for entry in std::fs::read_dir(format!("/proc/{}/fd", observer.0.id()))? {
                let entry = entry?;
                let metadata = std::fs::metadata(entry.path())?;
                assert!(
                    metadata.dev() != lock.dev() || metadata.ino() != lock.ino(),
                    "observer inherited journal lock"
                );
            }
            assert!(observer.0.try_wait()?.is_none());
            drop(observer_channel);
            drop(observer_bootstrap);
            unsafe { manager.0.begin_active_response_once(&manager_peer, &group) }?;
            drop(manager_peer);
            let mut proposal = expected.clone();
            if scenario == "mismatch" {
                proposal.previous.record.transaction_id = "different".into();
                proposal.target.record.transaction_id = "different".into();
            }
            launcher.write_all(&serde_json::to_vec(&proposal).map_err(io::Error::other)?)?;
            launcher.shutdown(Shutdown::Write)?;
            let mut reply = [0u8; 1];
            if scenario == "wrong-root" {
                assert_eq!(launcher.read(&mut reply)?, 0);
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                loop {
                    if let Some(status) = observer.0.try_wait()? {
                        assert!(!status.success());
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(io::Error::other("observer did not exit after wrong root"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            } else {
                launcher.read_exact(&mut reply)?;
                assert_eq!(&reply, if scenario == "success" { b"O" } else { b"U" });
            }
            let mut processed = [0u8; 1];
            assert_eq!(manager.0.channel.recv(&mut processed)?, 1);
            assert_eq!(&processed, if scenario == "success" { b"S" } else { b"E" });
            assert_eq!(
                journal.head_position()?,
                Some(if scenario == "success" {
                    expected.target
                } else {
                    expected.previous
                })
            );
            assert!(journal.pending_transition()?.is_none());
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            assert_eq!(
                manager
                    .0
                    .child_mut()
                    .wait(Duration::from_millis(10))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            if scenario != "wrong-root" {
                assert!(observer.0.try_wait()?.is_none());
            }
            let _ = guardian.0.try_wait()?;
            eprintln!("MANAGER_OBSERVER_SCENARIO_PASSED={scenario}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires execed guardian, manager and disposable Btrfs guest"]
    fn real_guardian_manager_observer_stays_gated() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, JournalPosition, ProtectedJournal, Record, State, TransitionIntent,
        };
        use std::io::{Read, Write};
        use std::net::Shutdown;

        struct BoundedObserver(Child);
        impl Drop for BoundedObserver {
            fn drop(&mut self) {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                if let Err(error) = stop_and_reap_test_child(&mut self.0) {
                    eprintln!("observer cleanup incomplete: {error}");
                    if !std::thread::panicking() {
                        panic!("observer cleanup incomplete");
                    }
                }
            }
        }

        for scenario in [
            "success",
            "mismatch",
            "wrong-root",
            "bad-intent",
            "probe-unavailable",
            "landlock-unavailable",
            "disconnected",
            "manager-death-before-delivery",
            "guardian-death-before-delivery",
            "preparation-post-fault",
            "retained-intent-success",
            "retained-intent-legacy",
            "retained-intent-custodian-before-intent",
            "retained-intent-owner-stall",
            "retained-intent-manager-stall",
            "retained-intent-partial-write",
            "retained-intent-lost-ack",
            "retained-intent-monitor-loss",
            "gated-worker",
            "gated-worker-nested",
            "gated-worker-nested-release",
            "gated-worker-nested-exec-composed-success",
            "gated-worker-nested-exec-composed-release-failure",
            "gated-worker-nested-exec-composed-observe-failure",
            "gated-worker-nested-exec-composed-invalid-timeout",
            "gated-worker-nested-exec-composed-zero-nonce",
            "gated-worker-nested-exec-composed-malformed-intent",
            "gated-worker-nested-exec-composed-existing-intent",
            "gated-worker-nested-exec-composed-direct-fault-write",
            "gated-worker-nested-exec-composed-direct-fault-file-sync",
            "gated-worker-nested-exec-composed-direct-fault-publish",
            "gated-worker-nested-exec-composed-direct-fault-directory-sync",
            "gated-worker-nested-exec-composed-direct-fault-staging-sync",
            "gated-worker-nested-exec-composed-supervisor-fault-write",
            "gated-worker-nested-exec-composed-supervisor-fault-file-sync",
            "gated-worker-nested-exec-composed-supervisor-fault-publish",
            "gated-worker-nested-exec-composed-supervisor-fault-directory-sync",
            "gated-worker-nested-exec-composed-supervisor-fault-staging-sync",
            "gated-worker-nested-exec-fault",
            "gated-worker-nested-exec-custodian-death",
            "gated-worker-nested-exec-manager-death",
            "gated-worker-nested-exec-owner-death",
            "gated-worker-nested-exec-worker-death",
            "gated-worker-nested-exec-timeout",
            "gated-worker-nested-release-failure",
            "gated-worker-nested-custodian-loss",
            "gated-worker-nested-custodian-loss-before-attach",
            "gated-worker-nested-missing-helper",
            "gated-worker-invalid-argument",
            "gated-worker-oversized-argument",
            "gated-worker-before-placement",
            "gated-worker-timeout",
            "gated-worker-disconnected",
            "gated-worker-wrong-root",
            "gated-worker-bad-namespace",
            "gated-worker-post-authorization-death",
            "gated-worker-helper-start-failure",
            "gated-worker-helper-after-spawn",
            "gated-worker-helper-worker-only-fence",
            "custodian-success",
            "custodian-loss",
            "custodian-monitor-fault",
            "custodian-monitor-after-observation-disconnect",
            "custodian-monitor-fault-before-observe",
            "custodian-monitor-spawn-failure",
            "custodian-post-spawn-failure",
            "custodian-dead-before-monitor",
            "custodian-failed-start",
        ] {
            for manager_owned in [false, true] {
                if matches!(scenario, "probe-unavailable" | "landlock-unavailable")
                    && !manager_owned
                {
                    continue;
                }
                if (scenario.starts_with("retained-intent-")
                    || scenario == "preparation-post-fault"
                    || scenario.starts_with("gated-worker"))
                    && manager_owned
                {
                    continue;
                }
                if matches!(
                    scenario,
                    "custodian-success"
                        | "custodian-loss"
                        | "custodian-monitor-fault"
                        | "custodian-monitor-after-observation-disconnect"
                        | "custodian-monitor-fault-before-observe"
                        | "custodian-monitor-spawn-failure"
                        | "custodian-post-spawn-failure"
                        | "custodian-dead-before-monitor"
                        | "custodian-failed-start"
                ) && manager_owned
                {
                    continue;
                }
                let parent = tempfile::Builder::new()
                    .prefix("guarded-observer-")
                    .tempdir_in(
                        std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                            .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                    )?;
                let group_dir = tempfile::Builder::new()
                    .prefix("guarded-observer-")
                    .tempdir_in(
                        std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                            .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
                    )?;
                let group = unsafe { Cgroup::open(group_dir.path()) }?;
                let source = parent.path().join("source");
                assert!(
                    Command::new("/usr/bin/btrfs")
                        .args(["subvolume", "create"])
                        .arg(&source)
                        .status()?
                        .success()
                );
                std::fs::write(source.join("file"), b"baseline")?;
                let payload_marker = parent.path().join("payload-ran");
                let payload_fixture = parent.path().join("payload-fixture");
                use std::os::unix::ffi::OsStringExt;
                let payload_arguments = vec![
                    std::ffi::OsString::from("--"),
                    std::ffi::OsString::from("pause-after-authorization"),
                    std::ffi::OsString::from("--option"),
                    std::ffi::OsString::from(""),
                    std::ffi::OsString::from("two words"),
                    std::ffi::OsString::from_vec(vec![0xff, b'x']),
                ];
                let invalid_arguments = vec![std::ffi::OsString::from_vec(vec![b'a', 0, b'b'])];
                let oversized_arguments = vec![std::ffi::OsString::from("x".repeat(1 << 20))];
                if scenario.starts_with("gated-worker-nested-exec-")
                    || scenario == "gated-worker-nested-release-failure"
                    || matches!(
                        scenario,
                        "gated-worker"
                            | "gated-worker-helper-worker-only-fence"
                            | "gated-worker-nested"
                            | "gated-worker-nested-release"
                            | "gated-worker-nested-exec-fault"
                            | "gated-worker-nested-custodian-loss"
                            | "gated-worker-nested-custodian-loss-before-attach"
                    )
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::write(
                        &payload_fixture,
                        format!(
                            "#!/bin/sh\nprintf executed > '{}'\n",
                            payload_marker.display()
                        ),
                    )?;
                    if scenario.starts_with("gated-worker-nested-exec-")
                        || scenario == "gated-worker-nested-release-failure"
                        || scenario == "gated-worker-nested"
                        || scenario == "gated-worker-nested-release"
                        || scenario == "gated-worker-nested-exec-fault"
                        || scenario == "gated-worker-nested-custodian-loss"
                        || scenario == "gated-worker-nested-custodian-loss-before-attach"
                    {
                        std::fs::write(
                            source.join("payload-fixture"),
                            "#!/bin/sh\nprintf executed > /work/payload-ran\n",
                        )?;
                        std::fs::set_permissions(
                            source.join("payload-fixture"),
                            std::fs::Permissions::from_mode(0o700),
                        )?;
                    }
                    std::fs::set_permissions(
                        &payload_fixture,
                        std::fs::Permissions::from_mode(0o700),
                    )?;
                    assert!(Command::new(&payload_fixture).status()?.success());
                    assert_eq!(std::fs::read(&payload_marker)?, b"executed");
                    std::fs::remove_file(&payload_marker)?;
                    eprintln!("GUARDED_PAYLOAD_MARKER_CONTROL=passed");
                }
                let target = parent.path().join("target");
                std::fs::create_dir(&target)?;
                let journal_path = new_journal(parent.path(), "journal")?;
                let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
                let initial = Record {
                    version: 1,
                    transaction_id: "guarded-observer".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                };
                unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
                unsafe { journal.publish_cgroup_identity("guarded-observer", &group) }
                    .map_err(io::Error::other)?;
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
                let paths = ManagerPaths {
                    journal: &journal_path,
                    source: &source,
                    parent: parent.path(),
                    target: &target,
                    transaction: "guarded-observer",
                };
                let manager = unsafe {
                    ManagerProcess::spawn_initialized(
                        Path::new("/backwrap-storage-manager"),
                        &paths,
                        Duration::from_secs(10),
                    )
                }
                .map_err(|_| io::Error::other("manager spawn failed"))?;
                let mut guarded = KillHandoffFixtureOnDrop(
                    unsafe { GuardedManager::new(journal, group, manager) }
                        .map_err(|_| io::Error::other("guarded composition failed"))?,
                );
                unsafe {
                    guarded.0.handoff_once(
                        Path::new("/backwrap-transaction-guardian"),
                        Duration::from_secs(8),
                    )
                }?;
                guarded.0.preparation_post_fault = scenario == "preparation-post-fault";
                let prepared = unsafe { guarded.0.prepare_gated_workspace_once() };
                if scenario == "preparation-post-fault" {
                    assert!(
                        prepared
                            .unwrap_err()
                            .to_string()
                            .contains("post-preparation")
                    );
                    assert!(guarded.0.manager.root().is_some());
                    assert!(guarded.0.manager.namespace().is_some());
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    assert!(!guarded.0.preparation_succeeded);
                    assert!(
                        unsafe {
                            guarded
                                .0
                                .exchange_retained_intent_once(&expected, Duration::from_secs(3))
                        }
                        .is_err()
                    );
                    assert!(guarded.0.retained_exchange_attempted);
                    assert!(!guarded.0.manager.publication_attempted);
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    match unsafe { ProtectedJournal::open(&journal_path) } {
                        Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                        Ok(_) => panic!("retained journal lock was unexpectedly available"),
                    }
                    assert!(
                        unsafe { guarded.0.prepare_gated_workspace_once() }
                            .unwrap_err()
                            .to_string()
                            .contains("already attempted")
                    );
                    guarded.cleanup_checked()?;
                    eprintln!("GUARDED_PREPARATION_POST_FAILURE_RETAINED=passed");
                    continue;
                }
                prepared?;
                if scenario.starts_with("gated-worker") {
                    let mut supervisor_identity_process = None;
                    guarded.0.worker_before_placement_fault =
                        scenario == "gated-worker-before-placement";
                    guarded.0.worker_bad_mount = match scenario {
                        "gated-worker-wrong-root" => Some(false),
                        "gated-worker-bad-namespace" => Some(true),
                        _ => None,
                    };
                    guarded.0.worker_setup_kill_after_authorization =
                        scenario == "gated-worker-post-authorization-death";
                    unsafe {
                        guarded.0.retain_private_no_journal_owner_once(
                            Path::new("/backwrap-transaction-owner"),
                            &target,
                            Some(&journal_path.join("lock")),
                        )?;
                        guarded.0.retain_custodian_once(
                            Path::new("/backwrap-recovery-custodian"),
                            Duration::from_secs(8),
                        )?;
                        if scenario.contains("-supervisor-fault-") {
                            let process = GroupMember(
                                Command::new("/bin/busybox")
                                    .args(["sleep", "300"])
                                    .spawn()?,
                            );
                            let owner = crate::pidfd_lifecycle::ChildIdentity::open(&process.0)?
                                .as_fd()
                                .try_clone_to_owned()?;
                            guarded.0.retain_recovery_owner_supervisor_once(
                                Path::new("/backwrap-recovery-custodian"),
                                &owner,
                                Duration::from_secs(8),
                            )?;
                            supervisor_identity_process = Some(process);
                        }
                        let nested = scenario.starts_with("gated-worker-nested");
                        let attached = guarded.0.retain_gated_worker_inner(
                            Path::new("/backwrap-fixture-supervisor"),
                            if scenario == "gated-worker-helper-start-failure"
                                || scenario == "gated-worker-nested-missing-helper"
                            {
                                Path::new("/missing-helper")
                            } else if scenario == "gated-worker-helper-after-spawn" {
                                Path::new("/backwrap-fixture-supervisor")
                            } else {
                                Path::new("/backwrap-exec-helper")
                            },
                            if scenario.starts_with("gated-worker-nested-exec-")
                                || scenario == "gated-worker-nested-release-failure"
                                || scenario == "gated-worker-nested"
                                || scenario == "gated-worker-nested-release"
                                || scenario == "gated-worker-nested-exec-fault"
                                || scenario == "gated-worker-nested-custodian-loss"
                                || scenario == "gated-worker-nested-custodian-loss-before-attach"
                            {
                                Path::new("/work/payload-fixture")
                            } else if matches!(
                                scenario,
                                "gated-worker" | "gated-worker-helper-worker-only-fence"
                            ) {
                                &payload_fixture
                            } else {
                                Path::new("/backwrap-restricted-payload")
                            },
                            if scenario.starts_with("gated-worker-nested-exec-")
                                || scenario == "gated-worker-nested-release-failure"
                                || scenario == "gated-worker"
                                || scenario == "gated-worker-nested"
                                || scenario == "gated-worker-nested-release"
                                || scenario == "gated-worker-nested-exec-fault"
                                || scenario == "gated-worker-nested-custodian-loss"
                                || scenario == "gated-worker-nested-custodian-loss-before-attach"
                            {
                                &payload_arguments
                            } else if scenario == "gated-worker-invalid-argument" {
                                &invalid_arguments
                            } else if scenario == "gated-worker-oversized-argument" {
                                &oversized_arguments
                            } else {
                                &[]
                            },
                            if nested {
                                Some(Path::new("/usr/bin/bwrap"))
                            } else {
                                None
                            },
                            if scenario == "gated-worker-timeout"
                                || scenario == "gated-worker-helper-after-spawn"
                            {
                                Duration::from_millis(500)
                            } else {
                                Duration::from_secs(8)
                            },
                        );
                        if scenario == "gated-worker-invalid-argument" {
                            assert_eq!(attached.unwrap_err().kind(), io::ErrorKind::InvalidInput);
                            assert!(guarded.0.gated_worker.is_none());
                            assert!(!guarded.0.cgroup.populated()?);
                            assert_eq!(
                                guarded.0.journal.head_position()?,
                                Some(expected.previous.clone())
                            );
                            eprintln!("GUARDED_WORKER_INVALID_ARGUMENT_RETAINED=passed");
                            continue;
                        } else if scenario == "gated-worker-oversized-argument" {
                            assert_eq!(attached.unwrap_err().raw_os_error(), Some(libc::E2BIG));
                            assert!(guarded.0.gated_worker.is_none());
                            assert!(!guarded.0.cgroup.populated()?);
                            assert_eq!(
                                guarded.0.journal.head_position()?,
                                Some(expected.previous.clone())
                            );
                            eprintln!("GUARDED_WORKER_OVERSIZED_ARGUMENT_RETAINED=passed");
                            continue;
                        } else if scenario == "gated-worker-before-placement" {
                            assert_eq!(
                                attached.unwrap_err().to_string(),
                                "injected before placement"
                            );
                        } else {
                            attached?;
                        }
                    }
                    let worker = guarded.0.gated_worker.as_mut().expect("worker retained");
                    let pid = worker.child.id();
                    if scenario != "gated-worker-timeout" {
                        assert!(worker.child.try_wait()?.is_none());
                        let members =
                            std::fs::read_to_string(group_dir.path().join("cgroup.procs"))?;
                        assert_eq!(
                            members.lines().any(|line| line == pid.to_string()),
                            scenario != "gated-worker-before-placement"
                        );
                    }
                    assert_eq!(
                        guarded.0.gated_worker_identity().is_some(),
                        scenario != "gated-worker-before-placement"
                    );
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    assert!(
                        unsafe {
                            guarded.0.retain_gated_worker_once(
                                Path::new("/backwrap-fixture-supervisor"),
                                Path::new("/backwrap-exec-helper"),
                                Path::new("/backwrap-restricted-payload"),
                                Duration::from_secs(8),
                            )
                        }
                        .is_err()
                    );
                    match unsafe { ProtectedJournal::open(&journal_path) } {
                        Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                        Ok(_) => panic!("retained journal lock was unexpectedly available"),
                    }
                    if matches!(
                        scenario,
                        "gated-worker-wrong-root"
                            | "gated-worker-bad-namespace"
                            | "gated-worker-post-authorization-death"
                    ) {
                        let error =
                            unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(3)) }
                                .unwrap_err();
                        match scenario {
                            "gated-worker-wrong-root" => {
                                assert_eq!(error.to_string(), "worker rejected mount root")
                            }
                            "gated-worker-bad-namespace" => {
                                assert_eq!(error.to_string(), "worker rejected mount namespace")
                            }
                            "gated-worker-post-authorization-death" => {
                                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof)
                            }
                            _ => unreachable!(),
                        }
                        assert!(guarded.0.worker_setup_attempted);
                        assert!(guarded.0.gated_worker_identity().is_some());
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.previous.clone())
                        );
                        match unsafe { ProtectedJournal::open(&journal_path) } {
                            Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                            Ok(_) => panic!("retained journal lock was unexpectedly available"),
                        }
                        assert!(
                            unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(1)) }
                                .is_err()
                        );
                        eprintln!("GUARDED_WORKER_MOUNT_REJECTED={scenario}");
                    } else if scenario == "gated-worker-disconnected" {
                        guarded
                            .0
                            .gated_worker
                            .as_mut()
                            .unwrap()
                            .channel
                            .shutdown(Shutdown::Both)?;
                        assert!(
                            unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(3)) }
                                .is_err()
                        );
                        assert!(guarded.0.worker_setup_attempted);
                        assert!(guarded.0.gated_worker_identity().is_some());
                        eprintln!("GUARDED_WORKER_MOUNT_DISCONNECT=passed");
                    } else if scenario == "gated-worker-helper-start-failure"
                        || scenario == "gated-worker-helper-after-spawn"
                    {
                        unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(3)) }?;
                        assert!(
                            unsafe { guarded.0.prepare_worker_helper_once(Duration::from_secs(5)) }
                                .is_err()
                        );
                        if scenario == "gated-worker-helper-start-failure" {
                            assert!(guarded.0.helper_descriptors.is_empty());
                        } else {
                            assert_eq!(guarded.0.helper_descriptors.len(), 1);
                            let mut watched = libc::pollfd {
                                fd: guarded.0.helper_descriptors[0].as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            assert_eq!(unsafe { libc::poll(&mut watched, 1, 0) }, 0);
                            eprintln!("GUARDED_HELPER_AFTER_SPAWN_RETAINED=passed");
                        }
                        assert!(guarded.0.gated_worker_identity().is_some());
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.previous.clone())
                        );
                        match unsafe { ProtectedJournal::open(&journal_path) } {
                            Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                            Ok(_) => panic!("retained journal lock was unexpectedly available"),
                        }
                        eprintln!("GUARDED_HELPER_START_FAILURE_RETAINED=passed");
                    } else if scenario.starts_with("gated-worker-nested-exec-")
                        || scenario == "gated-worker-nested-release-failure"
                        || scenario == "gated-worker-nested"
                        || scenario == "gated-worker-nested-release"
                        || scenario == "gated-worker-nested-exec-fault"
                        || scenario == "gated-worker-nested-custodian-loss"
                        || scenario == "gated-worker-nested-custodian-loss-before-attach"
                        || scenario == "gated-worker-nested-missing-helper"
                    {
                        if scenario != "gated-worker-nested-missing-helper" {
                            unsafe {
                                guarded.0.exchange_retained_intent_once(
                                    &expected,
                                    Duration::from_secs(8),
                                )
                            }?;
                            eprintln!("GUARDED_NESTED_OWNER_BOOTSTRAP_COMPLETED=passed");
                        }
                        unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(3)) }?;
                        eprintln!("GUARDED_NESTED_STAGE=mount-verified");
                        let result = unsafe {
                            guarded
                                .0
                                .prepare_nested_worker_helper_once(Duration::from_secs(8))
                        };
                        if scenario != "gated-worker-nested-missing-helper" {
                            let helper = result.map_err(|error| {
                                io::Error::other(format!("nested helper preparation: {error}"))
                            })?;
                            eprintln!("GUARDED_NESTED_STAGE=helper-prepared");
                            assert_eq!(guarded.0.helper_descriptors.len(), 1);
                            let root = format!("/proc/{helper}/root");
                            assert!(
                                std::fs::metadata(format!("{root}/work/payload-fixture"))
                                    .map_err(|error| io::Error::other(format!(
                                        "nested fixture from helper root: {error}"
                                    )))?
                                    .is_file()
                            );
                            assert!(
                                !std::path::Path::new(&format!("{root}{}", journal_path.display()))
                                    .exists()
                            );
                            let namespace_path = format!(
                                "/proc/{}/ns/mnt",
                                guarded.0.gated_worker.as_ref().unwrap().child.id()
                            );
                            let namespace = std::fs::File::open(namespace_path)?;
                            use std::os::unix::process::CommandExt;
                            let status = unsafe {
                                Command::new("/usr/bin/test")
                                    .arg(target.join("file"))
                                    .arg("-ef")
                                    .arg(format!("{root}/work/file"))
                                    .pre_exec(move || {
                                        if libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS)
                                            != 0
                                        {
                                            return Err(io::Error::last_os_error());
                                        }
                                        Ok(())
                                    })
                                    .status()
                            }
                            .map_err(|error| {
                                io::Error::other(format!("nested workspace comparison: {error}"))
                            })?;
                            assert!(
                                status.success(),
                                "nested workspace does not match manager mount"
                            );
                            let bytes = std::fs::read(format!("/proc/{helper}/cmdline"))?;
                            let fields: Vec<_> = bytes.split(|byte| *byte == 0).collect();
                            let expected: Vec<_> = payload_arguments
                                .iter()
                                .map(|arg| {
                                    use std::os::unix::ffi::OsStrExt;
                                    arg.as_bytes()
                                })
                                .collect();
                            assert_eq!(
                                &fields[fields.len() - expected.len() - 1..fields.len() - 1],
                                expected.as_slice()
                            );
                            assert!(
                                !std::path::Path::new(&format!("{root}/work/payload-ran")).exists()
                            );
                            std::thread::sleep(Duration::from_secs(9));
                            let worker = guarded.0.gated_worker.as_ref().unwrap();
                            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                            assert_eq!(
                                unsafe {
                                    libc::waitid(
                                        libc::P_PIDFD,
                                        worker.identity().unwrap().as_raw_fd() as libc::id_t,
                                        &mut info,
                                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                                    )
                                },
                                0
                            );
                            if unsafe { info.si_pid() } != 0 {
                                let mut watched = libc::pollfd {
                                    fd: guarded.0.helper_descriptors[0].as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                let helper_state = unsafe { libc::poll(&mut watched, 1, 0) };
                                return Err(io::Error::other(format!(
                                    "nested worker exited: code={} status={} helper_poll={helper_state} helper_revents={}",
                                    info.si_code,
                                    unsafe { info.si_status() },
                                    watched.revents
                                )));
                            }
                            ensure_manager_live(guarded.0.owner.as_ref().unwrap())?;
                            guarded.0.custodian_monitor_live()?;
                            guarded.0.watchdog.as_mut().unwrap().death_monitor_live()?;
                            eprintln!("GUARDED_NESTED_DELAYED_CUSTODY_LIVE=passed");
                            let mut watched = libc::pollfd {
                                fd: guarded.0.helper_descriptors[0].as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            assert_eq!(unsafe { libc::poll(&mut watched, 1, 0) }, 0);
                            assert!(
                                !std::path::Path::new(&format!("{root}/work/payload-ran")).exists()
                            );
                            let (mut trace, _gate_fd) =
                                unsafe { guarded.0.take_nested_trace_once() }?;
                            assert_eq!(
                                crate::supervisor_transfer::pidfd_target(&trace.identity())?,
                                helper
                            );
                            assert!(unsafe { guarded.0.take_nested_trace_once() }.is_err());
                            if scenario == "gated-worker-nested-custodian-loss"
                                || scenario == "gated-worker-nested-custodian-loss-before-attach"
                            {
                                let mut checks = 0;
                                let error = unsafe {
                                    guarded.0.observe_retained_nested_gate_with(
                                        &mut trace,
                                        Duration::from_secs(8),
                                        &mut |guarded| {
                                            checks += 1;
                                            if checks
                                                == if scenario.ends_with("before-attach") {
                                                    1
                                                } else {
                                                    2
                                                }
                                            {
                                                guarded
                                                    .custodian_identity
                                                    .as_ref()
                                                    .unwrap()
                                                    .kill()?;
                                                let identity = guarded
                                                    .custodian_identity
                                                    .as_ref()
                                                    .unwrap()
                                                    .as_fd();
                                                let deadline =
                                                    Instant::now() + Duration::from_secs(3);
                                                loop {
                                                    let left = deadline
                                                        .saturating_duration_since(Instant::now());
                                                    if left.is_zero() {
                                                        return Err(io::Error::new(
                                                            io::ErrorKind::TimedOut,
                                                            "custodian death not observed",
                                                        ));
                                                    }
                                                    let mut watched = libc::pollfd {
                                                        fd: identity.as_raw_fd(),
                                                        events: libc::POLLIN,
                                                        revents: 0,
                                                    };
                                                    let result = libc::poll(
                                                        &mut watched,
                                                        1,
                                                        left.as_millis().min(i32::MAX as u128)
                                                            as i32,
                                                    );
                                                    if result > 0
                                                        && watched.revents & libc::POLLIN != 0
                                                    {
                                                        break;
                                                    }
                                                    if result < 0
                                                        && io::Error::last_os_error().kind()
                                                            != io::ErrorKind::Interrupted
                                                    {
                                                        return Err(io::Error::last_os_error());
                                                    }
                                                }
                                            }
                                            Ok(())
                                        },
                                    )
                                }
                                .unwrap_err();
                                assert_eq!(
                                    checks,
                                    if scenario.ends_with("before-attach") {
                                        1
                                    } else {
                                        2
                                    }
                                );
                                eprintln!("GUARDED_NESTED_CUSTODIAN_LOSS_ERROR={error}");
                                assert!(error.to_string().contains("custodian"), "{error}");
                                if !scenario.ends_with("before-attach") {
                                    let trace_cleanup =
                                        trace.terminate_and_wait(Duration::from_secs(5));
                                    assert!(trace_cleanup.is_ok(), "{trace_cleanup:?}");
                                }
                                let evidence =
                                    guarded.0.custodian_loss_evidence(Duration::from_secs(12))?;
                                assert!(evidence.observation.is_ok(), "{:?}", evidence.observation);
                                assert!(evidence.fencing.is_ok(), "{:?}", evidence.fencing);
                                assert!(!guarded.0.cgroup.populated()?);
                                assert!(
                                    !std::path::Path::new(&format!("{root}/work/payload-ran"))
                                        .exists()
                                );
                                match unsafe { ProtectedJournal::open(&journal_path) } {
                                    Err(error) => {
                                        assert_eq!(error.kind(), io::ErrorKind::WouldBlock)
                                    }
                                    Ok(_) => {
                                        panic!("retained journal lock was unexpectedly available")
                                    }
                                }
                                eprintln!("GUARDED_NESTED_CUSTODIAN_LOSS_FENCED={scenario}");
                                guarded.cleanup_checked()?;
                                continue;
                            }
                            if scenario.starts_with("gated-worker-nested-exec-composed-") {
                                let retained_root =
                                    guarded.0.manager.root().ok_or_else(|| {
                                        io::Error::other("manager root unavailable")
                                    })?;
                                let retained_marker = format!(
                                    "/proc/self/fd/{}/payload-ran",
                                    retained_root.as_raw_fd()
                                );
                                let publication_fault = if scenario.ends_with("fault-write") {
                                    Some(crate::transaction_record::Stage::Write)
                                } else if scenario.ends_with("fault-file-sync") {
                                    Some(crate::transaction_record::Stage::FileSync)
                                } else if scenario.ends_with("fault-publish") {
                                    Some(crate::transaction_record::Stage::Publish)
                                } else if scenario.ends_with("fault-directory-sync") {
                                    Some(crate::transaction_record::Stage::DirectorySync)
                                } else if scenario.ends_with("fault-staging-sync") {
                                    Some(crate::transaction_record::Stage::StagingSync)
                                } else {
                                    None
                                };
                                guarded.0.nested_intent_test_fault = publication_fault;
                                if scenario.ends_with("release-failure") {
                                    guarded.0.nested_release_test_fault = true;
                                } else if scenario.ends_with("observe-failure") {
                                    guarded.0.nested_exec_monitor_fault = true;
                                } else if scenario.ends_with("malformed-intent") {
                                    std::fs::write(
                                        journal_path.join("execution-release-intent.json"),
                                        b"invalid intent",
                                    )?;
                                } else if scenario.ends_with("existing-intent") {
                                    let (helper_pid, helper_gate_fd) =
                                        guarded.0.nested_helper.unwrap();
                                    let gate = guarded
                                        .0
                                        .gated_worker
                                        .as_ref()
                                        .unwrap()
                                        .gate
                                        .as_ref()
                                        .unwrap();
                                    let metadata = gate.metadata()?;
                                    use std::os::unix::fs::MetadataExt;
                                    let intent =
                                        crate::transaction_record::ExecutionReleaseIntent {
                                            version: 1,
                                            position: guarded.0.journal.head_position()?.unwrap(),
                                            attempt_nonce: [72; 16],
                                            boot_id: guarded.0.cgroup.observe_identity()?.boot_id,
                                            helper_pid,
                                            helper_gate_fd,
                                            gate_device: metadata.dev(),
                                            gate_inode: metadata.ino(),
                                        };
                                    unsafe {
                                        guarded.0.journal.persist_execution_release_intent(&intent)
                                    }
                                    .map_err(io::Error::other)?;
                                }
                                let timeout = if scenario.ends_with("invalid-timeout") {
                                    Duration::ZERO
                                } else {
                                    Duration::from_secs(8)
                                };
                                let nonce = if scenario.ends_with("zero-nonce") {
                                    [0; 16]
                                } else {
                                    [71; 16]
                                };
                                let result = unsafe {
                                    guarded.0.observe_guarded_nested_exec_once(
                                        &mut trace, nonce, timeout,
                                    )
                                };
                                if scenario.ends_with("success") {
                                    assert_eq!(result.unwrap(), crate::exec_observation::StartEvidence::KernelExecTransition);
                                    let intent = guarded
                                        .0
                                        .journal
                                        .execution_release_intent()?
                                        .expect("release intent missing");
                                    assert_eq!(intent.attempt_nonce, nonce);
                                    assert_eq!(
                                        intent.helper_pid,
                                        guarded.0.nested_helper.unwrap().0
                                    );
                                    assert!(!std::path::Path::new(&retained_marker).try_exists()?);
                                    trace.detach_after_exec()?;
                                    let deadline = Instant::now() + Duration::from_secs(8);
                                    while !std::path::Path::new(&retained_marker).try_exists()? {
                                        if Instant::now() >= deadline {
                                            return Err(io::Error::other(
                                                "composed payload did not run",
                                            ));
                                        }
                                        std::thread::sleep(Duration::from_millis(10));
                                    }
                                    assert_eq!(std::fs::read(&retained_marker)?, b"executed");
                                } else {
                                    let error = result.unwrap_err();
                                    let expected = if publication_fault.is_some()
                                        || scenario.ends_with("release-failure")
                                        || scenario.ends_with("zero-nonce")
                                        || scenario.ends_with("malformed-intent")
                                        || scenario.ends_with("existing-intent")
                                    {
                                        GuardedExecStage::ReleaseGate
                                    } else if scenario.ends_with("observe-failure") {
                                        GuardedExecStage::ObserveExec
                                    } else {
                                        GuardedExecStage::ObserveGate
                                    };
                                    assert_eq!(error.stage, expected);
                                    if let Some(stage) = publication_fault {
                                        assert!(error.error.to_string().contains(
                                            "injected release intent publication failure"
                                        ));
                                        assert!(!guarded.0.nested_gate_transfer_test_attempted);
                                        assert!(
                                            guarded.0.gated_worker.as_ref().unwrap().gate.is_some()
                                        );
                                        if scenario.contains("-supervisor-fault-") {
                                            guarded.0.recovery_owner_supervisor_live()?;
                                        }
                                        let intent =
                                            guarded.0.journal.execution_release_intent()?;
                                        if matches!(
                                            stage,
                                            crate::transaction_record::Stage::DirectorySync
                                                | crate::transaction_record::Stage::StagingSync
                                        ) {
                                            assert_eq!(intent.unwrap().attempt_nonce, [71; 16]);
                                        } else {
                                            assert!(intent.is_none());
                                        }
                                    }
                                    if scenario.ends_with("release-failure")
                                        || scenario.ends_with("observe-failure")
                                    {
                                        assert_eq!(
                                            guarded
                                                .0
                                                .journal
                                                .execution_release_intent()?
                                                .unwrap()
                                                .attempt_nonce,
                                            [71; 16]
                                        );
                                    }
                                    if scenario.ends_with("zero-nonce") {
                                        assert!(
                                            guarded.0.journal.execution_release_intent()?.is_none()
                                        );
                                    } else if scenario.ends_with("malformed-intent") {
                                        assert_eq!(
                                            std::fs::read(
                                                journal_path.join("execution-release-intent.json")
                                            )?,
                                            b"invalid intent"
                                        );
                                    } else if scenario.ends_with("existing-intent") {
                                        assert_eq!(
                                            guarded
                                                .0
                                                .journal
                                                .execution_release_intent()?
                                                .unwrap()
                                                .attempt_nonce,
                                            [72; 16]
                                        );
                                    }
                                    if scenario.ends_with("invalid-timeout") {
                                        assert_eq!(error.error.kind(), io::ErrorKind::InvalidInput);
                                    } else {
                                        trace.terminate_and_wait(Duration::from_secs(8))?;
                                    }
                                    assert!(!std::path::Path::new(&retained_marker).try_exists()?);
                                }
                                if scenario.contains("-supervisor-fault-") {
                                    // Avoid signalling the test runner while dismantling its
                                    // supervised fixture; this is not recovery authorization.
                                    let supervisor =
                                        guarded.0.recovery_owner_supervisor.take().unwrap();
                                    let (mut child, channel) = supervisor.into_parts();
                                    drop(channel);
                                    stop_and_reap_test_child(&mut child)?;
                                    guarded.0.recovery_owner_supervisor_attempted = false;
                                }
                                unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                                guarded.cleanup_checked()?;
                                drop(supervisor_identity_process);
                                eprintln!("GUARDED_COMPOSED_EXEC_CASE={scenario}");
                                continue;
                            }
                            unsafe {
                                guarded.0.observe_retained_nested_gate(
                                    &mut trace,
                                    Duration::from_secs(8),
                                )
                            }?;
                            assert!(
                                !std::path::Path::new(&format!("{root}/work/payload-ran")).exists()
                            );
                            if scenario == "gated-worker-nested-release"
                                || scenario == "gated-worker-nested-release-failure"
                                || scenario.starts_with("gated-worker-nested-exec-")
                            {
                                let retained_root =
                                    guarded.0.manager.root().ok_or_else(|| {
                                        io::Error::other("manager root unavailable")
                                    })?;
                                let retained_marker = format!(
                                    "/proc/self/fd/{}/payload-ran",
                                    retained_root.as_raw_fd()
                                );
                                assert!(
                                    unsafe {
                                        guarded.0.observe_retained_nested_gate(
                                            &mut trace,
                                            Duration::from_secs(1),
                                        )
                                    }
                                    .is_err()
                                );
                                if scenario == "gated-worker-nested-release-failure" {
                                    guarded.0.nested_release_test_fault = true;
                                    assert_eq!(
                                        unsafe {
                                            guarded
                                                .0
                                                .release_observed_nested_gate_once(&trace, [71; 16])
                                        }
                                        .unwrap_err()
                                        .kind(),
                                        io::ErrorKind::BrokenPipe
                                    );
                                    assert!(guarded.0.nested_release_attempted);
                                    assert!(!guarded.0.nested_release_succeeded);
                                    assert!(
                                        unsafe {
                                            guarded
                                                .0
                                                .release_observed_nested_gate_once(&trace, [71; 16])
                                        }
                                        .is_err()
                                    );
                                    assert!(
                                        unsafe {
                                            guarded.0.observe_released_nested_exec(
                                                &mut trace,
                                                Duration::from_secs(1),
                                            )
                                        }
                                        .is_err()
                                    );
                                    trace.terminate_and_wait(Duration::from_secs(8))?;
                                    assert!(!std::path::Path::new(&retained_marker).try_exists()?);
                                    unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                                    guarded.cleanup_checked()?;
                                    eprintln!("GUARDED_NESTED_RELEASE_FAILURE_RETAINED=passed");
                                    continue;
                                }
                                unsafe {
                                    guarded
                                        .0
                                        .release_observed_nested_gate_once(&trace, [71; 16])
                                }?;
                                assert!(
                                    unsafe {
                                        guarded
                                            .0
                                            .release_observed_nested_gate_once(&trace, [71; 16])
                                    }
                                    .is_err()
                                );
                                if scenario == "gated-worker-nested-exec-fault" {
                                    guarded.0.nested_exec_monitor_fault = true;
                                    let error = unsafe {
                                        guarded.0.observe_released_nested_exec(
                                            &mut trace,
                                            Duration::from_secs(8),
                                        )
                                    }
                                    .unwrap_err();
                                    assert!(
                                        error.to_string().contains("injected exec monitor failure")
                                    );
                                    assert!(
                                        unsafe {
                                            guarded.0.observe_released_nested_exec(
                                                &mut trace,
                                                Duration::from_secs(1),
                                            )
                                        }
                                        .is_err()
                                    );
                                    trace.terminate_and_wait(Duration::from_secs(8))?;
                                    assert!(!std::path::Path::new(&retained_marker).try_exists()?);
                                    unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                                    guarded.cleanup_checked()?;
                                    eprintln!("GUARDED_NESTED_EXEC_FAILURE_RETAINED=passed");
                                    continue;
                                }
                                let action = match scenario {
                                    "gated-worker-nested-exec-custodian-death" => {
                                        Some(NestedExecTestAction::KillCustodian)
                                    }
                                    "gated-worker-nested-exec-manager-death" => {
                                        Some(NestedExecTestAction::KillManager)
                                    }
                                    "gated-worker-nested-exec-owner-death" => {
                                        Some(NestedExecTestAction::KillOwner)
                                    }
                                    "gated-worker-nested-exec-worker-death" => {
                                        Some(NestedExecTestAction::KillWorker)
                                    }
                                    "gated-worker-nested-exec-timeout" => {
                                        Some(NestedExecTestAction::Timeout)
                                    }
                                    _ => None,
                                };
                                if let Some(action) = action {
                                    guarded.0.nested_exec_test_action = Some(action);
                                    let error = unsafe {
                                        guarded.0.observe_released_nested_exec(
                                            &mut trace,
                                            Duration::from_secs(3),
                                        )
                                    }
                                    .unwrap_err();
                                    if matches!(action, NestedExecTestAction::Timeout) {
                                        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                                    } else {
                                        let message = error.to_string();
                                        assert!(
                                            matches!(
                                                message.as_str(),
                                                "custodian exited or identity unavailable"
                                                    | "custodian loss already observed"
                                                    | "custodian monitor disconnected"
                                                    | "watchdog death already observed"
                                                    | "watchdog death monitor disconnected"
                                                    | "manager is not live"
                                                    | "gated worker exited or identity unavailable"
                                            ),
                                            "unexpected rejection for {scenario}: {error}"
                                        );
                                        let participant_error = match action {
                                            NestedExecTestAction::KillCustodian => {
                                                guarded.0.custodian_process_live().unwrap_err()
                                            }
                                            NestedExecTestAction::KillManager => {
                                                ensure_manager_live(&guarded.0.manager.child)
                                                    .unwrap_err()
                                            }
                                            NestedExecTestAction::KillOwner => ensure_manager_live(
                                                guarded.0.owner.as_ref().unwrap(),
                                            )
                                            .unwrap_err(),
                                            NestedExecTestAction::KillWorker => {
                                                guarded.0.gated_worker_live().unwrap_err()
                                            }
                                            NestedExecTestAction::Timeout => unreachable!(),
                                        };
                                        eprintln!(
                                            "GUARDED_NESTED_EXEC_REJECTION={scenario}:{error}; participant={participant_error}"
                                        );
                                    }
                                    assert!(
                                        unsafe {
                                            guarded.0.observe_released_nested_exec(
                                                &mut trace,
                                                Duration::from_secs(1),
                                            )
                                        }
                                        .is_err()
                                    );
                                    trace.terminate_and_wait(Duration::from_secs(8))?;
                                    assert!(!std::path::Path::new(&retained_marker).try_exists()?);
                                    if matches!(action, NestedExecTestAction::KillCustodian) {
                                        let evidence = guarded
                                            .0
                                            .custodian_loss_evidence(Duration::from_secs(12))?;
                                        assert!(evidence.observation.is_ok());
                                        assert!(evidence.fencing.is_ok());
                                    } else {
                                        unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                                    }
                                    guarded.cleanup_checked()?;
                                    eprintln!("GUARDED_NESTED_EXEC_CASE={scenario}");
                                    continue;
                                }
                                assert_eq!(
                                    unsafe {
                                        guarded.0.observe_released_nested_exec(
                                            &mut trace,
                                            Duration::from_secs(8),
                                        )
                                    }?,
                                    crate::exec_observation::StartEvidence::KernelExecTransition
                                );
                                assert!(
                                    unsafe {
                                        guarded.0.observe_released_nested_exec(
                                            &mut trace,
                                            Duration::from_secs(1),
                                        )
                                    }
                                    .is_err()
                                );
                                trace.detach_after_exec()?;
                                let deadline = Instant::now() + Duration::from_secs(8);
                                while !std::path::Path::new(&retained_marker).exists() {
                                    if Instant::now() >= deadline {
                                        return Err(io::Error::other(
                                            "released payload did not run",
                                        ));
                                    }
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                                assert_eq!(std::fs::read(retained_marker)?, b"executed");
                                eprintln!("GUARDED_NESTED_RELEASED_PAYLOAD=passed");
                                eprintln!("GUARDED_NESTED_MONITORED_EXEC=passed");
                                unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                                guarded.cleanup_checked()?;
                                continue;
                            }
                            assert_eq!(
                                trace
                                    .wait_for_exec(Duration::from_millis(100))
                                    .unwrap_err()
                                    .kind(),
                                io::ErrorKind::TimedOut
                            );
                            assert!(
                                !std::path::Path::new(&format!("{root}/work/payload-ran")).exists()
                            );
                            assert_eq!(
                                crate::supervisor_transfer::pidfd_target(&trace.identity())?,
                                helper
                            );
                            assert!(guarded.0.cgroup.populated()?);
                            match unsafe { ProtectedJournal::open(&journal_path) } {
                                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                                Ok(_) => panic!("retained journal lock was unexpectedly available"),
                            }
                            assert!(unsafe { guarded.0.take_nested_trace_once() }.is_err());
                            trace.terminate_and_wait(Duration::from_secs(8))?;
                            assert!(
                                !std::path::Path::new(&format!("{root}/work/payload-ran")).exists()
                            );
                            eprintln!("GUARDED_NESTED_TRACE_FAILED_WAIT_RETAINED=passed");
                            eprintln!("GUARDED_NESTED_TRACE_GATE_OBSERVED=passed");
                            eprintln!("GUARDED_NESTED_DELAYED_GATE_RETAINED=passed");
                            eprintln!("GUARDED_NESTED_HELPER_GATE_CLOSED=passed");
                        } else {
                            assert!(result.is_err());
                            assert!(!guarded.0.nested_helper_prepared);
                            assert!(unsafe { guarded.0.take_nested_trace_once() }.is_err());
                            assert!(guarded.0.gated_worker_identity().is_some());
                            assert_eq!(
                                guarded.0.journal.head_position()?,
                                Some(expected.previous.clone())
                            );
                            eprintln!("GUARDED_NESTED_TRACE_FAILED_PREPARATION_DENIED=passed");
                            eprintln!("GUARDED_NESTED_MISSING_HELPER_RETAINED=passed");
                        }
                    } else if scenario == "gated-worker"
                        || scenario == "gated-worker-helper-worker-only-fence"
                    {
                        unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(3)) }?;
                        let namespace_path = format!(
                            "/proc/{}/ns/mnt",
                            guarded.0.gated_worker.as_ref().unwrap().child.id()
                        );
                        let namespace = std::fs::File::open(namespace_path)?;
                        use std::os::unix::process::CommandExt;
                        let mut control = Command::new(&payload_fixture);
                        unsafe {
                            control.pre_exec(move || {
                                if libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
                                    return Err(io::Error::last_os_error());
                                }
                                Ok(())
                            });
                        }
                        assert!(control.status()?.success());
                        assert_eq!(std::fs::read(&payload_marker)?, b"executed");
                        std::fs::remove_file(&payload_marker)?;
                        eprintln!("GUARDED_PAYLOAD_NAMESPACE_CONTROL=passed");
                        let helper = unsafe {
                            guarded.0.prepare_worker_helper_once(Duration::from_secs(3))
                        }?;
                        assert_ne!(helper, 0);
                        assert_eq!(guarded.0.helper_descriptors.len(), 1);
                        if scenario == "gated-worker" {
                            let bytes = std::fs::read(format!("/proc/{helper}/cmdline"))?;
                            let expected: Vec<_> = payload_arguments
                                .iter()
                                .map(|arg| {
                                    use std::os::unix::ffi::OsStrExt;
                                    arg.as_bytes()
                                })
                                .collect();
                            let fields: Vec<_> = bytes.split(|byte| *byte == 0).collect();
                            assert_eq!(fields.last(), Some(&&b""[..]));
                            assert!(fields.len() > expected.len());
                            assert_eq!(
                                &fields[fields.len() - expected.len() - 1..fields.len() - 1],
                                expected.as_slice()
                            );
                            eprintln!("GUARDED_HELPER_ARGUMENTS_PRESERVED=passed");
                        }
                        assert!(!payload_marker.exists());
                        assert!(
                            unsafe { guarded.0.prepare_worker_helper_once(Duration::from_secs(1)) }
                                .is_err()
                        );
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.previous.clone())
                        );
                        let pidfd = guarded.0.helper_descriptors[0].as_raw_fd();
                        let mut watched = libc::pollfd {
                            fd: pidfd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        assert_eq!(unsafe { libc::poll(&mut watched, 1, 0) }, 0);
                        eprintln!("GUARDED_WORKER_HELPER_PREPARED_GATE_CLOSED=passed");
                        if scenario == "gated-worker-helper-worker-only-fence" {
                            guarded.0.fence_gated_worker(Duration::from_secs(3))?;
                            assert_eq!(guarded.0.helper_descriptors.len(), 1);
                            assert!(!payload_marker.exists());
                            assert_eq!(
                                guarded.0.journal.head_position()?,
                                Some(expected.previous.clone())
                            );
                            eprintln!("GUARDED_HELPER_WORKER_ONLY_FENCE_RETAINS_IDENTITY=passed");
                        }
                        if scenario == "gated-worker" {
                            assert!(
                                guarded
                                    .0
                                    .gated_worker
                                    .as_mut()
                                    .unwrap()
                                    .child
                                    .try_wait()?
                                    .is_none()
                            );
                            assert!(
                                unsafe {
                                    guarded.0.verify_worker_mount_once(Duration::from_secs(1))
                                }
                                .is_err()
                            );
                            eprintln!("GUARDED_WORKER_MOUNT_VERIFIED=passed");
                        }
                    } else if scenario == "gated-worker-before-placement" {
                        assert!(
                            unsafe { guarded.0.verify_worker_mount_once(Duration::from_secs(1)) }
                                .is_err()
                        );
                    }
                    if scenario == "gated-worker-timeout" {
                        let worker = guarded.0.gated_worker.as_mut().unwrap();
                        worker
                            .channel
                            .set_read_timeout(Some(Duration::from_secs(3)))?;
                        let mut ready = [0];
                        worker.channel.read_exact(&mut ready)?;
                        assert_eq!(&ready, b"R");
                        let deadline = Instant::now() + Duration::from_secs(3);
                        loop {
                            let mut descriptor = libc::pollfd {
                                fd: guarded.0.gated_worker_identity().unwrap().as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let result = unsafe { libc::poll(&mut descriptor, 1, 10) };
                            if result > 0 && descriptor.revents & libc::POLLIN != 0 {
                                break;
                            }
                            assert!(
                                Instant::now() < deadline,
                                "worker did not exit after setup timeout"
                            );
                        }
                        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                        let result = unsafe {
                            libc::waitid(
                                libc::P_PIDFD,
                                guarded.0.gated_worker_identity().unwrap().as_raw_fd()
                                    as libc::id_t,
                                &mut info,
                                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                            )
                        };
                        assert_eq!(result, 0);
                        assert_eq!(info.si_code, libc::CLD_EXITED);
                        assert_eq!(unsafe { info.si_status() }, 124);
                    }
                    unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                    assert!(guarded.0.gated_worker.is_none());
                    guarded.cleanup_checked()?;
                    eprintln!("GUARDED_MANAGER_GATED_WORKER={scenario}");
                    continue;
                }
                if scenario.starts_with("retained-intent-") {
                    guarded.0.retained_exchange_fault = match scenario {
                        "retained-intent-owner-stall" => Some(RetainedExchangeFault::OwnerStall),
                        "retained-intent-manager-stall" => {
                            Some(RetainedExchangeFault::ManagerStall)
                        }
                        "retained-intent-partial-write" => {
                            Some(RetainedExchangeFault::PartialWrite)
                        }
                        "retained-intent-lost-ack" => Some(RetainedExchangeFault::LostAck),
                        "retained-intent-monitor-loss" => Some(RetainedExchangeFault::MonitorLoss),
                        "retained-intent-custodian-before-intent" => {
                            Some(RetainedExchangeFault::CustodianBeforeIntent)
                        }
                        _ => None,
                    };
                    unsafe {
                        if scenario == "retained-intent-legacy" {
                            let (owner, responder) = UnixStream::pair()?;
                            guarded.0.retain_no_journal_owner_once(
                                Path::new("/backwrap-transaction-owner"),
                                &owner,
                                &target,
                                Some(&journal_path.join("lock")),
                            )?;
                            guarded.0.owner_responder = Some(responder);
                        } else {
                            guarded.0.retain_private_no_journal_owner_once(
                                Path::new("/backwrap-transaction-owner"),
                                &target,
                                Some(&journal_path.join("lock")),
                            )?;
                        }
                        guarded.0.retain_custodian_once(
                            Path::new("/backwrap-recovery-custodian"),
                            Duration::from_secs(8),
                        )?;
                    }
                    let timeout = if scenario.ends_with("stall") {
                        Duration::from_millis(200)
                    } else {
                        Duration::from_secs(8)
                    };
                    let started = Instant::now();
                    let exchange =
                        unsafe { guarded.0.exchange_retained_intent_once(&expected, timeout) };
                    if matches!(
                        scenario,
                        "retained-intent-success" | "retained-intent-legacy"
                    ) {
                        exchange?;
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.target.clone())
                        );
                    } else {
                        let error = exchange.unwrap_err();
                        match scenario {
                            "retained-intent-owner-stall" | "retained-intent-manager-stall" => {
                                assert!(
                                    matches!(
                                        error.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ),
                                    "unexpected stalled response error: {error}"
                                );
                                assert!(guarded.0.manager.publication_attempted);
                                assert!(guarded.0.owner_responder.is_none());
                                assert_eq!(
                                    guarded.0.journal.head_position()?,
                                    Some(expected.previous.clone())
                                );
                            }
                            "retained-intent-partial-write" => {
                                assert_eq!(error.to_string(), "injected partial bootstrap write");
                                assert_eq!(
                                    guarded.0.journal.head_position()?,
                                    Some(expected.previous.clone())
                                );
                            }
                            "retained-intent-lost-ack" => {
                                assert_eq!(
                                    error.to_string(),
                                    "injected lost manager acknowledgment"
                                );
                            }
                            "retained-intent-monitor-loss" => {
                                assert_eq!(error.to_string(), "custodian lost during exchange");
                            }
                            "retained-intent-custodian-before-intent" => {
                                assert!(guarded.0.owner_responder.is_some());
                                assert!(!guarded.0.manager.publication_attempted);
                                assert_eq!(
                                    guarded.0.journal.head_position()?,
                                    Some(expected.previous.clone())
                                );
                            }
                            _ => unreachable!(),
                        }
                        if scenario.ends_with("stall") {
                            assert!(started.elapsed() < Duration::from_secs(3));
                        }
                        if scenario == "retained-intent-lost-ack" {
                            assert_eq!(
                                guarded.0.journal.head_position()?,
                                Some(expected.target.clone())
                            );
                        }
                    }
                    assert!(
                        unsafe {
                            guarded
                                .0
                                .exchange_retained_intent_once(&expected, Duration::from_secs(1))
                        }
                        .is_err()
                    );
                    assert!(guarded.0.no_journal_owner_identity().is_some());
                    assert!(guarded.0.custodian_identity().is_some());
                    match unsafe { ProtectedJournal::open(&journal_path) } {
                        Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                        Ok(_) => panic!("retained journal lock was unexpectedly available"),
                    }
                    if !matches!(
                        scenario,
                        "retained-intent-monitor-loss" | "retained-intent-custodian-before-intent"
                    ) {
                        guarded.0.custodian_identity.as_ref().unwrap().kill()?;
                    }
                    let evidence = guarded.0.custodian_loss_evidence(Duration::from_secs(12))?;
                    assert!(evidence.observation.is_ok());
                    assert!(evidence.fencing.is_ok());
                    guarded.cleanup_checked()?;
                    eprintln!("RETAINED_OWNER_MANAGER_INTENT={scenario}");
                    continue;
                }
                let (observer_channel, manager_peer) = UnixStream::pair()?;
                let (mut launcher, observer_bootstrap) = UnixStream::pair()?;
                if scenario == "mismatch" && manager_owned {
                    let (failed_channel, failed_peer) = UnixStream::pair()?;
                    let error = unsafe {
                        guarded.0.retain_no_journal_owner_with(
                            Path::new("/backwrap-transaction-owner"),
                            &failed_channel,
                            &target,
                            None,
                            |child| {
                                Err(crate::pidfd_lifecycle::AcquireError {
                                    child,
                                    error: io::Error::other("injected pidfd failure"),
                                })
                            },
                        )
                    }
                    .unwrap_err();
                    assert_eq!(error.to_string(), "injected pidfd failure");
                    drop(failed_channel);
                    let mut ready = [0];
                    guarded
                        .0
                        .owner_bootstrap
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut ready)?;
                    assert_eq!(&ready, b"R");
                    guarded
                        .0
                        .owner_bootstrap
                        .as_mut()
                        .unwrap()
                        .set_read_timeout(Some(Duration::from_millis(100)))?;
                    let error = guarded
                        .0
                        .owner_bootstrap
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut ready)
                        .unwrap_err();
                    assert!(matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ));
                    let mut raw = BoundedObserver(
                        guarded
                            .0
                            .take_unidentified_no_journal_owner()
                            .expect("raw owner retained"),
                    );
                    assert!(raw.0.try_wait()?.is_none());
                    stop_and_reap_test_child(&mut raw.0)?;
                    drop(failed_peer);
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    eprintln!("UNIDENTIFIED_OWNER_RETAINED=passed");
                }
                if scenario == "success" && manager_owned {
                    let (retained_channel, retained_peer) = UnixStream::pair()?;
                    unsafe {
                        guarded.0.retain_no_journal_owner_once(
                            Path::new("/backwrap-transaction-owner"),
                            &retained_channel,
                            &target,
                            None,
                        )?
                    };
                    drop(retained_channel);
                    let mut ready = [0];
                    guarded
                        .0
                        .owner_bootstrap
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut ready)?;
                    assert_eq!(&ready, b"R");
                    assert!(guarded.0.no_journal_owner_identity().is_some());
                    let error = guarded
                        .0
                        .fence_no_journal_owner_with(
                            Duration::from_millis(1),
                            |_| Ok(()),
                            |_, _| {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "injected wait timeout",
                                ))
                            },
                        )
                        .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    assert!(guarded.0.no_journal_owner_identity().is_some());
                    assert!(
                        unsafe {
                            guarded.0.retain_no_journal_owner_once(
                                Path::new("/backwrap-transaction-owner"),
                                &retained_peer,
                                &target,
                                None,
                            )
                        }
                        .is_err()
                    );
                    guarded.0.fence_no_journal_owner(Duration::from_secs(3))?;
                    assert!(guarded.0.no_journal_owner_identity().is_none());
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    eprintln!("RETAINED_OWNER_FENCE=passed");
                }
                if matches!(
                    scenario,
                    "custodian-success"
                        | "custodian-loss"
                        | "custodian-monitor-fault"
                        | "custodian-monitor-after-observation-disconnect"
                        | "custodian-monitor-fault-before-observe"
                        | "custodian-dead-before-monitor"
                ) {
                    let (retained_channel, retained_peer) = UnixStream::pair()?;
                    let fault_resume = if matches!(
                        scenario,
                        "custodian-monitor-fault"
                            | "custodian-monitor-fault-before-observe"
                            | "custodian-monitor-after-observation-disconnect"
                    ) {
                        let (sender, receiver) = mpsc::channel();
                        if scenario == "custodian-monitor-fault" {
                            guarded.0.custodian_monitor_fault = Some(receiver);
                        } else if scenario == "custodian-monitor-after-observation-disconnect" {
                            guarded.0.custodian_after_observation_disconnect = Some(receiver);
                        } else {
                            guarded.0.custodian_monitor_before_observe_fault = Some(receiver);
                        }
                        Some(sender)
                    } else {
                        None
                    };
                    guarded.0.custodian_die_before_monitor =
                        scenario == "custodian-dead-before-monitor";
                    unsafe {
                        guarded.0.retain_no_journal_owner_once(
                            Path::new("/backwrap-transaction-owner"),
                            &retained_channel,
                            &target,
                            None,
                        )?;
                    }
                    let mut ready = [0];
                    guarded
                        .0
                        .owner_bootstrap
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut ready)?;
                    assert_eq!(&ready, b"R");
                    let startup = unsafe {
                        guarded.0.retain_custodian_once(
                            Path::new("/backwrap-recovery-custodian"),
                            Duration::from_secs(8),
                        )
                    };
                    if scenario != "custodian-dead-before-monitor" {
                        startup?;
                    }
                    drop(retained_channel);
                    assert!(guarded.0.custodian_identity().is_some());
                    if scenario != "custodian-dead-before-monitor" {
                        guarded.0.custodian_monitor_live()?;
                    }
                    assert!(
                        unsafe {
                            guarded.0.retain_custodian_once(
                                Path::new("/backwrap-recovery-custodian"),
                                Duration::from_secs(8),
                            )
                        }
                        .is_err()
                    );
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    if let Some(resume) = fault_resume {
                        let mut group_member = if matches!(
                            scenario,
                            "custodian-monitor-fault-before-observe" | "custodian-monitor-fault"
                        ) {
                            let process =
                                Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
                            let cleanup = GroupMember(process);
                            std::fs::write(
                                group_dir.path().join("cgroup.procs"),
                                cleanup.0.id().to_string(),
                            )?;
                            assert!(guarded.0.cgroup.populated()?);
                            Some(cleanup)
                        } else {
                            None
                        };
                        if matches!(
                            scenario,
                            "custodian-monitor-fault"
                                | "custodian-monitor-after-observation-disconnect"
                        ) {
                            guarded.0.custodian_identity.as_ref().unwrap().kill()?;
                        }
                        resume.send(()).map_err(io::Error::other)?;
                        if scenario == "custodian-monitor-fault" {
                            let evidence =
                                guarded.0.custodian_loss_evidence(Duration::from_secs(12))?;
                            assert!(
                                evidence
                                    .observation
                                    .as_ref()
                                    .unwrap_err()
                                    .to_string()
                                    .contains("panicked")
                            );
                            assert!(evidence.fencing.is_ok(), "{:?}", evidence.fencing);
                        } else {
                            let error = guarded
                                .0
                                .custodian_loss_evidence(Duration::from_secs(12))
                                .unwrap_err();
                            assert!(error.to_string().contains("disconnected"));
                        }
                        assert!(guarded.0.custodian_monitor_live().is_err());
                        if let Some(group_member) = &mut group_member {
                            guarded.0.manager.child.wait(Duration::from_secs(8))?;
                            use std::os::unix::process::ExitStatusExt;
                            let status = wait_test_child_bounded(
                                &mut group_member.0,
                                Duration::from_secs(8),
                            )?;
                            assert_eq!(status.signal(), Some(libc::SIGKILL));
                            assert!(!guarded.0.cgroup.populated()?);
                        }
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.previous.clone())
                        );
                        drop(retained_peer);
                        guarded.cleanup_checked()?;
                        if scenario == "custodian-monitor-fault-before-observe" {
                            eprintln!("GUARDED_MONITOR_DISCONNECT_FENCED=passed");
                        } else if scenario == "custodian-monitor-fault" {
                            eprintln!("GUARDED_CUSTODIAN_MONITOR_PANIC_FENCED=passed");
                        } else {
                            eprintln!("GUARDED_CUSTODIAN_MONITOR_DISCONNECTED=passed");
                        }
                        continue;
                    }
                    if matches!(scenario, "custodian-loss" | "custodian-dead-before-monitor") {
                        if scenario == "custodian-loss" {
                            guarded.0.custodian_identity.as_ref().unwrap().kill()?;
                        }
                        let evidence =
                            guarded.0.custodian_loss_evidence(Duration::from_secs(12))?;
                        assert!(evidence.observation.is_ok(), "{:?}", evidence.observation);
                        assert!(evidence.fencing.is_ok(), "{:?}", evidence.fencing);
                        assert!(guarded.0.custodian_monitor_live().is_err());
                        assert_eq!(
                            guarded.0.journal.head_position()?,
                            Some(expected.previous.clone())
                        );
                    }
                    drop(retained_peer);
                    if scenario == "custodian-success" {
                        // Stop the diagnostic monitor before fixture teardown;
                        // dropping its receiver alone would still leave it fencing.
                        guarded.0.custodian_identity.as_ref().unwrap().kill()?;
                        let evidence =
                            guarded.0.custodian_loss_evidence(Duration::from_secs(12))?;
                        assert!(evidence.observation.is_ok(), "{:?}", evidence.observation);
                        assert!(evidence.fencing.is_ok(), "{:?}", evidence.fencing);
                    }
                    guarded.cleanup_checked()?;
                    if scenario == "custodian-loss" {
                        eprintln!("GUARDED_CUSTODIAN_DEATH_FENCED=passed");
                    } else if scenario == "custodian-dead-before-monitor" {
                        eprintln!("GUARDED_CUSTODIAN_DEAD_ON_INSTALL=passed");
                    } else {
                        eprintln!("GUARDED_CUSTODIAN_OWNER_RETAINED=passed");
                    }
                    continue;
                }
                if matches!(
                    scenario,
                    "custodian-monitor-spawn-failure" | "custodian-post-spawn-failure"
                ) {
                    let (retained_channel, retained_peer) = UnixStream::pair()?;
                    unsafe {
                        guarded.0.retain_no_journal_owner_once(
                            Path::new("/backwrap-transaction-owner"),
                            &retained_channel,
                            &target,
                            None,
                        )?;
                    }
                    let mut group_member =
                        GroupMember(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
                    std::fs::write(
                        group_dir.path().join("cgroup.procs"),
                        group_member.0.id().to_string(),
                    )?;
                    assert!(guarded.0.cgroup.populated()?);
                    guarded.0.custodian_monitor_fail_spawn =
                        scenario == "custodian-monitor-spawn-failure";
                    guarded.0.custodian_fail_after_spawn =
                        scenario == "custodian-post-spawn-failure";
                    let error = unsafe {
                        guarded.0.retain_custodian_once(
                            Path::new("/backwrap-recovery-custodian"),
                            Duration::from_secs(8),
                        )
                    }
                    .unwrap_err();
                    assert!(error.to_string().contains(
                        if scenario == "custodian-post-spawn-failure" {
                            "injected post-spawn readiness failure"
                        } else {
                            "injected custodian monitor spawn failure"
                        }
                    ));
                    assert!(guarded.0.custodian.is_some());
                    if scenario == "custodian-monitor-spawn-failure" {
                        assert!(guarded.0.custodian_identity().is_some());
                    } else {
                        let identity = unsafe { guarded.0.custodian.as_ref().unwrap().identity() }?;
                        assert!(identity.as_fd().as_raw_fd() >= 0);
                    }
                    assert!(guarded.0.custodian_monitor_live().is_err());
                    guarded.0.manager.child.wait(Duration::from_secs(8))?;
                    use std::os::unix::process::ExitStatusExt;
                    let status =
                        wait_test_child_bounded(&mut group_member.0, Duration::from_secs(8))?;
                    assert_eq!(status.signal(), Some(libc::SIGKILL));
                    assert!(!guarded.0.cgroup.populated()?);
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    drop((retained_channel, retained_peer));
                    guarded.cleanup_checked()?;
                    if scenario == "custodian-post-spawn-failure" {
                        eprintln!("GUARDED_CUSTODIAN_POST_SPAWN_FENCED=passed");
                    } else {
                        eprintln!("GUARDED_CUSTODIAN_MONITOR_SPAWN_FAILED=passed");
                    }
                    continue;
                }
                if scenario == "custodian-failed-start" {
                    let (retained_channel, retained_peer) = UnixStream::pair()?;
                    unsafe {
                        guarded.0.retain_no_journal_owner_once(
                            Path::new("/backwrap-transaction-owner"),
                            &retained_channel,
                            &target,
                            None,
                        )?;
                    }
                    drop(retained_channel);
                    let error = unsafe {
                        guarded
                            .0
                            .retain_custodian_once(Path::new("/bin/true"), Duration::from_secs(8))
                    }
                    .unwrap_err();
                    assert_ne!(error.kind(), io::ErrorKind::TimedOut);
                    assert!(guarded.0.custodian.is_some());
                    assert!(guarded.0.custodian_identity().is_none());
                    assert!(
                        unsafe {
                            guarded.0.retain_custodian_once(
                                Path::new("/backwrap-recovery-custodian"),
                                Duration::from_secs(8),
                            )
                        }
                        .is_err()
                    );
                    assert!(guarded.0.no_journal_owner_identity().is_some());
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(expected.previous.clone())
                    );
                    drop(retained_peer);
                    guarded.cleanup_checked()?;
                    eprintln!("GUARDED_CUSTODIAN_FAILED_START_RETAINED=passed");
                    continue;
                }
                let wrong_target = parent.path().join("wrong-target");
                std::fs::create_dir(&wrong_target)?;
                let probe = if scenario == "probe-unavailable" {
                    parent.path().join("missing-probe")
                } else {
                    journal_path.join("lock")
                };
                if manager_owned && scenario != "probe-unavailable" {
                    drop(std::fs::OpenOptions::new().write(true).open(&probe)?);
                }
                let selected_target = if scenario == "wrong-root" {
                    &wrong_target
                } else {
                    &target
                };
                let inherited_probe = std::fs::OpenOptions::new()
                    .write(true)
                    .open(journal_path.join("lock"))?;
                use std::os::fd::AsRawFd;
                if unsafe { libc::fcntl(inherited_probe.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                launcher.set_read_timeout(Some(Duration::from_secs(12)))?;
                let mut observer = BoundedObserver(unsafe {
                    if scenario == "landlock-unavailable" {
                        crate::manager_observer_composition::spawn(
                            Path::new("/backwrap-transaction-owner"),
                            &mut guarded.0.manager,
                            guarded.0.guardian_identity.as_ref().unwrap().as_fd(),
                            &observer_channel,
                            &observer_bootstrap,
                            selected_target,
                            crate::manager_observer_composition::OwnerMode::Unavailable {
                                probe: Some(&probe),
                            },
                        )
                    } else if manager_owned {
                        guarded.0.spawn_no_journal_owner(
                            Path::new("/backwrap-transaction-owner"),
                            &observer_channel,
                            &observer_bootstrap,
                            selected_target,
                            Some(&probe),
                        )
                    } else {
                        guarded.0.spawn_fixture_observer(
                            &observer_channel,
                            &observer_bootstrap,
                            selected_target,
                        )
                    }
                }?);
                drop(inherited_probe);
                drop(observer_channel);
                drop(observer_bootstrap);
                let mut ready = [0u8; 1];
                launcher.read_exact(&mut ready)?;
                assert_eq!(&ready, b"R");
                assert!(observer.0.try_wait()?.is_none());
                let lock = std::fs::metadata(journal_path.join("lock"))?;
                use std::os::unix::fs::MetadataExt;
                let mut descriptor_count = 0;
                for entry in std::fs::read_dir(format!("/proc/{}/fd", observer.0.id()))? {
                    let metadata = std::fs::metadata(entry?.path())?;
                    descriptor_count += 1;
                    assert!(
                        metadata.dev() != lock.dev() || metadata.ino() != lock.ino(),
                        "observer inherited journal lock"
                    );
                }
                assert_eq!(
                    descriptor_count, 9,
                    "expected stdio and exactly six explicit descriptors"
                );
                assert!(observer.0.try_wait()?.is_none());
                if scenario == "manager-death-before-delivery" {
                    guarded.0.manager.child.kill()?;
                    guarded.0.manager.child.wait(Duration::from_secs(3))?;
                } else if scenario == "guardian-death-before-delivery" {
                    let identity = guarded.0.guardian_identity.as_ref().unwrap();
                    identity.kill()?;
                    let guardian = guarded.0.guardian.as_mut().unwrap();
                    let deadline = std::time::Instant::now() + Duration::from_secs(3);
                    while guardian.child_mut().try_wait()?.is_none() {
                        if std::time::Instant::now() >= deadline {
                            return Err(io::Error::other("guardian did not exit"));
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                } else if matches!(
                    scenario,
                    "success" | "mismatch" | "wrong-root" | "bad-intent" | "probe-unavailable"
                ) {
                    unsafe {
                        guarded
                            .0
                            .manager
                            .begin_active_response_once(&manager_peer, &guarded.0.cgroup)
                    }?;
                }
                let mut held_peer = if scenario == "landlock-unavailable" {
                    Some(manager_peer)
                } else {
                    drop(manager_peer);
                    None
                };
                let mut proposal = expected.clone();
                if scenario == "mismatch" {
                    proposal.previous.record.transaction_id = "different".into();
                    proposal.target.record.transaction_id = "different".into();
                }
                let bytes = if scenario == "bad-intent" {
                    b"invalid".to_vec()
                } else {
                    serde_json::to_vec(&proposal).map_err(io::Error::other)?
                };
                launcher.write_all(&bytes)?;
                launcher.shutdown(Shutdown::Write)?;
                let mut reply = [0u8; 1];
                if matches!(scenario, "success" | "mismatch") {
                    if manager_owned {
                        launcher.read_exact(&mut reply)?;
                        assert_eq!(&reply, b"L", "write denial must precede publication");
                    }
                    launcher.read_exact(&mut reply)?;
                    assert_eq!(&reply, if scenario == "success" { b"O" } else { b"U" });
                    let mut processed = [0u8; 1];
                    assert_eq!(guarded.0.manager.channel.recv(&mut processed)?, 1);
                    assert_eq!(&processed, if scenario == "success" { b"S" } else { b"E" });
                    assert_eq!(
                        guarded.0.journal.head_position()?,
                        Some(if scenario == "success" {
                            expected.target
                        } else {
                            expected.previous
                        })
                    );
                    assert!(observer.0.try_wait()?.is_none());
                } else {
                    if scenario == "disconnected" {
                        if manager_owned {
                            launcher.read_exact(&mut reply)?;
                            assert_eq!(&reply, b"L");
                        }
                        launcher.read_exact(&mut reply)?;
                        assert_eq!(&reply, b"U");
                        assert!(observer.0.try_wait()?.is_none());
                    } else {
                        assert_eq!(launcher.read(&mut reply)?, 0);
                        let deadline = std::time::Instant::now() + Duration::from_secs(3);
                        loop {
                            if let Some(status) = observer.0.try_wait()? {
                                assert!(!status.success());
                                break;
                            }
                            if std::time::Instant::now() >= deadline {
                                return Err(io::Error::other("observer survived failed monitor"));
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    assert_eq!(guarded.0.journal.head_position()?, Some(expected.previous));
                    assert!(guarded.0.journal.pending_transition()?.is_none());
                    if let Some(peer) = held_peer.as_mut() {
                        peer.set_read_timeout(Some(Duration::from_secs(3)))?;
                        assert_eq!(
                            peer.read(&mut reply)?,
                            0,
                            "owner sent an intent despite failed Landlock"
                        );
                    }
                }
                assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
                eprintln!("GUARDED_OBSERVER_SCENARIO_PASSED={scenario} owner={manager_owned}");
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires ptrace, execed helpers, cgroup and disposable Btrfs guest"]
    fn interrupted_manager_publication_retains_journal_after_fencing() -> io::Result<()> {
        use crate::intent_exchange::IntentRequester;
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, InterruptedTransition, JournalPosition, ProtectedJournal, Record, State,
            TransitionIntent,
        };

        fn trace_stop(pid: libc::pid_t, timeout: Duration) -> io::Result<libc::c_int> {
            let started = std::time::Instant::now();
            loop {
                let mut status = 0;
                let result =
                    unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
                if result == pid {
                    return Ok(status);
                }
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                if started.elapsed() >= timeout {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "manager trace timed out",
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        struct TraceCleanup {
            pid: libc::pid_t,
            identity: OwnedFd,
        }
        impl Drop for TraceCleanup {
            fn drop(&mut self) {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.identity.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                    libc::ptrace(libc::PTRACE_DETACH, self.pid, 0, libc::SIGKILL);
                }
            }
        }
        struct RequestCleanup {
            request: Option<std::thread::JoinHandle<io::Result<()>>>,
            identity: OwnedFd,
        }
        impl Drop for RequestCleanup {
            fn drop(&mut self) {
                if let Some(request) = self.request.take() {
                    unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            self.identity.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        );
                    }
                    let _ = request.join();
                }
            }
        }

        for expected_position in [
            InterruptedTransition::Previous,
            InterruptedTransition::Target,
        ] {
            let parent = tempfile::Builder::new()
                .prefix("manager-interrupt-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                )?;
            let group_dir = tempfile::Builder::new()
                .prefix("manager-interrupt-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                        .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
                )?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()?
                    .success()
            );
            std::fs::write(source.join("file"), b"baseline")?;
            let target = parent.path().join("target");
            std::fs::create_dir(&target)?;
            let journal_path = new_journal(parent.path(), "journal")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "manager-interrupt".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("manager-interrupt", &group) }
                .map_err(io::Error::other)?;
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
            let paths = ManagerPaths {
                journal: &journal_path,
                source: &source,
                parent: parent.path(),
                target: &target,
                transaction: "manager-interrupt",
            };
            let manager = unsafe {
                ManagerProcess::spawn_initialized(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(10),
                )
            }
            .map_err(|_| io::Error::other("manager spawn failed"))?;
            let mut guarded = KillHandoffFixtureOnDrop(
                unsafe { GuardedManager::new(journal, group, manager) }
                    .map_err(|_| io::Error::other("manager custody rejected"))?,
            );
            unsafe {
                guarded.0.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    Duration::from_secs(8),
                )
            }?;
            unsafe { guarded.0.prepare_gated_workspace_once() }?;
            let (owner, manager_peer) = UnixStream::pair()?;
            unsafe {
                guarded
                    .0
                    .manager
                    .begin_active_response_once(&manager_peer, &guarded.0.cgroup)
            }?;
            drop(manager_peer);

            let pid = guarded.0.manager.child.unreaped_pid()? as libc::pid_t;
            let trace_identity = guarded
                .0
                .manager
                .child
                .identity()
                .as_fd()
                .try_clone_to_owned()?;
            let options = libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL;
            if unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, options) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let _trace = TraceCleanup {
                pid,
                identity: trace_identity,
            };
            if unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let initial_stop = trace_stop(pid, Duration::from_secs(5))?;
            if !libc::WIFSTOPPED(initial_stop) {
                return Err(io::Error::other("manager did not enter tracing stop"));
            }
            let request = expected.clone();
            let mut requester = RequestCleanup {
                identity: guarded
                    .0
                    .manager
                    .child
                    .identity()
                    .as_fd()
                    .try_clone_to_owned()?,
                request: Some(std::thread::spawn(move || {
                    IntentRequester::new(owner).request(&request, Duration::from_secs(30))
                })),
            };
            let started = std::time::Instant::now();
            loop {
                if started.elapsed() >= Duration::from_secs(25) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "manager publication boundary not observed",
                    ));
                }
                if unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, 0) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = trace_stop(pid, Duration::from_secs(5))?;
                if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != (libc::SIGTRAP | 0x80) {
                    return Err(io::Error::other("unexpected manager trace stop"));
                }
                if guarded.0.journal.pending_transition()?.as_ref() == Some(&expected)
                    && guarded.0.journal.inspect_pending_transition()? == Some(expected_position)
                {
                    break;
                }
            }
            guarded.0.manager.child.kill()?;
            guarded.0.manager.child.wait(Duration::from_secs(5))?;
            let request_result = requester
                .request
                .take()
                .expect("request retained")
                .join()
                .map_err(|_| io::Error::other("requester panicked"))?;
            assert!(request_result.is_err());
            assert_eq!(
                guarded.0.journal.pending_transition()?.as_ref(),
                Some(&expected)
            );
            assert_eq!(
                guarded.0.journal.inspect_pending_transition()?,
                Some(expected_position)
            );
            assert!(unsafe { guarded.0.resolve_fenced_intent_once(&expected) }.is_err());
            unsafe { guarded.0.fence_once(Duration::from_secs(8)) }?;
            assert!(unsafe { guarded.0.resolve_fenced_intent_once(&expected) }.is_err());
            unsafe { guarded.0.fence_guardian_once(Duration::from_secs(8)) }?;
            assert_eq!(
                guarded.0.journal.pending_transition()?.as_ref(),
                Some(&expected)
            );
            assert_eq!(
                guarded.0.journal.inspect_pending_transition()?,
                Some(expected_position)
            );
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            guarded.cleanup_checked()?;
            eprintln!("MANAGER_INTERRUPTED_PUBLICATION={expected_position:?}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper, cgroup and disposable Btrfs guest"]
    fn guarded_initialized_manager_fences_after_manager_death() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::Builder::new()
            .prefix("guarded-manager-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let group_dir = tempfile::Builder::new()
            .prefix("guarded-manager-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                    .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
            )?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"baseline")?;
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let journal_path = new_journal(parent.path(), "journal")?;
        let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
        let initial = Record {
            version: 1,
            transaction_id: "guarded".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        unsafe { journal.publish_cgroup_identity("guarded", &group) }.map_err(io::Error::other)?;
        let paths = ManagerPaths {
            journal: &journal_path,
            source: &source,
            parent: parent.path(),
            target: &target,
            transaction: "guarded",
        };
        let manager = match unsafe {
            ManagerProcess::spawn_initialized(
                Path::new("/backwrap-storage-manager"),
                &paths,
                Duration::from_secs(10),
            )
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager spawn failed"),
        };
        let invalid_paths = ManagerPaths {
            journal: Path::new("/"),
            source: Path::new("/"),
            parent: Path::new("/"),
            target: Path::new("/"),
            transaction: "invalid",
        };
        let mut journal = journal;
        let mut group = group;
        for scenario in ["unmanaged", "handoff", "attempted"] {
            let mut invalid = match unsafe {
                ManagerProcess::spawn(
                    Path::new("/backwrap-storage-manager"),
                    &invalid_paths,
                    Duration::from_secs(3),
                )
            } {
                Ok(manager) => manager,
                Err(_) => panic!("invalid manager fixture failed to spawn"),
            };
            invalid.initialized = scenario != "unmanaged";
            invalid.handoff_attempted = scenario == "handoff";
            invalid.attempted = scenario == "attempted";
            let mut failure = match unsafe { GuardedManager::new(journal, group, invalid) } {
                Ok(_) => panic!("accepted {scenario} manager"),
                Err(failure) => failure,
            };
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            assert!(failure.cgroup.matches_path(group_dir.path())?);
            failure.manager.child.kill()?;
            failure.manager.child.wait(Duration::from_secs(3))?;
            let GuardedManagerError {
                journal: returned_journal,
                cgroup: returned_group,
                manager: _invalid,
            } = *failure;
            journal = returned_journal;
            group = returned_group;
        }
        let mut guarded = match unsafe { GuardedManager::new(journal, group, manager) } {
            Ok(guarded) => guarded,
            Err(_) => panic!("manager was not gated"),
        };
        assert!(
            unsafe { guarded.handoff_once(Path::new("/missing-guardian"), Duration::from_secs(3)) }
                .is_err()
        );
        assert!(guarded.attempted);
        assert!(!guarded.handed_off);
        assert!(guarded.guardian.is_none());
        assert!(guarded.watchdog.is_none());
        assert!(guarded.fence_attempted);
        assert!(guarded.fenced);
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        assert!(guarded.cgroup.matches_path(group_dir.path())?);
        assert!(unsafe { guarded.prepare_gated_workspace_once() }.is_err());
        assert!(guarded.preparation_attempted);
        assert!(!guarded.manager.attempted);
        assert!(
            unsafe { guarded.prepare_gated_workspace_once() }
                .unwrap_err()
                .to_string()
                .contains("already attempted")
        );
        assert!(
            unsafe {
                guarded.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    Duration::from_secs(3),
                )
            }
            .is_err()
        );
        let manager = match unsafe {
            ManagerProcess::spawn_initialized(
                Path::new("/backwrap-storage-manager"),
                &paths,
                Duration::from_secs(10),
            )
        } {
            Ok(manager) => manager,
            Err(_) => panic!("replacement manager spawn failed"),
        };
        let GuardedManager {
            journal, cgroup, ..
        } = guarded;
        let mut guarded = match unsafe { GuardedManager::new(journal, cgroup, manager) } {
            Ok(guarded) => guarded,
            Err(_) => panic!("replacement manager was not gated"),
        };
        unsafe {
            guarded.handoff_once(
                Path::new("/backwrap-transaction-guardian"),
                Duration::from_secs(3),
            )
        }?;
        assert!(
            unsafe {
                guarded.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    Duration::from_secs(3),
                )
            }
            .is_err()
        );
        unsafe { guarded.prepare_gated_workspace_once() }?;
        assert_eq!(guarded.journal.head_position()?.unwrap().record, initial);
        assert!(unsafe { guarded.prepare_gated_workspace_once() }.is_err());
        assert!(guarded.manager.root().is_some());
        assert!(guarded.manager.namespace().is_some());
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        let mut payload = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        std::fs::write(
            group_dir.path().join("cgroup.procs"),
            payload.id().to_string(),
        )?;
        guarded
            .watchdog
            .as_mut()
            .expect("watchdog retained")
            .child_mut()
            .kill()?;
        let evidence = guarded
            .watchdog
            .as_mut()
            .expect("watchdog retained")
            .death_evidence(Duration::from_secs(8))?;
        evidence
            .observation
            .as_ref()
            .map_err(|error| io::Error::other(error.to_string()))?;
        evidence
            .fence
            .as_ref()
            .map_err(|error| io::Error::other(error.to_string()))?;
        guarded.manager.child.wait(Duration::from_secs(3))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while guarded.cgroup.populated()? {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other("guardian did not fence group"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        payload.wait()?;
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        let guardian = guarded.guardian.as_mut().expect("guardian retained");
        guardian.child_mut().kill()?;
        guardian.child_mut().wait()?;
        let watchdog = guarded.watchdog.as_mut().expect("watchdog retained");
        watchdog.child_mut().wait()?;
        Ok(())
    }

    #[test]
    #[ignore = "requires execed guardian and disposable cgroup guest"]
    fn monitor_disconnect_fences_during_fixture_manager_handoff() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        for before_delivery in [true, false] {
            let parent = tempfile::tempdir()?;
            let group_dir = tempfile::Builder::new()
                .prefix("handoff-monitor-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                        .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
                )?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let journal_path = new_journal(parent.path(), "journal")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "handoff".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("handoff", &group) }
                .map_err(io::Error::other)?;
            let (manager, barrier) = spawn_handoff_fixture(&journal_path, parent.path())?;
            let mut guarded = KillHandoffFixtureOnDrop(
                unsafe { GuardedManager::new(journal, group, manager) }
                    .map_err(|_| io::Error::other("fixture manager rejected"))?,
            );
            let mut payload =
                KillChildOnDrop(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
            std::fs::write(
                group_dir.path().join("cgroup.procs"),
                payload.0.id().to_string(),
            )?;
            let (reached, fault_receiver) = std::sync::mpsc::sync_channel(1);
            let (resume, resume_receiver) = std::sync::mpsc::channel();
            guarded.0.transfer_probe = Some(TransferProbe {
                at: if before_delivery {
                    TransferProbePoint::BeforeDelivery
                } else {
                    TransferProbePoint::BeforeAdoptionAck
                },
                reached,
                resume: before_delivery.then_some(resume_receiver),
            });
            let duplicate = guarded.0.journal.duplicate_lock_for_guardian()?;
            let handoff = std::thread::scope(|scope| -> io::Result<io::Result<()>> {
                let handoff = scope.spawn(|| unsafe {
                    guarded.0.handoff_once(
                        Path::new("/backwrap-transaction-guardian"),
                        Duration::from_secs(8),
                    )
                });
                let fault = fault_receiver
                    .recv_timeout(Duration::from_secs(8))
                    .map_err(io::Error::other)?;
                if !before_delivery {
                    let mut ready = [0u8; 1];
                    if barrier.recv(&mut ready)? != 1 || ready != *b"R" {
                        return Err(io::Error::other("fixture adoption unconfirmed"));
                    }
                    assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
                }
                let (ack, observed) = std::sync::mpsc::sync_channel(1);
                fault.send(ack).map_err(io::Error::other)?;
                observed
                    .recv_timeout(Duration::from_secs(8))
                    .map_err(io::Error::other)?;
                if before_delivery {
                    resume.send(()).map_err(io::Error::other)?;
                } else if barrier.send(b"C")? != 1 {
                    return Err(io::Error::other("fixture resume incomplete"));
                }
                handoff
                    .join()
                    .map_err(|_| io::Error::other("handoff thread panicked"))
            })?;
            assert!(handoff.is_err());
            assert!(
                handoff
                    .unwrap_err()
                    .to_string()
                    .contains("watchdog death monitor disconnected")
            );
            assert_eq!(guarded.0.manager.handoff_attempted, !before_delivery);
            assert_eq!(guarded.0.manager.adopted, !before_delivery);
            assert!(guarded.0.fence_attempted);
            assert!(guarded.0.fenced);
            assert!(guarded.0.manager.child.unreaped_pid().is_err());
            assert!(!guarded.0.handed_off);
            assert!(!guarded.0.cgroup.populated()?);
            payload.0.wait()?;
            assert!(guarded.0.guardian.is_some() && guarded.0.watchdog.is_some());
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            assert_eq!(guarded.0.journal.head_position()?.unwrap().record, initial);
            drop(duplicate);
            let guardian = guarded.0.guardian.as_mut().unwrap();
            stop_and_reap_test_child(guardian.child_mut())?;
            let watchdog = guarded.0.watchdog.as_mut().unwrap();
            stop_and_reap_test_child(watchdog.child_mut())?;
            println!(
                "MANAGER_MONITOR_TRANSFER_SCENARIO={}",
                if before_delivery {
                    "before-delivery"
                } else {
                    "adopted-before-ack"
                }
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper, cgroup and disposable Btrfs guest"]
    fn fenced_manager_reconciles_exact_interrupted_intent() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, InterruptedTransition, ProtectedJournal, Record, Stage, State,
        };
        let parent = tempfile::Builder::new()
            .prefix("manager-recovery-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let group_dir = tempfile::Builder::new()
            .prefix("manager-recovery-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                    .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
            )?;
        let group = unsafe { Cgroup::open(group_dir.path()) }?;
        let journal_path = new_journal(parent.path(), "journal")?;
        let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
        let initial = Record {
            version: 1,
            transaction_id: "manager-recovery".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        unsafe { journal.publish_cgroup_identity("manager-recovery", &group) }
            .map_err(io::Error::other)?;
        assert!(
            unsafe {
                journal.append_with(State::Active, &mut |stage| {
                    if stage == Stage::Write {
                        Err(io::Error::other("injected interrupted publication"))
                    } else {
                        Ok(())
                    }
                })
            }
            .is_err()
        );
        let intent = journal
            .pending_transition()?
            .ok_or_else(|| io::Error::other("missing interrupted transition"))?;
        let paths = ManagerPaths {
            journal: &journal_path,
            source: parent.path(),
            parent: parent.path(),
            target: parent.path(),
            transaction: "manager-recovery",
        };
        let manager = match unsafe {
            ManagerProcess::spawn_initialized(
                Path::new("/backwrap-storage-manager"),
                &paths,
                Duration::from_secs(3),
            )
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager spawn failed"),
        };
        let mut guarded = KillGuardedOnDrop(
            match unsafe { GuardedManager::new(journal, group, manager) } {
                Ok(guarded) => guarded,
                Err(_) => panic!("manager custody rejected"),
            },
        );
        // The manager remains gated and has never received the pending journal.
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        let mut payload =
            KillChildOnDrop(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
        std::fs::write(
            group_dir.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )?;
        unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
        // A launched owner is not assumed fenced merely because its raw child
        // handle was handed out after pidfd acquisition failed.
        guarded.0.owner_attempted = true;
        guarded.0.owner_without_identity =
            Some(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        let mut unidentified =
            KillChildOnDrop(guarded.0.take_unidentified_no_journal_owner().unwrap());
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        stop_and_reap_test_child(&mut unidentified.0)?;
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        assert_eq!(
            guarded.0.journal.pending_transition()?,
            Some(intent.clone())
        );
        // Model the separate successfully identified-owner path in a fresh
        // custody state; an unresolved raw child cannot be converted to one.
        guarded.0.owner_attempted = false;
        let child = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        guarded.0.owner = Some(unsafe { OwnedChild::acquire(child) }.map_err(|error| error.error)?);
        guarded.0.owner_attempted = true;
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        guarded.0.fence_no_journal_owner(Duration::from_secs(3))?;
        eprintln!("MANAGER_OWNER_RECOVERY_FENCE=passed");
        assert_eq!(
            unsafe { guarded.0.resolve_fenced_intent_once(&intent) }?,
            InterruptedTransition::Previous
        );
        payload.0.wait()?;
        assert!(!guarded.0.cgroup.populated()?);
        assert!(guarded.0.journal.pending_transition()?.is_none());
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        assert!(unsafe { guarded.0.prepare_gated_workspace_once() }.is_err());
        assert!(unsafe { guarded.0.fence_once(Duration::from_secs(3)) }.is_err());
        assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper, cgroup and disposable Btrfs guest"]
    fn guardian_lock_holder_is_fenced_before_fixture_recovery() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{
            Backend, InterruptedTransition, ProtectedJournal, Record, Stage, State,
        };
        for scenario in ["normal", "missing-identity", "wrong-intent"] {
            let parent = tempfile::Builder::new()
                .prefix("writer-fence-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                        .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
                )?;
            let group_dir = tempfile::Builder::new()
                .prefix("writer-fence-")
                .tempdir_in(
                    std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
                        .ok_or_else(|| io::Error::other("missing cgroup parent"))?,
                )?;
            let group = unsafe { Cgroup::open(group_dir.path()) }?;
            let journal_path = new_journal(parent.path(), "journal")?;
            let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
            let initial = Record {
                version: 1,
                transaction_id: "writer-fence".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
            unsafe { journal.publish_cgroup_identity("writer-fence", &group) }
                .map_err(io::Error::other)?;
            assert!(
                unsafe {
                    journal.append_with(State::Active, &mut |stage| {
                        if stage == Stage::Write {
                            Err(io::Error::other("injected"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            let intent = journal
                .pending_transition()?
                .ok_or_else(|| io::Error::other("missing intent"))?;
            let paths = ManagerPaths {
                journal: &journal_path,
                source: parent.path(),
                parent: parent.path(),
                target: parent.path(),
                transaction: "writer-fence",
            };
            let manager = match unsafe {
                ManagerProcess::spawn_initialized(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(3),
                )
            } {
                Ok(manager) => manager,
                Err(_) => panic!("manager spawn failed"),
            };
            let mut guarded = KillHandoffFixtureOnDrop(
                match unsafe { GuardedManager::new(journal, group, manager) } {
                    Ok(guarded) => guarded,
                    Err(_) => panic!("manager custody rejected"),
                },
            );
            let guardian = unsafe {
                crate::supervisor_recovery::ManagerGuardianProcess::spawn(
                    Path::new("/backwrap-transaction-guardian"),
                    &guarded.0.cgroup,
                    &guarded.0.journal,
                    guarded.0.manager.child.identity().as_fd(),
                    Duration::from_secs(3),
                )
            }?;
            guarded.0.guardian = Some(guardian);
            let identity = unsafe {
                crate::pidfd_lifecycle::ChildIdentity::open(
                    guarded.0.guardian.as_mut().expect("retained").child_mut(),
                )
            }?;
            guarded.0.guardian_identity = Some(identity);
            guarded
                .0
                .guardian
                .as_mut()
                .expect("retained")
                .readiness_once()?;
            assert_eq!(
                guarded
                    .0
                    .guardian_identity
                    .as_ref()
                    .expect("retained")
                    .wait(
                        guarded.0.guardian.as_mut().expect("retained").child_mut(),
                        Duration::from_millis(10)
                    )
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            if scenario == "missing-identity" {
                guarded.0.guardian_identity = None;
                assert!(unsafe { guarded.0.fence_guardian_once(Duration::from_secs(3)) }.is_err());
                assert!(unsafe { guarded.0.fence_guardian_once(Duration::from_secs(3)) }.is_err());
                unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
                assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
                assert!(guarded.0.journal.pending_transition()?.is_some());
                eprintln!("MANAGER_GUARDIAN_IDENTITY_FAILURE=passed");
                continue;
            }
            unsafe { guarded.0.fence_once(Duration::from_secs(3)) }?;
            assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
            assert!(guarded.0.journal.pending_transition()?.is_some());
            assert_eq!(
                guarded
                    .0
                    .guardian_identity
                    .as_ref()
                    .expect("retained")
                    .wait(
                        guarded.0.guardian.as_mut().expect("retained").child_mut(),
                        Duration::from_millis(10)
                    )
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            unsafe { guarded.0.fence_guardian_once(Duration::from_secs(3)) }?;
            assert!(unsafe { guarded.0.fence_guardian_once(Duration::from_secs(3)) }.is_err());
            if scenario == "wrong-intent" {
                let mut mismatch = intent.clone();
                mismatch.recovery = !mismatch.recovery;
                assert!(unsafe { guarded.0.resolve_fenced_intent_once(&mismatch) }.is_err());
                assert_eq!(
                    guarded.0.journal.pending_transition()?,
                    Some(intent.clone())
                );
                assert!(unsafe { guarded.0.resolve_fenced_intent_once(&intent) }.is_err());
                assert_eq!(guarded.0.journal.pending_transition()?, Some(intent));
                assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
                eprintln!("MANAGER_GUARDIAN_RECOVERY_MISMATCH=passed");
                continue;
            }
            assert_eq!(
                unsafe { guarded.0.resolve_fenced_intent_once(&intent) }?,
                InterruptedTransition::Previous
            );
            assert!(guarded.0.journal.pending_transition()?.is_none());
            assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
            eprintln!("MANAGER_GUARDIAN_WRITER_FENCE=passed");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper, cgroup and disposable Btrfs guest"]
    fn mismatched_cgroup_fences_manager_without_touching_group_or_journal() -> io::Result<()> {
        use crate::process_lifecycle::Cgroup;
        use crate::transaction_record::{Backend, ProtectedJournal, Record, State};
        let parent = tempfile::Builder::new()
            .prefix("manager-mismatch-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let groups = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .ok_or_else(|| io::Error::other("missing cgroup parent"))?;
        let actual_dir = tempfile::Builder::new()
            .prefix("manager-actual-")
            .tempdir_in(&groups)?;
        let wrong_dir = tempfile::Builder::new()
            .prefix("manager-wrong-")
            .tempdir_in(&groups)?;
        let actual = unsafe { Cgroup::open(actual_dir.path()) }?;
        let wrong = unsafe { Cgroup::open(wrong_dir.path()) }?;
        let journal_path = new_journal(parent.path(), "journal")?;
        let journal = unsafe { ProtectedJournal::open(&journal_path) }?;
        let initial = Record {
            version: 1,
            transaction_id: "mismatch".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&initial) }.map_err(io::Error::other)?;
        unsafe { journal.publish_cgroup_identity("mismatch", &actual) }
            .map_err(io::Error::other)?;
        let before = journal.head_position()?;
        let paths = ManagerPaths {
            journal: &journal_path,
            source: parent.path(),
            parent: parent.path(),
            target: parent.path(),
            transaction: "mismatch",
        };
        let manager = match unsafe {
            ManagerProcess::spawn_initialized(
                Path::new("/backwrap-storage-manager"),
                &paths,
                Duration::from_secs(3),
            )
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager spawn failed"),
        };
        let mut guarded = KillGuardedOnDrop(
            match unsafe { GuardedManager::new(journal, wrong, manager) } {
                Ok(guarded) => guarded,
                Err(_) => panic!("manager custody rejected"),
            },
        );
        let mut payload =
            KillChildOnDrop(Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?);
        std::fs::write(
            wrong_dir.path().join("cgroup.procs"),
            payload.0.id().to_string(),
        )?;
        assert!(unsafe { guarded.0.fence_once(Duration::from_secs(3)) }.is_err());
        assert!(guarded.0.manager.child.wait(Duration::from_secs(3)).is_ok());
        assert!(guarded.0.cgroup.populated()?);
        assert!(payload.0.try_wait()?.is_none());
        assert_eq!(guarded.0.journal.head_position()?, before);
        assert!(unsafe { ProtectedJournal::open(&journal_path) }.is_err());
        assert!(unsafe { guarded.0.fence_once(Duration::from_secs(3)) }.is_err());
        Ok(())
    }

    #[test]
    fn descriptor_validation_rejects_invalid_types_and_unconnected_sockets() -> io::Result<()> {
        assert!(duplicate_input(-1, libc::S_IFDIR).is_err());
        let file = tempfile::tempfile()?;
        assert!(duplicate_input(file.as_raw_fd(), libc::S_IFDIR).is_err());
        assert!(duplicate_channel(file.as_raw_fd()).is_err());
        let unconnected = UnixDatagram::unbound()?;
        assert!(duplicate_channel(unconnected.as_raw_fd()).is_err());
        let (connected, _peer) = UnixDatagram::pair()?;
        let duplicate = duplicate_channel(connected.as_raw_fd())?;
        assert_ne!(connected.as_raw_fd(), duplicate.as_raw_fd());
        assert!(
            unsafe { libc::fcntl(duplicate.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0
        );
        Ok(())
    }

    #[test]
    fn status_and_root_transfer_report_disconnected_peer() -> io::Result<()> {
        let (sender, peer) = UnixDatagram::pair()?;
        // A concurrently forked child can transiently retain a peer duplicate.
        peer.shutdown(std::net::Shutdown::Read)?;
        drop(peer);
        assert!(send_status(&sender).is_err());
        let (sender, peer) = UnixDatagram::pair()?;
        send_status(&sender)?;
        let mut status = [0];
        assert_eq!(peer.recv(&mut status)?, 1);
        assert_eq!(status, *b"M");
        peer.shutdown(std::net::Shutdown::Read)?;
        drop(peer);
        let root = std::fs::File::open("/")?;
        assert!(send_root(&sender, root.as_fd()).is_err());
        Ok(())
    }

    #[test]
    fn shutdown_rejects_status_even_if_peer_descriptor_is_retained() -> io::Result<()> {
        let (sender, peer) = UnixDatagram::pair()?;
        let retained = peer.try_clone()?;
        drop(peer);
        send_status(&sender)?;
        retained.shutdown(std::net::Shutdown::Read)?;
        assert!(send_status(&sender).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn execed_manager_keeps_lock_and_real_mount_until_death() -> io::Result<()> {
        let root = tempfile::Builder::new()
            .prefix("manager-process-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let source = root.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        std::fs::write(source.join("file"), b"baseline")?;
        let target = root.path().join("target");
        std::fs::create_dir(&target)?;
        let journal = new_journal(root.path(), "journal")?;
        let paths = ManagerPaths {
            journal: &journal,
            source: &source,
            parent: root.path(),
            target: &target,
            transaction: "manager-process",
        };
        let mut manager = KillOnDrop(
            match unsafe {
                ManagerProcess::spawn(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(20),
                )
            } {
                Ok(manager) => manager,
                Err(_) => return Err(io::Error::other("manager spawn failed")),
            },
        );
        let pid = manager.0.child_mut().identity().pid();
        assert_ne!(pid, std::process::id());
        manager.0.prepare_once()?;
        let root_fd = manager
            .0
            .root()
            .ok_or_else(|| io::Error::other("missing root"))?;
        let file = rustix::fs::openat(
            root_fd,
            "file",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let mut contents = String::new();
        use std::io::Read;
        std::fs::File::from(file).read_to_string(&mut contents)?;
        assert_eq!(contents, "baseline");
        let peer_path = Path::new("/proc")
            .join(pid.to_string())
            .join("root")
            .join(target.strip_prefix("/").unwrap());
        let peer_root = std::fs::File::open(peer_path)?;
        assert!(crate::overlay_mount::same_live_directory(
            &root_fd, &peer_root
        )?);
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&journal) }.is_err());
        assert!(manager.0.prepare_once().is_err());
        manager.0.child_mut().kill()?;
        assert!(
            !manager
                .0
                .child_mut()
                .wait(Duration::from_secs(3))?
                .success()
        );
        use std::os::unix::fs::MetadataExt;
        let namespace = manager
            .0
            .namespace()
            .ok_or_else(|| io::Error::other("missing retained namespace"))?;
        let namespace_copy = namespace.try_clone_to_owned()?;
        let namespace_metadata = std::fs::File::from(namespace_copy).metadata()?;
        assert_ne!(namespace_metadata.ino(), 0);
        let retained_root = manager
            .0
            .root()
            .ok_or_else(|| io::Error::other("missing retained root"))?;
        let file = rustix::fs::openat(
            retained_root,
            "file",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let mut contents = String::new();
        std::fs::File::from(file).read_to_string(&mut contents)?;
        assert_eq!(contents, "baseline");
        assert!(journal.join("entries").read_dir()?.next().is_some());
        assert!(root.path().join("overlay").exists());
        assert!(root.path().join("baseline").exists());
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn execed_manager_retains_uncertain_preparation_and_lock() -> io::Result<()> {
        let root = tempfile::Builder::new()
            .prefix("manager-failure-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let source = root.path().join("source");
        std::fs::create_dir(&source)?;
        let target = root.path().join("target");
        std::fs::create_dir(&target)?;
        let journal = new_journal(root.path(), "journal")?;
        std::fs::write(
            journal.join("entries/00000000000000000000.json"),
            b"malformed",
        )?;
        let paths = ManagerPaths {
            journal: &journal,
            source: &source,
            parent: root.path(),
            target: &target,
            transaction: "manager-failure",
        };
        let mut manager = KillOnDrop(
            match unsafe {
                ManagerProcess::spawn(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(10),
                )
            } {
                Ok(manager) => manager,
                Err(_) => return Err(io::Error::other("manager spawn failed")),
            },
        );
        assert!(manager.0.prepare_once().is_err());
        assert!(manager.0.prepare_once().is_err());
        assert!(manager.0.root().is_none());
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&journal) }.is_err());
        assert_eq!(
            std::fs::read(journal.join("entries/00000000000000000000.json"))?,
            b"malformed"
        );
        assert_eq!(
            manager
                .0
                .child_mut()
                .wait(Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires execed helper and disposable Btrfs guest"]
    fn execed_manager_retains_lock_when_observer_disconnects() -> io::Result<()> {
        let root = tempfile::Builder::new()
            .prefix("manager-disconnect-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let source = root.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        let target = root.path().join("target");
        std::fs::create_dir(&target)?;
        let journal = new_journal(root.path(), "journal")?;
        let paths = ManagerPaths {
            journal: &journal,
            source: &source,
            parent: root.path(),
            target: &target,
            transaction: "manager-disconnect",
        };
        let mut manager = KillOnDrop(
            match unsafe {
                ManagerProcess::spawn(
                    Path::new("/backwrap-storage-manager"),
                    &paths,
                    Duration::from_secs(20),
                )
            } {
                Ok(manager) => manager,
                Err(_) => return Err(io::Error::other("manager spawn failed")),
            },
        );
        manager.0.prepare_once()?;
        assert!(manager.0.root().is_some());
        let (replacement, _replacement_peer) = UnixDatagram::pair()?;
        drop(std::mem::replace(&mut manager.0.channel, replacement));
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&journal) }.is_err());
        assert_eq!(
            manager
                .0
                .child_mut()
                .wait(Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires disposable Btrfs guest"]
    fn mounted_manager_retains_lock_after_each_failed_transfer() -> io::Result<()> {
        let parent = tempfile::Builder::new()
            .prefix("manager-transfer-")
            .tempdir_in(
                std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT")
                    .ok_or_else(|| io::Error::other("missing Btrfs parent"))?,
            )?;
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()?
                .success()
        );
        let namespace = crate::overlay_mount::PrivateMountNamespace::enter()?;
        let journal = new_journal(parent.path(), "journal")?;
        let mut manager = unsafe { StorageManager::open(&journal, "transfer-failure".into()) }?;
        manager.initialize()?;
        let parent_fd = std::fs::File::open(parent.path())?;
        let source_fd = std::fs::File::open(&source)?;
        unsafe { manager.prepare_layer(&parent_fd, "overlay") }?;
        unsafe { manager.prepare_baseline(&source_fd, "baseline") }?;
        let target = parent.path().join("target");
        std::fs::create_dir(&target)?;
        let mut mounted = unsafe { manager.mount(&namespace, &target) }?;
        mounted.verify_active_root()?;
        let (sender, peer) = UnixDatagram::pair()?;
        peer.shutdown(std::net::Shutdown::Read)?;
        drop(peer);
        assert!(send_status(&sender).is_err());
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&journal) }.is_err());
        mounted.verify_active_root()?;
        let (sender, peer) = UnixDatagram::pair()?;
        send_status(&sender)?;
        let mut status = [0];
        assert_eq!(peer.recv(&mut status)?, 1);
        peer.shutdown(std::net::Shutdown::Read)?;
        drop(peer);
        assert!(send_root(&sender, mounted.mounted_root()?).is_err());
        assert!(unsafe { crate::transaction_record::ProtectedJournal::open(&journal) }.is_err());
        mounted.verify_active_root()?;
        unsafe { mounted.unmount() }?;
        Ok(())
    }
}
