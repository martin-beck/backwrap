// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gated transaction-owner startup. This is not a sandbox or recovery service.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::pidfd_lifecycle::OwnedChild;
use crate::process_lifecycle::Cgroup;
use crate::supervisor_recovery::TransactionOwnerLaunch;
use crate::transaction_record::ProtectedJournal;

/// A failed spawn retains the child when pidfd acquisition failed.
#[must_use = "retain and resolve any child after a failed launch"]
pub enum StartError {
    BeforeSpawn {
        error: io::Error,
        journal: ProtectedJournal,
        cgroup: Cgroup,
    },
    Identity {
        error: io::Error,
        child: Child,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        gate: std::fs::File,
        owner_channel: UnixDatagram,
    },
}

/// The real owner and all outer recovery authority, including its sole gate.
/// Dropping this value neither terminates its children nor resolves failures.
#[must_use = "retain the owner, guardian and journal until recovery is complete"]
pub struct GatedOwnerLaunch {
    authority: TransactionOwnerLaunch,
    gate: Option<std::fs::File>,
    owner_channel: UnixDatagram,
    journal_root: std::path::PathBuf,
    cgroup_path: std::path::PathBuf,
    transaction_id: String,
    release_attempted: bool,
    gate_acknowledged: bool,
    gate_acknowledgement_attempted: bool,
    handoff_attempted: bool,
    workspace_requested: bool,
    workspace_parent: Option<std::path::PathBuf>,
    workspace_parent_handle: Option<std::fs::File>,
    workspace_source: Option<std::path::PathBuf>,
    workspace_source_handle: Option<std::fs::File>,
    preparation_result_attempted: bool,
    workspace_mounted: bool,
    guardian_pidfd: Option<std::os::fd::OwnedFd>,
    payload_authorization: Option<crate::execution_authorization::AuthorizationSender>,
    payload_nonce: Option<[u8; 16]>,
    authorization_attempted: bool,
    payload_result_attempted: bool,
}

/// Caller-protected paths for a transaction-owned Btrfs workspace.
pub struct WorkspaceSpec<'a> {
    pub source: &'a Path,
    pub parent: &'a Path,
    pub target: &'a Path,
}

/// Authenticated caller-owned descriptors and protected launch paths.
pub struct DescriptorWorkspaceSpec<'a> {
    pub source: &'a std::fs::File,
    pub source_path: &'a Path,
    pub parent: &'a std::fs::File,
    pub parent_path: &'a Path,
    pub target: &'a Path,
}

type StartedOwner = (
    Child,
    std::fs::File,
    UnixDatagram,
    Option<std::fs::File>,
    Option<std::fs::File>,
    Option<UnixStream>,
);

/// A report from the trusted owner, not proof of isolation or quiescence.
#[derive(Debug, PartialEq, Eq)]
pub enum WorkspacePreparation {
    Mounted,
    Failed,
}

/// A completed owner observation; it is not a cleanup or rollback decision.
#[derive(Debug, PartialEq, Eq)]
pub enum PayloadResult {
    Succeeded,
    Failed,
}

/// A guarded result observation, not an authorization to clean up storage.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardedPayloadObservation {
    Completed(PayloadResult),
    GuardianExited,
    OwnerExited,
}

/// A manager-aware result observation, not an authorization or recovery proof.
#[derive(Debug, PartialEq, Eq)]
pub enum ManagedGuardedPayloadObservation {
    Existing(GuardedPayloadObservation),
    ManagerExited,
}

/// A real launch observation together with all authority needed to resolve it.
#[must_use = "retain transaction authority until the outcome is resolved"]
pub enum ManagedPayloadObservation {
    Completed {
        result: PayloadResult,
        launch: Box<GatedOwnerLaunch>,
    },
    GuardianExited {
        recovery: Box<crate::supervisor_recovery::GuardianOwnerRecovery>,
        evidence: crate::supervisor_recovery::GuardianOwnerEvidence,
    },
    OwnerExited {
        launch: Box<GatedOwnerLaunch>,
    },
    Unresolved {
        error: io::Error,
        launch: Box<GatedOwnerLaunch>,
    },
}

/// Stage at which a retained launch could not be completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchStage {
    Handoff,
    PreparationRelease,
    PreparationResult,
    Authorization,
}

/// An incomplete launch retains its owner, guardian and journal authority.
#[must_use = "retain the launch and resolve its recovery obligations"]
pub struct RetainedLaunchError {
    pub stage: LaunchStage,
    pub error: io::Error,
    pub launch: Box<GatedOwnerLaunch>,
}

trait LaunchOperations {
    fn handoff(
        &mut self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
    ) -> io::Result<()>;
    fn release(&mut self) -> io::Result<()>;
    fn preparation(&mut self) -> io::Result<WorkspacePreparation>;
    fn authorize(&mut self, timeout: Duration) -> io::Result<()>;
}

fn drive_launch<T: LaunchOperations>(
    mut launch: T,
    guardian: &Path,
    storage_parent: &Path,
    timeout: Duration,
) -> Result<T, (LaunchStage, io::Error, T)> {
    macro_rules! attempt {
        ($stage:expr, $operation:expr) => {
            if let Err(error) = $operation {
                return Err(($stage, error, launch));
            }
        };
    }
    attempt!(
        LaunchStage::Handoff,
        launch.handoff(guardian, storage_parent, timeout)
    );
    attempt!(LaunchStage::PreparationRelease, launch.release());
    match launch.preparation() {
        Ok(WorkspacePreparation::Mounted) => {}
        Ok(WorkspacePreparation::Failed) => {
            return Err((
                LaunchStage::PreparationResult,
                io::Error::other("workspace preparation failed; retain authority"),
                launch,
            ));
        }
        Err(error) => return Err((LaunchStage::PreparationResult, error, launch)),
    }
    attempt!(LaunchStage::Authorization, launch.authorize(timeout));
    Ok(launch)
}

// Constructed only by the unsafe entry point after its caller accepts the
// underlying launch and recovery obligations.
struct TrustedLaunchWithHook<F> {
    launch: GatedOwnerLaunch,
    before_authorize: Option<F>,
}

impl<F: FnOnce(&mut GatedOwnerLaunch)> LaunchOperations for TrustedLaunchWithHook<F> {
    fn handoff(
        &mut self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe { self.launch.handoff_once(guardian, storage_parent, timeout) }
    }
    fn release(&mut self) -> io::Result<()> {
        unsafe { self.launch.release_preparation() }
    }
    fn preparation(&mut self) -> io::Result<WorkspacePreparation> {
        self.launch.workspace_preparation()
    }
    fn authorize(&mut self, timeout: Duration) -> io::Result<()> {
        if let Some(hook) = self.before_authorize.take() {
            hook(&mut self.launch);
        }
        unsafe { self.launch.authorize_payload(timeout) }
    }
}

impl GatedOwnerLaunch {
    /// Drive an already-created workspace launch through authorization.
    ///
    /// Each operation is attempted once. Every error returns the complete
    /// launch for independent reconciliation; an authorization error does not
    /// prove that the payload did not execute.
    ///
    /// # Safety
    /// The caller must satisfy all obligations of `handoff_once`,
    /// `release_preparation`, and `authorize_payload`, including authenticated
    /// processes and paths, exclusive waiters, and independent recovery.
    /// This does not establish a production sandbox or crash recovery.
    pub unsafe fn prepare_and_authorize(
        self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
    ) -> Result<Self, Box<RetainedLaunchError>> {
        self.prepare_and_authorize_with(guardian, storage_parent, timeout, |_| {})
    }

    fn prepare_and_authorize_with<F: FnOnce(&mut GatedOwnerLaunch)>(
        self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
        before_authorize: F,
    ) -> Result<Self, Box<RetainedLaunchError>> {
        match drive_launch(
            TrustedLaunchWithHook {
                launch: self,
                before_authorize: Some(before_authorize),
            },
            guardian,
            storage_parent,
            timeout,
        ) {
            Ok(TrustedLaunchWithHook { launch, .. }) => Ok(launch),
            Err((stage, error, TrustedLaunchWithHook { launch, .. })) => {
                Err(Box::new(RetainedLaunchError {
                    stage,
                    error,
                    launch: Box::new(launch),
                }))
            }
        }
    }

    /// Spawn the trusted owner with private journal and gate descriptors.
    /// The owner executable must implement the documented protocol and must
    /// not create payloads or mutate storage before its gate receives `G`.
    ///
    /// # Safety
    /// The caller must authenticate and protect the executable and all paths,
    /// prevent SIGCHLD auto-reaping and competing waiters, and retain separate
    /// recovery if this process fails. The journal and cgroup must belong to
    /// the same protected transaction. This function does not enforce those
    /// obligations, isolate the owner, or authenticate its behavior.
    pub unsafe fn spawn(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
    ) -> Result<Self, Box<StartError>> {
        // SAFETY: the caller accepts the same trusted owner obligations.
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                None,
                None,
                None,
                None,
            )
        }
    }

    /// Spawn the trusted owner with protected paths for later preparation.
    ///
    /// # Safety
    /// In addition to `spawn` obligations, the caller must protect every
    /// workspace path and ancestor, quiesce the source, retain independent
    /// recovery and resolve ambiguous outcomes. A point-in-time directory
    /// identity comparison does not protect independently reopened paths;
    /// the caller must prevent all replacement through both processes' use.
    /// This does not authorize a payload or establish recovery.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_workspace(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: WorkspaceSpec<'_>,
    ) -> Result<Self, Box<StartError>> {
        // SAFETY: the caller accepts the same trusted owner and workspace obligations.
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                Some(workspace),
                None,
                None,
                None,
            )
        }
    }

    /// Prepare a protected workspace and retain a separate one-shot payload gate.
    /// Preparation alone does not authorize or start the requested payload.
    ///
    /// # Safety
    /// The caller must satisfy guarded-launch and workspace preparation obligations,
    /// authenticate binaries and paths, exclude competing waiters and journal
    /// writers, and retain independent recovery across ambiguous outcomes.
    /// An Err from authorization is not proof that execution was prevented.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_workspace_with_payload(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: WorkspaceSpec<'_>,
        payload: crate::offline_launch::OfflineLaunchSpec,
    ) -> Result<Self, Box<StartError>> {
        // SAFETY: the caller accepts workspace and guarded launch obligations.
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                Some(workspace),
                Some(payload),
                None,
                None,
            )
        }
    }

    /// Start a real owner using source and parent descriptors held by the caller.
    ///
    /// # Safety
    /// The caller must authenticate both descriptors and their reachable source
    /// and parent paths, keep all paths, ancestors, mounts and aliases stable
    /// through preparation and mounting, quiesce the source, retain independent
    /// recovery, and satisfy the guarded launch obligations. Device and inode
    /// comparison does not authenticate mounts or remove these obligations. The
    /// guardian still relies on the protected parent path.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_descriptor_workspace_with_payload(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: DescriptorWorkspaceSpec<'_>,
        payload: crate::offline_launch::OfflineLaunchSpec,
    ) -> Result<Self, Box<StartError>> {
        let paths = WorkspaceSpec {
            source: workspace.source_path,
            parent: workspace.parent_path,
            target: workspace.target,
        };
        // SAFETY: the caller accepts the same protected and recovery obligations.
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                Some(paths),
                Some(payload),
                Some((workspace.source, workspace.parent)),
                None,
            )
        }
    }

    /// Start an experimental owner with a protected publication channel.
    ///
    /// # Safety
    /// In addition to descriptor launch obligations, the caller must protect
    /// both channel ends, authenticate the peer, and retain independent
    /// recovery for every ambiguous outcome and all other publication paths.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_descriptor_workspace_with_intent_channel(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: DescriptorWorkspaceSpec<'_>,
        payload: crate::offline_launch::OfflineLaunchSpec,
        intent_channel: &UnixStream,
    ) -> Result<Self, Box<StartError>> {
        let paths = WorkspaceSpec {
            source: workspace.source_path,
            parent: workspace.parent_path,
            target: workspace.target,
        };
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                Some(paths),
                Some(payload),
                Some((workspace.source, workspace.parent)),
                Some((intent_channel, false, None)),
            )
        }
    }

    /// Start a diagnostic owner that exchanges an external publication proposal
    /// but keeps the payload gated regardless of the response.
    ///
    /// # Safety
    /// Satisfy the intent-channel launch obligations, including independent
    /// peer authentication, writer fencing and recovery for uncertain outcomes.
    /// `manager` must be a live pidfd authenticated to the intended manager;
    /// liveness monitoring does not establish custody or fencing.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn spawn_descriptor_workspace_with_external_intent(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: DescriptorWorkspaceSpec<'_>,
        payload: crate::offline_launch::OfflineLaunchSpec,
        intent_channel: &UnixStream,
        manager: &crate::execution_authorization::Guardian,
    ) -> Result<Self, Box<StartError>> {
        let paths = WorkspaceSpec {
            source: workspace.source_path,
            parent: workspace.parent_path,
            target: workspace.target,
        };
        unsafe {
            Self::spawn_inner(
                executable,
                journal_root,
                cgroup_path,
                transaction_id,
                timeout,
                journal,
                cgroup,
                Some(paths),
                Some(payload),
                Some((workspace.source, workspace.parent)),
                Some((intent_channel, true, Some(manager))),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn spawn_inner(
        executable: &Path,
        journal_root: &Path,
        cgroup_path: &Path,
        transaction_id: &str,
        timeout: Duration,
        journal: ProtectedJournal,
        cgroup: Cgroup,
        workspace: Option<WorkspaceSpec<'_>>,
        payload: Option<crate::offline_launch::OfflineLaunchSpec>,
        descriptors: Option<(&std::fs::File, &std::fs::File)>,
        intent_channel: Option<(
            &UnixStream,
            bool,
            Option<&crate::execution_authorization::Guardian>,
        )>,
    ) -> Result<Self, Box<StartError>> {
        let started = (|| -> io::Result<StartedOwner> {
            if !executable.is_absolute()
                || !journal_root.is_absolute()
                || !cgroup_path.is_absolute()
                || transaction_id.is_empty()
                || timeout.as_millis() == 0
                || timeout.as_millis() > u64::MAX as u128
                || workspace.as_ref().is_some_and(|paths| {
                    !paths.source.is_absolute()
                        || !paths.parent.is_absolute()
                        || !paths.target.is_absolute()
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "owner requires absolute paths and a positive millisecond timeout",
                ));
            }
            if !cgroup.matches_path(cgroup_path)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "owner cgroup path does not match retained cgroup",
                ));
            }
            if let Some(spec) = &payload {
                let paths = workspace
                    .as_ref()
                    .ok_or_else(|| io::Error::other("payload requires a workspace"))?;
                if spec.cgroup_path != cgroup_path {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "payload cgroup differs from owner cgroup",
                    ));
                }
                spec.command(paths.target)?;
            }
            let parent_handle = match descriptors {
                Some((source, parent)) => {
                    if !source.metadata()?.is_dir() || !parent.metadata()?.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "workspace descriptors must be directories",
                        ));
                    }
                    for handle in [source, parent] {
                        let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFD) };
                        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "workspace descriptors must be close-on-exec",
                            ));
                        }
                    }
                    let path_parent = std::fs::File::open(
                        workspace.as_ref().expect("descriptor workspace").parent,
                    )?;
                    if !crate::overlay_mount::same_live_directory(parent, &path_parent)? {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "workspace parent path differs from descriptor",
                        ));
                    }
                    Some(parent.try_clone()?)
                }
                None => workspace
                    .as_ref()
                    .map(|paths| std::fs::File::open(paths.parent))
                    .transpose()?,
            };
            if parent_handle
                .as_ref()
                .is_some_and(|handle| !handle.metadata().is_ok_and(|metadata| metadata.is_dir()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workspace parent must be an existing directory",
                ));
            }
            let source_handle = descriptors
                .map(|(source, _)| source.try_clone())
                .transpose()?;
            let (reader, writer) = crate::supervisor::create_gate()?;
            let (parent, child_channel) = UnixDatagram::pair()?;
            let streams = if payload.is_some() {
                Some(UnixStream::pair()?)
            } else {
                None
            };
            parent.set_read_timeout(Some(timeout))?;
            parent.set_write_timeout(Some(timeout))?;
            let gate_fd = reader.as_raw_fd();
            let channel_fd = child_channel.as_raw_fd();
            let payload_fd = streams.as_ref().map(|(_, child)| child.as_raw_fd());
            let descriptor_fds =
                descriptors.map(|(source, parent)| (source.as_raw_fd(), parent.as_raw_fd()));
            let intent_fd = intent_channel.map(|(channel, _, _)| channel.as_raw_fd());
            let manager_fd =
                intent_channel.and_then(|(_, _, manager)| manager.map(AsRawFd::as_raw_fd));
            let private_fds = [gate_fd, writer.as_raw_fd(), parent.as_raw_fd(), channel_fd];
            if [gate_fd, writer.as_raw_fd(), parent.as_raw_fd(), channel_fd]
                .iter()
                .any(|fd| *fd < 3)
                || payload_fd.is_some_and(|fd| fd < 3)
                || intent_fd.is_some_and(|fd| {
                    fd < 3
                        || private_fds.contains(&fd)
                        || payload_fd == Some(fd)
                        || descriptor_fds
                            .is_some_and(|(source, parent)| fd == source || fd == parent)
                })
                || manager_fd.is_some_and(|fd| {
                    fd < 3
                        || private_fds.contains(&fd)
                        || payload_fd == Some(fd)
                        || intent_fd == Some(fd)
                        || descriptor_fds
                            .is_some_and(|(source, parent)| fd == source || fd == parent)
                })
                || descriptor_fds
                    .is_some_and(|(source, parent)| source < 3 || parent < 3 || source == parent)
                || descriptor_fds.is_some_and(|(source, parent)| {
                    private_fds.contains(&source)
                        || private_fds.contains(&parent)
                        || payload_fd.is_some_and(|fd| fd == source || fd == parent)
                })
                || streams
                    .as_ref()
                    .is_some_and(|(parent, _)| parent.as_raw_fd() < 3)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "standard descriptors must be open before owner launch",
                ));
            }
            let mut command = Command::new(executable);
            command
                .env_clear()
                .arg(gate_fd.to_string())
                .arg(channel_fd.to_string())
                .arg(journal_root)
                .arg(cgroup_path)
                .arg(transaction_id)
                .arg(timeout.as_millis().to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(paths) = &workspace {
                command
                    .arg(paths.source)
                    .arg(paths.parent)
                    .arg(paths.target);
            }
            if let Some((source, parent)) = descriptor_fds {
                command
                    .arg("--descriptor-workspace")
                    .arg(source.to_string())
                    .arg(parent.to_string());
            }
            if let Some(fd) = intent_fd {
                command
                    .arg(if intent_channel.is_some_and(|(_, external, _)| external) {
                        "--external-intent-channel"
                    } else {
                        "--intent-channel"
                    })
                    .arg(fd.to_string());
            }
            if let Some(fd) = manager_fd {
                command.arg("--intent-manager-pidfd").arg(fd.to_string());
            }
            if let Some(spec) = &payload {
                use std::fmt::Write as _;
                let mut nonce = String::with_capacity(32);
                for byte in spec.nonce {
                    write!(&mut nonce, "{byte:02x}").expect("writing to String cannot fail");
                }
                command
                    .arg("--payload")
                    .arg(payload_fd.expect("payload channel exists").to_string())
                    .arg(&spec.supervisor)
                    .arg(&spec.helper)
                    .arg(&spec.executable)
                    .arg(spec.timeout.as_millis().to_string())
                    .arg(nonce)
                    .args(&spec.arguments);
            }
            // SAFETY: this dedicated command inherits only its private descriptors.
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
                    for fd in [gate_fd, channel_fd] {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some(fd) = payload_fd {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some(fd) = intent_fd {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some(fd) = manager_fd {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some((source, parent)) = descriptor_fds {
                        for fd in [source, parent] {
                            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                                return Err(io::Error::last_os_error());
                            }
                        }
                    }
                    Ok(())
                });
            }
            let child = command.spawn()?;
            drop((reader, child_channel));
            let parent_stream = streams.map(|(parent, child)| {
                drop(child);
                parent
            });
            Ok((
                child,
                writer,
                parent,
                parent_handle,
                source_handle,
                parent_stream,
            ))
        })();
        let (child, writer, parent, parent_handle, source_handle, parent_stream) = match started {
            Ok(started) => started,
            Err(error) => {
                return Err(Box::new(StartError::BeforeSpawn {
                    error,
                    journal,
                    cgroup,
                }));
            }
        };
        // SAFETY: the caller retains exclusive wait ownership from before spawn.
        let owner = match unsafe { OwnedChild::acquire(child) } {
            Ok(owner) => owner,
            Err(error) => {
                return Err(Box::new(StartError::Identity {
                    error: error.error,
                    child: error.child,
                    journal,
                    cgroup,
                    gate: writer,
                    owner_channel: parent,
                }));
            }
        };
        Ok(Self {
            // SAFETY: the caller supplies the protected transaction association.
            authority: unsafe { TransactionOwnerLaunch::new(journal, cgroup, owner) },
            gate: Some(writer),
            owner_channel: parent,
            journal_root: journal_root.to_owned(),
            cgroup_path: cgroup_path.to_owned(),
            transaction_id: transaction_id.to_owned(),
            release_attempted: false,
            gate_acknowledged: false,
            gate_acknowledgement_attempted: false,
            handoff_attempted: false,
            workspace_requested: workspace.is_some(),
            workspace_parent: workspace.as_ref().map(|paths| paths.parent.to_owned()),
            workspace_parent_handle: parent_handle,
            workspace_source: descriptors.map(|_| {
                workspace
                    .as_ref()
                    .expect("descriptor workspace")
                    .source
                    .to_owned()
            }),
            workspace_source_handle: source_handle,
            preparation_result_attempted: false,
            workspace_mounted: false,
            guardian_pidfd: None,
            payload_authorization: parent_stream
                .map(crate::execution_authorization::AuthorizationSender::new),
            payload_nonce: payload.map(|spec| spec.nonce),
            authorization_attempted: false,
            payload_result_attempted: false,
        })
    }

    /// Transfer the preparing journal first to the guardian, then the owner.
    /// Errors retain every handle and do not release the owner gate.
    ///
    /// # Safety
    /// Satisfy `TransactionOwnerLaunch::handoff_once`, including authenticated
    /// executable and channels, protected paths, and independent recovery.
    pub unsafe fn handoff_once(
        &mut self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
    ) -> io::Result<()> {
        unsafe { self.handoff_inner(guardian, storage_parent, timeout, None) }
    }

    /// Handoff with an already bound, protected read-only guardian listener.
    ///
    /// # Safety
    /// Satisfy `handoff_once` and protect the listener and its clients.
    pub unsafe fn handoff_with_status_once(
        &mut self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
        listener: &std::os::unix::net::UnixListener,
    ) -> io::Result<()> {
        unsafe { self.handoff_inner(guardian, storage_parent, timeout, Some(listener)) }
    }

    unsafe fn handoff_inner(
        &mut self,
        guardian: &Path,
        storage_parent: &Path,
        timeout: Duration,
        listener: Option<&std::os::unix::net::UnixListener>,
    ) -> io::Result<()> {
        if self.release_attempted || self.handoff_attempted {
            return Err(io::Error::other("owner gate already resolved"));
        }
        if self
            .workspace_parent
            .as_deref()
            .is_some_and(|parent| parent != storage_parent)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guardian storage parent differs from owner workspace",
            ));
        }
        if let Some(expected) = &self.workspace_parent_handle {
            let matches = std::fs::File::open(storage_parent).and_then(|observed| {
                crate::overlay_mount::same_live_directory(expected, &observed)
            });
            if !matches.unwrap_or(false) {
                self.handoff_attempted = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workspace parent identity changed; retain authority",
                ));
            }
        }
        self.handoff_attempted = true;
        if !self.authority.cgroup().matches_path(&self.cgroup_path)? {
            return Err(io::Error::other(
                "owner cgroup path no longer matches retained cgroup",
            ));
        }
        match listener {
            Some(listener) => unsafe {
                self.authority.handoff_with_status_once(
                    guardian,
                    &self.journal_root,
                    storage_parent,
                    &self.transaction_id,
                    &self.owner_channel,
                    timeout,
                    listener,
                )
            },
            None => unsafe {
                self.authority.handoff_once(
                    guardian,
                    &self.journal_root,
                    storage_parent,
                    &self.transaction_id,
                    &self.owner_channel,
                    timeout,
                )
            },
        }?;
        if self.payload_nonce.is_some() {
            let guardian = self
                .authority
                .guardian_mut()
                .ok_or_else(|| io::Error::other("guardian unavailable"))?;
            // SAFETY: this child has not been exposed for external reaping.
            let identity =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(guardian.child_mut()) }?;
            self.guardian_pidfd = Some(identity.as_fd().try_clone_to_owned()?);
        }
        Ok(())
    }

    /// Observe whether both handoffs acknowledged without releasing the gate.
    pub fn handed_off(&self) -> bool {
        self.authority.handed_off()
    }

    /// Observe the direct owner without relinquishing wait ownership.
    pub fn owner_mut(&mut self) -> &mut OwnedChild {
        self.authority.owner_mut()
    }

    /// Observe the direct guardian without relinquishing wait ownership.
    pub fn guardian_mut(
        &mut self,
    ) -> Option<&mut crate::supervisor_recovery::TransactionGuardianProcess> {
        self.authority.guardian_mut()
    }

    /// Observe the retained protected journal.
    pub fn journal(&self) -> &ProtectedJournal {
        self.authority.journal()
    }

    /// Check whether the direct guardian has exited without consuming its wait status.
    pub fn guardian_alive(&mut self) -> io::Result<bool> {
        use std::os::fd::AsFd;
        let guardian = self
            .authority
            .guardian_mut()
            .ok_or_else(|| io::Error::other("guardian unavailable"))?;
        // A reaped Child retains its numeric PID. Never reopen it: the PID may
        // already identify another process. Opening is safe only while wait
        // ownership proves this child has not been reaped.
        if guardian.child_mut().try_wait()?.is_some() {
            return Ok(false);
        }
        let opened;
        let identity = if let Some(pidfd) = &self.guardian_pidfd {
            pidfd.as_fd()
        } else {
            // SAFETY: the caller prevents auto-reaping and competing waiters.
            opened = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(guardian.child_mut()) }?;
            opened.as_fd()
        };
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: the pidfd refers to the retained direct child and WNOWAIT preserves wait ownership.
        if unsafe {
            libc::waitid(
                libc::P_PIDFD,
                identity.as_raw_fd() as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful waitid initializes the zeroed siginfo.
        let pid = unsafe { info.assume_init().si_pid() };
        Ok(pid == 0)
    }

    /// Release owner preparation only after both acknowledged handoffs.
    /// A failed write or acknowledgement is ambiguous and must never be retried.
    ///
    /// # Safety
    /// The caller must independently verify guardian liveness and all protected
    /// authority immediately before release, protect paths and mounts through
    /// the check-to-gate interval, and retain recovery across races. Descriptor
    /// workspaces check source identity here; path workspaces have no such witness.
    /// This does not authorize payload execution or establish isolation.
    pub unsafe fn release_preparation(&mut self) -> io::Result<()> {
        if self.release_attempted || !self.authority.handed_off() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner handoff is incomplete or release was attempted",
            ));
        }
        if !self.authority.cgroup().matches_path(&self.cgroup_path)? {
            return Err(io::Error::other(
                "owner cgroup path no longer matches retained cgroup",
            ));
        }
        if self.payload_nonce.is_some() && self.guardian_pidfd.is_none() {
            return Err(io::Error::other(
                "guardian identity was not retained; owner remains gated",
            ));
        }
        if !self.guardian_alive()? {
            return Err(io::Error::other("guardian exited before owner release"));
        }
        if let (Some(expected), Some(path)) =
            (&self.workspace_parent_handle, &self.workspace_parent)
        {
            let matches = std::fs::File::open(path).and_then(|observed| {
                crate::overlay_mount::same_live_directory(expected, &observed)
            });
            if !matches.unwrap_or(false) {
                self.release_attempted = true;
                self.gate.take();
                return Err(io::Error::other(
                    "workspace parent identity changed before release; retain authority",
                ));
            }
        }
        if let (Some(expected), Some(path)) =
            (&self.workspace_source_handle, &self.workspace_source)
        {
            let matches = std::fs::File::open(path).and_then(|observed| {
                crate::overlay_mount::same_live_directory(expected, &observed)
            });
            if !matches.unwrap_or(false) {
                self.release_attempted = true;
                self.gate.take();
                return Err(io::Error::other(
                    "workspace source identity changed before release; retain authority",
                ));
            }
        }
        self.release_attempted = true;
        let mut gate = self.gate.take().expect("unattempted gate is retained");
        gate.write_all(b"G")?;
        self.receive_gate_acknowledgement()
    }

    fn receive_gate_acknowledgement(&mut self) -> io::Result<()> {
        if self.gate_acknowledgement_attempted {
            return Err(io::Error::other(
                "owner gate acknowledgement already attempted",
            ));
        }
        self.gate_acknowledgement_attempted = true;
        let mut acknowledgement = [0u8; 2];
        let received = self.owner_channel.recv(&mut acknowledgement)?;
        if received != 1 || acknowledgement[0..1] != *b"G" {
            return Err(io::Error::other(
                "invalid owner gate acknowledgement; retain authority",
            ));
        }
        self.gate_acknowledged = true;
        Ok(())
    }

    /// Receive the trusted owner's single preparation outcome.
    /// Timeout, malformed responses, and errors are ambiguous and cannot be
    /// retried. A mounted report is not permission to launch a payload.
    pub fn workspace_preparation(&mut self) -> io::Result<WorkspacePreparation> {
        if !self.workspace_requested || !self.gate_acknowledged || self.preparation_result_attempted
        {
            return Err(io::Error::other(
                "workspace preparation result unavailable or already consumed",
            ));
        }
        self.preparation_result_attempted = true;
        let result = receive_workspace_preparation(&self.owner_channel)?;
        self.workspace_mounted = result == WorkspacePreparation::Mounted;
        Ok(result)
    }

    /// Transfer the retained direct guardian identity and grant this payload once.
    /// An error after attempting transfer is ambiguous and must be recovered;
    /// a failed acknowledgment is not proof that the payload did not execute.
    ///
    /// # Safety
    /// Maintain all workspace and launch protections and independent recovery,
    /// including exclusive waits on the guardian child.
    pub unsafe fn authorize_payload(&mut self, timeout: Duration) -> io::Result<()> {
        if !self.workspace_mounted || self.authorization_attempted || self.payload_nonce.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mounted workspace and unattempted payload are required",
            ));
        }
        self.authorization_attempted = true;
        if !self.authority.cgroup().matches_path(&self.cgroup_path)? {
            return Err(io::Error::other(
                "owner cgroup path changed; retain authority",
            ));
        }
        use std::os::fd::AsFd;
        let identity = self
            .guardian_pidfd
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity unavailable"))?;
        let owned = identity.try_clone()?;
        // SAFETY: this pidfd identifies the retained transaction guardian.
        let guardian =
            unsafe { crate::execution_authorization::Guardian::from_authenticated_pidfd(owned) }?;
        crate::supervisor_transfer::send(&self.owner_channel, identity.as_fd())?;
        self.payload_authorization
            .as_mut()
            .expect("payload channel retained")
            .authorize(
                &guardian,
                self.payload_nonce.expect("payload nonce retained"),
                timeout,
            )
    }

    /// Observe the real owner result and both retained process identities together.
    ///
    /// Death takes precedence when observed in the same poll as a result;
    /// a death racing after that poll can still make a result ambiguous.
    /// A timeout, malformed frame, or observation error consumes
    /// the one attempt and retains the complete launch for reconciliation.
    /// The caller must exclusively own the channel and child wait states.
    pub fn guarded_payload_result(
        &mut self,
        timeout: Duration,
    ) -> io::Result<GuardedPayloadObservation> {
        match self.guarded_payload_result_inner(None, timeout)? {
            ManagedGuardedPayloadObservation::Existing(observation) => Ok(observation),
            ManagedGuardedPayloadObservation::ManagerExited => {
                unreachable!("no manager was supplied")
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_expect_owner_unresolved(&mut self, timeout: Duration) -> io::Result<()> {
        if !self.authorization_attempted || self.payload_result_attempted {
            return Err(io::Error::other("fixture result unavailable"));
        }
        self.payload_result_attempted = true;
        let guardian = self
            .guardian_pidfd
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian unavailable"))?;
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or_else(|| io::Error::other("invalid timeout"))?;
        let mut fds = [
            libc::pollfd {
                fd: guardian.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.authority.owner_mut().identity().as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.owner_channel.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            let left = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "fixture owner response timed out")
                })?;
            let ready = unsafe {
                libc::poll(
                    fds.as_mut_ptr(),
                    fds.len() as libc::nfds_t,
                    left.as_millis().clamp(1, i32::MAX as u128) as i32,
                )
            };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if fds[0].revents != 0
                || fds[1].revents != 0
                || fds[2].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
            {
                return Err(io::Error::other("fixture owner or guardian exited"));
            }
            if fds[2].revents & libc::POLLIN != 0 {
                let mut bytes = [0; 2];
                let size = unsafe {
                    libc::recv(
                        self.owner_channel.as_raw_fd(),
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if size == 1 && bytes[0] == b'U' {
                    return Ok(());
                }
                return Err(io::Error::other(
                    "fixture expected explicit unresolved response",
                ));
            }
        }
    }

    /// Observe the owner result while also monitoring a retained manager pidfd.
    ///
    /// A reported death is an observation, not a fence or cleanup permission.
    /// The caller must authenticate this exact manager pidfd and ensure it is a
    /// distinct process from the guardian and owner, retain its wait and
    /// recovery authority, and exclude all competing result-channel readers.
    /// A death racing after the poll can still make a result ambiguous.
    pub fn guarded_payload_result_with_manager(
        &mut self,
        manager: &crate::execution_authorization::Guardian,
        timeout: Duration,
    ) -> io::Result<ManagedGuardedPayloadObservation> {
        self.guarded_payload_result_inner(Some(manager), timeout)
    }

    fn guarded_payload_result_inner(
        &mut self,
        manager: Option<&crate::execution_authorization::Guardian>,
        timeout: Duration,
    ) -> io::Result<ManagedGuardedPayloadObservation> {
        use std::os::fd::AsFd;
        if !self.authorization_attempted || self.payload_result_attempted {
            return Err(io::Error::other(
                "payload result unavailable or already consumed",
            ));
        }
        self.payload_result_attempted = true;
        let guardian = self
            .guardian_pidfd
            .as_ref()
            .ok_or_else(|| io::Error::other("guardian identity unavailable; retain authority"))?;
        observe_guarded_result(
            &self.owner_channel,
            guardian.as_fd(),
            self.authority.owner_mut().identity().as_fd(),
            manager,
            timeout,
        )
    }

    /// Observe the real launch and fence its owner if its guardian has exited.
    ///
    /// Every outcome retains the launch or recovery authority. Fencing does
    /// not reconcile the journal or establish process or mount quiescence.
    /// A completed result is only an observation and may race a later death.
    ///
    /// # Safety
    /// The caller must satisfy `into_recovery` and `fence_owner` obligations,
    /// including authorizing the exact owner to be stopped, independent
    /// recovery if this manager fails, and exclusive wait and journal ownership.
    pub unsafe fn observe_and_fence_guardian_loss(
        mut self,
        observation_timeout: Duration,
        fence_timeout: Duration,
    ) -> ManagedPayloadObservation {
        match self.guarded_payload_result(observation_timeout) {
            Ok(GuardedPayloadObservation::Completed(result)) => {
                ManagedPayloadObservation::Completed {
                    result,
                    launch: Box::new(self),
                }
            }
            Ok(GuardedPayloadObservation::OwnerExited) => ManagedPayloadObservation::OwnerExited {
                launch: Box::new(self),
            },
            Ok(GuardedPayloadObservation::GuardianExited) => {
                let mut recovery = match unsafe { self.into_recovery() } {
                    Ok(recovery) => recovery,
                    Err(launch) => {
                        return ManagedPayloadObservation::Unresolved {
                            error: io::Error::other(
                                "guardian handoff unavailable; retain authority",
                            ),
                            launch,
                        };
                    }
                };
                let evidence = unsafe { recovery.fence_owner(fence_timeout) };
                ManagedPayloadObservation::GuardianExited {
                    recovery: Box::new(recovery),
                    evidence,
                }
            }
            Err(error) => ManagedPayloadObservation::Unresolved {
                error,
                launch: Box::new(self),
            },
        }
    }

    /// Retain the owner while testing recovery without granting gate access.
    #[cfg(test)]
    fn gate_is_pending(&self) -> bool {
        self.gate.is_some() && !self.release_attempted
    }

    /// Transfer all retained transaction authority to the recovery owner.
    ///
    /// # Safety
    /// Satisfy `TransactionOwnerLaunch::into_recovery` and independently
    /// resolve the gate decision and any ambiguous channel operations.
    pub unsafe fn into_recovery(
        self,
    ) -> Result<crate::supervisor_recovery::GuardianOwnerRecovery, Box<Self>> {
        if !self.authority.handed_off() {
            return Err(Box::new(self));
        }
        let Self {
            authority,
            gate,
            owner_channel,
            ..
        } = self;
        drop((gate, owner_channel));
        match unsafe { authority.into_recovery() } {
            Ok(recovery) => Ok(recovery),
            Err(_) => unreachable!("checked handoff is stable under exclusive ownership"),
        }
    }

    /// Revoke an unreleased owner gate without granting execution.
    pub fn revoke_preparation(&mut self) {
        self.release_attempted = true;
        self.gate.take();
    }
}

fn receive_workspace_preparation(channel: &UnixDatagram) -> io::Result<WorkspacePreparation> {
    let mut result = [0u8; 2];
    let received = channel.recv(&mut result)?;
    match (received, result[0]) {
        (1, b'M') => Ok(WorkspacePreparation::Mounted),
        (1, b'F') => Ok(WorkspacePreparation::Failed),
        _ => Err(io::Error::other(
            "invalid workspace preparation result; retain authority",
        )),
    }
}

#[cfg(test)]
fn receive_payload_result(channel: &UnixDatagram) -> io::Result<PayloadResult> {
    let mut result = [0u8; 2];
    let received = channel.recv(&mut result)?;
    match (received, result[0]) {
        (1, b'S') => Ok(PayloadResult::Succeeded),
        (1, b'F') => Ok(PayloadResult::Failed),
        _ => Err(io::Error::other(
            "invalid or incomplete payload result; retain authority",
        )),
    }
}

fn observe_guarded_result(
    channel: &UnixDatagram,
    guardian: impl std::os::fd::AsFd,
    owner: impl std::os::fd::AsFd,
    manager: Option<&crate::execution_authorization::Guardian>,
    timeout: Duration,
) -> io::Result<ManagedGuardedPayloadObservation> {
    use std::time::Instant;
    let deadline = Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid observation timeout")
        })?;
    let mut fds = [
        libc::pollfd {
            fd: guardian.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: owner.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: manager.map_or(-1, |identity| identity.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "guarded result observation timed out",
                )
            })?;
        let ms = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: fds points to four initialized poll descriptors.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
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
        if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(io::Error::other(
                "guarded result descriptor invalid; retain authority",
            ));
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            return Ok(ManagedGuardedPayloadObservation::Existing(
                GuardedPayloadObservation::GuardianExited,
            ));
        }
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            return Ok(ManagedGuardedPayloadObservation::Existing(
                GuardedPayloadObservation::OwnerExited,
            ));
        }
        if fds[2].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            return Ok(ManagedGuardedPayloadObservation::ManagerExited);
        }
        if fds.iter().any(|fd| fd.revents & libc::POLLERR != 0)
            || fds[3].revents & libc::POLLHUP != 0
        {
            return Err(io::Error::other(
                "guarded result channel failed; retain authority",
            ));
        }
        if fds[3].revents & libc::POLLIN != 0 {
            let mut bytes = [0u8; 2];
            // SAFETY: bytes is writable and the channel is exclusively owned.
            let size = unsafe {
                libc::recv(
                    channel.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if size < 0 {
                return Err(io::Error::last_os_error());
            }
            return match (size, bytes[0]) {
                (1, b'S') => Ok(ManagedGuardedPayloadObservation::Existing(
                    GuardedPayloadObservation::Completed(PayloadResult::Succeeded),
                )),
                (1, b'F') => Ok(ManagedGuardedPayloadObservation::Existing(
                    GuardedPayloadObservation::Completed(PayloadResult::Failed),
                )),
                _ => Err(io::Error::other("invalid payload result; retain authority")),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authenticated_test_manager(
        child: &std::process::Child,
    ) -> crate::execution_authorization::Guardian {
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(child) }.unwrap();
        let pidfd = identity.as_fd().try_clone_to_owned().unwrap();
        unsafe { crate::execution_authorization::Guardian::from_authenticated_pidfd(pidfd) }
            .unwrap()
    }

    #[test]
    fn guarded_result_prioritizes_death_and_bounds_waits() {
        for scenario in [
            "result",
            "malformed",
            "guardian",
            "owner",
            "both",
            "both-dead",
            "empty",
            "oversized",
            "timeout",
        ] {
            let (channel, peer) = UnixDatagram::pair().unwrap();
            let mut guardian = Command::new("sleep").arg("30").spawn().unwrap();
            let mut owner = Command::new("sleep").arg("30").spawn().unwrap();
            let guard_id =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&guardian) }.unwrap();
            let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
            if matches!(scenario, "result" | "both") {
                peer.send(b"S").unwrap();
            }
            if scenario == "malformed" {
                peer.send(b"SS").unwrap();
            }
            if scenario == "empty" {
                peer.send(b"").unwrap();
            }
            if scenario == "oversized" {
                peer.send(b"SSS").unwrap();
            }
            if matches!(scenario, "guardian" | "both" | "both-dead") {
                guardian.kill().unwrap();
                guardian.wait().unwrap();
            }
            if matches!(scenario, "owner" | "both-dead") {
                owner.kill().unwrap();
                owner.wait().unwrap();
            }
            let result = observe_guarded_result(
                &channel,
                guard_id.as_fd(),
                owner_id.as_fd(),
                None,
                Duration::from_millis(100),
            );
            match scenario {
                "result" => assert_eq!(
                    result.unwrap(),
                    ManagedGuardedPayloadObservation::Existing(
                        GuardedPayloadObservation::Completed(PayloadResult::Succeeded)
                    )
                ),
                "guardian" | "both" | "both-dead" => {
                    assert_eq!(
                        result.unwrap(),
                        ManagedGuardedPayloadObservation::Existing(
                            GuardedPayloadObservation::GuardianExited
                        )
                    )
                }
                "owner" => assert_eq!(
                    result.unwrap(),
                    ManagedGuardedPayloadObservation::Existing(
                        GuardedPayloadObservation::OwnerExited
                    )
                ),
                "timeout" => assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut),
                _ => assert!(result.is_err()),
            }
            if guardian.try_wait().unwrap().is_none() {
                guardian.kill().unwrap();
                guardian.wait().unwrap();
            }
            if owner.try_wait().unwrap().is_none() {
                owner.kill().unwrap();
                owner.wait().unwrap();
            }
        }
    }

    #[test]
    fn manager_death_precedes_result_and_live_manager_preserves_result() {
        for manager_exits in [false, true] {
            let (channel, peer) = UnixDatagram::pair().unwrap();
            let mut guardian = Command::new("sleep").arg("30").spawn().unwrap();
            let mut owner = Command::new("sleep").arg("30").spawn().unwrap();
            let mut manager = Command::new("sleep").arg("30").spawn().unwrap();
            let guard_id =
                unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&guardian) }.unwrap();
            let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
            let manager_id = authenticated_test_manager(&manager);
            peer.send(b"S").unwrap();
            if manager_exits {
                manager.kill().unwrap();
                manager.wait().unwrap();
            }
            let observed = observe_guarded_result(
                &channel,
                guard_id.as_fd(),
                owner_id.as_fd(),
                Some(&manager_id),
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                observed,
                if manager_exits {
                    ManagedGuardedPayloadObservation::ManagerExited
                } else {
                    ManagedGuardedPayloadObservation::Existing(
                        GuardedPayloadObservation::Completed(PayloadResult::Succeeded),
                    )
                }
            );
            for child in [&mut guardian, &mut owner, &mut manager] {
                if child.try_wait().unwrap().is_none() {
                    child.kill().unwrap();
                    child.wait().unwrap();
                }
            }
        }
    }

    #[test]
    fn invalid_deadline_never_consumes_ready_result() {
        let (channel, peer) = UnixDatagram::pair().unwrap();
        let mut guardian = Command::new("sleep").arg("30").spawn().unwrap();
        let mut owner = Command::new("sleep").arg("30").spawn().unwrap();
        let mut manager = Command::new("sleep").arg("30").spawn().unwrap();
        let guard_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&guardian) }.unwrap();
        let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let manager_id = authenticated_test_manager(&manager);
        peer.send(b"S").unwrap();
        let observed = observe_guarded_result(
            &channel,
            guard_id.as_fd(),
            owner_id.as_fd(),
            Some(&manager_id),
            Duration::ZERO,
        );
        assert_eq!(observed.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let mut result = [0; 1];
        assert_eq!(channel.recv(&mut result).unwrap(), 1);
        assert_eq!(result, *b"S");
        guardian.kill().unwrap();
        guardian.wait().unwrap();
        owner.kill().unwrap();
        owner.wait().unwrap();
        manager.kill().unwrap();
        manager.wait().unwrap();
    }

    #[test]
    fn invalid_manager_descriptor_fails_before_ready_result() {
        let (channel, peer) = UnixDatagram::pair().unwrap();
        let (invalid_manager, _manager_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.send(b"S").unwrap();
        let observed = unsafe {
            crate::execution_authorization::Guardian::from_authenticated_pidfd(
                invalid_manager.into(),
            )
        };
        assert!(observed.is_err());
        let mut result = [0; 1];
        assert_eq!(channel.recv(&mut result).unwrap(), 1);
        assert_eq!(result, *b"S");
    }

    #[test]
    fn manager_exit_interrupts_pending_result_observation() {
        let (channel, _peer) = UnixDatagram::pair().unwrap();
        let mut guardian = Command::new("sleep").arg("30").spawn().unwrap();
        let mut owner = Command::new("sleep").arg("30").spawn().unwrap();
        let mut manager = Command::new("sleep").arg("30").spawn().unwrap();
        let guard_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&guardian) }.unwrap();
        let owner_id = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&owner) }.unwrap();
        let manager_id = authenticated_test_manager(&manager);
        let thread = std::thread::spawn(move || {
            observe_guarded_result(
                &channel,
                guard_id.as_fd(),
                owner_id.as_fd(),
                Some(&manager_id),
                Duration::from_secs(2),
            )
        });
        manager.kill().unwrap();
        manager.wait().unwrap();
        assert_eq!(
            thread.join().unwrap().unwrap(),
            ManagedGuardedPayloadObservation::ManagerExited
        );
        guardian.kill().unwrap();
        guardian.wait().unwrap();
        owner.kill().unwrap();
        owner.wait().unwrap();
    }

    #[test]
    fn composed_launch_retains_state_and_never_retries_failed_stage() {
        struct Fake {
            failure: LaunchStage,
            calls: Vec<LaunchStage>,
            retained: std::sync::Arc<()>,
            may_have_executed: bool,
            preparation_failed: bool,
        }
        impl Fake {
            fn step(&mut self, stage: LaunchStage) -> io::Result<()> {
                assert!(!self.calls.contains(&stage), "stage was retried");
                self.calls.push(stage);
                if stage == LaunchStage::Authorization {
                    self.may_have_executed = true;
                }
                if stage == self.failure
                    && !(stage == LaunchStage::PreparationResult && self.preparation_failed)
                {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "injected ambiguity",
                    ))
                } else {
                    Ok(())
                }
            }
        }
        impl LaunchOperations for Fake {
            fn handoff(&mut self, _: &Path, _: &Path, _: Duration) -> io::Result<()> {
                self.step(LaunchStage::Handoff)
            }
            fn release(&mut self) -> io::Result<()> {
                self.step(LaunchStage::PreparationRelease)
            }
            fn preparation(&mut self) -> io::Result<WorkspacePreparation> {
                self.step(LaunchStage::PreparationResult)?;
                Ok(if self.preparation_failed {
                    WorkspacePreparation::Failed
                } else {
                    WorkspacePreparation::Mounted
                })
            }
            fn authorize(&mut self, _: Duration) -> io::Result<()> {
                self.step(LaunchStage::Authorization)
            }
        }
        for (stage, preparation_failed) in [
            (LaunchStage::Handoff, false),
            (LaunchStage::PreparationRelease, false),
            (LaunchStage::PreparationResult, false),
            (LaunchStage::PreparationResult, true),
            (LaunchStage::Authorization, false),
        ] {
            let authority = std::sync::Arc::new(());
            let fake = Fake {
                failure: stage,
                calls: Vec::new(),
                retained: authority.clone(),
                may_have_executed: false,
                preparation_failed,
            };
            let result = drive_launch(
                fake,
                Path::new("/guardian"),
                Path::new("/storage"),
                Duration::from_secs(1),
            );
            let (observed, _, retained) = match result {
                Err(value) => value,
                Ok(_) => panic!("expected failure"),
            };
            assert_eq!(observed, stage);
            assert!(std::sync::Arc::ptr_eq(&authority, &retained.retained));
            assert_eq!(retained.calls.last(), Some(&stage));
            assert_eq!(
                retained.may_have_executed,
                stage == LaunchStage::Authorization
            );
        }
    }
    use crate::transaction_record::{Backend, Record, State};

    struct LaunchCleanup {
        launch: Option<GatedOwnerLaunch>,
        group: Cgroup,
        mount: Option<std::path::PathBuf>,
        complete: bool,
    }

    fn stop_child(child: &mut Child) -> io::Result<()> {
        if child.try_wait()?.is_none() {
            child.kill()?;
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while child.try_wait()?.is_none() {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::other("child cleanup timed out"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(())
    }

    fn fixture_start(result: Result<GatedOwnerLaunch, Box<StartError>>) -> GatedOwnerLaunch {
        match result {
            Ok(launch) => launch,
            Err(error) => match *error {
                StartError::BeforeSpawn { error, .. } => panic!("owner launch failed: {error}"),
                StartError::Identity {
                    error,
                    mut child,
                    cgroup,
                    ..
                } => {
                    let stopped = stop_child(&mut child);
                    let emptied = cgroup.terminate_and_wait(Duration::from_secs(3));
                    panic!(
                        "owner identity failed: {error}; child cleanup: {stopped:?}; cgroup cleanup: {emptied:?}"
                    );
                }
            },
        }
    }

    impl std::ops::Deref for LaunchCleanup {
        type Target = GatedOwnerLaunch;
        fn deref(&self) -> &Self::Target {
            self.launch.as_ref().unwrap()
        }
    }
    impl std::ops::DerefMut for LaunchCleanup {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.launch.as_mut().unwrap()
        }
    }
    impl LaunchCleanup {
        fn cleanup(&mut self) -> io::Result<()> {
            if self.complete {
                return Ok(());
            }
            let Some(launch) = self.launch.as_mut() else {
                return Err(io::Error::other("launch authority was transferred"));
            };
            let guardian = launch
                .guardian_mut()
                .map(|guardian| stop_child(guardian.child_mut()))
                .unwrap_or(Ok(()));
            let owner = launch.owner_mut();
            let killed = match owner.kill() {
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                other => other,
            };
            let waited = owner.wait(Duration::from_secs(3));
            let emptied = self.group.terminate_and_wait(Duration::from_secs(3));
            if guardian.is_err() || killed.is_err() || waited.is_err() || emptied.is_err() {
                return Err(io::Error::other(format!(
                    "guardian: {guardian:?}; owner signal: {killed:?}; owner wait: {waited:?}; cgroup: {emptied:?}"
                )));
            }
            if let Some(path) = self.mount.as_ref() {
                rustix::mount::unmount(path, rustix::mount::UnmountFlags::empty())?;
                self.mount = None;
            }
            self.complete = true;
            Ok(())
        }
    }
    impl Drop for LaunchCleanup {
        fn drop(&mut self) {
            if let Err(error) = self.cleanup() {
                eprintln!("fixture cleanup failed: {error}");
                if !std::thread::panicking() {
                    panic!("fixture cleanup failed");
                }
            }
        }
    }

    struct RecoveryCleanup {
        recovery: crate::supervisor_recovery::GuardianOwnerRecovery,
        group: Cgroup,
        complete: bool,
    }

    struct ManagerCleanup(crate::manager_process::ManagerProcess);

    impl Drop for ManagerCleanup {
        fn drop(&mut self) {
            let child = self.0.child_mut();
            let killed = match child.kill() {
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                other => other,
            };
            let waited = child.wait(Duration::from_secs(3));
            if killed.is_err() || waited.is_err() {
                eprintln!("manager fixture cleanup failed: signal={killed:?}; wait={waited:?}");
                if !std::thread::panicking() {
                    panic!("manager fixture cleanup failed");
                }
            }
        }
    }
    impl Drop for RecoveryCleanup {
        fn drop(&mut self) {
            if !self.complete {
                let evidence = unsafe { self.recovery.fence_owner(Duration::from_secs(3)) };
                let emptied = self.group.terminate_and_wait(Duration::from_secs(3));
                if evidence.guardian.is_err() || evidence.owner.is_err() || emptied.is_err() {
                    eprintln!(
                        "recovery fixture cleanup failed: guardian={:?}, owner={:?}, cgroup={emptied:?}",
                        evidence.guardian, evidence.owner
                    );
                    if !std::thread::panicking() {
                        panic!("recovery fixture cleanup failed");
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated guest executables"]
    fn owner_prepares_and_authorizes_guarded_payload() {
        for scenario in [
            "success",
            "guardian-dead",
            "descriptor-success",
            "descriptor-guardian-dead",
            "composed-success",
            "composed-failure",
            "composed-timeout",
            "composed-owner-exit",
            "composed-handoff-failure",
            "composed-lost-ack",
            "composed-intent-denied",
            "composed-intent-disconnected",
            "composed-intent-full",
        ] {
            let group_dir = tempfile::Builder::new()
                .prefix("owner-payload-group-")
                .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
                .unwrap();
            let parent = tempfile::Builder::new()
                .prefix("owner-payload-storage-")
                .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
                .unwrap();
            let source = parent.path().join("source");
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
            std::fs::write(source.join("file"), b"before").unwrap();
            std::fs::copy(
                "/backwrap-restricted-payload",
                source.join("restricted-payload"),
            )
            .unwrap();
            let target = parent.path().join("merged");
            std::fs::create_dir(&target).unwrap();
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "owner-payload".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            let cleanup_group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            unsafe { journal.publish_cgroup_identity("owner-payload", &group) }.unwrap();
            let spec = crate::offline_launch::OfflineLaunchSpec {
                supervisor: "/backwrap-offline-supervisor".into(),
                cgroup_path: group_dir.path().to_owned(),
                helper: "/backwrap-exec-helper".into(),
                executable: "/work/restricted-payload".into(),
                arguments: {
                    let mut arguments = vec![
                        "--probe".into(),
                        if scenario == "composed-failure" {
                            "/work/missing/file".into()
                        } else {
                            "/work/file".into()
                        },
                    ];
                    if matches!(scenario, "composed-timeout" | "composed-owner-exit") {
                        arguments.push("--hold".into());
                    }
                    arguments
                },
                timeout: Duration::from_secs(12),
                nonce: [9; 16],
                socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
            };
            let source_fd = std::fs::File::open(&source).unwrap();
            let parent_fd = std::fs::File::open(parent.path()).unwrap();
            let (intent_manager, intent_owner) = UnixStream::pair().unwrap();
            if scenario == "composed-intent-full" {
                use std::io::Write;
                let mut writer = &intent_owner;
                writer.set_nonblocking(true).unwrap();
                loop {
                    match writer.write(&[0x5a; 4096]) {
                        Ok(0) => panic!("intent channel closed before filling"),
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) => panic!("cannot fill intent channel: {error}"),
                    }
                }
                writer.set_nonblocking(false).unwrap();
            }
            let start = if scenario.starts_with("composed-intent-") {
                unsafe {
                    GatedOwnerLaunch::spawn_descriptor_workspace_with_intent_channel(
                        Path::new("/backwrap-transaction-owner"),
                        root.path(),
                        group_dir.path(),
                        "owner-payload",
                        if scenario == "composed-intent-full" {
                            Duration::from_secs(3)
                        } else {
                            Duration::from_secs(20)
                        },
                        journal,
                        group,
                        DescriptorWorkspaceSpec {
                            source: &source_fd,
                            source_path: &source,
                            parent: &parent_fd,
                            parent_path: parent.path(),
                            target: &target,
                        },
                        spec,
                        &intent_owner,
                    )
                }
            } else if scenario.starts_with("descriptor-") || scenario.starts_with("composed-") {
                unsafe {
                    GatedOwnerLaunch::spawn_descriptor_workspace_with_payload(
                        Path::new("/backwrap-transaction-owner"),
                        root.path(),
                        group_dir.path(),
                        "owner-payload",
                        Duration::from_secs(20),
                        journal,
                        group,
                        DescriptorWorkspaceSpec {
                            source: &source_fd,
                            source_path: &source,
                            parent: &parent_fd,
                            parent_path: parent.path(),
                            target: &target,
                        },
                        spec,
                    )
                }
            } else {
                unsafe {
                    GatedOwnerLaunch::spawn_workspace_with_payload(
                        Path::new("/backwrap-transaction-owner"),
                        root.path(),
                        group_dir.path(),
                        "owner-payload",
                        Duration::from_secs(20),
                        journal,
                        group,
                        WorkspaceSpec {
                            source: &source,
                            parent: parent.path(),
                            target: &target,
                        },
                        spec,
                    )
                }
            };
            drop(intent_owner);
            let mut intent_manager = Some(intent_manager);
            if scenario == "composed-intent-disconnected" {
                drop(intent_manager.take());
            }
            let mut launch = LaunchCleanup {
                launch: Some(fixture_start(start)),
                group: cleanup_group,
                mount: None,
                complete: false,
            };
            if scenario.starts_with("composed-") {
                let mut owner = launch.launch.take().unwrap();
                let owner_pid = owner.owner_mut().identity().pid();
                let guardian = if scenario.ends_with("handoff-failure") {
                    Path::new("/no-such-backwrap-guardian")
                } else {
                    Path::new("/backwrap-transaction-guardian")
                };
                let scenario_started = std::time::Instant::now();
                let result = if scenario == "composed-lost-ack" {
                    let (authorizer, mut peer) = UnixStream::pair().unwrap();
                    let held_peer = std::thread::spawn(move || {
                        use std::io::Read;
                        let mut grant = Vec::new();
                        peer.read_to_end(&mut grant).unwrap();
                        assert_eq!(grant.len(), 20);
                        assert_eq!(&grant[..4], b"BWG1");
                        assert_eq!(&grant[4..], &[9; 16]);
                        std::thread::sleep(Duration::from_millis(300));
                    });
                    let result = owner.prepare_and_authorize_with(
                        guardian,
                        parent.path(),
                        Duration::from_millis(100),
                        |launch| {
                            launch.payload_authorization =
                                Some(crate::execution_authorization::AuthorizationSender::new(
                                    authorizer,
                                ));
                        },
                    );
                    held_peer.join().unwrap();
                    result
                } else {
                    unsafe {
                        owner.prepare_and_authorize(
                            guardian,
                            parent.path(),
                            Duration::from_secs(12),
                        )
                    }
                };
                match result {
                    Ok(mut owner) => {
                        assert!(matches!(
                            scenario,
                            "composed-success"
                                | "composed-failure"
                                | "composed-timeout"
                                | "composed-owner-exit"
                                | "composed-intent-denied"
                                | "composed-intent-disconnected"
                                | "composed-intent-full"
                        ));
                        if scenario.starts_with("composed-intent-") {
                            use std::io::Read;
                            if scenario == "composed-intent-denied" {
                                let previous = owner.journal().head_position().unwrap().unwrap();
                                let mut target_record = previous.record.clone();
                                target_record.state = State::Active;
                                let expected = crate::transaction_record::TransitionIntent {
                                    version: 1,
                                    target: crate::transaction_record::JournalPosition {
                                        sequence: previous.sequence + 1,
                                        record: target_record,
                                    },
                                    previous,
                                    recovery: false,
                                };
                                let mut observer = crate::intent_observer::IntentObserver::new(
                                    intent_manager.take().unwrap(),
                                );
                                assert_eq!(
                                    observer.observe(&expected, Duration::from_secs(8)).unwrap(),
                                    expected
                                );
                                assert!(
                                    observer.observe(&expected, Duration::from_secs(1)).is_err()
                                );
                            }
                            if scenario == "composed-intent-full" {
                                std::thread::sleep(Duration::from_secs(4));
                            }
                            let before = std::time::Instant::now();
                            assert!(
                                owner
                                    .guarded_payload_result(Duration::from_secs(8))
                                    .is_err()
                            );
                            assert!(before.elapsed() < Duration::from_secs(8));
                            assert!(scenario_started.elapsed() < Duration::from_secs(20));
                            if scenario == "composed-intent-full" {
                                let manager = intent_manager.as_mut().unwrap();
                                manager
                                    .set_read_timeout(Some(Duration::from_secs(2)))
                                    .unwrap();
                                let mut discarded = Vec::new();
                                manager.read_to_end(&mut discarded).unwrap();
                                assert!(!discarded.is_empty());
                                assert!(discarded.iter().all(|byte| *byte == 0x5a));
                            }
                            assert_eq!(
                                owner.journal().head().unwrap().unwrap().state,
                                State::Preparing
                            );
                            assert!(parent.path().join("baseline").exists());
                            assert!(parent.path().join("overlay/upper").exists());
                            assert!(!parent.path().join("overlay/upper/file").exists());
                            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                            assert!(owner.guardian_alive().unwrap());
                            assert!(owner.owner_mut().wait(Duration::from_millis(100)).is_err());
                            assert!(!owner.authority.cgroup().populated().unwrap());
                            assert!(
                                std::fs::read_to_string(group_dir.path().join("cgroup.procs"))
                                    .unwrap()
                                    .is_empty()
                            );
                            let mountinfo =
                                std::fs::read_to_string(format!("/proc/{owner_pid}/mountinfo"))
                                    .unwrap();
                            let observed_root = std::fs::File::open(
                                Path::new("/proc")
                                    .join(owner_pid.to_string())
                                    .join("root")
                                    .join(target.strip_prefix("/").unwrap()),
                            )
                            .unwrap();
                            let wrong_root = std::fs::File::open(parent.path()).unwrap();
                            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
                            let observed = unsafe {
                                crate::owner_mount_observation::observe_owner_mount(
                                    owner.owner_mut(),
                                    &target,
                                    &observed_root,
                                    &group,
                                )
                            }
                            .unwrap();
                            assert!(observed.matches_expected_root);
                            assert!(!observed.payload_cgroup_populated);
                            let mismatched = unsafe {
                                crate::owner_mount_observation::observe_owner_mount(
                                    owner.owner_mut(),
                                    &target,
                                    &wrong_root,
                                    &group,
                                )
                            }
                            .unwrap();
                            assert!(!mismatched.matches_expected_root);
                            let replacement_path = parent.path().join("replacement-check");
                            std::fs::create_dir(&replacement_path).unwrap();
                            let replacement = std::fs::File::open(
                                Path::new("/proc")
                                    .join(owner_pid.to_string())
                                    .join("root")
                                    .join(replacement_path.strip_prefix("/").unwrap()),
                            )
                            .unwrap();
                            let before_replacement = unsafe {
                                crate::owner_mount_observation::observe_owner_mount(
                                    owner.owner_mut(),
                                    &replacement_path,
                                    &replacement,
                                    &group,
                                )
                            }
                            .unwrap();
                            assert!(before_replacement.matches_expected_root);
                            std::fs::rename(
                                &replacement_path,
                                parent.path().join("replacement-old"),
                            )
                            .unwrap();
                            std::fs::create_dir(&replacement_path).unwrap();
                            let after_replacement = unsafe {
                                crate::owner_mount_observation::observe_owner_mount(
                                    owner.owner_mut(),
                                    &replacement_path,
                                    &replacement,
                                    &group,
                                )
                            }
                            .unwrap();
                            assert!(!after_replacement.matches_expected_root);
                            drop(replacement);
                            if scenario == "composed-intent-denied" {
                                use std::os::fd::AsRawFd;
                                owner.owner_mut().kill().unwrap();
                                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                                loop {
                                    let mut pollfd = libc::pollfd {
                                        fd: owner.owner_mut().identity().as_fd().as_raw_fd(),
                                        events: libc::POLLIN,
                                        revents: 0,
                                    };
                                    if unsafe { libc::poll(&mut pollfd, 1, 0) } > 0 {
                                        break;
                                    }
                                    assert!(std::time::Instant::now() < deadline);
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                                assert!(
                                    unsafe {
                                        crate::owner_mount_observation::observe_owner_mount(
                                            owner.owner_mut(),
                                            &target,
                                            &observed_root,
                                            &group,
                                        )
                                    }
                                    .is_err()
                                );
                            }
                            assert!(
                                mountinfo.lines().any(|line| {
                                    let Some((before, after)) = line.split_once(" - ") else {
                                        return false;
                                    };
                                    before.split_whitespace().nth(4) == target.to_str()
                                        && after.split_whitespace().next() == Some("overlay")
                                }),
                                "owner overlay mount is missing"
                            );
                            eprintln!("INTENT_SCENARIO_PASSED={scenario}");
                            launch.launch = Some(owner);
                            launch.cleanup().unwrap();
                            continue;
                        }
                        if scenario == "composed-owner-exit" {
                            owner.owner_mut().kill().unwrap();
                            let observation = unsafe {
                                owner.observe_and_fence_guardian_loss(
                                    Duration::from_secs(8),
                                    Duration::from_secs(8),
                                )
                            };
                            match observation {
                                ManagedPayloadObservation::OwnerExited { launch: retained } => {
                                    launch.launch = Some(*retained);
                                }
                                _ => panic!("expected retained owner-exit authority"),
                            }
                            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                            assert!(
                                launch
                                    .guarded_payload_result(Duration::from_secs(1))
                                    .is_err()
                            );
                            continue;
                        }
                        if scenario == "composed-timeout" {
                            let observation = unsafe {
                                owner.observe_and_fence_guardian_loss(
                                    Duration::from_millis(10),
                                    Duration::from_secs(8),
                                )
                            };
                            match observation {
                                ManagedPayloadObservation::Unresolved {
                                    error,
                                    launch: retained,
                                } => {
                                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                                    launch.launch = Some(*retained);
                                }
                                _ => panic!("expected a retained timeout"),
                            }
                            assert!(launch.guardian_alive().unwrap());
                            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                            assert!(
                                launch
                                    .guarded_payload_result(Duration::from_secs(1))
                                    .is_err()
                            );
                            continue;
                        }
                        let observation = unsafe {
                            owner.observe_and_fence_guardian_loss(
                                Duration::from_secs(12),
                                Duration::from_secs(8),
                            )
                        };
                        let (result, retained) = match observation {
                            ManagedPayloadObservation::Completed { result, launch } => {
                                (result, launch)
                            }
                            _ => panic!("expected a completed managed owner result"),
                        };
                        launch.launch = Some(*retained);
                        if scenario == "composed-success" {
                            assert_eq!(result, PayloadResult::Succeeded);
                            assert_eq!(
                                launch.journal().head().unwrap().unwrap().state,
                                State::Retained
                            );
                            assert_eq!(
                                std::fs::read(parent.path().join("overlay/upper/file")).unwrap(),
                                b"RESTRICTED_PAYLOAD_PASSED"
                            );
                        } else {
                            assert_eq!(result, PayloadResult::Failed);
                            assert_eq!(
                                launch.journal().head().unwrap().unwrap().state,
                                State::FailedRetained
                            );
                            assert!(!parent.path().join("overlay/upper/file").exists());
                        }
                    }
                    Err(mut error) => {
                        if scenario == "composed-lost-ack" {
                            assert_eq!(error.stage, LaunchStage::Authorization);
                            assert!(error.launch.handed_off());
                            assert_eq!(error.launch.owner_mut().identity().pid(), owner_pid);
                            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                            assert!(error.launch.guardian_alive().unwrap());
                            assert!(
                                error
                                    .launch
                                    .authority
                                    .cgroup()
                                    .matches_path(group_dir.path())
                                    .unwrap()
                            );
                            assert!(
                                unsafe { error.launch.authorize_payload(Duration::from_secs(1)) }
                                    .is_err()
                            );
                        } else {
                            assert_eq!(scenario, "composed-handoff-failure");
                            assert_eq!(error.stage, LaunchStage::Handoff);
                            assert!(!error.launch.handed_off());
                            assert!(!parent.path().join("overlay/upper/file").exists());
                        }
                        launch.launch = Some(*error.launch);
                    }
                }
                assert_eq!(std::fs::read(source.join("file")).unwrap(), b"before");
                launch.cleanup().unwrap();
                continue;
            }
            assert!(unsafe { launch.authorize_payload(Duration::from_secs(1)) }.is_err());
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    parent.path(),
                    Duration::from_secs(8),
                )
            }
            .unwrap();
            unsafe { launch.release_preparation() }.unwrap();
            assert_eq!(
                launch.workspace_preparation().unwrap(),
                WorkspacePreparation::Mounted
            );
            assert_eq!(
                launch.journal().head().unwrap().unwrap().state,
                State::Preparing
            );
            assert_eq!(std::fs::read(source.join("file")).unwrap(), b"before");
            if scenario.ends_with("success") {
                unsafe { launch.authorize_payload(Duration::from_secs(12)) }.unwrap();
                assert!(unsafe { launch.authorize_payload(Duration::from_secs(1)) }.is_err());
                assert_eq!(
                    launch
                        .guarded_payload_result(Duration::from_secs(12))
                        .unwrap(),
                    GuardedPayloadObservation::Completed(PayloadResult::Succeeded)
                );
                assert!(
                    launch
                        .guarded_payload_result(Duration::from_secs(1))
                        .is_err()
                );
                assert_eq!(
                    launch.journal().head().unwrap().unwrap().state,
                    State::Retained
                );
                assert_eq!(
                    std::fs::read(parent.path().join("overlay/upper/file")).unwrap(),
                    b"RESTRICTED_PAYLOAD_PASSED"
                );
            } else {
                launch.guardian_mut().unwrap().child_mut().kill().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while launch.guardian_alive().unwrap() {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(!launch.guardian_alive().unwrap());
                assert!(unsafe { launch.authorize_payload(Duration::from_secs(2)) }.is_err());
                assert!(unsafe { launch.authorize_payload(Duration::from_secs(1)) }.is_err());
                assert_eq!(
                    launch.journal().head().unwrap().unwrap().state,
                    State::Preparing
                );
                assert!(!parent.path().join("overlay/upper/file").exists());
            }
            assert_eq!(std::fs::read(source.join("file")).unwrap(), b"before");
            launch.cleanup().unwrap();
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated guest executables"]
    fn real_manager_death_is_observed_by_retained_owner_launch() {
        let group_dir = tempfile::Builder::new()
            .prefix("manager-observer-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let root = tempfile::Builder::new()
            .prefix("manager-observer-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        let owner_source = root.path().join("owner-source");
        let manager_source = root.path().join("manager-source");
        for source in [&owner_source, &manager_source] {
            assert!(
                Command::new("/usr/bin/btrfs")
                    .args(["subvolume", "create"])
                    .arg(source)
                    .status()
                    .unwrap()
                    .success()
            );
            std::fs::write(source.join("file"), b"baseline").unwrap();
        }
        std::fs::copy(
            "/backwrap-restricted-payload",
            owner_source.join("restricted-payload"),
        )
        .unwrap();
        let owner_parent = root.path().join("owner");
        let manager_parent = root.path().join("manager");
        for parent in [&owner_parent, &manager_parent] {
            std::fs::create_dir(parent).unwrap();
            std::fs::create_dir(parent.join("target")).unwrap();
            std::fs::create_dir(parent.join("journal")).unwrap();
            std::fs::create_dir(parent.join("journal/entries")).unwrap();
            std::fs::create_dir(parent.join("journal/staging")).unwrap();
            std::fs::write(parent.join("journal/lock"), b"").unwrap();
        }
        let manager_journal = manager_parent.join("journal");
        let manager_target = manager_parent.join("target");
        let paths = crate::manager_process::ManagerPaths {
            journal: &manager_journal,
            source: &manager_source,
            parent: &manager_parent,
            target: &manager_target,
            transaction: "manager-observer",
        };
        let manager = match unsafe {
            crate::manager_process::ManagerProcess::spawn(
                Path::new("/backwrap-storage-manager"),
                &paths,
                Duration::from_secs(20),
            )
        } {
            Ok(manager) => manager,
            Err(_) => panic!("manager spawn failed"),
        };
        let mut manager = ManagerCleanup(manager);
        manager.0.prepare_once().unwrap();
        assert!(manager.0.root().is_some());
        let manager_fd = manager
            .0
            .child_mut()
            .identity()
            .as_fd()
            .try_clone_to_owned()
            .unwrap();
        let manager_identity = unsafe {
            crate::execution_authorization::Guardian::from_authenticated_pidfd(manager_fd)
        }
        .unwrap();
        let owner_journal = owner_parent.join("journal");
        let journal = unsafe { ProtectedJournal::open(&owner_journal) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "owner-observer".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let cleanup_group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("owner-observer", &group) }.unwrap();
        let spec = crate::offline_launch::OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_dir.path().to_owned(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/work/restricted-payload".into(),
            arguments: vec!["--probe".into(), "/work/file".into(), "--hold".into()],
            timeout: Duration::from_secs(20),
            nonce: [8; 16],
            socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
        };
        let owner_target = owner_parent.join("target");
        let source_fd = std::fs::File::open(&owner_source).unwrap();
        let parent_fd = std::fs::File::open(&owner_parent).unwrap();
        let start = unsafe {
            GatedOwnerLaunch::spawn_descriptor_workspace_with_payload(
                Path::new("/backwrap-transaction-owner"),
                &owner_journal,
                group_dir.path(),
                "owner-observer",
                Duration::from_secs(20),
                journal,
                group,
                DescriptorWorkspaceSpec {
                    source: &source_fd,
                    source_path: &owner_source,
                    parent: &parent_fd,
                    parent_path: &owner_parent,
                    target: &owner_target,
                },
                spec,
            )
        };
        let mut launch = LaunchCleanup {
            launch: Some(fixture_start(start)),
            group: cleanup_group,
            mount: None,
            complete: false,
        };
        unsafe {
            launch.handoff_once(
                Path::new("/backwrap-transaction-guardian"),
                &owner_parent,
                Duration::from_secs(8),
            )
        }
        .unwrap();
        unsafe { launch.release_preparation() }.unwrap();
        assert_eq!(
            launch.workspace_preparation().unwrap(),
            WorkspacePreparation::Mounted
        );
        unsafe { launch.authorize_payload(Duration::from_secs(12)) }.unwrap();
        manager.0.child_mut().kill().unwrap();
        assert!(
            !manager
                .0
                .child_mut()
                .wait(Duration::from_secs(3))
                .unwrap()
                .success()
        );
        assert_eq!(
            launch
                .guarded_payload_result_with_manager(&manager_identity, Duration::from_secs(8))
                .unwrap(),
            ManagedGuardedPayloadObservation::ManagerExited
        );
        assert!(
            launch
                .guarded_payload_result(Duration::from_secs(1))
                .is_err()
        );
        assert!(launch.guardian_alive().unwrap());
        assert!(unsafe { ProtectedJournal::open(&owner_journal) }.is_err());
        assert!(manager_parent.join("baseline").exists());
        assert!(manager_parent.join("overlay").exists());
        launch.cleanup().unwrap();
        eprintln!("MANAGER_OWNER_OBSERVATION_SCENARIO_PASSED=manager-death");
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated guest executables"]
    fn descriptor_owner_loss_retains_inspectable_layers() {
        let group_dir = tempfile::Builder::new()
            .prefix("owner-loss-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let parent =
            tempfile::tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap()).unwrap();
        let source = parent.path().join("source");
        assert!(
            Command::new("/usr/bin/btrfs")
                .args(["subvolume", "create"])
                .arg(&source)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(source.join("file"), b"baseline").unwrap();
        std::fs::copy(
            "/backwrap-restricted-payload",
            source.join("restricted-payload"),
        )
        .unwrap();
        let target = parent.path().join("merged");
        std::fs::create_dir(&target).unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "owner-loss".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let cleanup_group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("owner-loss", &group) }.unwrap();
        let source_fd = std::fs::File::open(&source).unwrap();
        let parent_fd = std::fs::File::open(parent.path()).unwrap();
        let spec = crate::offline_launch::OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_dir.path().to_owned(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/work/restricted-payload".into(),
            arguments: vec!["--probe".into(), "/work/file".into(), "--hold".into()],
            timeout: Duration::from_secs(12),
            nonce: [9; 16],
            socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
        };
        let launch = fixture_start(unsafe {
            GatedOwnerLaunch::spawn_descriptor_workspace_with_payload(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "owner-loss",
                Duration::from_secs(20),
                journal,
                group,
                DescriptorWorkspaceSpec {
                    source: &source_fd,
                    source_path: &source,
                    parent: &parent_fd,
                    parent_path: parent.path(),
                    target: &target,
                },
                spec,
            )
        });
        let mut launch = LaunchCleanup {
            launch: Some(launch),
            group: cleanup_group,
            mount: None,
            complete: false,
        };
        unsafe {
            launch.handoff_once(
                Path::new("/backwrap-transaction-guardian"),
                parent.path(),
                Duration::from_secs(8),
            )
        }
        .unwrap();
        unsafe { launch.release_preparation() }.unwrap();
        assert_eq!(
            launch.workspace_preparation().unwrap(),
            WorkspacePreparation::Mounted
        );
        unsafe { launch.authorize_payload(Duration::from_secs(12)) }.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !parent.path().join("overlay/upper/file").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "payload did not write marker"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let journal_before_fencing = launch.journal().head().unwrap().unwrap();
        assert_eq!(journal_before_fencing.state, State::Active);
        launch.guardian_mut().unwrap().child_mut().kill().unwrap();
        // The held payload has written its marker but has not exited; fence it
        // before any finalization and inspect the interrupted active layers.
        let cleanup_group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let raw_launch = launch.launch.take().unwrap();
        let (recovery, evidence) = match unsafe {
            raw_launch
                .observe_and_fence_guardian_loss(Duration::from_secs(5), Duration::from_secs(8))
        } {
            ManagedPayloadObservation::GuardianExited { recovery, evidence } => {
                (recovery, evidence)
            }
            _ => panic!("guardian death was not observed"),
        };
        launch.complete = true;
        let mut recovery = RecoveryCleanup {
            recovery: *recovery,
            group: cleanup_group,
            complete: false,
        };
        assert!(evidence.guardian.is_ok());
        assert!(evidence.owner.is_ok());
        assert_eq!(
            recovery.recovery.fenced_journal_head().unwrap().unwrap(),
            journal_before_fencing
        );
        recovery
            .group
            .terminate_and_wait(Duration::from_secs(3))
            .unwrap();
        assert!(!recovery.group.populated().unwrap());
        recovery.complete = true;
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let other_dir = tempfile::Builder::new()
            .prefix("owner-loss-other-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let other_group = unsafe { Cgroup::open(other_dir.path()) }.unwrap();
        assert_ne!(
            recovery.group.observe_identity().unwrap(),
            other_group.observe_identity().unwrap()
        );
        let error = unsafe {
            recovery
                .recovery
                .inspect_interrupted_with_other_cgroup(parent.path(), other_group)
        }
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "cgroup identity does not match journal and retained cgroup"
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        let wrong_parent = tempfile::tempdir().unwrap();
        assert!(unsafe { recovery.recovery.inspect_interrupted(wrong_parent.path()) }.is_err());
        let view = unsafe { recovery.recovery.inspect_interrupted(parent.path()) }.unwrap();
        assert_eq!(
            view.read_baseline(Path::new("file"), 64).unwrap(),
            b"baseline"
        );
        assert_eq!(
            view.read_upper(Path::new("file"), 64).unwrap(),
            b"RESTRICTED_PAYLOAD_PASSED"
        );
        drop(view);
        let baseline = parent.path().join("baseline");
        let preserved = parent.path().join("baseline-preserved");
        std::fs::rename(&baseline, &preserved).unwrap();
        std::fs::create_dir(&baseline).unwrap();
        assert!(unsafe { recovery.recovery.inspect_interrupted(parent.path()) }.is_err());
        std::fs::remove_dir(&baseline).unwrap();
        std::fs::rename(&preserved, &baseline).unwrap();
        let view = unsafe { recovery.recovery.inspect_interrupted(parent.path()) }.unwrap();
        assert_eq!(
            view.read_baseline(Path::new("file"), 64).unwrap(),
            b"baseline"
        );
        drop(view);
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated guest executables"]
    fn descriptor_workspace_rejects_mismatched_parent_before_spawn() {
        let group_dir = tempfile::Builder::new()
            .prefix("descriptor-reject-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let parent = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        let source = std::fs::File::open(parent.path()).unwrap();
        let parent_fd = std::fs::File::open(parent.path()).unwrap();
        let payload = crate::offline_launch::OfflineLaunchSpec {
            supervisor: "/backwrap-offline-supervisor".into(),
            cgroup_path: group_dir.path().to_owned(),
            helper: "/backwrap-exec-helper".into(),
            executable: "/work/restricted-payload".into(),
            arguments: vec![],
            timeout: Duration::from_secs(3),
            nonce: [9; 16],
            socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
        };
        let result = unsafe {
            GatedOwnerLaunch::spawn_descriptor_workspace_with_payload(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "descriptor-reject",
                Duration::from_secs(3),
                journal,
                group,
                DescriptorWorkspaceSpec {
                    source: &source,
                    source_path: parent.path(),
                    parent: &parent_fd,
                    parent_path: other.path(),
                    target: other.path(),
                },
                payload,
            )
        };
        assert!(matches!(result, Err(error) if matches!(*error, StartError::BeforeSpawn { .. })));
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated guest executables"]
    fn descriptor_workspace_rejects_source_changes_after_spawn() {
        for overmount in [false, true] {
            let group_dir = tempfile::Builder::new()
                .prefix("descriptor-source-group-")
                .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
                .unwrap();
            let parent =
                tempfile::tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
                    .unwrap();
            let source = parent.path().join("source");
            let replacement = parent.path().join("replacement");
            std::fs::create_dir(&source).unwrap();
            std::fs::create_dir(&replacement).unwrap();
            std::fs::write(source.join("file"), b"original").unwrap();
            let target = parent.path().join("target");
            std::fs::create_dir(&target).unwrap();
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "source-change".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            let cleanup_group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            unsafe { journal.publish_cgroup_identity("source-change", &group) }.unwrap();
            let source_fd = std::fs::File::open(&source).unwrap();
            let parent_fd = std::fs::File::open(parent.path()).unwrap();
            let payload = crate::offline_launch::OfflineLaunchSpec {
                supervisor: "/backwrap-offline-supervisor".into(),
                cgroup_path: group_dir.path().to_owned(),
                helper: "/backwrap-exec-helper".into(),
                executable: "/work/restricted-payload".into(),
                arguments: vec![],
                timeout: Duration::from_secs(8),
                nonce: [4; 16],
                socket_policy: crate::isolation_plan::SocketPolicy::SeccompOffline,
            };
            let mut launch = LaunchCleanup {
                launch: Some(fixture_start(unsafe {
                    GatedOwnerLaunch::spawn_descriptor_workspace_with_payload(
                        Path::new("/backwrap-transaction-owner"),
                        root.path(),
                        group_dir.path(),
                        "source-change",
                        Duration::from_secs(8),
                        journal,
                        group,
                        DescriptorWorkspaceSpec {
                            source: &source_fd,
                            source_path: &source,
                            parent: &parent_fd,
                            parent_path: parent.path(),
                            target: &target,
                        },
                        payload,
                    )
                })),
                group: cleanup_group,
                mount: None,
                complete: false,
            };
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    parent.path(),
                    Duration::from_secs(8),
                )
            }
            .unwrap();
            if overmount {
                rustix::mount::mount(
                    &replacement,
                    &source,
                    "",
                    rustix::mount::MountFlags::BIND,
                    None::<&std::ffi::CStr>,
                )
                .unwrap();
                launch.mount = Some(source.clone());
            } else {
                std::fs::rename(&source, parent.path().join("original")).unwrap();
                std::fs::rename(&replacement, &source).unwrap();
            }
            let error = unsafe { launch.release_preparation() }.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("workspace source identity changed before release")
            );
            assert_eq!(
                launch.journal().head().unwrap().unwrap().state,
                State::Preparing
            );
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            assert!(launch.guardian_alive().unwrap());
            assert!(!parent.path().join("overlay").exists());
            assert!(!parent.path().join("baseline").exists());
            let original_file = rustix::fs::openat(
                &source_fd,
                "file",
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let mut original_file = std::fs::File::from(original_file);
            let mut contents = Vec::new();
            std::io::Read::read_to_end(&mut original_file, &mut contents).unwrap();
            assert_eq!(contents, b"original");
            launch.cleanup().unwrap();
        }
    }

    #[test]
    fn workspace_response_rejects_malformed_and_times_out() {
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        sender.send(b"M").unwrap();
        assert_eq!(
            receive_workspace_preparation(&receiver).unwrap(),
            WorkspacePreparation::Mounted
        );
        sender.send(b"F").unwrap();
        assert_eq!(
            receive_workspace_preparation(&receiver).unwrap(),
            WorkspacePreparation::Failed
        );
        for invalid in [b"".as_slice(), b"X", b"MM", b"Mextra"] {
            sender.send(invalid).unwrap();
            assert!(receive_workspace_preparation(&receiver).is_err());
        }
        assert!(receive_workspace_preparation(&receiver).is_err());
    }

    #[test]
    fn payload_response_requires_exact_terminal_frame() {
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        for (frame, expected) in [
            (b"S".as_slice(), Some(PayloadResult::Succeeded)),
            (b"F".as_slice(), Some(PayloadResult::Failed)),
            (b"U".as_slice(), None),
            (b"".as_slice(), None),
            (b"SS".as_slice(), None),
            (b"Sextra".as_slice(), None),
        ] {
            sender.send(frame).unwrap();
            assert_eq!(receive_payload_result(&receiver).ok(), expected);
        }
        assert!(receive_payload_result(&receiver).is_err());
    }

    #[test]
    #[ignore = "requires disposable cgroup, Btrfs, and owner/guardian executables"]
    fn lost_workspace_result_cannot_be_retried() {
        for successful_mount in [false, true] {
            check_lost_workspace_result(successful_mount);
        }
    }

    fn check_lost_workspace_result(successful_mount: bool) {
        let group_dir = tempfile::Builder::new()
            .prefix("workspace-result-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("workspace", &group) }.unwrap();
        let parent =
            tempfile::tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap()).unwrap();
        let source = parent.path().join("source");
        if successful_mount {
            assert!(
                std::process::Command::new("btrfs")
                    .args(["subvolume", "create"])
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
            std::fs::create_dir(parent.path().join("target")).unwrap();
        }
        let mut launch = match unsafe {
            GatedOwnerLaunch::spawn_workspace(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "workspace",
                Duration::from_secs(2),
                journal,
                group,
                WorkspaceSpec {
                    source: &source,
                    parent: parent.path(),
                    target: &parent.path().join("target"),
                },
            )
        } {
            Ok(launch) => launch,
            Err(_) => panic!("owner launch failed"),
        };
        unsafe {
            launch.handoff_once(
                Path::new("/backwrap-transaction-guardian"),
                parent.path(),
                Duration::from_secs(2),
            )
        }
        .unwrap();
        unsafe { launch.release_preparation() }.unwrap();
        let mut discarded = [0u8; 2];
        assert_eq!(launch.owner_channel.recv(&mut discarded).unwrap(), 1);
        assert_eq!(discarded[0], if successful_mount { b'M' } else { b'F' });
        launch
            .owner_channel
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(launch.workspace_preparation().is_err());
        assert!(launch.workspace_preparation().is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        assert!(launch.guardian_alive().unwrap());
        launch.guardian_mut().unwrap().child_mut().kill().unwrap();
        launch.guardian_mut().unwrap().child_mut().wait().unwrap();
        launch.owner_mut().kill().unwrap();
        launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
        if successful_mount {
            assert!(
                std::process::Command::new("btrfs")
                    .args(["subvolume", "delete"])
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup and dedicated owner/guardian executables"]
    fn lost_gate_ack_does_not_authorize_workspace_result() {
        let group_dir = tempfile::Builder::new()
            .prefix("workspace-ack-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("workspace", &group) }.unwrap();
        let parent = tempfile::tempdir().unwrap();
        let mut launch = match unsafe {
            GatedOwnerLaunch::spawn_workspace(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "workspace",
                Duration::from_secs(2),
                journal,
                group,
                WorkspaceSpec {
                    source: &parent.path().join("missing"),
                    parent: parent.path(),
                    target: &parent.path().join("target"),
                },
            )
        } {
            Ok(launch) => launch,
            Err(_) => panic!("owner launch failed"),
        };
        unsafe {
            launch.handoff_once(
                Path::new("/backwrap-transaction-guardian"),
                parent.path(),
                Duration::from_secs(2),
            )
        }
        .unwrap();
        launch.release_attempted = true;
        let mut gate = launch.gate.take().unwrap();
        gate.write_all(b"G").unwrap();
        let mut datagram = [0u8; 2];
        let count = launch.owner_channel.recv(&mut datagram).unwrap();
        assert_eq!((count, datagram[0]), (1, b'G'));
        // The next datagram is F, not the discarded gate acknowledgement.
        assert!(launch.receive_gate_acknowledgement().is_err());
        assert!(launch.receive_gate_acknowledgement().is_err());
        assert!(unsafe { launch.release_preparation() }.is_err());
        assert!(launch.workspace_preparation().is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        launch.guardian_mut().unwrap().child_mut().kill().unwrap();
        launch.guardian_mut().unwrap().child_mut().wait().unwrap();
        launch.owner_mut().kill().unwrap();
        launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    fn invalid_start_returns_journal_and_cgroup_authority() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "owner".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(Path::new("/sys/fs/cgroup")) }.unwrap();
        let error = match unsafe {
            GatedOwnerLaunch::spawn(
                Path::new("relative"),
                root.path(),
                Path::new("/sys/fs/cgroup"),
                "owner",
                Duration::from_secs(1),
                journal,
                group,
            )
        } {
            Err(error) => error,
            Ok(_) => panic!("relative executable accepted"),
        };
        match *error {
            StartError::BeforeSpawn {
                journal, cgroup, ..
            } => {
                assert_eq!(journal.head().unwrap().unwrap().state, State::Preparing);
                assert!(cgroup.matches_path(Path::new("/sys/fs/cgroup")).unwrap());
                assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            }
            StartError::Identity { .. } => panic!("unexpected child"),
        }
    }

    #[test]
    #[ignore = "requires disposable cgroup and dedicated owner/guardian executables"]
    fn failed_guardian_handoff_never_releases_owner_gate() {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let group_dir = tempfile::Builder::new()
            .prefix("backwrap-gated-owner-")
            .tempdir_in(parent)
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "owner".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("owner", &group) }.unwrap();
        let mut launch = match unsafe {
            GatedOwnerLaunch::spawn(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "owner",
                Duration::from_secs(2),
                journal,
                group,
            )
        } {
            Ok(launch) => launch,
            Err(_) => panic!("owner launch failed"),
        };
        assert!(unsafe { launch.release_preparation() }.is_err());
        assert!(
            unsafe {
                launch.handoff_once(
                    Path::new("/missing-guardian"),
                    root.path(),
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert!(launch.gate_is_pending());
        assert!(unsafe { launch.release_preparation() }.is_err());
        assert!(
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    root.path(),
                    Duration::from_secs(1),
                )
            }
            .is_err()
        );
        assert!(launch.gate_is_pending());
        assert_eq!(
            launch.journal().head().unwrap().unwrap().state,
            State::Preparing
        );
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        launch.revoke_preparation();
        launch.owner_mut().kill().unwrap();
        launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
    }

    #[test]
    #[ignore = "requires disposable cgroup and dedicated owner/guardian executables"]
    fn guardian_and_owner_handoff_gate_and_death() {
        for scenario in ["release", "guardian-death", "owner-death"] {
            let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
            let group_dir = tempfile::Builder::new()
                .prefix("backwrap-gated-owner-success-")
                .tempdir_in(parent)
                .unwrap();
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "owner".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            unsafe { journal.publish_cgroup_identity("owner", &group) }.unwrap();
            let mut launch = match unsafe {
                GatedOwnerLaunch::spawn(
                    Path::new("/backwrap-transaction-owner"),
                    root.path(),
                    group_dir.path(),
                    "owner",
                    Duration::from_secs(3),
                    journal,
                    group,
                )
            } {
                Ok(launch) => launch,
                Err(_) => panic!("owner launch failed"),
            };
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    root.path(),
                    Duration::from_secs(3),
                )
            }
            .unwrap();
            assert!(launch.handed_off());
            assert!(launch.gate_is_pending());
            assert!(launch.guardian_alive().unwrap());
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            if scenario == "guardian-death" {
                launch.guardian_mut().unwrap().child_mut().kill().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while launch.guardian_alive().unwrap() {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(unsafe { launch.release_preparation() }.is_err());
                assert!(launch.gate_is_pending());
            } else if scenario == "owner-death" {
                launch.owner_mut().kill().unwrap();
                launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
                assert!(unsafe { launch.release_preparation() }.is_err());
                assert!(!launch.gate_is_pending());
                assert!(unsafe { launch.release_preparation() }.is_err());
            } else {
                unsafe { launch.release_preparation() }.unwrap();
                assert!(!launch.gate_is_pending());
                assert!(unsafe { launch.release_preparation() }.is_err());
            }
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            if scenario != "guardian-death" {
                launch.guardian_mut().unwrap().child_mut().kill().unwrap();
            }
            launch.guardian_mut().unwrap().child_mut().wait().unwrap();
            if scenario != "owner-death" {
                launch.owner_mut().kill().unwrap();
                launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated owner/guardian executables"]
    fn gated_owner_prepares_and_retains_workspace() {
        for scenario in [
            "mounted",
            "missing-source",
            "occupied-target",
            "owner-death",
        ] {
            let group_dir = tempfile::Builder::new()
                .prefix("workspace-owner-group-")
                .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
                .unwrap();
            let storage = tempfile::Builder::new()
                .prefix("workspace-owner-storage-")
                .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
                .unwrap();
            let source = storage.path().join("source");
            if scenario != "missing-source" {
                assert!(
                    Command::new("/usr/bin/btrfs")
                        .args(["subvolume", "create"])
                        .arg(&source)
                        .status()
                        .unwrap()
                        .success()
                );
                std::fs::write(source.join("file"), b"baseline").unwrap();
            }
            let target = storage.path().join("merged");
            std::fs::create_dir(&target).unwrap();
            if scenario == "occupied-target" {
                std::fs::write(target.join("occupied"), b"preserve").unwrap();
            }
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("entries")).unwrap();
            std::fs::create_dir(root.path().join("staging")).unwrap();
            std::fs::write(root.path().join("lock"), b"").unwrap();
            let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
            unsafe {
                journal.initialize(&Record {
                    version: 1,
                    transaction_id: "workspace".into(),
                    backend: Backend::BtrfsOverlay,
                    state: State::Preparing,
                })
            }
            .unwrap();
            let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
            unsafe { journal.publish_cgroup_identity("workspace", &group) }.unwrap();
            let mut launch = match unsafe {
                GatedOwnerLaunch::spawn_workspace(
                    Path::new("/backwrap-transaction-owner"),
                    root.path(),
                    group_dir.path(),
                    "workspace",
                    Duration::from_secs(8),
                    journal,
                    group,
                    WorkspaceSpec {
                        source: &source,
                        parent: storage.path(),
                        target: &target,
                    },
                )
            } {
                Ok(launch) => launch,
                Err(_) => panic!("owner launch failed"),
            };
            assert!(launch.workspace_preparation().is_err());
            assert!(!storage.path().join("baseline").exists());
            assert!(
                unsafe {
                    launch.handoff_once(
                        Path::new("/backwrap-transaction-guardian"),
                        root.path(),
                        Duration::from_secs(8),
                    )
                }
                .is_err()
            );
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    storage.path(),
                    Duration::from_secs(8),
                )
            }
            .unwrap();
            assert!(!storage.path().join("baseline").exists());
            unsafe { launch.release_preparation() }.unwrap();
            assert_eq!(
                launch.workspace_preparation().unwrap(),
                if matches!(scenario, "mounted" | "owner-death") {
                    WorkspacePreparation::Mounted
                } else {
                    WorkspacePreparation::Failed
                }
            );
            assert!(launch.workspace_preparation().is_err());
            assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
            assert!(launch.guardian_alive().unwrap());
            if matches!(scenario, "mounted" | "owner-death") {
                assert_eq!(
                    std::fs::read(storage.path().join("baseline/file")).unwrap(),
                    b"baseline"
                );
                assert!(storage.path().join("overlay/upper").is_dir());
            }
            if scenario == "owner-death" {
                launch.owner_mut().kill().unwrap();
                launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
                assert_eq!(
                    launch.journal().head().unwrap().unwrap().state,
                    State::Preparing
                );
                assert!(launch.guardian_alive().unwrap());
                assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
                assert!(storage.path().join("overlay/upper").is_dir());
            }
            launch.guardian_mut().unwrap().child_mut().kill().unwrap();
            launch.guardian_mut().unwrap().child_mut().wait().unwrap();
            if scenario != "owner-death" {
                launch.owner_mut().kill().unwrap();
                launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "requires disposable Btrfs, cgroup and dedicated owner/guardian executables"]
    fn replaced_workspace_parent_is_rejected_before_handoff() {
        let group_dir = tempfile::Builder::new()
            .prefix("workspace-replaced-group-")
            .tempdir_in(std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap())
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("entries")).unwrap();
        std::fs::create_dir(root.path().join("staging")).unwrap();
        std::fs::write(root.path().join("lock"), b"").unwrap();
        let journal = unsafe { ProtectedJournal::open(root.path()) }.unwrap();
        unsafe {
            journal.initialize(&Record {
                version: 1,
                transaction_id: "workspace".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            })
        }
        .unwrap();
        let group = unsafe { Cgroup::open(group_dir.path()) }.unwrap();
        unsafe { journal.publish_cgroup_identity("workspace", &group) }.unwrap();
        let container = tempfile::Builder::new()
            .prefix("workspace-replaced-storage-")
            .tempdir_in(std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT").unwrap())
            .unwrap();
        let parent = container.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        let source = parent.join("source");
        let target = parent.join("target");
        let mut launch = match unsafe {
            GatedOwnerLaunch::spawn_workspace(
                Path::new("/backwrap-transaction-owner"),
                root.path(),
                group_dir.path(),
                "workspace",
                Duration::from_secs(8),
                journal,
                group,
                WorkspaceSpec {
                    source: &source,
                    parent: &parent,
                    target: &target,
                },
            )
        } {
            Ok(launch) => launch,
            Err(_) => panic!("owner launch failed"),
        };
        std::fs::rename(&parent, container.path().join("original")).unwrap();
        std::fs::create_dir(&parent).unwrap();
        assert!(
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    &parent,
                    Duration::from_secs(8),
                )
            }
            .is_err()
        );
        std::fs::remove_dir(&parent).unwrap();
        std::fs::rename(container.path().join("original"), &parent).unwrap();
        assert!(
            unsafe {
                launch.handoff_once(
                    Path::new("/backwrap-transaction-guardian"),
                    &parent,
                    Duration::from_secs(8),
                )
            }
            .is_err()
        );
        assert!(launch.gate_is_pending());
        assert!(unsafe { launch.release_preparation() }.is_err());
        assert!(unsafe { ProtectedJournal::open(root.path()) }.is_err());
        launch.revoke_preparation();
        launch.owner_mut().kill().unwrap();
        launch.owner_mut().wait(Duration::from_secs(3)).unwrap();
    }
}
