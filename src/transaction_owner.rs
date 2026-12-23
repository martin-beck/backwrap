// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gated transaction-owner startup. This is not a sandbox or recovery service.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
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
    handoff_attempted: bool,
}

impl GatedOwnerLaunch {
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
        let started = (|| -> io::Result<(Child, std::fs::File, UnixDatagram)> {
            if !executable.is_absolute()
                || !journal_root.is_absolute()
                || !cgroup_path.is_absolute()
                || transaction_id.is_empty()
                || timeout.as_millis() == 0
                || timeout.as_millis() > u64::MAX as u128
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
            let (reader, writer) = crate::supervisor::create_gate()?;
            let (parent, child_channel) = UnixDatagram::pair()?;
            parent.set_read_timeout(Some(timeout))?;
            parent.set_write_timeout(Some(timeout))?;
            let gate_fd = reader.as_raw_fd();
            let channel_fd = child_channel.as_raw_fd();
            if [gate_fd, writer.as_raw_fd(), parent.as_raw_fd(), channel_fd]
                .iter()
                .any(|fd| *fd < 3)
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
            // SAFETY: this dedicated command inherits only its two private descriptors.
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
                    Ok(())
                });
            }
            let child = command.spawn()?;
            drop((reader, child_channel));
            Ok((child, writer, parent))
        })();
        let (child, writer, parent) = match started {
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
            handoff_attempted: false,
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
        if self.release_attempted || self.handoff_attempted {
            return Err(io::Error::other("owner gate already resolved"));
        }
        self.handoff_attempted = true;
        if !self.authority.cgroup().matches_path(&self.cgroup_path)? {
            return Err(io::Error::other(
                "owner cgroup path no longer matches retained cgroup",
            ));
        }
        unsafe {
            self.authority.handoff_once(
                guardian,
                &self.journal_root,
                storage_parent,
                &self.transaction_id,
                &self.owner_channel,
                timeout,
            )
        }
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
        let guardian = self
            .authority
            .guardian_mut()
            .ok_or_else(|| io::Error::other("guardian unavailable"))?;
        // SAFETY: the owner retains exclusive wait ownership and the guardian is unreaped.
        let identity =
            unsafe { crate::pidfd_lifecycle::ChildIdentity::open(guardian.child_mut()) }?;
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: the pidfd refers to the retained direct child and WNOWAIT preserves wait ownership.
        if unsafe {
            libc::waitid(
                libc::P_PIDFD,
                identity.as_fd().as_raw_fd() as libc::id_t,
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
    /// authority immediately before release, and retain recovery across races.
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
        if !self.guardian_alive()? {
            return Err(io::Error::other("guardian exited before owner release"));
        }
        self.release_attempted = true;
        let mut gate = self.gate.take().expect("unattempted gate is retained");
        gate.write_all(b"G")?;
        let mut acknowledgement = [0u8; 2];
        let received = self.owner_channel.recv(&mut acknowledgement)?;
        if received != 1 || acknowledgement[0..1] != *b"G" {
            return Err(io::Error::other(
                "invalid owner gate acknowledgement; retain authority",
            ));
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction_record::{Backend, Record, State};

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
}
