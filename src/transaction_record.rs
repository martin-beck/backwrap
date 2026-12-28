// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Durable transaction inventory. Records do not authorize cleanup or imply quiescence.

use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
use std::path::Path;

use serde::{Deserialize, Serialize};

const MAX_RECORD_SIZE: u64 = 16_384;
const MAX_JOURNAL_ENTRIES: usize = 10_000;

/// A bounded observation of an image-publication intent, not authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultPublicationIntent {
    pub version: u32,
    pub publication_id: String,
    pub position: JournalPosition,
    pub staged_name: String,
    pub result_name: String,
    pub destination_device: u64,
    pub destination_inode: u64,
    pub image_device: u64,
    pub image_inode: u64,
}

/// A point-in-time record of a result-publication completion. Its contents
/// do not authenticate an image or authorize transaction cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultPublicationReceipt {
    pub version: u32,
    pub intent: ResultPublicationIntent,
}

impl ResultPublicationReceipt {
    fn validate(&self) -> io::Result<()> {
        if self.version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid result receipt",
            ));
        }
        self.intent.validate()
    }
}

impl ResultPublicationIntent {
    fn validate(&self) -> io::Result<()> {
        self.position.record.validate()?;
        let valid_component = |name: &str| {
            !name.is_empty()
                && name.len() <= 255
                && name != "."
                && name != ".."
                && !name.as_bytes().contains(&b'/')
                && !name.as_bytes().contains(&0)
        };
        if self.version != 1
            || self.publication_id.len() != 32
            || !self
                .publication_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.destination_inode == 0
            || self.image_inode == 0
            || self.destination_device != self.image_device
            || !valid_component(&self.staged_name)
            || !valid_component(&self.result_name)
            || self.staged_name == self.result_name
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid result publication intent",
            ));
        }
        Ok(())
    }
}

/// Exclusive advisory lock on a caller-protected journal lock file.
/// This coordinates cooperating writers only; it is not an ownership proof.
#[cfg(target_os = "linux")]
pub struct JournalLock {
    _file: std::fs::File,
}

/// A cooperating-writer lock paired with a protected journal directory.
/// Head observation uses a pinned entries descriptor; other operations remain
/// path-based. Root, entries and staging must be readable for retained
/// synchronization descriptors. This does not authenticate filesystem
/// ownership, relax path protection requirements, or establish recovery or
/// operation authority.
/// Opening and observing require statx mount identity support and fail closed
/// when the kernel or filesystem cannot supply it.
#[cfg(target_os = "linux")]
pub struct ProtectedJournal {
    lock: JournalLock,
    root: std::path::PathBuf,
    directory: std::path::PathBuf,
    staging: std::path::PathBuf,
    root_fd: std::os::fd::OwnedFd,
    entries_fd: std::os::fd::OwnedFd,
    staging_fd: std::os::fd::OwnedFd,
}

/// Retained journal descriptors for a trusted custodian. These shared handles
/// do not exclude other writers, authenticate paths, or authorize recovery.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RetainedJournalDescriptors {
    root: std::os::fd::OwnedFd,
    entries: std::os::fd::OwnedFd,
    staging: std::os::fd::OwnedFd,
    lock: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl RetainedJournalDescriptors {
    /// Validate association of a caller-authenticated bundle received from an independent custodian.
    /// On any failure every received descriptor is returned to the caller.
    ///
    /// # Safety
    /// Authenticate the sender and lock ownership, protect the root and every
    /// alias, and independently exclude all writers before any mutation. Directory identity checks
    /// do not prove an OFD lock, sender identity, or recovery authority.
    pub unsafe fn from_received(
        root: std::os::fd::OwnedFd,
        entries: std::os::fd::OwnedFd,
        staging: std::os::fd::OwnedFd,
        lock: std::os::fd::OwnedFd,
    ) -> Result<Self, Box<RetainedJournalAdoptionError>> {
        let bundle = Self {
            root,
            entries,
            staging,
            lock,
        };
        if let Err(error) = bundle.verify_association() {
            return Err(Box::new(RetainedJournalAdoptionError { error, bundle }));
        }
        Ok(bundle)
    }

    fn verify_association(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let flags = rustix::fs::OFlags::PATH
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC;
        let entries = rustix::fs::openat(&self.root, "entries", flags, rustix::fs::Mode::empty())?;
        let staging = rustix::fs::openat(&self.root, "staging", flags, rustix::fs::Mode::empty())?;
        let lock = std::fs::File::from(rustix::fs::openat(
            &self.root,
            "lock",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        let actual = std::fs::File::from(self.lock.try_clone()?);
        let (expected, observed) = (actual.metadata()?, lock.metadata()?);
        if !crate::overlay_mount::same_live_directory(&self.entries, &entries)?
            || !crate::overlay_mount::same_live_directory(&self.staging, &staging)?
            || !expected.is_file()
            || !observed.is_file()
            || (expected.dev(), expected.ino()) != (observed.dev(), observed.ino())
        {
            return Err(io::Error::other(
                "retained journal descriptors do not match",
            ));
        }
        Ok(())
    }
    /// Borrow the root, entries, staging and shared-lock descriptors for a
    /// trusted transfer. These handles must remain protected and paired.
    pub fn as_fds(&self) -> [std::os::fd::BorrowedFd<'_>; 4] {
        [
            self.root.as_fd(),
            self.entries.as_fd(),
            self.staging.as_fd(),
            self.lock.as_fd(),
        ]
    }

    /// Retain ownership of every descriptor when an adoption fails.
    pub fn into_fds(self) -> [std::os::fd::OwnedFd; 4] {
        [self.root, self.entries, self.staging, self.lock]
    }

    /// Observe the retained journal without resolving an intent. This may block
    /// on filesystem I/O and must not run in a supervision loop. It does not
    /// authenticate the bundle, exclude writers, or authorize recovery. The
    /// caller must protect every alias and ensure quiescence throughout; the
    /// result is not an atomic snapshot in the presence of concurrent writes.
    pub fn inspect_pending_transition(&self) -> io::Result<Option<InterruptedTransition>> {
        let Some(intent) = read_pending_transition_at(&self.root)? else {
            return Ok(None);
        };
        let (sequence, record) = discover_journal_at(&self.entries)?
            .ok_or_else(|| io::Error::other("journal is empty"))?;
        let head = JournalPosition { sequence, record };
        if head == intent.previous {
            Ok(Some(InterruptedTransition::Previous))
        } else if head == intent.target {
            Ok(Some(InterruptedTransition::Target))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal position conflicts with intent",
            ))
        }
    }
}

/// A rejected bundle retains every installed descriptor for independent recovery.
#[cfg(target_os = "linux")]
#[derive(Debug)]
#[must_use]
pub struct RetainedJournalAdoptionError {
    pub error: io::Error,
    pub bundle: RetainedJournalDescriptors,
}

/// A durable description of a journal publication, not evidence that the
/// operation represented by either record occurred.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionIntent {
    pub version: u32,
    pub previous: JournalPosition,
    pub target: JournalPosition,
    pub recovery: bool,
}

/// Durable evidence that one identified helper may have been released.
/// The values do not authenticate the helper or establish recovery authority.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReleaseIntent {
    pub version: u32,
    pub position: JournalPosition,
    pub attempt_nonce: [u8; 16],
    pub boot_id: String,
    pub helper_pid: u32,
    pub helper_gate_fd: i32,
    pub gate_device: u64,
    pub gate_inode: u64,
}

#[cfg(target_os = "linux")]
impl ExecutionReleaseIntent {
    fn validate(&self) -> io::Result<()> {
        self.position.record.validate()?;
        if self.version != 1
            || self.position.record.state != State::Active
            || self.attempt_nonce == [0; 16]
            || self.helper_pid == 0
            || self.helper_gate_fd < 3
            || self.gate_inode == 0
            || self.boot_id.len() != 36
            || !self.boot_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid execution release intent",
            ));
        }
        Ok(())
    }
}

/// A single-use authorization callback. This is not a writer lock or a
/// substitute for independently protected manager authority.
#[cfg(target_os = "linux")]
pub struct OneShotTransitionAuthorizer<F> {
    callback: Option<F>,
}

#[cfg(target_os = "linux")]
impl<F: FnMut(&TransitionIntent) -> io::Result<()>> OneShotTransitionAuthorizer<F> {
    pub fn new(callback: F) -> Self {
        Self {
            callback: Some(callback),
        }
    }
}

/// The exact visible position while an intent remains unresolved.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptedTransition {
    Previous,
    Target,
}

/// A failed lock adoption and the still-owned descriptor.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct JournalAdoptionError {
    pub error: io::Error,
    pub lock: std::os::fd::OwnedFd,
}

/// Bounded association between a journal and a named Btrfs subvolume. This
/// record is not proof of ownership and does not authorize destructive work.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtrfsIdentityRecord {
    pub version: u32,
    pub transaction_id: String,
    pub name: String,
    pub filesystem_id: [u8; 16],
    pub tree_id: u64,
    pub uuid: [u8; 16],
}

/// A journal association with one observed live cgroup, not cleanup authority.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupIdentityRecord {
    pub version: u32,
    pub transaction_id: String,
    pub observation: crate::process_lifecycle::CgroupObservation,
}

#[cfg(target_os = "linux")]
impl CgroupIdentityRecord {
    fn validate(&self) -> io::Result<()> {
        Record {
            version: 1,
            transaction_id: self.transaction_id.clone(),
            backend: Backend::Btrfs,
            state: State::Preparing,
        }
        .validate()?;
        let boot = self.observation.boot_id.as_bytes();
        if self.version != 1
            || self.observation.inode == 0
            || boot.len() != 36
            || !boot.iter().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
                }
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid cgroup identity record",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl BtrfsIdentityRecord {
    pub(crate) fn validate(&self) -> io::Result<()> {
        let valid_name = !self.name.is_empty()
            && self.name.len() <= 255
            && self.name != "."
            && self.name != ".."
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        let inventory = Record {
            version: 1,
            transaction_id: self.transaction_id.clone(),
            backend: Backend::Btrfs,
            state: State::Preparing,
        };
        inventory.validate()?;
        if self.version != 1
            || !valid_name
            || self.filesystem_id == [0; 16]
            || self.uuid == [0; 16]
            || self.tree_id == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Btrfs identity record",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl ProtectedJournal {
    /// Complete a previously persisted result intent after independent image
    /// verification. The supplied descriptors must remain protected and the
    /// writer fenced for the whole operation. Every error, including
    /// `BeforePublication`, leaves the overall result publication unresolved:
    /// preserve all evidence and reconcile before publication or cleanup.
    ///
    /// # Safety
    /// Authenticate and protect the journal, destination, image and every
    /// alias; exclude all competing writers and independently verify the full
    /// image contents and quiescence. Device/inode values are not credentials.
    pub unsafe fn complete_result_publication(
        &self,
        expected: &ResultPublicationIntent,
        destination: &std::fs::File,
        image: &std::fs::File,
    ) -> Result<(), PublishError> {
        // SAFETY: the caller accepts and enforces the completion obligations.
        unsafe {
            self.complete_result_publication_with(expected, destination, image, &mut |_| Ok(()))
        }
    }

    pub(crate) unsafe fn complete_result_publication_with(
        &self,
        expected: &ResultPublicationIntent,
        destination: &std::fs::File,
        image: &std::fs::File,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        use std::os::unix::fs::MetadataExt;
        expected.validate()?;
        if self.execution_release_intent()?.is_some()
            || self.head_position()?.as_ref() != Some(&expected.position)
            || self.pending_transition()?.is_some()
        {
            return Err(io::Error::other("journal changed during result completion").into());
        }
        let intent = self.result_publication_intent()?;
        if intent.as_ref().is_some_and(|intent| intent != expected) {
            return Err(io::Error::other("result intent differs from expected").into());
        }
        let destination_meta = destination.metadata()?;
        let image_meta = image.metadata()?;
        if !destination_meta.is_dir()
            || !image_meta.is_file()
            || image_meta.nlink() != 1
            || (destination_meta.dev(), destination_meta.ino())
                != (expected.destination_device, expected.destination_inode)
            || (image_meta.dev(), image_meta.ino()) != (expected.image_device, expected.image_inode)
        {
            return Err(io::Error::other("result descriptors do not match intent").into());
        }
        let result = std::fs::File::from(
            rustix::fs::openat(
                destination,
                expected.result_name.as_str(),
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(io::Error::from)?,
        );
        let actual = result.metadata()?;
        if !actual.is_file()
            || actual.nlink() != 1
            || (actual.dev(), actual.ino()) != (image_meta.dev(), image_meta.ino())
        {
            return Err(io::Error::other("published result identity changed").into());
        }
        match rustix::fs::statat(
            destination,
            expected.staged_name.as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(_) => return Err(io::Error::other("staged result remains").into()),
            Err(error) => return Err(io::Error::from(error).into()),
        }
        inject(Stage::FileSync)?;
        image.sync_all()?;
        inject(Stage::DirectorySync)?;
        destination.sync_all()?;
        self.sync_expected_position_with(&expected.position, inject)?;
        let receipt = ResultPublicationReceipt {
            version: 1,
            intent: expected.clone(),
        };
        let existing = self
            .result_publication_receipts()?
            .into_iter()
            .find(|item| item.intent.publication_id == expected.publication_id);
        match existing {
            Some(existing) if existing != receipt => {
                return Err(io::Error::other("conflicting result receipt").into());
            }
            Some(_) => {}
            None if intent.is_some() => publish_staged(
                &self.root.join(format!(
                    "result-publication-{}-{}.json",
                    expected.position.sequence, expected.publication_id
                )),
                &self.staging,
                &receipt,
                inject,
            )?,
            None => return Err(io::Error::other("no result intent or receipt").into()),
        }
        self.verify_observed_directories()
            .map_err(PublishError::PublishedButNotDurable)?;
        inject(Stage::DirectorySync)
            .and_then(|()| rustix::fs::fsync(&self.root_fd).map_err(io::Error::from))
            .map_err(PublishError::PublishedButNotDurable)?;
        if intent.is_some() {
            inject(Stage::Publish).map_err(PublishError::PublishedButNotDurable)?;
            rustix::fs::unlinkat(
                &self.root_fd,
                "result-publication-intent.json",
                rustix::fs::AtFlags::empty(),
            )
            .map_err(io::Error::from)
            .map_err(PublishError::PublishedButNotDurable)?;
            inject(Stage::DirectorySync)
                .and_then(|()| rustix::fs::fsync(&self.root_fd).map_err(io::Error::from))
                .map_err(PublishError::PublishedButNotDurable)?;
        }
        if self
            .result_publication_intent()
            .map_err(PublishError::PublishedButNotDurable)?
            .is_some()
            || !self
                .result_publication_receipts()
                .map_err(PublishError::PublishedButNotDurable)?
                .contains(&receipt)
            || self
                .head_position()
                .map_err(PublishError::PublishedButNotDurable)?
                .as_ref()
                != Some(&expected.position)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "result completion changed",
            )));
        }
        Ok(())
    }

    /// Observe a bounded inventory of indexed result receipts against journal
    /// history. This is not an atomic snapshot or authorization for recovery,
    /// publication, or cleanup. Callers must protect aliases and fence writers.
    pub fn result_publication_receipts(&self) -> io::Result<Vec<ResultPublicationReceipt>> {
        use std::collections::{BTreeMap, BTreeSet};
        use std::os::unix::fs::MetadataExt;
        const PREFIX: &str = "result-publication-";
        const MAX_RECEIPTS: usize = 1_024;
        const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
        const MAX_ROOT_ENTRIES: usize = 2_048;
        self.verify_observed_directories()?;
        let mut receipts = Vec::new();
        let mut positions = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut total_bytes = 0usize;
        for (index, entry) in rustix::fs::Dir::read_from(&self.root_fd)?.enumerate() {
            if index >= MAX_ROOT_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "journal root entry limit exceeded",
                ));
            }
            let entry = entry?;
            let raw_name = entry.file_name().to_bytes();
            if !raw_name.starts_with(PREFIX.as_bytes())
                || raw_name == b"result-publication-intent.json"
            {
                continue;
            }
            let name = std::str::from_utf8(raw_name).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid result receipt name")
            })?;
            if receipts.len() == MAX_RECEIPTS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "result receipt limit exceeded",
                ));
            }
            let file = std::fs::File::from(rustix::fs::openat(
                &self.root_fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?);
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "result receipt is not a single-link regular file",
                ));
            }
            let mut bytes = Vec::new();
            file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
            total_bytes = total_bytes.checked_add(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "result receipt size overflow")
            })?;
            if bytes.len() as u64 > MAX_RECORD_SIZE || total_bytes > MAX_TOTAL_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "result receipt size limit exceeded",
                ));
            }
            let receipt: ResultPublicationReceipt =
                serde_json::from_slice(&bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid result receipt")
                })?;
            receipt.validate()?;
            let intent = &receipt.intent;
            if name
                != format!(
                    "result-publication-{}-{}.json",
                    intent.position.sequence, intent.publication_id
                )
                || !ids.insert(intent.publication_id.clone())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "result receipt name or identifier mismatch",
                ));
            }
            match positions.entry(intent.position.sequence) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(intent.position.record.clone());
                }
                std::collections::btree_map::Entry::Occupied(entry)
                    if entry.get() != &intent.position.record =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "result receipts disagree on journal position",
                    ));
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
            receipts.push(receipt);
        }
        let mut mismatch = false;
        visit_journal_at(&self.entries_fd, |index, record| {
            if let Some(expected) = positions.remove(&index) {
                mismatch |= expected != *record;
            }
        })?;
        if mismatch || !positions.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "result receipt journal position changed",
            ));
        }
        self.verify_observed_directories()?;
        receipts.sort_unstable_by(|a, b| {
            (a.intent.position.sequence, &a.intent.publication_id)
                .cmp(&(b.intent.position.sequence, &b.intent.publication_id))
        });
        Ok(receipts)
    }

    /// Publish one immutable, head-bound execution attempt. Any failure must
    /// be treated as unresolved; the caller must not retry the release.
    ///
    /// # Safety
    /// Authenticate and protect the journal, exclude all other writers and
    /// independently bind the intent to the retained helper and gate. The
    /// journal lock alone does not establish these obligations.
    pub unsafe fn persist_execution_release_intent(
        &self,
        intent: &ExecutionReleaseIntent,
    ) -> Result<(), PublishError> {
        // SAFETY: this wrapper retains the caller obligations.
        unsafe { self.persist_execution_release_intent_with(intent, &mut |_| Ok(())) }
    }

    pub(crate) unsafe fn persist_execution_release_intent_with(
        &self,
        intent: &ExecutionReleaseIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        intent.validate()?;
        self.verify_observed_directories()?;
        if self.result_publication_intent()?.is_some()
            || self.pending_transition()?.is_some()
            || self.head_position()?.as_ref() != Some(&intent.position)
        {
            return Err(io::Error::other("journal does not permit release intent").into());
        }
        publish_staged(
            &self.root.join("execution-release-intent.json"),
            &self.staging,
            intent,
            inject,
        )?;
        self.verify_observed_directories()
            .map_err(PublishError::PublishedButNotDurable)?;
        if self
            .execution_release_intent()
            .map_err(PublishError::PublishedButNotDurable)?
            .as_ref()
            != Some(intent)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "release intent changed after publication",
            )));
        }
        Ok(())
    }

    /// Observe the immutable release intent. Presence, absence and parsed
    /// identities do not prove execution, durability or recovery authority.
    pub fn execution_release_intent(&self) -> io::Result<Option<ExecutionReleaseIntent>> {
        self.verify_observed_directories()?;
        let file = match rustix::fs::openat(
            &self.root_fd,
            "execution-release-intent.json",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(file) => std::fs::File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid release intent file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "release intent exceeds limit",
            ));
        }
        let intent: ExecutionReleaseIntent = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid release intent"))?;
        intent.validate()?;
        let mut historical = None;
        visit_journal_at(&self.entries_fd, |index, record| {
            if index == intent.position.sequence {
                historical = Some(record.clone());
            }
        })?;
        if historical.as_ref() != Some(&intent.position.record) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "release intent history changed",
            ));
        }
        self.verify_observed_directories()?;
        Ok(Some(intent))
    }

    /// Persist a result-publication intent bound to the exact current head.
    /// This does not publish an image, authorize cleanup, or establish that a
    /// recorded image exists. An uncertain result must be preserved for
    /// authenticated reconciliation rather than retried blindly.
    ///
    /// # Safety
    /// Authenticate and protect the journal and all aliases, exclude every
    /// competing writer, and independently establish the destination and
    /// image identities and their quiescence. The journal lock alone does not
    /// establish any of these obligations.
    pub unsafe fn persist_result_publication_intent(
        &self,
        intent: &ResultPublicationIntent,
    ) -> Result<(), PublishError> {
        // SAFETY: the caller accepts the same protection obligations.
        unsafe { self.persist_result_publication_intent_with(intent, &mut |_| Ok(())) }
    }

    unsafe fn persist_result_publication_intent_with(
        &self,
        intent: &ResultPublicationIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        intent.validate()?;
        self.verify_observed_directories()?;
        if self.execution_release_intent()?.is_some()
            || self.pending_transition()?.is_some()
            || self.head_position()?.as_ref() != Some(&intent.position)
        {
            return Err(io::Error::other(
                "journal position or pending transition does not permit intent",
            )
            .into());
        }
        publish_staged(
            &self.root.join("result-publication-intent.json"),
            &self.staging,
            intent,
            inject,
        )?;
        self.verify_observed_directories()
            .map_err(PublishError::PublishedButNotDurable)?;
        if self
            .head_position()
            .map_err(PublishError::PublishedButNotDurable)?
            .as_ref()
            != Some(&intent.position)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "journal changed after intent publication",
            )));
        }
        Ok(())
    }

    /// Observe a strictly parsed, head-bound intent at one point in time.
    /// Neither absence nor presence proves completion or authorizes cleanup.
    /// The caller must protect all journal aliases against concurrent change and
    /// independently establish authority. This is not an atomic snapshot.
    pub fn result_publication_intent(&self) -> io::Result<Option<ResultPublicationIntent>> {
        self.verify_observed_directories()?;
        let file = match rustix::fs::openat(
            &self.root_fd,
            "result-publication-intent.json",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(file) => std::fs::File::from(file),
            Err(rustix::io::Errno::NOENT) => {
                self.verify_observed_directories()?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "result intent is not a single-link regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "result intent exceeds size limit",
            ));
        }
        let intent: ResultPublicationIntent = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid result intent"))?;
        intent.validate()?;
        if self.pending_transition()?.is_some()
            || self.head_position()?.as_ref() != Some(&intent.position)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "result intent journal position changed",
            ));
        }
        self.verify_observed_directories()?;
        Ok(Some(intent))
    }
    /// Publish an observed cgroup association before payload release. It does
    /// not authenticate the cgroup, protect it, or authorize cleanup.
    ///
    /// # Safety
    /// The caller must protect the journal and cgroup paths and ensure this
    /// retained cgroup belongs exclusively to the transaction. Preserve any
    /// ambiguous publication and resolve it before proceeding.
    pub unsafe fn publish_cgroup_identity(
        &self,
        transaction_id: &str,
        cgroup: &crate::process_lifecycle::Cgroup,
    ) -> Result<CgroupIdentityRecord, PublishError> {
        let identity = CgroupIdentityRecord {
            version: 1,
            transaction_id: transaction_id.to_owned(),
            observation: cgroup.observe_identity()?,
        };
        self.publish_cgroup_identity_with(&identity, &mut |_| Ok(()))?;
        Ok(identity)
    }

    fn publish_cgroup_identity_with(
        &self,
        identity: &CgroupIdentityRecord,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        identity.validate()?;
        let head = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != identity.transaction_id || head.state != State::Preparing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup identity does not match preparing journal",
            )
            .into());
        }
        publish_staged(
            &self.root.join("cgroup-identity.json"),
            &self.staging,
            identity,
            inject,
        )
    }

    /// Compare a bounded association with a retained live cgroup. Matching is
    /// only an observation: inode reuse, altered procfs or unprotected paths
    /// can defeat it, and it does not authorize recovery or destruction.
    pub fn verify_cgroup_identity(
        &self,
        cgroup: &crate::process_lifecycle::Cgroup,
    ) -> io::Result<()> {
        self.verify_cgroup_observation(&cgroup.observe_identity()?)
    }

    fn verify_cgroup_observation(
        &self,
        observation: &crate::process_lifecycle::CgroupObservation,
    ) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let head = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let path = self.root.join("cgroup-identity.json");
        let inspected = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let prior = inspected.metadata()?;
        if !prior.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup identity must be a regular file",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let actual = file.metadata()?;
        if !actual.is_file() || prior.dev() != actual.dev() || prior.ino() != actual.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup identity changed during inspection",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup identity exceeds size limit",
            ));
        }
        let identity: CgroupIdentityRecord = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid cgroup identity record")
        })?;
        identity.validate()?;
        if identity.transaction_id != head.transaction_id || identity.observation != *observation {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup identity does not match journal and retained cgroup",
            ));
        }
        Ok(())
    }

    /// Resolve a possibly published association only after independently
    /// retaining the expected cgroup and matching both journal and observation.
    /// The caller must protect the journal paths, exclude noncooperating
    /// writers, independently identify the expected cgroup, and retain it
    /// across the comparison and sync. A failed sync remains unresolved and
    /// does not authorize recovery.
    pub fn sync_expected_cgroup_identity(
        &self,
        cgroup: &crate::process_lifecycle::Cgroup,
    ) -> io::Result<()> {
        self.sync_expected_cgroup_observation_with(&cgroup.observe_identity()?, &mut |_| Ok(()))
    }

    fn sync_expected_cgroup_observation_with(
        &self,
        observation: &crate::process_lifecycle::CgroupObservation,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        self.verify_cgroup_observation(observation)?;
        inject(Stage::DirectorySync)?;
        std::fs::File::open(&self.root)?.sync_all()?;
        inject(Stage::StagingSync)?;
        std::fs::File::open(&self.staging)?.sync_all()?;
        Ok(())
    }

    /// Duplicate the held lock description for a trusted recovery guardian.
    /// The guardian must not unlock it and must protect the paired paths.
    pub fn duplicate_lock_for_guardian(&self) -> io::Result<std::os::fd::OwnedFd> {
        self.lock.duplicate_for_guardian()
    }

    /// Duplicate the protected journal descriptors for a trusted custodian.
    /// Retaining these aliases does not transfer exclusive authority. The
    /// caller must protect every alias and independently exclude all writers.
    pub fn duplicate_for_custodian(&self) -> io::Result<RetainedJournalDescriptors> {
        self.verify_observed_directories()?;
        let descriptors = RetainedJournalDescriptors {
            root: self.root_fd.as_fd().try_clone_to_owned()?,
            entries: self.entries_fd.as_fd().try_clone_to_owned()?,
            staging: self.staging_fd.as_fd().try_clone_to_owned()?,
            lock: self.lock.duplicate_for_guardian()?,
        };
        self.verify_observed_directories()?;
        Ok(descriptors)
    }

    /// Require an untouched layout before attempting initial publication.
    /// This is a point-in-time check, not writer fencing or crash recovery.
    pub(crate) fn require_pristine_layout(&self) -> io::Result<()> {
        self.verify_observed_directories()?;
        if self.head_position()?.is_some() || self.pending_transition()?.is_some() {
            return Err(io::Error::other(
                "journal requires recovery before initialization",
            ));
        }
        for entry in rustix::fs::Dir::read_from(&self.staging_fd)? {
            let entry = entry?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                return Err(io::Error::other("journal staging requires recovery"));
            }
        }
        for entry in rustix::fs::Dir::read_from(&self.root_fd)? {
            let entry = entry?;
            if !matches!(
                entry.file_name().to_bytes(),
                b"." | b".." | b"entries" | b"staging" | b"lock"
            ) {
                return Err(io::Error::other(
                    "journal root contains unresolved artifacts",
                ));
            }
        }
        self.verify_observed_directories()?;
        Ok(())
    }

    /// Publish one no-clobber Btrfs identity sidecar while holding the lock.
    /// A sync failure after publication is ambiguous and must be preserved.
    ///
    /// # Safety
    /// The caller must establish the association with the actual subvolume,
    /// protect all paths, and resolve any earlier ambiguous publication.
    pub unsafe fn publish_btrfs_identity(
        &self,
        identity: &BtrfsIdentityRecord,
    ) -> Result<(), PublishError> {
        self.publish_btrfs_identity_with(identity, &mut |_| Ok(()))
    }

    pub(crate) fn publish_btrfs_identity_with(
        &self,
        identity: &BtrfsIdentityRecord,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        identity.validate()?;
        let head = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != identity.transaction_id
            || !matches!(head.backend, Backend::Btrfs | Backend::BtrfsOverlay)
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "identity does not match preparing Btrfs journal",
            )
            .into());
        }
        publish_staged(
            &self.root.join("btrfs-identity.json"),
            &self.staging,
            identity,
            inject,
        )
    }

    /// Read and validate the bounded Btrfs sidecar and its journal binding.
    pub fn btrfs_identity(&self) -> io::Result<BtrfsIdentityRecord> {
        self.read_btrfs_identity("btrfs-identity.json", false)
    }

    /// Publish a separate baseline association for a preparing overlay.
    ///
    /// # Safety
    /// The caller must bind the record to the actual protected read-only
    /// subvolume and resolve earlier ambiguous publications.
    pub unsafe fn publish_baseline_identity(
        &mut self,
        identity: &BtrfsIdentityRecord,
    ) -> Result<(), PublishError> {
        self.publish_baseline_identity_with(identity, &mut |_| Ok(()))
    }

    pub(crate) fn publish_baseline_identity_with(
        &mut self,
        identity: &BtrfsIdentityRecord,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        identity.validate()?;
        let head = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if head.transaction_id != identity.transaction_id
            || head.backend != Backend::BtrfsOverlay
            || head.state != State::Preparing
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "baseline does not match preparing overlay journal",
            )
            .into());
        }
        publish_staged(
            &self.root.join("baseline-identity.json"),
            &self.staging,
            identity,
            inject,
        )
    }

    /// Read a bounded baseline association for this overlay journal.
    pub fn baseline_identity(&self) -> io::Result<BtrfsIdentityRecord> {
        self.read_btrfs_identity("baseline-identity.json", true)
    }

    /// Re-sync a visible overlay association after an indeterminate publication.
    ///
    /// The caller must protect the journal paths, independently identify the
    /// expected record, exclude other writers, and preserve the associated
    /// storage. This does not establish ownership, verify operation completion,
    /// or authorize a transition. A mismatch or sync failure remains unresolved.
    pub fn sync_expected_btrfs_identity(&self, expected: &BtrfsIdentityRecord) -> io::Result<()> {
        self.sync_expected_identity_with(expected, false, &mut |_| Ok(()))
    }

    /// Re-sync a visible baseline association under the same obligations as
    /// [`Self::sync_expected_btrfs_identity`].
    pub fn sync_expected_baseline_identity(
        &self,
        expected: &BtrfsIdentityRecord,
    ) -> io::Result<()> {
        self.sync_expected_identity_with(expected, true, &mut |_| Ok(()))
    }

    fn sync_expected_identity_with(
        &self,
        expected: &BtrfsIdentityRecord,
        baseline: bool,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        expected.validate()?;
        let actual = if baseline {
            self.baseline_identity()?
        } else {
            self.btrfs_identity()?
        };
        if actual != *expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs identity differs from expected record",
            ));
        }
        inject(Stage::DirectorySync)?;
        std::fs::File::open(&self.root)?.sync_all()?;
        inject(Stage::StagingSync)?;
        std::fs::File::open(&self.staging)?.sync_all()?;
        Ok(())
    }

    fn read_btrfs_identity(&self, name: &str, baseline: bool) -> io::Result<BtrfsIdentityRecord> {
        let head = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let mut bytes = Vec::new();
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.root.join(name);
        let inspected = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        if !inspected.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs identity must be a regular file",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        use std::os::unix::fs::MetadataExt;
        let prior = inspected.metadata()?;
        let actual = file.metadata()?;
        if !actual.is_file() || prior.dev() != actual.dev() || prior.ino() != actual.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs identity must be a regular file",
            ));
        }
        file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs identity exceeds size limit",
            ));
        }
        let identity: BtrfsIdentityRecord = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Btrfs identity record")
        })?;
        identity.validate()?;
        if head.transaction_id != identity.transaction_id
            || (baseline && head.backend != Backend::BtrfsOverlay)
            || (!baseline && !matches!(head.backend, Backend::Btrfs | Backend::BtrfsOverlay))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Btrfs identity does not match journal",
            ));
        }
        Ok(identity)
    }
    /// Open a journal whose fixed lock and entries reside under a private root.
    ///
    /// # Safety
    /// The caller must protect the root and ancestors against replacement or
    /// mutation by noncooperating actors throughout this handle lifetime. The
    /// lock file, entries and staging directories must be pre-existing,
    /// stable and private; root, entries and staging must be distinct.
    pub unsafe fn open(root: &Path) -> io::Result<Self> {
        // SAFETY: this wrapper retains the path-protection requirements.
        unsafe { Self::open_with_lock(root, None) }
    }

    /// Adopt a lock description transferred by a trusted guardian.
    /// An error returns the descriptor without unlocking it.
    ///
    /// # Safety
    /// The caller must meet `open` requirements and authenticate that the
    /// supplied descriptor is the already exclusively locked open-file
    /// description for this journal. File identity checks do not prove a lock,
    /// authenticate its sender, or establish recovery ownership.
    pub unsafe fn adopt_lock(
        root: &Path,
        lock: std::os::fd::OwnedFd,
    ) -> Result<Self, JournalAdoptionError> {
        let duplicate = match lock.as_fd().try_clone_to_owned() {
            Ok(duplicate) => duplicate,
            Err(error) => return Err(JournalAdoptionError { error, lock }),
        };
        // SAFETY: the caller accepts the same protected and authenticated scope.
        match unsafe { Self::open_with_lock(root, Some(duplicate)) } {
            Ok(journal) => Ok(journal),
            Err(error) => Err(JournalAdoptionError { error, lock }),
        }
    }

    /// Adopt a retained journal bundle only if all pinned objects still match
    /// the protected root. A rejected bundle is returned with its lock held.
    ///
    /// # Safety
    /// Meet all `adopt_lock` requirements, authenticate the bundle and its
    /// sender, and independently fence every possible writer. Matching file
    /// identities neither proves lock ownership nor authorizes recovery.
    pub unsafe fn adopt_retained(
        root: &Path,
        bundle: RetainedJournalDescriptors,
    ) -> Result<Self, Box<RetainedJournalAdoptionError>> {
        let result = (|| -> io::Result<Self> {
            bundle.verify_association()?;
            let lock = bundle.lock.as_fd().try_clone_to_owned()?;
            let journal =
                unsafe { Self::adopt_lock(root, lock) }.map_err(|failure| failure.error)?;
            if !crate::overlay_mount::same_live_directory(&bundle.root, &journal.root_fd)?
                || !crate::overlay_mount::same_live_directory(&bundle.entries, &journal.entries_fd)?
                || !crate::overlay_mount::same_live_directory(&bundle.staging, &journal.staging_fd)?
            {
                return Err(io::Error::other("retained journal root does not match"));
            }
            bundle.verify_association()?;
            journal.verify_observed_directories()?;
            Ok(journal)
        })();
        result.map_err(|error| Box::new(RetainedJournalAdoptionError { error, bundle }))
    }

    unsafe fn open_with_lock(
        root: &Path,
        inherited: Option<std::os::fd::OwnedFd>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal root must be absolute",
            ));
        }
        let opened_root = rustix::fs::openat2(
            rustix::fs::CWD,
            root,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        )?;
        let root_fd = rustix::fs::openat(
            &opened_root,
            ".",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        if !crate::overlay_mount::same_live_directory(&opened_root, &root_fd)? {
            return Err(io::Error::other("journal root changed during open"));
        }
        let directory = root.join("entries");
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&directory)?;
        if !opened.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal entries must be a directory",
            ));
        }
        let entries_fd = rustix::fs::openat(
            &opened_root,
            "entries",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        if !crate::overlay_mount::same_live_directory(&opened, &entries_fd)? {
            return Err(io::Error::other("journal entries changed during open"));
        }
        let lock = if let Some(inherited) = inherited {
            use std::os::unix::fs::MetadataExt;
            let file = std::fs::File::from(inherited);
            let path_file = std::fs::File::from(rustix::fs::openat(
                &root_fd,
                "lock",
                rustix::fs::OFlags::PATH
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?);
            let supplied = file.metadata()?;
            let observed = path_file.metadata()?;
            if !supplied.is_file()
                || !observed.is_file()
                || (supplied.dev(), supplied.ino()) != (observed.dev(), observed.ino())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "guardian lock does not match journal lock",
                ));
            }
            JournalLock { _file: file }
        } else {
            let file = std::fs::File::from(rustix::fs::openat(
                &root_fd,
                "lock",
                rustix::fs::OFlags::RDWR
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?);
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "journal lock must be a regular file",
                ));
            }
            rustix::fs::flock(
                file.as_fd(),
                rustix::fs::FlockOperation::NonBlockingLockExclusive,
            )?;
            JournalLock { _file: file }
        };
        let staging = root.join("staging");
        let stage = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&staging)?;
        use std::os::unix::fs::MetadataExt;
        let stage_metadata = stage.metadata()?;
        let entries_metadata = opened.metadata()?;
        let root_metadata =
            std::fs::File::from(opened_root.as_fd().try_clone_to_owned()?).metadata()?;
        if stage_metadata.dev() != entries_metadata.dev() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal staging must share the entries filesystem",
            ));
        }
        if stage_metadata.ino() == entries_metadata.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal staging must not alias entries",
            ));
        }
        if (root_metadata.dev(), root_metadata.ino())
            == (entries_metadata.dev(), entries_metadata.ino())
            || (root_metadata.dev(), root_metadata.ino())
                == (stage_metadata.dev(), stage_metadata.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal root must not alias entries or staging",
            ));
        }
        let staging_fd = rustix::fs::openat(
            &opened_root,
            "staging",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        if !crate::overlay_mount::same_live_directory(&stage, &staging_fd)? {
            return Err(io::Error::other("journal staging changed during open"));
        }
        let journal = Self {
            lock,
            root: root.to_owned(),
            directory,
            staging,
            root_fd,
            entries_fd,
            staging_fd,
        };
        journal.verify_observed_directories()?;
        Ok(journal)
    }

    /// Discover the structurally valid head under the paired lock.
    pub fn head(&self) -> io::Result<Option<Record>> {
        Ok(self.observed_head_position()?.map(|(_, record)| record))
    }

    /// Observe the exact sequence and record while retaining the journal lock.
    /// This does not resolve an interrupted write or establish authority.
    pub fn head_position(&self) -> io::Result<Option<JournalPosition>> {
        Ok(self
            .observed_head_position()?
            .map(|(sequence, record)| JournalPosition { sequence, record }))
    }

    fn observed_head_position(&self) -> io::Result<Option<(usize, Record)>> {
        self.verify_observed_directories()?;
        let head = discover_journal_at(&self.entries_fd)?;
        self.verify_observed_directories()?;
        Ok(head)
    }

    fn verify_observed_directories(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = rustix::fs::openat2(
            rustix::fs::CWD,
            &self.root,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        )?;
        let entries = rustix::fs::openat(
            &root,
            "entries",
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let staging = rustix::fs::openat(
            &root,
            "staging",
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let lock = std::fs::File::from(rustix::fs::openat(
            &root,
            "lock",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        let actual_lock = self.lock._file.metadata()?;
        let current_lock = lock.metadata()?;
        if !crate::overlay_mount::same_live_directory(&self.root_fd, &root)?
            || !crate::overlay_mount::same_live_directory(&self.entries_fd, &entries)?
            || !crate::overlay_mount::same_live_directory(&self.staging_fd, &staging)?
            || !current_lock.is_file()
            || (actual_lock.dev(), actual_lock.ino()) != (current_lock.dev(), current_lock.ino())
        {
            return Err(io::Error::other(
                "journal directories changed during observation",
            ));
        }
        Ok(())
    }

    /// Read a bounded pending transition. Its contents are not authority.
    pub fn pending_transition(&self) -> io::Result<Option<TransitionIntent>> {
        self.verify_observed_directories()?;
        let intent = read_pending_transition_at(&self.root_fd)?;
        self.verify_observed_directories()?;
        Ok(intent)
    }

    /// Compare a pending transition with the current exact journal position.
    /// Neither outcome establishes completion or authorizes cleanup.
    pub fn inspect_pending_transition(&self) -> io::Result<Option<InterruptedTransition>> {
        let Some(intent) = self.pending_transition()? else {
            return Ok(None);
        };
        let head = self
            .head_position()?
            .ok_or_else(|| io::Error::other("journal is empty"))?;
        if head == intent.previous {
            Ok(Some(InterruptedTransition::Previous))
        } else if head == intent.target {
            Ok(Some(InterruptedTransition::Target))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal position conflicts with intent",
            ))
        }
    }

    /// Resolve a pending intent after independently fencing every writer.
    /// The observed position is re-synced before removing the intent.
    ///
    /// An error after removal can leave deletion durability unresolved; keep
    /// all writers fenced and independently re-establish durable absence before
    /// using this journal again.
    ///
    /// # Safety
    /// The caller must authenticate this journal and recovery authority, fence
    /// all writers and separately resolve the represented operation and any
    /// earlier ambiguous publications. This does not authorize cleanup.
    pub unsafe fn resolve_pending_transition(
        &self,
        expected: &TransitionIntent,
    ) -> io::Result<InterruptedTransition> {
        // SAFETY: this wrapper retains the caller obligations.
        unsafe { self.resolve_pending_transition_with(expected, &mut |_| Ok(())) }
    }

    pub(crate) unsafe fn resolve_pending_transition_with(
        &self,
        expected: &TransitionIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<InterruptedTransition> {
        if self.pending_transition()?.as_ref() != Some(expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pending intent differs from expected",
            ));
        }
        let observed = self
            .inspect_pending_transition()?
            .ok_or_else(|| io::Error::other("pending intent disappeared"))?;
        let position = match observed {
            InterruptedTransition::Previous => &expected.previous,
            InterruptedTransition::Target => &expected.target,
        };
        self.sync_expected_position(position)?;
        inject(Stage::Publish)?;
        // This recheck detects replacement but cannot make path protection atomic.
        self.verify_observed_directories()?;
        rustix::fs::unlinkat(
            &self.root_fd,
            "transition-intent.json",
            rustix::fs::AtFlags::empty(),
        )?;
        inject(Stage::DirectorySync)?;
        rustix::fs::fsync(&self.root_fd)?;
        self.verify_observed_directories()?;
        Ok(observed)
    }

    /// Re-establish durable absence after an uncertain intent removal.
    /// This does not resolve the represented operation or authorize cleanup.
    ///
    /// # Safety
    /// The caller must independently authenticate the expected position and
    /// journal, fence every possible writer, protect all paths, and resolve
    /// the represented operation and all earlier ambiguous publications.
    /// These obligations must remain true through this operation and any
    /// subsequent use; an error requires retaining authority and fencing.
    pub unsafe fn sync_expected_no_pending_transition(
        &self,
        expected: &JournalPosition,
    ) -> io::Result<()> {
        // SAFETY: this wrapper retains the caller obligations.
        unsafe { self.sync_expected_no_pending_transition_with(expected, &mut |_| Ok(())) }
    }

    pub(crate) unsafe fn sync_expected_no_pending_transition_with(
        &self,
        expected: &JournalPosition,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.pending_transition()?.is_some() {
            return Err(io::Error::other("pending transition is still present"));
        }
        self.sync_expected_position_with(expected, inject)?;
        inject(Stage::DirectorySync)?;
        rustix::fs::fsync(&self.root_fd)?;
        if self.pending_transition()?.is_some() || self.head_position()?.as_ref() != Some(expected)
        {
            return Err(io::Error::other(
                "journal changed while syncing intent absence",
            ));
        }
        Ok(())
    }

    /// Re-sync an independently identified exact journal position.
    ///
    /// The caller must protect the journal paths, exclude non-cooperating
    /// writers, and retain storage. The sequence and record must come from
    /// independently established evidence, not merely a fresh observation.
    /// This does not establish operation completion or authorize recovery.
    pub fn sync_expected_position(&self, expected: &JournalPosition) -> io::Result<()> {
        self.sync_expected_position_with(expected, &mut |_| Ok(()))
    }

    pub(crate) fn sync_expected_position_with(
        &self,
        expected: &JournalPosition,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        expected.record.validate()?;
        let actual = self
            .head_position()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if actual != *expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal position differs from expected sequence and record",
            ));
        }
        inject(Stage::DirectorySync)?;
        rustix::fs::fsync(&self.entries_fd)?;
        inject(Stage::StagingSync)?;
        rustix::fs::fsync(&self.staging_fd)?;
        self.verify_observed_directories()?;
        Ok(())
    }

    /// Re-sync a visible journal head after an indeterminate publication.
    ///
    /// This does not infer operation completion or authorize a transition.
    /// The caller must protect the journal paths, independently identify the
    /// expected record, exclude non-cooperating writers and preserve storage.
    /// A mismatch, sync failure or crash leaves the outcome unresolved.
    pub fn sync_expected_head(&self, expected: &Record) -> io::Result<()> {
        self.sync_expected_head_with(expected, &mut |_| Ok(()))
    }

    pub(crate) fn sync_expected_head_with(
        &self,
        expected: &Record,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        expected.validate()?;
        let actual = self
            .head()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        if actual != *expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal head differs from expected record",
            ));
        }
        inject(Stage::DirectorySync)?;
        std::fs::File::open(&self.directory)?.sync_all()?;
        inject(Stage::StagingSync)?;
        std::fs::File::open(&self.staging)?.sync_all()?;
        Ok(())
    }

    /// Publish the first entry into an empty protected journal.
    ///
    /// # Safety
    /// The caller must resolve ambiguous prior syncs and verify that the
    /// transaction identified by the record is owned by this journal. The
    /// caller must exclude every concurrent initializer and writer: initialization
    /// is not serialized by the transition intent protocol.
    pub unsafe fn initialize(&self, record: &Record) -> Result<(), PublishError> {
        unsafe { self.initialize_with(record, &mut |_| Ok(())) }
    }

    pub(crate) unsafe fn initialize_with(
        &self,
        record: &Record,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        if self.head()?.is_some() {
            return Err(
                io::Error::new(io::ErrorKind::AlreadyExists, "journal is not empty").into(),
            );
        }
        record.validate()?;
        if record.state != State::Preparing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "initial inventory must be preparing",
            )
            .into());
        }
        publish_record_staged(
            &self.directory.join("00000000000000000000.json"),
            &self.staging,
            record,
            inject,
        )
    }

    /// Append a normal transition from the discovered head.
    ///
    /// # Safety
    /// The caller must resolve prior ambiguous syncs and verify that the
    /// operation represented by the transition has completed. Any failure
    /// requires retained authority and reconciliation before further work;
    /// failure to create an intent is conservatively reported as ambiguous.
    pub unsafe fn append(&self, next: State) -> Result<Record, PublishError> {
        // SAFETY: this wrapper retains the caller's transition obligations.
        unsafe { self.append_with(next, &mut |_| Ok(())) }
    }

    /// Append with fault injection, subject to the same obligations as append.
    ///
    /// # Safety
    /// The caller must resolve prior ambiguous syncs and verify that the
    /// operation represented by the transition has completed.
    pub(crate) unsafe fn append_with(
        &self,
        next: State,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<Record, PublishError> {
        // SAFETY: this wrapper retains the caller transition obligations.
        unsafe { self.append_with_authorization(next, &mut |_| Ok(()), inject) }
    }

    /// Attempt exactly one normal publication after authorization of its
    /// exact intent. Any callback failure is ambiguous and consumes the
    /// authorizer. This does not gate other handles or recovery publishers.
    ///
    /// # Safety
    /// The caller must satisfy `append`, authenticate and protect the callback
    /// and receipt, fence every competing writer, and retain all authority on
    /// failure or panic. The callback must independently establish operation
    /// completion and durable authorization before returning success.
    pub unsafe fn append_authorized_once<F>(
        &self,
        next: State,
        authorizer: &mut OneShotTransitionAuthorizer<F>,
    ) -> Result<Record, PublishError>
    where
        F: FnMut(&TransitionIntent) -> io::Result<()>,
    {
        // SAFETY: this wrapper retains the caller obligations.
        unsafe { self.append_authorized_once_with(next, authorizer, &mut |_| Ok(())) }
    }

    unsafe fn append_authorized_once_with<F>(
        &self,
        next: State,
        authorizer: &mut OneShotTransitionAuthorizer<F>,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<Record, PublishError>
    where
        F: FnMut(&TransitionIntent) -> io::Result<()>,
    {
        // SAFETY: this wrapper retains the caller obligations.
        unsafe {
            self.append_authorized_once_with_faults(next, authorizer, &mut |_| Ok(()), inject)
        }
    }

    unsafe fn append_authorized_once_with_faults<F>(
        &self,
        next: State,
        authorizer: &mut OneShotTransitionAuthorizer<F>,
        intent_inject: &mut impl FnMut(Stage) -> io::Result<()>,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<Record, PublishError>
    where
        F: FnMut(&TransitionIntent) -> io::Result<()>,
    {
        let mut callback = authorizer.callback.take().ok_or_else(|| {
            PublishError::PublishedButNotDurable(io::Error::other(
                "transition authorization already attempted",
            ))
        })?;
        if self
            .pending_transition()
            .map_err(PublishError::PublishedButNotDurable)?
            .is_some()
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "unresolved transition intent; retain authority",
            )));
        }
        unsafe { self.append_with_authorization_faults(next, &mut callback, intent_inject, inject) }
    }

    unsafe fn append_with_authorization(
        &self,
        next: State,
        authorize: &mut impl FnMut(&TransitionIntent) -> io::Result<()>,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<Record, PublishError> {
        unsafe { self.append_with_authorization_faults(next, authorize, &mut |_| Ok(()), inject) }
    }

    pub(crate) unsafe fn append_with_authorization_faults(
        &self,
        next: State,
        authorize: &mut impl FnMut(&TransitionIntent) -> io::Result<()>,
        intent_inject: &mut impl FnMut(Stage) -> io::Result<()>,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<Record, PublishError> {
        self.require_no_result_publication_intent()?;
        let (index, previous) = discover_journal(&self.directory)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let index = index + 1;
        if index >= MAX_JOURNAL_ENTRIES {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "journal entry limit exceeded").into(),
            );
        }
        let updated = previous.transition(next)?;
        let intent = TransitionIntent {
            version: 1,
            previous: JournalPosition {
                sequence: index - 1,
                record: previous,
            },
            target: JournalPosition {
                sequence: index,
                record: updated.clone(),
            },
            recovery: false,
        };
        intent.validate()?;
        if self
            .head_position()
            .map_err(PublishError::PublishedButNotDurable)?
            .as_ref()
            != Some(&intent.previous)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "journal changed before transition authorization",
            )));
        }
        authorize(&intent).map_err(PublishError::PublishedButNotDurable)?;
        self.require_no_result_publication_intent()?;
        self.publish_transition_intent_with(&intent, intent_inject)?;
        if self
            .head_position()
            .map_err(PublishError::PublishedButNotDurable)?
            .as_ref()
            != Some(&intent.previous)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "journal changed before intent publication; retain intent",
            )));
        }
        publish_record_staged(
            &self.directory.join(format!("{index:020}.json")),
            &self.staging,
            &updated,
            inject,
        )
        .map_err(|error| PublishError::PublishedButNotDurable(io::Error::other(error)))?;
        self.finish_transition_intent()?;
        Ok(updated)
    }

    /// Append a recovery transition from the discovered failed head.
    ///
    /// # Safety
    /// The caller must satisfy `append` obligations and verify recovery
    /// ownership, quiescence and failed-phase prerequisites. All writers must
    /// use this intent protocol and retain authority on every failure.
    pub unsafe fn append_recovery(&self, next: State) -> Result<Record, PublishError> {
        self.require_no_result_publication_intent()?;
        let (index, previous) = discover_journal(&self.directory)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let index = index + 1;
        if index >= MAX_JOURNAL_ENTRIES {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "journal entry limit exceeded").into(),
            );
        }
        // SAFETY: the caller accepts the recovery prerequisites.
        let updated = unsafe { previous.recover(next) }?;
        let intent = TransitionIntent {
            version: 1,
            previous: JournalPosition {
                sequence: index - 1,
                record: previous,
            },
            target: JournalPosition {
                sequence: index,
                record: updated.clone(),
            },
            recovery: true,
        };
        self.publish_transition_intent(&intent)?;
        if self
            .head_position()
            .map_err(PublishError::PublishedButNotDurable)?
            .as_ref()
            != Some(&intent.previous)
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "journal changed before intent publication; retain intent",
            )));
        }
        publish_record_staged(
            &self.directory.join(format!("{index:020}.json")),
            &self.staging,
            &updated,
            &mut |_| Ok(()),
        )
        .map_err(|error| PublishError::PublishedButNotDurable(io::Error::other(error)))?;
        self.finish_transition_intent()?;
        Ok(updated)
    }

    fn require_no_result_publication_intent(&self) -> Result<(), PublishError> {
        if self
            .execution_release_intent()
            .map_err(PublishError::PublishedButNotDurable)?
            .is_some()
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "unresolved execution release intent; retain authority",
            )));
        }
        if self
            .result_publication_intent()
            .map_err(PublishError::PublishedButNotDurable)?
            .is_some()
        {
            return Err(PublishError::PublishedButNotDurable(io::Error::other(
                "unresolved result publication intent; retain authority",
            )));
        }
        Ok(())
    }

    fn publish_transition_intent(&self, intent: &TransitionIntent) -> Result<(), PublishError> {
        self.publish_transition_intent_with(intent, &mut |_| Ok(()))
    }

    fn publish_transition_intent_with(
        &self,
        intent: &TransitionIntent,
        inject: &mut impl FnMut(Stage) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        intent.validate()?;
        publish_staged(
            &self.root.join("transition-intent.json"),
            &self.staging,
            intent,
            inject,
        )
        .map_err(|error| PublishError::PublishedButNotDurable(io::Error::other(error)))
    }

    fn finish_transition_intent(&self) -> Result<(), PublishError> {
        std::fs::remove_file(self.root.join("transition-intent.json"))
            .and_then(|()| std::fs::File::open(&self.root)?.sync_all())
            .map_err(PublishError::PublishedButNotDurable)
    }
}

#[cfg(target_os = "linux")]
impl JournalLock {
    /// Duplicate the locked open file description for a trusted guardian.
    /// The lock stays held until the last duplicate is closed. This does not
    /// authenticate the guardian or protect journal paths from replacement.
    pub fn duplicate_for_guardian(&self) -> io::Result<std::os::fd::OwnedFd> {
        self._file.as_fd().try_clone_to_owned()
    }

    /// Acquire a nonblocking exclusive lock on a pre-existing regular file.
    /// The caller must protect its path and prevent replacement for the lock
    /// lifetime. Uncooperative writers are not fenced.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal lock must be a regular file",
            ));
        }
        rustix::fs::flock(
            file.as_fd(),
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        )?;
        Ok(Self { _file: file })
    }

    /// Validate and append a normal transition while this lock is held.
    ///
    /// # Safety
    /// The caller must protect the stable lock and journal paths, ensure all
    /// writers use this lock, provide the actual latest durable head, and
    /// independently establish that the represented operation occurred.
    pub unsafe fn publish_next(
        &self,
        path: &Path,
        previous: &Record,
        next: State,
    ) -> Result<Record, PublishError> {
        // SAFETY: the caller accepts all publication and evidence obligations.
        unsafe { publish_next(path, previous, next) }
    }

    /// Validate and append a recovery transition while this lock is held.
    ///
    /// # Safety
    /// The caller must meet `publish_next` requirements and independently
    /// verify recovery ownership, quiescence and failed-phase prerequisites.
    pub unsafe fn publish_recovery(
        &self,
        path: &Path,
        previous: &Record,
        next: State,
    ) -> Result<Record, PublishError> {
        // SAFETY: the caller accepts all recovery and publication obligations.
        unsafe { publish_recovery(path, previous, next) }
    }

    /// Validate a protected journal and return its final entry, if present.
    ///
    /// The caller must protect the directory and all ancestors from changes,
    /// ensure this is the lock used by every writer, and handle prior ambiguous
    /// sync failures separately. Records do not prove operations occurred.
    /// Entry count and size are bounded; filesystem calls can still block.
    pub fn discover_head(&self, directory: &Path) -> io::Result<Option<Record>> {
        Ok(discover_journal(directory)?.map(|(_, record)| record))
    }

    /// Discover and append to a protected numbered journal without accepting a
    /// caller-supplied head. The lock and directory are still caller-bound.
    ///
    /// # Safety
    /// The caller must protect the paths, ensure every writer uses this lock,
    /// resolve ambiguous prior syncs, and verify the represented operation.
    pub unsafe fn append_discovered(
        &self,
        directory: &Path,
        next: State,
    ) -> Result<Record, PublishError> {
        let (index, previous) = discover_journal(directory)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let next_index = index + 1;
        if next_index >= MAX_JOURNAL_ENTRIES {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "journal entry limit exceeded").into(),
            );
        }
        let path = directory.join(format!("{next_index:020}.json"));
        // SAFETY: the caller accepts lock, path and operation evidence obligations.
        unsafe { self.publish_next(&path, &previous, next) }
    }

    /// Append a validated recovery edge from the discovered failed head.
    ///
    /// # Safety
    /// The caller must meet `append_discovered` obligations and independently
    /// verify recovery ownership, quiescence and the failed-phase prerequisites.
    pub unsafe fn append_discovered_recovery(
        &self,
        directory: &Path,
        next: State,
    ) -> Result<Record, PublishError> {
        let (index, previous) = discover_journal(directory)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "journal is empty"))?;
        let next_index = index + 1;
        if next_index >= MAX_JOURNAL_ENTRIES {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "journal entry limit exceeded").into(),
            );
        }
        let path = directory.join(format!("{next_index:020}.json"));
        // SAFETY: the caller accepts all recovery and publication obligations.
        unsafe { self.publish_recovery(&path, &previous, next) }
    }
}

/// A durable description of transaction-owned storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u32,
    pub transaction_id: String,
    pub backend: Backend,
    pub state: State,
}

/// A journal record together with its zero-based position in the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalPosition {
    pub sequence: usize,
    pub record: Record,
}

#[cfg(target_os = "linux")]
impl TransitionIntent {
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.previous.record.validate()?;
        self.target.record.validate()?;
        if self.version != 1
            || self.previous.sequence.checked_add(1) != Some(self.target.sequence)
            || self.target.sequence >= MAX_JOURNAL_ENTRIES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid intent sequence",
            ));
        }
        let next = if self.recovery {
            // This validates a recorded edge, not its recovery prerequisites.
            unsafe { self.previous.record.recover(self.target.record.state) }
        } else {
            self.previous.record.transition(self.target.record.state)
        }?;
        if next != self.target.record {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "intent records differ",
            ));
        }
        Ok(())
    }
}

/// The storage provider responsible for the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    Btrfs,
    BtrfsOverlay,
    Overlay,
}

/// Recorded progress, not an attestation that processes or mounts are stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Preparing,
    Active,
    Finalizing,
    Retained,
    RollbackPending,
    RolledBack,
    /// Legacy version-one failure without a recorded phase; never infer one.
    Failed,
    PreparingFailed,
    ActiveFailed,
    /// Execution outcome is unresolved; this state authorizes no cleanup.
    ExecutionUnknown,
    /// A failed execution is being unmounted; completion is not yet known.
    FailedFinalizing,
    /// Failed execution output was retained after an independently checked unmount.
    FailedRetained,
    FinalizingFailed,
    RollbackFailed,
}

impl Record {
    /// Validate the stable format and bounded identifier.
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || self.transaction_id.is_empty()
            || self.transaction_id.len() > 128
            || !self
                .transaction_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid transaction inventory record",
            ));
        }
        Ok(())
    }

    /// Validate a requested lifecycle transition without modifying durable state.
    /// This does not attest that any process, mount or storage operation occurred.
    pub fn transition(&self, next: State) -> io::Result<Self> {
        self.validate()?;
        let permitted = matches!(
            (self.state, next),
            (
                State::Preparing,
                State::Active | State::PreparingFailed | State::ExecutionUnknown
            ) | (
                State::Active,
                State::Finalizing | State::ActiveFailed | State::ExecutionUnknown
            ) | (
                State::PreparingFailed | State::ActiveFailed,
                State::FailedFinalizing
            ) | (State::FailedFinalizing, State::FailedRetained)
                | (State::Finalizing, State::Retained | State::FinalizingFailed)
                | (State::Retained, State::RollbackPending)
                | (
                    State::RollbackPending,
                    State::RolledBack | State::RollbackFailed
                )
        );
        if !permitted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid transaction inventory transition",
            ));
        }
        let mut result = self.clone();
        result.state = next;
        Ok(result)
    }

    /// Describe a recovery after a trusted supervisor has independently
    /// revalidated ownership, quiescence and the failed phase. This function
    /// cannot verify that evidence, perform recovery or persist the result.
    ///
    /// # Safety
    /// The caller must establish the required checks and ensure they remain
    /// valid for the intended recovery operation.
    pub unsafe fn recover(&self, next: State) -> io::Result<Self> {
        self.validate()?;
        if !matches!(
            (self.state, next),
            (State::PreparingFailed, State::Preparing)
                | (State::ActiveFailed, State::Active)
                | (State::FinalizingFailed, State::Finalizing)
                | (State::RollbackFailed, State::RollbackPending)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid transaction recovery transition",
            ));
        }
        let mut result = self.clone();
        result.state = next;
        Ok(result)
    }
}

/// Load a bounded record from a caller-protected path.
pub fn read(path: &Path) -> io::Result<Record> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_RECORD_SIZE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "transaction inventory exceeds size limit",
        ));
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid transaction inventory record",
        )
    })?;
    record.validate()?;
    Ok(record)
}

#[cfg(target_os = "linux")]
fn read_pending_transition_at(root: &impl AsFd) -> io::Result<Option<TransitionIntent>> {
    let file = match rustix::fs::openat(
        root,
        "transition-intent.json",
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(file) => std::fs::File::from(file),
        Err(error) if error == rustix::io::Errno::NOENT => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "intent is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "intent exceeds size limit",
        ));
    }
    let intent: TransitionIntent = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid transition intent"))?;
    intent.validate()?;
    Ok(Some(intent))
}

#[cfg(target_os = "linux")]
fn discover_journal(directory: &Path) -> io::Result<Option<(usize, Record)>> {
    let fd = rustix::fs::open(
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    discover_journal_at(&fd)
}

#[cfg(target_os = "linux")]
fn discover_journal_at(directory: &impl AsFd) -> io::Result<Option<(usize, Record)>> {
    visit_journal_at(directory, |_, _| {})
}

#[cfg(target_os = "linux")]
fn visit_journal_at(
    directory: &impl AsFd,
    mut visit: impl FnMut(usize, &Record),
) -> io::Result<Option<(usize, Record)>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid journal name"))?;
        if name == "." || name == ".." {
            continue;
        }
        if names.len() == MAX_JOURNAL_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal entry limit exceeded",
            ));
        }
        if name.len() != 25
            || !name.ends_with(".json")
            || !name.as_bytes()[..20].iter().all(u8::is_ascii_digit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected journal entry",
            ));
        }
        names.push(name.to_owned());
    }
    names.sort_unstable();
    let mut head: Option<Record> = None;
    for (index, name) in names.iter().enumerate() {
        if *name != format!("{index:020}.json") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal sequence has a gap",
            ));
        }
        use std::os::unix::fs::MetadataExt;
        let inspected = std::fs::File::from(rustix::fs::openat(
            directory,
            name,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        let expected = inspected.metadata()?;
        if !expected.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal entry is not a regular file",
            ));
        }
        let file = std::fs::File::from(rustix::fs::openat(
            directory,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        let actual = file.metadata()?;
        if !actual.is_file() || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal entry is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal entry exceeds size limit",
            ));
        }
        let current: Record = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid journal record"))?;
        current.validate()?;
        if let Some(previous) = &head {
            let normal = previous
                .transition(current.state)
                .is_ok_and(|value| value == current);
            // This only checks the format of a recovery edge; it does not authorize recovery.
            let recovery = matches!(
                (previous.state, current.state),
                (State::PreparingFailed, State::Preparing)
                    | (State::ActiveFailed, State::Active)
                    | (State::FinalizingFailed, State::Finalizing)
                    | (State::RollbackFailed, State::RollbackPending)
            ) && previous.version == current.version
                && previous.transaction_id == current.transaction_id
                && previous.backend == current.backend;
            if !normal && !recovery {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid journal transition",
                ));
            }
        } else if current.state != State::Preparing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal must start with preparing",
            ));
        }
        visit(index, &current);
        head = Some(current);
    }
    Ok(head.map(|record| (names.len() - 1, record)))
}

/// A publication failure distinguishes an ambiguous post-publication sync.
#[derive(Debug)]
pub enum PublishError {
    BeforePublication(io::Error),
    PublishedButNotDurable(io::Error),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforePublication(error) => write!(f, "inventory not published: {error}"),
            Self::PublishedButNotDurable(error) => write!(
                f,
                "inventory published but directory sync failed; preserve it: {error}"
            ),
        }
    }
}

impl std::error::Error for PublishError {}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self::BeforePublication(error)
    }
}

/// Publish an initial inventory without replacing an existing name.
///
/// The caller must protect the parent and record from untrusted changes. A
/// failure after publication may leave a visible but not durably synced file;
/// callers must inspect it instead of blindly retrying. This function does not
/// create storage or authorize deletion.
pub fn publish(path: &Path, record: &Record) -> Result<(), PublishError> {
    publish_with(path, record, &mut |_| Ok(()))
}

/// Publish a separate immutable lifecycle entry after a validated transition.
///
/// The caller must exclusively own the trusted journal directory and must
/// verify that `previous` is the latest durable entry. These records do not
/// prove that the reported operation occurred or authorize storage deletion.
/// A pre-existing name is never replaced.
///
/// # Safety
/// The caller must prevent competing writers and ensure that any operation
/// represented by `next` has actually completed and its evidence is valid.
pub unsafe fn publish_next(
    path: &Path,
    previous: &Record,
    next: State,
) -> Result<Record, PublishError> {
    let updated = previous.transition(next)?;
    publish_record_with(path, &updated, &mut |_| Ok(()))?;
    Ok(updated)
}

/// Publish recovery from the actual failed journal head as a new entry.
///
/// # Safety
/// The caller must meet `publish_next` requirements and independently verify
/// the ownership, quiescence and failed-phase prerequisites of `recover`.
pub unsafe fn publish_recovery(
    path: &Path,
    previous: &Record,
    next: State,
) -> Result<Record, PublishError> {
    // SAFETY: this wrapper passes through the caller recovery obligations.
    unsafe { publish_recovery_with(path, previous, next, &mut |_| Ok(())) }
}

unsafe fn publish_recovery_with(
    path: &Path,
    previous: &Record,
    next: State,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<Record, PublishError> {
    // SAFETY: the caller accepts and must enforce the recovery prerequisites.
    let updated = unsafe { previous.recover(next) }?;
    publish_record_with(path, &updated, inject)?;
    Ok(updated)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Write,
    FileSync,
    Publish,
    DirectorySync,
    StagingSync,
}

fn publish_with(
    path: &Path,
    record: &Record,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    record.validate()?;
    if record.state != State::Preparing {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "initial inventory must be preparing",
        )
        .into());
    }
    publish_record_with(path, record, inject)
}

fn publish_record_with(
    path: &Path,
    record: &Record,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    publish_record_staged(path, parent, record, inject)
}

fn publish_record_staged(
    path: &Path,
    staging: &Path,
    record: &Record,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    publish_staged(path, staging, record, inject)
}

fn publish_staged<T: Serialize>(
    path: &Path,
    staging: &Path,
    record: &T,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_dir = std::fs::File::open(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(staging)?;
    inject(Stage::Write)?;
    serde_json::to_writer(&mut staged, record).map_err(io::Error::other)?;
    staged.write_all(b"\n")?;
    inject(Stage::FileSync)?;
    staged.as_file().sync_all()?;
    inject(Stage::Publish)?;
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    inject(Stage::DirectorySync)
        .and_then(|()| parent_dir.sync_all())
        .and_then(|()| {
            if staging != parent {
                inject(Stage::StagingSync)?;
                std::fs::File::open(staging)?.sync_all()?;
            }
            Ok(())
        })
        .map_err(PublishError::PublishedButNotDurable)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn release_intent_is_single_use_and_faults_are_retained() -> std::io::Result<()> {
        use super::{
            ExecutionReleaseIntent, ProtectedJournal, PublishError, Stage, State, publish,
        };
        for fault in [
            None,
            Some(Stage::Write),
            Some(Stage::FileSync),
            Some(Stage::Publish),
            Some(Stage::DirectorySync),
            Some(Stage::StagingSync),
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            publish(&root.join("entries/00000000000000000000.json"), &record())
                .map_err(std::io::Error::other)?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
            let intent = ExecutionReleaseIntent {
                version: 1,
                position: journal.head_position()?.unwrap(),
                attempt_nonce: [1; 16],
                boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                helper_pid: 123,
                helper_gate_fd: 3,
                gate_device: 1,
                gate_inode: 2,
            };
            let result = unsafe {
                journal.persist_execution_release_intent_with(&intent, &mut |at| {
                    if fault == Some(at) {
                        Err(std::io::Error::other("injected"))
                    } else {
                        Ok(())
                    }
                })
            };
            match fault {
                None => assert!(result.is_ok()),
                Some(Stage::DirectorySync | Stage::StagingSync) => {
                    assert!(matches!(
                        result,
                        Err(PublishError::PublishedButNotDurable(_))
                    ));
                }
                Some(_) => assert!(matches!(result, Err(PublishError::BeforePublication(_)))),
            }
            let observed = journal.execution_release_intent()?;
            if fault.is_none() || matches!(fault, Some(Stage::DirectorySync | Stage::StagingSync)) {
                assert_eq!(observed, Some(intent.clone()));
                assert!(unsafe { journal.persist_execution_release_intent(&intent) }.is_err());
            } else {
                assert_eq!(observed, None);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_intent_rejects_bad_identity_and_malformed_evidence() -> std::io::Result<()> {
        use super::{ExecutionReleaseIntent, ProtectedJournal, State, publish};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())
            .map_err(std::io::Error::other)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
        let mut intent = ExecutionReleaseIntent {
            version: 1,
            position: journal.head_position()?.unwrap(),
            attempt_nonce: [0; 16],
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            helper_pid: 123,
            helper_gate_fd: 3,
            gate_device: 1,
            gate_inode: 2,
        };
        assert!(unsafe { journal.persist_execution_release_intent(&intent) }.is_err());
        intent.attempt_nonce = [1; 16];
        intent.position.sequence += 1;
        assert!(unsafe { journal.persist_execution_release_intent(&intent) }.is_err());
        std::fs::write(root.join("execution-release-intent.json"), b"{")?;
        assert!(journal.execution_release_intent().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_intent_fences_transitions_and_retains_historical_binding() -> std::io::Result<()> {
        use super::{
            ExecutionReleaseIntent, ProtectedJournal, ResultPublicationIntent, State, publish,
            publish_next,
        };
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())
            .map_err(std::io::Error::other)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let active = unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
        let intent = ExecutionReleaseIntent {
            version: 1,
            position: journal.head_position()?.unwrap(),
            attempt_nonce: [1; 16],
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            helper_pid: 123,
            helper_gate_fd: 3,
            gate_device: 1,
            gate_inode: 2,
        };
        unsafe { journal.persist_execution_release_intent(&intent) }
            .map_err(std::io::Error::other)?;
        assert!(unsafe { journal.append(State::Finalizing) }.is_err());
        assert!(unsafe { journal.append(State::ExecutionUnknown) }.is_err());
        let result_intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: intent.position.clone(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: 1,
            destination_inode: 1,
            image_device: 1,
            image_inode: 1,
        };
        assert!(unsafe { journal.persist_result_publication_intent(&result_intent) }.is_err());
        // Simulate an independently written later entry: inspection must bind
        // to the historical record rather than confuse it with the current head.
        unsafe {
            publish_next(
                &root.join("entries/00000000000000000002.json"),
                &active,
                State::ExecutionUnknown,
            )
        }
        .map_err(std::io::Error::other)?;
        assert_eq!(journal.execution_release_intent()?, Some(intent));
        std::fs::write(root.join("entries/00000000000000000001.json"), b"{}")?;
        assert!(journal.execution_release_intent().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_intent_blocks_result_completion_retry_and_reverse_order() -> std::io::Result<()> {
        use super::{ExecutionReleaseIntent, ProtectedJournal, ResultPublicationIntent, State};
        use std::os::unix::fs::MetadataExt;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        std::fs::write(output.join("result"), b"result image")?;
        let destination = std::fs::File::open(&output)?;
        let image = std::fs::File::open(output.join("result"))?;
        let dir_meta = destination.metadata()?;
        let image_meta = image.metadata()?;
        let position = journal.head_position()?.unwrap();
        let result_intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: position.clone(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: dir_meta.dev(),
            destination_inode: dir_meta.ino(),
            image_device: image_meta.dev(),
            image_inode: image_meta.ino(),
        };
        let release = ExecutionReleaseIntent {
            version: 1,
            position,
            attempt_nonce: [1; 16],
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            helper_pid: 123,
            helper_gate_fd: 3,
            gate_device: 1,
            gate_inode: 2,
        };
        unsafe { journal.persist_result_publication_intent(&result_intent) }
            .map_err(std::io::Error::other)?;
        assert!(unsafe { journal.persist_execution_release_intent(&release) }.is_err());
        unsafe { journal.complete_result_publication(&result_intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        assert_eq!(journal.result_publication_receipts()?.len(), 1);
        unsafe { journal.persist_execution_release_intent(&release) }
            .map_err(std::io::Error::other)?;
        let mut sync_reached = false;
        let retry = unsafe {
            journal.complete_result_publication_with(
                &result_intent,
                &destination,
                &image,
                &mut |_| {
                    sync_reached = true;
                    Ok(())
                },
            )
        };
        assert!(retry.is_err());
        assert!(!sync_reached);
        assert_eq!(journal.result_publication_receipts()?.len(), 1);
        std::fs::write(root.join("execution-release-intent.json"), b"{")?;
        assert!(
            unsafe { journal.complete_result_publication(&result_intent, &destination, &image) }
                .is_err()
        );
        Ok(())
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_result_completion_cannot_overlap_release_intent() -> std::io::Result<()> {
        use super::{ExecutionReleaseIntent, ProtectedJournal, ResultPublicationIntent, State};
        use std::os::unix::fs::MetadataExt;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        std::fs::write(output.join("result"), b"result image")?;
        let destination = std::fs::File::open(&output)?;
        let image = std::fs::File::open(output.join("result"))?;
        let dir_meta = destination.metadata()?;
        let image_meta = image.metadata()?;
        let position = journal.head_position()?.unwrap();
        let result_intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: position.clone(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: dir_meta.dev(),
            destination_inode: dir_meta.ino(),
            image_device: image_meta.dev(),
            image_inode: image_meta.ino(),
        };
        let release = ExecutionReleaseIntent {
            version: 1,
            position,
            attempt_nonce: [1; 16],
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            helper_pid: 123,
            helper_gate_fd: 3,
            gate_device: 1,
            gate_inode: 2,
        };
        unsafe { journal.persist_result_publication_intent(&result_intent) }
            .map_err(std::io::Error::other)?;
        assert!(
            unsafe {
                journal.complete_result_publication_with(
                    &result_intent,
                    &destination,
                    &image,
                    &mut |_| Err(std::io::Error::other("injected")),
                )
            }
            .is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(result_intent));
        assert!(unsafe { journal.persist_execution_release_intent(&release) }.is_err());
        assert_eq!(journal.execution_release_intent()?, None);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_completion_faults_preserve_reconcilable_evidence() -> std::io::Result<()> {
        use super::{ProtectedJournal, ResultPublicationIntent};
        use std::os::unix::fs::MetadataExt;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_completion_faults_preserve_reconcilable_evidence",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for fail_at in 0..12 {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
            let output = parent.path().join("output");
            std::fs::create_dir(&output)?;
            std::fs::write(output.join("result"), b"result image")?;
            let destination = std::fs::File::open(&output)?;
            let image = std::fs::File::open(output.join("result"))?;
            let dir_meta = destination.metadata()?;
            let image_meta = image.metadata()?;
            let intent = ResultPublicationIntent {
                version: 1,
                publication_id: format!("{fail_at:032x}"),
                position: journal.head_position()?.unwrap(),
                staged_name: "stage".into(),
                result_name: "result".into(),
                destination_device: dir_meta.dev(),
                destination_inode: dir_meta.ino(),
                image_device: image_meta.dev(),
                image_inode: image_meta.ino(),
            };
            unsafe { journal.persist_result_publication_intent(&intent) }
                .map_err(std::io::Error::other)?;
            let mut count = 0;
            let result = unsafe {
                journal.complete_result_publication_with(&intent, &destination, &image, &mut |_| {
                    let current = count;
                    count += 1;
                    if current == fail_at {
                        Err(std::io::Error::other("injected"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert!(result.is_err(), "fault {fail_at} was not reached");
            let pending = journal.result_publication_intent()?;
            let receipts = journal.result_publication_receipts()?;
            assert!(pending.is_some() || receipts.iter().any(|receipt| receipt.intent == intent));
            drop(journal);
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }
                .map_err(std::io::Error::other)?;
            assert_eq!(journal.result_publication_intent()?, None);
            assert_eq!(journal.result_publication_receipts()?.len(), 1);
        }
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_completion_recovers_after_process_exit_post_unlink() -> std::io::Result<()> {
        use super::{ProtectedJournal, ResultPublicationIntent};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::process::ExitStatusExt;

        const CHILD_ROOT: &str = "BACKWRAP_COMPLETION_EXIT_ROOT";
        const TEST: &str =
            "transaction_record::tests::result_completion_recovers_after_process_exit_post_unlink";
        if let Some(path) = std::env::var_os(CHILD_ROOT) {
            let parent = std::path::Path::new(&path);
            let journal = unsafe { ProtectedJournal::open(&parent.join("journal")) }?;
            let destination = std::fs::File::open(parent.join("output"))?;
            let image = std::fs::File::open(parent.join("output/result"))?;
            let intent = journal.result_publication_intent()?.expect("intent");
            let mut count = 0;
            let _ = unsafe {
                journal.complete_result_publication_with(&intent, &destination, &image, &mut |_| {
                    let current = count;
                    count += 1;
                    if current == 11 {
                        // The receipt was synced and the intent unlinked; exit
                        // before the following root-directory sync.
                        libc::_exit(73)
                    }
                    Ok(())
                })
            };
            return Err(std::io::Error::other("post-unlink boundary not reached"));
        }

        let run = crate::test_process::run_isolated(TEST)?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        std::fs::write(output.join("result"), b"result image")?;
        let destination = std::fs::File::open(&output)?;
        let image = std::fs::File::open(output.join("result"))?;
        let dir_meta = destination.metadata()?;
        let image_meta = image.metadata()?;
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000002".into(),
            position: journal.head_position()?.unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: dir_meta.dev(),
            destination_inode: dir_meta.ino(),
            image_device: image_meta.dev(),
            image_inode: image_meta.ino(),
        };
        unsafe { journal.persist_result_publication_intent(&intent) }
            .map_err(std::io::Error::other)?;
        drop(journal);
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ROOT, parent.path())
            .env_remove("BACKWRAP_ISOLATED_LOCK_TEST_FD")
            .env_remove("BACKWRAP_ISOLATED_LOCK_TEST_PARENT")
            .env_remove("RUST_TEST_SKIP")
            .env_remove("RUST_TEST_INCLUDE_IGNORED")
            .status()?;
        assert_eq!(
            status.code(),
            Some(73),
            "child status {status:?}, signal {:?}",
            status.signal()
        );
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.result_publication_intent()?, None);
        assert_eq!(journal.result_publication_receipts()?[0].intent, intent);
        unsafe { journal.complete_result_publication(&intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_completion_supports_multiple_results_at_distinct_journal_heads() -> std::io::Result<()>
    {
        use super::{ProtectedJournal, ResultPublicationIntent, State};
        use std::os::unix::fs::MetadataExt;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_completion_supports_multiple_results_at_distinct_journal_heads",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        let destination = std::fs::File::open(&output)?;
        let directory = destination.metadata()?;
        let mut previous = None;
        for index in 0..2 {
            let result_name = format!("result-{index}");
            std::fs::write(output.join(&result_name), format!("image-{index}"))?;
            let image = std::fs::File::open(output.join(&result_name))?;
            let metadata = image.metadata()?;
            let intent = ResultPublicationIntent {
                version: 1,
                publication_id: format!("{index:032x}"),
                position: journal.head_position()?.unwrap(),
                staged_name: format!("stage-{index}"),
                result_name,
                destination_device: directory.dev(),
                destination_inode: directory.ino(),
                image_device: metadata.dev(),
                image_inode: metadata.ino(),
            };
            unsafe { journal.persist_result_publication_intent(&intent) }
                .map_err(std::io::Error::other)?;
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }
                .map_err(std::io::Error::other)?;
            assert_eq!(journal.result_publication_receipts()?.len(), index + 1);
            if let Some((old_intent, old_image)) = &previous {
                assert!(
                    unsafe {
                        journal.complete_result_publication(old_intent, &destination, old_image)
                    }
                    .is_err()
                );
            }
            if index == 0 {
                unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
            }
            previous = Some((intent, image));
        }
        drop(journal);
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.result_publication_receipts()?.len(), 2);
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unresolved_result_intent_fences_normal_authorized_and_recovery_transitions()
    -> std::io::Result<()> {
        use super::{
            OneShotTransitionAuthorizer, ProtectedJournal, ResultPublicationIntent, State,
        };
        use std::os::unix::fs::MetadataExt;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::unresolved_result_intent_fences_normal_authorized_and_recovery_transitions",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        std::fs::write(output.join("result"), b"image")?;
        let destination = std::fs::File::open(&output)?;
        let image = std::fs::File::open(output.join("result"))?;
        let directory = destination.metadata()?;
        let metadata = image.metadata()?;
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "0123456789abcdef0123456789abcdef".into(),
            position: journal.head_position()?.unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: directory.dev(),
            destination_inode: directory.ino(),
            image_device: metadata.dev(),
            image_inode: metadata.ino(),
        };
        unsafe { journal.persist_result_publication_intent(&intent) }
            .map_err(std::io::Error::other)?;
        assert!(matches!(
            unsafe { journal.append(State::Active) },
            Err(super::PublishError::PublishedButNotDurable(_))
        ));
        let mut called = false;
        let mut authorizer = OneShotTransitionAuthorizer::new(|_| {
            called = true;
            Ok(())
        });
        assert!(unsafe { journal.append_authorized_once(State::Active, &mut authorizer) }.is_err());
        assert!(!called);
        assert!(unsafe { journal.append_recovery(State::Preparing) }.is_err());
        assert_eq!(journal.head_position()?.as_ref(), Some(&intent.position));
        assert_eq!(journal.result_publication_intent()?.as_ref(), Some(&intent));
        drop(journal);
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert!(unsafe { journal.append(State::Active) }.is_err());
        unsafe { journal.complete_result_publication(&intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        std::fs::write(root.join("result-publication-intent.json"), b"malformed")?;
        let mut malformed_authorizer = OneShotTransitionAuthorizer::new(|_| {
            panic!("malformed intent must block authorization")
        });
        assert!(matches!(
            unsafe { journal.append_authorized_once(State::Active, &mut malformed_authorizer) },
            Err(super::PublishError::PublishedButNotDurable(_))
        ));
        std::fs::remove_file(root.join("result-publication-intent.json"))?;
        let mut racing_authorizer = OneShotTransitionAuthorizer::new(|_| {
            unsafe { journal.persist_result_publication_intent(&intent) }
                .map_err(std::io::Error::other)
        });
        assert!(matches!(
            unsafe { journal.append_authorized_once(State::Active, &mut racing_authorizer) },
            Err(super::PublishError::PublishedButNotDurable(_))
        ));
        assert_eq!(journal.head_position()?.as_ref(), Some(&intent.position));
        unsafe { journal.complete_result_publication(&intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;

        let recovery_root = parent.path().join("recovery-journal");
        std::fs::create_dir(&recovery_root)?;
        std::fs::create_dir(recovery_root.join("entries"))?;
        std::fs::create_dir(recovery_root.join("staging"))?;
        std::fs::write(recovery_root.join("lock"), b"")?;
        let recovery = unsafe { ProtectedJournal::open(&recovery_root) }?;
        unsafe { recovery.initialize(&record()) }.map_err(std::io::Error::other)?;
        unsafe { recovery.append(State::PreparingFailed) }.map_err(std::io::Error::other)?;
        let mut recovery_intent = intent.clone();
        recovery_intent.publication_id = "fedcba9876543210fedcba9876543210".into();
        recovery_intent.position = recovery.head_position()?.unwrap();
        unsafe { recovery.persist_result_publication_intent(&recovery_intent) }
            .map_err(std::io::Error::other)?;
        assert!(matches!(
            unsafe { recovery.append_recovery(State::Preparing) },
            Err(super::PublishError::PublishedButNotDurable(_))
        ));
        assert_eq!(
            recovery.head_position()?.as_ref(),
            Some(&recovery_intent.position)
        );
        unsafe { recovery.complete_result_publication(&recovery_intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        unsafe { recovery.append_recovery(State::Preparing) }.map_err(std::io::Error::other)?;
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_completion_retains_intent_until_synced_receipt_and_reopens() -> std::io::Result<()> {
        use super::{ProtectedJournal, ResultPublicationIntent};
        use std::os::unix::fs::MetadataExt;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_completion_retains_intent_until_synced_receipt_and_reopens",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let output = parent.path().join("output");
        std::fs::create_dir(&output)?;
        std::fs::write(output.join("result"), b"result image")?;
        let destination = std::fs::File::open(&output)?;
        let image = std::fs::File::open(output.join("result"))?;
        let dir_meta = destination.metadata()?;
        let image_meta = image.metadata()?;
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: journal.head_position()?.unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: dir_meta.dev(),
            destination_inode: dir_meta.ino(),
            image_device: image_meta.dev(),
            image_inode: image_meta.ino(),
        };
        assert!(
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }.is_err()
        );
        unsafe { journal.persist_result_publication_intent(&intent) }
            .map_err(std::io::Error::other)?;
        let wrong = std::fs::File::open(&root)?;
        assert!(unsafe { journal.complete_result_publication(&intent, &wrong, &image) }.is_err());
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        std::fs::write(output.join("stage"), b"unexpected staging file")?;
        assert!(
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }.is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        std::fs::remove_file(output.join("stage"))?;
        std::fs::rename(output.join("result"), output.join("original"))?;
        std::fs::write(output.join("result"), b"replacement")?;
        assert!(
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }.is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        std::fs::remove_file(output.join("result"))?;
        std::fs::rename(output.join("original"), output.join("result"))?;
        std::fs::hard_link(output.join("result"), output.join("alias"))?;
        assert!(
            unsafe { journal.complete_result_publication(&intent, &destination, &image) }.is_err()
        );
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        std::fs::remove_file(output.join("alias"))?;
        unsafe { journal.complete_result_publication(&intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        assert_eq!(journal.result_publication_intent()?, None);
        assert_eq!(journal.result_publication_receipts()?.len(), 1);
        drop(journal);
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.result_publication_receipts()?[0].intent, intent);
        unsafe { journal.complete_result_publication(&intent, &destination, &image) }
            .map_err(std::io::Error::other)?;
        assert_eq!(std::fs::read(output.join("result"))?, b"result image");
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_receipt_inventory_bounds_unrelated_root_entries() -> std::io::Result<()> {
        use super::ProtectedJournal;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_receipt_inventory_bounds_unrelated_root_entries",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        assert!(journal.result_publication_receipts()?.is_empty());
        for index in 0..2_048 {
            std::fs::write(root.join(format!("unrelated-{index}")), b"")?;
        }
        assert!(journal.result_publication_receipts().is_err());
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_receipt_inventory_enforces_count_and_total_bytes() -> std::io::Result<()> {
        use super::{ProtectedJournal, ResultPublicationIntent, ResultPublicationReceipt};
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_receipt_inventory_enforces_count_and_total_bytes",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let position = journal.head_position()?.unwrap();
        for id in 0..=1_024u32 {
            let id = format!("{id:032x}");
            let receipt = ResultPublicationReceipt {
                version: 1,
                intent: ResultPublicationIntent {
                    version: 1,
                    publication_id: id.clone(),
                    position: position.clone(),
                    staged_name: "stage".into(),
                    result_name: "result".into(),
                    destination_device: 1,
                    destination_inode: 1,
                    image_device: 1,
                    image_inode: 1,
                },
            };
            std::fs::write(
                root.join(format!("result-publication-0-{id}.json")),
                serde_json::to_vec(&receipt)?,
            )?;
        }
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(root.join(format!("result-publication-0-{:032x}.json", 1_024)))?;
        assert_eq!(journal.result_publication_receipts()?.len(), 1_024);
        for id in 0..600u32 {
            let path = root.join(format!("result-publication-0-{id:032x}.json"));
            let mut bytes = std::fs::read(&path)?;
            bytes.resize(8_000, b' ');
            std::fs::write(path, bytes)?;
        }
        assert!(journal.result_publication_receipts().is_err());
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_receipt_inventory_validates_names_history_and_file_types() -> std::io::Result<()> {
        use super::{ProtectedJournal, ResultPublicationIntent, ResultPublicationReceipt, State};
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_receipt_inventory_validates_names_history_and_file_types",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }.map_err(std::io::Error::other)?;
        let previous = journal.head_position()?.unwrap();
        unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
        let current = journal.head_position()?.unwrap();
        let make = |position, id: &str| ResultPublicationReceipt {
            version: 1,
            intent: ResultPublicationIntent {
                version: 1,
                publication_id: id.into(),
                position,
                staged_name: "stage".into(),
                result_name: "result".into(),
                destination_device: 1,
                destination_inode: 1,
                image_device: 1,
                image_inode: 1,
            },
        };
        let first = make(previous, "00000000000000000000000000000001");
        let second = make(current.clone(), "00000000000000000000000000000002");
        let name = |receipt: &ResultPublicationReceipt| {
            root.join(format!(
                "result-publication-{}-{}.json",
                receipt.intent.position.sequence, receipt.intent.publication_id
            ))
        };
        assert!(journal.result_publication_receipts()?.is_empty());
        std::fs::write(name(&second), serde_json::to_vec(&second)?)?;
        std::fs::write(name(&first), serde_json::to_vec(&first)?)?;
        assert_eq!(
            journal.result_publication_receipts()?,
            vec![first.clone(), second.clone()]
        );
        let bad = root.join("result-publication-bad.json");
        std::fs::write(&bad, serde_json::to_vec(&first)?)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(&bad)?;
        let duplicate = make(current.clone(), &first.intent.publication_id);
        std::fs::write(name(&duplicate), serde_json::to_vec(&duplicate)?)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(name(&duplicate))?;
        let mut missing = make(current, "00000000000000000000000000000003");
        missing.intent.position.sequence += 1;
        std::fs::write(name(&missing), serde_json::to_vec(&missing)?)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(name(&missing))?;
        let path = name(&second);
        std::fs::write(&path, br#"{"version":1,"version":1}"#)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::write(&path, vec![120; (super::MAX_RECORD_SIZE + 1) as usize])?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(&path)?;
        std::os::unix::fs::symlink(name(&first), &path)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(&path)?;
        std::fs::hard_link(name(&first), &path)?;
        assert!(journal.result_publication_receipts().is_err());
        std::fs::remove_file(&path)?;
        assert_eq!(journal.result_publication_receipts()?, vec![first]);
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_intent_writer_binds_head_and_preserves_existing_intent() -> std::io::Result<()> {
        use super::{ProtectedJournal, PublishError, ResultPublicationIntent, State, publish};
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_intent_writer_binds_head_and_preserves_existing_intent",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())
            .map_err(std::io::Error::other)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: journal.head_position()?.unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: 1,
            destination_inode: 1,
            image_device: 1,
            image_inode: 1,
        };
        let mut wrong = intent.clone();
        wrong.image_device = 2;
        assert!(matches!(
            unsafe { journal.persist_result_publication_intent(&wrong) },
            Err(PublishError::BeforePublication(_))
        ));
        wrong = intent.clone();
        wrong.position.sequence += 1;
        assert!(matches!(
            unsafe { journal.persist_result_publication_intent(&wrong) },
            Err(PublishError::BeforePublication(_))
        ));
        assert_eq!(journal.result_publication_intent()?, None);
        unsafe { journal.persist_result_publication_intent(&intent) }
            .map_err(std::io::Error::other)?;
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        assert!(unsafe { journal.persist_result_publication_intent(&intent) }.is_err());
        drop(journal);
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.result_publication_intent()?, Some(intent));
        assert_eq!(
            journal.head_position()?.unwrap().record.state,
            State::Preparing
        );
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_intent_writer_preserves_fault_boundaries() -> std::io::Result<()> {
        use super::{ProtectedJournal, PublishError, ResultPublicationIntent, Stage, publish};
        for fault in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            publish(&root.join("entries/00000000000000000000.json"), &record())
                .map_err(std::io::Error::other)?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let intent = ResultPublicationIntent {
                version: 1,
                publication_id: "00000000000000000000000000000001".into(),
                position: journal.head_position()?.unwrap(),
                staged_name: "stage".into(),
                result_name: "result".into(),
                destination_device: 1,
                destination_inode: 1,
                image_device: 1,
                image_inode: 1,
            };
            let result = unsafe {
                journal.persist_result_publication_intent_with(&intent, &mut |at| {
                    if at == fault {
                        Err(std::io::Error::other("injected"))
                    } else {
                        Ok(())
                    }
                })
            };
            if matches!(fault, Stage::DirectorySync | Stage::StagingSync) {
                assert!(matches!(
                    result,
                    Err(PublishError::PublishedButNotDurable(_))
                ));
                assert_eq!(journal.result_publication_intent()?, Some(intent));
            } else {
                assert!(matches!(result, Err(PublishError::BeforePublication(_))));
                assert_eq!(journal.result_publication_intent()?, None);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn result_publication_intent_observes_valid_and_rejects_bad_evidence() -> std::io::Result<()> {
        use super::{MAX_RECORD_SIZE, ProtectedJournal, ResultPublicationIntent, State, publish};
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::result_publication_intent_observes_valid_and_rejects_bad_evidence",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())
            .map_err(std::io::Error::other)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.result_publication_intent()?, None);
        let intent = ResultPublicationIntent {
            version: 1,
            publication_id: "00000000000000000000000000000001".into(),
            position: journal.head_position()?.unwrap(),
            staged_name: "stage".into(),
            result_name: "result".into(),
            destination_device: 1,
            destination_inode: 1,
            image_device: 1,
            image_inode: 1,
        };
        let path = root.join("result-publication-intent.json");
        std::fs::write(&path, serde_json::to_vec(&intent)?)?;
        assert_eq!(journal.result_publication_intent()?, Some(intent.clone()));
        let mut bad = serde_json::to_value(&intent)?;
        bad["unknown"] = serde_json::json!(true);
        std::fs::write(&path, serde_json::to_vec(&bad)?)?;
        assert!(journal.result_publication_intent().is_err());
        let mut bad = serde_json::to_value(&intent)?;
        bad["position"]["record"]["unknown"] = serde_json::json!(true);
        std::fs::write(&path, serde_json::to_vec(&bad)?)?;
        assert!(journal.result_publication_intent().is_err());
        for bytes in [
            b"{bad".as_slice(),
            br#"{"version":1,"version":1}"#.as_slice(),
        ] {
            std::fs::write(&path, bytes)?;
            assert!(journal.result_publication_intent().is_err());
        }
        std::fs::write(&path, vec![b'x'; MAX_RECORD_SIZE as usize + 1])?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::remove_dir(&path)?;
        std::os::unix::fs::symlink("entries", &path)?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::remove_file(&path)?;
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::remove_file(&path)?;
        std::fs::write(&path, serde_json::to_vec(&intent)?)?;
        std::fs::hard_link(&path, root.join("hardlink"))?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::remove_file(root.join("hardlink"))?;
        let changed = record().transition(State::Active)?;
        std::fs::write(
            root.join("entries/00000000000000000001.json"),
            serde_json::to_vec(&changed)?,
        )?;
        assert!(journal.result_publication_intent().is_err());
        std::fs::rename(&root, parent.path().join("moved"))?;
        std::fs::create_dir(&root)?;
        assert!(journal.result_publication_intent().is_err());
        run.finish()
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn authorization_rejects_replaced_entries_before_callback()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = record();
        unsafe { journal.initialize(&initial) }?;
        std::fs::rename(root.join("entries"), root.join("original-entries"))?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::copy(
            root.join("original-entries/00000000000000000000.json"),
            root.join("entries/00000000000000000000.json"),
        )?;
        let calls = Cell::new(0);
        let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert!(matches!(
            unsafe { journal.append_authorized_once(State::Active, &mut gate) },
            Err(PublishError::PublishedButNotDurable(_))
        ));
        assert_eq!(calls.get(), 0);
        assert!(unsafe { journal.append_authorized_once(State::Active, &mut gate) }.is_err());
        assert!(!root.join("transition-intent.json").exists());
        assert!(!root.join("entries/00000000000000000001.json").exists());
        assert!(
            !root
                .join("original-entries/00000000000000000001.json")
                .exists()
        );
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_shot_authorization_precedes_publication_and_never_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = record();
        unsafe { journal.initialize(&initial) }?;
        let calls = Cell::new(0);
        let mut denied = OneShotTransitionAuthorizer::new(|intent: &TransitionIntent| {
            calls.set(calls.get() + 1);
            assert_eq!(intent.previous.sequence, 0);
            assert_eq!(intent.previous.record, initial);
            assert_eq!(intent.target.sequence, 1);
            assert_eq!(intent.target.record.state, State::Active);
            assert!(!intent.recovery);
            assert!(!root.join("transition-intent.json").exists());
            assert!(!root.join("entries/00000000000000000001.json").exists());
            Err(io::Error::other("ambiguous authorization"))
        });
        assert!(matches!(
            unsafe { journal.append_authorized_once(State::Active, &mut denied) },
            Err(PublishError::PublishedButNotDurable(_))
        ));
        assert!(unsafe { journal.append_authorized_once(State::Active, &mut denied) }.is_err());
        assert_eq!(calls.get(), 1);
        assert!(journal.pending_transition()?.is_none());
        assert_eq!(journal.head()?.unwrap(), initial);
        let mut panicking =
            OneShotTransitionAuthorizer::new(|_: &TransitionIntent| -> io::Result<()> {
                panic!("authorization panic")
            });
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                journal.append_authorized_once(State::Active, &mut panicking)
            }))
            .is_err()
        );
        assert!(unsafe { journal.append_authorized_once(State::Active, &mut panicking) }.is_err());
        assert!(journal.pending_transition()?.is_none());
        let mut permitted = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| Ok(()));
        assert_eq!(
            unsafe { journal.append_authorized_once(State::Active, &mut permitted) }?.state,
            State::Active
        );
        assert!(
            unsafe { journal.append_authorized_once(State::Finalizing, &mut permitted) }.is_err()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_shot_authorization_retains_uncertain_post_ack_faults()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        for stage in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            let calls = Cell::new(0);
            let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| {
                calls.set(calls.get() + 1);
                Ok(())
            });
            let result = unsafe {
                journal.append_authorized_once_with(State::Active, &mut gate, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("record publication fault"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert!(matches!(
                result,
                Err(PublishError::PublishedButNotDurable(_))
            ));
            assert_eq!(calls.get(), 1);
            assert!(journal.pending_transition()?.is_some());
            assert!(unsafe { journal.append_authorized_once(State::Active, &mut gate) }.is_err());
            assert_eq!(calls.get(), 1);
            assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_shot_authorization_is_consumed_on_early_validation_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        let calls = Cell::new(0);
        let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert!(unsafe { journal.append_authorized_once(State::Retained, &mut gate) }.is_err());
        assert!(unsafe { journal.append_authorized_once(State::Active, &mut gate) }.is_err());
        assert_eq!(calls.get(), 0);
        assert!(journal.pending_transition()?.is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_shot_authorization_rejects_existing_or_malformed_intent()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        for malformed in [false, true] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            let previous = journal.head_position()?.unwrap();
            let intent = TransitionIntent {
                version: 1,
                previous: previous.clone(),
                target: JournalPosition {
                    sequence: previous.sequence + 1,
                    record: previous.record.transition(State::Active)?,
                },
                recovery: false,
            };
            let path = root.join("transition-intent.json");
            let bytes = if malformed {
                b"invalid intent".to_vec()
            } else {
                serde_json::to_vec(&intent)?
            };
            std::fs::write(&path, &bytes)?;
            let calls = Cell::new(0);
            let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| {
                calls.set(calls.get() + 1);
                Ok(())
            });
            assert!(matches!(
                unsafe { journal.append_authorized_once(State::Active, &mut gate) },
                Err(PublishError::PublishedButNotDurable(_))
            ));
            assert!(matches!(
                unsafe { journal.append_authorized_once(State::Active, &mut gate) },
                Err(PublishError::PublishedButNotDurable(_))
            ));
            assert_eq!(calls.get(), 0);
            assert_eq!(std::fs::read(path)?, bytes);
            assert_eq!(journal.head_position()?, Some(previous));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_shot_authorization_retains_uncertain_intent_faults()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        for stage in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            let calls = Cell::new(0);
            let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| {
                calls.set(calls.get() + 1);
                Ok(())
            });
            let result = unsafe {
                journal.append_authorized_once_with_faults(
                    State::Active,
                    &mut gate,
                    &mut |at| {
                        if at == stage {
                            Err(io::Error::other("intent publication fault"))
                        } else {
                            Ok(())
                        }
                    },
                    &mut |_| Ok(()),
                )
            };
            assert!(matches!(
                result,
                Err(PublishError::PublishedButNotDurable(_))
            ));
            assert_eq!(calls.get(), 1);
            assert_eq!(
                journal.pending_transition()?.is_some(),
                matches!(stage, Stage::DirectorySync | Stage::StagingSync)
            );
            assert_eq!(journal.head()?.unwrap().state, State::Preparing);
            assert!(unsafe { journal.append_authorized_once(State::Active, &mut gate) }.is_err());
            assert_eq!(calls.get(), 1);
            assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_transition_intent_retains_both_possible_positions()
    -> Result<(), Box<dyn std::error::Error>> {
        for (stage, expected) in [
            (Stage::Write, InterruptedTransition::Previous),
            (Stage::FileSync, InterruptedTransition::Previous),
            (Stage::Publish, InterruptedTransition::Previous),
            (Stage::DirectorySync, InterruptedTransition::Target),
            (Stage::StagingSync, InterruptedTransition::Target),
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            let error = unsafe {
                journal.append_with(State::Active, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert!(error.is_err());
            let intent = journal.pending_transition()?.expect("intent retained");
            assert_eq!(journal.inspect_pending_transition()?, Some(expected));
            assert!(unsafe { journal.append(State::Active) }.is_err());
            let mut mismatch = intent.clone();
            mismatch.target.sequence += 1;
            assert!(unsafe { journal.resolve_pending_transition(&mismatch) }.is_err());
            assert_eq!(journal.pending_transition()?, Some(intent.clone()));
            assert_eq!(
                unsafe { journal.resolve_pending_transition(&intent) }?,
                expected
            );
            assert_eq!(journal.pending_transition()?, None);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transferred_retained_journal_reconciles_interrupted_transition()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::UnixDatagram;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::transferred_retained_journal_reconciles_interrupted_transition",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for (stage, position) in [
            (Stage::Write, InterruptedTransition::Previous),
            (Stage::DirectorySync, InterruptedTransition::Target),
        ] {
            let parent = match std::env::var_os("BACKWRAP_BTRFS_TEST_PARENT") {
                Some(path) => tempfile::tempdir_in(path)?,
                None => tempfile::tempdir()?,
            };
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            let interrupted = unsafe {
                journal.append_with(State::Active, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected interrupted transition"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert!(interrupted.is_err());
            let intent = journal.pending_transition()?.expect("intent retained");
            let bundle = journal.duplicate_for_custodian()?;
            let (sender, receiver) = UnixDatagram::pair()?;
            crate::recovery_handoff::send(&sender, [41; 16], bundle.as_fds())?;
            let received = unsafe {
                crate::recovery_handoff::receive(
                    &receiver,
                    [41; 16],
                    std::time::Duration::from_secs(1),
                )
            }
            .map_err(|error| error.error)?;
            drop(bundle);
            drop(journal);
            assert_eq!(received.inspect_pending_transition()?, Some(position));
            assert_eq!(
                unsafe { ProtectedJournal::open(&root) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            // SAFETY: this fixture owns the journal, endpoints, and only writer.
            let recovered = unsafe { ProtectedJournal::adopt_retained(&root, received) }
                .map_err(|failure| failure.error)?;
            let mut mismatch = intent.clone();
            mismatch.target.sequence += 1;
            assert!(unsafe { recovered.resolve_pending_transition(&mismatch) }.is_err());
            assert_eq!(recovered.pending_transition()?, Some(intent.clone()));
            // SAFETY: the isolated interrupted operation is independently known.
            assert_eq!(
                unsafe { recovered.resolve_pending_transition(&intent) }?,
                position
            );
            assert_eq!(recovered.pending_transition()?, None);
            let expected = match position {
                InterruptedTransition::Previous => intent.previous,
                InterruptedTransition::Target => intent.target,
            };
            assert_eq!(recovered.head_position()?, Some(expected));
            assert_eq!(
                unsafe { ProtectedJournal::open(&root) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            drop(recovered);
            assert!(unsafe { ProtectedJournal::open(&root) }.is_ok());
        }
        run.finish()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn malformed_transition_intent_blocks_writes_without_being_removed()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        std::fs::write(root.join("transition-intent.json"), b"malformed")?;
        assert!(journal.pending_transition().is_err());
        assert!(matches!(
            unsafe { journal.append(State::Active) },
            Err(PublishError::PublishedButNotDurable(_))
        ));
        assert_eq!(
            std::fs::read(root.join("transition-intent.json"))?,
            b"malformed"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_recovery_rejects_replaced_root_entries_and_staging()
    -> Result<(), Box<dyn std::error::Error>> {
        for replaced in ["root", "entries", "staging", "lock"] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            assert!(
                unsafe {
                    journal.append_with(State::Active, &mut |stage| {
                        if stage == Stage::Write {
                            Err(io::Error::other("interrupted"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            let intent = journal.pending_transition()?.unwrap();
            let original = if replaced == "root" {
                root.clone()
            } else {
                root.join(replaced)
            };
            let moved = parent.path().join(format!("moved-{replaced}"));
            std::fs::rename(&original, &moved)?;
            if replaced == "lock" {
                std::fs::write(&original, b"")?;
            } else {
                std::fs::create_dir(&original)?;
            }
            if replaced == "root" {
                std::fs::create_dir(original.join("entries"))?;
                std::fs::create_dir(original.join("staging"))?;
            }
            let retained_intent = if replaced == "root" {
                moved.join("transition-intent.json")
            } else {
                root.join("transition-intent.json")
            };
            assert!(journal.pending_transition().is_err());
            assert!(unsafe { journal.resolve_pending_transition(&intent) }.is_err());
            assert!(
                retained_intent.exists(),
                "{replaced} replacement lost intent"
            );
            if replaced == "lock" {
                assert!(JournalLock::acquire(&moved).is_err());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_recovery_detects_replacement_before_unlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        assert!(
            unsafe {
                journal.append_with(State::Active, &mut |stage| {
                    if stage == Stage::Write {
                        Err(io::Error::other("interrupted"))
                    } else {
                        Ok(())
                    }
                })
            }
            .is_err()
        );
        let intent = journal.pending_transition()?.unwrap();
        let moved = parent.path().join("old-journal");
        let result = unsafe {
            journal.resolve_pending_transition_with(&intent, &mut |stage| {
                if stage == Stage::Publish {
                    std::fs::rename(&root, &moved)?;
                    std::fs::create_dir(&root)?;
                    std::fs::write(root.join("transition-intent.json"), b"replacement")?;
                }
                Ok(())
            })
        };
        assert!(result.is_err());
        assert!(moved.join("transition-intent.json").exists());
        assert_eq!(
            std::fs::read(root.join("transition-intent.json"))?,
            b"replacement"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_journal_nonregular_lock_preserves_invalid_input()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(root.join("lock").as_os_str().as_bytes())?;
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let error = match unsafe { ProtectedJournal::open(&root) } {
            Ok(_) => panic!("FIFO lock was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_recovery_reports_directory_change_after_unlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        assert!(
            unsafe {
                journal.append_with(State::Active, &mut |stage| {
                    if stage == Stage::Write {
                        Err(io::Error::other("interrupted"))
                    } else {
                        Ok(())
                    }
                })
            }
            .is_err()
        );
        let intent = journal.pending_transition()?.unwrap();
        let moved = parent.path().join("old-journal");
        let result = unsafe {
            journal.resolve_pending_transition_with(&intent, &mut |stage| {
                if stage == Stage::DirectorySync {
                    std::fs::rename(&root, &moved)?;
                    std::fs::create_dir(&root)?;
                    std::fs::write(root.join("transition-intent.json"), b"replacement")?;
                }
                Ok(())
            })
        };
        assert!(result.is_err());
        assert!(!moved.join("transition-intent.json").exists());
        assert_eq!(
            std::fs::read(root.join("transition-intent.json"))?,
            b"replacement"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncertain_intent_removal_requires_exact_fenced_absence_sync()
    -> Result<(), Box<dyn std::error::Error>> {
        for stage in [Stage::Write, Stage::DirectorySync] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            assert!(
                unsafe {
                    journal.append_with(State::Active, &mut |at| {
                        if at == stage {
                            Err(io::Error::other("record fault"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            let intent = journal.pending_transition()?.unwrap();
            let position = journal.head_position()?.unwrap();
            assert!(unsafe { journal.sync_expected_no_pending_transition(&position) }.is_err());
            let intent_path = root.join("transition-intent.json");
            let saved = std::fs::read(&intent_path)?;
            std::fs::write(&intent_path, b"malformed")?;
            assert!(unsafe { journal.sync_expected_no_pending_transition(&position) }.is_err());
            std::fs::write(&intent_path, saved)?;
            assert!(
                unsafe {
                    journal.resolve_pending_transition_with(&intent, &mut |at| {
                        if at == Stage::DirectorySync {
                            Err(io::Error::other("root sync fault"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            assert_eq!(journal.pending_transition()?, None);
            let mut wrong = position.clone();
            wrong.sequence += 1;
            assert!(unsafe { journal.sync_expected_no_pending_transition(&wrong) }.is_err());
            assert!(
                unsafe {
                    journal.sync_expected_no_pending_transition_with(&position, &mut |at| {
                        if at == Stage::StagingSync {
                            Err(io::Error::other("staging sync fault"))
                        } else {
                            Ok(())
                        }
                    })
                }
                .is_err()
            );
            let mut syncs = 0;
            assert!(
                unsafe {
                    journal.sync_expected_no_pending_transition_with(&position, &mut |at| {
                        if at == Stage::DirectorySync {
                            syncs += 1;
                            if syncs == 2 {
                                return Err(io::Error::other("root sync fault"));
                            }
                        }
                        Ok(())
                    })
                }
                .is_err()
            );
            assert_eq!(syncs, 2);
            unsafe { journal.sync_expected_no_pending_transition(&position) }?;
            assert_eq!(journal.head_position()?, Some(position));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pending_transition_rejects_malformed_and_conflicting_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        let path = root.join("transition-intent.json");
        symlink(root.join("lock"), &path)?;
        assert!(journal.pending_transition().is_err());
        assert!(unsafe { journal.append(State::Active) }.is_err());
        std::fs::remove_file(&path)?;
        std::fs::write(&path, vec![120; MAX_RECORD_SIZE as usize + 1])?;
        assert!(journal.pending_transition().is_err());
        std::fs::remove_file(&path)?;
        let previous = journal.head_position()?.unwrap();
        let mut target = previous.clone();
        target.sequence += 1;
        target.record.state = State::Active;
        let intent = TransitionIntent {
            version: 1,
            previous,
            target,
            recovery: false,
        };
        let mut value = serde_json::to_value(&intent)?;
        value
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), true.into());
        std::fs::write(&path, serde_json::to_vec(&value)?)?;
        assert!(journal.pending_transition().is_err());
        std::fs::write(&path, serde_json::to_vec(&intent)?)?;
        std::fs::write(
            root.join("entries/00000000000000000001.json"),
            serde_json::to_vec(&record().transition(State::PreparingFailed)?)?,
        )?;
        assert!(journal.inspect_pending_transition().is_err());
        assert!(unsafe { journal.resolve_pending_transition(&intent) }.is_err());
        assert!(path.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_inherited_journal_writers_cannot_publish_past_an_intent()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Arc, Barrier};
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        unsafe { journal.initialize(&record()) }?;
        let inherited = journal.lock.duplicate_for_guardian()?;
        let other = unsafe { ProtectedJournal::adopt_lock(&root, inherited) }
            .map_err(|error| error.error)?;
        let entered = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        std::thread::scope(|scope| {
            let entered_writer = entered.clone();
            let resume_writer = resume.clone();
            let writer = scope.spawn(move || unsafe {
                journal.append_with(State::Active, &mut |stage| {
                    if stage == Stage::Write {
                        entered_writer.wait();
                        resume_writer.wait();
                    }
                    Ok(())
                })
            });
            entered.wait();
            assert!(matches!(
                unsafe { other.append(State::PreparingFailed) },
                Err(PublishError::PublishedButNotDurable(_))
            ));
            assert_eq!(
                other.inspect_pending_transition().unwrap(),
                Some(InterruptedTransition::Previous)
            );
            resume.wait();
            assert!(writer.join().unwrap().is_ok());
        });
        assert_eq!(other.pending_transition()?, None);
        assert_eq!(other.head()?.unwrap().state, State::Active);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_association_rejects_mismatch_and_uncertain_publication()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::process_lifecycle::CgroupObservation;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the temporary journal paths.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = record();
        unsafe { journal.initialize(&initial) }?;
        let observation = CgroupObservation {
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            device: 42,
            inode: 99,
        };
        let identity = CgroupIdentityRecord {
            version: 1,
            transaction_id: initial.transaction_id.clone(),
            observation: observation.clone(),
        };
        assert_eq!(
            journal
                .verify_cgroup_observation(&observation)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let mut wrong_transaction = identity.clone();
        wrong_transaction.transaction_id = "other".into();
        assert!(
            journal
                .publish_cgroup_identity_with(&wrong_transaction, &mut |_| Ok(()))
                .is_err()
        );
        let mut invalid = identity.clone();
        invalid.observation.boot_id = "not-a-boot-id".into();
        assert!(
            journal
                .publish_cgroup_identity_with(&invalid, &mut |_| Ok(()))
                .is_err()
        );
        let result = journal.publish_cgroup_identity_with(&identity, &mut |stage| {
            if stage == Stage::DirectorySync {
                Err(io::Error::other("injected sync failure"))
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            result,
            Err(PublishError::PublishedButNotDurable(_))
        ));
        assert!(
            journal
                .publish_cgroup_identity_with(&identity, &mut |_| Ok(()))
                .is_err()
        );
        // Visibility alone does not resolve publication durability.
        journal.verify_cgroup_observation(&observation)?;
        let mut different_boot = observation.clone();
        different_boot.boot_id = "11234567-89ab-cdef-0123-456789abcdef".into();
        assert_eq!(
            journal
                .verify_cgroup_observation(&different_boot)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut different_inode = observation.clone();
        different_inode.inode += 1;
        assert_eq!(
            journal
                .verify_cgroup_observation(&different_inode)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut different_device = observation.clone();
        different_device.device += 1;
        assert_eq!(
            journal
                .verify_cgroup_observation(&different_device)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(
            journal
                .sync_expected_cgroup_observation_with(&different_boot, &mut |_| Ok(()))
                .is_err()
        );
        for failure in [Stage::DirectorySync, Stage::StagingSync] {
            let error = journal
                .sync_expected_cgroup_observation_with(&observation, &mut |stage| {
                    if stage == failure {
                        Err(io::Error::other("injected resync failure"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(error.to_string(), "injected resync failure");
        }
        journal.sync_expected_cgroup_observation_with(&observation, &mut |_| Ok(()))?;
        let path = root.join("cgroup-identity.json");
        std::fs::write(&path, b"{\"unexpected\":true}")?;
        assert_eq!(
            journal
                .verify_cgroup_observation(&observation)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(&path, vec![b'x'; MAX_RECORD_SIZE as usize + 1])?;
        assert_eq!(
            journal
                .verify_cgroup_observation(&observation)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_file(&path)?;
        std::os::unix::fs::symlink(root.join("lock"), &path)?;
        assert!(journal.verify_cgroup_observation(&observation).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn cgroup_association_matches_only_the_retained_live_group()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::process_lifecycle::Cgroup;
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT")
            .expect("set a delegated disposable cgroup parent");
        let first = tempfile::Builder::new()
            .prefix("backwrap-binding-a-")
            .tempdir_in(&parent)?;
        let second = tempfile::Builder::new()
            .prefix("backwrap-binding-b-")
            .tempdir_in(&parent)?;
        // SAFETY: this test exclusively owns both disposable cgroups.
        let group = unsafe { Cgroup::open(first.path()) }?;
        let other = unsafe { Cgroup::open(second.path()) }?;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: the test owns and protects this journal and cgroup.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = record();
        unsafe { journal.initialize(&initial) }?;
        let association =
            unsafe { journal.publish_cgroup_identity(&initial.transaction_id, &group) }?;
        assert_eq!(association.observation, group.observe_identity()?);
        journal.verify_cgroup_identity(&group)?;
        journal.sync_expected_cgroup_identity(&group)?;
        assert!(journal.verify_cgroup_identity(&other).is_err());
        assert!(journal.sync_expected_cgroup_identity(&other).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_resync_requires_expected_bound_sidecar_and_propagates_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        for baseline in [false, true] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: this test owns the journal paths and its single writer.
            let mut journal = unsafe { ProtectedJournal::open(&root) }?;
            let mut initial = record();
            initial.backend = Backend::BtrfsOverlay;
            unsafe { journal.initialize(&initial) }?;
            let identity = BtrfsIdentityRecord {
                version: 1,
                transaction_id: initial.transaction_id.clone(),
                name: "subvolume".into(),
                filesystem_id: [1; 16],
                tree_id: 256,
                uuid: [2; 16],
            };
            let sync = |journal: &ProtectedJournal, expected: &BtrfsIdentityRecord| {
                if baseline {
                    journal.sync_expected_baseline_identity(expected)
                } else {
                    journal.sync_expected_btrfs_identity(expected)
                }
            };
            assert_eq!(
                sync(&journal, &identity).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            let fail = &mut |stage| {
                if stage == Stage::DirectorySync {
                    Err(io::Error::other("injected publication sync failure"))
                } else {
                    Ok(())
                }
            };
            let publication = if baseline {
                journal.publish_baseline_identity_with(&identity, fail)
            } else {
                journal.publish_btrfs_identity_with(&identity, fail)
            };
            assert!(matches!(
                publication,
                Err(PublishError::PublishedButNotDurable(_))
            ));
            let mut wrong = identity.clone();
            wrong.uuid = [3; 16];
            assert_eq!(
                sync(&journal, &wrong).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            let mut invalid = identity.clone();
            invalid.tree_id = 0;
            assert_eq!(
                sync(&journal, &invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            sync(&journal, &identity)?;
            for failure in [Stage::DirectorySync, Stage::StagingSync] {
                let mut observed = Vec::new();
                let error = journal
                    .sync_expected_identity_with(&identity, baseline, &mut |stage| {
                        observed.push(stage);
                        if stage == failure {
                            Err(io::Error::other("injected identity resync failure"))
                        } else {
                            Ok(())
                        }
                    })
                    .unwrap_err();
                assert_eq!(error.to_string(), "injected identity resync failure");
                assert_eq!(
                    observed.len(),
                    if failure == Stage::DirectorySync {
                        1
                    } else {
                        2
                    }
                );
                assert_eq!(journal.head()?, Some(initial.clone()));
            }
            let name = if baseline {
                "baseline-identity.json"
            } else {
                "btrfs-identity.json"
            };
            std::fs::write(root.join(name), b"malformed")?;
            assert_eq!(
                sync(&journal, &identity).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sync_expected_head_requires_matching_valid_visible_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test owns the journal paths and its single writer.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(
            journal.sync_expected_head(&record()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        unsafe { journal.initialize(&record()) }?;
        let mut active = record();
        active.state = State::Active;
        let error = unsafe {
            journal.append_with(State::Active, &mut |stage| {
                if stage == Stage::DirectorySync {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            })
        }
        .unwrap_err();
        assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
        assert_eq!(
            journal.sync_expected_head(&record()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        journal.sync_expected_head(&active)?;
        assert_eq!(journal.head()?, Some(active.clone()));
        for failure in [Stage::DirectorySync, Stage::StagingSync] {
            let mut observed = Vec::new();
            let error = journal
                .sync_expected_head_with(&active, &mut |stage| {
                    observed.push(stage);
                    if stage == failure {
                        Err(io::Error::other("injected resync failure"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(error.to_string(), "injected resync failure");
            assert_eq!(
                observed.len(),
                if failure == Stage::DirectorySync {
                    1
                } else {
                    2
                }
            );
            assert_eq!(journal.head()?, Some(active.clone()));
        }
        std::fs::write(root.join("entries/unexpected"), b"")?;
        assert!(journal.sync_expected_head(&active).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sync_expected_position_distinguishes_repeated_records_and_retains_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the journal paths and writers.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let initial = JournalPosition {
            sequence: 0,
            record: record(),
        };
        assert!(journal.head_position()?.is_none());
        assert_eq!(
            journal.sync_expected_position(&initial).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        unsafe { journal.initialize(&initial.record) }?;
        assert_eq!(journal.head_position()?, Some(initial.clone()));
        journal.sync_expected_position(&initial)?;
        unsafe { journal.append(State::PreparingFailed) }?;
        // SAFETY: this synthetic fixture owns all recovery prerequisites.
        unsafe { journal.append_recovery(State::Preparing) }?;
        let current = JournalPosition {
            sequence: 2,
            record: initial.record.clone(),
        };
        assert_eq!(journal.head_position()?, Some(current.clone()));
        assert_eq!(
            journal.sync_expected_position(&initial).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut wrong = current.clone();
        wrong.record.transaction_id = "other".into();
        assert_eq!(
            journal.sync_expected_position(&wrong).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        for failure in [Stage::DirectorySync, Stage::StagingSync] {
            let error = journal
                .sync_expected_position_with(&current, &mut |stage| {
                    if stage == failure {
                        Err(io::Error::other("injected position sync failure"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(error.to_string(), "injected position sync failure");
            assert_eq!(journal.head_position()?, Some(current.clone()));
            assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        }
        journal.sync_expected_position(&current)?;
        assert_eq!(journal.head_position()?, Some(current));
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn baseline_identity_publication_preserves_failure_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        for stage in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: this test exclusively owns the temporary paths.
            let mut journal = unsafe { ProtectedJournal::open(&root) }?;
            let record = Record {
                version: 1,
                transaction_id: "task".into(),
                backend: Backend::BtrfsOverlay,
                state: State::Preparing,
            };
            // SAFETY: this synthetic journal is private to the test.
            unsafe { journal.initialize(&record) }?;
            let overlay = BtrfsIdentityRecord {
                version: 1,
                transaction_id: "task".into(),
                name: "overlay".into(),
                filesystem_id: [1; 16],
                tree_id: 256,
                uuid: [2; 16],
            };
            let baseline = BtrfsIdentityRecord {
                name: "baseline".into(),
                tree_id: 257,
                uuid: [3; 16],
                ..overlay.clone()
            };
            // SAFETY: synthetic identities are private to the test.
            unsafe { journal.publish_btrfs_identity(&overlay) }?;
            let error = journal
                .publish_baseline_identity_with(&baseline, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected failure"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(journal.btrfs_identity()?, overlay);
            assert_eq!(journal.head()?, Some(record));
            if matches!(stage, Stage::DirectorySync | Stage::StagingSync) {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                assert_eq!(journal.baseline_identity()?, baseline);
            } else {
                assert!(matches!(error, PublishError::BeforePublication(_)));
                assert!(!root.join("baseline-identity.json").exists());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn baseline_identity_rejects_bad_binding_and_substitution()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the temporary paths.
        let mut journal = unsafe { ProtectedJournal::open(&root) }?;
        let record = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        // SAFETY: this synthetic journal is private to the test.
        unsafe { journal.initialize(&record) }?;
        let identity = BtrfsIdentityRecord {
            version: 1,
            transaction_id: "task".into(),
            name: "baseline".into(),
            filesystem_id: [1; 16],
            tree_id: 256,
            uuid: [2; 16],
        };
        assert!(journal.baseline_identity().is_err());
        let mut invalid = identity.clone();
        invalid.transaction_id = "other".into();
        // SAFETY: mismatched synthetic identity is rejected.
        assert!(unsafe { journal.publish_baseline_identity(&invalid) }.is_err());
        // SAFETY: this synthetic identity is test-owned.
        unsafe { journal.publish_baseline_identity(&identity) }?;
        assert_eq!(journal.baseline_identity()?, identity);
        // SAFETY: duplicate publication must not replace the identity.
        assert!(unsafe { journal.publish_baseline_identity(&identity) }.is_err());
        let path = root.join("baseline-identity.json");
        std::fs::remove_file(&path)?;
        symlink(root.join("lock"), &path)?;
        assert!(journal.baseline_identity().is_err());
        std::fs::remove_file(&path)?;
        std::fs::write(&path, vec![120; MAX_RECORD_SIZE as usize + 1])?;
        assert!(journal.baseline_identity().is_err());
        std::fs::write(&path, b"{\"version\":1,\"unknown\":true}")?;
        assert!(journal.baseline_identity().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn btrfs_sidecar_failures_preserve_publication_state() -> Result<(), Box<dyn std::error::Error>>
    {
        for stage in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
            Stage::StagingSync,
        ] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: this test exclusively owns the temporary paths.
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let record = Record {
                version: 1,
                transaction_id: "task".into(),
                backend: Backend::Btrfs,
                state: State::Preparing,
            };
            // SAFETY: this synthetic journal is private to the test.
            unsafe { journal.initialize(&record) }?;
            let identity = BtrfsIdentityRecord {
                version: 1,
                transaction_id: "task".into(),
                name: "volume".into(),
                filesystem_id: [1; 16],
                tree_id: 256,
                uuid: [2; 16],
            };
            let error = journal
                .publish_btrfs_identity_with(&identity, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected failure"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            if matches!(stage, Stage::DirectorySync | Stage::StagingSync) {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                assert_eq!(journal.btrfs_identity()?, identity);
            } else {
                assert!(matches!(error, PublishError::BeforePublication(_)));
                assert!(!root.join("btrfs-identity.json").exists());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn btrfs_sidecar_is_bounded_bound_and_never_replaced() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the temporary paths.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let record = Record {
            version: 1,
            transaction_id: "task".into(),
            backend: Backend::Btrfs,
            state: State::Preparing,
        };
        // SAFETY: this synthetic journal is private to the test.
        unsafe { journal.initialize(&record) }?;
        let identity = BtrfsIdentityRecord {
            version: 1,
            transaction_id: "task".into(),
            name: "volume".into(),
            filesystem_id: [1; 16],
            tree_id: 256,
            uuid: [2; 16],
        };
        let mut invalid = identity.clone();
        for name in ["", ".", "..", "../escape", "nested/name"] {
            invalid.name = name.into();
            // SAFETY: validation rejects the malformed synthetic record.
            assert!(unsafe { journal.publish_btrfs_identity(&invalid) }.is_err());
        }
        invalid = identity.clone();
        invalid.transaction_id = "other".into();
        // SAFETY: mismatched journal binding is rejected.
        assert!(unsafe { journal.publish_btrfs_identity(&invalid) }.is_err());
        // SAFETY: this synthetic identity and journal are test-owned.
        unsafe { journal.publish_btrfs_identity(&identity) }?;
        assert_eq!(journal.btrfs_identity()?, identity);
        // SAFETY: duplicate publication must not replace the record.
        assert!(unsafe { journal.publish_btrfs_identity(&identity) }.is_err());
        let path = root.join("btrfs-identity.json");
        std::fs::remove_file(&path)?;
        symlink(root.join("lock"), &path)?;
        assert!(journal.btrfs_identity().is_err());
        std::fs::remove_file(&path)?;
        std::fs::write(&path, vec![b'x'; MAX_RECORD_SIZE as usize + 1])?;
        assert!(journal.btrfs_identity().is_err());
        std::fs::write(&path, b"{\"version\":1,\"unknown\":true}")?;
        assert!(journal.btrfs_identity().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_excludes_other_cooperating_writers_and_rejects_symlink() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("lock");
        std::fs::write(&path, b"")?;
        let first = JournalLock::acquire(&path)?;
        assert!(JournalLock::acquire(&path).is_err());
        let alias = directory.path().join("alias");
        symlink(&path, &alias)?;
        assert!(JournalLock::acquire(&alias).is_err());
        drop(first);
        // A concurrently forked child can briefly retain the close-on-exec
        // descriptor until exec completes, so wait boundedly for its release.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let _second = loop {
            match JournalLock::acquire(&path) {
                Ok(lock) => break lock,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        };
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guardian_adoption_preserves_lock_and_rejects_mismatched_paths() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the private journal paths.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let record = Record {
            version: 1,
            transaction_id: "guardian".into(),
            backend: Backend::BtrfsOverlay,
            state: State::Preparing,
        };
        unsafe { journal.initialize(&record) }.unwrap();
        let lock = journal.duplicate_lock_for_guardian()?;
        drop(journal);
        let other = parent.path().join("other");
        std::fs::create_dir(&other)?;
        std::fs::create_dir(other.join("entries"))?;
        std::fs::create_dir(other.join("staging"))?;
        std::fs::write(other.join("lock"), b"")?;
        // SAFETY: the mismatch must return the original still-locked descriptor.
        let failed = match unsafe { ProtectedJournal::adopt_lock(&other, lock) } {
            Ok(_) => panic!("mismatched journal lock accepted"),
            Err(error) => error,
        };
        assert_eq!(failed.error.kind(), io::ErrorKind::InvalidData);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        // SAFETY: this descriptor originated from the same protected journal.
        let adopted = unsafe { ProtectedJournal::adopt_lock(&root, failed.lock) }.unwrap();
        assert_eq!(adopted.head()?.unwrap(), record);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        drop(adopted);
        // A concurrent fork may briefly retain the close-on-exec lock.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match unsafe { ProtectedJournal::open(&root) } {
                Ok(_) => break,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guardian_duplicate_retains_lock_after_original_is_dropped() -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("lock");
        std::fs::write(&path, b"")?;
        let original = JournalLock::acquire(&path)?;
        let guardian = original.duplicate_for_guardian()?;
        // SAFETY: F_GETFD only reads flags on the live duplicated descriptor.
        let flags = unsafe { libc::fcntl(guardian.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        drop(original);
        assert!(JournalLock::acquire(&path).is_err());
        drop(guardian);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match JournalLock::acquire(&path) {
                Ok(_) => break,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guardian_process_retains_lock_after_owner_is_killed() -> io::Result<()> {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        const MODE: &str = "BACKWRAP_JOURNAL_GUARDIAN_MODE";
        const FD: &str = "BACKWRAP_JOURNAL_GUARDIAN_FD";
        const TEST: &str =
            "transaction_record::tests::guardian_process_retains_lock_after_owner_is_killed";
        match std::env::var(MODE).as_deref() {
            Ok("guardian") => {
                let fd: i32 = std::env::var(FD).unwrap().parse().unwrap();
                // SAFETY: this dedicated child inherited exactly this lock fd.
                let guardian = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
                std::io::stderr().write_all(b"G")?;
                let mut release = [0];
                let control: i32 = std::env::var("BACKWRAP_JOURNAL_CONTROL_FD")
                    .unwrap()
                    .parse()
                    .unwrap();
                // SAFETY: the dedicated control pipe was inherited from the parent.
                let result = unsafe { libc::read(control, release.as_mut_ptr().cast(), 1) };
                assert_eq!(result, 1);
                drop(guardian);
                return Ok(());
            }
            Ok("owner") => {
                let path = std::env::var_os("BACKWRAP_JOURNAL_GUARDIAN_PATH").unwrap();
                let lock = JournalLock::acquire(Path::new(&path))?;
                let inherited = lock.duplicate_for_guardian()?;
                let fd = inherited.as_raw_fd();
                let control: i32 = std::env::var("BACKWRAP_JOURNAL_CONTROL_FD")
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut command = Command::new(std::env::current_exe()?);
                command
                    .args(["--exact", TEST, "--nocapture"])
                    .env(MODE, "guardian")
                    .env(FD, fd.to_string())
                    .stdin(Stdio::inherit())
                    .stderr(Stdio::inherit());
                // SAFETY: only the dedicated child copy is made inheritable.
                unsafe {
                    command.pre_exec(move || {
                        for fd in [fd, control] {
                            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                                return Err(io::Error::last_os_error());
                            }
                        }
                        Ok(())
                    });
                }
                let _guardian = command.spawn()?;
                std::thread::sleep(std::time::Duration::from_secs(30));
                return Ok(());
            }
            _ => {}
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("lock");
        std::fs::write(&path, b"")?;
        let (control, mut release) = std::os::unix::net::UnixStream::pair()?;
        let control_fd = control.as_raw_fd();
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["--exact", TEST, "--nocapture"])
            .env(MODE, "owner")
            .env("BACKWRAP_JOURNAL_GUARDIAN_PATH", &path)
            .env("BACKWRAP_JOURNAL_CONTROL_FD", control_fd.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: only the dedicated child copy is made inheritable.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(control_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut owner = command.spawn()?;
        drop(control);
        let mut marker = [0];
        owner.stderr.as_mut().unwrap().read_exact(&mut marker)?;
        assert_eq!(marker, *b"G");
        owner.kill()?;
        owner.wait()?;
        assert!(JournalLock::acquire(&path).is_err());
        release.write_all(b"X")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match JournalLock::acquire(&path) {
                Ok(_) => break,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_excludes_another_process() -> io::Result<()> {
        const CHILD: &str = "BACKWRAP_JOURNAL_LOCK_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            assert!(JournalLock::acquire(Path::new(&path)).is_err());
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("lock");
        std::fs::write(&path, b"")?;
        let _held = JournalLock::acquire(&path)?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "transaction_record::tests::lock_excludes_another_process",
            ])
            .env(CHILD, &path)
            .status()?;
        assert!(status.success());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_guard_can_publish_without_replacing_existing_entry()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let lock_path = directory.path().join("lock");
        let first = directory.path().join("initial.json");
        let entry = directory.path().join("entry.json");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        let initial = record();
        publish(&first, &initial)?;
        // SAFETY: the test exclusively owns the lock and journal.
        let active = unsafe { lock.publish_next(&entry, &read(&first)?, State::Active) }?;
        assert_eq!(read(&entry)?, active);
        // SAFETY: the same sole writer verifies no replacement occurs.
        assert!(unsafe { lock.publish_next(&entry, &initial, State::Active) }.is_err());
        assert_eq!(read(&entry)?, active);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lock_guard_can_publish_recovery_from_failed_durable_head()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let lock_path = directory.path().join("lock");
        let initial_path = directory.path().join("initial.json");
        let failed_path = directory.path().join("failed.json");
        let recovered_path = directory.path().join("recovered.json");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        publish(&initial_path, &record())?;
        // SAFETY: the test owns the journal and supplies the durable head.
        let failed = unsafe {
            lock.publish_next(&failed_path, &read(&initial_path)?, State::PreparingFailed)
        }?;
        // SAFETY: no process or storage exists in this isolated validator test.
        let recovered = unsafe {
            lock.publish_recovery(&recovered_path, &read(&failed_path)?, State::Preparing)
        }?;
        assert_eq!(read(&failed_path)?, failed);
        assert_eq!(read(&recovered_path)?, recovered);
        Ok(())
    }

    fn record() -> Record {
        Record {
            version: 1,
            transaction_id: "tx-1".into(),
            backend: Backend::Btrfs,
            state: State::Preparing,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovers_only_contiguous_valid_protected_journals() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        assert_eq!(lock.discover_head(&journal)?, None);
        let initial_path = journal.join("00000000000000000000.json");
        let next_path = journal.join("00000000000000000001.json");
        publish(&initial_path, &record())?;
        assert_eq!(lock.discover_head(&journal)?, Some(record()));
        // SAFETY: this test owns the journal and supplies its actual head.
        let active = unsafe { lock.publish_next(&next_path, &record(), State::Active) }?;
        assert_eq!(lock.discover_head(&journal)?, Some(active));
        std::fs::rename(&next_path, journal.join("00000000000000000002.json"))?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_file(journal.join("00000000000000000002.json"))?;
        symlink(&initial_path, &next_path)?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_file(&next_path)?;
        std::fs::write(
            &next_path,
            br#"{"version":1,"transaction_id":"other","backend":"btrfs","state":"active"}"#,
        )?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_file(&next_path)?;
        std::fs::write(journal.join("unexpected"), b"")?;
        assert!(lock.discover_head(&journal).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovery_validates_recovery_edges_without_authorizing_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        let initial = journal.join("00000000000000000000.json");
        let failed = journal.join("00000000000000000001.json");
        let recovered = journal.join("00000000000000000002.json");
        publish(&initial, &record())?;
        // SAFETY: this test owns the journal and creates no real storage.
        let failure = unsafe { lock.publish_next(&failed, &record(), State::PreparingFailed) }?;
        // SAFETY: this only exercises the format on a test-owned journal.
        let head = unsafe { lock.publish_recovery(&recovered, &failure, State::Preparing) }?;
        assert_eq!(lock.discover_head(&journal)?, Some(head));
        std::fs::write(
            &recovered,
            br#"{"version":1,"transaction_id":"tx-1","backend":"overlay","state":"preparing"}"#,
        )?;
        assert!(lock.discover_head(&journal).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovery_rejects_nonregular_and_malformed_entries() -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        let entry = journal.join("00000000000000000000.json");
        std::fs::create_dir(&entry)?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_dir(&entry)?;
        let name = std::ffi::CString::new(entry.as_os_str().as_bytes()).unwrap();
        // SAFETY: this creates a FIFO only in the private temporary directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_file(&entry)?;
        std::fs::write(&entry, vec![0_u8; MAX_RECORD_SIZE as usize + 1])?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::write(&entry, b"{")?;
        assert!(lock.discover_head(&journal).is_err());
        std::fs::remove_file(&entry)?;
        std::fs::write(journal.join("é0000000000000000000.json"), b"")?;
        assert!(lock.discover_head(&journal).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovery_enforces_entry_count_limit() -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        let initial = journal.join("00000000000000000000.json");
        publish(&initial, &record())?;
        for index in 1..MAX_JOURNAL_ENTRIES {
            std::fs::hard_link(&initial, journal.join(format!("{index:020}.json")))?;
        }
        // Ten thousand entries pass the count limit and fail the invalid edge.
        assert_eq!(
            lock.discover_head(&journal).unwrap_err().to_string(),
            "invalid journal transition"
        );
        std::fs::hard_link(
            &initial,
            journal.join(format!("{MAX_JOURNAL_ENTRIES:020}.json")),
        )?;
        assert_eq!(
            lock.discover_head(&journal).unwrap_err().to_string(),
            "journal entry limit exceeded"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn append_uses_discovered_head_and_refuses_corrupt_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        // SAFETY: this test owns all paths and creates no actual storage.
        assert!(unsafe { lock.append_discovered(&journal, State::Active) }.is_err());
        publish(&journal.join("00000000000000000000.json"), &record())?;
        // SAFETY: the test controls the journal and operation evidence.
        let active = unsafe { lock.append_discovered(&journal, State::Active) }?;
        assert_eq!(lock.discover_head(&journal)?, Some(active));
        // SAFETY: an invalid transition cannot publish a record.
        assert!(unsafe { lock.append_discovered(&journal, State::RolledBack) }.is_err());
        assert!(!journal.join("00000000000000000002.json").exists());
        std::fs::write(journal.join("unexpected"), b"")?;
        // SAFETY: malformed journal is rejected before publication.
        assert!(unsafe { lock.append_discovered(&journal, State::Finalizing) }.is_err());
        assert!(!journal.join("00000000000000000002.json").exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_append_requires_discovered_failed_head() -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let journal = parent.path().join("journal");
        std::fs::create_dir(&journal)?;
        let lock_path = parent.path().join("lock");
        std::fs::write(&lock_path, b"")?;
        let lock = JournalLock::acquire(&lock_path)?;
        // SAFETY: this test owns the journal and creates no real storage.
        assert!(unsafe { lock.append_discovered_recovery(&journal, State::Preparing) }.is_err());
        publish(&journal.join("00000000000000000000.json"), &record())?;
        // SAFETY: invalid recovery is rejected before publication.
        assert!(unsafe { lock.append_discovered_recovery(&journal, State::Preparing) }.is_err());
        // SAFETY: this test controls the journal and represents no real operation.
        unsafe { lock.append_discovered(&journal, State::PreparingFailed) }?;
        // SAFETY: no processes or storage exist in this isolated test.
        let recovered = unsafe { lock.append_discovered_recovery(&journal, State::Preparing) }?;
        assert_eq!(lock.discover_head(&journal)?, Some(recovered));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn journal_head_rejects_replaced_root_or_entries() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())
            .map_err(io::Error::other)?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert_eq!(journal.head()?, Some(record()));
        assert_eq!(journal.head()?, Some(record()));
        std::fs::rename(root.join("entries"), root.join("old-entries"))?;
        std::fs::create_dir(root.join("entries"))?;
        assert!(journal.head().is_err());
        assert!(journal.head_position().is_err());
        assert_eq!(discover_journal(&root.join("entries"))?, None);
        std::fs::remove_dir(root.join("entries"))?;
        std::fs::rename(root.join("old-entries"), root.join("entries"))?;
        assert_eq!(journal.head()?, Some(record()));
        std::fs::rename(&root, parent.path().join("old-root"))?;
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        assert!(journal.head().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a disposable guest with mount namespace privileges"]
    fn pinned_journal_rejects_cross_namespace_and_bind_substitution() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let inherited = unsafe { ProtectedJournal::open(&root) }?;
        assert!(inherited.head()?.is_none());
        let _namespace = crate::overlay_mount::PrivateMountNamespace::enter()?;
        assert!(inherited.head().is_err());
        let lock = inherited.duplicate_lock_for_guardian()?;
        let journal = unsafe { ProtectedJournal::adopt_lock(&root, lock) }
            .map_err(|failure| failure.error)?;
        assert!(journal.head()?.is_none());
        rustix::mount::mount_bind(root.join("entries"), root.join("entries"))?;
        assert!(journal.head().is_err());
        rustix::mount::unmount(root.join("entries"), rustix::mount::UnmountFlags::empty())?;
        assert!(journal.head()?.is_none());
        rustix::mount::mount_bind(&root, &root)?;
        assert!(journal.head().is_err());
        rustix::mount::unmount(&root, rustix::mount::UnmountFlags::empty())?;
        assert!(journal.head()?.is_none());
        eprintln!("PINNED_JOURNAL_NAMESPACE_AND_BIND=passed");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_journal_head_rejects_nonregular_and_malformed_entries() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let entry = root.join("entries/00000000000000000000.json");
        std::os::unix::fs::symlink("/dev/null", &entry)?;
        assert!(journal.head().is_err());
        std::fs::remove_file(&entry)?;
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(entry.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(journal.head().is_err());
        std::fs::remove_file(&entry)?;
        std::fs::write(&entry, b"invalid")?;
        assert!(journal.head().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn adoption_failure_after_entry_pin_retains_lock() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::adoption_failure_after_entry_pin_retains_lock",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let lock = journal.duplicate_lock_for_guardian()?;
        std::fs::rename(root.join("staging"), root.join("old-staging"))?;
        symlink("old-staging", root.join("staging"))?;
        let failure = match unsafe { ProtectedJournal::adopt_lock(&root, lock) } {
            Ok(_) => panic!("symlinked staging unexpectedly adopted"),
            Err(error) => error,
        };
        drop(journal);
        std::fs::remove_file(root.join("staging"))?;
        std::fs::rename(root.join("old-staging"), root.join("staging"))?;
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        drop(failure);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_ok());
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn custodian_descriptor_bundle_retains_lock_and_rejects_replaced_paths() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::custodian_descriptor_bundle_retains_lock_and_rejects_replaced_paths",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let descriptors = journal.duplicate_for_custodian()?;
        let [root_fd, entries_fd, staging_fd, lock_fd] = descriptors.as_fds();
        assert!(crate::overlay_mount::same_live_directory(
            &root_fd,
            &journal.root_fd
        )?);
        assert!(crate::overlay_mount::same_live_directory(
            &entries_fd,
            &journal.entries_fd
        )?);
        assert!(crate::overlay_mount::same_live_directory(
            &staging_fd,
            &journal.staging_fd
        )?);
        assert!(
            std::fs::File::from(lock_fd.try_clone_to_owned()?)
                .metadata()?
                .is_file()
        );
        std::fs::rename(root.join("entries"), root.join("old-entries"))?;
        std::fs::create_dir(root.join("entries"))?;
        assert!(journal.duplicate_for_custodian().is_err());
        std::fs::remove_dir(root.join("entries"))?;
        std::fs::rename(root.join("old-entries"), root.join("entries"))?;
        drop(journal);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        drop(descriptors);
        assert!(unsafe { ProtectedJournal::open(&root) }.is_ok());
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_bundle_adoption_rejects_replacements_and_preserves_lock() -> io::Result<()> {
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::retained_bundle_adoption_rejects_replacements_and_preserves_lock",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for component in ["root", "entries", "staging", "lock"] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }.map_err(io::Error::other)?;
            let bundle = journal.duplicate_for_custodian()?;
            drop(journal);

            let path = if component == "root" {
                root.clone()
            } else {
                root.join(component)
            };
            let saved = parent.path().join("saved");
            std::fs::rename(&path, &saved)?;
            if component == "lock" {
                std::fs::write(&path, b"")?;
            } else {
                std::fs::create_dir(&path)?;
                if component == "root" {
                    std::fs::create_dir(path.join("entries"))?;
                    std::fs::create_dir(path.join("staging"))?;
                    std::fs::write(path.join("lock"), b"")?;
                }
            }
            let failure = match unsafe { ProtectedJournal::adopt_retained(&root, bundle) } {
                Ok(_) => panic!("replacement {component} unexpectedly adopted"),
                Err(failure) => *failure,
            };
            if component == "root" {
                std::fs::remove_file(path.join("lock"))?;
                std::fs::remove_dir(path.join("entries"))?;
                std::fs::remove_dir(path.join("staging"))?;
            }
            if component == "lock" {
                std::fs::remove_file(&path)?;
            } else {
                std::fs::remove_dir(&path)?;
            }
            std::fs::rename(&saved, &path)?;
            assert_eq!(
                unsafe { ProtectedJournal::open(&root) }
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            let recovered = unsafe { ProtectedJournal::adopt_retained(&root, failure.bundle) }
                .map_err(|failure| failure.error)?;
            assert_eq!(recovered.head()?, Some(record()));
            assert_eq!(
                unsafe { recovered.append(State::Active) }
                    .map_err(io::Error::other)?
                    .state,
                State::Active
            );
            drop(recovered);
            assert!(unsafe { ProtectedJournal::open(&root) }.is_ok());
        }
        run.finish()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_descriptors_inspect_interrupted_positions_and_reject_bad_evidence() -> io::Result<()>
    {
        for stage in [Stage::Write, Stage::DirectorySync] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }.map_err(io::Error::other)?;
            let descriptors = journal.duplicate_for_custodian()?;
            assert_eq!(descriptors.inspect_pending_transition()?, None);
            let mut gate = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| Ok(()));
            let result = unsafe {
                journal.append_authorized_once_with(State::Active, &mut gate, &mut |at| {
                    if at == stage {
                        Err(io::Error::other("injected publication failure"))
                    } else {
                        Ok(())
                    }
                })
            };
            assert!(result.is_err());
            let expected = if stage == Stage::Write {
                InterruptedTransition::Previous
            } else {
                InterruptedTransition::Target
            };
            let intent_path = root.join("transition-intent.json");
            let original_intent = std::fs::read(&intent_path)?;
            let entries_before = std::fs::read_dir(root.join("entries"))?
                .map(|entry| {
                    let entry = entry?;
                    Ok((entry.file_name(), std::fs::read(entry.path())?))
                })
                .collect::<io::Result<std::collections::BTreeMap<_, _>>>()?;
            assert_eq!(descriptors.inspect_pending_transition()?, Some(expected));
            assert_eq!(std::fs::read(&intent_path)?, original_intent);
            let entries_after = std::fs::read_dir(root.join("entries"))?
                .map(|entry| {
                    let entry = entry?;
                    Ok((entry.file_name(), std::fs::read(entry.path())?))
                })
                .collect::<io::Result<std::collections::BTreeMap<_, _>>>()?;
            assert_eq!(entries_before, entries_after);
            let mut conflict: TransitionIntent =
                serde_json::from_slice(&original_intent).map_err(io::Error::other)?;
            conflict.previous.record.transaction_id = "other".into();
            conflict.target.record.transaction_id = "other".into();
            conflict.validate()?;
            std::fs::write(
                &intent_path,
                serde_json::to_vec(&conflict).map_err(io::Error::other)?,
            )?;
            assert_eq!(
                descriptors.inspect_pending_transition().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            std::fs::write(&intent_path, &original_intent)?;
            drop(journal);
            let moved = parent.path().join("moved");
            std::fs::rename(&root, &moved)?;
            std::fs::create_dir(&root)?;
            assert_eq!(descriptors.inspect_pending_transition()?, Some(expected));
            let intent = moved.join("transition-intent.json");
            std::fs::write(&intent, b"invalid")?;
            assert_eq!(
                descriptors.inspect_pending_transition().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            std::fs::write(&intent, vec![b'x'; MAX_RECORD_SIZE as usize + 1])?;
            assert_eq!(
                descriptors.inspect_pending_transition().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            std::fs::remove_file(&intent)?;
            std::fs::create_dir(&intent)?;
            assert_eq!(
                descriptors.inspect_pending_transition().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            std::fs::remove_dir(&intent)?;
            std::os::unix::fs::symlink("entries", &intent)?;
            assert!(descriptors.inspect_pending_transition().is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_journal_pairs_fixed_lock_and_entries() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        publish(&root.join("entries/00000000000000000000.json"), &record())?;
        // SAFETY: this test exclusively controls the temporary directory.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        // SAFETY: both handles refer to the same test-owned protected root.
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        assert_eq!(journal.head()?, Some(record()));
        // SAFETY: the test creates no actual storage and controls the root.
        let active = unsafe { journal.append(State::Active) }?;
        assert_eq!(journal.head()?, Some(active));
        drop(journal);
        let alias = parent.path().join("alias");
        symlink(&root, &alias)?;
        // SAFETY: this test controls the alias and expects rejection.
        assert!(unsafe { ProtectedJournal::open(&alias) }.is_err());
        // SAFETY: this test controls the alias and expects rejection.
        assert!(unsafe { ProtectedJournal::open(&alias.join(".")) }.is_err());
        // SAFETY: this test controls the alias and expects rejection.
        assert!(
            unsafe { ProtectedJournal::open(Path::new(&format!("{}/", alias.display()))) }.is_err()
        );
        std::fs::remove_dir_all(root.join("entries"))?;
        symlink(parent.path(), root.join("entries"))?;
        // SAFETY: this test controls the alias and expects rejection.
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_journal_rejects_relative_root() {
        // SAFETY: rejection occurs before the relative path is accessed.
        let error = unsafe { ProtectedJournal::open(Path::new("journal")) }
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("absolute"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a disposable user and mount namespace"]
    fn protected_journal_rejects_bind_alias_staging() -> io::Result<()> {
        use std::process::Command;
        if std::env::var_os("BACKWRAP_JOURNAL_BIND_CHILD").is_none() {
            let status = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount", "--fork"])
                .env("BACKWRAP_JOURNAL_BIND_CHILD", "1")
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "transaction_record::tests::protected_journal_rejects_bind_alias_staging",
                    "--ignored",
                ])
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        rustix::mount::mount_change(
            "/",
            rustix::mount::MountPropagationFlags::PRIVATE
                | rustix::mount::MountPropagationFlags::REC,
        )?;
        rustix::mount::mount_bind(root.join("entries"), root.join("staging"))?;
        // SAFETY: this test owns the disposable namespace and root.
        assert!(unsafe { ProtectedJournal::open(&root) }.is_err());
        rustix::mount::unmount(root.join("staging"), rustix::mount::UnmountFlags::empty())?;
        for component in ["entries", "staging"] {
            rustix::mount::mount_bind(&root, root.join(component))?;
            // SAFETY: this test owns the disposable namespace and root.
            let error = unsafe { ProtectedJournal::open(&root) }
                .err()
                .expect("root alias must be rejected");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("root must not alias"));
            rustix::mount::unmount(root.join(component), rustix::mount::UnmountFlags::empty())?;
        }
        // SAFETY: all aliases are removed and this test owns the root.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        assert!(journal.head()?.is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_journal_initializes_only_empty_valid_directory()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("journal");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("entries"))?;
        std::fs::create_dir(root.join("staging"))?;
        std::fs::write(root.join("lock"), b"")?;
        // SAFETY: this test exclusively owns the temporary root.
        let journal = unsafe { ProtectedJournal::open(&root) }?;
        let mut invalid = record();
        invalid.state = State::Active;
        // SAFETY: invalid initial state is rejected before publication.
        assert!(unsafe { journal.initialize(&invalid) }.is_err());
        assert_eq!(journal.head()?, None);
        // SAFETY: no actual transaction exists in this isolated test.
        unsafe { journal.initialize(&record()) }?;
        assert_eq!(journal.head()?, Some(record()));
        std::fs::write(root.join("staging/interrupted"), b"partial")?;
        assert_eq!(journal.head()?, Some(record()));
        // SAFETY: duplicate initialization is rejected without replacement.
        assert!(unsafe { journal.initialize(&record()) }.is_err());
        assert_eq!(journal.head()?, Some(record()));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_staging_preserves_a_discoverable_journal()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "BACKWRAP_JOURNAL_CRASH_STAGE";
        if let Some(stage) = std::env::var_os(CHILD) {
            let root =
                std::path::PathBuf::from(std::env::var_os("BACKWRAP_JOURNAL_CRASH_ROOT").unwrap());
            let stage = stage.to_string_lossy();
            let _ = publish_record_staged(
                &root.join("entries/00000000000000000000.json"),
                &root.join("staging"),
                &record(),
                &mut |at| {
                    let hit = match at {
                        Stage::Write => "write",
                        Stage::FileSync => "sync",
                        Stage::Publish => "publish",
                        Stage::DirectorySync => "directory-sync",
                        Stage::StagingSync => "staging-sync",
                    };
                    if hit == stage {
                        std::process::exit(42);
                    }
                    Ok(())
                },
            );
            panic!("crash stage was not reached");
        }
        for stage in ["write", "sync", "publish", "directory-sync", "staging-sync"] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let status = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "transaction_record::tests::interrupted_staging_preserves_a_discoverable_journal"])
                .env(CHILD, stage)
                .env("BACKWRAP_JOURNAL_CRASH_ROOT", &root)
                .status()?;
            assert_eq!(status.code(), Some(42));
            // SAFETY: the terminated child is the only former writer.
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let expected = if stage == "directory-sync" || stage == "staging-sync" {
                Some(record())
            } else {
                None
            };
            assert_eq!(journal.head()?, expected);
            if expected.is_none() {
                assert!(std::fs::read_dir(root.join("staging"))?.next().is_some());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_authorized_writer_keeps_intent_until_explicit_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let Some(child) = self.0.as_mut() else { return };
                if let Err(error) = child.kill() {
                    eprintln!("failed to kill journal writer during cleanup: {error}");
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) => return,
                        Err(error) => {
                            eprintln!("failed to reap journal writer during cleanup: {error}");
                            return;
                        }
                        Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    }
                }
                eprintln!("journal writer cleanup timed out");
            }
        }
        const CHILD: &str = "BACKWRAP_AUTHORIZED_CRASH_STAGE";
        const ROOT: &str = "BACKWRAP_AUTHORIZED_CRASH_ROOT";
        if let Some(stage) = std::env::var_os(CHILD) {
            let root = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
            // SAFETY: this isolated child is the only writer of its temporary journal.
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let mut authorizer = OneShotTransitionAuthorizer::new(|_: &TransitionIntent| Ok(()));
            let selected = stage.to_string_lossy();
            let mut crash = |at| {
                let name = match at {
                    Stage::Write => "write",
                    Stage::FileSync => "sync",
                    Stage::Publish => "publish",
                    Stage::DirectorySync => "directory-sync",
                    Stage::StagingSync => "staging-sync",
                };
                if name == selected {
                    std::process::exit(42);
                }
                Ok(())
            };
            // SAFETY: the parent creates a private journal and waits for this child.
            let _ = unsafe {
                journal.append_authorized_once_with_faults(
                    State::Active,
                    &mut authorizer,
                    &mut |_| Ok(()),
                    &mut crash,
                )
            };
            panic!("crash stage was not reached");
        }

        for stage in ["write", "sync", "publish", "directory-sync", "staging-sync"] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            let initial = record();
            {
                // SAFETY: the temporary journal has no competing writers.
                let journal = unsafe { ProtectedJournal::open(&root) }?;
                // SAFETY: this fixture has not previously initialized the journal.
                unsafe { journal.initialize(&initial) }?;
            }
            let mut child = ChildGuard(Some(std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "transaction_record::tests::interrupted_authorized_writer_keeps_intent_until_explicit_recovery",
                ])
                .env(CHILD, stage)
                .env(ROOT, &root)
                .spawn()?));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let status = loop {
                if let Some(status) = child.0.as_mut().expect("child retained").try_wait()? {
                    child.0 = None;
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::other("journal writer did not exit").into());
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            };
            assert_eq!(status.code(), Some(42), "{stage}");

            // SAFETY: the child has exited and is the only former writer.
            let journal = unsafe { ProtectedJournal::open(&root) }?;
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
            let position = if matches!(stage, "directory-sync" | "staging-sync") {
                InterruptedTransition::Target
            } else {
                InterruptedTransition::Previous
            };
            assert_eq!(
                journal.pending_transition()?.as_ref(),
                Some(&expected),
                "{stage}"
            );
            assert_eq!(
                journal.inspect_pending_transition()?,
                Some(position),
                "{stage}"
            );
            let mut mismatch = expected.clone();
            mismatch.target.record.transaction_id = "other".into();
            // SAFETY: no writer survives; a mismatched intent must not be removed.
            assert!(unsafe { journal.resolve_pending_transition(&mismatch) }.is_err());
            assert_eq!(journal.pending_transition()?.as_ref(), Some(&expected));
            // SAFETY: the sole child writer is reaped and the fixture owns the journal.
            assert_eq!(
                unsafe { journal.resolve_pending_transition(&expected) }?,
                position
            );
            assert!(journal.pending_transition()?.is_none());
            assert_eq!(
                journal.head_position()?,
                Some(match position {
                    InterruptedTransition::Previous => expected.previous,
                    InterruptedTransition::Target => expected.target,
                })
            );
        }
        Ok(())
    }

    #[test]
    fn staging_sync_failure_reports_published_but_not_durable()
    -> Result<(), Box<dyn std::error::Error>> {
        let parent = tempfile::tempdir()?;
        let entries = parent.path().join("entries");
        let staging = parent.path().join("staging");
        std::fs::create_dir(&entries)?;
        std::fs::create_dir(&staging)?;
        let target = entries.join("00000000000000000000.json");
        let error = publish_record_staged(&target, &staging, &record(), &mut |stage| {
            if stage == Stage::StagingSync {
                Err(io::Error::other("injected staging sync failure"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
        assert_eq!(read(&target)?, record());
        Ok(())
    }

    #[test]
    fn publish_and_read_without_overwriting() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("record.json");
        publish(&path, &record())?;
        assert_eq!(read(&path)?, record());
        assert!(
            matches!(publish(&path, &record()), Err(PublishError::BeforePublication(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(read(&path)?, record());
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_noninitial_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("record.json");
        for id in ["", "../bad", &"x".repeat(129)] {
            let mut value = record();
            value.transaction_id = id.into();
            assert!(publish(&path, &value).is_err());
            assert!(!path.exists());
        }
        let mut value = record();
        value.state = State::Active;
        assert!(publish(&path, &value).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn rejects_unknown_fields_and_oversized_input() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("record.json");
        std::fs::write(&path, br#"{"version":1,"transaction_id":"t","backend":"btrfs","state":"preparing","extra":true}"#)?;
        assert_eq!(read(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        std::fs::write(&path, vec![b'x'; MAX_RECORD_SIZE as usize + 1])?;
        assert_eq!(read(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        Ok(())
    }

    #[test]
    fn failures_distinguish_publication_from_durability() {
        for fail in [
            Stage::Write,
            Stage::FileSync,
            Stage::Publish,
            Stage::DirectorySync,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("record.json");
            let error = publish_with(&path, &record(), &mut |stage| {
                if stage == fail {
                    Err(io::Error::other("injected failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            if fail == Stage::DirectorySync {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                assert_eq!(read(&path).unwrap(), record());
            } else {
                assert!(matches!(error, PublishError::BeforePublication(_)));
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn lifecycle_transition_graph_rejects_skips_and_terminal_reuse() {
        let states = [
            State::Preparing,
            State::Active,
            State::Finalizing,
            State::Retained,
            State::RollbackPending,
            State::RolledBack,
            State::PreparingFailed,
            State::ActiveFailed,
            State::ExecutionUnknown,
            State::FailedFinalizing,
            State::FailedRetained,
            State::FinalizingFailed,
            State::RollbackFailed,
        ];
        let allowed = [
            (State::Preparing, State::Active),
            (State::Preparing, State::PreparingFailed),
            (State::Preparing, State::ExecutionUnknown),
            (State::PreparingFailed, State::FailedFinalizing),
            (State::Active, State::Finalizing),
            (State::Active, State::ActiveFailed),
            (State::Active, State::ExecutionUnknown),
            (State::ActiveFailed, State::FailedFinalizing),
            (State::FailedFinalizing, State::FailedRetained),
            (State::Finalizing, State::Retained),
            (State::Finalizing, State::FinalizingFailed),
            (State::Retained, State::RollbackPending),
            (State::RollbackPending, State::RolledBack),
            (State::RollbackPending, State::RollbackFailed),
        ];
        for from in states {
            for to in states {
                let mut value = record();
                value.state = from;
                let result = value.transition(to);
                assert_eq!(
                    result.is_ok(),
                    allowed.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
                if let Ok(updated) = result {
                    assert_eq!(updated.state, to);
                    assert_eq!(updated.transaction_id, value.transaction_id);
                    assert_eq!(updated.backend, value.backend);
                }
            }
        }
    }

    #[test]
    fn recovery_preserves_the_failed_phase_and_rejects_other_targets() {
        let cases = [
            (State::PreparingFailed, State::Preparing),
            (State::ActiveFailed, State::Active),
            (State::FinalizingFailed, State::Finalizing),
            (State::RollbackFailed, State::RollbackPending),
        ];
        for (failed, resume) in cases {
            let mut value = record();
            value.state = failed;
            assert!(value.transition(resume).is_err());
            // SAFETY: this is a pure validator test, with no actual recovery.
            let recovered = unsafe { value.recover(resume) }.unwrap();
            assert_eq!(recovered.state, resume);
            // SAFETY: this tests rejection before any real operation.
            assert!(unsafe { value.recover(State::RolledBack) }.is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unknown_execution_round_trips_without_authorizing_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let run = crate::test_process::run_isolated(
            "transaction_record::tests::unknown_execution_round_trips_without_authorizing_recovery",
        )?;
        if matches!(run, crate::test_process::Run::Parent) {
            return Ok(());
        }
        for from in [State::Preparing, State::Active] {
            let parent = tempfile::tempdir()?;
            let root = parent.path().join("journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            // SAFETY: this test owns the journal and its single cooperating writer.
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.initialize(&record()) }?;
            if from == State::Active {
                unsafe { journal.append(State::Active) }?;
            }
            unsafe { journal.append(State::ExecutionUnknown) }?;
            drop(journal);
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            let head = journal.head()?.unwrap();
            assert_eq!(head.state, State::ExecutionUnknown);
            for state in [
                State::Preparing,
                State::PreparingFailed,
                State::Active,
                State::ActiveFailed,
                State::Finalizing,
                State::Retained,
                State::RollbackPending,
            ] {
                assert!(unsafe { journal.append(state) }.is_err());
                assert!(unsafe { journal.append_recovery(state) }.is_err());
            }
            assert_eq!(journal.head()?, Some(head));
        }
        run.finish()?;
        Ok(())
    }

    #[test]
    fn legacy_failed_record_remains_readable_but_cannot_resume() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("record.json");
        std::fs::write(
            &path,
            br#"{"version":1,"transaction_id":"t","backend":"btrfs","state":"failed"}"#,
        )?;
        let value = read(&path)?;
        assert_eq!(value.state, State::Failed);
        assert!(value.transition(State::Preparing).is_err());
        // SAFETY: this tests rejection before any real recovery operation.
        assert!(unsafe { value.recover(State::Preparing) }.is_err());
        Ok(())
    }

    #[test]
    fn publishes_next_entry_without_mutating_previous() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("0001.json");
        let second = directory.path().join("0002.json");
        let initial = record();
        publish(&first, &initial)?;
        // SAFETY: this test is the only writer and verifies the previous entry.
        let active = unsafe { publish_next(&second, &read(&first)?, State::Active) }?;
        assert_eq!(read(&first)?, initial);
        assert_eq!(read(&second)?, active);
        // SAFETY: validation rejects the invalid jump before publication.
        assert!(
            unsafe {
                publish_next(
                    &directory.path().join("0003.json"),
                    &active,
                    State::RolledBack,
                )
            }
            .is_err()
        );
        // SAFETY: this test remains the sole writer; existing entries cannot be replaced.
        assert!(unsafe { publish_next(&second, &initial, State::Active) }.is_err());
        assert_eq!(read(&second)?, active);
        Ok(())
    }

    #[test]
    fn publishes_phase_specific_recovery_without_replacing_failed_head()
    -> Result<(), Box<dyn std::error::Error>> {
        let cases = [
            (State::PreparingFailed, State::Preparing),
            (State::ActiveFailed, State::Active),
            (State::FinalizingFailed, State::Finalizing),
            (State::RollbackFailed, State::RollbackPending),
        ];
        for (failed, resumed) in cases {
            let directory = tempfile::tempdir()?;
            let old = directory.path().join("failed.json");
            let new = directory.path().join("recovered.json");
            let mut value = record();
            value.state = failed;
            publish_record_with(&old, &value, &mut |_| Ok(()))?;
            // SAFETY: test exclusively owns the journal and supplies the real head.
            let recovered = unsafe { publish_recovery(&new, &read(&old)?, resumed) }?;
            assert_eq!(read(&old)?, value);
            assert_eq!(read(&new)?, recovered);
            let ambiguous = directory.path().join("ambiguous.json");
            // SAFETY: test exclusively owns the journal and supplies the real head.
            let error = unsafe {
                publish_recovery_with(&ambiguous, &value, resumed, &mut |stage| {
                    if stage == Stage::DirectorySync {
                        Err(io::Error::other("injected sync failure"))
                    } else {
                        Ok(())
                    }
                })
            }
            .unwrap_err();
            assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
            assert_eq!(read(&ambiguous)?, recovered);
            // SAFETY: invalid recovery is rejected before publication.
            assert!(
                unsafe {
                    publish_recovery(
                        &directory.path().join("bad.json"),
                        &value,
                        State::RolledBack,
                    )
                }
                .is_err()
            );
        }
        Ok(())
    }
}
