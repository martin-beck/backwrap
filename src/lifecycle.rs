// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Transaction teardown ordering. No process or mount operations are implemented here.
//!
//! An adapter must only report success after it has verified that every owned
//! process has exited and every associated mount is gone. This state machine
//! enforces ordering, not the truth of those adapter reports.

use std::io;
use std::path::Path;

use crate::storage::{OverlayStorage, OverlayTransaction, StorageBackend};

/// A stage reached by the teardown coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Storage exists and process/mount teardown has not yet been confirmed.
    Active,
    /// The process adapter reported all owned processes stopped.
    ProcessesStopped,
    /// The mount adapter reported all transaction mounts removed.
    Unmounted,
    /// Storage was successfully discarded.
    Discarded,
}

/// A trusted adapter responsible for confirming process and mount teardown.
pub trait Teardown {
    /// Stop and reap every owned process; success must mean none remain.
    fn stop_processes(&mut self) -> io::Result<()>;
    /// Unmount all associated mounts; success must mean none remain.
    fn unmount(&mut self) -> io::Result<()>;
}

trait Layer {
    fn discard(&mut self) -> io::Result<()>;
}

impl Layer for OverlayTransaction {
    fn discard(&mut self) -> io::Result<()> {
        OverlayTransaction::discard(self)
    }
}

/// Coordinates a prepared overlay and its teardown adapter.
///
/// The caller must prevent new processes and mounts once teardown starts, and
/// keep the storage parent trusted. Dropping this value does not clean up.
pub struct Transaction<T: Teardown> {
    inner: Coordinator<OverlayTransaction, T>,
}

/// A failed preparation retains the teardown adapter and its recovery handles.
/// Partial storage may have been created and still needs independent inspection.
pub struct PrepareError<T> {
    pub error: crate::storage::PrepareError,
    pub teardown: T,
}

impl<T> std::fmt::Debug for PrepareError<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrepareError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<T: Teardown> Transaction<T> {
    /// Prepare private storage without losing the adapter on failure.
    ///
    /// A failed preparation can leave partial filesystem state. The returned
    /// adapter does not prove ownership or quiescence and does not authorize
    /// cleanup; the caller must protect and inspect any such state separately.
    pub fn prepare(parent: &Path, teardown: T) -> Result<Self, PrepareError<T>> {
        match OverlayStorage.prepare(parent) {
            Ok(layer) => Ok(Self {
                inner: Coordinator::new(layer, teardown),
            }),
            Err(error) => Err(PrepareError { error, teardown }),
        }
    }

    /// The storage layer, accessible only before teardown begins.
    pub fn storage(&self) -> Option<&OverlayTransaction> {
        (self.state() == State::Active && !self.inner.teardown_started).then_some(&self.inner.layer)
    }

    /// The last successfully completed stage.
    pub fn state(&self) -> State {
        self.inner.state
    }

    /// Whether teardown has been attempted, even if its first stage failed.
    pub fn teardown_started(&self) -> bool {
        self.inner.teardown_started
    }

    /// Access the trusted adapter, for example to repair a failed teardown.
    /// The caller must not create new processes or mounts after teardown begins.
    /// Returns `None` after successful discard.
    pub fn teardown_mut(&mut self) -> Option<&mut T> {
        (self.inner.state != State::Discarded).then_some(&mut self.inner.teardown)
    }

    /// Stop processes, unmount and discard storage, retrying at the failed stage.
    ///
    /// On error, storage may already be partially deleted. The transaction is
    /// retained, but the caller must keep it and retry after correcting the cause.
    pub fn discard(&mut self) -> io::Result<()> {
        self.inner.discard()
    }
}

struct Coordinator<L, T> {
    layer: L,
    teardown: T,
    state: State,
    teardown_started: bool,
}

impl<L: Layer, T: Teardown> Coordinator<L, T> {
    fn new(layer: L, teardown: T) -> Self {
        Self {
            layer,
            teardown,
            state: State::Active,
            teardown_started: false,
        }
    }

    fn discard(&mut self) -> io::Result<()> {
        self.teardown_started = true;
        if self.state == State::Active {
            self.teardown.stop_processes()?;
            self.state = State::ProcessesStopped;
        }
        if self.state == State::ProcessesStopped {
            self.teardown.unmount()?;
            self.state = State::Unmounted;
        }
        if self.state == State::Unmounted {
            self.layer.discard()?;
            self.state = State::Discarded;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct Harness {
        calls: Vec<&'static str>,
        fail_once: Option<&'static str>,
    }

    impl Harness {
        fn step(&mut self, step: &'static str) -> io::Result<()> {
            self.calls.push(step);
            if self.fail_once == Some(step) {
                self.fail_once = None;
                return Err(io::Error::other(step));
            }
            Ok(())
        }
    }

    struct Fake(Rc<RefCell<Harness>>);
    impl Layer for Fake {
        fn discard(&mut self) -> io::Result<()> {
            self.0.borrow_mut().step("discard")
        }
    }
    impl Teardown for Fake {
        fn stop_processes(&mut self) -> io::Result<()> {
            self.0.borrow_mut().step("stop")
        }
        fn unmount(&mut self) -> io::Result<()> {
            self.0.borrow_mut().step("unmount")
        }
    }

    fn coordinator(
        fail_once: Option<&'static str>,
    ) -> (Coordinator<Fake, Fake>, Rc<RefCell<Harness>>) {
        let harness = Rc::new(RefCell::new(Harness {
            fail_once,
            ..Harness::default()
        }));
        (
            Coordinator::new(Fake(harness.clone()), Fake(harness.clone())),
            harness,
        )
    }

    #[test]
    fn cleanup_is_ordered_and_idempotent_after_success() {
        let (mut transaction, harness) = coordinator(None);
        transaction.discard().unwrap();
        assert_eq!(transaction.state, State::Discarded);
        transaction.discard().unwrap();
        assert_eq!(harness.borrow().calls, ["stop", "unmount", "discard"]);
    }

    #[test]
    fn failure_retries_only_the_failed_stage() {
        for (failing, expected_state, expected_calls) in [
            (
                "stop",
                State::Active,
                vec!["stop", "stop", "unmount", "discard"],
            ),
            (
                "unmount",
                State::ProcessesStopped,
                vec!["stop", "unmount", "unmount", "discard"],
            ),
            (
                "discard",
                State::Unmounted,
                vec!["stop", "unmount", "discard", "discard"],
            ),
        ] {
            let (mut transaction, harness) = coordinator(Some(failing));
            assert!(transaction.discard().is_err());
            assert_eq!(transaction.state, expected_state);
            transaction.discard().unwrap();
            assert_eq!(transaction.state, State::Discarded);
            assert_eq!(harness.borrow().calls, expected_calls);
        }
    }

    #[test]
    fn preparation_failure_is_reported() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness::default()));
        assert!(
            Transaction::prepare(&parent.path().join("missing"), Fake(harness.clone())).is_err()
        );
        assert!(harness.borrow().calls.is_empty());
    }

    #[test]
    fn retaining_preparation_returns_adapter_after_failure() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness::default()));
        let failure =
            match Transaction::prepare(&parent.path().join("missing"), Fake(harness.clone())) {
                Ok(_) => panic!("missing parent unexpectedly succeeded"),
                Err(failure) => failure,
            };
        assert_eq!(failure.error.error.kind(), io::ErrorKind::NotFound);
        assert!(failure.error.partial_directory.is_none());
        assert!(Rc::ptr_eq(&failure.teardown.0, &harness));
        assert!(harness.borrow().calls.is_empty());
    }

    #[test]
    fn retaining_preparation_keeps_adapter_until_successful_teardown() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness::default()));
        let mut transaction = match Transaction::prepare(parent.path(), Fake(harness.clone())) {
            Ok(transaction) => transaction,
            Err(_) => panic!("valid parent failed"),
        };
        assert!(Rc::ptr_eq(&transaction.teardown_mut().unwrap().0, &harness));
        transaction.discard().unwrap();
        assert_eq!(harness.borrow().calls, ["stop", "unmount"]);
    }

    #[test]
    fn failed_stop_hides_storage_before_retry() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness {
            fail_once: Some("stop"),
            ..Harness::default()
        }));
        let mut transaction = Transaction::prepare(parent.path(), Fake(harness)).unwrap();
        assert!(transaction.storage().is_some());
        assert!(!transaction.teardown_started());
        assert!(transaction.discard().is_err());
        assert_eq!(transaction.state(), State::Active);
        assert!(transaction.teardown_started());
        assert!(transaction.storage().is_none());
        assert!(transaction.teardown_mut().is_some());
        transaction.discard().unwrap();
        assert!(transaction.teardown_mut().is_none());
    }

    #[test]
    fn real_storage_is_retained_and_discarded() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness::default()));
        let mut transaction = Transaction::prepare(parent.path(), Fake(harness)).unwrap();
        let path = transaction.storage().unwrap().directory().to_owned();
        assert!(path.exists());
        transaction.discard().unwrap();
        assert!(!path.exists());
        assert!(transaction.storage().is_none());
    }

    #[test]
    fn real_storage_failure_retains_the_handle_for_retry() {
        let parent = tempfile::tempdir().unwrap();
        let harness = Rc::new(RefCell::new(Harness::default()));
        let mut transaction = Transaction::prepare(parent.path(), Fake(harness)).unwrap();
        let path = transaction.storage().unwrap().directory().to_owned();
        let moved = parent.path().join("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(transaction.discard().is_err());
        assert_eq!(transaction.state(), State::Unmounted);
        assert!(transaction.storage().is_none());
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&moved, &path).unwrap();
        transaction.discard().unwrap();
        assert_eq!(transaction.state(), State::Discarded);
        assert_eq!(
            transaction.inner.teardown.0.borrow().calls,
            ["stop", "unmount"]
        );
        assert!(!path.exists());
    }
}
