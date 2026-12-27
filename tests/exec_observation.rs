// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use backwrap::exec_observation::{ArmedExec, ObservationError, RecoverableError, StartEvidence};
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

fn gated(mode: &str, marker: Option<&std::path::Path>) -> Child {
    let script = match mode {
        "exec" => {
            "printf r >&2; IFS= read -r line; exec /bin/sh -c 'printf ran > \"$1\"' sh \"$1\""
        }
        "exec-wait" => "printf r >&2; IFS= read -r line; exec /bin/sh -c 'IFS= read -r line'",
        "missing" => "printf r >&2; IFS= read -r line; exec /backwrap-no-such-executable",
        "exit" => "printf r >&2; IFS= read -r line; exit 42",
        _ => unreachable!(),
    };
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script, "sh"]);
    if let Some(marker) = marker {
        command.arg(marker);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0];
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(ready, *b"r");
    child
}

#[test]
fn observes_kernel_transition_before_payload_runs() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let mut child = gated("exec", Some(&marker));
    let mut gate = child.stdin.take().unwrap();
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
    gate.write_all(b"g\n").unwrap();
    let event = observer.wait_for_exec(TIMEOUT).unwrap();
    assert!(
        !marker.exists(),
        "payload ran before observed exec was resumed"
    );
    let (evidence, mut child) = event.resume().unwrap();
    assert_eq!(evidence, StartEvidence::KernelExecTransition);
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"ran");
}

#[test]
fn failure_or_exit_before_exec_is_not_a_transition() {
    for mode in ["missing", "exit"] {
        let mut child = gated(mode, None);
        let mut gate = child.stdin.take().unwrap();
        // SAFETY: this test exclusively owns the gated, single-threaded shell.
        let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
        gate.write_all(b"g\n").unwrap();
        match observer.wait_for_exec(TIMEOUT) {
            Err(RecoverableError {
                error: ObservationError::Exited(status),
                child: None,
            }) => assert_eq!(
                status.code(),
                Some(if mode == "missing" { 127 } else { 42 })
            ),
            Err(error) => panic!("unexpected error for {mode}: {error:?}"),
            Ok(_) => panic!("unexpected exec for {mode}"),
        }
    }
}

#[test]
fn failed_attach_returns_child_to_caller() {
    let child = gated("exec", None);
    let pid = child.id() as libc::pid_t;
    // SAFETY: this test is the sole tracer and retains sole wait ownership.
    assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) }, 0);
    // SAFETY: this test exclusively owns the gated child and tracing state.
    let failure = match unsafe { ArmedExec::attach(child, TIMEOUT) } {
        Ok(_) => panic!("a second attach must fail"),
        Err(failure) => failure,
    };
    assert!(matches!(failure.error, ObservationError::Failed(_)));
    let mut child = failure.child.expect("child ownership returned");
    assert_eq!(child.id() as libc::pid_t, pid);
    assert_eq!(
        child.terminate_and_reap(TIMEOUT).unwrap().signal(),
        Some(libc::SIGKILL)
    );
    assert!(child.terminate_and_reap(TIMEOUT).is_err());
}

#[test]
fn detach_failure_returns_child_for_recovery() {
    let mut child = gated("exec-wait", None);
    let pid = child.id() as libc::pid_t;
    let mut gate = child.stdin.take().unwrap();
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
    gate.write_all(b"g\n").unwrap();
    let event = observer.wait_for_exec(TIMEOUT).unwrap();
    // Deliberately violate tracing ownership to force the subsequent detach
    // to fail while the child remains under this test control.
    // SAFETY: the tracee is stopped and this test owns its tracing state.
    assert_eq!(unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) }, 0);
    let failure = match event.resume() {
        Ok(_) => panic!("detaching twice must fail"),
        Err(failure) => failure,
    };
    assert!(matches!(failure.error, ObservationError::Failed(_)));
    let mut recovery = failure.child.expect("child ownership returned");
    assert_eq!(recovery.id(), pid as u32);
    assert_eq!(
        recovery.terminate_and_reap(TIMEOUT).unwrap().signal(),
        Some(libc::SIGKILL)
    );
}

#[test]
#[allow(clippy::zombie_processes)] // The bounded __WALL wait below reaps the traced child.
fn timeout_returns_child_and_drop_never_waits() {
    for drop_only in [false, true] {
        let child = gated("exec", None);
        let pid = child.id() as libc::pid_t;
        // SAFETY: this test exclusively owns the gated, single-threaded shell.
        let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
        if drop_only {
            drop(observer);
            // SAFETY: the test retains separate ownership of this child.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        } else {
            let failure = match observer.wait_for_exec(Duration::from_millis(20)) {
                Err(failure) => failure,
                Ok(_) => panic!("expected timeout"),
            };
            assert!(
                matches!(failure.error, ObservationError::Failed(error) if error.kind() == std::io::ErrorKind::TimedOut)
            );
            let mut child = failure.child.expect("child ownership returned");
            assert_eq!(
                child.terminate_and_reap(TIMEOUT).unwrap().signal(),
                Some(libc::SIGKILL)
            );
            continue;
        }
        let mut status = 0;
        // SAFETY: this test exclusively owns the traced child and waits only for it.
        let start = std::time::Instant::now();
        loop {
            let result = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
            if result == pid && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
                break;
            }
            assert!(result >= 0 && start.elapsed() < TIMEOUT);
            std::thread::sleep(Duration::from_millis(5));
        }
        // SAFETY: the terminal status was consumed above.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}

#[test]
fn lost_wait_ownership_fails_closed_before_signaling() {
    let child = gated("exec", None);
    let pid = child.id() as libc::pid_t;
    // SAFETY: the test owns the child and controls its tracing state.
    let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
    let mut recovery = observer.into_child().unwrap();
    // Intentionally violate the documented wait-ownership contract to check
    // that an already-reaped child is rejected without another signal.
    // SAFETY: this test is the only waiter and owns the test child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let start = std::time::Instant::now();
    let mut status = 0;
    loop {
        // SAFETY: this test exclusively waits for its own traced child.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if result == pid && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
            break;
        }
        assert!(result >= 0 && start.elapsed() < TIMEOUT);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        recovery
            .terminate_and_reap(TIMEOUT)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ECHILD)
    );
    drop(recovery);
}

#[test]
fn signal_before_exec_is_not_a_transition() {
    let child = gated("exec", None);
    let pid = child.id() as libc::pid_t;
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
    // SAFETY: pid is the test-owned live child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    match observer.wait_for_exec(TIMEOUT) {
        Err(RecoverableError {
            error: ObservationError::Exited(status),
            child: None,
        }) => assert_eq!(status.signal(), Some(libc::SIGKILL)),
        Err(RecoverableError {
            error: ObservationError::Failed(_),
            child: Some(mut child),
        }) => {
            assert_eq!(child.id() as libc::pid_t, pid);
            assert_eq!(
                child.terminate_and_reap(TIMEOUT).unwrap().signal(),
                Some(libc::SIGKILL)
            );
        }
        Err(error) => panic!("unexpected recoverable error: {error:?}"),
        Ok(_) => panic!("a signal is not an exec event"),
    }
}
