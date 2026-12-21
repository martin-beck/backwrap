// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use backwrap::exec_observation::{ArmedExec, ObservationError, StartEvidence};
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
            Err(ObservationError::Exited(status)) => assert_eq!(
                status.code(),
                Some(if mode == "missing" { 127 } else { 42 })
            ),
            Err(error) => panic!("unexpected error for {mode}: {error:?}"),
            Ok(_) => panic!("unexpected exec for {mode}"),
        }
    }
}

#[test]
fn timeout_and_dropped_observer_terminate_child() {
    for drop_only in [false, true] {
        let child = gated("exec", None);
        let pid = child.id() as libc::pid_t;
        // SAFETY: this test exclusively owns the gated, single-threaded shell.
        let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
        if drop_only {
            drop(observer);
        } else {
            assert!(
                matches!(observer.wait_for_exec(Duration::from_millis(20)), Err(ObservationError::Failed(error)) if error.kind() == std::io::ErrorKind::TimedOut)
            );
        }
        let mut status = 0;
        // SAFETY: this observes only the test child; it must already have been reaped.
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
fn signal_before_exec_is_not_a_transition() {
    let child = gated("exec", None);
    let pid = child.id() as libc::pid_t;
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(child, TIMEOUT) }.unwrap();
    // SAFETY: pid is the test-owned live child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    match observer.wait_for_exec(TIMEOUT) {
        Err(ObservationError::Exited(status)) => assert_eq!(status.signal(), Some(libc::SIGKILL)),
        Err(ObservationError::Failed(_)) => {}
        Ok(_) => panic!("a signal is not an exec event"),
    }
}
