#![cfg(target_os = "linux")]

use backwrap::exec_observation::{ArmedExec, ObservationError, StartEvidence};
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

fn gated(mode: &str) -> Child {
    let script = match mode {
        "exec" => "printf r >&2; IFS= read -r line; exec /bin/true",
        "missing" => "printf r >&2; IFS= read -r line; exec /backwrap-no-such-executable",
        "exit" => "printf r >&2; IFS= read -r line; exit 42",
        _ => unreachable!(),
    };
    let mut child = Command::new("/bin/sh")
        .args(["-c", script])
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

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn observes_kernel_transition_before_payload_runs() {
    let mut child = Guard(gated("exec"));
    let mut gate = child.0.stdin.take().unwrap();
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(&mut child.0, TIMEOUT) }.unwrap();
    gate.write_all(b"g\n").unwrap();
    let event = observer.wait_for_exec(TIMEOUT).unwrap();
    assert_eq!(event.resume().unwrap(), StartEvidence::KernelExecTransition);
    assert!(child.0.wait().unwrap().success());
}

#[test]
fn failure_or_exit_before_exec_is_not_a_transition() {
    for mode in ["missing", "exit"] {
        let mut child = Guard(gated(mode));
        let mut gate = child.0.stdin.take().unwrap();
        // SAFETY: this test exclusively owns the gated, single-threaded shell.
        let observer = unsafe { ArmedExec::attach(&mut child.0, TIMEOUT) }.unwrap();
        gate.write_all(b"g\n").unwrap();
        let error = match observer.wait_for_exec(TIMEOUT) {
            Ok(_) => panic!("unexpected exec for {mode}"),
            Err(error) => error,
        };
        match error {
            ObservationError::Exited(status) => {
                assert_eq!(
                    status.code(),
                    Some(if mode == "missing" { 127 } else { 42 })
                );
            }
            error => panic!("unexpected error for {mode}: {error:?}"),
        }
    }
}

#[test]
fn timeout_and_dropped_observer_terminate_child() {
    for drop_only in [false, true] {
        let mut child = Guard(gated("exec"));
        // SAFETY: this test exclusively owns the gated, single-threaded shell.
        let observer = unsafe { ArmedExec::attach(&mut child.0, TIMEOUT) }.unwrap();
        if drop_only {
            drop(observer);
        } else {
            assert!(
                matches!(observer.wait_for_exec(Duration::from_millis(20)), Err(ObservationError::Failed(error)) if error.kind() == std::io::ErrorKind::TimedOut)
            );
        }
        assert!(!child.0.wait().unwrap().success());
    }
}

#[test]
fn signal_before_exec_is_not_a_transition() {
    let mut child = Guard(gated("exec"));
    let pid = child.0.id() as libc::pid_t;
    // SAFETY: this test exclusively owns the gated, single-threaded shell.
    let observer = unsafe { ArmedExec::attach(&mut child.0, TIMEOUT) }.unwrap();
    // SAFETY: pid is the test-owned live child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    match observer.wait_for_exec(TIMEOUT) {
        Err(ObservationError::Exited(status)) => assert_eq!(status.signal(), Some(libc::SIGKILL)),
        Err(ObservationError::Failed(_)) => {}
        Ok(_) => panic!("a signal is not an exec event"),
    }
}
