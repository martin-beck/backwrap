// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use backwrap::exec_observation::{ArmedExec, StartEvidence};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn pipe() -> (std::fs::File, std::fs::File) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    }
}

fn cleanup_test_group_if_owned(reaped: bool, cleanup: impl FnOnce()) {
    if !reaped {
        cleanup();
    }
}

#[test]
fn post_reap_failure_does_not_signal_reused_group() {
    let mut signalled = false;
    cleanup_test_group_if_owned(true, || signalled = true);
    assert!(!signalled);
    cleanup_test_group_if_owned(false, || signalled = true);
    assert!(signalled);
}

fn read_test_ready(mut reader: std::fs::File, timeout: Duration) -> std::io::Result<()> {
    let started = std::time::Instant::now();
    let mut bytes = [0; 6];
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "readiness timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let count = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().clamp(1, 50) as i32) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if poll.revents & libc::POLLIN != 0 {
            match reader.read(&mut bytes[offset..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "readiness closed",
                    ));
                }
                Ok(count) => offset += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        } else if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "readiness failed",
            ));
        }
    }
    if bytes != *b"READY\n" {
        return Err(std::io::Error::other("invalid readiness"));
    }
    Ok(())
}

#[test]
fn readiness_timeout_is_bounded() {
    let (reader, _writer) = pipe();
    assert_eq!(
        read_test_ready(reader, Duration::from_millis(20))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
}

fn helper() -> std::ffi::OsString {
    std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into())
}

#[test]
fn trusted_copy_helper_waits_for_release_and_gate_closure_denies_execution() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    for release in [false, true] {
        let (reader, mut writer) = backwrap::supervisor::create_gate().unwrap();
        // SAFETY: this test exclusively owns the helper, waits and gate.
        let mut child = match unsafe {
            backwrap::supervisor::spawn_helper_with_gate(
                std::path::Path::new(&helper()),
                "trusted-copy",
                std::path::Path::new("/bin/sh"),
                &[
                    "-c".into(),
                    "printf copied > \"$1\"".into(),
                    "sh".into(),
                    marker.as_os_str().into(),
                ],
                reader,
                Duration::from_secs(3),
            )
        } {
            Ok(child) => child,
            Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => panic!("{error}"),
            Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
                failure.child.kill().unwrap();
                failure.child.wait().unwrap();
                panic!("{}", failure.error);
            }
        };
        assert!(!marker.exists());
        if release {
            writer.write_all(b"G").unwrap();
        }
        drop(writer);
        assert_eq!(child.wait().unwrap().success(), release);
        assert_eq!(marker.exists(), release);
    }
}

#[test]
fn supervised_payload_does_not_inherit_environment() {
    const MODE: &str = "BACKWRAP_ENV_INHERIT_TEST";
    if std::env::var_os(MODE).is_some() {
        let (reader, mut writer) = backwrap::supervisor::create_gate().unwrap();
        // SAFETY: this dedicated subprocess owns the helper and gate.
        let mut child = match unsafe {
            backwrap::supervisor::spawn_helper_with_gate(
                std::path::Path::new(&helper()),
                "offline-seccomp",
                std::path::Path::new("/bin/sh"),
                &["-c".into(), "[ -z \"${BACKWRAP_ENV_SENTINEL+x}\" ]".into()],
                reader,
                Duration::from_secs(3),
            )
        } {
            Ok(child) => child,
            Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
                panic!("spawn failed: {error}")
            }
            Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
                let error = failure.error;
                failure.child.kill().unwrap();
                failure.child.wait().unwrap();
                panic!("readiness failed: {error}");
            }
        };
        writer.write_all(b"G").unwrap();
        assert!(child.wait().unwrap().success());
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "supervised_payload_does_not_inherit_environment",
            "--nocapture",
        ])
        .env(MODE, "1")
        .env("BACKWRAP_ENV_SENTINEL", "not-for-the-helper")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn supervised_helper_starts_with_empty_environment() {
    const MODE: &str = "BACKWRAP_HELPER_ENV_PROBE";
    if std::env::var_os(MODE).is_some() {
        let script = std::env::var_os("BACKWRAP_HELPER_PROBE").unwrap();
        let (reader, writer) = backwrap::supervisor::create_gate().unwrap();
        // SAFETY: this dedicated subprocess owns the helper and gate.
        let mut child = match unsafe {
            backwrap::supervisor::spawn_helper_with_gate(
                std::path::Path::new(&script),
                "offline-seccomp",
                std::path::Path::new("/bin/true"),
                &[],
                reader,
                Duration::from_secs(3),
            )
        } {
            Ok(child) => child,
            Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
                panic!("spawn failed: {error}")
            }
            Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
                let error = failure.error;
                failure.child.kill().unwrap();
                failure.child.wait().unwrap();
                panic!("readiness failed: {error}");
            }
        };
        drop(writer);
        assert!(child.wait().unwrap().success());
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("helper-environment");
    let script = temp.path().join("helper-probe");
    let probe = format!(
        "#!/bin/sh\nif [ -z \"${{BACKWRAP_ENV_SENTINEL+x}}\" ]; then printf clean > \"{}\"; else printf inherited > \"{}\"; fi\necho READY >&\"$4\"\nread gate <&\"$2\" || :\n",
        marker.display(),
        marker.display(),
    );
    std::fs::write(&script, probe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "supervised_helper_starts_with_empty_environment"])
        .env(MODE, "1")
        .env("BACKWRAP_ENV_SENTINEL", "not-for-the-helper")
        .env("BACKWRAP_HELPER_PROBE", &script)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(marker).unwrap(), b"clean");
}

#[test]
fn supervised_helper_does_not_inherit_external_standard_streams() {
    const MODE: &str = "BACKWRAP_STDIO_INHERIT_TEST";
    if std::env::var_os(MODE).is_some() {
        let (reader, mut writer) = backwrap::supervisor::create_gate().unwrap();
        // SAFETY: this dedicated subprocess owns the helper and gate.
        let mut child = match unsafe {
            backwrap::supervisor::spawn_helper_with_gate(
                std::path::Path::new(&helper()),
                "offline-seccomp",
                std::path::Path::new("/bin/sh"),
                &[
                    "-c".into(),
                    "printf leaked-out; printf leaked-err >&2; IFS= read -r line; [ -z \"$line\" ]"
                        .into(),
                ],
                reader,
                Duration::from_secs(3),
            )
        } {
            Ok(child) => child,
            Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
                panic!("spawn failed: {error}")
            }
            Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
                let error = failure.error;
                failure.child.kill().unwrap();
                failure.child.wait().unwrap();
                panic!("readiness failed: {error}");
            }
        };
        writer.write_all(b"G").unwrap();
        assert!(child.wait().unwrap().success());
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let output_path = temp.path().join("outside");
    let output = std::fs::File::create(&output_path).unwrap();
    let stderr = output.try_clone().unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "supervised_helper_does_not_inherit_external_standard_streams",
            "--nocapture",
        ])
        .env(MODE, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(stderr));
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"unexpected-input\n")
        .unwrap();
    assert!(child.wait().unwrap().success());
    let text = std::fs::read_to_string(output_path).unwrap();
    assert!(
        !text.contains("leaked-out") && !text.contains("leaked-err"),
        "payload reached external output: {text}"
    );
}

#[test]
fn gate_rendezvous_rejects_wrong_descriptor_and_retains_child() {
    let (reader, _writer) = backwrap::supervisor::create_gate().unwrap();
    let gate_fd = reader.as_raw_fd();
    // SAFETY: this test owns the helper and its gate exclusively.
    let helper = match unsafe {
        backwrap::supervisor::spawn_helper_with_gate(
            std::path::Path::new(&helper()),
            "offline-seccomp",
            std::path::Path::new("/bin/true"),
            &[],
            reader,
            Duration::from_secs(3),
        )
    } {
        Ok(child) => child,
        Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
            panic!("helper spawn failed: {error}")
        }
        Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
            let error = failure.error;
            failure.child.kill().unwrap();
            failure.child.wait().unwrap();
            panic!("helper readiness failed: {error}");
        }
    };
    // SAFETY: this test owns the helper wait and tracing state.
    let failure =
        match unsafe { ArmedExec::attach_at_gate(helper, gate_fd + 1, Duration::from_secs(3)) } {
            Err(error) => error,
            Ok(_) => panic!("wrong gate accepted"),
        };
    assert!(matches!(
        failure.error,
        backwrap::exec_observation::ObservationError::Failed(_)
    ));
    failure
        .child
        .expect("child retained for cleanup")
        .terminate_and_reap(Duration::from_secs(3))
        .unwrap();
}

fn spawn(marker: &std::path::Path) -> (Child, BufReader<std::fs::File>, std::fs::File, i32) {
    let (reader, status_writer) = pipe();
    let (gate_reader, gate_writer) = pipe();
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    let mut command = Command::new(helper());
    command
        .args([
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-seccomp",
            &status_fd.to_string(),
        ])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "payload", "--nocapture"])
        .env("BACKWRAP_GATE_MARKER", marker)
        .env("BACKWRAP_GATE_FD", gate_fd.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1
                || libc::fcntl(gate_fd, libc::F_SETFD, 0) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop((status_writer, gate_reader));
    (child, BufReader::new(reader), gate_writer, gate_fd)
}

fn spawn_with_identity(
    marker: &std::path::Path,
) -> (Child, BufReader<std::fs::File>, std::fs::File, UnixDatagram) {
    spawn_with_identity_queue(marker, false)
}

fn spawn_with_identity_queue(
    marker: &std::path::Path,
    saturate: bool,
) -> (Child, BufReader<std::fs::File>, std::fs::File, UnixDatagram) {
    let (reader, status_writer) = pipe();
    let (gate_reader, gate_writer) = pipe();
    let (receiver, sender) = UnixDatagram::pair().unwrap();
    if saturate {
        sender.set_nonblocking(true).unwrap();
        let payload = [0_u8; 1024];
        let mut count = 0;
        loop {
            match sender.send(&payload) {
                Ok(_) => count += 1,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("queue saturation failed: {error}"),
            }
        }
        assert!(count > 0);
        sender.set_nonblocking(false).unwrap();
    }
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    let identity_fd = sender.as_raw_fd();
    let mut command = Command::new(helper());
    command
        .args([
            "--identity-fd",
            &identity_fd.to_string(),
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-seccomp",
            &status_fd.to_string(),
        ])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "payload", "--nocapture"])
        .env("BACKWRAP_GATE_MARKER", marker)
        .env("BACKWRAP_GATE_FD", gate_fd.to_string())
        .env("BACKWRAP_IDENTITY_FD", identity_fd.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            for fd in [status_fd, gate_fd, identity_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop((status_writer, gate_reader, sender));
    (child, BufReader::new(reader), gate_writer, receiver)
}

#[test]
fn saturated_identity_queue_times_out_without_executing_payload() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (mut child, mut status, mut gate, receiver) = spawn_with_identity_queue(&marker, true);
    let _ = gate.write_all(b"G");
    drop(gate);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(exit) = child.try_wait().unwrap() {
            break exit;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("helper hung on a saturated identity channel");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!exit.success());
    let mut output = String::new();
    status.read_to_string(&mut output).unwrap();
    assert!(output.is_empty());
    assert!(!marker.exists());
    drop(receiver);
}

#[test]
fn helper_transfers_own_pidfd_before_policy_and_waits_for_gate() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (mut child, mut status, mut gate, receiver) = spawn_with_identity(&marker);
    // SAFETY: this test exclusively owns the channel, its child and all waits.
    let retained =
        unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }.unwrap();
    assert_eq!(retained.outer_pid(), child.id());
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    assert!(!marker.exists());
    gate.write_all(b"G").unwrap();
    drop(gate);
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"payload");
}

#[test]
fn tracee_owner_recovers_after_exec_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (child, mut status, _gate, receiver) = spawn_with_identity(&marker);
    // SAFETY: this test owns the only sender and the gated child.
    let retained =
        unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }.unwrap();
    assert_eq!(retained.outer_pid(), child.id());
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    // SAFETY: this thread exclusively controls the child, gate, tracing and waits.
    let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
    assert!(observer.wait_for_exec(Duration::from_secs(1)).is_err());
    observer.attach(Duration::from_secs(5)).unwrap();
    assert_eq!(
        observer
            .wait_for_exec(Duration::from_millis(50))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(observer.detach_after_exec().is_err());
    assert!(observer.identity().as_raw_fd() >= 0);
    observer.terminate_and_wait(Duration::from_secs(5)).unwrap();
    assert!(observer.terminate_and_wait(Duration::from_secs(5)).is_err());
    assert!(!marker.exists());
    // The trace wait above consumed the direct child status in this test.
    drop(child);
}

fn tracee_owner_fixture() -> (
    Child,
    std::fs::File,
    backwrap::exec_observation::NestedTracee,
    tempfile::TempDir,
) {
    let temp = tempfile::tempdir().unwrap();
    let (child, mut status, gate, receiver) = spawn_with_identity(&temp.path().join("ran"));
    // SAFETY: this test owns the only sender and the gated child.
    let retained =
        unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }.unwrap();
    assert_eq!(retained.outer_pid(), child.id());
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    // SAFETY: this thread exclusively controls the child, gate, tracing and waits.
    let observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
    (child, gate, observer, temp)
}

#[test]
fn tracer_thread_exit_kills_attached_helper_but_drop_alone_does_not() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (mut child, mut status, _gate, receiver) = spawn_with_identity(&marker);
    // SAFETY: this test owns the only sender and the gated child.
    let retained =
        unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }.unwrap();
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    let (attached_tx, attached_rx) = std::sync::mpsc::sync_channel(0);
    let (exit_tx, exit_rx) = std::sync::mpsc::sync_channel(0);
    let tracer = std::thread::spawn(move || {
        // SAFETY: the test thread exclusively owns tracing and wait state.
        let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
        observer.attach(Duration::from_secs(5)).unwrap();
        drop(observer);
        attached_tx.send(()).unwrap();
        exit_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    attached_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(child.try_wait().unwrap().is_none());
    assert!(!marker.exists());
    exit_tx.send(()).unwrap();
    tracer.join().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let exit = loop {
        if let Some(exit) = child.try_wait().unwrap() {
            break exit;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("tracee survived tracer thread exit");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(exit.signal(), Some(libc::SIGKILL));
    assert!(!marker.exists());
}

#[test]
fn tracee_owner_closed_gate_never_observes_exec() {
    let (child, gate, mut observer, temp) = tracee_owner_fixture();
    observer.attach(Duration::from_secs(5)).unwrap();
    drop(gate);
    assert!(observer.wait_for_exec(Duration::from_secs(5)).is_err());
    assert!(observer.detach_after_exec().is_err());
    assert!(observer.identity().as_raw_fd() >= 0);
    assert!(!temp.path().join("ran").exists());
    drop(child);
}

#[test]
fn tracee_owner_unexpected_signal_stop_remains_recoverable() {
    let (child, _gate, mut observer, temp) = tracee_owner_fixture();
    observer.attach(Duration::from_secs(5)).unwrap();
    // SAFETY: this test owns the still-gated live child.
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGUSR1) },
        0
    );
    let error = observer.wait_for_exec(Duration::from_secs(5)).unwrap_err();
    assert!(error.to_string().contains("unexpected nested trace status"));
    assert!(observer.detach_after_exec().is_err());
    assert!(observer.wait_for_exec(Duration::from_millis(10)).is_err());
    observer.terminate_and_wait(Duration::from_secs(5)).unwrap();
    assert!(!temp.path().join("ran").exists());
    drop(child);
}

#[test]
fn tracee_owner_attach_failure_retains_identity() {
    let (mut child, _gate, mut observer, temp) = tracee_owner_fixture();
    let pid = child.id() as libc::pid_t;
    // Deliberately attach first to exercise rejection of an already-traced PID.
    // SAFETY: this test owns the live child and is its only tracer.
    assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) }, 0);
    assert!(observer.attach(Duration::from_secs(5)).is_err());
    assert!(observer.identity().as_raw_fd() >= 0);
    assert!(observer.terminate_and_wait(Duration::from_secs(5)).is_err());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!temp.path().join("ran").exists());
}

#[test]
fn tracee_owner_failed_detach_retains_identity() {
    let (mut child, mut gate, mut observer, _temp) = tracee_owner_fixture();
    observer.attach(Duration::from_secs(5)).unwrap();
    gate.write_all(b"G").unwrap();
    assert_eq!(
        observer.wait_for_exec(Duration::from_secs(5)).unwrap(),
        StartEvidence::KernelExecTransition
    );
    // Deliberately break exclusive trace ownership to force a detach error.
    // SAFETY: this test is the tracer and the child is in its exec stop.
    assert_eq!(
        unsafe { libc::ptrace(libc::PTRACE_DETACH, child.id() as libc::pid_t, 0, 0) },
        0
    );
    assert!(observer.detach_after_exec().is_err());
    assert!(observer.identity().as_raw_fd() >= 0);
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn tracee_owner_lost_wait_authority_is_not_reported_as_success() {
    let (child, _gate, mut observer, temp) = tracee_owner_fixture();
    observer.attach(Duration::from_secs(5)).unwrap();
    let pid = child.id() as libc::pid_t;
    // Deliberately consume the terminal status outside the owner to violate
    // its exclusive wait contract and verify conservative error reporting.
    // SAFETY: this test controls the traced child and all waits.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let mut status = 0;
    let start = std::time::Instant::now();
    loop {
        // SAFETY: this test is the only waiter for the traced child.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if result == pid && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
            break;
        }
        assert!(result >= 0 && start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        observer
            .terminate_and_wait(Duration::from_secs(5))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ECHILD)
    );
    assert!(observer.identity().as_raw_fd() >= 0);
    assert!(!temp.path().join("ran").exists());
    drop(child);
}

#[test]
#[ignore = "requires user and PID namespaces in a disposable guest"]
fn helper_transfers_pidfd_from_nested_pid_namespace() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (reader, status_writer) = pipe();
    let (gate_reader, gate_writer) = pipe();
    let (receiver, sender) = UnixDatagram::pair().unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    let identity_fd = sender.as_raw_fd();
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args(["--user", "--map-root-user", "--pid", "--fork"])
        .arg(helper())
        .args([
            "--identity-fd",
            &identity_fd.to_string(),
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-seccomp",
            &status_fd.to_string(),
            "/bin/sh",
            "-c",
            &format!("printf ran > {}", marker.display()),
        ]);
    unsafe {
        command.pre_exec(move || {
            for fd in [status_fd, gate_fd, identity_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut wrapper = command.spawn().unwrap();
    drop((status_writer, gate_reader, sender));
    // SAFETY: this disposable guest test owns the only sending endpoint.
    let retained =
        unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }.unwrap();
    assert_ne!(retained.outer_pid(), wrapper.id());
    let mut status = BufReader::new(reader);
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    assert!(!marker.exists());
    let mut gate = gate_writer;
    gate.write_all(b"G").unwrap();
    drop(gate);
    assert!(wrapper.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"ran");
}

#[test]
#[ignore = "requires a disposable guest with user and PID namespaces and ptrace"]
fn outer_tracer_observes_nested_helper_exec() {
    nested_tracer_fixture(NestedFixture::Unshare);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn outer_tracer_observes_bwrap_helper_in_cgroup() {
    nested_tracer_fixture(NestedFixture::Bwrap);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn outer_tracer_observes_preplaced_bwrap_helper() {
    nested_tracer_fixture(NestedFixture::Preplaced);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn preplaced_bwrap_helper_gate_closure_denies_exec() {
    nested_tracer_fixture(NestedFixture::ClosedGate);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_tracee_timeout_retains_identity_for_recovery() {
    nested_tracer_fixture(NestedFixture::Timeout);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_observer_death_before_release_is_recovered() {
    nested_tracer_fixture(NestedFixture::ObserverDeathBefore);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_tracer_death_at_gate_kills_helper() {
    nested_tracer_fixture(NestedFixture::TracerDeathAtGate);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_observer_death_after_release_is_recovered() {
    nested_tracer_fixture(NestedFixture::ObserverDeathAfter);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_observer_lost_ack_is_recovered() {
    nested_tracer_fixture(NestedFixture::LostAck);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_observer_lost_event_is_recovered() {
    nested_tracer_fixture(NestedFixture::LostEvent);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_wrapper_death_before_release_is_recovered() {
    nested_tracer_fixture(NestedFixture::ParentExit);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_reparented_descendant_is_recovered() {
    nested_tracer_fixture(NestedFixture::SurvivingDescendant);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_unexpected_signal_stop_is_recovered() {
    nested_tracer_fixture(NestedFixture::UnexpectedSignal);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_gate_read_is_verified_before_release() {
    nested_tracer_fixture(NestedFixture::VerifiedGateRead);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_release_with_durable_intent() {
    nested_tracer_fixture(NestedFixture::DurableIntent);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_release_rejects_existing_intent() {
    nested_tracer_fixture(NestedFixture::DurableIntentConflict);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_wrong_gate_read_is_rejected_and_recovered() {
    nested_tracer_fixture(NestedFixture::WrongGateRead);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_wrong_identity_is_rejected_and_recovered() {
    nested_tracer_fixture(NestedFixture::WrongIdentity);
}

#[test]
#[ignore = "requires a disposable guest with bubblewrap, cgroup v2 and ptrace"]
fn nested_dead_release_peer_is_rejected_and_recovered() {
    nested_tracer_fixture(NestedFixture::DeadReleasePeer);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NestedFixture {
    Unshare,
    Bwrap,
    Preplaced,
    ClosedGate,
    Timeout,
    ObserverDeathBefore,
    ObserverDeathAfter,
    TracerDeathAtGate,
    LostAck,
    LostEvent,
    ParentExit,
    SurvivingDescendant,
    UnexpectedSignal,
    VerifiedGateRead,
    DurableIntent,
    DurableIntentConflict,
    WrongGateRead,
    WrongIdentity,
    DeadReleasePeer,
}

fn nested_tracer_fixture(case: NestedFixture) {
    let bwrap = case != NestedFixture::Unshare;
    let preplace = !matches!(case, NestedFixture::Unshare | NestedFixture::Bwrap);
    let close_gate = matches!(
        case,
        NestedFixture::ClosedGate
            | NestedFixture::ObserverDeathBefore
            | NestedFixture::ObserverDeathAfter
            | NestedFixture::TracerDeathAtGate
            | NestedFixture::LostAck
            | NestedFixture::LostEvent
            | NestedFixture::ParentExit
    );
    let timeout_case = matches!(
        case,
        NestedFixture::Timeout
            | NestedFixture::ObserverDeathBefore
            | NestedFixture::TracerDeathAtGate
    );
    let post_release_case = matches!(
        case,
        NestedFixture::ObserverDeathAfter | NestedFixture::LostAck | NestedFixture::LostEvent
    );
    let lost_ack_case = case == NestedFixture::LostAck;
    let lost_event_case = case == NestedFixture::LostEvent;
    let parent_exit_case = case == NestedFixture::ParentExit;
    let surviving_descendant_case = case == NestedFixture::SurvivingDescendant;
    let unexpected_signal_case = case == NestedFixture::UnexpectedSignal;
    let gate_stop_case = case == NestedFixture::TracerDeathAtGate;
    use std::os::fd::IntoRawFd;
    const LAUNCHER: &str = "BACKWRAP_NESTED_LAUNCHER_TEST";
    if std::env::var_os(LAUNCHER).is_some() {
        // SAFETY: this dedicated guest worker receives launcher-owned fds only.
        let (gate, mut channel, _transfer) =
            unsafe { backwrap::supervisor_recovery::receive_worker_setup(Duration::from_secs(5)) }
                .unwrap();
        let mut bytes = [0; 1];
        channel.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, *b"L");
        let gate_fd = gate.into_raw_fd();
        // SAFETY: the dedicated launcher owns the inherited gate descriptor.
        assert_eq!(unsafe { libc::fcntl(gate_fd, libc::F_SETFD, 0) }, 0);
        let values = ["BACKWRAP_NESTED_STATUS_FD", "BACKWRAP_NESTED_IDENTITY_FD"];
        let descriptors: Vec<String> = values
            .iter()
            .map(|name| std::env::var(name).unwrap())
            .collect();
        let temp = std::env::var_os("BACKWRAP_NESTED_TEMP").unwrap();
        let helper = std::env::var_os("BACKWRAP_NESTED_HELPER").unwrap();
        let marker = std::env::var_os("BACKWRAP_NESTED_MARKER").unwrap();
        let payload = if std::env::var_os("BACKWRAP_NESTED_DESCENDANT").is_some() {
            "( sleep 30 & printf %s $! > \"$1\"; exit 0 ); printf done > \"$1.done\"; sleep 30"
        } else {
            "printf ran > \"$1\""
        };
        for value in &descriptors {
            let fd: i32 = value.parse().unwrap();
            // SAFETY: these two distinct private descriptors are inherited by the fixture.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        }
        use std::os::unix::process::CommandExt;
        let error = Command::new("/usr/bin/bwrap")
            .args([
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--unshare-ipc",
                "--unshare-uts",
                "--die-with-parent",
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
            .arg(&temp)
            .arg(&temp)
            .arg("--ro-bind")
            .arg(&helper)
            .arg("/backwrap-helper")
            .args([
                "--",
                "/backwrap-helper",
                "--identity-fd",
                &descriptors[1],
                "--gate-fd",
            ])
            .arg(gate_fd.to_string())
            .args([
                "offline-seccomp",
                &descriptors[0],
                "/bin/sh",
                "-c",
                payload,
                "fixture",
            ])
            .arg(&marker)
            .exec();
        panic!("bubblewrap exec failed: {error}");
    }
    fn wait_trace_stop(pid: i32) -> std::io::Result<i32> {
        let started = std::time::Instant::now();
        loop {
            let mut status = 0;
            let observed = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
            if observed == pid {
                return Ok(status);
            }
            if observed < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            if started.elapsed() >= Duration::from_secs(5) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "trace stop timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (reader, status_writer) = pipe();
    let (gate_reader, gate_writer) = pipe();
    let mut gate_writer = Some(gate_writer);
    let (receiver, sender) = UnixDatagram::pair().unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    let identity_fd = sender.as_raw_fd();
    let cgroup = if bwrap {
        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").expect("guest cgroup parent");
        Some(
            tempfile::Builder::new()
                .prefix("nested-tracer-")
                .tempdir_in(parent)
                .unwrap(),
        )
    } else {
        None
    };
    let group = cgroup.as_ref().map(|directory| {
        // SAFETY: this disposable guest owns the dedicated empty cgroup.
        unsafe { backwrap::process_lifecycle::Cgroup::open(directory.path()) }.unwrap()
    });
    let mut command = if preplace {
        Command::new(std::env::current_exe().unwrap())
    } else if bwrap {
        Command::new("/usr/bin/bwrap")
    } else {
        Command::new("/usr/bin/unshare")
    };
    if preplace {
        command
            .args([
                "--ignored",
                "--exact",
                "outer_tracer_observes_preplaced_bwrap_helper",
            ])
            .env(LAUNCHER, "1")
            .env("BACKWRAP_NESTED_STATUS_FD", status_fd.to_string())
            .env("BACKWRAP_NESTED_IDENTITY_FD", identity_fd.to_string())
            .env("BACKWRAP_NESTED_TEMP", temp.path())
            .env("BACKWRAP_NESTED_HELPER", helper())
            .env("BACKWRAP_NESTED_MARKER", &marker)
            .env("BACKWRAP_WORKER_GATE_FD", gate_fd.to_string());
        if surviving_descendant_case {
            command.env("BACKWRAP_NESTED_DESCENDANT", "1");
        }
    } else if bwrap {
        command
            .args([
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--unshare-ipc",
                "--unshare-uts",
                "--die-with-parent",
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
            .arg(temp.path())
            .arg(temp.path())
            .arg("--ro-bind")
            .arg(helper())
            .arg("/backwrap-helper")
            .arg("--")
            .arg("/backwrap-helper");
    } else {
        command
            .args(["--user", "--map-root-user", "--pid", "--fork"])
            .arg(helper());
    }
    if !preplace {
        command
            .args([
                "--identity-fd",
                &identity_fd.to_string(),
                "--gate-fd",
                &gate_fd.to_string(),
                "offline-seccomp",
                &status_fd.to_string(),
                "/bin/sh",
                "-c",
                "printf ran > \"$1\"",
                "fixture",
            ])
            .arg(&marker);
    }
    let (mut setup_parent, setup_child) = std::os::unix::net::UnixStream::pair().unwrap();
    let (_unused_parent, unused_child) = UnixDatagram::pair().unwrap();
    setup_parent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let setup_fd = setup_child.as_raw_fd();
    let unused_fd = unused_child.as_raw_fd();
    if preplace {
        command
            .env("BACKWRAP_WORKER_CONTROL_FD", setup_fd.to_string())
            .env("BACKWRAP_WORKER_TRANSFER_FD", unused_fd.to_string());
    }
    // SAFETY: this disposable fixture owns the three inherited channels.
    unsafe {
        command.pre_exec(move || {
            for fd in [status_fd, gate_fd, identity_fd, setup_fd, unused_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    // Keep cleanup limited to this disposable fixture process group.
    command.process_group(0);
    let mut wrapper = command.spawn().unwrap();
    drop((
        status_writer,
        gate_reader,
        sender,
        setup_child,
        unused_child,
    ));
    let mut wrapper_reaped = false;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        if preplace {
            let directory = cgroup.as_ref().unwrap();
            std::fs::write(
                directory.path().join("cgroup.procs"),
                wrapper.id().to_string(),
            )?;
            // SAFETY: this dedicated child has not been released and cannot fork.
            unsafe { group.as_ref().unwrap().verify_gated_process(wrapper.id()) }?;
            setup_parent.write_all(b"S")?;
            setup_parent.write_all(b"L")?;
        }
        // SAFETY: this disposable test owns the only sending endpoint.
        let retained =
            unsafe { backwrap::supervisor_transfer::receive_helper_pidfd_and_ack(&receiver) }?;
        let pid = i32::try_from(retained.outer_pid())?;
        if retained.outer_pid() == wrapper.id() {
            return Err(
                std::io::Error::other("pidfd names the wrapper, not the nested helper").into(),
            );
        }
        if let Some(directory) = &cgroup {
            let procs = directory.path().join("cgroup.procs");
            if !preplace {
                std::fs::write(&procs, wrapper.id().to_string())?;
                std::fs::write(&procs, retained.outer_pid().to_string())?;
            }
            // SAFETY: the gated processes remain live and cannot migrate in this fixture.
            unsafe {
                group
                    .as_ref()
                    .unwrap()
                    .verify_gated_process(retained.outer_pid())
            }?;
        }
        read_test_ready(reader, Duration::from_secs(5))?;
        if marker.exists() {
            return Err(std::io::Error::other("nested helper did not remain gated").into());
        }
        if matches!(
            case,
            NestedFixture::DurableIntent | NestedFixture::DurableIntentConflict
        ) {
            use backwrap::transaction_record::{Backend, ProtectedJournal, Record, State, publish};
            let root = temp.path().join("release-journal");
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("entries"))?;
            std::fs::create_dir(root.join("staging"))?;
            std::fs::write(root.join("lock"), b"")?;
            publish(
                &root.join("entries/00000000000000000000.json"),
                &Record {
                    version: 1,
                    transaction_id: "release-fixture".into(),
                    backend: Backend::Btrfs,
                    state: State::Preparing,
                },
            )
            .map_err(std::io::Error::other)?;
            let journal = unsafe { ProtectedJournal::open(&root) }?;
            unsafe { journal.append(State::Active) }.map_err(std::io::Error::other)?;
            let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
            let writer = gate_writer.take().unwrap();
            unsafe {
                backwrap::supervisor_recovery::observe_nested_gate(
                    group.as_ref().unwrap(),
                    &mut observer,
                    pid as u32,
                    gate_fd,
                    &writer,
                    Duration::from_secs(5),
                )
            }?;
            if case == NestedFixture::DurableIntentConflict {
                std::fs::write(root.join("execution-release-intent.json"), b"conflict")?;
                let result = unsafe {
                    backwrap::supervisor_recovery::release_nested_with_durable_intent(
                        group.as_ref().unwrap(),
                        &journal,
                        &mut observer,
                        pid as u32,
                        gate_fd,
                        writer,
                        [7; 16],
                        Duration::from_secs(5),
                    )
                };
                if result.is_ok() || marker.exists() || observer.detach_after_exec().is_ok() {
                    return Err(std::io::Error::other("conflicting intent allowed release").into());
                }
                observer.terminate_and_wait(Duration::from_secs(5))?;
                group
                    .as_ref()
                    .unwrap()
                    .terminate_and_wait(Duration::from_secs(5))?;
                let _ = wrapper.wait()?;
                wrapper_reaped = true;
                if std::fs::read(root.join("execution-release-intent.json"))? != b"conflict" {
                    return Err(std::io::Error::other("conflicting intent was replaced").into());
                }
                return Ok(());
            }
            unsafe {
                backwrap::supervisor_recovery::release_nested_with_durable_intent(
                    group.as_ref().unwrap(),
                    &journal,
                    &mut observer,
                    pid as u32,
                    gate_fd,
                    writer,
                    [7; 16],
                    Duration::from_secs(5),
                )
            }?;
            let intent = journal
                .execution_release_intent()?
                .ok_or_else(|| std::io::Error::other("durable release intent missing"))?;
            if intent.helper_pid != pid as u32 || intent.attempt_nonce != [7; 16] || marker.exists()
            {
                return Err(
                    std::io::Error::other("invalid release intent or premature payload").into(),
                );
            }
            observer.detach_after_exec()?;
            if !wrapper.wait()?.success() || !marker.exists() {
                return Err(std::io::Error::other("durable release payload failed").into());
            }
            wrapper_reaped = true;
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            return Ok(());
        }
        if case == NestedFixture::VerifiedGateRead {
            // SAFETY: this test owns the gated helper, descriptor and trace state.
            let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
            let mut gate = backwrap::supervisor_gate::Gate::new(gate_writer.take().unwrap());
            let (watchdog_peer, mut launcher_peer) = std::os::unix::net::UnixStream::pair()?;
            backwrap::supervisor_gate::send_ready(&mut launcher_peer, pid as u32, gate_fd)?;
            unsafe {
                backwrap::supervisor_recovery::decide_nested_gate_release(
                    group.as_ref().unwrap(),
                    &mut observer,
                    pid as u32,
                    &mut gate,
                    &watchdog_peer,
                    Duration::from_secs(5),
                )
            }?;
            if gate.decision() != backwrap::supervisor_gate::GateDecision::Released {
                return Err(std::io::Error::other("nested gate was not released").into());
            }
            observer.wait_for_exec(Duration::from_secs(5))?;
            observer.detach_after_exec()?;
            if !wrapper.wait()?.success() {
                return Err(std::io::Error::other("nested wrapper failed").into());
            }
            wrapper_reaped = true;
            if !marker.exists() {
                return Err(std::io::Error::other("verified gate did not execute payload").into());
            }
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            return Ok(());
        }
        if matches!(
            case,
            NestedFixture::WrongGateRead
                | NestedFixture::WrongIdentity
                | NestedFixture::DeadReleasePeer
        ) {
            // SAFETY: this test owns the gated helper, descriptor and trace state.
            let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
            let mut gate = backwrap::supervisor_gate::Gate::new(gate_writer.take().unwrap());
            let (watchdog_peer, mut launcher_peer) = std::os::unix::net::UnixStream::pair()?;
            backwrap::supervisor_gate::send_ready(
                &mut launcher_peer,
                pid as u32,
                if case == NestedFixture::WrongGateRead {
                    gate_fd + 1
                } else {
                    gate_fd
                },
            )?;
            if case == NestedFixture::DeadReleasePeer {
                drop(launcher_peer);
            }
            let error = unsafe {
                backwrap::supervisor_recovery::decide_nested_gate_release(
                    group.as_ref().unwrap(),
                    &mut observer,
                    if case == NestedFixture::WrongIdentity {
                        wrapper.id()
                    } else {
                        pid as u32
                    },
                    &mut gate,
                    &watchdog_peer,
                    Duration::from_secs(5),
                )
            }
            .expect_err("wrong gate descriptor must be rejected");
            if gate.decision() != backwrap::supervisor_gate::GateDecision::Revoked
                || observer.detach_after_exec().is_ok()
                || observer.wait_for_exec(Duration::from_millis(10)).is_ok()
            {
                return Err(std::io::Error::other("wrong gate was accepted").into());
            }
            // Pipe verification can fail before ptrace attaches; cgroup owns cleanup.
            drop(error);
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            let _ = wrapper.wait()?;
            wrapper_reaped = true;
            if marker.exists() || group.as_ref().unwrap().populated()? {
                return Err(std::io::Error::other("wrong gate cleanup failed").into());
            }
            return Ok(());
        }
        if unexpected_signal_case {
            // SAFETY: this test exclusively owns the gated helper, tracer and cgroup.
            let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
            observer.attach(Duration::from_secs(5))?;
            // SAFETY: the retained pidfd identifies the live, gated helper.
            if unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    observer.identity().as_raw_fd(),
                    libc::SIGUSR1,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let error = observer.wait_for_exec(Duration::from_secs(5)).unwrap_err();
            if !error.to_string().contains("unexpected nested trace status")
                || observer.detach_after_exec().is_ok()
            {
                return Err(std::io::Error::other("unexpected stop was treated as exec").into());
            }
            observer.terminate_and_wait(Duration::from_secs(5))?;
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            let _ = wrapper.wait()?;
            wrapper_reaped = true;
            if marker.exists() || group.as_ref().unwrap().populated()? {
                return Err(std::io::Error::other("unexpected stop cleanup failed").into());
            }
            return Ok(());
        }
        if surviving_descendant_case {
            gate_writer.as_mut().unwrap().write_all(b"G")?;
            let started = std::time::Instant::now();
            while !marker.with_extension("done").exists() {
                if started.elapsed() >= Duration::from_secs(5) {
                    return Err(std::io::Error::other("descendant marker timed out").into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let descendant: u32 = std::fs::read_to_string(&marker)?.parse()?;
            if descendant == 0 {
                return Err(std::io::Error::other("invalid nested descendant pid").into());
            }
            let procs =
                std::fs::read_to_string(cgroup.as_ref().unwrap().path().join("cgroup.procs"))?;
            let mut child_pid = None;
            for pid in procs.lines() {
                let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
                if status
                    .lines()
                    .find_map(|line| line.strip_prefix("NSpid:"))
                    .and_then(|line| line.split_whitespace().last())
                    .and_then(|value| value.parse::<u32>().ok())
                    == Some(descendant)
                {
                    child_pid = Some(pid.parse::<i32>()?);
                    break;
                }
            }
            let child_pid = child_pid.ok_or_else(|| {
                std::io::Error::other("reparented descendant not found in cgroup")
            })?;
            // SAFETY: this is a syscall with a positive pid and zero flags in a disposable guest.
            let child_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child_pid, 0) as i32 };
            if child_fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: pidfd_open returned a newly owned descriptor.
            let child_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(child_fd) };
            let mut poll = libc::pollfd {
                fd: child_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll references a live local pollfd and retained pidfd.
            if unsafe { libc::poll(&mut poll, 1, 0) } != 0 {
                return Err(std::io::Error::other("reparented descendant was not live").into());
            }
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            // SAFETY: poll references the still-owned child pidfd.
            if unsafe { libc::poll(&mut poll, 1, 5000) } != 1 || poll.revents & libc::POLLIN == 0 {
                return Err(std::io::Error::other("descendant exit not observed").into());
            }
            let _ = wrapper.wait()?;
            wrapper_reaped = true;
            if group.as_ref().unwrap().populated()? {
                return Err(
                    std::io::Error::other("descendant remained after cgroup cleanup").into(),
                );
            }
            return Ok(());
        }
        if parent_exit_case {
            // SAFETY: the live unreaped wrapper is the exclusive direct child.
            wrapper.kill()?;
            let status = wrapper.wait()?;
            wrapper_reaped = true;
            if status.success() {
                return Err(std::io::Error::other("wrapper did not fail").into());
            }
            drop(gate_writer.take());
            // SAFETY: this disposable guest owns the dedicated cgroup.
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            let mut poll = libc::pollfd {
                fd: retained.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll references a live local pollfd and retained pidfd.
            if unsafe { libc::poll(&mut poll, 1, 5000) } != 1 || poll.revents & libc::POLLIN == 0 {
                return Err(std::io::Error::other("nested helper exit not observed").into());
            }
            if marker.exists() || group.as_ref().unwrap().populated()? {
                return Err(std::io::Error::other("wrapper death cleanup failed").into());
            }
            return Ok(());
        }
        if preplace && close_gate && (timeout_case || post_release_case) {
            let post_release = post_release_case;
            let duplicate_gate = if gate_stop_case {
                Some(gate_writer.as_ref().unwrap().try_clone()?)
            } else {
                None
            };
            let (mut owner, mut observer) = std::os::unix::net::UnixStream::pair()?;
            owner.set_read_timeout(Some(Duration::from_secs(5)))?;
            // SAFETY: this disposable single-test guest child uses only the
            // inherited private channel and ptrace syscalls, then exits.
            let observer_pid = unsafe { libc::fork() };
            if observer_pid < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if observer_pid == 0 {
                drop(owner);
                // SAFETY: the fixture keeps the helper gated and unreaped.
                let mut tracee = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
                let attached = if gate_stop_case {
                    // SAFETY: this fixture exclusively owns the helper and gate.
                    unsafe { tracee.attach_at_gate(gate_fd, Duration::from_secs(5)) }
                } else {
                    tracee.attach(Duration::from_secs(5))
                };
                let ready = attached.is_ok() && observer.write_all(b"R").is_ok();
                if ready {
                    let mut byte = [0];
                    if post_release {
                        let observed = observer.read_exact(&mut byte).is_ok()
                            && byte == *b"G"
                            && tracee.wait_for_exec(Duration::from_secs(5)).is_ok();
                        if observed {
                            if lost_event_case {
                                // Exit after observing exec but before sending the event.
                                unsafe { libc::_exit(42) }
                            }
                            if lost_ack_case {
                                let result =
                                    backwrap::supervisor_recovery::send_exec_observed_and_wait_ack(
                                        &mut observer,
                                        [41; 16],
                                        Duration::from_millis(250),
                                    );
                                let timed_out = result.is_err_and(|error| {
                                    matches!(
                                        error.kind(),
                                        std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::WouldBlock
                                    )
                                });
                                let _ = observer.write_all(if timed_out { b"F" } else { b"X" });
                            } else {
                                let _ = observer.write_all(b"E");
                            }
                            let _ = observer.read(&mut byte);
                        }
                    } else {
                        let _ = observer.read(&mut byte);
                    }
                }
                // SAFETY: no Rust destructors or shared parent state run here.
                unsafe { libc::_exit(if ready { 0 } else { 1 }) }
            }
            drop(observer);
            let mut ready = [0];
            owner.read_exact(&mut ready)?;
            if ready != *b"R" {
                return Err(std::io::Error::other("observer failed to attach").into());
            }
            if gate_stop_case {
                gate_writer.as_mut().unwrap().write_all(b"G")?;
            }
            if post_release {
                gate_writer.as_mut().unwrap().write_all(b"G")?;
                owner.write_all(b"G")?;
                if lost_event_case {
                    let error = backwrap::supervisor_recovery::receive_exec_observed(
                        &mut owner,
                        [41; 16],
                        Duration::from_secs(5),
                    )
                    .expect_err("missing event must not be accepted");
                    if error.kind() != std::io::ErrorKind::UnexpectedEof {
                        return Err(error.into());
                    }
                } else if lost_ack_case {
                    // This test deliberately withholds the ACK after receiving
                    // the private-channel event. It does not publish state.
                    backwrap::supervisor_recovery::receive_exec_observed(
                        &mut owner,
                        [41; 16],
                        Duration::from_secs(5),
                    )?;
                    owner.set_read_timeout(Some(Duration::from_secs(5)))?;
                }
                if !lost_event_case {
                    owner.read_exact(&mut ready)?;
                    if ready != if lost_ack_case { *b"F" } else { *b"E" } {
                        return Err(std::io::Error::other(
                            "observer did not report the expected exec outcome",
                        )
                        .into());
                    }
                }
            }
            // SAFETY: observer is our unreaped direct child; in the lost-event
            // case it has already exited and must not be signalled.
            if !lost_event_case && unsafe { libc::kill(observer_pid, libc::SIGKILL) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut observer_status = 0;
            // SAFETY: this test is the sole waiter for the observer child.
            if unsafe { libc::waitpid(observer_pid, &mut observer_status, 0) } != observer_pid
                || if lost_event_case {
                    !libc::WIFEXITED(observer_status) || libc::WEXITSTATUS(observer_status) != 42
                } else {
                    !libc::WIFSIGNALED(observer_status)
                }
            {
                return Err(std::io::Error::other("observer death not confirmed").into());
            }
            let mut helper_exit = libc::pollfd {
                fd: retained.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // Confirm kernel tracee death before closing the gate or fencing the cgroup.
            if unsafe { libc::poll(&mut helper_exit, 1, 5000) } != 1
                || helper_exit.revents & libc::POLLIN == 0
            {
                return Err(std::io::Error::other("tracee survived tracer death").into());
            }
            if marker.exists() {
                return Err(std::io::Error::other("payload ran after tracer death").into());
            }
            drop(duplicate_gate);
            drop(gate_writer.take());
            group
                .as_ref()
                .unwrap()
                .terminate_and_wait(Duration::from_secs(5))?;
            let _ = wrapper.wait()?;
            wrapper_reaped = true;
            if (!post_release && marker.exists()) || group.as_ref().unwrap().populated()? {
                return Err(std::io::Error::other("observer death cleanup failed").into());
            }
            return Ok(());
        } else if preplace && !close_gate {
            // SAFETY: the disposable fixture retains the live gated helper,
            // private channel and exclusive tracing/wait control.
            let mut observer = unsafe { backwrap::exec_observation::NestedTracee::new(retained) };
            assert!(observer.detach_after_exec().is_err());
            observer.attach(Duration::from_secs(5))?;
            assert!(observer.attach(Duration::from_secs(5)).is_err());
            if timeout_case {
                assert_eq!(
                    observer
                        .wait_for_exec(Duration::from_millis(50))
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::TimedOut
                );
                assert!(observer.detach_after_exec().is_err());
                assert!(observer.wait_for_exec(Duration::from_millis(50)).is_err());
                assert!(observer.identity().as_raw_fd() >= 0);
                observer.terminate_and_wait(Duration::from_secs(5))?;
                assert!(observer.terminate_and_wait(Duration::from_secs(5)).is_err());
                assert!(observer.detach_after_exec().is_err());
                group
                    .as_ref()
                    .unwrap()
                    .terminate_and_wait(Duration::from_secs(5))?;
                let _ = wrapper.wait()?;
                wrapper_reaped = true;
                if marker.exists() || group.as_ref().unwrap().populated()? {
                    return Err(std::io::Error::other(
                        "timeout recovery left effects or live tasks",
                    )
                    .into());
                }
                return Ok(());
            }
            gate_writer.as_mut().unwrap().write_all(b"G")?;
            assert_eq!(
                observer.wait_for_exec(Duration::from_secs(5))?,
                StartEvidence::KernelExecTransition
            );
            // This private fixture channel demonstrates protocol composition;
            // it does not authenticate a production launch or prevent effects.
            let (mut event_sender, mut event_receiver) = std::os::unix::net::UnixStream::pair()?;
            let nonce = [41; 16];
            backwrap::supervisor_recovery::send_exec_observed(
                &mut event_sender,
                nonce,
                Duration::from_secs(5),
            )?;
            backwrap::supervisor_recovery::receive_exec_observed(
                &mut event_receiver,
                nonce,
                Duration::from_secs(5),
            )?;
            observer.detach_after_exec()?;
            assert!(observer.detach_after_exec().is_err());
        } else {
            // The helper remains gated and the wrapper is its live parent.
            if unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, libc::PTRACE_O_TRACEEXEC) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut wait_status = wait_trace_stop(pid)?;
            if !libc::WIFSTOPPED(wait_status) {
                return Err(std::io::Error::other("nested helper did not stop").into());
            }
            if close_gate {
                drop(gate_writer.take());
            } else {
                gate_writer.as_mut().unwrap().write_all(b"G")?;
            }
            if unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            wait_status = wait_trace_stop(pid)?;
            if close_gate {
                if libc::WIFSTOPPED(wait_status) && libc::WSTOPSIG(wait_status) == libc::SIGPIPE {
                    if unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, libc::SIGPIPE) } != 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                    wait_status = wait_trace_stop(pid)?;
                }
                if !(libc::WIFSIGNALED(wait_status) && libc::WTERMSIG(wait_status) == libc::SIGPIPE
                    || libc::WIFEXITED(wait_status) && libc::WEXITSTATUS(wait_status) != 0)
                {
                    return Err(std::io::Error::other(format!(
                        "closed gate returned unexpected trace status {wait_status:#x}"
                    ))
                    .into());
                }
            } else if !libc::WIFSTOPPED(wait_status) || wait_status >> 16 != libc::PTRACE_EVENT_EXEC
            {
                return Err(
                    std::io::Error::other("nested helper exec event was not observed").into(),
                );
            }
            if !close_gate && unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        let started = std::time::Instant::now();
        loop {
            if let Some(status) = wrapper.try_wait()? {
                wrapper_reaped = true;
                if status.success() == close_gate {
                    return Err(std::io::Error::other("namespace wrapper failed").into());
                }
                break;
            }
            if started.elapsed() >= Duration::from_secs(5) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "wrapper wait timed out",
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if close_gate {
            if marker.exists() {
                return Err(std::io::Error::other("closed gate allowed payload effects").into());
            }
        } else if std::fs::read(&marker)? != b"ran" {
            return Err(std::io::Error::other("nested payload marker differs").into());
        }
        if let Some(owned) = &group {
            if owned.populated()? {
                return Err(std::io::Error::other("fixture cgroup remains populated").into());
            }
        }
        Ok(())
    })();
    if result.is_err() {
        if let Some(owned) = &group {
            let _ = owned.terminate_and_wait(Duration::from_secs(5));
        }
        cleanup_test_group_if_owned(wrapper_reaped, || {
            // The unreaped direct child pins this test-owned process-group ID.
            unsafe { libc::kill(-(wrapper.id() as i32), libc::SIGKILL) };
            let _ = wrapper.wait();
        });
    }
    result.unwrap();
}

#[test]
fn helper_never_executes_when_identity_acknowledgement_is_invalid() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (mut child, mut status, mut gate, receiver) = spawn_with_identity(&marker);
    let pidfd = backwrap::supervisor_transfer::receive(&receiver).unwrap();
    assert!(!marker.exists());
    receiver.send(b"X").unwrap();
    drop((receiver, pidfd));
    let _ = gate.write_all(b"G");
    drop(gate);
    assert!(!child.wait().unwrap().success());
    let mut output = String::new();
    status.read_to_string(&mut output).unwrap();
    assert!(output.is_empty());
    assert!(!marker.exists());
}

#[test]
fn helper_rejects_identity_descriptor_without_gate() {
    let output = Command::new(helper())
        .args(["--identity-fd", "3", "offline-seccomp", "4", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires a gate descriptor"));
}

#[test]
fn helper_rejects_non_unix_identity_socket() {
    let (reader, status_writer) = pipe();
    let (gate_reader, gate_writer) = pipe();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let status_fd = status_writer.as_raw_fd();
    let gate_fd = gate_reader.as_raw_fd();
    let identity_fd = socket.as_raw_fd();
    let mut command = Command::new(helper());
    command.args([
        "--identity-fd",
        &identity_fd.to_string(),
        "--gate-fd",
        &gate_fd.to_string(),
        "offline-seccomp",
        &status_fd.to_string(),
        "/bin/true",
    ]);
    unsafe {
        command.pre_exec(move || {
            for fd in [status_fd, gate_fd, identity_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    drop((reader, status_writer, gate_reader, gate_writer, socket));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be a Unix socket"));
}

#[test]
fn payload() {
    let Ok(marker) = std::env::var("BACKWRAP_GATE_MARKER") else {
        return;
    };
    let fd: i32 = std::env::var("BACKWRAP_GATE_FD").unwrap().parse().unwrap();
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF)
    );
    if let Ok(identity) = std::env::var("BACKWRAP_IDENTITY_FD") {
        let identity: i32 = identity.parse().unwrap();
        assert_eq!(unsafe { libc::fcntl(identity, libc::F_GETFD) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }
    std::fs::write(marker, b"payload").unwrap();
}

#[test]
fn gate_allows_actual_exec_observation_and_is_closed_on_exec() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (child, mut status, mut gate, _) = spawn(&marker);
    let mut ready = String::new();
    status.read_line(&mut ready).unwrap();
    assert_eq!(ready, "READY\n");
    assert!(!marker.exists());
    // SAFETY: this test owns the helper and gate exclusively.
    let observer = unsafe { ArmedExec::attach(child, Duration::from_secs(5)) }.unwrap();
    gate.write_all(b"G").unwrap();
    drop(gate);
    let event = observer.wait_for_exec(Duration::from_secs(5)).unwrap();
    assert!(!marker.exists());
    let (evidence, mut child) = event.resume().unwrap();
    assert_eq!(evidence, StartEvidence::KernelExecTransition);
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"payload");
    let mut tail = String::new();
    status.read_to_string(&mut tail).unwrap();
    assert!(tail.is_empty());
}

#[test]
fn supervisor_spawns_real_helper_and_observes_exec() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let args = vec![
        "-c".into(),
        format!("printf ran > {}", marker.display()).into(),
    ];
    // SAFETY: this test exclusively owns the helper and child wait state.
    let helper = match unsafe {
        backwrap::supervisor::spawn_helper(
            std::path::Path::new(&helper()),
            "offline-seccomp",
            std::path::Path::new("/bin/sh"),
            &args,
            Duration::from_secs(5),
        )
    } {
        Ok(helper) => helper,
        Err(_) => panic!("real helper failed to report readiness"),
    };
    assert!(!marker.exists());
    // SAFETY: this test exclusively owns the gated child and tracing state.
    let observer = unsafe { ArmedExec::attach(helper.child, Duration::from_secs(5)) }.unwrap();
    let mut gate = helper.gate;
    gate.write_all(b"G").unwrap();
    drop(gate);
    let event = observer.wait_for_exec(Duration::from_secs(5)).unwrap();
    assert!(!marker.exists());
    let (_, mut child) = event.resume().unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"ran");
}

#[test]
fn ancestor_created_gate_controls_helper_exec() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("ran");
    let (reader, mut ancestor_writer) = backwrap::supervisor::create_gate().unwrap();
    let args = vec![
        "-c".into(),
        format!("printf ran > {}", marker.display()).into(),
    ];
    // SAFETY: this test is the sole child waiter and retains the only writer.
    let child = match unsafe {
        backwrap::supervisor::spawn_helper_with_gate(
            std::path::Path::new(&helper()),
            "offline-seccomp",
            std::path::Path::new("/bin/sh"),
            &args,
            reader,
            Duration::from_secs(5),
        )
    } {
        Ok(child) => child,
        Err(_) => panic!("helper readiness failed"),
    };
    assert!(!marker.exists());
    // SAFETY: this test exclusively owns the gated child and tracing state.
    let observer = unsafe { ArmedExec::attach(child, Duration::from_secs(5)) }.unwrap();
    ancestor_writer.write_all(b"G").unwrap();
    drop(ancestor_writer);
    let event = observer.wait_for_exec(Duration::from_secs(5)).unwrap();
    assert!(!marker.exists());
    let (_, mut child) = event.resume().unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(marker).unwrap(), b"ran");
}

#[test]
fn ancestor_gate_writer_is_not_inherited_by_worker() {
    const WORKER: &str = "BACKWRAP_TEST_WORKER_GATE";
    const WRITER: &str = "BACKWRAP_TEST_PARENT_WRITER_INODE";
    if let Ok(value) = std::env::var(WORKER) {
        use std::os::fd::FromRawFd;
        let reader = unsafe { std::fs::File::from_raw_fd(value.parse().unwrap()) };
        let expected = format!("pipe:[{}]", std::env::var(WRITER).unwrap());
        for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if std::fs::read_link(entry.path()).ok().as_deref()
                != Some(std::path::Path::new(&expected))
            {
                continue;
            }
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert_ne!(flags & libc::O_ACCMODE, libc::O_WRONLY);
            assert_ne!(flags & libc::O_ACCMODE, libc::O_RDWR);
        }
        // SAFETY: this dedicated worker exclusively owns helper and child waits.
        let mut child = match unsafe {
            backwrap::supervisor::spawn_helper_with_gate(
                std::path::Path::new(&helper()),
                "offline-seccomp",
                std::path::Path::new("/bin/true"),
                &[],
                reader,
                Duration::from_secs(5),
            )
        } {
            Ok(child) => child,
            Err(_) => panic!("helper readiness failed"),
        };
        eprint!("R");
        assert!(child.wait().unwrap().success());
        return;
    }
    let (reader, mut writer) = backwrap::supervisor::create_gate().unwrap();
    let fd = reader.as_raw_fd();
    use std::os::unix::fs::MetadataExt;
    let writer_inode = writer.metadata().unwrap().ino();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "ancestor_gate_writer_is_not_inherited_by_worker",
            "--nocapture",
        ])
        .env(WORKER, fd.to_string())
        .env(WRITER, writer_inode.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: only the reader descriptor is made inheritable in the worker.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut worker = command.spawn().unwrap();
    drop(reader);
    let mut ready = [0];
    worker
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(ready, *b"R");
    writer.write_all(b"G").unwrap();
    drop(writer);
    assert!(worker.wait().unwrap().success());
}

#[test]
fn supervisor_retains_child_when_helper_policy_fails() {
    // SAFETY: this test exclusively owns the helper and child wait state.
    let result = unsafe {
        backwrap::supervisor::spawn_helper(
            std::path::Path::new(&helper()),
            "invalid-policy",
            std::path::Path::new("/bin/true"),
            &[],
            Duration::from_secs(5),
        )
    };
    match result {
        Err(backwrap::supervisor::HelperSpawnError::AfterSpawn(mut failure)) => {
            assert!(!failure.child.wait().unwrap().success());
        }
        Err(backwrap::supervisor::HelperSpawnError::BeforeSpawn(error)) => {
            panic!("spawn failed unexpectedly: {error}")
        }
        Ok(_) => panic!("invalid policy must not succeed"),
    }
}

#[test]
fn closed_or_invalid_gate_never_executes() {
    for token in [None, Some(b'X')] {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("ran");
        let (mut child, mut status, mut gate, _) = spawn(&marker);
        let mut ready = String::new();
        status.read_line(&mut ready).unwrap();
        assert_eq!(ready, "READY\n");
        if let Some(byte) = token {
            gate.write_all(&[byte]).unwrap();
        }
        drop(gate);
        assert!(!child.wait().unwrap().success());
        let mut tail = String::new();
        status.read_to_string(&mut tail).unwrap();
        assert_eq!(tail, "GATE_ERROR\n");
        assert!(!marker.exists());
    }
}

#[test]
fn invalid_gate_descriptors_never_exec() {
    for invalid in ["1", "not-a-number"] {
        let output = Command::new(helper())
            .args([
                "--gate-fd",
                invalid,
                "offline-seccomp",
                "3",
                "/bin/echo",
                "must-not-run",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn same_pipe_gate_and_status_are_rejected() {
    let (reader, writer) = pipe();
    let (gate_fd, status_fd) = (reader.as_raw_fd(), writer.as_raw_fd());
    let mut command = Command::new(helper());
    command.args([
        "--gate-fd",
        &gate_fd.to_string(),
        "offline-seccomp",
        &status_fd.to_string(),
        "/bin/echo",
        "must-not-run",
    ]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1
                || libc::fcntl(gate_fd, libc::F_SETFD, 0) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("gate and status must be different pipes")
    );
}

#[test]
fn distinct_nonpipe_gate_is_rejected() {
    let (_reader, writer) = pipe();
    let gate = std::fs::File::open("/dev/null").unwrap();
    let (gate_fd, status_fd) = (gate.as_raw_fd(), writer.as_raw_fd());
    let mut command = Command::new(helper());
    command.args([
        "--gate-fd",
        &gate_fd.to_string(),
        "offline-seccomp",
        &status_fd.to_string(),
        "/bin/echo",
        "must-not-run",
    ]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1
                || libc::fcntl(gate_fd, libc::F_SETFD, 0) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("gate descriptor must be a blocking readable")
    );
}
