// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use backwrap::exec_observation::{ArmedExec, StartEvidence};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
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

fn helper() -> std::ffi::OsString {
    std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into())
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
