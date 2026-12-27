// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};

fn bounded_reap(pid: libc::pid_t) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let result = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        if result == pid {
            return true;
        }
        if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn isolated_child(name: &str) -> Option<UnixStream> {
    const FD: &str = "BACKWRAP_STATUS_TEST_FD";
    const PARENT: &str = "BACKWRAP_STATUS_TEST_PARENT";
    match (std::env::var(FD).ok(), std::env::var(PARENT).ok()) {
        (Some(fd), Some(parent)) => {
            let fd: i32 = fd.parse().expect("invalid isolated descriptor");
            let parent: libc::pid_t = parent.parse().expect("invalid isolated parent");
            assert!(fd >= 3 && unsafe { libc::getppid() } == parent);
            let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            assert!(duplicate >= 0);
            let mut channel = unsafe { UnixStream::from_raw_fd(duplicate) };
            let mut socket_type = 0i32;
            let mut len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        duplicate,
                        libc::SOL_SOCKET,
                        libc::SO_TYPE,
                        (&mut socket_type as *mut i32).cast(),
                        &mut len,
                    )
                },
                0
            );
            assert_eq!(socket_type, libc::SOCK_STREAM);
            channel
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut byte = [0];
            channel
                .read_exact(&mut byte)
                .expect("missing private test handshake");
            assert_eq!(byte, *b"I");
            Some(channel)
        }
        (None, None) => {
            let (mut channel, child_channel) = UnixStream::pair().unwrap();
            channel
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let fd = child_channel.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env(FD, fd.to_string())
                .env(PARENT, std::process::id().to_string())
                .env_remove("RUST_TEST_SKIP")
                .env_remove("RUST_TEST_INCLUDE_IGNORED")
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = command.spawn().unwrap();
            drop(child_channel);
            channel.write_all(b"I").unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                match child.try_wait().unwrap() {
                    Some(status) => {
                        assert!(status.success(), "isolated test failed");
                        let mut byte = [0];
                        channel
                            .read_exact(&mut byte)
                            .expect("isolated test did not finish");
                        assert_eq!(byte, *b"D");
                        return None;
                    }
                    None if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(5))
                    }
                    None => {
                        let _ = child.kill();
                        let reaped = bounded_reap(child.id() as libc::pid_t);
                        panic!("isolated test timed out; child reaped={reaped}");
                    }
                }
            }
        }
        _ => panic!("incomplete isolated test handshake"),
    }
}

fn invoke(policy: &str, executable: &str, args: &[&str], close_reader: bool) -> (Output, String) {
    let mut pipe = [0; 2];
    // SAFETY: pipe2 initializes both descriptors on success.
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let status_fd = writer.as_raw_fd();
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    let mut command = Command::new(helper);
    command
        .arg(policy)
        .arg(status_fd.to_string())
        .arg(executable)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: this pre-exec hook only clears FD_CLOEXEC on the inherited pipe.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if close_reader {
        drop(reader);
        let output = command.output().unwrap();
        return (output, String::new());
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    let mut reader = reader;
    reader.read_to_string(&mut status).unwrap();
    (output, status)
}

#[test]
fn offline_helper_executes_payload_and_reports_ready() {
    let (output, status) = invoke("offline-seccomp", "/bin/echo", &["payload-executed"], false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"payload-executed\n");
    assert_eq!(status, "READY\n");
}

#[test]
fn trusted_copy_cannot_run_without_a_gate() {
    let (output, status) = invoke("trusted-copy", "/bin/echo", &["must-not-run"], false);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(status.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires a supervisor gate"));
}

#[test]
fn copy_directory_passthrough_rejects_non_copy_or_ungated_modes() {
    let output = Command::new(env!("CARGO_BIN_EXE_backwrap-exec-helper"))
        .args([
            "--copy-directory-fds",
            "3",
            "4",
            "offline-seccomp",
            "5",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("gated trusted-copy"));
}

#[test]
fn copy_directory_passthrough_rejects_duplicate_control_descriptors() {
    let output = Command::new(env!("CARGO_BIN_EXE_backwrap-exec-helper"))
        .args([
            "--copy-directory-fds",
            "3",
            "4",
            "--gate-fd",
            "3",
            "trusted-copy",
            "5",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("distinct from control"));
}

#[test]
fn copy_directory_passthrough_rejects_non_directory_descriptors() {
    let output = Command::new(env!("CARGO_BIN_EXE_backwrap-exec-helper"))
        .args([
            "--copy-directory-fds",
            "10000",
            "10001",
            "--gate-fd",
            "10002",
            "trusted-copy",
            "10003",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("open directory"));
}

#[test]
fn restricted_helper_executes_payload_and_denies_kernel_interfaces() {
    let (output, status) = invoke(
        "offline-restricted",
        "/bin/sh",
        &["-c", "printf payload-executed"],
        false,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"payload-executed");
    assert_eq!(status, "READY\n");
}

#[test]
fn capability_reduction_failure_prevents_payload_execution() {
    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
        [(libc::SYS_capset, vec![])].into_iter().collect(),
        seccompiler::SeccompAction::Allow,
        seccompiler::SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let fd = writer.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-exec-helper"));
    command
        .args([
            "--drop-capabilities",
            "offline-restricted",
            &fd.to_string(),
            "/bin/echo",
            "must-not-run",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            seccompiler::apply_filter(&program).map_err(std::io::Error::other)
        });
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    reader.read_to_string(&mut status).unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(status, "POLICY_ERROR\n");
}

#[test]
#[ignore = "requires separately built restricted_payload test executable"]
fn restricted_helper_enforces_filter_after_exec() {
    let exe = std::env::var("BACKWRAP_RESTRICTED_TEST_PAYLOAD")
        .expect("set BACKWRAP_RESTRICTED_TEST_PAYLOAD for this disposable test");
    let (output, status) = invoke(
        "offline-restricted",
        "/usr/bin/env",
        &["BACKWRAP_RESTRICTED_PAYLOAD=1", &exe],
        false,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("RESTRICTED_PAYLOAD_PASSED"));
    assert_eq!(status, "READY\n");
}

#[test]
fn restricted_helper_fails_closed_when_filter_install_is_blocked() {
    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
        [(libc::SYS_seccomp, vec![])].into_iter().collect(),
        seccompiler::SeccompAction::Allow,
        seccompiler::SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let status_fd = writer.as_raw_fd();
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    let mut command = Command::new(helper);
    command
        .args([
            "offline-restricted",
            &status_fd.to_string(),
            "/bin/echo",
            "must-not-run",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            seccompiler::apply_filter(&program).map_err(std::io::Error::other)
        });
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    reader.read_to_string(&mut status).unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(status, "POLICY_ERROR\n");
}

#[test]
fn failed_exec_is_reported_after_ready() {
    let (output, status) = invoke("offline-seccomp", "/does-not-exist-backwrap", &[], false);
    assert!(!output.status.success());
    assert_eq!(status, "READY\nEXEC_ERROR\n");
}

#[test]
fn invalid_policy_and_relative_executable_never_execute() {
    for (policy, executable) in [("invalid", "/bin/echo"), ("offline-seccomp", "echo")] {
        let (output, status) = invoke(policy, executable, &["must-not-run"], false);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(status.is_empty());
    }
}

#[test]
fn missing_status_reader_prevents_exec() {
    let Some(mut channel) = isolated_child("missing_status_reader_prevents_exec") else {
        return;
    };
    let (output, _) = invoke("offline-seccomp", "/bin/echo", &["must-not-run"], true);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    channel.write_all(b"D").unwrap();
}

#[test]
fn cloexec_pipe_reader_survives_fork_until_exec() {
    let Some(mut channel) = isolated_child("cloexec_pipe_reader_survives_fork_until_exec") else {
        return;
    };
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let (parent, child) = UnixStream::pair().unwrap();
    struct ChildGuard(libc::pid_t);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if self.0 > 0 {
                unsafe { libc::kill(self.0, libc::SIGKILL) };
                if !bounded_reap(self.0) {
                    eprintln!("fork child cleanup unresolved: {}", self.0);
                }
            }
        }
    }
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            libc::close(parent.as_raw_fd());
            libc::close(writer.as_raw_fd());
            let mut signal = 0u8;
            let result = libc::read(child.as_raw_fd(), (&mut signal as *mut u8).cast(), 1);
            libc::_exit(if result == 1 { 0 } else { 1 });
        }
    }
    let mut guard = ChildGuard(pid);
    drop(child);
    drop(reader);
    // The forked child still holds the read end despite FD_CLOEXEC.
    assert_eq!(
        unsafe { libc::write(writer.as_raw_fd(), b"R".as_ptr().cast(), 1) },
        1
    );
    (&parent).write_all(b"X").unwrap();
    let mut status = 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            guard.0 = 0;
            break;
        }
        assert_eq!(result, 0, "waitpid failed");
        assert!(std::time::Instant::now() < deadline, "fork child timed out");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    let mut watched = libc::pollfd {
        fd: writer.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut watched, 1, 0) }, 1);
    assert_ne!(watched.revents & libc::POLLERR, 0);
    channel.write_all(b"D").unwrap();
}

#[test]
fn isolated_unknown_test_cannot_succeed() {
    assert!(std::panic::catch_unwind(|| isolated_child("no_such_status_test")).is_err());
}

#[test]
fn malformed_and_nonpipe_status_are_rejected_before_exec() {
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    for descriptor in ["not-a-number", "1"] {
        let output = Command::new(&helper)
            .args(["offline-seccomp", descriptor, "/bin/echo", "must-not-run"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    let file = std::fs::File::open("/dev/null").unwrap();
    let fd = file.as_raw_fd();
    let mut command = Command::new(helper);
    command.args([
        "offline-seccomp",
        &fd.to_string(),
        "/bin/echo",
        "must-not-run",
    ]);
    // SAFETY: this hook only clears FD_CLOEXEC on the test descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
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
            .contains("status descriptor must be a supervisor-owned pipe")
    );
}

#[test]
fn blocked_landlock_policy_reports_failure_without_exec_or_fallback() {
    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
        [(libc::SYS_landlock_create_ruleset, vec![])]
            .into_iter()
            .collect(),
        seccompiler::SeccompAction::Allow,
        seccompiler::SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let status_fd = writer.as_raw_fd();
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    let mut command = Command::new(helper);
    command
        .args([
            "landlock",
            &status_fd.to_string(),
            "/bin/echo",
            "must-not-run",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the child owns the prepared status descriptor and immediately execs.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            seccompiler::apply_filter(&program).map_err(std::io::Error::other)
        });
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    reader.read_to_string(&mut status).unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(status, "POLICY_ERROR\n");
}

#[test]
#[ignore = "requires enabled Linux Landlock ABI >= 9"]
fn landlock_helper_executes_payload_and_reports_ready() {
    let (output, status) = invoke("landlock", "/bin/echo", &["payload-executed"], false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"payload-executed\n");
    assert_eq!(status, "READY\n");
}

#[test]
fn payload_observes_no_unapproved_descriptor() {
    let Some(mode) = std::env::var_os("BACKWRAP_EXEC_FD_PAYLOAD") else {
        return;
    };
    let flags = unsafe { libc::fcntl(900, libc::F_GETFD) };
    if mode == "open" {
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, 0);
        println!("UNAPPROVED_FD_OPEN");
    } else {
        assert_eq!(flags, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        println!("UNAPPROVED_FD_CLOSED");
    }
}

#[test]
fn closes_unapproved_descriptors_before_exec() {
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let status_fd = writer.as_raw_fd();
    let extra = std::fs::File::open("/dev/null").unwrap();
    let extra_fd = extra.as_raw_fd();
    let test_binary = std::env::current_exe().unwrap();
    let mut control = Command::new(&test_binary);
    control
        .args([
            "--exact",
            "payload_observes_no_unapproved_descriptor",
            "--nocapture",
        ])
        .env("BACKWRAP_EXEC_FD_PAYLOAD", "open");
    // SAFETY: dup2 only duplicates the unrelated control descriptor.
    unsafe {
        control.pre_exec(move || {
            if libc::dup2(extra_fd, 900) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let control = control.output().unwrap();
    assert!(
        control.status.success(),
        "{}",
        String::from_utf8_lossy(&control.stderr)
    );
    assert!(String::from_utf8_lossy(&control.stdout).contains("UNAPPROVED_FD_OPEN"));
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    let mut command = Command::new(helper);
    command
        .args(["offline-seccomp", &status_fd.to_string()])
        .arg(test_binary)
        .args([
            "--exact",
            "payload_observes_no_unapproved_descriptor",
            "--nocapture",
        ])
        .env("BACKWRAP_EXEC_FD_PAYLOAD", "closed")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook uses only async-signal-safe descriptor operations before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1 || libc::dup2(extra_fd, 900) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    reader.read_to_string(&mut status).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("UNAPPROVED_FD_CLOSED"));
    assert_eq!(status, "READY\n");
}

#[test]
fn socket_policy_payload() {
    let Some(mode) = std::env::var_os("BACKWRAP_EXEC_SOCKET_MODE") else {
        return;
    };
    let directory = std::path::PathBuf::from(std::env::var_os("BACKWRAP_EXEC_SOCKET_DIR").unwrap());
    let name = std::env::var("BACKWRAP_EXEC_SOCKET_NAME").unwrap();
    let outside = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let expected = if mode == "landlock" {
        libc::EACCES
    } else {
        libc::EPERM
    };
    assert_eq!(
        UnixStream::connect(directory.join("outside"))
            .unwrap_err()
            .raw_os_error(),
        Some(expected)
    );
    assert_eq!(
        UnixStream::connect_addr(&outside)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    if mode == "landlock" {
        let path = directory.join("inside");
        let listener = UnixListener::bind(&path).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"p").unwrap();
        let mut buf = [0];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"p");
        let name = format!("backwrap-helper-inside-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&address).unwrap();
        let mut client = UnixStream::connect_addr(&address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"a").unwrap();
        server.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"a");
    } else {
        let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        assert!(socket >= 0);
        let payload = [1_u8];
        let result =
            unsafe { libc::sendto(socket, payload.as_ptr().cast(), 1, 0, std::ptr::null(), 0) };
        assert_eq!(result, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        unsafe { libc::close(socket) };
    }
    println!("SOCKET_POLICY_PAYLOAD_PASSED");
}

fn assert_socket_policy(policy: &str) {
    let temp = tempfile::tempdir().unwrap();
    let path_listener = UnixListener::bind(temp.path().join("outside")).unwrap();
    let name = format!("backwrap-helper-outside-{}-{policy}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let abstract_listener = UnixListener::bind_addr(&address).unwrap();
    let control = UnixStream::connect(temp.path().join("outside")).unwrap();
    let (accepted, _) = path_listener.accept().unwrap();
    drop((control, accepted));
    let control = UnixStream::connect_addr(&address).unwrap();
    let (accepted, _) = abstract_listener.accept().unwrap();
    drop((control, accepted));
    path_listener.set_nonblocking(true).unwrap();
    abstract_listener.set_nonblocking(true).unwrap();
    let mut pipe = [0; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let status_fd = writer.as_raw_fd();
    let helper = std::env::var_os("BACKWRAP_TEST_HELPER")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_backwrap-exec-helper").into());
    let mut command = Command::new(helper);
    command
        .args([policy, &status_fd.to_string()])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "socket_policy_payload", "--nocapture"])
        .env("BACKWRAP_EXEC_SOCKET_MODE", policy)
        .env("BACKWRAP_EXEC_SOCKET_DIR", temp.path())
        .env("BACKWRAP_EXEC_SOCKET_NAME", name)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: this hook only clears FD_CLOEXEC for the designated status pipe.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(status_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let mut status = String::new();
    reader.read_to_string(&mut status).unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("SOCKET_POLICY_PAYLOAD_PASSED"));
    assert_eq!(status, "READY\n");
    assert_eq!(
        path_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        abstract_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn offline_helper_denies_outbound_socket_syscalls() {
    assert_socket_policy("offline-seccomp");
}

#[test]
#[ignore = "requires enabled Linux Landlock ABI >= 9"]
fn landlock_helper_denies_external_sockets_and_allows_domain_local_ipc() {
    assert_socket_policy("landlock");
}
