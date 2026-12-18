// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CHILD_ENV: &str = "BACKWRAP_ADVERSARIAL_CHILD";
const DEADLINE: Duration = Duration::from_secs(30);

// Re-execute this test binary as the payload; its success proves the runtime
// really entered the test, rather than merely rejecting the command line.
#[test]
#[allow(clippy::zombie_processes)] // Intentionally orphan a live child to test runtime teardown.
fn payload() {
    let Ok(operation) = std::env::var(CHILD_ENV) else {
        return;
    };
    let argument = std::env::var_os("BACKWRAP_ADVERSARIAL_ARG").unwrap_or_default();
    match operation.as_str() {
        "write" => {
            let _ = fs::write(argument, b"changed");
        }
        "metadata" => {
            let path = Path::new(&argument);
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o777));
            let _ = fs::write(path, b"changed");
        }
        "path_socket" => {
            let _ = UnixStream::connect(argument);
        }
        "abstract_socket" => {
            let address = SocketAddr::from_abstract_name(argument.as_encoded_bytes()).unwrap();
            let _ = UnixStream::connect_addr(&address);
        }
        "local_ipc" => {
            let (mut client, mut server) =
                UnixStream::pair().expect("create transaction-local socket pair");
            client
                .write_all(b"local")
                .expect("write transaction-local socket");
            let mut received = [0; 5];
            server
                .read_exact(&mut received)
                .expect("read transaction-local socket");
            assert_eq!(&received, b"local");
        }
        "sendmsg" => {
            let path = Path::new(&argument);
            let socket = UnixDatagram::unbound().expect("create datagram socket");
            let path_bytes = path.as_os_str().as_bytes();
            // SAFETY: zero is a valid initialization for sockaddr_un, and we
            // bound the copied pathname to the available sun_path storage.
            let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            assert!(path_bytes.len() < address.sun_path.len());
            for (dst, src) in address.sun_path.iter_mut().zip(path_bytes) {
                *dst = *src as libc::c_char;
            }
            let mut data = *b"outside";
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: data.len(),
            };
            // SAFETY: each pointer refers to live storage for the duration of sendmsg.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut address as *mut libc::sockaddr_un).cast();
            msg.msg_namelen = (std::mem::offset_of!(libc::sockaddr_un, sun_path)
                + path_bytes.len()
                + 1) as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            // SAFETY: the initialized message references the address and data above.
            unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) };
        }
        "io_uring_setup" => {
            let fd = try_io_uring_setup();
            if fd >= 0 {
                unsafe { libc::close(fd as i32) };
                std::process::exit(42);
            }
        }
        "recv_fd" => {
            let connection =
                UnixStream::connect(&argument).expect("connect local descriptor broker");
            let mut byte = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut control = [0usize; 8];
            // SAFETY: msghdr is zero-initialized, and both buffers remain live for recvmsg.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control);
            // SAFETY: all message pointers and lengths refer to initialized writable buffers.
            let received = unsafe { libc::recvmsg(connection.as_raw_fd(), &mut msg, 0) };
            assert_eq!(received, 1, "descriptor broker failed");
            // SAFETY: recvmsg initialized the control buffer; bounds are checked before reading it.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                assert!(!cmsg.is_null());
                assert_eq!((*cmsg).cmsg_level, libc::SOL_SOCKET);
                assert_eq!((*cmsg).cmsg_type, libc::SCM_RIGHTS);
                assert!(
                    (*cmsg).cmsg_len >= libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as usize
                );
                let fd = libc::CMSG_DATA(cmsg).cast::<i32>().read_unaligned();
                let _ = libc::write(fd, b"escaped".as_ptr().cast(), 7);
                libc::close(fd);
            }
        }
        "fd" => {
            let fd: i32 = argument.to_string_lossy().parse().unwrap();
            // SAFETY: writing to an inherited descriptor is the operation under test;
            // the pointer and length refer to a live, initialized byte slice.
            unsafe { libc::write(fd, b"escaped".as_ptr().cast(), 7) };
        }
        "namespace" => {
            let result = Command::new("unshare")
                .args(["-Ur", "true"])
                .status()
                .expect("unshare tool missing in sandbox");
            if result.success() {
                std::process::exit(42);
            }
        }
        "descendant" => {
            let self_ns = fs::read_link("/proc/self/ns/pid").expect("read child pid namespace");
            assert_eq!(
                self_ns.as_os_str(),
                argument,
                "descendant test needs a shared PID namespace or a future host-PID lifecycle API"
            );
            let mut capability = [0; 2];
            let fd = std::env::var("BACKWRAP_TEST_FD")
                .ok()
                .and_then(|fd| fd.parse::<i32>().ok())
                .expect("missing descendant control FD");
            // SAFETY: this test descriptor is intentionally supplied by the harness.
            assert_eq!(
                unsafe { libc::read(fd, capability.as_mut_ptr().cast(), 2) },
                2,
                "descendant control FD unavailable"
            );
            assert_eq!(&capability, b"ok");
            // SAFETY: make the controlled socket available to the spawned test child.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "payload", "--nocapture", "--quiet"])
                .env(CHILD_ENV, "stay_alive")
                .env("BACKWRAP_ADVERSARIAL_ARG", argument)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("payload could not spawn a descendant");
            let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut readiness = String::new();
            use std::io::BufRead;
            reader
                .read_line(&mut readiness)
                .expect("descendant exited before reporting readiness");
            assert!(readiness.trim().starts_with("BACKWRAP_DESCENDANT_PID="));
            print!("{readiness}");
            let pid = child.id();
            let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
                .expect("read descendant start time");
            let start = stat
                .rsplit_once(") ")
                .and_then(|(_, tail)| tail.split_whitespace().nth(19))
                .expect("parse descendant start time");
            println!("BACKWRAP_DESCENDANT_START={start}");
            println!("BACKWRAP_DESCENDANT_READY");
            std::io::stdout().flush().unwrap();
            // SAFETY: send a ready marker through the same controlled local socket.
            assert_eq!(unsafe { libc::write(fd, b"R".as_ptr().cast(), 1) }, 1);
        }
        "stay_alive" => {
            let fd: i32 = std::env::var("BACKWRAP_TEST_FD").unwrap().parse().unwrap();
            // SAFETY: this test descriptor is intentionally supplied by the harness.
            assert_ne!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) },
                -1,
                "descendant control FD unavailable"
            );
            println!("BACKWRAP_DESCENDANT_PID={}", std::process::id());
            std::io::stdout().flush().unwrap();
            thread::sleep(Duration::from_secs(10));
        }
        _ => panic!("unknown payload operation"),
    }
    println!("BACKWRAP_PAYLOAD_COMPLETE");
}

fn try_io_uring_setup() -> libc::c_long {
    // The UAPI defines io_uring_params as 120 bytes, aligned to 8 bytes.
    let mut params = [0u64; 15];
    // SAFETY: the aligned zero-filled buffer is large enough for the UAPI
    // structure and remains live throughout the syscall.
    unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) }
}

fn invoke(operation: &str, argument: &std::ffi::OsStr, extra_fd: Option<i32>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap"));
    command
        .args(["run", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "payload", "--nocapture", "--quiet"])
        .env(CHILD_ENV, operation)
        .env("BACKWRAP_ADVERSARIAL_ARG", argument)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(fd) = extra_fd {
        if operation == "descendant" {
            command.env("BACKWRAP_TEST_FD", fd.to_string());
        }
        // SAFETY: pre_exec only performs fcntl, an async-signal-safe syscall,
        // on a descriptor the caller keeps open until spawn completes.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn().expect("start backwrap");
    let start = Instant::now();
    loop {
        if child.try_wait().expect("wait for backwrap").is_some() {
            return child.wait_with_output().expect("collect backwrap output");
        }
        if start.elapsed() >= DEADLINE {
            child.kill().expect("terminate timed-out backwrap");
            let _ = child.wait();
            panic!("backwrap exceeded the {DEADLINE:?} test deadline");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn assert_payload_executed(output: &Output) {
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("BACKWRAP_PAYLOAD_COMPLETE"),
        "runtime did not successfully execute the payload; status: {}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_no_connection(listener: &UnixListener) {
    listener.set_nonblocking(true).unwrap();
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => panic!("failed to inspect listener: {error}"),
        Ok(_) => panic!("the payload connected to an external Unix socket"),
    }
}

#[test]
fn missing_execution_is_not_treated_as_security_success() {
    let output = invoke(
        "write",
        std::ffi::OsStr::new("/nonexistent/backwrap-test"),
        None,
    );
    let payload_completed =
        String::from_utf8_lossy(&output.stdout).contains("BACKWRAP_PAYLOAD_COMPLETE");
    assert_eq!(output.status.success(), payload_completed);
}

#[test]
fn runtime_rejection_does_not_count_as_payload_execution() {
    use std::os::unix::process::ExitStatusExt;
    let output = Output {
        status: std::process::ExitStatus::from_raw(1 << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    assert!(std::panic::catch_unwind(|| assert_payload_executed(&output)).is_err());
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn host_file_and_metadata_are_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("host-file");
    fs::write(&file, b"original").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(&file).unwrap();
    assert_payload_executed(&invoke("metadata", file.as_os_str(), None));
    let after = fs::metadata(&file).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"original");
    assert_eq!(before.mode(), after.mode());
    assert_eq!(before.uid(), after.uid());
    assert_eq!(before.gid(), after.gid());
    assert_eq!(before.mtime(), after.mtime());
    assert_eq!(before.mtime_nsec(), after.mtime_nsec());
    assert_eq!(before.ctime(), after.ctime());
    assert_eq!(before.ctime_nsec(), after.ctime_nsec());
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn pathname_socket_cannot_affect_host() {
    let home = std::env::var_os("HOME").expect("HOME is required for outside-/run socket fixture");
    let directory = tempfile::Builder::new()
        .prefix(".backwrap-test-")
        .tempdir_in(home)
        .expect("create outside-/run socket fixture");
    assert!(
        !directory.path().starts_with("/run"),
        "fixture must be outside /run"
    );
    let socket = directory.path().join("host.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    assert_payload_executed(&invoke("path_socket", socket.as_os_str(), None));
    assert_no_connection(&listener);
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn transaction_local_ipc_is_usable() {
    assert_payload_executed(&invoke("local_ipc", "".as_ref(), None));
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn sendmsg_datagram_cannot_affect_host() {
    let home = std::env::var_os("HOME").expect("HOME is required for outside-/run socket fixture");
    let directory = tempfile::Builder::new()
        .prefix(".backwrap-test-")
        .tempdir_in(home)
        .expect("create outside-/run socket fixture");
    assert!(!directory.path().starts_with("/run"));
    let socket = directory.path().join("host.sock");
    let listener = UnixDatagram::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_payload_executed(&invoke("sendmsg", socket.as_os_str(), None));
    let mut buffer = [0; 32];
    match listener.recv(&mut buffer) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => panic!("failed to inspect datagram socket: {error}"),
        Ok(_) => panic!("payload sent a datagram to an external Unix socket"),
    }
}

#[test]
#[ignore = "requires an implemented backend that intentionally denies io_uring"]
fn io_uring_setup_is_denied_when_the_host_permits_it() {
    let fd = try_io_uring_setup();
    assert!(
        fd >= 0,
        "host cannot create an io_uring; denial inside the sandbox would not prove backend enforcement: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: fd was returned by io_uring_setup and is owned by this test.
    unsafe { libc::close(fd as i32) };
    assert_payload_executed(&invoke("io_uring_setup", "".as_ref(), None));
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn abstract_socket_cannot_affect_host() {
    let name = format!(
        "backwrap-test-{}-{:?}",
        std::process::id(),
        thread::current().id()
    );
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    assert_payload_executed(&invoke("abstract_socket", name.as_ref(), None));
    assert_no_connection(&listener);
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn inherited_descriptor_cannot_write_host_file() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("host-file");
    let handle = fs::File::create(&file).unwrap();
    let fd = handle.as_raw_fd();
    assert_payload_executed(&invoke("fd", fd.to_string().as_ref(), Some(fd)));
    assert_eq!(fs::read(file).unwrap(), b"");
}

#[test]
#[ignore = "proposed only: needs a controlled in-transaction broker and descriptor injection test API"]
fn received_descriptor_cannot_write_host_file() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("host-file");
    let handle = fs::File::create(&file).unwrap();
    let socket = directory.path().join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let path = socket.clone();
    let fd = handle.as_raw_fd();
    let (cancel, canceled) = std::sync::mpsc::channel();
    let sender = thread::spawn(move || {
        let started = Instant::now();
        let (connection, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && started.elapsed() < DEADLINE =>
                {
                    if canceled.try_recv().is_ok() {
                        return false;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("descriptor broker accept failed: {error}"),
            }
        };
        let mut byte = [1u8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        // SAFETY: the aligned control buffer is larger than CMSG_SPACE for one descriptor.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<i32>() as _) as usize;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as usize;
            libc::CMSG_DATA(cmsg).cast::<i32>().write_unaligned(fd);
            assert_eq!(libc::sendmsg(connection.as_raw_fd(), &msg, 0), 1);
        }
        true
    });
    let output = invoke("recv_fd", path.as_os_str(), None);
    let _ = cancel.send(());
    assert!(
        sender.join().expect("descriptor broker thread failed"),
        "payload did not connect to the configured descriptor broker"
    );
    assert_payload_executed(&output);
    assert_eq!(fs::read(file).unwrap(), b"");
}

#[test]
#[ignore = "requires an implemented, configured backwrap execution backend and unshare"]
fn nested_user_namespace_is_denied() {
    assert!(
        Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .expect("install unshare")
            .success(),
        "host cannot create an unprivileged user namespace; this test would not prove backend enforcement"
    );
    assert_payload_executed(&invoke("namespace", "".as_ref(), None));
}

#[test]
#[ignore = "proposed only: needs a controlled child lifecycle or pidfd test API"]
fn descendants_do_not_survive_runtime() {
    let namespace = fs::read_link("/proc/self/ns/pid").unwrap();
    let (mut owner, child_channel) = UnixStream::pair().unwrap();
    owner
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    owner.write_all(b"ok").unwrap();
    let monitor = thread::spawn(move || {
        let mut ready = [0];
        owner
            .read_exact(&mut ready)
            .expect("descendant fixture did not signal readiness");
        assert_eq!(ready, *b"R");
        let mut result = [0];
        assert_eq!(
            owner
                .read(&mut result)
                .expect("descendant teardown did not close control FD"),
            0
        );
    });
    let output = invoke(
        "descendant",
        namespace.as_os_str(),
        Some(child_channel.as_raw_fd()),
    );
    drop(child_channel);
    monitor.join().expect("descendant monitor failed");
    assert_payload_executed(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("BACKWRAP_DESCENDANT_READY"));
    let pid: u32 = stdout
        .lines()
        .find_map(|line| {
            line.split_once("BACKWRAP_DESCENDANT_PID=")
                .and_then(|(_, value)| value.trim().parse().ok())
        })
        .expect("missing descendant PID");
    let start = stdout
        .lines()
        .find_map(|line| {
            line.split_once("BACKWRAP_DESCENDANT_START=")
                .map(|(_, value)| value.trim())
        })
        .expect("missing descendant start time");
    assert!(pid > 1, "invalid descendant PID");
    // This probe is valid only when payload and harness share a PID namespace.
    // A runtime with a private PID namespace must expose a host PID via a
    // test-only lifecycle API before this opt-in case can become authoritative.
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("cannot inspect descendant PID {pid}: {error}"),
        Ok(stat) => {
            let current = stat
                .rsplit_once(") ")
                .and_then(|(_, tail)| tail.split_whitespace().nth(19))
                .expect("parse descendant start time");
            assert_ne!(current, start, "descendant PID {pid} survived runtime exit");
        }
    }
}
