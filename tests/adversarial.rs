#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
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
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "payload", "--nocapture", "--quiet"])
                .env(CHILD_ENV, "stay_alive")
                .env("BACKWRAP_ADVERSARIAL_ARG", argument)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("payload could not spawn a descendant");
            let mut readiness = [0];
            child
                .stdout
                .take()
                .unwrap()
                .read_exact(&mut readiness)
                .expect("descendant exited before reporting readiness");
            assert_eq!(readiness, *b"R");
            println!("BACKWRAP_DESCENDANT_READY");
        }
        "stay_alive" => {
            std::io::stdout().write_all(b"R").unwrap();
            std::io::stdout().flush().unwrap();
            thread::sleep(Duration::from_secs(10));
        }
        _ => panic!("unknown payload operation"),
    }
    println!("BACKWRAP_PAYLOAD_COMPLETE");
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
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("host.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    assert_payload_executed(&invoke("path_socket", socket.as_os_str(), None));
    assert_no_connection(&listener);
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
#[ignore = "requires an implemented, configured backwrap execution backend"]
fn descendants_do_not_survive_runtime() {
    let token = format!(
        "backwrap-child-{}-{:?}",
        std::process::id(),
        thread::current().id()
    );
    let output = invoke("descendant", token.as_ref(), None);
    assert_payload_executed(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("BACKWRAP_DESCENDANT_READY"));
    let marker = format!("BACKWRAP_ADVERSARIAL_ARG={token}");
    let uid = fs::metadata("/proc/self").unwrap().uid();
    let mut survivors = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().filter_map(Result::ok) {
        if entry.file_name().as_bytes().iter().all(u8::is_ascii_digit) {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.uid() != uid {
                continue;
            }
            let environment = match fs::read(entry.path().join("environ")) {
                Ok(environment) => environment,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => panic!(
                    "cannot inspect same-user process {}: {error}",
                    entry.path().display()
                ),
            };
            if environment
                .split(|byte| *byte == 0)
                .any(|entry| entry == marker.as_bytes())
            {
                survivors.push(entry.file_name());
            }
        }
    }
    assert!(
        survivors.is_empty(),
        "descendant processes survived runtime exit: {survivors:?}"
    );
}
