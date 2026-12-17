#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;

fn child(mode: &str, socket: &std::path::Path) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "restricted_child", "--nocapture"])
        .env("BACKWRAP_FILTER_TEST", mode)
        .env("BACKWRAP_FILTER_SOCKET", socket)
        .output()
        .unwrap()
}

#[test]
fn socket_filter_blocks_host_connections_and_descriptor_import() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("listener.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = child("test", &path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x32_cannot_bypass_the_filter() {
    use std::os::unix::process::ExitStatusExt;
    let output = child("x32", std::path::Path::new("/unused"));
    assert_eq!(output.status.signal(), Some(libc::SIGSYS));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x86_socketcall_cannot_bypass_the_filter() {
    use std::os::unix::process::ExitStatusExt;
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("compat.c");
    let binary = temp.path().join("compat");
    std::fs::write(&source, "int main(void) { __asm__ volatile(\"movl $102, %%eax; movl $3, %%ebx; int $0x80\" : : : \"eax\", \"ebx\"); return 0; }").unwrap();
    let Ok(result) = Command::new("gcc")
        .arg("-m32")
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
    else {
        return;
    };
    if !result.status.success() {
        return;
    }
    let output = child("compat", &binary);
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGSYS),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn restricted_child() {
    let Ok(mode) = std::env::var("BACKWRAP_FILTER_TEST") else {
        return;
    };
    let local = UnixStream::pair().unwrap();
    let program = backwrap::socket_filter::compile().unwrap();
    assert_eq!(
        backwrap::socket_filter::bytes(&program).len(),
        program.len() * 8
    );
    seccompiler::apply_filter(&program).unwrap();
    if mode == "compat" {
        use std::os::unix::process::CommandExt;
        let error = Command::new(std::env::var_os("BACKWRAP_FILTER_SOCKET").unwrap()).exec();
        panic!("compat execution failed: {error}");
    }
    if mode == "x32" {
        unsafe {
            libc::syscall(libc::SYS_getpid | 0x4000_0000);
        }
        panic!("x32 syscall was not killed");
    }

    let error =
        UnixStream::connect(std::env::var_os("BACKWRAP_FILTER_SOCKET").unwrap()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    assert_eq!(
        unsafe { libc::write(local.0.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    let mut buffer = [0];
    assert_eq!(
        unsafe { libc::read(local.1.as_raw_fd(), buffer.as_mut_ptr().cast(), 1) },
        1
    );
    assert_eq!(buffer, [b'x']);

    // The syscall is denied before interpreting a message, so ancillary
    // SCM_RIGHTS messages cannot transfer descriptors either.
    for syscall in [
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_sendto,
        libc::SYS_pidfd_getfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        let result =
            unsafe { libc::syscall(syscall, -1_i32, 0_usize, 0_usize, 0_usize, 0_usize, 0_usize) };
        assert_eq!(result, -1, "syscall {syscall}");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM),
            "syscall {syscall}"
        );
    }
}
