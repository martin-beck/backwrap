#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::process::Command;

fn run_child(mode: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "restricted_child", "--nocapture"])
        .env("BACKWRAP_OFFLINE_SYSCALL_TEST", mode)
        .output()
        .unwrap()
}

#[test]
fn policy_allows_payload_and_denies_kernel_state() {
    let output = run_child("check");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("payload-complete"));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn alternate_abis_cannot_bypass_filter() {
    use std::os::unix::process::ExitStatusExt;
    for mode in ["x32", "compat"] {
        let output = run_child(mode);
        assert_eq!(output.status.signal(), Some(libc::SIGSYS), "mode {mode}");
    }
}

#[test]
fn restricted_child() {
    let Ok(mode) = std::env::var("BACKWRAP_OFFLINE_SYSCALL_TEST") else {
        return;
    };
    #[cfg(target_arch = "aarch64")]
    assert_eq!(mode, "check");
    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join("file");
    let program = backwrap::offline_syscalls::compile().unwrap();
    seccompiler::apply_filter(&program).unwrap();
    #[cfg(target_arch = "x86_64")]
    if mode == "compat" {
        unsafe { std::arch::asm!("int 0x80", inout("eax") 20_u32 => _) };
        panic!("compat syscall escaped filter");
    }
    #[cfg(target_arch = "x86_64")]
    if mode == "x32" {
        unsafe { libc::syscall(libc::SYS_getpid | 0x4000_0000) };
        panic!("x32 syscall escaped filter");
    }
    std::fs::write(&path, b"transaction data").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"transaction data");
    let child = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) };
    assert!(
        child >= 0,
        "clone failed: {}",
        std::io::Error::last_os_error()
    );
    if child == 0 {
        let binary = c"/bin/true";
        let argv = [binary.as_ptr(), std::ptr::null()];
        let env = [std::ptr::null()];
        unsafe {
            libc::execve(binary.as_ptr(), argv.as_ptr(), env.as_ptr());
            libc::_exit(125);
        }
    }
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(child as libc::pid_t, &mut status, 0) },
        child as libc::pid_t
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "cloned executable failed: {status}"
    );
    for (name, syscall) in [
        ("unknown", 0x3fff_ffff),
        ("ioctl", libc::SYS_ioctl),
        ("mount", libc::SYS_mount),
        ("unshare", libc::SYS_unshare),
        ("setns", libc::SYS_setns),
        ("clone3", libc::SYS_clone3),
        ("ptrace", libc::SYS_ptrace),
        ("process_vm_writev", libc::SYS_process_vm_writev),
        ("pidfd_getfd", libc::SYS_pidfd_getfd),
        ("bpf", libc::SYS_bpf),
        ("perf_event_open", libc::SYS_perf_event_open),
        ("io_uring_setup", libc::SYS_io_uring_setup),
        ("keyctl", libc::SYS_keyctl),
        ("userfaultfd", libc::SYS_userfaultfd),
        ("reboot", libc::SYS_reboot),
        ("socket", libc::SYS_socket),
    ] {
        let result = unsafe { libc::syscall(syscall, 0, 0, 0, 0, 0, 0) };
        assert_eq!(result, -1, "{name}");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM),
            "{name}"
        );
    }
    let result = unsafe { libc::syscall(libc::SYS_clone, libc::CLONE_NEWUSER, 0, 0, 0, 0) };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    let result = unsafe { libc::syscall(libc::SYS_prlimit64, 0, libc::RLIMIT_NOFILE, 1, 0) };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    let result = unsafe { libc::syscall(libc::SYS_prlimit64, 1, libc::RLIMIT_NOFILE, 0, 0) };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    std::fs::remove_file(path).unwrap();
    println!("payload-complete");
}
