// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#[cfg(target_os = "linux")]
fn main() {
    if std::env::var_os("BACKWRAP_RESTRICTED_PAYLOAD").is_none()
        && !std::env::args_os().any(|arg| arg == "--probe")
    {
        return;
    }
    for syscall in [
        libc::SYS_unshare,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_socket,
    ] {
        let result = unsafe { libc::syscall(syscall, 0, 0, 0, 0, 0, 0) };
        assert_eq!(result, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    if std::env::args_os().any(|arg| arg == "--check-fd-900") {
        // SAFETY: F_GETFD only observes the chosen descriptor.
        assert_eq!(unsafe { libc::fcntl(900, libc::F_GETFD) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }
    if let Some(path) = std::env::args_os().nth(2) {
        std::fs::write(path, b"RESTRICTED_PAYLOAD_PASSED").unwrap();
    }
    if std::env::args_os().any(|arg| arg == "--fail-after-write") {
        std::process::exit(42);
    }
    if std::env::args_os().any(|arg| arg == "--hold") {
        loop {
            std::thread::park();
        }
    }
    println!("RESTRICTED_PAYLOAD_PASSED");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
