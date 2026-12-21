// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#[cfg(target_os = "linux")]
fn main() {
    if std::env::var_os("BACKWRAP_RESTRICTED_PAYLOAD").is_none() {
        return;
    }
    if std::env::var_os("BACKWRAP_RESTRICTED_PAYLOAD").is_none() {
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
    println!("RESTRICTED_PAYLOAD_PASSED");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
