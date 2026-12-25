// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn executable_rejects_invalid_and_duplicate_descriptors() {
    let binary = env!("CARGO_BIN_EXE_backwrap-storage-manager");
    for descriptors in [["99999", "99998", "99997"], ["3", "3", "4"]] {
        let output = Command::new(binary)
            .args(descriptors)
            .args(["/", "/", "/", "/", "test"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125));
    }
}

#[test]
fn executable_rejects_wrong_descriptor_types() {
    let file = std::fs::File::open("/").unwrap();
    let fd = file.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_backwrap-storage-manager"));
    command
        .args([fd.to_string(), (fd + 1).to_string(), (fd + 2).to_string()])
        .args(["/", "/", "/", "/", "test"]);
    // SAFETY: this test transfers only its own directory descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert_eq!(command.output().unwrap().status.code(), Some(125));
}
