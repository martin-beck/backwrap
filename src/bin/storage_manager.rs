// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal diagnostic manager; not an execution or recovery authority.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = backwrap::manager_process::child_main() {
        eprintln!("backwrap-storage-manager: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-storage-manager requires Linux");
    std::process::exit(125);
}
