// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal offline workspace watchdog. It is not a complete rollback runtime.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = backwrap::offline_launch::supervisor_main() {
        eprintln!("backwrap-offline-supervisor: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-offline-supervisor requires Linux");
    std::process::exit(125);
}
