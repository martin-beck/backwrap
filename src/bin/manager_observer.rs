// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal no-journal diagnostic; never launches a payload.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = backwrap::manager_observer::child_main() {
        eprintln!("backwrap-manager-observer: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-manager-observer requires Linux");
    std::process::exit(125);
}
