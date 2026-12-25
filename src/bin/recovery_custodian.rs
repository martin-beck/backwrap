// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal fail-closed process monitor, not journal recovery authority.

#[cfg(target_os = "linux")]
fn main() {
    // This internal diagnostic executable has no authority without the trusted
    // launcher contract documented by child_main.
    if unsafe { backwrap::recovery_custodian::child_main() }.is_err() {
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(125);
}
