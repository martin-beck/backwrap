// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal retained recovery owner; not an execution authorization service.

#[cfg(target_os = "linux")]
fn main() {
    if unsafe { backwrap::recovery_owner::child_main() }.is_err() {
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(125);
}
