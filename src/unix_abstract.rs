// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Landlock abstract Unix-socket scoping, not a complete isolation policy.
//!
//! This applies only to the calling thread and its future descendants. It does
//! not revoke existing socket descriptors, restrict pathname sockets or other
//! IPC, or provide filesystem, network, process, or rollback isolation.

use landlock::{CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus, Scope};

/// Require abstract Unix-socket domain scoping on the current thread.
///
/// Invoke only from a dedicated single-threaded launcher after closing
/// untrusted descriptors. Any error must abort execution. The caller must
/// apply pathname and all other required protections separately.
pub fn enforce() -> Result<(), String> {
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .scope(Scope::AbstractUnixSocket)
        .map_err(|error| format!("cannot configure Landlock abstract socket scope: {error}"))?
        .create()
        .map_err(|error| format!("cannot create Landlock abstract socket ruleset: {error}"))?
        .restrict_self()
        .map_err(|error| format!("cannot enforce Landlock abstract socket scope: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("Landlock abstract socket scope was not fully enforced".into());
    }
    Ok(())
}
