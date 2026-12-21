// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Combined pathname and abstract Unix-socket scoping, not a sandbox.
//!
//! One ruleset creates one Landlock domain for both rights. This does not
//! revoke existing descriptors or provide filesystem, network, process, or
//! rollback isolation. All other required restrictions remain the caller's job.

use landlock::{AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus, Scope};

/// Apply both socket restrictions in one domain on the calling thread.
///
/// Invoke only from a dedicated single-threaded launcher after closing
/// untrusted descriptors. Any error must abort execution. Do not separately
/// chain pathname and abstract rulesets as a substitute for this operation.
pub fn enforce() -> Result<(), String> {
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::ResolveUnix)
        .map_err(|error| format!("cannot configure Landlock pathname restriction: {error}"))?
        .scope(Scope::AbstractUnixSocket)
        .map_err(|error| format!("cannot configure Landlock abstract socket scope: {error}"))?
        .create()
        .map_err(|error| format!("cannot create combined Landlock socket ruleset: {error}"))?
        .restrict_self()
        .map_err(|error| format!("cannot enforce combined Landlock socket ruleset: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("combined Landlock socket ruleset was not fully enforced".into());
    }
    Ok(())
}
