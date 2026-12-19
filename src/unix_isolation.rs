// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Narrow pathname Unix-socket isolation primitives, not a sandbox.
//!
//! The Landlock rule affects the calling thread and its future descendants. It
//! does not revoke existing sockets or descriptors, restrict abstract sockets,
//! or confine filesystem writes, devices, network traffic, or other IPC.

use landlock::{AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus};

use crate::isolation_plan::SocketPolicy;

/// Enforce pathname Unix-socket isolation on the calling thread.
///
/// Call only from the dedicated single-threaded launcher after closing
/// untrusted inherited descriptors. Any error must abort execution; do not
/// silently retry with a different strategy after this operation fails.
pub fn enforce_landlock() -> Result<(), String> {
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::ResolveUnix)
        .map_err(|error| format!("cannot configure Landlock pathname restriction: {error}"))?
        .create()
        .map_err(|error| format!("cannot create Landlock pathname ruleset: {error}"))?
        .restrict_self()
        .map_err(|error| format!("cannot enforce Landlock pathname ruleset: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("Landlock pathname ruleset was not fully enforced".into());
    }
    Ok(())
}

/// Apply exactly the selected strategy. A selected backend's failure is final.
///
/// Both backends restrict only the calling thread; use a dedicated launcher.
/// The offline seccomp backend also blocks outgoing network connections.
pub fn enforce(strategy: SocketPolicy) -> Result<(), String> {
    enforce_with(strategy, enforce_landlock, || {
        let program = crate::socket_filter::compile()?;
        seccompiler::apply_filter(&program)
            .map_err(|error| format!("cannot enforce offline socket filter: {error}"))
    })
}

fn enforce_with(
    strategy: SocketPolicy,
    install_landlock: impl FnOnce() -> Result<(), String>,
    install_offline_filter: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    match strategy {
        SocketPolicy::Landlock => install_landlock(),
        SocketPolicy::SeccompOffline => install_offline_filter(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_errors_are_returned() {
        let error = enforce_with(
            SocketPolicy::SeccompOffline,
            || panic!("landlock must not run"),
            || Err("filter failed".into()),
        );
        assert_eq!(error.unwrap_err(), "filter failed");
    }

    #[test]
    fn landlock_failure_does_not_invoke_fallback() {
        let error = enforce_with(
            SocketPolicy::Landlock,
            || Err("landlock failed".into()),
            || panic!("fallback must not run"),
        );
        assert_eq!(error.unwrap_err(), "landlock failed");
    }
}
