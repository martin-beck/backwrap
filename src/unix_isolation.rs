//! Narrow pathname Unix-socket isolation primitives, not a sandbox.
//!
//! The Landlock rule affects the calling thread and its future descendants. It
//! does not revoke existing sockets or descriptors, restrict abstract sockets,
//! or confine filesystem writes, devices, network traffic, or other IPC.

use std::io;

use landlock::{AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus};

use crate::config::UnixSockets;

/// A selected pathname-socket enforcement primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Landlock,
    OfflineSeccomp,
}

/// Select a primitive, falling back only when the ABI probe positively reports
/// that ABI 9 is unavailable. Detection errors never trigger a fallback.
pub fn select(requested: UnixSockets) -> io::Result<Strategy> {
    if requested == UnixSockets::Seccomp {
        return Ok(Strategy::OfflineSeccomp);
    }
    select_with_probe(requested, probe_abi())
}

fn select_with_probe(
    requested: UnixSockets,
    probe: io::Result<Option<u32>>,
) -> io::Result<Strategy> {
    let supported = probe?.is_some_and(|abi| abi >= 9);
    match (requested, supported) {
        (UnixSockets::Auto | UnixSockets::Landlock, true) => Ok(Strategy::Landlock),
        (UnixSockets::Auto, false) => Ok(Strategy::OfflineSeccomp),
        (UnixSockets::Landlock, false) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock pathname Unix-socket isolation requires ABI 9 or newer",
        )),
        (UnixSockets::Seccomp, _) => Ok(Strategy::OfflineSeccomp),
    }
}

fn probe_abi() -> io::Result<Option<u32>> {
    // SAFETY: the version query accepts a null pointer and a zero size.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            1_u32,
        )
    };
    if result >= 0 {
        return Ok(Some(result as u32));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => Ok(None),
        _ => Err(error),
    }
}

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
pub fn enforce(strategy: Strategy) -> Result<(), String> {
    enforce_with(strategy, enforce_landlock, || {
        let program = crate::socket_filter::compile()?;
        seccompiler::apply_filter(&program)
            .map_err(|error| format!("cannot enforce offline socket filter: {error}"))
    })
}

fn enforce_with(
    strategy: Strategy,
    install_landlock: impl FnOnce() -> Result<(), String>,
    install_offline_filter: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    match strategy {
        Strategy::Landlock => install_landlock(),
        Strategy::OfflineSeccomp => install_offline_filter(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_on_known_capability() {
        assert_eq!(
            select_with_probe(UnixSockets::Auto, Ok(Some(9))).unwrap(),
            Strategy::Landlock
        );
        assert_eq!(
            select_with_probe(UnixSockets::Auto, Ok(Some(8))).unwrap(),
            Strategy::OfflineSeccomp
        );
        assert_eq!(
            select_with_probe(UnixSockets::Auto, Ok(None)).unwrap(),
            Strategy::OfflineSeccomp
        );
        assert!(select_with_probe(UnixSockets::Landlock, Ok(Some(8))).is_err());
        assert!(
            select_with_probe(UnixSockets::Auto, Err(io::Error::other("probe failure"))).is_err()
        );
        assert!(
            select_with_probe(
                UnixSockets::Landlock,
                Err(io::Error::other("probe failure"))
            )
            .is_err()
        );
        assert_eq!(
            select(UnixSockets::Seccomp).unwrap(),
            Strategy::OfflineSeccomp
        );
    }

    #[test]
    fn fallback_errors_are_returned() {
        let error = enforce_with(
            Strategy::OfflineSeccomp,
            || panic!("landlock must not run"),
            || Err("filter failed".into()),
        );
        assert_eq!(error.unwrap_err(), "filter failed");
    }

    #[test]
    fn landlock_failure_does_not_invoke_fallback() {
        let error = enforce_with(
            Strategy::Landlock,
            || Err("landlock failed".into()),
            || panic!("fallback must not run"),
        );
        assert_eq!(error.unwrap_err(), "landlock failed");
    }
}
