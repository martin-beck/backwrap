// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Select a future socket-isolation mechanism without applying it.
//!
//! This module neither probes the host nor launches a process. A successful
//! plan is not evidence that isolation or rollback is enforced. Callers must
//! apply the selected mechanism exactly once and abort on any application error;
//! a failed application must never trigger selection of a different mechanism.

use crate::config::UnixSockets;
use std::fmt;

/// Whether the requested execution requires outbound provider connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Offline,
    Live,
}

/// Result of a trustworthy Landlock availability probe, not proof of enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockProbe {
    /// Kernel ABI reported by a successful probe; zero is not a valid ABI.
    Abi(u32),
    /// The kernel or environment does not support Landlock.
    Unavailable,
    /// The probe itself could not establish availability.
    Failed,
}

/// Mechanism the launcher must attempt without substituting another mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketPolicy {
    Landlock,
    SeccompOffline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    LandlockProbeFailed,
    InvalidLandlockAbi,
    LandlockAbi9Required,
    OfflineFallbackRequiresOfflineMode,
    OfflineFallbackUnavailable,
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LandlockProbeFailed => "Landlock availability could not be determined; inspect the probe failure before retrying",
            Self::InvalidLandlockAbi => "Landlock probe returned invalid ABI 0; repair the probe before retrying",
            Self::LandlockAbi9Required => "Landlock ABI 9 or newer is required for pathname Unix socket isolation",
            Self::OfflineFallbackRequiresOfflineMode => "the seccomp fallback blocks network connections; select offline mode or use a host with Landlock ABI 9 or newer",
            Self::OfflineFallbackUnavailable => "the offline seccomp fallback is unavailable on this host; use a supported host or enable Landlock ABI 9 or newer",
        })
    }
}

impl std::error::Error for PlanError {}

/// Plan one mechanism based on explicit observations; does not apply or verify it.
///
/// `seccomp_available` must only be true when the fallback can be compiled for
/// this platform. Runtime application can still fail and must then abort.
pub fn select(
    requested: UnixSockets,
    network: NetworkMode,
    landlock: LandlockProbe,
    seccomp_available: bool,
) -> Result<SocketPolicy, PlanError> {
    if requested == UnixSockets::Seccomp {
        return offline_fallback(network, seccomp_available);
    }
    match landlock {
        LandlockProbe::Failed => Err(PlanError::LandlockProbeFailed),
        LandlockProbe::Abi(0) => Err(PlanError::InvalidLandlockAbi),
        LandlockProbe::Abi(9..) => Ok(SocketPolicy::Landlock),
        LandlockProbe::Abi(_) | LandlockProbe::Unavailable => match requested {
            UnixSockets::Landlock => Err(PlanError::LandlockAbi9Required),
            UnixSockets::Auto => offline_fallback(network, seccomp_available),
            UnixSockets::Seccomp => unreachable!("handled above"),
        },
    }
}

fn offline_fallback(network: NetworkMode, available: bool) -> Result<SocketPolicy, PlanError> {
    if network != NetworkMode::Offline {
        return Err(PlanError::OfflineFallbackRequiresOfflineMode);
    }
    if !available {
        return Err(PlanError::OfflineFallbackUnavailable);
    }
    Ok(SocketPolicy::SeccompOffline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_prefers_supported_landlock_even_offline() {
        for network in [NetworkMode::Offline, NetworkMode::Live] {
            for available in [false, true] {
                for abi in [9, 10, u32::MAX] {
                    assert_eq!(
                        select(
                            UnixSockets::Auto,
                            network,
                            LandlockProbe::Abi(abi),
                            available
                        ),
                        Ok(SocketPolicy::Landlock)
                    );
                }
            }
        }
    }

    #[test]
    fn auto_uses_fallback_only_for_unsupported_landlock_offline() {
        for probe in [
            LandlockProbe::Unavailable,
            LandlockProbe::Abi(1),
            LandlockProbe::Abi(8),
        ] {
            assert_eq!(
                select(UnixSockets::Auto, NetworkMode::Offline, probe, true),
                Ok(SocketPolicy::SeccompOffline)
            );
            assert_eq!(
                select(UnixSockets::Auto, NetworkMode::Offline, probe, false),
                Err(PlanError::OfflineFallbackUnavailable)
            );
            assert_eq!(
                select(UnixSockets::Auto, NetworkMode::Live, probe, true),
                Err(PlanError::OfflineFallbackRequiresOfflineMode)
            );
        }
    }

    #[test]
    fn failed_or_invalid_probe_never_causes_auto_fallback() {
        for network in [NetworkMode::Offline, NetworkMode::Live] {
            for available in [false, true] {
                assert_eq!(
                    select(UnixSockets::Auto, network, LandlockProbe::Failed, available),
                    Err(PlanError::LandlockProbeFailed)
                );
                assert_eq!(
                    select(UnixSockets::Auto, network, LandlockProbe::Abi(0), available),
                    Err(PlanError::InvalidLandlockAbi)
                );
            }
        }
    }

    #[test]
    fn explicit_landlock_never_uses_fallback() {
        for probe in [LandlockProbe::Unavailable, LandlockProbe::Abi(8)] {
            assert_eq!(
                select(UnixSockets::Landlock, NetworkMode::Offline, probe, true),
                Err(PlanError::LandlockAbi9Required)
            );
        }
        assert_eq!(
            select(
                UnixSockets::Landlock,
                NetworkMode::Live,
                LandlockProbe::Abi(9),
                false
            ),
            Ok(SocketPolicy::Landlock)
        );
        assert_eq!(
            select(
                UnixSockets::Landlock,
                NetworkMode::Offline,
                LandlockProbe::Failed,
                true
            ),
            Err(PlanError::LandlockProbeFailed)
        );
    }

    #[test]
    fn explicit_seccomp_is_offline_only_and_requires_availability() {
        for probe in [
            LandlockProbe::Failed,
            LandlockProbe::Unavailable,
            LandlockProbe::Abi(9),
        ] {
            assert_eq!(
                select(UnixSockets::Seccomp, NetworkMode::Offline, probe, true),
                Ok(SocketPolicy::SeccompOffline)
            );
            assert_eq!(
                select(UnixSockets::Seccomp, NetworkMode::Offline, probe, false),
                Err(PlanError::OfflineFallbackUnavailable)
            );
            assert_eq!(
                select(UnixSockets::Seccomp, NetworkMode::Live, probe, true),
                Err(PlanError::OfflineFallbackRequiresOfflineMode)
            );
        }
    }

    #[test]
    fn errors_are_actionable() {
        for error in [
            PlanError::LandlockProbeFailed,
            PlanError::InvalidLandlockAbi,
            PlanError::LandlockAbi9Required,
            PlanError::OfflineFallbackRequiresOfflineMode,
            PlanError::OfflineFallbackUnavailable,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }
}
