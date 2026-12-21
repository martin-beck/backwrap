// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Non-mutating Landlock ABI detection, not an enforcement guarantee.

use crate::isolation_plan::LandlockProbe;
use std::io;

/// A planner classification and, for failed probes, the underlying diagnostic.
#[derive(Debug)]
pub struct Observation {
    pub classification: LandlockProbe,
    pub error: Option<io::Error>,
}

/// Query the running kernel without creating or applying a ruleset.
///
/// An ABI result indicates only the kernel interface version. A launcher must
/// still enforce and verify every required right, aborting on any failure.
pub fn observe() -> Observation {
    // SAFETY: the version query accepts a null attributes pointer and zero size.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            1_u32,
        )
    };
    if result < 0 {
        classify(Err(io::Error::last_os_error()))
    } else {
        classify(Ok(result))
    }
}

fn classify(result: io::Result<libc::c_long>) -> Observation {
    match result {
        Ok(version) if version > 0 && u32::try_from(version).is_ok() => Observation {
            classification: LandlockProbe::Abi(version as u32),
            error: None,
        },
        Ok(_) => Observation {
            classification: LandlockProbe::Failed,
            error: Some(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned an invalid Landlock ABI",
            )),
        },
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
            ) =>
        {
            Observation {
                classification: LandlockProbe::Unavailable,
                error: None,
            }
        }
        Err(error) => Observation {
            classification: LandlockProbe::Failed,
            error: Some(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_kernel_results_without_fallback_on_errors() {
        for version in [1, 8, 9, 11] {
            assert_eq!(
                classify(Ok(version)).classification,
                LandlockProbe::Abi(version as u32)
            );
        }
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP] {
            let result = classify(Err(io::Error::from_raw_os_error(errno)));
            assert_eq!(result.classification, LandlockProbe::Unavailable);
            assert!(result.error.is_none());
        }
        for errno in [libc::EPERM, libc::EACCES, libc::EINVAL, libc::EFAULT] {
            let result = classify(Err(io::Error::from_raw_os_error(errno)));
            assert_eq!(result.classification, LandlockProbe::Failed);
            assert_eq!(result.error.unwrap().raw_os_error(), Some(errno));
        }
        for value in [0, -1, i64::MAX] {
            let result = classify(Ok(value));
            assert_eq!(result.classification, LandlockProbe::Failed);
            assert!(result.error.is_some());
        }
    }
}
