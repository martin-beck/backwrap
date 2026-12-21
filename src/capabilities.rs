// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Capability reduction for a dedicated single-threaded execution helper.
//! This is not a sandbox and does not establish filesystem, network or process isolation.

use std::io;

const VERSION_3: u32 = 0x2008_0522;
const MAX_CAPABILITY: i32 = 1023;

#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Irreversibly remove capabilities and prevent privilege gain on exec.
///
/// Run only on a dedicated single-threaded helper before installing its final
/// syscall filter. All bounding capabilities are removed while CAP_SETPCAP is
/// still effective, then the effective, permitted, inheritable and ambient
/// sets are cleared and verified. `no_new_privs` prevents later exec from
/// regaining privileges via set-id bits or file capabilities. Failure must
/// abort the helper; it must never proceed with a partially applied policy.
/// This function mutates only the calling thread: callers must ensure there are
/// no other threads or signal handlers capable of creating one.
///
/// # Safety
/// The caller must be a dedicated single-threaded helper and must abort on
/// failure. No other thread or signal handler may create threads or capabilities.
pub unsafe fn drop_all() -> io::Result<()> {
    for capability in 0..=MAX_CAPABILITY {
        match bounding(capability) {
            Ok(0) => {}
            Ok(_) => {
                prctl(libc::PR_CAPBSET_DROP, capability as _, 0)?;
            }
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => break,
            Err(error) => return Err(error),
        }
        if capability == MAX_CAPABILITY {
            return Err(io::Error::other("capability range exceeds supported limit"));
        }
    }
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as _, 0)?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [CapabilityData::default(); 2];
    // SAFETY: the kernel reads a v3 header and its two initialized data words.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel writes exactly two v3 data words.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if data
        .iter()
        .any(|entry| entry.effective != 0 || entry.permitted != 0 || entry.inheritable != 0)
    {
        return Err(io::Error::other("capability sets remain nonempty"));
    }
    if prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0)? != 1 {
        return Err(io::Error::other("no_new_privs was not enforced"));
    }
    for capability in 0..=MAX_CAPABILITY {
        match bounding(capability) {
            Ok(0) => {}
            Ok(_) => return Err(io::Error::other("capability bounding set remains nonempty")),
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => return Ok(()),
            Err(error) => return Err(error),
        }
        if prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_IS_SET as _,
            capability as _,
        )? != 0
        {
            return Err(io::Error::other("ambient capability set remains nonempty"));
        }
    }
    Err(io::Error::other("capability range exceeds supported limit"))
}

fn bounding(capability: i32) -> io::Result<i32> {
    prctl(libc::PR_CAPBSET_READ, capability as _, 0)
}

fn prctl(option: i32, argument: libc::c_ulong, extra: libc::c_ulong) -> io::Result<i32> {
    // SAFETY: arguments are scalar values for the requested prctl operations.
    let result = unsafe { libc::prctl(option, argument, extra, 0, 0) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn reduction_clears_all_sets_or_reports_missing_authority() {
        if std::env::var_os("BACKWRAP_CAP_TEST_CHILD").is_some() {
            // SAFETY: this test runs in a disposable subprocess.
            match unsafe { drop_all() } {
                Ok(()) => {
                    // Exec must not regain capabilities when the caller is uid 0.
                    let output = Command::new("/bin/sh")
                        .args(["-c", "grep ^Cap /proc/self/status"])
                        .output()
                        .unwrap();
                    assert!(output.status.success());
                    for line in String::from_utf8(output.stdout).unwrap().lines() {
                        assert!(line.ends_with("0000000000000000"), "{line}");
                    }
                }
                Err(error) => {
                    assert!(
                        std::env::var_os("BACKWRAP_REQUIRE_CAP_DROP").is_none(),
                        "capability reduction required: {error}"
                    );
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                }
            }
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capabilities::tests::reduction_clears_all_sets_or_reports_missing_authority",
            ])
            .env("BACKWRAP_CAP_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn missing_setpcap_with_nonempty_bounding_set_fails_closed() {
        if std::env::var_os("BACKWRAP_NO_SETCAP_CHILD").is_some() {
            let mut header = Header {
                version: VERSION_3,
                pid: 0,
            };
            let mut data = [CapabilityData::default(); 2];
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) },
                0
            );
            let bit = 1u32 << 8; // Linux CAP_SETPCAP.
            data[0].effective &= !bit;
            data[0].permitted &= !bit;
            data[0].inheritable &= !bit;
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) },
                0
            );
            assert_eq!(bounding(0).unwrap(), 1); // Linux CAP_CHOWN.
            // SAFETY: this test is running in a dedicated subprocess.
            assert_eq!(
                unsafe { drop_all() }.unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capabilities::tests::missing_setpcap_with_nonempty_bounding_set_fails_closed",
            ])
            .env("BACKWRAP_NO_SETCAP_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
