// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal trusted fixture watchdog. This is not a complete isolation runtime.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap-fixture-supervisor: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-fixture-supervisor requires Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn parse_nonce(value: &std::ffi::OsStr) -> Result<[u8; 16], String> {
    let text = value.to_str().ok_or("nonce must be lowercase hex")?;
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b"a"[0]..=b"f"[0]).contains(&b))
    {
        return Err("nonce must be 32 lowercase hexadecimal characters".into());
    }
    let mut nonce = [0; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| "invalid nonce")?;
    }
    if nonce == [0; 16] {
        return Err("nonce must be nonzero".into());
    }
    Ok(nonce)
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::process_lifecycle::Cgroup;
    use backwrap::supervisor_recovery::{
        WorkerLaunchSpec, run_gated_worker, run_restricted_gated_worker,
        run_watchdog_with_exec_ack, send_watchdog_outcome, take_watchdog_exec_channel,
        take_watchdog_result_channel,
    };
    use std::{ffi::OsString, io, path::Path, time::Duration};

    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    let group = args.next().ok_or("missing cgroup path")?;
    let helper = args.next().ok_or("missing helper path")?;
    let executable = args.next().ok_or("missing executable")?;
    let timeout = args.next().ok_or("missing timeout in milliseconds")?;
    let nonce_arg = args.next().ok_or("missing launch nonce")?;
    let nonce = parse_nonce(&nonce_arg)?;
    let timeout = timeout
        .to_str()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("timeout must be positive milliseconds")?;
    let trailing: Vec<OsString> = args.collect();
    for path in [&group, &helper, &executable] {
        if !Path::new(path).is_absolute() {
            return Err("cgroup, helper and executable paths must be absolute".into());
        }
    }
    let timeout = Duration::from_millis(timeout);
    if mode == "worker" || mode == "restricted-worker" {
        // SAFETY: this internal mode requires dedicated launcher-owned channels and waits.
        let result = if mode == "restricted-worker" {
            unsafe {
                run_restricted_gated_worker(
                    Path::new(&helper),
                    Path::new(&executable),
                    &trailing,
                    timeout,
                )
            }
        } else {
            unsafe {
                run_gated_worker(
                    Path::new(&helper),
                    "offline-seccomp",
                    Path::new(&executable),
                    &trailing,
                    timeout,
                )
            }
        };
        result.map_err(|error| io::Error::other(format!("fixture worker failed: {error:?}")))?;
        return Ok(());
    }
    if mode != "watchdog" && mode != "restricted-watchdog" {
        return Err(
            "mode must be watchdog, restricted-watchdog, worker or restricted-worker".into(),
        );
    }
    // SAFETY: the trusted owner uniquely supplies both separate channels.
    let mut result = unsafe { take_watchdog_result_channel() }?;
    let mut event = unsafe { take_watchdog_exec_channel() }?;
    // SAFETY: the trusted owner protects this cgroup and independent recovery authority.
    let cgroup = unsafe { Cgroup::open(Path::new(&group)) }?;
    let mut spec = WorkerLaunchSpec::new(std::env::current_exe()?)?;
    spec.args([
        OsString::from(if mode == "restricted-watchdog" {
            "restricted-worker"
        } else {
            "worker"
        }),
        group,
        helper,
        executable,
        OsString::from(timeout.as_millis().to_string()),
        nonce_arg,
    ]);
    spec.args(trailing);
    // SAFETY: the dedicated watchdog owns its worker, private channel and wait state.
    let outcome =
        unsafe { run_watchdog_with_exec_ack(&cgroup, &spec, timeout, &mut event, nonce) }?;
    send_watchdog_outcome(&mut result, &outcome)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn nonce_validation_rejects_invalid_and_zero() {
        use super::parse_nonce;
        assert_eq!(
            parse_nonce("01010101010101010101010101010101".as_ref()).unwrap(),
            [1; 16]
        );
        for value in [
            "",
            "00000000000000000000000000000000",
            "ABCDEF01010101010101010101010101",
            "0101",
        ] {
            assert!(parse_nonce(value.as_ref()).is_err());
        }
    }
}
