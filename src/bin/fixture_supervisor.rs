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
        WorkerLaunchSpec, run_gated_worker, run_nested_watchdog_with_event,
        run_restricted_gated_worker, run_watchdog_with_exec_ack,
        send_exec_observed_and_wait_ack_with_owner, send_watchdog_outcome,
        take_watchdog_exec_channel, take_watchdog_lifetime_channel, take_watchdog_result_channel,
    };
    use std::{ffi::OsString, io, path::Path, time::Duration};

    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    if mode == "--drop-capabilities" {
        std::thread::sleep(Duration::from_secs(30));
        return Err("fixture helper never reported readiness".into());
    }
    if mode == "manager-worker" {
        return manager_worker(args, false);
    }
    if mode == "manager-nested-worker" {
        return manager_worker(args, true);
    }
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
    if mode == "nested-worker" {
        return nested_worker(&helper, &executable, &trailing, timeout);
    }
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
    if mode != "watchdog" && mode != "restricted-watchdog" && mode != "nested-watchdog" {
        return Err(
            "mode must be watchdog, restricted-watchdog, nested-watchdog, worker, restricted-worker or nested-worker".into(),
        );
    }
    // SAFETY: the trusted owner uniquely supplies both separate channels.
    let mut result = unsafe { take_watchdog_result_channel() }?;
    let mut event = unsafe { take_watchdog_exec_channel() }?;
    // SAFETY: the trusted owner protects this cgroup and independent recovery authority.
    let cgroup = unsafe { Cgroup::open(Path::new(&group)) }?;
    let mut spec = WorkerLaunchSpec::new(std::env::current_exe()?)?;
    spec.args([
        OsString::from(if mode == "nested-watchdog" {
            "nested-worker"
        } else if mode == "restricted-watchdog" {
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
    let outcome = if mode == "nested-watchdog" {
        // SAFETY: the retained transaction owner supplies this private channel.
        let lifetime = unsafe { take_watchdog_lifetime_channel() }?;
        // SAFETY: this dedicated watchdog and its trusted worker own the launch.
        unsafe {
            run_nested_watchdog_with_event(&cgroup, &spec, timeout, &lifetime, || {
                send_exec_observed_and_wait_ack_with_owner(&mut event, nonce, timeout, &lifetime)
            })
        }?
    } else {
        unsafe { run_watchdog_with_exec_ack(&cgroup, &spec, timeout, &mut event, nonce) }?
    };
    send_watchdog_outcome(&mut result, &outcome)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn manager_worker_arguments(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(bool, Vec<std::ffi::OsString>), &'static str> {
    let pause = match args.next() {
        Some(value) if value == "pause-after-authorization" => {
            if args.next().as_deref() != Some(std::ffi::OsStr::new("--")) {
                return Err("missing worker argument separator");
            }
            true
        }
        Some(value) if value == "--" => false,
        _ => return Err("missing worker argument separator"),
    };
    let arguments: Vec<_> = args.collect();
    if pause && !arguments.is_empty() {
        return Err("stopped fixture cannot accept payload arguments");
    }
    Ok((pause, arguments))
}

#[cfg(target_os = "linux")]
fn manager_worker(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    nested: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::FromRawFd;
    use std::path::PathBuf;
    use std::time::Duration;
    let helper = PathBuf::from(args.next().ok_or("missing helper")?);
    let payload = PathBuf::from(args.next().ok_or("missing payload")?);
    let timeout = args
        .next()
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .ok_or("invalid timeout")?;
    let namespace = args
        .next()
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 3)
        .ok_or("invalid namespace descriptor")?;
    let root = args
        .next()
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 3)
        .ok_or("invalid root descriptor")?;
    let target = PathBuf::from(args.next().ok_or("missing target")?);
    let bwrap = if nested {
        Some(PathBuf::from(args.next().ok_or("missing bubblewrap path")?))
    } else {
        None
    };
    let (pause_after_authorization, payload_args) = manager_worker_arguments(args)?;
    if namespace == root {
        return Err("duplicate descriptor".into());
    }
    for fd in [namespace, root] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let namespace = unsafe { std::os::fd::OwnedFd::from_raw_fd(namespace) };
    let root = unsafe { std::os::fd::OwnedFd::from_raw_fd(root) };
    let result = unsafe {
        if pause_after_authorization && nested {
            return Err("nested stopped fixture is unavailable".into());
        } else if pause_after_authorization {
            backwrap::supervisor_recovery::run_manager_gated_worker_stopped_fixture(
                &helper,
                &payload,
                Duration::from_millis(timeout),
                namespace,
                root,
                &target,
            )
        } else if let Some(bwrap) = bwrap {
            backwrap::supervisor_recovery::run_manager_nested_gated_worker_with_args(
                &helper,
                &payload,
                &payload_args,
                Duration::from_millis(timeout),
                namespace,
                root,
                &target,
                &bwrap,
            )
        } else {
            backwrap::supervisor_recovery::run_manager_gated_worker_with_args(
                &helper,
                &payload,
                &payload_args,
                Duration::from_millis(timeout),
                namespace,
                root,
                &target,
            )
        }
    };
    if matches!(&result, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    {
        std::process::exit(124);
    }
    result?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn nested_worker(
    helper: &std::ffi::OsStr,
    executable: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
    timeout: std::time::Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    // SAFETY: this internal mode receives uniquely owned watchdog channels.
    let (gate, mut control, transfer) =
        unsafe { backwrap::supervisor_recovery::receive_worker_setup(timeout) }?;
    transfer.set_read_timeout(Some(timeout))?;
    transfer.set_write_timeout(Some(timeout))?;
    let mut pipe = [0; 2];
    // SAFETY: pipe contains space for two descriptors.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: pipe2 returned two distinct owned descriptors.
    let (reader, writer) = unsafe {
        (
            std::fs::File::from_raw_fd(pipe[0]),
            std::fs::File::from_raw_fd(pipe[1]),
        )
    };
    control.write_all(&gate.as_raw_fd().to_be_bytes())?;
    let gate_fd = gate.as_raw_fd();
    let identity_fd = transfer.as_raw_fd();
    let status_fd = writer.as_raw_fd();
    let mut command = std::process::Command::new("/usr/bin/bwrap");
    command
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--bind",
            "/tmp",
            "/tmp",
            "--bind",
            "/btrfs",
            "/btrfs",
            "--ro-bind",
        ])
        .arg(helper)
        .arg("/backwrap-helper")
        .args([
            "--",
            "/backwrap-helper",
            "--identity-fd",
            &identity_fd.to_string(),
            "--gate-fd",
            &gate_fd.to_string(),
            "offline-seccomp",
            &status_fd.to_string(),
        ])
        .arg(executable)
        .args(args);
    // SAFETY: this dedicated worker changes flags only on owned descriptors.
    unsafe {
        command.pre_exec(move || {
            for fd in [gate_fd, identity_fd, status_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut wrapper = command.spawn()?;
    drop((gate, transfer, writer));
    let mut reader = reader;
    let mut ready = [0; 6];
    reader.read_exact(&mut ready)?;
    control.write_all(&ready)?;
    drop(control);
    let status = wrapper.wait()?;
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn manager_worker_preserves_payload_argument_bytes_and_separator() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let payload = vec![
            OsString::from("--"),
            OsString::from("pause-after-authorization"),
            OsString::from(""),
            OsString::from_vec(vec![0xff, b'x']),
        ];
        let mut input = vec![OsString::from("--")];
        input.extend(payload.iter().cloned());
        assert_eq!(
            super::manager_worker_arguments(input.into_iter()),
            Ok((false, payload))
        );
        assert_eq!(
            super::manager_worker_arguments(
                [
                    OsString::from("pause-after-authorization"),
                    OsString::from("--")
                ]
                .into_iter()
            ),
            Ok((true, Vec::new()))
        );
        for bad in [
            vec![],
            vec![OsString::from("unknown")],
            vec![OsString::from("pause-after-authorization")],
            vec![
                OsString::from("pause-after-authorization"),
                OsString::from("--"),
                OsString::from("extra"),
            ],
        ] {
            assert!(super::manager_worker_arguments(bad.into_iter()).is_err());
        }
    }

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
