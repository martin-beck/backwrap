// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal trusted copy watchdog and worker; this is not an isolation boundary.
//! The caller must exclusively own the protected cgroup, paths and child waits,
//! retain independent recovery authority, and provide trusted protocol channels.
//! Neither a successful exit nor a result frame authorizes storage cleanup.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap-copy-supervisor: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-copy-supervisor requires Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::process_lifecycle::Cgroup;
    use backwrap::supervisor_recovery::{
        WorkerLaunchSpec, run_trusted_copy_worker, run_trusted_copy_worker_with_directories,
        run_watchdog, send_watchdog_outcome, take_watchdog_result_channel,
    };
    use std::ffi::OsString;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::path::Path;
    use std::time::Duration;

    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or("missing mode")?;
    let directories = if first == "--copy-directory-fds" {
        let parse = |value: OsString| {
            value
                .to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|fd| *fd >= 3)
        };
        let source = parse(args.next().ok_or("missing source descriptor")?)
            .ok_or("invalid source descriptor")?;
        let destination = parse(args.next().ok_or("missing destination descriptor")?)
            .ok_or("invalid destination descriptor")?;
        if source == destination {
            return Err("copy descriptors must differ".into());
        }
        for fd in [source, destination] {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fstat initializes stat only when the descriptor is valid.
            if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0
                || unsafe { stat.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFDIR
            {
                return Err("copy descriptors must name open directories".into());
            }
        }
        // SAFETY: this dedicated internal process owns the explicitly inherited descriptors.
        let files = unsafe {
            [
                std::fs::File::from_raw_fd(source),
                std::fs::File::from_raw_fd(destination),
            ]
        };
        if !files[0].metadata()?.is_dir() || !files[1].metadata()?.is_dir() {
            return Err("copy descriptors must name directories".into());
        }
        Some(files)
    } else {
        None
    };
    let mode = if directories.is_some() {
        args.next().ok_or("missing mode")?
    } else {
        first
    };
    let group = args.next().ok_or("missing cgroup path")?;
    let helper = args.next().ok_or("missing helper path")?;
    let executable = args.next().ok_or("missing copy executable")?;
    let timeout = args.next().ok_or("missing timeout in milliseconds")?;
    let timeout = timeout
        .to_str()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("timeout must be a positive number of milliseconds")?;
    let mut trailing: Vec<OsString> = args.collect();
    if let Some(files) = &directories {
        trailing.push(format!("/proc/self/fd/{}/.", files[0].as_raw_fd()).into());
        trailing.push(format!("/proc/self/fd/{}", files[1].as_raw_fd()).into());
    }
    for (name, path) in [
        ("cgroup", &group),
        ("helper", &helper),
        ("copy", &executable),
    ] {
        if !Path::new(path).is_absolute() {
            return Err(format!("{name} path must be absolute").into());
        }
    }
    let timeout = Duration::from_millis(timeout);
    if mode == "worker" {
        // SAFETY: this internal mode requires a dedicated parent-supplied worker channel.
        unsafe {
            if let Some(files) = &directories {
                run_trusted_copy_worker_with_directories(
                    Path::new(&helper),
                    Path::new(&executable),
                    &trailing,
                    timeout,
                    [files[0].as_raw_fd(), files[1].as_raw_fd()],
                )
            } else {
                run_trusted_copy_worker(
                    Path::new(&helper),
                    Path::new(&executable),
                    &trailing,
                    timeout,
                )
            }
        }
        .map_err(|error| io::Error::other(format!("copy worker failed: {error:?}")))?;
        return Ok(());
    }
    if mode != "watchdog" {
        return Err("mode must be watchdog or worker".into());
    }
    // SAFETY: this dedicated watchdog must be spawned with a uniquely owned
    // result channel by its trusted outer owner. Validate before starting work.
    let mut result = unsafe { take_watchdog_result_channel() }?;
    // SAFETY: the trusted owner protects this dedicated cgroup and recovery authority.
    let cgroup = unsafe { Cgroup::open(Path::new(&group)) }?;
    let mut spec = WorkerLaunchSpec::new(std::env::current_exe()?)?;
    if let Some(files) = &directories {
        spec.retain_copy_directories(&files[0], &files[1])?;
        let (source, destination) = spec
            .copy_directory_fds()
            .ok_or("missing retained directories")?;
        spec.args([
            OsString::from("--copy-directory-fds"),
            OsString::from(source.to_string()),
            OsString::from(destination.to_string()),
        ]);
    }
    spec.args([
        OsString::from("worker"),
        group,
        helper,
        executable,
        OsString::from(timeout.as_millis().to_string()),
    ]);
    if directories.is_some() {
        trailing.truncate(trailing.len() - 2);
    }
    spec.args(trailing);
    // SAFETY: this dedicated watchdog owns its worker, wait state and protected cgroup.
    let outcome = unsafe { run_watchdog(&cgroup, &spec, timeout) }?;
    send_watchdog_outcome(&mut result, &outcome)?;
    Ok(())
}
