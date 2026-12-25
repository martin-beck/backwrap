// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable, single-threaded test executable; not an installed CLI command.

#[cfg(target_os = "linux")]
fn main() {
    if std::env::var_os("BACKWRAP_FIXTURE_CHILD").is_none() {
        return;
    }
    let task_count = std::fs::read_dir("/proc/self/task")
        .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
        .map(|entries| entries.len());
    if !matches!(task_count, Ok(1)) {
        eprintln!("fixture child requires exactly one thread");
        std::process::exit(1);
    }
    if let Err(error) = run() {
        eprintln!("fixture child failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn run() -> std::io::Result<()> {
    use std::path::{Path, PathBuf};

    let mut args = std::env::args_os().skip(1);
    let mode = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing mode"))?;
    let bwrap = PathBuf::from(
        args.next()
            .ok_or_else(|| std::io::Error::other("missing bubblewrap"))?,
    );
    let helper = PathBuf::from(
        args.next()
            .ok_or_else(|| std::io::Error::other("missing helper"))?,
    );
    let root = PathBuf::from(
        args.next()
            .ok_or_else(|| std::io::Error::other("missing root"))?,
    );
    let lower = PathBuf::from(
        args.next()
            .ok_or_else(|| std::io::Error::other("missing lower"))?,
    );
    let merged = PathBuf::from(
        args.next()
            .ok_or_else(|| std::io::Error::other("missing merged"))?,
    );
    if args.next().is_some()
        || (mode != "success"
            && mode != "retained"
            && mode != "btrfs-retained"
            && mode != "btrfs-bound"
            && mode != "btrfs-failure"
            && mode != "failure"
            && mode != "handshake-failure")
    {
        return Err(std::io::Error::other("invalid fixture child arguments"));
    }
    let selected_bwrap = if mode == "success"
        || mode == "retained"
        || mode == "btrfs-retained"
        || mode == "btrfs-bound"
        || mode == "handshake-failure"
    {
        bwrap.as_path()
    } else {
        Path::new("/does-not-exist-backwrap")
    };
    // SAFETY: this test executable is a fresh, single-threaded disposable guest
    // process; its test-owned paths and helper are supplied by the harness.
    let selected_helper = if mode == "handshake-failure" {
        Path::new("/does-not-exist-backwrap-helper")
    } else {
        &helper
    };
    let result = unsafe {
        if mode == "btrfs-bound" {
            let namespace = backwrap::overlay_mount::PrivateMountNamespace::enter()?;
            let mut journal =
                backwrap::transaction_record::ProtectedJournal::open(&root.join("journal"))?;
            backwrap::offline_fixture::run_bound_btrfs_fixture(
                selected_bwrap,
                selected_helper,
                &root,
                &lower,
                &merged,
                (&namespace, &mut journal),
                "reboot-task",
            )
            .map(Some)
        } else if mode == "btrfs-retained" || mode == "btrfs-failure" {
            backwrap::offline_fixture::run_btrfs_retained_fixture(
                selected_bwrap,
                selected_helper,
                &root,
                &lower,
                &merged,
            )
            .map(Some)
        } else if mode == "retained" {
            backwrap::offline_fixture::run_retained_fixture(
                selected_bwrap,
                selected_helper,
                &root,
                &lower,
                &merged,
            )
            .map(Some)
        } else {
            backwrap::offline_fixture::run_controlled_fixture(
                selected_bwrap,
                selected_helper,
                &root,
                &lower,
                &merged,
            )
            .map(|()| None)
        }
    };
    if let Err(error) = &result {
        eprintln!("fixture operation failed: {error}");
    }
    let valid = if mode == "retained" || mode == "btrfs-retained" || mode == "btrfs-bound" {
        result.is_ok_and(|path| {
            path.is_some_and(|path| {
                path.parent() == Some(root.as_path())
                    && std::fs::read(path.join("upper/file"))
                        .is_ok_and(|content| content == b"changed")
                    && std::fs::read(lower.join("file")).is_ok_and(|content| content == b"before")
                    && std::fs::read_dir(&merged).is_ok_and(|mut entries| entries.next().is_none())
            })
        })
    } else if mode == "success" {
        result.is_ok()
            && std::fs::read_dir(&merged).is_ok_and(|mut entries| entries.next().is_none())
    } else if mode == "failure" || mode == "btrfs-failure" {
        result.is_err_and(|error| {
            error.kind() == std::io::ErrorKind::NotFound
                && error
                    .to_string()
                    .starts_with("bubblewrap spawn after overlay mount:")
        }) && std::fs::read(merged.join("file")).is_ok_and(|content| content == b"before")
            && std::fs::read(lower.join("file")).is_ok_and(|content| content == b"before")
    } else {
        result.is_err()
            && std::fs::read(merged.join("file")).is_ok_and(|content| content == b"before")
            && std::fs::read(lower.join("file")).is_ok_and(|content| content == b"before")
            && unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
    };
    if valid {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "unexpected fixture result or mount state",
        ))
    }
}
