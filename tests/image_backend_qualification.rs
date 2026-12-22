// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable-guest qualification of mke2fs directory population.

#![cfg(target_os = "linux")]

use backwrap::export_fidelity::{Limits, compare};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} failed: {status}")))
    }
}

fn timestamp(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    let times = [libc::timespec {
        tv_sec: 1_600_000_000,
        tv_nsec: 123_456_789,
    }; 2];
    // SAFETY: the file descriptor and two-element times array are valid.
    if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[test]
fn missing_and_failing_tools_are_errors() {
    assert!(run("/definitely-not-an-image-tool", &[]).is_err());
    assert!(run("/bin/false", &[]).is_err());
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk"]
fn mke2fs_image_is_reopened_read_only_and_compared() -> io::Result<()> {
    qualify_image(false)
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and rsync"]
fn rsync_image_is_reopened_read_only_and_compared() -> io::Result<()> {
    qualify_image(true)
}

fn qualify_image(use_rsync: bool) -> io::Result<()> {
    run("/usr/sbin/mke2fs", &["-V"])?;
    let scratch = if use_rsync {
        Path::new("/scratch/rsync")
    } else {
        Path::new("/scratch/mke2fs")
    };
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let image = scratch.join("candidate.img");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    fs::create_dir(source.join("directory"))?;
    fs::write(source.join("directory/file"), b"content")?;
    fs::set_permissions(
        source.join("directory/file"),
        fs::Permissions::from_mode(0o640),
    )?;
    fs::hard_link(source.join("directory/file"), source.join("hardlink"))?;
    let attributed = File::open(source.join("directory/file"))?;
    // SAFETY: all pointers are valid and the value is exactly five bytes.
    if unsafe {
        libc::fsetxattr(
            attributed.as_raw_fd(),
            c"user.fixture".as_ptr(),
            b"value".as_ptr().cast(),
            5,
            0,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    let mut sparse = File::create(source.join("sparse"))?;
    sparse.seek(SeekFrom::Start(65536))?;
    sparse.write_all(b"end")?;
    symlink("directory/file", source.join("link"))?;
    // SAFETY: all pointers are valid and this probes a disposable symlink.
    let link_path = std::ffi::CString::new(source.join("link").as_os_str().as_encoded_bytes())?;
    let symlink_xattr = unsafe {
        libc::lsetxattr(
            link_path.as_ptr(),
            c"user.fixture".as_ptr(),
            b"value".as_ptr().cast(),
            5,
            0,
        )
    };
    println!(
        "SYMLINK_XATTR_PROBE={}",
        if symlink_xattr == 0 {
            "supported".to_owned()
        } else {
            io::Error::last_os_error().to_string()
        }
    );
    for path in [
        source.join("directory/file"),
        source.join("sparse"),
        source.join("directory"),
        source.clone(),
    ] {
        timestamp(&path)?;
    }
    let image_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)?;
    image_file.set_len(64 * 1024 * 1024)?;
    drop(image_file);
    let image_arg = image
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 image path"))?;
    let mount_arg = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 mount path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 source path"))?;
    if use_rsync {
        run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image_arg])?;
        run(
            "/bin/mount",
            &["-t", "ext4", "-o", "loop", image_arg, mount_arg],
        )?;
        run("/usr/bin/rsync", &["--version"])?;
        fs::create_dir(mounted.join("payload"))?;
        run(
            "/usr/bin/rsync",
            &[
                "-aHAXS",
                &format!("{source_arg}/"),
                &format!("{mount_arg}/payload/"),
            ],
        )?;
        run("/bin/umount", &[mount_arg])?;
    } else {
        run(
            "/usr/sbin/mke2fs",
            &["-q", "-t", "ext4", "-F", "-d", source_arg, image_arg],
        )?;
    }
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,ro,noload", image_arg, mount_arg],
    )?;
    let result = (|| {
        assert!(
            fs::write(mounted.join("must-not-write"), b"x").is_err(),
            "image must be read-only"
        );
        let payload = if use_rsync {
            mounted.join("payload")
        } else {
            mounted.clone()
        };
        let report = compare(&source, &payload, Limits::default())?;
        println!(
            "{}_IMAGE_REPORT={report:?}",
            if use_rsync { "RSYNC" } else { "MKE2FS" }
        );
        for feature in [
            "content",
            "mode",
            "ownership",
            "hard-links",
            "symlink-target",
            "xattrs",
        ] {
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|finding| finding.feature == feature),
                "unexpected {feature} finding: {report:?}"
            );
        }
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.feature == "symlink-xattrs" && finding.unsupported)
        );
        assert!(
            !report.is_match(),
            "unverified symlink xattrs must prevent qualification"
        );
        if use_rsync {
            assert!(
                report
                    .findings
                    .iter()
                    .all(|finding| finding.path == Path::new("link")
                        && finding.feature == "symlink-xattrs"
                        && finding.unsupported),
                "unexpected finding: {report:?}"
            );
        } else {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.feature == "mtime" && !finding.unsupported),
                "fixture must expose timestamp mismatch"
            );
        }
        let candidate_file = fs::metadata(payload.join("directory/file"))?;
        let candidate_link = fs::metadata(payload.join("hardlink"))?;
        assert_eq!(
            (candidate_file.dev(), candidate_file.ino()),
            (candidate_link.dev(), candidate_link.ino())
        );
        let changed_source = scratch.join("changed-source");
        fs::create_dir(&changed_source)?;
        fs::write(changed_source.join("different"), b"changed")?;
        let changed = compare(&changed_source, &payload, Limits::default())?;
        assert!(
            changed
                .findings
                .iter()
                .any(|finding| finding.path == Path::new("different")
                    && finding.feature == "entry"
                    && !finding.unsupported)
        );
        Ok(())
    })();
    let unmount = run("/bin/umount", &[mount_arg]);
    result.and(unmount)
}
