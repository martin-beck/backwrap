// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable-guest qualification of mke2fs directory population.

#![cfg(target_os = "linux")]

use backwrap::export_fidelity::{Limits, compare};
use backwrap::result_image::{
    InspectionFailure, create_stage, inspect_image_view, inspect_loop_image_view,
    inspect_open_loop_image_view, reopen_stage,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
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

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and rsync"]
fn staged_image_inspection_uses_read_only_mounted_view() -> io::Result<()> {
    let scratch = Path::new("/scratch/staged-inspection");
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    fs::write(source.join("file"), b"content")?;
    timestamp(&source.join("file"))?;
    timestamp(&source)?;
    // SAFETY: this disposable guest owns the scratch disk and paths exclusively.
    let mut image = unsafe { create_stage(scratch) }?;
    // SAFETY: this disposable guest owns the stage and trusted formatter.
    unsafe {
        image.format_ext4(
            Path::new("/usr/sbin/mke2fs"),
            64 * 1024 * 1024,
            std::time::Duration::from_secs(30),
        )
    }?;
    let image_path = image.path().to_owned();
    image.sync_for_reopen()?;
    drop(image);
    let image_arg = image_path
        .to_str()
        .ok_or_else(|| io::Error::other("image path"))?;
    let mount_arg = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("mount path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("source path"))?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,nodev", image_arg, mount_arg],
    )?;
    let copy = (|| {
        fs::create_dir(mounted.join("payload"))?;
        run(
            "/usr/bin/rsync",
            &[
                "-aHAXS",
                &format!("{source_arg}/"),
                &format!("{mount_arg}/payload/"),
            ],
        )
    })();
    finish_mounted(copy, run("/bin/umount", &[mount_arg]))?;
    run(
        "/bin/mount",
        &[
            "-t",
            "ext4",
            "-o",
            "loop,ro,noload,nodev",
            image_arg,
            mount_arg,
        ],
    )?;
    let observation = (|| {
        match fs::write(mounted.join("denied"), b"x") {
            Err(error) if error.raw_os_error() == Some(libc::EROFS) => {}
            other => {
                return Err(io::Error::other(format!(
                    "expected read-only filesystem error: {other:?}"
                )));
            }
        }
        let name = image_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("image name"))?;
        // SAFETY: the guest owns the stable image and mounted view.
        let reopened = unsafe { reopen_stage(scratch, name) }?;
        let mount_metadata = fs::metadata(&mounted)?;
        let major = libc::major(mount_metadata.dev());
        let minor = libc::minor(mount_metadata.dev());
        let loop_path = scratch.join("loop-device");
        let loop_path_c = std::ffi::CString::new(loop_path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: this disposable guest owns the scratch directory and device node.
        if unsafe {
            libc::mknod(
                loop_path_c.as_ptr(),
                libc::S_IFBLK | 0o600,
                libc::makedev(major, minor),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let loop_device = File::open(&loop_path)?;
        if !reopened.matches_read_only_loop(&loop_device)? {
            return Err(io::Error::other("mounted loop did not match staged image"));
        }
        let payload = File::open(mounted.join("payload"))?;
        if !reopened.matches_read_only_loop_view(&loop_device, &payload)? {
            return Err(io::Error::other(
                "payload view did not match staged image loop",
            ));
        }
        let unrelated = File::open(&source)?;
        if reopened.matches_read_only_loop_view(&loop_device, &unrelated)? {
            return Err(io::Error::other(
                "unrelated source matched staged image loop",
            ));
        }
        let nested = scratch.join("bind-view");
        fs::create_dir(&nested)?;
        let same_root = scratch.join("ordinary-view");
        fs::create_dir(&same_root)?;
        let scratch_fd = File::open(scratch)?;
        backwrap::export_fidelity::open_directory_beneath(&scratch_fd, Path::new("ordinary-view"))?;
        let nested_arg = nested
            .to_str()
            .ok_or_else(|| io::Error::other("bind path"))?;
        run("/bin/mount", &["--bind", mount_arg, nested_arg])?;
        let crossing =
            backwrap::export_fidelity::open_directory_beneath(&scratch_fd, Path::new("bind-view"));
        // SAFETY: this disposable guest protects both stable roots and their mounts.
        let comparison = unsafe {
            backwrap::export_fidelity::compare_open_roots(
                &scratch_fd,
                &scratch_fd,
                Limits::default(),
            )
        };
        finish_mounted(
            if crossing.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EXDEV)
                && comparison.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EXDEV)
            {
                Ok(())
            } else {
                Err(io::Error::other(
                    "bind mount crossing or comparison did not return EXDEV",
                ))
            },
            run("/bin/umount", &[nested_arg]),
        )?;
        // SAFETY: this disposable guest owns the stable scratch tree and device.
        let device = unsafe {
            backwrap::export_fidelity::open_regular_beneath(&scratch_fd, Path::new("loop-device"))
        };
        if !matches!(device, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput) {
            return Err(io::Error::other("device node was not rejected"));
        }
        let bind_file = scratch.join("bind-file");
        fs::write(&bind_file, b"placeholder")?;
        let bind_file_arg = bind_file
            .to_str()
            .ok_or_else(|| io::Error::other("bind file path"))?;
        let source_file = scratch.join("bind-source");
        fs::write(&source_file, b"regular")?;
        let source_file_arg = source_file
            .to_str()
            .ok_or_else(|| io::Error::other("source file path"))?;
        run("/bin/mount", &["--bind", source_file_arg, bind_file_arg])?;
        // SAFETY: this disposable guest owns the stable scratch tree and bind mount.
        let crossing = unsafe {
            backwrap::export_fidelity::open_regular_beneath(&scratch_fd, Path::new("bind-file"))
        };
        finish_mounted(
            if crossing.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EXDEV) {
                Ok(())
            } else {
                Err(io::Error::other("bind file crossing did not return EXDEV"))
            },
            run("/bin/umount", &[bind_file_arg]),
        )?;
        let other = unsafe { create_stage(scratch) }?;
        let other_name = other
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        drop(other);
        let other = unsafe { reopen_stage(scratch, &other_name) }?;
        if other.matches_read_only_loop(&loop_device)? {
            return Err(io::Error::other("unrelated image matched mounted loop"));
        }
        // SAFETY: this disposable guest owns the stable paths, mount and loop.
        if !matches!(
            unsafe {
                inspect_loop_image_view(
                    other,
                    &loop_device,
                    &payload,
                    &source,
                    &mounted.join("payload"),
                    Limits::default(),
                )
            },
            Err(InspectionFailure::Io { .. })
        ) {
            return Err(io::Error::other(
                "unrelated staged image was accepted for inspection",
            ));
        }
        let opened_source = File::open(&source)?;
        // SAFETY: the mounted payload came from this image and is read-only.
        let inspected = unsafe {
            inspect_open_loop_image_view(
                reopened,
                &loop_device,
                &opened_source,
                &payload,
                Limits::default(),
            )
        };
        if let Err(error) = inspected {
            return Err(io::Error::other(format!(
                "matching fixture failed inspection: {error:?}"
            )));
        }
        fs::write(source.join("file"), b"different")?;
        // SAFETY: source mutation is complete and the image remains read-only.
        let reopened = unsafe { reopen_stage(scratch, name) }?;
        // SAFETY: the guest owns both stable trees and the image association.
        match unsafe {
            inspect_image_view(
                reopened,
                &source,
                &mounted.join("payload"),
                Limits::default(),
            )
        } {
            Err(InspectionFailure::Findings { report, .. }) if !report.is_match() => {}
            _ => return Err(io::Error::other("changed source did not produce findings")),
        }
        Ok(())
    })();
    finish_mounted(observation, run("/bin/umount", &[mount_arg]))
}

fn link_xattr(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    let mut value = vec![0_u8; 256];
    // SAFETY: path is NUL-terminated and value is writable for its length.
    let length = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            c"trusted.backwrap.fixture".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if length < 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ENODATA) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    value.truncate(length as usize);
    Ok(Some(value))
}

fn set_link_xattr(path: &Path, value: &[u8]) -> io::Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: path is NUL-terminated and value is readable for the supplied length.
    if unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            c"trusted.backwrap.fixture".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn finish_mounted<T>(observation: io::Result<T>, unmount: io::Result<()>) -> io::Result<T> {
    match (observation, unmount) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(io::Error::other(format!("unmount failed: {error}"))),
        (Err(observation), Err(unmount)) => Err(io::Error::other(format!(
            "observation failed: {observation}; unmount failed: {unmount}"
        ))),
    }
}

#[test]
fn mounted_probe_reports_observation_and_cleanup_failures() {
    let both = finish_mounted::<()>(
        Err(io::Error::other("read error")),
        Err(io::Error::other("cleanup error")),
    )
    .unwrap_err()
    .to_string();
    assert!(both.contains("read error") && both.contains("cleanup error"));
    assert!(finish_mounted::<()>(Ok(()), Err(io::Error::other("cleanup error"))).is_err());
    assert!(finish_mounted::<()>(Err(io::Error::other("read error")), Ok(())).is_err());
    assert!(finish_mounted(Ok(7), Ok(())).is_ok_and(|value| value == 7));
}

fn acl(path: &Path) -> io::Result<Vec<u8>> {
    let output = Command::new("/usr/bin/getfacl")
        .args(["--numeric", "--omit-header", "--absolute-names"])
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "getfacl failed: {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

fn unprivileged_read(path: &Path) -> io::Result<bool> {
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command
        .args(["--exact", "acl_access_child", "--ignored"])
        .env("BACKWRAP_ACL_ACCESS_PATH", path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: this child-only hook calls async-signal-safe credential syscalls
    // before exec and does not access shared Rust state.
    unsafe {
        command.pre_exec(|| {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(65534) != 0
                || libc::setuid(65534) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let status = command.status()?;
    match status.code() {
        Some(0) => Ok(true),
        Some(13) => Ok(false),
        _ => Err(io::Error::other(format!("access probe failed: {status}"))),
    }
}

#[test]
#[ignore = "child process for isolated ACL access probe"]
fn acl_access_child() {
    let path = std::env::var_os("BACKWRAP_ACL_ACCESS_PATH").expect("missing ACL access path");
    let status = match File::open(path) {
        Ok(_) => 0,
        Err(error) if error.raw_os_error() == Some(libc::EACCES) => 13,
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => 14,
        Err(_) => 15,
    };
    std::process::exit(status);
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and ACL tools"]
fn posix_acl_image_probe() -> io::Result<()> {
    run("/usr/bin/setfacl", &["--version"])?;
    run("/usr/bin/getfacl", &["--version"])?;
    let scratch = Path::new("/scratch/acl");
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    fs::set_permissions(scratch, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&mounted, fs::Permissions::from_mode(0o755))?;
    fs::write(source.join("file"), b"content")?;
    fs::set_permissions(source.join("file"), fs::Permissions::from_mode(0o600))?;
    let file = source.join("file");
    run(
        "/usr/bin/setfacl",
        &[
            "-m",
            "u:65534:r--,m::r--",
            file.to_str().ok_or_else(|| io::Error::other("path"))?,
        ],
    )?;
    let expected = acl(&file)?;
    assert!(unprivileged_read(&file)?);
    let changed = source.join("changed");
    fs::write(&changed, b"content")?;
    fs::set_permissions(&changed, fs::Permissions::from_mode(0o600))?;
    run(
        "/usr/bin/setfacl",
        &[
            "-m",
            "u:65534:---,m::r--",
            changed.to_str().ok_or_else(|| io::Error::other("path"))?,
        ],
    )?;
    let missing = source.join("missing");
    fs::write(&missing, b"content")?;
    fs::set_permissions(&missing, fs::Permissions::from_mode(0o640))?;
    assert_ne!(expected, acl(&changed)?);
    assert_ne!(expected, acl(&missing)?);
    assert!(!unprivileged_read(&changed)?);
    assert!(!unprivileged_read(&missing)?);
    assert!(unprivileged_read(&source.join("does-not-exist")).is_err());
    let image = scratch.join("candidate.img");
    File::create(&image)?.set_len(64 * 1024 * 1024)?;
    let image = image
        .to_str()
        .ok_or_else(|| io::Error::other("image path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("source path"))?;
    let mount = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("mount path"))?;
    run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image])?;
    run("/bin/mount", &["-t", "ext4", "-o", "loop", image, mount])?;
    let copy = run(
        "/usr/bin/rsync",
        &["-aHAXS", &format!("{source_arg}/"), &format!("{mount}/")],
    );
    finish_mounted(copy, run("/bin/umount", &[mount]))?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,ro,noload", image, mount],
    )?;
    let observation = (|| {
        Ok::<_, io::Error>((
            acl(&mounted.join("file"))?,
            acl(&mounted.join("changed"))?,
            acl(&mounted.join("missing"))?,
            unprivileged_read(&mounted.join("file"))?,
            unprivileged_read(&mounted.join("changed"))?,
            unprivileged_read(&mounted.join("missing"))?,
        ))
    })();
    let (actual, changed_acl, missing_acl, allowed, changed_allowed, missing_allowed) =
        finish_mounted(observation, run("/bin/umount", &[mount]))?;
    assert_eq!(expected, actual);
    assert_ne!(actual, changed_acl);
    assert_ne!(actual, missing_acl);
    assert!(allowed && !changed_allowed && !missing_allowed);
    println!("POSIX_ACL_IMAGE_PROBE=passed");
    Ok(())
}

fn create_inherited_file(directory: &Path) -> io::Result<(Vec<u8>, bool)> {
    let path = directory.join("inherited");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&path)?
        .write_all(b"content")?;
    Ok((acl(&path)?, unprivileged_read(&path)?))
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and ACL tools"]
fn default_acl_image_probe() -> io::Result<()> {
    let scratch = Path::new("/scratch/default-acl");
    fs::create_dir(scratch)?;
    fs::set_permissions(scratch, fs::Permissions::from_mode(0o755))?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    for (name, entry) in [
        ("match", Some("d:u:65534:r--")),
        ("changed", Some("d:u:65534:---")),
        ("missing", None),
    ] {
        let directory = source.join(name);
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
        if let Some(entry) = entry {
            run(
                "/usr/bin/setfacl",
                &[
                    "-m",
                    entry,
                    directory.to_str().ok_or_else(|| io::Error::other("path"))?,
                ],
            )?;
        }
    }
    let expected_default = acl(&source.join("match"))?;
    assert_ne!(expected_default, acl(&source.join("changed"))?);
    assert_ne!(expected_default, acl(&source.join("missing"))?);
    let image = scratch.join("candidate.img");
    File::create(&image)?.set_len(64 * 1024 * 1024)?;
    let image = image
        .to_str()
        .ok_or_else(|| io::Error::other("image path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("source path"))?;
    let mount = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("mount path"))?;
    run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image])?;
    run("/bin/mount", &["-t", "ext4", "-o", "loop", image, mount])?;
    let copy = run(
        "/usr/bin/rsync",
        &["-aHAXS", &format!("{source_arg}/"), &format!("{mount}/")],
    );
    finish_mounted(copy, run("/bin/umount", &[mount]))?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,ro,noload", image, mount],
    )?;
    let observed_defaults = (|| {
        Ok::<_, io::Error>((
            acl(&mounted.join("match"))?,
            acl(&mounted.join("changed"))?,
            acl(&mounted.join("missing"))?,
        ))
    })();
    let (actual, changed, missing) =
        finish_mounted(observed_defaults, run("/bin/umount", &[mount]))?;
    assert_eq!(expected_default, actual);
    assert_ne!(actual, changed);
    assert_ne!(actual, missing);
    run("/bin/mount", &["-t", "ext4", "-o", "loop", image, mount])?;
    let inherited = (|| {
        Ok::<_, io::Error>((
            create_inherited_file(&mounted.join("match"))?,
            create_inherited_file(&mounted.join("changed"))?,
            create_inherited_file(&mounted.join("missing"))?,
        ))
    })();
    let (matching, changed, missing) = finish_mounted(inherited, run("/bin/umount", &[mount]))?;
    assert!(matching.1 && !changed.1 && !missing.1);
    assert_ne!(matching.0, changed.0);
    assert_ne!(matching.0, missing.0);
    println!("DEFAULT_ACL_IMAGE_PROBE=passed");
    Ok(())
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and rsync"]
fn special_object_image_probe() -> io::Result<()> {
    let scratch = Path::new("/scratch/special");
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    let fifo = std::ffi::CString::new(source.join("fifo").as_os_str().as_encoded_bytes())?;
    // SAFETY: fifo is a valid NUL-terminated path in the disposable fixture.
    if unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _socket = UnixListener::bind(source.join("socket"))?;
    let image = scratch.join("candidate.img");
    File::create(&image)?.set_len(64 * 1024 * 1024)?;
    let image = image
        .to_str()
        .ok_or_else(|| io::Error::other("image path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("source path"))?;
    let mount = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("mount path"))?;
    run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image])?;
    run("/bin/mount", &["-t", "ext4", "-o", "loop", image, mount])?;
    let copy = run(
        "/usr/bin/rsync",
        &["-aHAXS", &format!("{source_arg}/"), &format!("{mount}/")],
    );
    finish_mounted(copy, run("/bin/umount", &[mount]))?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,ro,noload", image, mount],
    )?;
    let observed = (|| {
        Ok::<_, io::Error>((
            fs::symlink_metadata(mounted.join("fifo"))?.file_type(),
            fs::symlink_metadata(mounted.join("socket"))?.file_type(),
            compare(&source, &mounted, Limits::default())?,
        ))
    })();
    let (fifo_type, socket_type, report) = finish_mounted(observed, run("/bin/umount", &[mount]))?;
    assert!(fifo_type.is_fifo());
    assert!(socket_type.is_socket());
    for path in ["fifo", "socket"] {
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.path == Path::new(path)
                    && finding.feature == "special-file"
                    && finding.unsupported)
        );
    }
    assert!(!report.is_match());
    println!("SPECIAL_OBJECT_IMAGE_PROBE=passed");
    Ok(())
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and rsync"]
fn device_node_image_probe() -> io::Result<()> {
    let scratch = Path::new("/scratch/devices");
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    for (name, kind, major, minor) in [
        ("character", libc::S_IFCHR, 1, 3),
        ("block", libc::S_IFBLK, 7, 42),
    ] {
        let path = std::ffi::CString::new(source.join(name).as_os_str().as_encoded_bytes())?;
        // SAFETY: path is a NUL-terminated name in the isolated guest fixture.
        if unsafe { libc::mknod(path.as_ptr(), kind | 0o600, libc::makedev(major, minor)) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let image = scratch.join("candidate.img");
    File::create(&image)?.set_len(64 * 1024 * 1024)?;
    let image = image
        .to_str()
        .ok_or_else(|| io::Error::other("image path"))?;
    let source_arg = source
        .to_str()
        .ok_or_else(|| io::Error::other("source path"))?;
    let mount = mounted
        .to_str()
        .ok_or_else(|| io::Error::other("mount path"))?;
    run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image])?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,nodev", image, mount],
    )?;
    let copy = run(
        "/usr/bin/rsync",
        &["-aHAXS", &format!("{source_arg}/"), &format!("{mount}/")],
    );
    finish_mounted(copy, run("/bin/umount", &[mount]))?;
    run(
        "/bin/mount",
        &["-t", "ext4", "-o", "loop,ro,noload,nodev", image, mount],
    )?;
    let observed = (|| {
        Ok::<_, io::Error>((
            fs::symlink_metadata(mounted.join("character"))?,
            fs::symlink_metadata(mounted.join("block"))?,
            compare(&source, &mounted, Limits::default())?,
        ))
    })();
    let (character, block, report) = finish_mounted(observed, run("/bin/umount", &[mount]))?;
    assert!(character.file_type().is_char_device());
    assert!(block.file_type().is_block_device());
    assert_eq!(character.rdev(), libc::makedev(1, 3));
    assert_eq!(block.rdev(), libc::makedev(7, 42));
    for path in ["character", "block"] {
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.path == Path::new(path)
                    && finding.feature == "special-file"
                    && finding.unsupported)
        );
    }
    assert!(!report.is_match());
    println!("DEVICE_NODE_IMAGE_PROBE=passed");
    Ok(())
}

#[test]
#[ignore = "requires an isolated guest with a disposable ext4 scratch disk and rsync"]
fn trusted_symlink_xattr_copy_probe() -> io::Result<()> {
    let scratch = Path::new("/scratch/symlink-xattr");
    fs::create_dir(scratch)?;
    let source = scratch.join("source");
    let mounted = scratch.join("mounted");
    fs::create_dir(&source)?;
    fs::create_dir(&mounted)?;
    symlink("target", source.join("link"))?;
    symlink("target", source.join("missing"))?;
    symlink("target", source.join("different"))?;
    set_link_xattr(&source.join("link"), b"expected")?;
    set_link_xattr(&source.join("different"), b"different")?;
    let expected = link_xattr(&source.join("link"))?;
    assert_eq!(expected.as_deref(), Some(&b"expected"[..]));
    assert_ne!(expected, link_xattr(&source.join("missing"))?);
    assert_ne!(expected, link_xattr(&source.join("different"))?);
    let control = scratch.join("control");
    fs::create_dir(&control)?;
    symlink("target", control.join("link"))?;
    let mismatched = compare(&source, &control, Limits::default())?;
    assert!(
        mismatched
            .findings
            .iter()
            .any(|finding| finding.path == Path::new("link")
                && finding.feature == "symlink-xattrs"
                && !finding.unsupported)
    );
    assert!(
        mismatched
            .findings
            .iter()
            .any(|finding| finding.path == Path::new("link")
                && finding.feature == "symlink-xattrs"
                && finding.unsupported)
    );
    set_link_xattr(&control.join("link"), b"expected")?;
    let matched = compare(&source, &control, Limits::default())?;
    assert!(
        !matched
            .findings
            .iter()
            .any(|finding| finding.path == Path::new("link")
                && finding.feature == "symlink-xattrs"
                && !finding.unsupported)
    );
    for (name, rsync) in [("rsync", true), ("mke2fs", false)] {
        let image = scratch.join(format!("{name}.img"));
        File::create(&image)?.set_len(64 * 1024 * 1024)?;
        let image = image
            .to_str()
            .ok_or_else(|| io::Error::other("image path"))?;
        let source = source
            .to_str()
            .ok_or_else(|| io::Error::other("source path"))?;
        let mount = mounted
            .to_str()
            .ok_or_else(|| io::Error::other("mount path"))?;
        if rsync {
            run("/usr/sbin/mke2fs", &["-q", "-t", "ext4", "-F", image])?;
            run("/bin/mount", &["-t", "ext4", "-o", "loop", image, mount])?;
            let copy = run(
                "/usr/bin/rsync",
                &["-aHAXS", &format!("{source}/"), &format!("{mount}/")],
            );
            let unmount = run("/bin/umount", &[mount]);
            finish_mounted(copy, unmount)?;
        } else {
            run(
                "/usr/sbin/mke2fs",
                &["-q", "-t", "ext4", "-F", "-d", source, image],
            )?;
        }
        run(
            "/bin/mount",
            &["-t", "ext4", "-o", "loop,ro,noload", image, mount],
        )?;
        let observed = (|| {
            Ok::<_, io::Error>((
                link_xattr(&mounted.join("link"))?,
                link_xattr(&mounted.join("missing"))?,
                link_xattr(&mounted.join("different"))?,
            ))
        })();
        let unmount = run("/bin/umount", &[mount]);
        let (observed, missing, different) = finish_mounted(observed, unmount)?;
        println!("TRUSTED_SYMLINK_XATTR_{name}={observed:?}");
        assert_ne!(observed, missing);
        assert_ne!(observed, different);
        assert_eq!(
            observed, expected,
            "{name} lost the trusted symlink attribute"
        );
    }
    Ok(())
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
