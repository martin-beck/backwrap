// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Disposable guest fixture helper; not a production launcher.
#[cfg(target_os = "linux")]
fn main() {
    if std::env::var_os("BACKWRAP_LANDLOCK_FIXTURE").is_none() {
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("payload")) {
        if let Err(error) = payload() {
            eprintln!("payload: {error}");
            std::process::exit(1);
        }
    } else if let Err(error) = run() {
        eprintln!("fixture: {error}");
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn payload() -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    let outside = match UnixStream::connect("/outside/host.sock") {
        Ok(_) => {
            return Err(std::io::Error::other(
                "outside pathname unexpectedly connected",
            ));
        }
        Err(error) => error,
    };
    if outside.raw_os_error() != Some(libc::EACCES) {
        return Err(outside);
    }
    let abstract_addr = SocketAddr::from_abstract_name(b"backwrap-fixture-host")?;
    // The private network namespace independently hides host abstract sockets.
    let outside = UnixStream::connect_addr(&abstract_addr).unwrap_err();
    if outside.raw_os_error() != Some(libc::ECONNREFUSED) {
        return Err(outside);
    }
    let listener = UnixListener::bind("/work/inside.sock")?;
    let mut client = UnixStream::connect("/work/inside.sock")?;
    let (mut peer, _) = listener.accept()?;
    client.write_all(b"p")?;
    let mut buffer = [0];
    peer.read_exact(&mut buffer)?;
    if buffer != *b"p" {
        return Err(std::io::Error::other("pathname IPC mismatch"));
    }
    let address = SocketAddr::from_abstract_name(b"backwrap-fixture-inside")?;
    let listener = UnixListener::bind_addr(&address)?;
    let mut client = UnixStream::connect_addr(&address)?;
    let (mut peer, _) = listener.accept()?;
    client.write_all(b"a")?;
    peer.read_exact(&mut buffer)?;
    if buffer != *b"a" {
        return Err(std::io::Error::other("abstract IPC mismatch"));
    }
    std::fs::write("/work/file", b"changed")?;
    println!("LANDLOCK_PAYLOAD_PASSED");
    Ok(())
}

#[cfg(target_os = "linux")]
fn run() -> std::io::Result<()> {
    use backwrap::storage::{OverlayStorage, StorageBackend};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(std::io::Error::other("fixture must be single-threaded"));
    }
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let bwrap = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing bwrap"))?;
    let helper = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing helper"))?;
    let root = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing root"))?;
    let lower = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing lower"))?;
    let merged = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing merged"))?;
    let outside = args
        .next()
        .ok_or_else(|| std::io::Error::other("missing socket directory"))?;
    if args.next().is_some() {
        return Err(std::io::Error::other("unexpected arguments"));
    }
    let executable = std::env::current_exe()?;
    let mut layer = OverlayStorage.prepare(&root)?;
    let ns = backwrap::overlay_mount::PrivateMountNamespace::enter()?;
    let mut mount = ns.mount_overlay(&lower, &mut layer, &merged)?;
    let mut pipe = [0; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(pipe[1]) };
    let fd = writer.as_raw_fd();
    let mut command = Command::new(bwrap);
    let control = std::env::var_os("BACKWRAP_LANDLOCK_CONTROL").is_some();
    command
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--clearenv",
            "--setenv",
            "BACKWRAP_LANDLOCK_FIXTURE",
            "1",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--bind",
        ])
        .arg(&merged)
        .arg("/work")
        .arg("--ro-bind")
        .arg(&outside)
        .arg("/outside")
        .arg("--ro-bind")
        .arg(&helper)
        .arg("/helper")
        .arg("--ro-bind")
        .arg(&executable)
        .arg("/fixture");
    if control {
        command.args(["--", "/fixture", "payload"]);
    } else {
        command.args([
            "--",
            "/helper",
            "landlock",
            &fd.to_string(),
            "/fixture",
            "payload",
        ]);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the single-threaded child only modifies this status descriptor before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    drop(writer);
    let output = child.wait_with_output()?;
    let mut status = String::new();
    reader.take(1024).read_to_string(&mut status)?;
    if control {
        if output.status.success()
            || !String::from_utf8_lossy(&output.stderr)
                .contains("outside pathname unexpectedly connected")
        {
            return Err(std::io::Error::other(
                "unconfined pathname control did not connect",
            ));
        }
        mount.unmount()?;
        drop(mount);
        layer.discard()?;
        return Ok(());
    }
    if !output.status.success()
        || status != "READY\n"
        || output.stdout != b"LANDLOCK_PAYLOAD_PASSED\n"
    {
        return Err(std::io::Error::other(format!(
            "payload failed: status={status:?}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    if std::fs::read(merged.join("file"))? != b"changed"
        || std::fs::read(lower.join("file"))? != b"before"
    {
        return Err(std::io::Error::other("overlay mismatch"));
    }
    mount.unmount()?;
    drop(mount);
    layer.discard()?;
    Ok(())
}
