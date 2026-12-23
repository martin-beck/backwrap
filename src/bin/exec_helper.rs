// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Internal trusted launcher helper. This is not a sandbox or rollback runtime.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap-exec-helper: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("backwrap-exec-helper requires Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or("missing socket policy")?;
    let capability_drop = first == "--drop-capabilities";
    let first = if capability_drop {
        args.next().ok_or("missing socket policy")?
    } else {
        first
    };
    let copy_directories = if first == "--copy-directory-fds" {
        let parse_fd = |value: std::ffi::OsString| {
            value
                .to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|fd| *fd >= 3)
        };
        Some([
            parse_fd(args.next().ok_or("missing source directory descriptor")?)
                .ok_or("invalid source directory descriptor")?,
            parse_fd(
                args.next()
                    .ok_or("missing destination directory descriptor")?,
            )
            .ok_or("invalid destination directory descriptor")?,
        ])
    } else {
        None
    };
    let first = if copy_directories.is_some() {
        args.next().ok_or("missing gate descriptor")?
    } else {
        first
    };
    let identity_fd = if first == "--identity-fd" {
        Some(
            args.next()
                .ok_or("missing identity descriptor")?
                .to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|fd| *fd >= 3)
                .ok_or("identity descriptor must be an integer >= 3")?,
        )
    } else {
        None
    };
    let first = if identity_fd.is_some() {
        args.next().ok_or("missing gate descriptor")?
    } else {
        first
    };
    let gate_fd = if first == "--gate-fd" {
        Some(
            args.next()
                .ok_or("missing gate descriptor")?
                .to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|fd| *fd >= 3)
                .ok_or("gate descriptor must be an integer >= 3")?,
        )
    } else {
        None
    };
    if identity_fd.is_some() && gate_fd.is_none() {
        return Err("identity descriptor requires a gate descriptor".into());
    }
    let policy = if gate_fd.is_some() {
        args.next().ok_or("missing socket policy")?
    } else {
        first
    };
    if capability_drop && policy != "offline-restricted" {
        return Err("capability reduction is available only for offline-restricted mode".into());
    }
    if policy == "trusted-copy" && gate_fd.is_none() {
        return Err("trusted-copy mode requires a supervisor gate".into());
    }
    if copy_directories.is_some()
        && (policy != "trusted-copy"
            || gate_fd.is_none()
            || capability_drop
            || identity_fd.is_some())
    {
        return Err("copy directory descriptors require gated trusted-copy mode".into());
    }
    if policy != "landlock"
        && policy != "offline-seccomp"
        && policy != "offline-restricted"
        && policy != "trusted-copy"
    {
        return Err(
            "policy must be landlock, offline-seccomp, offline-restricted or gated trusted-copy"
                .into(),
        );
    }
    let status_fd = args
        .next()
        .ok_or("missing status descriptor")?
        .to_str()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or("status descriptor must be an integer >= 3")?;
    if gate_fd == Some(status_fd) {
        return Err("gate and status descriptors must be distinct".into());
    }
    if identity_fd == Some(status_fd) || identity_fd == gate_fd && identity_fd.is_some() {
        return Err("identity, gate and status descriptors must be distinct".into());
    }
    if let Some(directories) = copy_directories {
        if directories[0] == directories[1]
            || directories
                .iter()
                .any(|fd| Some(*fd) == gate_fd || *fd == status_fd)
        {
            return Err(
                "copy directory descriptors must be distinct from control descriptors".into(),
            );
        }
        for fd in directories {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fstat initializes the supplied buffer on success.
            if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0
                || unsafe { stat.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFDIR
            {
                return Err("copy descriptor must name an open directory".into());
            }
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0
            {
                return Err("cannot retain copy directory descriptor".into());
            }
        }
    }
    let executable = args.next().ok_or("missing absolute executable")?;
    if !std::path::Path::new(&executable).is_absolute() {
        return Err("executable path must be absolute".into());
    }
    let mut argv =
        vec![CString::new(executable.as_bytes()).map_err(|_| "executable contains NUL")?];
    for arg in args {
        argv.push(CString::new(arg.as_bytes()).map_err(|_| "argument contains NUL")?);
    }
    let mut env = Vec::new();
    for (key, value) in std::env::vars_os() {
        let mut entry = key.as_bytes().to_vec();
        entry.push(61);
        entry.extend_from_slice(value.as_bytes());
        env.push(CString::new(entry).map_err(|_| "environment contains NUL")?);
    }
    let mut argv_ptrs: Vec<_> = argv.iter().map(|arg| arg.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<_> = env.iter().map(|entry| entry.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    // A close-on-exec pipe is the sole setup channel. Its owner is the supervisor.
    let flags = unsafe { libc::fcntl(status_fd, libc::F_GETFD) };
    if flags == -1
        || unsafe { libc::fcntl(status_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
    {
        return Err("cannot validate or set close-on-exec on status descriptor".into());
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the supplied stat buffer on success.
    if unsafe { libc::fstat(status_fd, stat.as_mut_ptr()) } != 0 {
        return Err("cannot inspect status descriptor".into());
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return Err("status descriptor must be a supervisor-owned pipe".into());
    }
    let status_flags = unsafe { libc::fcntl(status_fd, libc::F_GETFL) };
    if status_flags == -1 || status_flags & libc::O_ACCMODE != libc::O_WRONLY {
        return Err("status descriptor must be the writable end of a pipe".into());
    }
    if let Some(gate) = gate_fd {
        let flags = unsafe { libc::fcntl(gate, libc::F_GETFD) };
        if flags == -1
            || unsafe { libc::fcntl(gate, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
        {
            return Err("cannot validate or set close-on-exec on gate descriptor".into());
        }
        let mut gate_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(gate, gate_stat.as_mut_ptr()) } != 0 {
            return Err("cannot inspect gate descriptor".into());
        }
        let gate_stat = unsafe { gate_stat.assume_init() };
        let gate_flags = unsafe { libc::fcntl(gate, libc::F_GETFL) };
        if gate_stat.st_mode & libc::S_IFMT != libc::S_IFIFO
            || gate_flags == -1
            || gate_flags & libc::O_ACCMODE != libc::O_RDONLY
            || gate_flags & libc::O_NONBLOCK != 0
        {
            return Err("gate descriptor must be a blocking readable supervisor-owned pipe".into());
        }
        if gate_stat.st_dev == stat.st_dev && gate_stat.st_ino == stat.st_ino {
            return Err("gate and status must be different pipes".into());
        }
    }
    // SAFETY: this dedicated helper owns its descriptor table and has no other threads
    // or descriptor-owning Rust objects; only supervisor-provided stdio/status/gate survive.
    let mut preserved = vec![0, 1, 2, status_fd];
    if let Some(gate) = gate_fd {
        preserved.push(gate);
    }
    if let Some(identity) = identity_fd {
        preserved.push(identity);
    }
    if let Some(directories) = copy_directories {
        preserved.extend(directories);
    }
    preserved.sort_unstable();
    unsafe { backwrap::descriptors::close_except(&preserved) }
        .map_err(|error| format!("descriptor closure failed: {error}"))?;

    if let Some(identity) = identity_fd {
        transfer_self_pidfd(identity)
            .map_err(|error| format!("identity transfer failed: {error}"))?;
        // SAFETY: this dedicated helper owns the inherited descriptor.
        if unsafe { libc::close(identity) } != 0 {
            return Err("cannot close identity descriptor".into());
        }
    }

    if capability_drop {
        // SAFETY: this dedicated helper is single-threaded and exits on error.
        if let Err(error) = unsafe { backwrap::capabilities::drop_all() } {
            let _ = report(status_fd, b"POLICY_ERROR\n");
            return Err(format!("capability reduction failed: {error}"));
        }
    }
    let result = if policy == "trusted-copy" {
        Ok(())
    } else if policy == "landlock" {
        backwrap::unix_combined::enforce()
    } else if policy == "offline-restricted" {
        backwrap::offline_syscalls::compile().and_then(|program| {
            seccompiler::apply_filter(&program)
                .map_err(|error| format!("offline syscall filter failed: {error}"))
        })
    } else {
        backwrap::socket_filter::compile().and_then(|program| {
            seccompiler::apply_filter(&program)
                .map_err(|error| format!("offline filter failed: {error}"))
        })
    };
    if let Err(error) = result {
        let _ = report(status_fd, b"POLICY_ERROR\n");
        return Err(error);
    }
    report(status_fd, b"READY\n").map_err(|error| format!("status channel failed: {error}"))?;
    if let Some(gate) = gate_fd {
        let mut token = [0_u8; 1];
        loop {
            let count = unsafe { libc::read(gate, token.as_mut_ptr().cast(), token.len()) };
            if count == 1 {
                break;
            }
            if count == -1 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = report(status_fd, b"GATE_ERROR\n");
                return Err(format!("gate read failed: {error}"));
            }
            let _ = report(status_fd, b"GATE_ERROR\n");
            return Err("gate closed before release".into());
        }
        if token != *b"G" {
            let _ = report(status_fd, b"GATE_ERROR\n");
            return Err("invalid gate release token".into());
        }
        if unsafe { libc::close(gate) } != 0 {
            let _ = report(status_fd, b"GATE_ERROR\n");
            return Err("cannot close gate descriptor".into());
        }
    }
    // SAFETY: all strings and null-terminated pointer arrays remain live until execve.
    unsafe { libc::execve(argv[0].as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    let error = std::io::Error::last_os_error();
    let _ = report(status_fd, b"EXEC_ERROR\n");
    Err(format!("exec failed: {error}"))
}

#[cfg(target_os = "linux")]
fn transfer_self_pidfd(fd: i32) -> std::io::Result<()> {
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    let mut socket_type = 0_i32;
    let mut socket_type_size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_NONBLOCK != 0 {
        return Err(std::io::Error::other(
            "identity descriptor must be blocking",
        ));
    }
    // SAFETY: socket_type and socket_type_size are valid writable buffers.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut socket_type_size,
        )
    } < 0
        || socket_type != libc::SOCK_DGRAM
    {
        return Err(std::io::Error::other(
            "identity descriptor must be a datagram socket",
        ));
    }
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut address_size = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: address and address_size provide a writable socket-address buffer.
    if unsafe { libc::getsockname(fd, address.as_mut_ptr().cast(), &mut address_size) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: getsockname initialized the address on success.
    if address_size < std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t
        || unsafe { address.assume_init() }.ss_family != libc::AF_UNIX as libc::sa_family_t
    {
        return Err(std::io::Error::other(
            "identity descriptor must be a Unix socket",
        ));
    }
    // SAFETY: F_DUPFD_CLOEXEC creates a distinct descriptor owned by the helper.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor owned by this helper.
    let socket = unsafe { UnixDatagram::from_raw_fd(duplicate) };
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    // SAFETY: pidfd_open on the caller PID creates a new owned descriptor.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: pidfd_open succeeded and returned a new descriptor.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    backwrap::supervisor_transfer::send_and_wait(&socket, pidfd.as_fd())
}

#[cfg(target_os = "linux")]
fn report(fd: i32, message: &[u8]) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < message.len() {
        // SAFETY: the status descriptor and remaining message buffer are valid.
        let written = unsafe {
            libc::write(
                fd,
                message[offset..].as_ptr().cast(),
                message.len() - offset,
            )
        };
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "status channel closed",
            ));
        }
        offset += written as usize;
    }
    Ok(())
}
