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
    let policy = args.next().ok_or("missing socket policy")?;
    if policy != "landlock" && policy != "offline-seccomp" {
        return Err("socket policy must be landlock or offline-seccomp".into());
    }
    let status_fd = args
        .next()
        .ok_or("missing status descriptor")?
        .to_str()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or("status descriptor must be an integer >= 3")?;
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
    // SAFETY: this dedicated helper owns its descriptor table and has no other threads
    // or descriptor-owning Rust objects; only supervisor-provided stdio/status survive.
    unsafe { backwrap::descriptors::close_except(&[0, 1, 2, status_fd]) }
        .map_err(|error| format!("descriptor closure failed: {error}"))?;

    let result = if policy == "landlock" {
        backwrap::unix_combined::enforce()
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
    // SAFETY: all strings and null-terminated pointer arrays remain live until execve.
    unsafe { libc::execve(argv[0].as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    let error = std::io::Error::last_os_error();
    let _ = report(status_fd, b"EXEC_ERROR\n");
    Err(format!("exec failed: {error}"))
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
