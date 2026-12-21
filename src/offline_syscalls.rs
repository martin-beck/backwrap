// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Experimental default-deny syscall policy for an offline workload.
//!
//! This is not a sandbox. The helper offers this as an explicit restricted
//! mode, but it does not establish the other required layers. Before use, a
//! trusted launcher must close untrusted descriptors, drop capabilities, and
//! enforce the mount, process, network, device and namespace prerequisites in
//! `docs/DESIGN.md`. Even allowed file operations can affect external state.
//! This deliberately small policy does not promise application compatibility.

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// Compile the native x86_64 or aarch64 profile; unknown syscalls return EPERM.
///
/// The returned filter is for a dedicated single-threaded helper. Failure to
/// install it must abort execution, never trigger a weaker fallback.
pub fn compile() -> Result<BpfProgram, String> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err("offline syscall profile supports only x86_64 and aarch64".into());

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    compile_native()
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn compile_native() -> Result<BpfProgram, String> {
    let architecture = std::env::consts::ARCH
        .try_into()
        .map_err(|error| format!("unsupported seccomp architecture: {error}"))?;
    // Filesystem confinement and fd hygiene are mandatory independent layers.
    let allowed = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_getdents64,
        libc::SYS_readlinkat,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_umask,
        libc::SYS_utimensat,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_fcntl,
        libc::SYS_pipe2,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_mincore,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_wait4,
        libc::SYS_waitid,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_times,
        libc::SYS_getrusage,
        libc::SYS_getrandom,
        libc::SYS_uname,
        libc::SYS_rseq,
        libc::SYS_restart_syscall,
    ];
    let mut rules: std::collections::BTreeMap<_, _> =
        allowed.into_iter().map(|number| (number, vec![])).collect();
    // clone3 takes flags through a pointer and therefore remains denied. For
    // clone, allow only known non-namespace flags, rejecting all other bits.
    let clone_flags = (libc::CSIGNAL
        | libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID
        | libc::CLONE_CHILD_SETTID
        | libc::CLONE_VFORK) as u64;
    let condition = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(!clone_flags),
        0,
    )
    .map_err(|error| format!("cannot construct clone restriction: {error}"))?;
    rules.insert(
        libc::SYS_clone,
        vec![
            SeccompRule::new(vec![condition])
                .map_err(|error| format!("cannot construct clone rule: {error}"))?,
        ],
    );

    // Dynamic loaders query their own stack limit. Do not allow this syscall
    // to change limits or inspect a different process.
    let limit = [
        SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0),
        SeccompCondition::new(2, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .map_err(|error| format!("cannot construct limit restriction: {error}"))?;
    rules.insert(
        libc::SYS_prlimit64,
        vec![
            SeccompRule::new(limit)
                .map_err(|error| format!("cannot construct limit rule: {error}"))?,
        ],
    );

    #[cfg(target_arch = "x86_64")]
    for syscall in [
        libc::SYS_arch_prctl,
        libc::SYS_access,
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_readlink,
        libc::SYS_pipe,
        libc::SYS_dup2,
        libc::SYS_unlink,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_poll,
        libc::SYS_select,
    ] {
        rules.insert(syscall, vec![]);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        architecture,
    )
    .map_err(|error| format!("cannot construct offline syscall filter: {error}"))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|error| format!("cannot compile offline syscall filter: {error}"))?;
    #[cfg(target_arch = "x86_64")]
    let mut program = program;
    #[cfg(target_arch = "x86_64")]
    validate_x86_prefix(&program)?;
    #[cfg(target_arch = "x86_64")]
    program.splice(
        3..3,
        [
            seccompiler::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            seccompiler::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            },
            seccompiler::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_PROCESS,
            },
        ],
    );
    Ok(program)
}

#[cfg(target_arch = "x86_64")]
fn validate_x86_prefix(program: &BpfProgram) -> Result<(), String> {
    // Never splice into an unrecognized architecture-check layout.
    let expected = [
        (0x20, 0, 0, 4),
        (0x15, 1, 0, 0xc000_003e),
        (0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    if program.len() < expected.len()
        || !program
            .iter()
            .zip(expected)
            .all(|(i, e)| (i.code, i.jt, i.jf, i.k) == e)
    {
        return Err("unrecognized seccompiler architecture guard; refusing offline policy".into());
    }
    Ok(())
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn refuses_changed_or_short_architecture_prefix() {
        let mut program = compile().unwrap();
        assert!(validate_x86_prefix(&program).is_ok());
        program[1].jt = 0;
        assert!(validate_x86_prefix(&program).is_err());
        assert!(validate_x86_prefix(&program[..2].to_vec()).is_err());
    }
}
