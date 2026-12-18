// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! A narrowly scoped offline socket filter for use by a trusted launcher.
//!
//! This offline-only filter blocks outbound network connections too and is not
//! a transparent live default. It is not a sandbox: before applying it, the
//! launcher must close all untrusted inherited descriptors (including existing
//! io_uring and socket descriptors), drop inherited capabilities, isolate other
//! descriptor-acquisition paths, and enforce filesystem, process, network, and
//! device isolation separately. Socketpairs remain usable with read/write, but
//! message syscalls are denied. seccompiler rejects a different audit
//! architecture, including x86 32-bit socketcall on an x86_64 process.

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};

/// Compile the offline socket filter for the current Linux architecture.
///
/// The returned classic BPF program can be installed by a single-threaded
/// launcher or supplied to bubblewrap. It must not be used without the
/// independent confinement and descriptor hygiene described above.
pub fn compile() -> Result<BpfProgram, String> {
    let architecture = std::env::consts::ARCH
        .try_into()
        .map_err(|error| format!("unsupported seccomp architecture: {error}"))?;
    let denied = [
        libc::SYS_connect,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_pidfd_getfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ];
    let filter = SeccompFilter::new(
        denied.into_iter().map(|number| (number, vec![])).collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        architecture,
    )
    .map_err(|error| format!("cannot construct socket filter: {error}"))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|error| format!("cannot compile socket filter: {error}"))?;

    // x32 uses the same audit architecture as x86_64, but a separate syscall
    // number space. Kill it before seccompiler's normal syscall dispatch.
    #[cfg(target_arch = "x86_64")]
    let mut program = program;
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

/// Serialize native-endian classic BPF instructions for bubblewrap's seccomp fd.
pub fn bytes(program: &BpfProgram) -> Vec<u8> {
    let mut output = Vec::with_capacity(program.len() * 8);
    for instruction in program {
        output.extend_from_slice(&instruction.code.to_ne_bytes());
        output.push(instruction.jt);
        output.push(instruction.jf);
        output.extend_from_slice(&instruction.k.to_ne_bytes());
    }
    output
}
