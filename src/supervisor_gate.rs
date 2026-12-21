// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Exclusive gate release primitive. This is not a process supervisor.

use std::io::{self, Write};

/// A terminal decision on a single owned gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Pending,
    Revoked,
    Released,
    Ambiguous,
}

/// Owns the sole gate writer. The caller must enforce sole ownership outside
/// this type and serialize peer liveness and release decisions in one loop.
pub struct Gate<W: Write> {
    writer: Option<W>,
    decision: GateDecision,
}

impl<W: Write> Gate<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: Some(writer),
            decision: GateDecision::Pending,
        }
    }

    pub fn decision(&self) -> GateDecision {
        self.decision
    }

    /// Close without writing. Revocation is valid only while no other writer
    /// exists and the caller has not already released the gate.
    pub fn revoke(&mut self) -> io::Result<()> {
        if self.decision != GateDecision::Pending {
            return Err(io::Error::other("gate decision is already terminal"));
        }
        self.writer.take();
        self.decision = GateDecision::Revoked;
        Ok(())
    }

    /// Write exactly one release byte. A write error is ambiguous: callers
    /// must perform post-release cleanup and retain state until quiescent.
    pub fn release(&mut self) -> io::Result<()> {
        if self.decision != GateDecision::Pending {
            return Err(io::Error::other("gate decision is already terminal"));
        }
        let mut writer = self.writer.take().expect("pending gate owns writer");
        self.decision = GateDecision::Ambiguous;
        writer.write_all(b"G")?;
        self.decision = GateDecision::Released;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_is_once_only() {
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        gate.release().unwrap();
        assert_eq!(gate.decision(), GateDecision::Released);
        assert!(gate.release().is_err());
        assert!(gate.revoke().is_err());
        assert_eq!(bytes, b"G");
    }

    #[test]
    fn revoked_gate_cannot_release() {
        let mut bytes = Vec::new();
        let mut gate = Gate::new(&mut bytes);
        gate.revoke().unwrap();
        assert_eq!(gate.decision(), GateDecision::Revoked);
        assert!(gate.release().is_err());
        assert!(bytes.is_empty());
    }

    struct FailedWrite;
    impl Write for FailedWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("injected write failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_failure_is_ambiguous_and_terminal() {
        let mut gate = Gate::new(FailedWrite);
        assert!(gate.release().is_err());
        assert_eq!(gate.decision(), GateDecision::Ambiguous);
        assert!(gate.release().is_err());
        assert!(gate.revoke().is_err());
    }

    #[test]
    fn revocation_closes_the_only_pipe_writer() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut gate = Gate::new(writer);
        gate.revoke().unwrap();
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn release_sends_one_byte_then_closes_pipe() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let mut gate = Gate::new(writer);
        gate.release().unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"G");
    }

    #[test]
    fn write_zero_is_ambiguous() {
        struct ZeroWrite;
        impl Write for ZeroWrite {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut gate = Gate::new(ZeroWrite);
        assert_eq!(gate.release().unwrap_err().kind(), io::ErrorKind::WriteZero);
        assert_eq!(gate.decision(), GateDecision::Ambiguous);
    }

    #[test]
    fn dropping_pending_gate_closes_writer_without_release() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0; 2];
        // SAFETY: fds points to two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two distinct owned descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        drop(Gate::new(writer));
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }
}
