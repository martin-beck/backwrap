// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Recovery primitives for a dedicated ancestor subreaper process.
//!
//! These primitives do not create the ancestor relationship or watchdog. A
//! caller must create a dedicated process before spawning the worker, retain
//! its cgroup independently, and call cleanup after worker failure.

use std::io;
use std::time::{Duration, Instant};

use crate::process_lifecycle::Cgroup;

/// A dedicated process that owns all children and becomes their subreaper.
pub struct Subreaper {
    _private: (),
}

impl Subreaper {
    /// Set process-wide subreaper state before creating transaction children.
    ///
    /// # Safety
    /// This must run in a dedicated single-threaded process with no unrelated
    /// children. No signal handler or other thread may wait for its children,
    /// ignore SIGCHLD, or enable automatic reaping until cleanup completes.
    pub unsafe fn enable() -> io::Result<Self> {
        // SAFETY: this changes only the current process subreaper flag.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _private: () })
    }

    /// Kill the transaction cgroup, then reap every adopted/direct child.
    ///
    /// A timeout or error is not proof of quiescence. Keep the cgroup and
    /// transaction state for recovery, including after this method fails.
    pub fn terminate_and_reap(&self, cgroup: &Cgroup, timeout: Duration) -> io::Result<()> {
        let started = Instant::now();
        let tree = cgroup.terminate_and_wait(timeout);
        let reaped = self.reap_all(timeout.saturating_sub(started.elapsed()));
        tree.and(reaped)
    }

    fn reap_all(&self, timeout: Duration) -> io::Result<()> {
        let started = Instant::now();
        loop {
            let mut status = 0;
            // SAFETY: this dedicated process exclusively owns all its children.
            let result = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if result > 0 {
                continue;
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    return Ok(());
                }
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "subreaper still has live children",
                ));
            }
            std::thread::sleep(
                Duration::from_millis(10).min(timeout.saturating_sub(started.elapsed())),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    #[ignore = "requires an explicitly delegated disposable cgroup-v2 parent"]
    fn reaps_adopted_descendant_after_worker_death() {
        const CHILD: &str = "BACKWRAP_SUBREAPER_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            run_dedicated_process();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_recovery::tests::reaps_adopted_descendant_after_worker_death",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subreaper subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn run_dedicated_process() {
        use std::io::Read;

        let parent = std::env::var_os("BACKWRAP_TEST_CGROUP_PARENT").unwrap();
        let directory = tempfile::Builder::new()
            .prefix("backwrap-subreaper-")
            .tempdir_in(parent)
            .unwrap();
        // SAFETY: this test process has no unrelated children or reapers.
        let reaper = unsafe { Subreaper::enable() }.unwrap();
        // SAFETY: this test exclusively owns the disposable cgroup.
        let cgroup = unsafe { Cgroup::open(directory.path()) }.unwrap();
        let mut worker = Command::new("/bin/sh")
            .args(["-c", "read x; /bin/sleep 30 & printf ready >&2; wait"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // SAFETY: this process exclusively owns worker and its wait status.
        let identity = unsafe { crate::pidfd_lifecycle::ChildIdentity::open(&worker) }.unwrap();
        // SAFETY: worker is blocked reading stdin, cannot fork before release.
        unsafe { cgroup.attach_gated_child(&identity, &worker) }.unwrap();
        use std::io::Write;
        worker.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut ready = [0; 5];
        worker
            .stderr
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready");
        // SAFETY: this test owns the live direct worker.
        assert_eq!(unsafe { libc::kill(worker.id() as i32, libc::SIGKILL) }, 0);
        assert!(!worker.wait().unwrap().success());
        reaper
            .terminate_and_reap(&cgroup, Duration::from_secs(3))
            .unwrap();
        let mut status = 0;
        // SAFETY: this dedicated test process exclusively owns child waits.
        assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}
