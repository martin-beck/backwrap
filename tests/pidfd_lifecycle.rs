#![cfg(target_os = "linux")]

use backwrap::pidfd_lifecycle::ChildIdentity;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn times_out_then_kills_and_reaps_exact_child() {
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    // SAFETY: this test is the sole owner and reaper of the child.
    let identity = unsafe { ChildIdentity::open(&child) }.unwrap();
    let error = identity
        .wait(&mut child, Duration::from_millis(20))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    identity.kill().unwrap();
    let status = identity.wait(&mut child, Duration::from_secs(5)).unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn rejects_mismatched_child_without_signalling_it() {
    let mut first = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let mut second = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    // SAFETY: this test is the sole owner and reaper of both children.
    let identity = unsafe { ChildIdentity::open(&first) }.unwrap();
    assert_eq!(
        identity
            .wait(&mut second, Duration::ZERO)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(second.try_wait().unwrap().is_none());
    identity.kill().unwrap();
    identity.wait(&mut first, Duration::from_secs(5)).unwrap();
    second.kill().unwrap();
    second.wait().unwrap();
}
