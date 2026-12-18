#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "requires a disposable guest, bubblewrap, user namespaces and fd-based OverlayFS"]
fn offline_fixture_in_disposable_guest() {
    let bwrap = std::env::var_os("BACKWRAP_FIXTURE_BWRAP").expect("set guest-local bubblewrap");
    let helper = std::env::var_os("BACKWRAP_FIXTURE_HELPER").expect("set guest-local helper");
    if std::env::var_os("BACKWRAP_FIXTURE_CHILD").is_none() {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "offline_fixture_in_disposable_guest",
                "--ignored",
                "--nocapture",
            ])
            .env("BACKWRAP_FIXTURE_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let parent = tempfile::tempdir().unwrap();
    for mode in ["success", "failure"] {
        let root = parent.path().join(mode);
        let lower = root.join("lower");
        let merged = root.join("merged");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&lower).unwrap();
        std::fs::create_dir(&merged).unwrap();
        std::fs::write(lower.join("file"), "before").unwrap();
        let fixture_bwrap = if mode == "success" {
            Path::new(&bwrap)
        } else {
            Path::new("/does-not-exist-backwrap")
        };
        // SAFETY: this test is running in a disposable, single-purpose VM. The
        // forked child performs all namespace and fixture work and then exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let result = unsafe {
                backwrap::offline_fixture::run_controlled_fixture(
                    fixture_bwrap,
                    Path::new(&helper),
                    &root,
                    &lower,
                    &merged,
                )
            };
            let valid = if mode == "success" {
                result.is_ok()
                    && std::fs::read_dir(&merged).is_ok_and(|mut entries| entries.next().is_none())
            } else {
                result.is_err_and(|error| {
                    error.kind() == std::io::ErrorKind::NotFound
                        && error
                            .to_string()
                            .starts_with("bubblewrap spawn after overlay mount:")
                }) && std::fs::read(merged.join("file")).is_ok_and(|content| content == b"before")
            };
            unsafe { libc::_exit(if valid { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        assert_eq!(std::fs::read(lower.join("file")).unwrap(), b"before");
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            if mode == "success" { 2 } else { 3 }
        );
    }
}
