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
    let lower = parent.path().join("lower");
    let merged = parent.path().join("merged");
    std::fs::create_dir(&lower).unwrap();
    std::fs::create_dir(&merged).unwrap();
    std::fs::write(lower.join("file"), "before").unwrap();
    // SAFETY: this test is explicitly restricted to a caller-provided disposable guest.
    unsafe {
        backwrap::offline_fixture::run_controlled_fixture(
            Path::new(&bwrap),
            Path::new(&helper),
            parent.path(),
            &lower,
            &merged,
        )
    }
    .unwrap();
    assert_eq!(std::fs::read(lower.join("file")).unwrap(), b"before");
    assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 2);

    let failed = tempfile::tempdir().unwrap();
    let failed_lower = failed.path().join("lower");
    let failed_merged = failed.path().join("merged");
    std::fs::create_dir(&failed_lower).unwrap();
    std::fs::create_dir(&failed_merged).unwrap();
    std::fs::write(failed_lower.join("file"), "before").unwrap();
    // SAFETY: this test is explicitly restricted to a caller-provided disposable guest.
    let error = unsafe {
        backwrap::offline_fixture::run_controlled_fixture(
            Path::new("/does-not-exist-backwrap"),
            Path::new(&helper),
            failed.path(),
            &failed_lower,
            &failed_merged,
        )
    };
    assert!(error.is_err());
    assert_eq!(std::fs::read(failed_lower.join("file")).unwrap(), b"before");
    assert_eq!(
        std::fs::read_dir(failed.path()).unwrap().count(),
        3,
        "failed launch must retain its transaction"
    );
}
