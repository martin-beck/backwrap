use std::fs;
use std::process::Command;

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_backwrap"))
}

#[test]
fn template_can_be_checked() {
    let template = command().args(["config", "template"]).output().unwrap();
    assert!(template.status.success());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(&file, template.stdout).unwrap();
    let result = command()
        .args(["config", "check"])
        .arg(file)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("not implemented or verified"));
}

#[test]
fn check_rejects_bad_config_and_missing_file() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(&file, "version = 1\nunknown = true\n").unwrap();
    let result = command()
        .args(["config", "check"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("invalid configuration"));
    let missing = directory.path().join("missing.toml");
    let result = command()
        .args(["config", "check"])
        .arg(missing)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cannot read"));
}

#[test]
fn invalid_configuration_does_not_echo_input() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(&file, "version = 1\nsecret = 'sensitive-fixture'\n").unwrap();
    let result = command()
        .args(["config", "check"])
        .arg(file)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("sensitive-fixture"));
}

#[cfg(target_os = "linux")]
#[test]
fn socket_plan_is_a_preview_and_rejects_live_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(
        &file,
        "version = 1\n[isolation]\nunix_sockets = 'seccomp'\n",
    )
    .unwrap();
    let offline = command()
        .arg("socket-plan")
        .arg("--config")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let output = String::from_utf8_lossy(&offline.stdout);
    assert!(output.contains("offline seccomp fallback"));
    assert!(output.contains("no policy was applied"));
    let live = command()
        .args(["socket-plan", "--live", "--config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(!live.status.success());
    assert!(String::from_utf8_lossy(&live.stderr).contains("select offline mode"));
}

#[cfg(target_os = "linux")]
#[test]
fn socket_plan_rejects_invalid_config_without_echoing_it() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(&file, "version = 1\nsecret = 'sensitive-fixture'\n").unwrap();
    let result = command()
        .arg("socket-plan")
        .arg("--config")
        .arg(file)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("invalid configuration"));
    assert!(!error.contains("sensitive-fixture"));
}
