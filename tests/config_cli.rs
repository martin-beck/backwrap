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
