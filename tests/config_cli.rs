// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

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

#[test]
fn configuration_commands_report_redacted_locations() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    let inputs = [
        ("version = 1\nunknown_sensitive = 'value_sensitive'\n", 2),
        (
            "version = 1\n[lifecycle]\nauto_rollback = 'value_sensitive'\n",
            3,
        ),
        (
            "version = 1\n[isolation]\nunix_sockets = 'value_sensitive'\n",
            3,
        ),
        ("version = 1\n[lifecycle]\nauto_rollback = [\n", 3),
        ("version = 1\nversion = 1\n# value_sensitive\n", 2),
        (
            "version = 1\r\n[isolation]\r\nunknown_sensitive = 'value_sensitive'\r\n",
            3,
        ),
    ];
    for (input, line) in inputs {
        fs::write(&file, input).unwrap();
        for args in [
            vec!["config", "check"],
            vec!["lifecycle-plan", "--config"],
            vec!["socket-plan", "--config"],
        ] {
            let result = command().args(args).arg(&file).output().unwrap();
            assert!(!result.status.success());
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(error.contains(&format!("line {line}, column ")), "{error}");
            assert!(!error.contains("unknown_sensitive"));
            assert!(!error.contains("value_sensitive"));
            assert!(error.len() < 250);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn configuration_files_are_bounded_and_regular_for_every_command() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    let commands = [
        vec!["config", "check"],
        vec!["lifecycle-plan", "--config"],
        vec!["socket-plan", "--config"],
    ];
    let limit = backwrap::config::MAX_CONFIG_BYTES;
    let mut valid = b"version = 1\n#".to_vec();
    valid.resize(limit, b'x');
    fs::write(&file, &valid).unwrap();
    for args in &commands {
        let output = command().args(args).arg(&file).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    valid.push(b'x');
    fs::write(&file, &valid).unwrap();
    for args in &commands {
        let output = command().args(args).arg(&file).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("1 MiB size limit"));
    }
    fs::write(&file, b"version = 1\n\xffsecret-value").unwrap();
    for args in &commands {
        let output = command().args(args).arg(&file).output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(error.contains("configuration must be UTF-8"));
        assert!(!error.contains("secret-value"));
    }
    for args in &commands {
        let output = command().args(args).arg(directory.path()).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("regular file"));
    }
    let missing = directory.path().join("missing.toml");
    for args in &commands {
        let output = command().args(args).arg(&missing).output().unwrap();
        assert!(!output.status.success());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn configuration_fifo_is_rejected_without_waiting_for_a_writer() {
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().unwrap();
    let fifo = directory.path().join("config-fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a valid NUL-terminated path in our temporary directory.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for args in [
        vec!["config", "check"],
        vec!["lifecycle-plan", "--config"],
        vec!["socket-plan", "--config"],
    ] {
        let mut child = command()
            .args(args)
            .arg(&fifo)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("configuration command blocked on FIFO");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rollback_request_rejects_fifo_record_without_waiting() {
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().unwrap();
    let fifo = directory.path().join("record-fifo");
    let request = directory.path().join("request.json");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a valid NUL-terminated path in our temporary directory.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut child = command()
        .arg("rollback-request")
        .arg(&fifo)
        .arg("--request-file")
        .arg(&request)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("rollback request blocked on FIFO");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!request.exists());
}

#[test]
fn lifecycle_preview_defaults_to_retain_and_does_not_create_export() {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("result");
    let result = command()
        .args([
            "lifecycle-plan",
            "--rollback",
            "filesystem",
            "--export-result",
        ])
        .arg(&destination)
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(output.contains("disabled (retain)"));
    assert!(output.contains("transaction-owned filesystem state"));
    assert!(output.contains("Result export selection: all filesystem changes"));
    assert!(output.contains("not implemented"));
    assert!(output.contains("External effects cannot be undone"));
    assert!(!destination.exists());
}

#[test]
fn lifecycle_preview_defaults_to_generated_result_without_creating_it() {
    let result = command().arg("lifecycle-plan").output().unwrap();
    assert!(result.status.success());
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(output.contains("generate independent destination at execution time"));
    assert!(output.contains("Result export selection: all filesystem changes"));
    assert!(output.contains("no state was changed"));
}

#[test]
fn rollback_request_persists_without_deleting_export_or_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("record.json");
    let request = dir.path().join("request.json");
    let result = dir.path().join("result.ext4");
    fs::write(
        &record,
        r#"{"version":1,"transaction_id":"t-1","state":"quiescent","request":null}"#,
    )
    .unwrap();
    fs::write(&result, "preserve").unwrap();
    let run = || {
        command()
            .arg("rollback-request")
            .arg(&record)
            .arg("--request-file")
            .arg(&request)
            .args(["--class", "filesystem"])
            .output()
            .unwrap()
    };
    let output = run();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("no data was deleted"));
    assert_eq!(fs::read_to_string(&result).unwrap(), "preserve");
    let saved = fs::read(&request).unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read(&request).unwrap(), saved);
}

#[test]
fn rollback_request_accepts_a_filename_in_the_current_directory() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("record.json"),
        r#"{"version":1,"transaction_id":"t-1","state":"quiescent","request":null}"#,
    )
    .unwrap();
    let output = command()
        .current_dir(dir.path())
        .args([
            "rollback-request",
            "record.json",
            "--request-file",
            "request.json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("request.json").is_file());
}

#[test]
fn rollback_request_rejects_active_and_unknown_state() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("record.json");
    let request = dir.path().join("request.json");
    for state in ["active", "unknown"] {
        fs::write(
            &record,
            format!(r#"{{"version":1,"transaction_id":"t-1","state":"{state}","request":null}}"#),
        )
        .unwrap();
        let output = command()
            .arg("rollback-request")
            .arg(&record)
            .arg("--request-file")
            .arg(&request)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!request.exists());
    }
}

#[test]
fn lifecycle_preview_loads_settings_and_rejects_unknown_classes() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("backwrap.toml");
    fs::write(
        &file,
        "version = 1\n[lifecycle]\nauto_rollback = true\nrollback = 'all'\n",
    )
    .unwrap();
    let result = command()
        .args(["lifecycle-plan", "--config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(output.contains("Automatic rollback: requested"));
    assert!(output.contains("all supported transaction-owned classes"));
    let invalid = command()
        .args(["lifecycle-plan", "--rollback", "network"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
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
