// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#[test]
fn rejects_invalid_setup_before_starting_any_work() {
    let binary = env!("CARGO_BIN_EXE_backwrap-copy-supervisor");
    let cases: &[&[&str]] = &[
        &[],
        &["unknown", "/cgroup", "/helper", "/copy", "1"],
        &["watchdog", "relative", "/helper", "/copy", "1"],
        &["watchdog", "/cgroup", "/helper", "/copy", "0"],
        &["watchdog", "/cgroup", "/helper", "/copy", "1"],
        &["worker", "/cgroup", "/helper", "/copy", "1"],
    ];
    for args in cases {
        let output = std::process::Command::new(binary)
            .env_clear()
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}
