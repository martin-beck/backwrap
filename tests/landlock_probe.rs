// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

#![cfg(target_os = "linux")]

use backwrap::isolation_plan::LandlockProbe;
use std::process::Command;

#[test]
fn probe_child() {
    let Ok(mode) = std::env::var("BACKWRAP_ABI_TEST") else {
        return;
    };
    if mode == "blocked" {
        let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
            [(libc::SYS_landlock_create_ruleset, vec![])]
                .into_iter()
                .collect(),
            seccompiler::SeccompAction::Allow,
            seccompiler::SeccompAction::Errno(libc::EPERM as u32),
            std::env::consts::ARCH.try_into().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        seccompiler::apply_filter(&program).unwrap();
        let observed = backwrap::landlock_probe::observe();
        assert_eq!(observed.classification, LandlockProbe::Failed);
        assert_eq!(observed.error.unwrap().raw_os_error(), Some(libc::EPERM));
    } else {
        let observed = backwrap::landlock_probe::observe();
        println!("ABI_OBSERVATION={:?}", observed.classification);
        if let Ok(expected) = std::env::var("BACKWRAP_EXPECT_ABI") {
            assert_eq!(
                observed.classification,
                LandlockProbe::Abi(expected.parse().unwrap())
            );
        }
    }
}

#[test]
fn child_probe_preserves_failures() {
    for mode in ["native", "blocked"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "probe_child", "--nocapture"])
            .env("BACKWRAP_ABI_TEST", mode)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
