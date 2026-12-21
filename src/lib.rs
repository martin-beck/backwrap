// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Capability discovery for the experimental backwrap runtime.

pub mod config;
#[cfg(target_os = "linux")]
pub mod descriptors;
pub mod doctor;
pub mod durable_rollback;
#[cfg(target_os = "linux")]
pub mod exec_observation;
pub mod isolation_plan;
#[cfg(target_os = "linux")]
pub mod landlock_probe;
#[cfg(target_os = "linux")]
pub mod lifecycle;
#[cfg(target_os = "linux")]
pub mod offline_fixture;
#[cfg(target_os = "linux")]
pub mod offline_syscalls;
#[cfg(target_os = "linux")]
pub mod overlay_mount;
#[cfg(target_os = "linux")]
pub mod pidfd_lifecycle;
#[cfg(target_os = "linux")]
pub mod process_lifecycle;
#[cfg(target_os = "linux")]
pub mod socket_filter;
#[cfg(target_os = "linux")]
pub mod storage;
#[cfg(target_os = "linux")]
pub mod supervisor;
#[cfg(target_os = "linux")]
pub mod supervisor_gate;
#[cfg(target_os = "linux")]
pub mod supervisor_recovery;
#[cfg(target_os = "linux")]
pub mod unix_abstract;
#[cfg(target_os = "linux")]
pub mod unix_combined;
#[cfg(target_os = "linux")]
pub mod unix_isolation;
#[cfg(target_os = "linux")]
pub mod workspace_inspection;
#[cfg(target_os = "linux")]
pub mod workspace_snapshot;
