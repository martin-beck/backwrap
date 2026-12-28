// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Capability discovery for the experimental backwrap runtime.

#[cfg(target_os = "linux")]
pub mod capabilities;
pub mod config;
#[cfg(target_os = "linux")]
pub mod custodian_recovery_status;
#[cfg(target_os = "linux")]
pub mod descriptors;
pub mod doctor;
pub mod durable_rollback;
#[cfg(target_os = "linux")]
pub mod exec_observation;
#[cfg(target_os = "linux")]
pub mod execution_authorization;
#[cfg(target_os = "linux")]
pub mod export_fidelity;
#[cfg(target_os = "linux")]
pub mod guardian_status;
#[cfg(target_os = "linux")]
pub mod intent_exchange;
#[cfg(target_os = "linux")]
pub mod intent_observer;
pub mod isolation_plan;
#[cfg(target_os = "linux")]
pub mod landlock_probe;
#[cfg(target_os = "linux")]
pub mod lifecycle;
#[cfg(all(test, target_os = "linux"))]
mod manager_execution_fixture;
#[cfg(all(test, target_os = "linux"))]
mod manager_fixture;
#[cfg(all(test, target_os = "linux"))]
mod manager_live_writer_fixture;
#[cfg(target_os = "linux")]
pub mod manager_observer;
#[cfg(target_os = "linux")]
mod manager_observer_composition;
#[cfg(target_os = "linux")]
pub mod manager_process;
#[cfg(target_os = "linux")]
pub mod manager_recovery_watchdog;
#[cfg(target_os = "linux")]
pub mod offline_fixture;
#[cfg(target_os = "linux")]
pub mod offline_launch;
#[cfg(target_os = "linux")]
pub mod offline_syscalls;
#[cfg(target_os = "linux")]
pub mod overlay_mount;
#[cfg(target_os = "linux")]
pub mod owner_mount_observation;
#[cfg(target_os = "linux")]
pub mod pidfd_lifecycle;
#[cfg(target_os = "linux")]
pub mod process_lifecycle;
#[cfg(target_os = "linux")]
pub mod recovery_custodian;
#[cfg(target_os = "linux")]
pub mod recovery_handoff;
#[cfg(target_os = "linux")]
pub mod recovery_journal;
#[cfg(target_os = "linux")]
pub mod recovery_owner;
#[cfg(target_os = "linux")]
pub mod recovery_supervision;
#[cfg(target_os = "linux")]
pub mod result_image;
#[cfg(target_os = "linux")]
pub mod socket_filter;
#[cfg(target_os = "linux")]
pub mod storage;
#[cfg(target_os = "linux")]
pub mod storage_manager;
#[cfg(target_os = "linux")]
pub mod storage_snapshot;
#[cfg(target_os = "linux")]
pub mod storage_workspace;
#[cfg(target_os = "linux")]
pub mod supervisor;
#[cfg(target_os = "linux")]
pub mod supervisor_gate;
#[cfg(target_os = "linux")]
pub mod supervisor_recovery;
#[cfg(target_os = "linux")]
pub mod supervisor_transfer;
#[cfg(all(test, target_os = "linux"))]
mod test_process;
#[cfg(target_os = "linux")]
pub mod transaction_owner;
pub mod transaction_record;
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
