#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t devtmpfs devtmpfs /dev
insmod /overlay.ko
export PATH=/bin:/usr/bin
control=$(sed -n "s/.*backwrap_control=\([^ ]*\).*/\1/p" /proc/cmdline)
if [ -n "$control" ]; then
    result=0
    mounted=0
    for module in libblake2b raid6_pq xor btrfs; do
        insmod "/$module.ko" || { code=$?; [ "$result" -ne 0 ] || result=$code; }
    done
    mkdir /btrfs
    if [ "$result" -eq 0 ]; then
        if mount -t btrfs /dev/vda /btrfs; then mounted=1; else result=$?; fi
    fi
    if [ "$result" -eq 0 ] && [ "$control" = subvolume ]; then
        /usr/bin/btrfs subvolume create /btrfs/control || result=$?
    fi
    if [ "$mounted" -eq 1 ]; then
        sync || { code=$?; [ "$result" -ne 0 ] || result=$code; }
        umount /btrfs || { code=$?; [ "$result" -ne 0 ] || result=$code; }
    fi
    sleep 1
    echo "BACKWRAP_CONTROL=$control RESULT=$result"
    poweroff -f
fi
phase=$(sed -n "s/.*backwrap_phase=\([^ ]*\).*/\1/p" /proc/cmdline)
if [ -n "$phase" ]; then
    result=0
    for module in libblake2b raid6_pq xor btrfs; do
        insmod "/$module.ko" || result=$?
    done
    mkdir /btrfs
    if [ "$result" -eq 0 ]; then
        mount -t btrfs /dev/vda /btrfs || result=$?
    fi
    if [ "$result" -eq 0 ]; then
        export BACKWRAP_FIXTURE_BWRAP=/usr/bin/bwrap
        export BACKWRAP_FIXTURE_HELPER=/backwrap-exec-helper
        export BACKWRAP_FIXTURE_RUNNER=/offline-fixture-child
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_BTRFS_REBOOT_PHASE="$phase" /identity-test --exact storage_snapshot::tests::retained_identity_survives_guest_reboot --ignored --nocapture > /tmp/reboot-test.log 2>&1 || result=$?
        cat /tmp/reboot-test.log
        grep -q "^test storage_snapshot::tests::retained_identity_survives_guest_reboot ... ok$" /tmp/reboot-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/reboot-test.log || result=1
        if [ "$result" -eq 0 ]; then
            BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_BTRFS_REBOOT_PHASE="$phase" /offline-fixture-test --exact btrfs_overlay_retained_across_guest_reboot --ignored --nocapture > /tmp/overlay-reboot-test.log 2>&1 || result=$?
            cat /tmp/overlay-reboot-test.log
            grep -q "^test btrfs_overlay_retained_across_guest_reboot ... ok$" /tmp/overlay-reboot-test.log || result=1
            grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/overlay-reboot-test.log || result=1
        fi
        sync
        umount /btrfs || result=$?
    fi
    sleep 1
    echo "BACKWRAP_REBOOT_PHASE=$phase RESULT=$result"
    poweroff -f
fi
export BACKWRAP_FIXTURE_BWRAP=/usr/bin/bwrap
export BACKWRAP_FIXTURE_HELPER=/backwrap-exec-helper
export BACKWRAP_FIXTURE_RUNNER=/offline-fixture-child
/offline-fixture-test --exact offline_fixture_in_disposable_guest --ignored --nocapture
result=$?
if [ "$result" -eq 0 ]; then
    mount -t cgroup2 cgroup2 /sys/fs/cgroup || result=$?
    mkdir /sys/fs/cgroup/backwrap-test-parent || result=$?
fi
if [ "$result" -eq 0 ] && [ -x /manager-custody-test ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_CUSTODY_TEST_MANAGER=/backwrap-storage-manager BACKWRAP_CUSTODY_PRIVILEGED=1 /manager-custody-test --exact malformed_journal_transfer_stays_held_by_actual_manager --nocapture > /tmp/manager-custody.log 2>&1 || result=$?
    cat /tmp/manager-custody.log
    grep -q "^test malformed_journal_transfer_stays_held_by_actual_manager ... ok$" /tmp/manager-custody.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-custody.log || result=1
    grep -q "^MANAGER_NAMESPACE_FAILURE_CUSTODY=passed$" /tmp/manager-custody.log || result=1
    grep -q "^MANAGER_POST_ADOPTION_CUSTODY_BOTH_STATES=passed$" /tmp/manager-custody.log || result=1
    grep -q "^OWNER_NAMESPACE_FAILURE_CUSTODY=passed$" /tmp/manager-custody.log || result=1
    if [ "$result" -eq 0 ]; then echo "MANAGER_CUSTODY_EXECUTABLE_TEST=passed"; fi
fi
if [ "$result" -eq 0 ] && [ ! -x /usr/bin/btrfs ]; then
    mkdir /btrfs || result=$?
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    for module in libblake2b raid6_pq xor btrfs; do
        insmod "/$module.ko" || result=$?
    done
    mkdir /btrfs
    if [ "$result" -eq 0 ]; then
        mount -t btrfs /dev/vda /btrfs || result=$?
    fi
    if [ "$result" -eq 0 ]; then
        [ -x /recovery-manager-test ] || result=1
        if [ "$result" -eq 0 ]; then
            TMPDIR=/btrfs BACKWRAP_TEST_STORAGE_MANAGER=/backwrap-storage-manager /recovery-manager-test --nocapture > /tmp/recovery-manager.log 2>&1 || result=$?
            cat /tmp/recovery-manager.log
            grep -q "^test result: ok. 5 passed; 0 failed;" /tmp/recovery-manager.log || result=1
            if [ "$result" -eq 0 ]; then echo "RECOVERY_MANAGER_EXECUTABLE_TEST=passed"; fi
            if [ "$result" -eq 0 ]; then
                TMPDIR=/btrfs BACKWRAP_TEST_STORAGE_MANAGER=/backwrap-storage-manager /recovery-manager-test --ignored --exact self_owned_manager_acquires_and_retains_journal --nocapture > /tmp/self-owned-manager.log 2>&1 || result=$?
                cat /tmp/self-owned-manager.log
                grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/self-owned-manager.log || result=1
                grep -q "^MANAGER_SELF_OWNED_CUSTODY=passed$" /tmp/self-owned-manager.log || result=1
            fi
        fi
    fi
    if [ "$result" -eq 0 ]; then
        TMPDIR=/btrfs /identity-test --exact transaction_record::tests::authorization_rejects_replaced_entries_before_callback --nocapture > /tmp/authorization-journal-identity.log 2>&1 || result=$?
        cat /tmp/authorization-journal-identity.log
        grep -q "^test transaction_record::tests::authorization_rejects_replaced_entries_before_callback ... ok$" /tmp/authorization-journal-identity.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/authorization-journal-identity.log || result=1
        if [ "$result" -eq 0 ]; then echo "JOURNAL_AUTHORIZATION_IDENTITY=passed"; fi
    fi
    if [ "$result" -eq 0 ]; then
        for test in result_completion_faults_preserve_reconcilable_evidence result_completion_retains_intent_until_synced_receipt_and_reopens result_completion_recovers_after_process_exit_post_unlink result_completion_supports_multiple_results_at_distinct_journal_heads unresolved_result_intent_fences_normal_authorized_and_recovery_transitions; do
            TMPDIR=/btrfs /identity-test --exact "transaction_record::tests::$test" --nocapture > "/tmp/$test.log" 2>&1 || result=$?
            cat "/tmp/$test.log"
            grep -q "^test transaction_record::tests::$test ... ok$" "/tmp/$test.log" || result=1
            grep -q "^test result: ok. 1 passed; 0 failed;" "/tmp/$test.log" || result=1
            [ "$result" -eq 0 ] || break
        done
        if [ "$result" -eq 0 ]; then echo "RESULT_COMPLETION_BTRFS_TESTS=passed"; fi
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --exact recovery_journal::tests::btrfs_guest_layout_and_sync_failure_preserve_evidence --ignored --nocapture > /tmp/journal-layout.log 2>&1 || result=$?
        cat /tmp/journal-layout.log
        grep -q "^test recovery_journal::tests::btrfs_guest_layout_and_sync_failure_preserve_evidence ... ok$" /tmp/journal-layout.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/journal-layout.log || result=1
        grep -q "^BTRFS_JOURNAL_LAYOUT_SYNC_FAILURE=passed$" /tmp/journal-layout.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --exact storage_manager::tests::initialization_faults_retain_lock_and_require_reconciliation --nocapture > /tmp/manager-initialization-faults.log 2>&1 || result=$?
        cat /tmp/manager-initialization-faults.log
        grep -q "^BTRFS_MANAGER_INITIALIZATION_FAULTS=passed$" /tmp/manager-initialization-faults.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-initialization-faults.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /offline-fixture-test --exact btrfs_baseline_offline_fixture_in_disposable_guest --ignored --nocapture
        result=$?
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --exact transaction_record::tests::transferred_retained_journal_reconciles_interrupted_transition --nocapture > /tmp/retained-transition.log 2>&1 || result=$?
        cat /tmp/retained-transition.log
        grep -q "^test transaction_record::tests::transferred_retained_journal_reconciles_interrupted_transition ... ok$" /tmp/retained-transition.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/retained-transition.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        mkdir /btrfs/identity-test || result=$?
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs/identity-test /identity-test --exact storage_snapshot::tests::btrfs_snapshot_retains_tree_and_rejects_nested_subvolume --ignored --nocapture || result=$?
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::restricted_workspace_payload_executes_without_host_workspace_changes --nocapture > /tmp/offline-payload-test.log 2>&1 || result=$?
        cat /tmp/offline-payload-test.log
        grep -q "^test offline_launch::tests::restricted_workspace_payload_executes_without_host_workspace_changes ... ok$" /tmp/offline-payload-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-payload-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_FINALIZATION_MARKERS=/tmp/manager-finalize-markers /identity-test --ignored --exact storage_manager::tests::manager_finalizes_retained_workspace_once --nocapture > /tmp/manager-finalize.log 2>&1 || result=$?
        cat /tmp/manager-finalize.log
        grep -q "^test storage_manager::tests::manager_finalizes_retained_workspace_once ... ok$" /tmp/manager-finalize.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-finalize.log || result=1
        cat /tmp/manager-finalize-markers || result=1
        for scenario in success failed wrong-cgroup lost-response finalizing-sync retained-sync populated busy-unmount publication-drop publication-panic publication-wrong-cgroup publication-persist publication-persist-mismatch publication-complete-success publication-complete-mismatch publication-complete-wrong-cgroup publication-complete-no-intent publication-complete-ambiguous-intent publication-complete-receipt-fault publication-complete-unlink-fault publication-complete-wrong-image publication-image-sync-failure publication-stage-file-sync-failure publication-stage-directory-sync-failure publication-stage-file-replaced publication-stage-symlink-replaced publication-stage-hardlink-replaced publication-durable-begin publication-durable-unmount publication-durable-finalize publication-malformed-begin publication-malformed-unmount publication-malformed-finalize; do
            grep -q "^MANAGER_FINALIZE_SCENARIO=$scenario$" /tmp/manager-finalize-markers || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage_manager::tests::manager_prepares_real_storage_without_transferring_journal --nocapture > /tmp/storage-manager.log 2>&1 || result=$?
        cat /tmp/storage-manager.log
        grep -q "^test storage_manager::tests::manager_prepares_real_storage_without_transferring_journal ... ok$" /tmp/storage-manager.log || result=1
        for test in execed_manager_keeps_lock_and_real_mount_until_death execed_manager_retains_uncertain_preparation_and_lock execed_manager_retains_lock_when_observer_disconnects mounted_manager_retains_lock_after_each_failed_transfer managed_manager_adopts_lock_before_gate_and_outer_retains_it_after_death initialized_manager_prepares_after_adopting_existing_journal; do
            BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact "manager_process::tests::$test" --nocapture > "/tmp/$test.log" 2>&1 || result=$?
            cat "/tmp/$test.log"
            grep -q "^test manager_process::tests::$test ... ok$" "/tmp/$test.log" || result=1
        done
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/storage-manager.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_fixture::tests::mounted_observation_denies_before_watchdog_and_retains_workspace --nocapture > /tmp/manager-observation.log 2>&1 || result=$?
        cat /tmp/manager-observation.log
        grep -q "^test manager_fixture::tests::mounted_observation_denies_before_watchdog_and_retains_workspace ... ok$" /tmp/manager-observation.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-observation.log || result=1
        for scenario in None "Some(Write)" "Some(FileSync)" "Some(Publish)" "Some(ReceiptSync)" "Some(StagingSync)"; do
            grep -q "^MANAGER_OBSERVATION_SCENARIO_PASSED=$scenario$" /tmp/manager-observation.log || result=1
        done
        grep -q "^EXTERNAL_ACTIVE_GATE_SCENARIO_PASSED=published-no-watchdog$" /tmp/manager-observation.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::initialized_manager_responds_once_and_retains_workspace --nocapture > /tmp/manager-response.log 2>&1 || result=$?
        cat /tmp/manager-response.log
        grep -q "^test manager_process::tests::initialized_manager_responds_once_and_retains_workspace ... ok$" /tmp/manager-response.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-response.log || result=1
        for scenario in success mismatch wrong-cgroup disconnect lost-response partial-transfer; do
            grep -q "^MANAGER_RESPONSE_SCENARIO_PASSED=$scenario$" /tmp/manager-response.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent timeout -k 5 90 /identity-test --ignored --exact manager_execution_fixture::manager_retains_actual_watchdog_execution --nocapture > /tmp/manager-actual-execution.log 2>&1 || result=$?
        cat /tmp/manager-actual-execution.log
        grep -q "^test manager_execution_fixture::manager_retains_actual_watchdog_execution ... ok$" /tmp/manager-actual-execution.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-actual-execution.log || result=1
        for scenario in success failed; do
            grep -q "^MANAGER_ACTUAL_EXECUTION_RETAINED=$scenario$" /tmp/manager-actual-execution.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        [ -x /backwrap-storage-manager ] || result=1
        [ -x /backwrap-transaction-guardian ] || result=1
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::interrupted_manager_publication_retains_journal_after_fencing --nocapture > /tmp/manager-interrupted-publication.log 2>&1 || result=$?
        cat /tmp/manager-interrupted-publication.log
        grep -q "^test manager_process::tests::interrupted_manager_publication_retains_journal_after_fencing ... ok$" /tmp/manager-interrupted-publication.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-interrupted-publication.log || result=1
        grep -q "^MANAGER_INTERRUPTED_PUBLICATION=Previous$" /tmp/manager-interrupted-publication.log || result=1
        grep -q "^MANAGER_INTERRUPTED_PUBLICATION=Target$" /tmp/manager-interrupted-publication.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        [ -x /backwrap-manager-observer ] || result=1
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::execed_observer_exchanges_with_initialized_manager --nocapture > /tmp/manager-observer.log 2>&1 || result=$?
        cat /tmp/manager-observer.log
        grep -q "^test manager_process::tests::execed_observer_exchanges_with_initialized_manager ... ok$" /tmp/manager-observer.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-observer.log || result=1
        for scenario in success mismatch wrong-root; do
            grep -q "^MANAGER_OBSERVER_SCENARIO_PASSED=$scenario$" /tmp/manager-observer.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        [ -x /backwrap-recovery-custodian ] || result=1
        if [ -x /backwrap-recovery-custodian ]; then
            BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact recovery_custodian::tests::execed_custodian_fences_process_after_observed_guardian_exit --nocapture > /tmp/custodian.log 2>&1 || result=$?
            cat /tmp/custodian.log
            grep -q "^test recovery_custodian::tests::execed_custodian_fences_process_after_observed_guardian_exit ... ok$" /tmp/custodian.log || result=1
            grep -q "^CUSTODIAN_EXECED_FENCE=passed$" /tmp/custodian.log || result=1
            grep -q "^CUSTODIAN_FAILED_START_JOURNAL_RETAINED=passed$" /tmp/custodian.log || result=1
            grep -q "^CUSTODIAN_JOURNAL_DESCRIPTORS_RETAINED=passed$" /tmp/custodian.log || result=1
            grep -q "^CUSTODIAN_INVALID_DIRECTORY_RETAINED=passed$" /tmp/custodian.log || result=1
            grep -q "test result: ok. 1 passed; 0 failed" /tmp/custodian.log || result=1
        fi
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact recovery_custodian::tests::execed_custodian_failed_cgroup_fence_never_transfers_journal --nocapture > /tmp/custodian-fence-failure.log 2>&1 || result=$?
        cat /tmp/custodian-fence-failure.log
        grep -q "^test recovery_custodian::tests::execed_custodian_failed_cgroup_fence_never_transfers_journal ... ok$" /tmp/custodian-fence-failure.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/custodian-fence-failure.log || result=1
        grep -q "^EXECED_CUSTODIAN_FAILED_FENCE_RETAINS_JOURNAL=passed$" /tmp/custodian-fence-failure.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact recovery_supervision::tests::custodian_death_fences_all_retained_processes_and_group --nocapture > /tmp/custodian-supervision.log 2>&1 || result=$?
        cat /tmp/custodian-supervision.log
        grep -q "^test recovery_supervision::tests::custodian_death_fences_all_retained_processes_and_group ... ok$" /tmp/custodian-supervision.log || result=1
        for scenario in dead live invalid-guardian invalid-manager; do
            grep -q "^CUSTODIAN_SUPERVISION_SCENARIO=$scenario$" /tmp/custodian-supervision.log || result=1
        done
        grep -q "test result: ok. 1 passed; 0 failed" /tmp/custodian-supervision.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        [ -x /custodian-manager-test ] || result=1
        if [ -x /custodian-manager-test ]; then
            BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /custodian-manager-test --ignored --exact custodian_fences_real_manager_after_real_guardian_exit --nocapture > /tmp/custodian-manager.log 2>&1 || result=$?
            cat /tmp/custodian-manager.log
            grep -q "^test custodian_fences_real_manager_after_real_guardian_exit ... ok$" /tmp/custodian-manager.log || result=1
            grep -q "^CUSTODIAN_REAL_MANAGER_GUARDIAN_FENCE=passed$" /tmp/custodian-manager.log || result=1
        grep -q "^CUSTODIAN_INDEPENDENT_JOURNAL_LOCK=passed$" /tmp/custodian-manager.log || result=1
        grep -q "^CUSTODIAN_WRONG_LOCK_REJECTED=passed$" /tmp/custodian-manager.log || result=1
            grep -q "test result: ok. 1 passed; 0 failed" /tmp/custodian-manager.log || result=1
        fi
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_REQUIRE_LANDLOCK_V5=1 /identity-test --exact manager_observer::tests::write_denial_blocks_aliases_and_rename_but_not_inherited_fd --nocapture > /tmp/owner-write-denial.log 2>&1 || result=$?
        cat /tmp/owner-write-denial.log
        grep -q "^test manager_observer::tests::write_denial_blocks_aliases_and_rename_but_not_inherited_fd ... ok$" /tmp/owner-write-denial.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/owner-write-denial.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-launcher-death.log 2>&1 || result=$?
        cat /tmp/guarded-launcher-death.log
        grep -q "^test manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock ... ok$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_DEATH_CUSTODY=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_JOURNAL_DIRECTORIES_RETAINED=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_HANDOFF=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_ADOPTED=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_UNKNOWN=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_FENCED_RECOVERY_CHECKS=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^GUARDED_COMPLETE_RECOVERY_HANDOFF=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^CUSTODIAN_STATUS_AFTER_LAUNCHER_DEATH=passed$" /tmp/guarded-launcher-death.log || result=1
        grep -q "^CUSTODIAN_KNOWN_WRITERS_FENCED=passed$" /tmp/guarded-launcher-death.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_NESTED=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-nested-launcher-death.log 2>&1 || result=$?
        cat /tmp/guarded-nested-launcher-death.log
        grep -q "^test manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock ... ok$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_NESTED_LAUNCHER_DEATH_FENCED=passed$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_HANDOFF=passed$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_ADOPTED=passed$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_LAUNCHER_RECOVERY_UNKNOWN=passed$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_FENCED_RECOVERY_CHECKS=passed$" /tmp/guarded-nested-launcher-death.log || result=1
        grep -q "^GUARDED_COMPLETE_RECOVERY_HANDOFF=passed$" /tmp/guarded-nested-launcher-death.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_NESTED=1 BACKWRAP_DEATH_ACTIVE=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-active-launcher-death.log 2>&1 || result=$?
        cat /tmp/guarded-active-launcher-death.log
        grep -q "^test manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock ... ok$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_ACTIVE_PAYLOAD_EXECUTED=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_ACTIVE_LAUNCHER_DEATH_INTENT_FENCED=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_FENCED_RECOVERY_CHECKS=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_COMPLETE_RECOVERY_HANDOFF=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_RECEIVED_BOUNDARY_VALIDATED=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^GUARDED_RECOVERY_SENDER_OBSERVED=passed$" /tmp/guarded-active-launcher-death.log || result=1
        grep -q "^CUSTODIAN_KNOWN_WRITERS_FENCED=passed$" /tmp/guarded-active-launcher-death.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_SEPARATE_OWNER=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-separate-owner.log 2>&1 || result=$?
        cat /tmp/guarded-separate-owner.log
        grep -q "^GUARDED_SEPARATE_OWNER_RETAINS_REAL_HANDOFF=passed$" /tmp/guarded-separate-owner.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_SEPARATE_OWNER=1 BACKWRAP_DEATH_OWNER_LOSS=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-owner-loss.log 2>&1 || result=$?
        cat /tmp/guarded-owner-loss.log
        grep -q "^GUARDED_OWNER_LOSS_INDEPENDENT_FENCE=passed$" /tmp/guarded-owner-loss.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_SEPARATE_OWNER=1 BACKWRAP_DEATH_NESTED=1 BACKWRAP_DEATH_ACTIVE=1 BACKWRAP_DEATH_ACTIVE_SUPERVISOR_LOSS=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-owner-supervisor-loss.log 2>&1 || result=$?
        cat /tmp/guarded-owner-supervisor-loss.log
        grep -q "^GUARDED_ACTIVE_PAYLOAD_EXECUTED=passed$" /tmp/guarded-owner-supervisor-loss.log || result=1
        grep -q "^GUARDED_ACTIVE_SUPERVISOR_LOSS_FENCED=passed$" /tmp/guarded-owner-supervisor-loss.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_DEATH_EXPECT_PARTIAL=1 BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock --nocapture > /tmp/guarded-launcher-partial.log 2>&1 || result=$?
        cat /tmp/guarded-launcher-partial.log
        grep -q "^test manager_process::manager_launcher_death_test::real_guarded_launcher_death_retains_custodian_lock ... ok$" /tmp/guarded-launcher-partial.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-launcher-partial.log || result=1
        grep -q "^GUARDED_LAUNCHER_PARTIAL_CLEANUP=passed$" /tmp/guarded-launcher-partial.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::real_guardian_manager_observer_stays_gated --nocapture > /tmp/guarded-observer.log 2>&1 || result=$?
        cat /tmp/guarded-observer.log
        grep -q "^test manager_process::tests::real_guardian_manager_observer_stays_gated ... ok$" /tmp/guarded-observer.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-observer.log || result=1
        for scenario in success mismatch wrong-root bad-intent disconnected manager-death-before-delivery guardian-death-before-delivery; do
            for owner in false true; do
                grep -q "^GUARDED_OBSERVER_SCENARIO_PASSED=$scenario owner=$owner$" /tmp/guarded-observer.log || result=1
            done
        done
        grep -q "^GUARDED_OBSERVER_SCENARIO_PASSED=probe-unavailable owner=true$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_OBSERVER_SCENARIO_PASSED=landlock-unavailable owner=true$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_OWNER_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_PREPARATION_POST_FAILURE_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        for scenario in gated-worker gated-worker-before-placement gated-worker-timeout gated-worker-disconnected gated-worker-wrong-root gated-worker-bad-namespace gated-worker-post-authorization-death; do
            grep -q "^GUARDED_MANAGER_GATED_WORKER=$scenario$" /tmp/guarded-observer.log || result=1
        done
        grep -q "^GUARDED_WORKER_MOUNT_VERIFIED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_WORKER_HELPER_PREPARED_GATE_CLOSED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_HELPER_ARGUMENTS_PRESERVED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_HELPER_GATE_CLOSED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_OWNER_BOOTSTRAP_COMPLETED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_DELAYED_CUSTODY_LIVE=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_TRACE_GATE_OBSERVED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_RELEASED_PAYLOAD=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_MONITORED_EXEC=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_EXEC_FAILURE_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_RELEASE_FAILURE_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        for case in success release-failure observe-failure invalid-timeout zero-nonce malformed-intent existing-intent; do
            grep -q "^GUARDED_COMPOSED_EXEC_CASE=gated-worker-nested-exec-composed-$case$" /tmp/guarded-observer.log || result=1
        done
        for path in direct supervisor; do
            for stage in write file-sync publish directory-sync staging-sync; do
                grep -q "^GUARDED_COMPOSED_EXEC_CASE=gated-worker-nested-exec-composed-$path-fault-$stage$" /tmp/guarded-observer.log || result=1
            done
        done
        for case in custodian-death manager-death owner-death worker-death timeout; do
            grep -q "^GUARDED_NESTED_EXEC_CASE=gated-worker-nested-exec-$case$" /tmp/guarded-observer.log || result=1
        done
        grep -q "^GUARDED_NESTED_TRACE_FAILED_WAIT_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_TRACE_FAILED_PREPARATION_DENIED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_CUSTODIAN_LOSS_FENCED=gated-worker-nested-custodian-loss$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_CUSTODIAN_LOSS_FENCED=gated-worker-nested-custodian-loss-before-attach$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_DELAYED_GATE_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_NESTED_MISSING_HELPER_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_WORKER_INVALID_ARGUMENT_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_WORKER_OVERSIZED_ARGUMENT_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_PAYLOAD_MARKER_CONTROL=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_PAYLOAD_NAMESPACE_CONTROL=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_HELPER_START_FAILURE_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_HELPER_AFTER_SPAWN_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_HELPER_WORKER_ONLY_FENCE_RETAINS_IDENTITY=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_WORKER_MOUNT_DISCONNECT=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_WORKER_POST_AUTHORIZATION_STOP=passed$" /tmp/guarded-observer.log || result=1
        for scenario in gated-worker-wrong-root gated-worker-bad-namespace gated-worker-post-authorization-death; do
            grep -q "^GUARDED_WORKER_MOUNT_REJECTED=$scenario$" /tmp/guarded-observer.log || result=1
        done
        for scenario in success legacy custodian-before-intent owner-stall manager-stall partial-write lost-ack monitor-loss; do
            grep -q "^RETAINED_OWNER_MANAGER_INTENT=retained-intent-$scenario$" /tmp/guarded-observer.log || result=1
        done
        grep -q "^GUARDED_CUSTODIAN_DEATH_FENCED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_MONITOR_PANIC_FENCED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_MONITOR_DISCONNECTED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_MONITOR_DISCONNECT_FENCED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_POST_SPAWN_FENCED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_DEAD_ON_INSTALL=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_MONITOR_SPAWN_FAILED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^GUARDED_CUSTODIAN_FAILED_START_RETAINED=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^RETAINED_OWNER_FENCE=passed$" /tmp/guarded-observer.log || result=1
        grep -q "^UNIDENTIFIED_OWNER_RETAINED=passed$" /tmp/guarded-observer.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::guarded_initialized_manager_fences_after_manager_death --nocapture > /tmp/guarded-manager.log 2>&1 || result=$?
        cat /tmp/guarded-manager.log
        grep -q "^test manager_process::tests::guarded_initialized_manager_fences_after_manager_death ... ok$" /tmp/guarded-manager.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::monitor_disconnect_fences_during_fixture_manager_handoff --nocapture > /tmp/manager-monitor-transfer.log 2>&1 || result=$?
        cat /tmp/manager-monitor-transfer.log
        grep -q "^test manager_process::tests::monitor_disconnect_fences_during_fixture_manager_handoff ... ok$" /tmp/manager-monitor-transfer.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-monitor-transfer.log || result=1
        grep -q "^MANAGER_MONITOR_TRANSFER_SCENARIO=before-delivery$" /tmp/manager-monitor-transfer.log || result=1
        grep -q "^MANAGER_MONITOR_TRANSFER_SCENARIO=adopted-before-ack$" /tmp/manager-monitor-transfer.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::fenced_manager_reconciles_exact_interrupted_intent --nocapture > /tmp/manager-reconcile.log 2>&1 || result=$?
        cat /tmp/manager-reconcile.log
        grep -q "^test manager_process::tests::fenced_manager_reconciles_exact_interrupted_intent ... ok$" /tmp/manager-reconcile.log || result=1
        grep -q "^MANAGER_OWNER_RECOVERY_FENCE=passed$" /tmp/manager-reconcile.log || result=1
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::guardian_lock_holder_is_fenced_before_fixture_recovery --nocapture > /tmp/guardian-writer-fence.log 2>&1 || result=$?
        cat /tmp/guardian-writer-fence.log
        grep -q "^test manager_process::tests::guardian_lock_holder_is_fenced_before_fixture_recovery ... ok$" /tmp/guardian-writer-fence.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-writer-fence.log || result=1
        grep -q "^MANAGER_GUARDIAN_WRITER_FENCE=passed$" /tmp/guardian-writer-fence.log || result=1
        grep -q "^MANAGER_GUARDIAN_IDENTITY_FAILURE=passed$" /tmp/guardian-writer-fence.log || result=1
        grep -q "^MANAGER_GUARDIAN_RECOVERY_MISMATCH=passed$" /tmp/guardian-writer-fence.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-reconcile.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_process::tests::mismatched_cgroup_fences_manager_without_touching_group_or_journal --nocapture > /tmp/manager-mismatch.log 2>&1 || result=$?
        cat /tmp/manager-mismatch.log
        grep -q "^test manager_process::tests::mismatched_cgroup_fences_manager_without_touching_group_or_journal ... ok$" /tmp/manager-mismatch.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-mismatch.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_live_writer_fixture::interrupted_manager_preparation_is_fenced_before_inspection --nocapture > /tmp/manager-live-writer.log 2>&1 || result=$?
        cat /tmp/manager-live-writer.log
        grep -q "^test manager_live_writer_fixture::interrupted_manager_preparation_is_fenced_before_inspection ... ok$" /tmp/manager-live-writer.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-live-writer.log || result=1
        for scenario in file directory; do
            grep -q "^MANAGER_LIVE_WRITE_SCENARIO_PASSED=$scenario$" /tmp/manager-live-writer.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        /identity-test --ignored --exact transaction_record::tests::pinned_journal_rejects_cross_namespace_and_bind_substitution --nocapture > /tmp/journal-namespace.log 2>&1 || result=$?
        cat /tmp/journal-namespace.log
        grep -q "^test transaction_record::tests::pinned_journal_rejects_cross_namespace_and_bind_substitution ... ok$" /tmp/journal-namespace.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/journal-namespace.log || result=1
        grep -q "^PINNED_JOURNAL_NAMESPACE_AND_BIND=passed$" /tmp/journal-namespace.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_fixture::tests::real_owner_proposal_is_recorded_but_denied --nocapture > /tmp/manager-owner-receipt.log 2>&1 || result=$?
        cat /tmp/manager-owner-receipt.log
        grep -q "^test manager_fixture::tests::real_owner_proposal_is_recorded_but_denied ... ok$" /tmp/manager-owner-receipt.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-owner-receipt.log || result=1
        for scenario in None "Some(Write)" "Some(FileSync)" "Some(Publish)" "Some(ReceiptSync)" "Some(StagingSync)"; do
            grep -q "^MANAGER_OWNER_RECEIPT_SCENARIO_PASSED=$scenario$" /tmp/manager-owner-receipt.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_fixture::tests::real_owner_external_exchange_stays_gated --nocapture > /tmp/external-owner.log 2>&1 || result=$?
        cat /tmp/external-owner.log
        grep -q "^test manager_fixture::tests::real_owner_external_exchange_stays_gated ... ok$" /tmp/external-owner.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/external-owner.log || result=1
        for scenario in published rejected lost-response retained-error manager-death-held-peer; do
            grep -q "^EXTERNAL_OWNER_SCENARIO_PASSED=$scenario$" /tmp/external-owner.log || result=1
        done
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::offline_watchdog_stops_payload_after_owner_death --nocapture > /tmp/offline-owner-death.log 2>&1 || result=$?
        cat /tmp/offline-owner-death.log
        grep -q "^test offline_launch::tests::offline_watchdog_stops_payload_after_owner_death ... ok$" /tmp/offline-owner-death.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-owner-death.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::guardian_exit_before_watchdog_spawn_denies_payload --nocapture > /tmp/offline-pre-monitor.log 2>&1 || result=$?
        cat /tmp/offline-pre-monitor.log
        grep -q "^test offline_launch::tests::guardian_exit_before_watchdog_spawn_denies_payload ... ok$" /tmp/offline-pre-monitor.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-pre-monitor.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::guarded_mounted_launch_retains_workspace_after_guardian_death --nocapture > /tmp/offline-guarded-mounted.log 2>&1 || result=$?
        cat /tmp/offline-guarded-mounted.log
        grep -q "^test offline_launch::tests::guarded_mounted_launch_retains_workspace_after_guardian_death ... ok$" /tmp/offline-guarded-mounted.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-guarded-mounted.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::inactive_or_uncertain_mount_never_authorizes_launch --nocapture > /tmp/offline-inactive-mount.log 2>&1 || result=$?
        cat /tmp/offline-inactive-mount.log
        grep -q "^test offline_launch::tests::inactive_or_uncertain_mount_never_authorizes_launch ... ok$" /tmp/offline-inactive-mount.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-inactive-mount.log || result=1
    fi
    for test in finalization_failures_preserve_workspace_authority finalization_rejects_unavailable_or_unprotected_execution; do
        if [ "$result" -eq 0 ]; then
            BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact "offline_launch::tests::$test" --nocapture > "/tmp/$test.log" 2>&1 || result=$?
            cat "/tmp/$test.log"
            grep -q "^test offline_launch::tests::$test ... ok$" "/tmp/$test.log" || result=1
            grep -q "^test result: ok. 1 passed; 0 failed;" "/tmp/$test.log" || result=1
        fi
    done
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::offline_watchdog_reports_nonzero_and_encoded_signal_exit_status --nocapture > /tmp/offline-exit-status.log 2>&1 || result=$?
        cat /tmp/offline-exit-status.log
        grep -q "^test offline_launch::tests::offline_watchdog_reports_nonzero_and_encoded_signal_exit_status ... ok$" /tmp/offline-exit-status.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-exit-status.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::offline_watchdog_rejects_lost_exec_ack_and_recovers --nocapture > /tmp/offline-lost-ack.log 2>&1 || result=$?
        cat /tmp/offline-lost-ack.log
        grep -q "^test offline_launch::tests::offline_watchdog_rejects_lost_exec_ack_and_recovers ... ok$" /tmp/offline-lost-ack.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-lost-ack.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::offline_watchdog_helper_setup_failure_never_executes --nocapture > /tmp/offline-setup-failure.log 2>&1 || result=$?
        cat /tmp/offline-setup-failure.log
        grep -q "^test offline_launch::tests::offline_watchdog_helper_setup_failure_never_executes ... ok$" /tmp/offline-setup-failure.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-setup-failure.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::offline_watchdog_seccomp_install_failure_never_executes --nocapture > /tmp/offline-seccomp-failure.log 2>&1 || result=$?
        cat /tmp/offline-seccomp-failure.log
        grep -q "^test offline_launch::tests::offline_watchdog_seccomp_install_failure_never_executes ... ok$" /tmp/offline-seccomp-failure.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/offline-seccomp-failure.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --exact supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary --ignored --nocapture > /tmp/btrfs-watchdog-test.log 2>&1 || result=$?
        cat /tmp/btrfs-watchdog-test.log
        grep -q "^test supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary ... ok$" /tmp/btrfs-watchdog-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/btrfs-watchdog-test.log || result=1
    fi
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_JOURNAL_BIND_CHILD=1 /identity-test --ignored --exact transaction_record::tests::protected_journal_rejects_bind_alias_staging --nocapture > /tmp/journal-alias-test.log 2>&1 || result=$?
    cat /tmp/journal-alias-test.log
    grep -q "^test transaction_record::tests::protected_journal_rejects_bind_alias_staging ... ok$" /tmp/journal-alias-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/journal-alias-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::journal_handoff_retains_authority_on_failure --nocapture > /tmp/journal-handoff-test.log 2>&1 || result=$?
    cat /tmp/journal-handoff-test.log
    grep -q "^test supervisor_recovery::tests::journal_handoff_retains_authority_on_failure ... ok$" /tmp/journal-handoff-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/journal-handoff-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::owner_monitor_invalid_descriptor_does_not_kill_cgroup --nocapture > /tmp/invalid-owner-pidfd-test.log 2>&1 || result=$?
    cat /tmp/invalid-owner-pidfd-test.log
    grep -q "^test supervisor_recovery::tests::owner_monitor_invalid_descriptor_does_not_kill_cgroup ... ok$" /tmp/invalid-owner-pidfd-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/invalid-owner-pidfd-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::guardian_retains_cgroup_descriptor_after_owner_death --nocapture > /tmp/guardian-cgroup-test.log 2>&1 || result=$?
    cat /tmp/guardian-cgroup-test.log
    grep -q "^test supervisor_recovery::tests::guardian_retains_cgroup_descriptor_after_owner_death ... ok$" /tmp/guardian-cgroup-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-cgroup-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::ancestor_subreaper_reaps_gated_helper_after_owner_death --nocapture > /tmp/ancestor-reaper-test.log 2>&1 || result=$?
    cat /tmp/ancestor-reaper-test.log
    grep -q "^test supervisor_recovery::tests::ancestor_subreaper_reaps_gated_helper_after_owner_death ... ok$" /tmp/ancestor-reaper-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/ancestor-reaper-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::ancestor_subreaper_cleans_payload_after_owner_death --nocapture > /tmp/ancestor-postexec-test.log 2>&1 || result=$?
    cat /tmp/ancestor-postexec-test.log
    grep -q "^test supervisor_recovery::tests::ancestor_subreaper_cleans_payload_after_owner_death ... ok$" /tmp/ancestor-postexec-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/ancestor-postexec-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::guardian_adopts_journal_and_cgroup_after_owner_death --nocapture > /tmp/guardian-combined-test.log 2>&1 || result=$?
    cat /tmp/guardian-combined-test.log
    grep -q "^test supervisor_recovery::tests::guardian_adopts_journal_and_cgroup_after_owner_death ... ok$" /tmp/guardian-combined-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-combined-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::nested_guardian_retains_mounted_storage_after_payload_exec --nocapture > /tmp/nested-mounted-storage-test.log 2>&1 || result=$?
    cat /tmp/nested-mounted-storage-test.log
    grep -q "^test supervisor_recovery::tests::nested_guardian_retains_mounted_storage_after_payload_exec ... ok$" /tmp/nested-mounted-storage-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/nested-mounted-storage-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::guardian_retains_owner_created_mounted_transaction --nocapture > /tmp/guardian-mounted-test.log 2>&1 || result=$?
    cat /tmp/guardian-mounted-test.log
    grep -q "^test supervisor_recovery::tests::guardian_retains_owner_created_mounted_transaction ... ok$" /tmp/guardian-mounted-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-mounted-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_death_recovery_terminates_group_and_retains_unknown --nocapture > /tmp/guardian-death-recovery-test.log 2>&1 || result=$?
    cat /tmp/guardian-death-recovery-test.log
    grep -q "^test supervisor_recovery::tests::guardian_death_recovery_terminates_group_and_retains_unknown ... ok$" /tmp/guardian-death-recovery-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-death-recovery-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::transaction_owner_launch_retains_failed_handoff --nocapture > /tmp/transaction-owner-launch-test.log 2>&1 || result=$?
    cat /tmp/transaction-owner-launch-test.log
    grep -q "^test supervisor_recovery::tests::transaction_owner_launch_retains_failed_handoff ... ok$" /tmp/transaction-owner-launch-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/transaction-owner-launch-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::failed_guardian_handoff_never_releases_owner_gate --nocapture > /tmp/gated-transaction-owner-test.log 2>&1 || result=$?
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::guardian_and_owner_handoff_gate_and_death --nocapture >> /tmp/gated-transaction-owner-test.log 2>&1 || result=$?
    cat /tmp/gated-transaction-owner-test.log
    grep -q "^test transaction_owner::tests::failed_guardian_handoff_never_releases_owner_gate ... ok$" /tmp/gated-transaction-owner-test.log || result=1
    grep -q "^test transaction_owner::tests::guardian_and_owner_handoff_gate_and_death ... ok$" /tmp/gated-transaction-owner-test.log || result=1
    [ "$(grep -c '^test result: ok. 1 passed; 0 failed;' /tmp/gated-transaction-owner-test.log)" -eq 2 ] || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact offline_launch::tests::guarded_descriptor_workspace_executes_and_retains_changes --nocapture > /tmp/guarded-descriptor-test.log 2>&1 || result=$?
    cat /tmp/guarded-descriptor-test.log
    grep -q "^test offline_launch::tests::guarded_descriptor_workspace_executes_and_retains_changes ... ok$" /tmp/guarded-descriptor-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guarded-descriptor-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage::tests::descriptor_layer_retains_parent_and_partial_creation --nocapture > /tmp/descriptor-layer-test.log 2>&1 || result=$?
    cat /tmp/descriptor-layer-test.log
    grep -q "^test storage::tests::descriptor_layer_retains_parent_and_partial_creation ... ok$" /tmp/descriptor-layer-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-layer-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage::tests::descriptor_owner_retains_layer_across_publication_failure --nocapture > /tmp/descriptor-owner-test.log 2>&1 || result=$?
    cat /tmp/descriptor-owner-test.log
    grep -q "^test storage::tests::descriptor_owner_retains_layer_across_publication_failure ... ok$" /tmp/descriptor-owner-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-owner-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage::tests::descriptor_owner_rejects_ambiguous_baseline_publication --nocapture > /tmp/descriptor-baseline-owner-test.log 2>&1 || result=$?
    cat /tmp/descriptor-baseline-owner-test.log
    grep -q "^test storage::tests::descriptor_owner_rejects_ambiguous_baseline_publication ... ok$" /tmp/descriptor-baseline-owner-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-baseline-owner-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage_workspace::tests::descriptor_workspace_retains_associated_baseline --nocapture > /tmp/descriptor-workspace-test.log 2>&1 || result=$?
    cat /tmp/descriptor-workspace-test.log
    grep -q "^test storage_workspace::tests::descriptor_workspace_retains_associated_baseline ... ok$" /tmp/descriptor-workspace-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-workspace-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact overlay_mount::tests::descriptor_owner_mount_retains_layer_and_rejects_reuse --nocapture > /tmp/descriptor-mount-test.log 2>&1 || result=$?
    cat /tmp/descriptor-mount-test.log
    grep -q "^test overlay_mount::tests::descriptor_owner_mount_retains_layer_and_rejects_reuse ... ok$" /tmp/descriptor-mount-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-mount-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage_snapshot::tests::descriptor_baseline_publication_retains_parent_and_ambiguous_evidence --nocapture > /tmp/descriptor-baseline-publication-test.log 2>&1 || result=$?
    cat /tmp/descriptor-baseline-publication-test.log
    grep -q "^test storage_snapshot::tests::descriptor_baseline_publication_retains_parent_and_ambiguous_evidence ... ok$" /tmp/descriptor-baseline-publication-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-baseline-publication-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage_snapshot::tests::descriptor_baseline_follows_handles_after_parent_rename --nocapture > /tmp/descriptor-baseline-test.log 2>&1 || result=$?
    cat /tmp/descriptor-baseline-test.log
    grep -q "^test storage_snapshot::tests::descriptor_baseline_follows_handles_after_parent_rename ... ok$" /tmp/descriptor-baseline-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/descriptor-baseline-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::descriptor_workspace_rejects_mismatched_parent_before_spawn --nocapture > /tmp/descriptor-parent-reject.log 2>&1 || result=1
    cat /tmp/descriptor-parent-reject.log
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/descriptor-parent-reject.log || result=1
    grep -q '^test transaction_owner::tests::descriptor_workspace_rejects_mismatched_parent_before_spawn ... ok$' /tmp/descriptor-parent-reject.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::descriptor_workspace_rejects_source_changes_after_spawn --nocapture > /tmp/descriptor-source-reject.log 2>&1 || result=1
    cat /tmp/descriptor-source-reject.log
    grep -q '^test transaction_owner::tests::descriptor_workspace_rejects_source_changes_after_spawn ... ok$' /tmp/descriptor-source-reject.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/descriptor-source-reject.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::descriptor_owner_loss_retains_inspectable_layers --nocapture > /tmp/descriptor-owner-loss.log 2>&1 || result=1
    cat /tmp/descriptor-owner-loss.log
    grep -q '^test transaction_owner::tests::descriptor_owner_loss_retains_inspectable_layers ... ok$' /tmp/descriptor-owner-loss.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/descriptor-owner-loss.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    for test in manager_guardian_rejects_invalid_input_without_releasing_journal manager_guardian_exec_failure_preserves_caller_lock manager_guardian_fences_real_process_and_retains_lock manager_guardian_fences_on_launcher_death_and_retains_lock; do
        BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact "supervisor_recovery::tests::$test" --nocapture > "/tmp/$test.log" 2>&1 || result=$?
        cat "/tmp/$test.log"
        grep -q "^test supervisor_recovery::tests::$test ... ok$" "/tmp/$test.log" || result=1
    done
fi
if [ "$result" -eq 0 ] && [ -x /guardian-start-test ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /guardian-start-test --ignored --exact manager_start_tests::failed_start_fences_manager_and_populated_group --nocapture > /tmp/guardian-start-test.log 2>&1 || result=$?
    cat /tmp/guardian-start-test.log
    grep -q "^test manager_start_tests::failed_start_fences_manager_and_populated_group ... ok$" /tmp/guardian-start-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_recovery_watchdog::tests::guardian_exit_fences_manager_and_populated_group --nocapture > /tmp/manager-recovery-watchdog.log 2>&1 || result=$?
    cat /tmp/manager-recovery-watchdog.log
    grep -q "^test manager_recovery_watchdog::tests::guardian_exit_fences_manager_and_populated_group ... ok$" /tmp/manager-recovery-watchdog.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact manager_recovery_watchdog::tests::manager_exit_fences_populated_group --nocapture > /tmp/manager-exit-watchdog.log 2>&1 || result=$?
    cat /tmp/manager-exit-watchdog.log
    grep -q "^test manager_recovery_watchdog::tests::manager_exit_fences_populated_group ... ok$" /tmp/manager-exit-watchdog.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::recovery_watchdog_process_fences_after_guardian_death --nocapture > /tmp/recovery-watchdog-process.log 2>&1 || result=$?
    cat /tmp/recovery-watchdog-process.log
    grep -q "^test supervisor_recovery::tests::recovery_watchdog_process_fences_after_guardian_death ... ok$" /tmp/recovery-watchdog-process.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::recovery_watchdog_death_triggers_launcher_fence --nocapture > /tmp/recovery-watchdog-death.log 2>&1 || result=$?
    cat /tmp/recovery-watchdog-death.log
    grep -q "^test supervisor_recovery::tests::recovery_watchdog_death_triggers_launcher_fence ... ok$" /tmp/recovery-watchdog-death.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::recovery_watchdog_lost_transfer_fences_and_reports_unresolved --nocapture > /tmp/recovery-watchdog-lost.log 2>&1 || result=$?
    cat /tmp/recovery-watchdog-lost.log
    grep -q "^test supervisor_recovery::tests::recovery_watchdog_lost_transfer_fences_and_reports_unresolved ... ok$" /tmp/recovery-watchdog-lost.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    echo "BACKWRAP_TEST_START=owner_prepares_and_authorizes_guarded_payload"
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent timeout -k 5 90 /identity-test --ignored --exact transaction_owner::tests::owner_prepares_and_authorizes_guarded_payload --nocapture > /tmp/owner-guarded-payload.log 2>&1 || result=$?
    cat /tmp/owner-guarded-payload.log
    echo "BACKWRAP_TEST_END=owner_prepares_and_authorizes_guarded_payload STATUS=$result"
    for scenario in composed-intent-denied composed-intent-disconnected composed-intent-full; do
        grep -q "^INTENT_SCENARIO_PASSED=$scenario$" /tmp/owner-guarded-payload.log || result=1
    done
    grep -q '^test transaction_owner::tests::owner_prepares_and_authorizes_guarded_payload ... ok$' /tmp/owner-guarded-payload.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/owner-guarded-payload.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::real_manager_death_is_observed_by_retained_owner_launch --nocapture > /tmp/manager-owner-observation.log 2>&1 || result=$?
    cat /tmp/manager-owner-observation.log
    grep -q "^MANAGER_OWNER_OBSERVATION_SCENARIO_PASSED=manager-death$" /tmp/manager-owner-observation.log || result=1
    grep -q "^test transaction_owner::tests::real_manager_death_is_observed_by_retained_owner_launch ... ok$" /tmp/manager-owner-observation.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-owner-observation.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::gated_owner_prepares_and_retains_workspace --nocapture > /tmp/gated-workspace-test.log 2>&1 || result=$?
    cat /tmp/gated-workspace-test.log
    grep -q '^test transaction_owner::tests::gated_owner_prepares_and_retains_workspace ... ok$' /tmp/gated-workspace-test.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/gated-workspace-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::replaced_workspace_parent_is_rejected_before_handoff --nocapture > /tmp/gated-workspace-replacement-test.log 2>&1 || result=$?
    cat /tmp/gated-workspace-replacement-test.log
    grep -q '^test transaction_owner::tests::replaced_workspace_parent_is_rejected_before_handoff ... ok$' /tmp/gated-workspace-replacement-test.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/gated-workspace-replacement-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::lost_workspace_result_cannot_be_retried --nocapture > /tmp/gated-workspace-lost-result-test.log 2>&1 || result=$?
    cat /tmp/gated-workspace-lost-result-test.log
    grep -q '^test transaction_owner::tests::lost_workspace_result_cannot_be_retried ... ok$' /tmp/gated-workspace-lost-result-test.log || result=1
    grep -q '^test result: ok. 1 passed; 0 failed;' /tmp/gated-workspace-lost-result-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact transaction_owner::tests::lost_gate_ack_does_not_authorize_workspace_result --nocapture > /tmp/gated-workspace-lost-ack-test.log 2>&1 || result=$?
    cat /tmp/gated-workspace-lost-ack-test.log
    grep -q "^test transaction_owner::tests::lost_gate_ack_does_not_authorize_workspace_result ... ok$" /tmp/gated-workspace-lost-ack-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/gated-workspace-lost-ack-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_owner_death_fences_owner_before_unknown --nocapture > /tmp/guardian-owner-death-test.log 2>&1 || result=$?
    cat /tmp/guardian-owner-death-test.log
    grep -q "^test supervisor_recovery::tests::guardian_owner_death_fences_owner_before_unknown ... ok$" /tmp/guardian-owner-death-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-owner-death-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_owner_reconciles_live_interrupted_writer --nocapture > /tmp/guardian-live-writer-test.log 2>&1 || result=$?
    cat /tmp/guardian-live-writer-test.log
    grep -q "^test supervisor_recovery::tests::guardian_owner_reconciles_live_interrupted_writer ... ok$" /tmp/guardian-live-writer-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-live-writer-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_owner_recovers_verified_result_after_fencing --nocapture > /tmp/guardian-result-recovery-test.log 2>&1 || result=$?
    cat /tmp/guardian-result-recovery-test.log
    grep -q "^test supervisor_recovery::tests::guardian_owner_recovers_verified_result_after_fencing ... ok$" /tmp/guardian-result-recovery-test.log || result=1
    grep -q "^FENCED_RESULT_PUBLICATION_RECOVERY=passed$" /tmp/guardian-result-recovery-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-result-recovery-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_owner_recovers_after_uncertain_intent_removal --nocapture > /tmp/guardian-absent-intent-test.log 2>&1 || result=$?
    cat /tmp/guardian-absent-intent-test.log
    grep -q "^test supervisor_recovery::tests::guardian_owner_recovers_after_uncertain_intent_removal ... ok$" /tmp/guardian-absent-intent-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-absent-intent-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::transaction_guardian_process_retains_unknown_after_owner_death --nocapture > /tmp/transaction-guardian-test.log 2>&1 || result=$?
    cat /tmp/transaction-guardian-test.log
    grep -q "^test supervisor_recovery::tests::transaction_guardian_process_retains_unknown_after_owner_death ... ok$" /tmp/transaction-guardian-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/transaction-guardian-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage::tests::preparing_owner_retains_partial_storage_at_each_failure_stage --nocapture > /tmp/preparing-storage-faults.log 2>&1 || result=$?
    cat /tmp/preparing-storage-faults.log
    grep -q "^test storage::tests::preparing_owner_retains_partial_storage_at_each_failure_stage ... ok$" /tmp/preparing-storage-faults.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/preparing-storage-faults.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs /identity-test --ignored --exact storage_workspace::tests::prepared_workspace_runs_and_retains_changes --nocapture > /tmp/storage-workspace-test.log 2>&1 || result=$?
    cat /tmp/storage-workspace-test.log
    grep -q "^test storage_workspace::tests::prepared_workspace_runs_and_retains_changes ... ok$" /tmp/storage-workspace-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/storage-workspace-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_owner_fences_active_mounted_transaction --nocapture > /tmp/guardian-fenced-mounted-test.log 2>&1 || result=$?
    cat /tmp/guardian-fenced-mounted-test.log
    grep -q "^test supervisor_recovery::tests::guardian_owner_fences_active_mounted_transaction ... ok$" /tmp/guardian-fenced-mounted-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-fenced-mounted-test.log || result=1
fi
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_fences_owner_when_launcher_dies_and_retains_journal --nocapture > /tmp/guardian-launcher-death.log 2>&1 || result=$?
    cat /tmp/guardian-launcher-death.log
    grep -q "^test supervisor_recovery::tests::guardian_fences_owner_when_launcher_dies_and_retains_journal ... ok$" /tmp/guardian-launcher-death.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-launcher-death.log || result=1
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_fences_during_failed_handoff_after_launcher_death --nocapture > /tmp/guardian-handoff-death.log 2>&1 || result=$?
    cat /tmp/guardian-handoff-death.log
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_fences_at_exact_handoff_syscall_boundaries --nocapture > /tmp/guardian-handoff-boundaries.log 2>&1 || result=$?
    cat /tmp/guardian-handoff-boundaries.log
    grep -q "^test supervisor_recovery::tests::guardian_fences_at_exact_handoff_syscall_boundaries ... ok$" /tmp/guardian-handoff-boundaries.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-handoff-boundaries.log || result=1
    grep -q "^test supervisor_recovery::tests::guardian_fences_during_failed_handoff_after_launcher_death ... ok$" /tmp/guardian-handoff-death.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-handoff-death.log || result=1
    BACKWRAP_BTRFS_TEST_PARENT=/btrfs BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::guardian_process_tracks_nested_owner_mounted_transaction --nocapture > /tmp/guardian-nested-owner-test.log 2>&1 || result=$?
    cat /tmp/guardian-nested-owner-test.log
    grep -q "^test supervisor_recovery::tests::guardian_process_tracks_nested_owner_mounted_transaction ... ok$" /tmp/guardian-nested-owner-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/guardian-nested-owner-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent /identity-test --ignored --exact supervisor_recovery::tests::nested_watchdog_stops_payload_after_owner_process_death --nocapture > /tmp/nested-owner-death-test.log 2>&1 || result=$?
    cat /tmp/nested-owner-death-test.log
    grep -q "^test supervisor_recovery::tests::nested_watchdog_stops_payload_after_owner_process_death ... ok$" /tmp/nested-owner-death-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/nested-owner-death-test.log || result=1
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent BACKWRAP_TEST_HELPER=/backwrap-exec-helper /identity-test --ignored --exact supervisor_recovery::tests::nested_watchdog_stops_payload_when_owner_dies_during_exec_ack --nocapture > /tmp/nested-owner-ack-test.log 2>&1 || result=$?
    cat /tmp/nested-owner-ack-test.log
    grep -q "^test supervisor_recovery::tests::nested_watchdog_stops_payload_when_owner_dies_during_exec_ack ... ok$" /tmp/nested-owner-ack-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/nested-owner-ack-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    /identity-test --ignored --exact offline_fixture::tests::mounted_fixture_owner_retains_handles_after_busy_unmount --nocapture > /tmp/owner-test.log 2>&1 || result=$?
    cat /tmp/owner-test.log
    grep -q 'test offline_fixture::tests::mounted_fixture_owner_retains_handles_after_busy_unmount ... ok' /tmp/owner-test.log || result=1
    grep -q 'test result: ok. 1 passed; 0 failed' /tmp/owner-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    /identity-test --ignored --exact offline_fixture::tests::mounted_fixture_exec_event_publishes_before_ack --nocapture > /tmp/exec-owner-test.log 2>&1 || result=$?
    cat /tmp/exec-owner-test.log
    grep -q 'test offline_fixture::tests::mounted_fixture_exec_event_publishes_before_ack ... ok' /tmp/exec-owner-test.log || result=1
    grep -q 'test result: ok. 1 passed; 0 failed' /tmp/exec-owner-test.log || result=1
fi
if [ "$result" -eq 0 ]; then
    /identity-test --ignored --test-threads=1 supervisor_transfer::tests::kernel_sender_reports_outer_pid_for_nested_pid_namespace
    result=$?
fi
if [ "$result" -eq 0 ]; then
    /identity-test --ignored --test-threads=1 supervisor_transfer::tests::privileged_sender_can_nominate_another_pid
    result=$?
fi
if [ "$result" -eq 0 ]; then
    /identity-test --ignored --test-threads=1 supervisor_transfer::tests::helper_pidfd_crosses_nested_pid_namespace
    result=$?
fi
run_helper_gate_test() {
    selection="$1"
    BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent \
        BACKWRAP_TEST_HELPER=/backwrap-exec-helper \
        /helper-gate-test --ignored --exact "$selection" > /tmp/helper-gate-test.log 2> /tmp/helper-gate-test.err
    helper_result=$?
    cat /tmp/helper-gate-test.log
    cat /tmp/helper-gate-test.err
    if [ "$(grep -Fxc "test $selection ... ok" /tmp/helper-gate-test.log)" -ne 1 ] ||
       [ "$(grep -Ec "^test $selection \.\.\. " /tmp/helper-gate-test.log)" -ne 1 ] ||
       [ "$(grep -Ec "^test result: ok\. 1 passed; 0 failed;" /tmp/helper-gate-test.log)" -ne 1 ] ||
       [ "$(grep -Ec "^test result:" /tmp/helper-gate-test.log)" -ne 1 ]; then
        helper_result=1
    fi
    if [ "$helper_result" -ne 0 ]; then
        result="$helper_result"
    fi
    printf "\nBACKWRAP_HELPER_GATE=%s:%s\n" "$selection" "$helper_result"
}
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test helper_transfers_pidfd_from_nested_pid_namespace
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test outer_tracer_observes_nested_helper_exec
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    if ! grep -qs " cgroup2 " /proc/mounts; then
        mount -t cgroup2 cgroup2 /sys/fs/cgroup || result=$?
    fi
    if [ "$result" -eq 0 ]; then mkdir -p /sys/fs/cgroup/backwrap-test-parent || result=$?; fi
    if [ "$result" -eq 0 ]; then
        run_helper_gate_test outer_tracer_observes_bwrap_helper_in_cgroup
    fi
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test outer_tracer_observes_preplaced_bwrap_helper
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test preplaced_bwrap_helper_gate_closure_denies_exec
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_tracee_timeout_retains_identity_for_recovery
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_observer_death_before_release_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_tracer_death_at_gate_kills_helper
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_observer_death_after_release_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_observer_lost_ack_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_observer_lost_event_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_wrapper_death_before_release_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_reparented_descendant_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_unexpected_signal_stop_is_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_gate_read_is_verified_before_release
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_release_with_durable_intent
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_release_rejects_existing_intent
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_wrong_gate_read_is_rejected_and_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_wrong_identity_is_rejected_and_recovered
fi
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    run_helper_gate_test nested_dead_release_peer_is_rejected_and_recovered
fi
echo "BACKWRAP_GUEST_RESULT=$result"
poweroff -f
