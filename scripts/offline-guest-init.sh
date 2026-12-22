#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t devtmpfs devtmpfs /dev
insmod /overlay.ko
export PATH=/bin:/usr/bin
export BACKWRAP_FIXTURE_BWRAP=/usr/bin/bwrap
export BACKWRAP_FIXTURE_HELPER=/backwrap-exec-helper
export BACKWRAP_FIXTURE_RUNNER=/offline-fixture-child
/offline-fixture-test --exact offline_fixture_in_disposable_guest --ignored --nocapture
result=$?
if [ "$result" -eq 0 ] && [ -x /usr/bin/btrfs ]; then
    for module in libblake2b raid6_pq xor btrfs; do
        insmod "/$module.ko" || result=$?
    done
    mkdir /btrfs
    if [ "$result" -eq 0 ]; then
        mount -t btrfs /dev/vda /btrfs || result=$?
    fi
    if [ "$result" -eq 0 ]; then
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs /offline-fixture-test --exact btrfs_baseline_offline_fixture_in_disposable_guest --ignored --nocapture
        result=$?
    fi
    if [ "$result" -eq 0 ]; then
        mkdir /btrfs/identity-test || result=$?
        BACKWRAP_BTRFS_TEST_PARENT=/btrfs/identity-test /identity-test --exact storage_snapshot::tests::btrfs_snapshot_retains_tree_and_rejects_nested_subvolume --ignored --nocapture || result=$?
    fi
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
if [ "$result" -eq 0 ] && [ -x /helper-gate-test ]; then
    BACKWRAP_TEST_HELPER=/backwrap-exec-helper /helper-gate-test --ignored --exact helper_transfers_pidfd_from_nested_pid_namespace
    result=$?
fi
echo "BACKWRAP_GUEST_RESULT=$result"
poweroff -f
