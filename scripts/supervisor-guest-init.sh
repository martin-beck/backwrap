#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
insmod /overlay.ko || { echo "BACKWRAP_GUEST_RESULT=1"; poweroff -f; }
mkdir /sys/fs/cgroup/backwrap-test-parent
export BACKWRAP_TEST_CGROUP_PARENT=/sys/fs/cgroup/backwrap-test-parent
export BACKWRAP_TEST_HELPER=/backwrap-exec-helper
export BACKWRAP_COPY_SUPERVISOR=/backwrap-copy-supervisor
export BACKWRAP_FIXTURE_SUPERVISOR=/backwrap-fixture-supervisor
/test-binary --ignored --test-threads=1 process_lifecycle::tests::
result=$?
if [ "$result" -eq 0 ]; then
    /test-binary --ignored --exact transaction_record::tests::cgroup_association_matches_only_the_retained_live_group --nocapture > /tmp/cgroup-association.log 2>&1
    result=$?
    cat /tmp/cgroup-association.log
    if [ "$result" -eq 0 ]; then
        grep -q "^test transaction_record::tests::cgroup_association_matches_only_the_retained_live_group \.\.\. ok$" /tmp/cgroup-association.log || result=1
    fi
fi
if [ "$result" -eq 0 ]; then
    /test-binary --ignored --test-threads=1 supervisor::tests::
    result=$?
fi
if [ "$result" -eq 0 ]; then
    # These fixtures require a Btrfs disk and run in offline-guest-init.sh.
    /test-binary --ignored --test-threads=1 supervisor_recovery::tests:: \
        --skip supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary \
        --skip supervisor_recovery::tests::guardian_adopts_journal_and_cgroup_after_owner_death \
        --skip supervisor_recovery::tests::guardian_retains_owner_created_mounted_transaction \
        > /tmp/supervisor-recovery-test.log 2>&1
    result=$?
    cat /tmp/supervisor-recovery-test.log
    if [ "$result" -eq 0 ]; then
        grep -q "^test supervisor_recovery::tests::trusted_copy_watchdog_kills_descendant_on_timeout \.\.\. ok$" /tmp/supervisor-recovery-test.log || result=1
    fi
fi
echo "BACKWRAP_GUEST_RESULT=$result"
poweroff -f
