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
/test-binary --ignored --test-threads=1 process_lifecycle::tests::
result=$?
if [ "$result" -eq 0 ]; then
    /test-binary --ignored --test-threads=1 supervisor::tests::
    result=$?
fi
if [ "$result" -eq 0 ]; then
    /test-binary --ignored --test-threads=1 supervisor_recovery::tests::
    result=$?
fi
echo "BACKWRAP_GUEST_RESULT=$result"
poweroff -f
