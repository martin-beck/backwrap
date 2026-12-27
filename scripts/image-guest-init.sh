#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
set -u
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
insmod /overlay.ko || { echo "BACKWRAP_IMAGE_GUEST_RESULT=1"; poweroff -f; }
for module in libblake2b raid6_pq xor btrfs; do
    insmod "/$module.ko" || { echo "BACKWRAP_IMAGE_GUEST_RESULT=1"; poweroff -f; }
done
mount -t cgroup2 cgroup2 /sys/fs/cgroup || { echo "BACKWRAP_IMAGE_GUEST_RESULT=1"; poweroff -f; }
mkdir /sys/fs/cgroup/backwrap-image-parent || { echo "BACKWRAP_IMAGE_GUEST_RESULT=1"; poweroff -f; }
mkdir /scratch
mkdir /btrfs
result=0
mount -t ext4 /dev/vda /scratch || result=$?
if [ "$result" -eq 0 ]; then
    /image-test --exact mke2fs_image_is_reopened_read_only_and_compared --ignored --nocapture > /tmp/image-test.log 2>&1 || result=$?
    cat /tmp/image-test.log
    grep -q "^test mke2fs_image_is_reopened_read_only_and_compared ... ok$" /tmp/image-test.log || result=1
    grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/image-test.log || result=1
    if [ "$result" -eq 0 ]; then
        /image-test --exact rsync_image_is_reopened_read_only_and_compared --ignored --nocapture > /tmp/rsync-test.log 2>&1 || result=$?
        cat /tmp/rsync-test.log
        grep -q "^test rsync_image_is_reopened_read_only_and_compared ... ok$" /tmp/rsync-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/rsync-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact trusted_symlink_xattr_copy_probe --ignored --nocapture > /tmp/symlink-test.log 2>&1 || result=$?
        cat /tmp/symlink-test.log
        grep -q "^test trusted_symlink_xattr_copy_probe ... ok$" /tmp/symlink-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/symlink-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact posix_acl_image_probe --ignored --nocapture > /tmp/acl-test.log 2>&1 || result=$?
        cat /tmp/acl-test.log
        grep -q "^test posix_acl_image_probe ... ok$" /tmp/acl-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/acl-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact default_acl_image_probe --ignored --nocapture > /tmp/default-acl-test.log 2>&1 || result=$?
        cat /tmp/default-acl-test.log
        grep -q "^test default_acl_image_probe ... ok$" /tmp/default-acl-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/default-acl-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact special_object_image_probe --ignored --nocapture > /tmp/special-test.log 2>&1 || result=$?
        cat /tmp/special-test.log
        grep -q "^test special_object_image_probe ... ok$" /tmp/special-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/special-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact device_node_image_probe --ignored --nocapture > /tmp/device-test.log 2>&1 || result=$?
        cat /tmp/device-test.log
        grep -q "^test device_node_image_probe ... ok$" /tmp/device-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/device-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /image-test --exact staged_image_inspection_uses_read_only_mounted_view --ignored --nocapture > /tmp/inspection-test.log 2>&1 || result=$?
        cat /tmp/inspection-test.log
        grep -q "^test staged_image_inspection_uses_read_only_mounted_view ... ok$" /tmp/inspection-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/inspection-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /copy-stage-test --exact supervised_copy_populates_retained_stage --ignored --nocapture > /tmp/copy-stage-test.log 2>&1 || result=$?
        cat /tmp/copy-stage-test.log
        grep -q "^test supervised_copy_populates_retained_stage ... ok$" /tmp/copy-stage-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/copy-stage-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /copy-stage-test --exact supervised_copy_retains_both_directories_after_replacement --ignored --nocapture > /tmp/copy-replacement-test.log 2>&1 || result=$?
        cat /tmp/copy-replacement-test.log
        grep -q "^test supervised_copy_retains_both_directories_after_replacement ... ok$" /tmp/copy-replacement-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/copy-replacement-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /copy-stage-test --exact manager_export_is_published_before_retained_finalization --ignored --nocapture > /tmp/manager-legacy-test.log 2>&1 || result=$?
        cat /tmp/manager-legacy-test.log
        grep -q "^test manager_export_is_published_before_retained_finalization ... ok$" /tmp/manager-legacy-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-legacy-test.log || result=1
        grep -q "^MANAGER_EXPORT_PUBLISHED_BEFORE_RETAINED=passed$" /tmp/manager-legacy-test.log || result=1
    fi
    if [ "$result" -eq 0 ]; then
        /copy-stage-test --exact manager_export_records_intent_and_preserves_unresolved_finalization --ignored --nocapture > /tmp/manager-export-test.log 2>&1 || result=$?
        cat /tmp/manager-export-test.log
        grep -q "^test manager_export_records_intent_and_preserves_unresolved_finalization ... ok$" /tmp/manager-export-test.log || result=1
        grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-export-test.log || result=1
        grep -q "^MANAGER_EXPORT_INTENT_RETAINS_UNRESOLVED=passed$" /tmp/manager-export-test.log || result=1
    fi
    for test_name in manager_export_records_intent_before_successful_publication manager_export_rejects_wrong_cgroup_before_publication manager_export_rejects_premature_completion; do
        if [ "$result" -eq 0 ]; then
            /copy-stage-test --exact "$test_name" --ignored --nocapture > /tmp/manager-extra-test.log 2>&1 || result=$?
            cat /tmp/manager-extra-test.log
            grep -q "^test $test_name ... ok$" /tmp/manager-extra-test.log || result=1
            grep -q "^test result: ok. 1 passed; 0 failed;" /tmp/manager-extra-test.log || result=1
            case "$test_name" in
                manager_export_records_intent_before_successful_publication)
                    grep -q "^MANAGER_EXPORT_COMPLETION=passed$" /tmp/manager-extra-test.log || result=1 ;;
                manager_export_rejects_premature_completion)
                    grep -q "^MANAGER_EXPORT_PREMATURE_COMPLETION_REJECTED=passed$" /tmp/manager-extra-test.log || result=1 ;;
                *)
                    grep -q "^MANAGER_EXPORT_INTENT_RETAINS_UNRESOLVED=passed$" /tmp/manager-extra-test.log || result=1 ;;
            esac
        fi
    done
    sync
    umount /scratch || result=$?
fi
echo "BACKWRAP_IMAGE_GUEST_RESULT=$result"
poweroff -f
