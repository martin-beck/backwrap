#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
set -eu

verify_retained() {
    root=$1
    subvolume=$2
    overlay=$3
    test "$(cat "$root/persistence-control")" = retained
    if [ "$subvolume" = 1 ]; then
        test "$(cat "$root/source/file")" = baseline
        test "$(cat "$root/lower/file")" = baseline
        if [ "$overlay" = 1 ]; then
            test "$(cat "$root/layers/upper/file")" = changed
        fi
    fi
}

if [ "${1:-}" = --verify-retained ]; then
    [ "$#" -eq 4 ] || exit 2
    verify_retained "$2" "$3" "$4"
    exit
fi

mkdir -p /proc /sys /dev /tmp
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
insmod /overlay.ko
for module in libblake2b libcrc32c raid6_pq xor btrfs; do
    if [ -f "/$module.ko" ]; then insmod "/$module.ko"; fi
done
mkdir /scratch /btrfs
mount -t ext4 /dev/vda /scratch
mkdir /scratch/base /scratch/mnt
if grep -q control_automount=2 /proc/cmdline; then
    device=/dev/vdb
else
    device=/scratch/base/btrfs.img
    /bin/busybox truncate -s 160M "$device"
fi
/usr/sbin/mkfs.btrfs -q -f "$device"
loop_options=loop
if grep -q control_automount=0 /proc/cmdline; then
    /bin/busybox losetup /dev/loop0 /scratch/base/btrfs.img
    loop_options=defaults
    device=/dev/loop0
elif grep -q control_automount=2 /proc/cmdline; then
    loop_options=defaults
fi
mount -t btrfs -o "$loop_options" "$device" /scratch/mnt
echo retained > /scratch/mnt/persistence-control
if grep -q control_subvolume=1 /proc/cmdline; then
    /usr/bin/btrfs subvolume create /scratch/mnt/source
    echo baseline > /scratch/mnt/source/file
    /usr/bin/btrfs subvolume snapshot -r /scratch/mnt/source /scratch/mnt/lower
    /usr/bin/btrfs subvolume create /scratch/mnt/layers
    mkdir /scratch/mnt/layers/upper /scratch/mnt/layers/work /scratch/merged
    if grep -q control_overlay=1 /proc/cmdline; then
        mount -t overlay overlay -o lowerdir=/scratch/mnt/lower,upperdir=/scratch/mnt/layers/upper,workdir=/scratch/mnt/layers/work /scratch/merged
        echo changed > /scratch/merged/file
        sync
        umount /scratch/merged
    fi
fi
sync
echo CONTROL_BEFORE_UNMOUNT
cat /proc/self/mountinfo
umount /scratch/mnt
echo CONTROL_AFTER_UNMOUNT
cat /proc/self/mountinfo
echo CONTROL_REOPEN
mount -t btrfs -o "$loop_options,ro" "$device" /scratch/mnt
echo CONTROL_REOPENED
subvolume=0
overlay=0
if grep -q control_subvolume=1 /proc/cmdline; then
    subvolume=1
    if grep -q control_overlay=1 /proc/cmdline; then
        overlay=1
    fi
fi
verify_retained /scratch/mnt "$subvolume" "$overlay"
echo CONTROL_PERSISTENCE_VERIFIED
umount /scratch/mnt
echo CONTROL_REOPEN_CLOSED
if grep -q control_automount=0 /proc/cmdline; then
    /bin/busybox losetup -d /dev/loop0
fi
sync
umount /scratch
echo BACKWRAP_TEARDOWN_CONTROL_RESULT=0
poweroff -f
