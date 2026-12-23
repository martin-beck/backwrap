#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
set -eu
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
umount /scratch/mnt
echo CONTROL_REOPEN_CLOSED
if grep -q control_automount=0 /proc/cmdline; then
    /bin/busybox losetup -d /dev/loop0
fi
sync
umount /scratch
echo BACKWRAP_TEARDOWN_CONTROL_RESULT=0
poweroff -f
