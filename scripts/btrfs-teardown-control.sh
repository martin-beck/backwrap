#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
set -eu
root_template=${1:?provide preserved image guest root}
kernel=${2:?provide matching guest kernel}
overlay=${3:-0}
subvolume=${4:-1}
modules=${5:-}
automount=${6:-1}
work_dir=$(mktemp -d /srv/data/projects/backwrap-teardown-control.XXXXXX)
mkdir "$work_dir/root"
cp -a "$root_template/." "$work_dir/root/"
if [ -n "$modules" ]; then
    for module in fs/overlayfs/overlay lib/crypto/libblake2b lib/raid6/raid6_pq crypto/xor fs/btrfs/btrfs; do
        name=${module##*/}
        zstd -dc "$modules/$module.ko.zst" > "$work_dir/root/$name.ko"
    done
fi
cp scripts/btrfs-teardown-control-init.sh "$work_dir/root/init"
chmod +x "$work_dir/root/init"
truncate -s 256M "$work_dir/scratch.img"
truncate -s 160M "$work_dir/btrfs-direct.img"
mke2fs -q -t ext4 -F "$work_dir/scratch.img"
(cd "$work_dir/root" && find . -print | cpio -o -H newc > "$work_dir/initramfs.cpio")
echo "Control guest artifacts: $work_dir"
timeout 180 qemu-system-x86_64 -machine accel=kvm -m 1024 -smp 2 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" \
    -drive "file=$work_dir/scratch.img,format=raw,if=virtio" \
    -drive "file=$work_dir/btrfs-direct.img,format=raw,if=virtio" \
    -append "console=ttyS0 panic=-1 rdinit=/init control_overlay=$overlay control_subvolume=$subvolume control_automount=$automount" > "$work_dir/console.log" 2>&1
grep -q "^BACKWRAP_TEARDOWN_CONTROL_RESULT=0" "$work_dir/console.log"
echo "Control guest completed: $work_dir"
