#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

# Run the already-built library test binary in an isolated disposable guest.
set -eu
test_binary=${1:?provide absolute path to the library test binary}
kernel=${2:?provide absolute path to a cgroup-v2-capable x86_64 kernel}
helper=${3:?provide absolute path to backwrap-exec-helper}
copy_supervisor=${4:?provide absolute path to backwrap-copy-supervisor}
fixture_supervisor=${5:?provide absolute path to backwrap-fixture-supervisor}
restricted_payload=${6:?provide absolute path to the restricted syscall probe}
work_dir=$(mktemp -d "${BACKWRAP_GUEST_TMPDIR:-/srv/data/projects}/backwrap-supervisor-guest.XXXXXX")
mkdir -p "$work_dir/root/bin" "$work_dir/root/usr/bin" "$work_dir/root/dev" "$work_dir/root/proc" "$work_dir/root/sys" "$work_dir/root/tmp" "$work_dir/root/btrfs" \
    "$work_dir/root/lib/x86_64-linux-gnu" "$work_dir/root/lib64"
cp /usr/bin/busybox "$work_dir/root/bin/busybox"
cp /usr/bin/rsync "$work_dir/root/usr/bin/rsync"
cp /usr/bin/bwrap "$work_dir/root/usr/bin/bwrap"
cp /usr/bin/busybox "$work_dir/root/usr/bin/busybox"
for lib in $(ldd /usr/bin/bwrap | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do
    cp "$lib" "$work_dir/root/lib/x86_64-linux-gnu/"
done
for lib in $(ldd /usr/bin/rsync | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do
    cp "$lib" "$work_dir/root/lib/x86_64-linux-gnu/"
done
for applet in sh mount mkdir sleep poweroff insmod cat grep; do
    ln -s busybox "$work_dir/root/bin/$applet"
done
cp "$test_binary" "$work_dir/root/test-binary"
cp "$helper" "$work_dir/root/backwrap-exec-helper"
cp "$copy_supervisor" "$work_dir/root/backwrap-copy-supervisor"
cp "$fixture_supervisor" "$work_dir/root/backwrap-fixture-supervisor"
cp "$restricted_payload" "$work_dir/root/backwrap-restricted-payload"
zstd -dc "${BACKWRAP_OVERLAY_MODULE:?provide the matching compressed overlay module}" > "$work_dir/root/overlay.ko"
cp scripts/supervisor-guest-init.sh "$work_dir/root/init"
chmod +x "$work_dir/root/init"
cp /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libc.so.6 \
    "$work_dir/root/lib/x86_64-linux-gnu/"
cp /lib64/ld-linux-x86-64.so.2 "$work_dir/root/lib64/"
(cd "$work_dir/root" && find . -print | cpio -o -H newc > "$work_dir/initramfs.cpio")
echo "Guest artifacts: $work_dir"
timeout 180 qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m 512 -smp 2 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" \
    -append "console=ttyS0 panic=-1 rdinit=/init" | tee "$work_dir/console.log"
grep -q "BACKWRAP_GUEST_RESULT=0" "$work_dir/console.log"
