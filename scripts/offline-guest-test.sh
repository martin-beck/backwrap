#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

# Run the controlled fixture in a disposable x86_64 guest, not on the host.
set -eu
test_binary=${1:?provide absolute path to the offline fixture test}
fixture_child=${2:?provide absolute path to the fixture child}
helper=${3:?provide absolute path to the execution helper}
kernel=${4:?provide absolute path to the x86_64 kernel}
identity_test=${5:?provide absolute path to the library test binary}
work_dir=$(mktemp -d "${BACKWRAP_GUEST_TMPDIR:-/srv/data/projects}/backwrap-offline-guest.XXXXXX")
root=$work_dir/root
mkdir -p "$root/bin" "$root/usr/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp" \
    "$root/usr/lib/x86_64-linux-gnu" "$root/usr/lib64"
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
cp /usr/bin/busybox "$root/bin/busybox"
cp /usr/bin/busybox "$root/usr/bin/busybox"
ln -s busybox "$root/usr/bin/sh"
for applet in sh mount mkdir sleep poweroff insmod; do
    ln -s busybox "$root/bin/$applet"
done
cp /usr/bin/unshare "$root/usr/bin/unshare"
ln -s ../usr/bin/unshare "$root/bin/unshare"
cp /usr/bin/bwrap "$root/usr/bin/bwrap"
zstd -dc "${BACKWRAP_OVERLAY_MODULE:?provide the matching compressed overlay module}" > "$root/overlay.ko"
cp "$test_binary" "$root/offline-fixture-test"
cp "$fixture_child" "$root/offline-fixture-child"
cp "$helper" "$root/backwrap-exec-helper"
cp "$identity_test" "$root/identity-test"
cp scripts/offline-guest-init.sh "$root/init"
chmod +x "$root/init"
cp /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libc.so.6 \
    /lib/x86_64-linux-gnu/libselinux.so.1 /lib/x86_64-linux-gnu/libcap.so.2 \
    /lib/x86_64-linux-gnu/libpcre2-8.so.0 /lib/x86_64-linux-gnu/libmount.so.1 \
    /lib/x86_64-linux-gnu/libblkid.so.1 "$root/lib/x86_64-linux-gnu/"
cp /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
(cd "$root" && find . -print | cpio -o -H newc > "$work_dir/initramfs.cpio")
echo "Guest artifacts: $work_dir"
timeout 180 qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m 512 -smp 2 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" \
    -append "console=ttyS0 panic=-1 rdinit=/init" | tee "$work_dir/console.log"
grep -q "BACKWRAP_GUEST_RESULT=0" "$work_dir/console.log"
