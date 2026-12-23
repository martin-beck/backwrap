#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

# Create a unique disposable image; artifacts are retained.
set -eu
test_binary=${1:?provide absolute path to the image qualification test binary}
kernel=${2:?provide absolute path to a kernel with ext4 and loop support}
helper=${3:?provide absolute path to backwrap-exec-helper}
copy_supervisor=${4:?provide absolute path to backwrap-copy-supervisor}
copy_test=${5:?provide absolute path to the copy-stage qualification test binary}
work_dir=$(mktemp -d "${BACKWRAP_GUEST_TMPDIR:-/srv/data/projects}/backwrap-image-guest.XXXXXX")
disk=$work_dir/scratch.img
truncate -s 256M "$disk"
mke2fs -q -t ext4 -F "$disk"
root=$work_dir/root
mkdir -p "$root/bin" "$root/usr/bin" "$root/usr/sbin" "$root/usr/lib/x86_64-linux-gnu" "$root/usr/lib64" "$root/dev" "$root/proc" "$root/sys" "$root/tmp"
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
cp /usr/bin/busybox "$root/bin/busybox"
for applet in sh mount umount mkdir poweroff insmod; do ln -s busybox "$root/bin/$applet"; done
zstd -dc "${BACKWRAP_OVERLAY_MODULE:?provide the matching compressed overlay module}" > "$root/overlay.ko"
cp /usr/sbin/mke2fs "$root/usr/sbin/mke2fs"
cp /usr/bin/rsync "$root/usr/bin/rsync"
cp /usr/bin/setfacl "$root/usr/bin/setfacl"
cp /usr/bin/getfacl "$root/usr/bin/getfacl"
for executable in /usr/sbin/mke2fs /usr/bin/rsync /usr/bin/setfacl /usr/bin/getfacl "$test_binary"; do
    for lib in $(ldd "$executable" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do
        [ -e "$root/usr/lib/x86_64-linux-gnu/${lib##*/}" ] || cp "$lib" "$root/usr/lib/x86_64-linux-gnu/"
    done
done
cp /lib64/ld-linux-x86-64.so.2 "$root/usr/lib64/"
cp "$test_binary" "$root/image-test"
cp "$helper" "$root/backwrap-exec-helper"
cp "$copy_supervisor" "$root/backwrap-copy-supervisor"
cp "$copy_test" "$root/copy-stage-test"
cp scripts/image-guest-init.sh "$root/init"
chmod +x "$root/init"
(cd "$root" && find . -print | cpio -o -H newc > "$work_dir/initramfs.cpio")
echo "Guest artifacts: $work_dir"
timeout 180 qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m "${BACKWRAP_GUEST_MEMORY_MIB:-1024}" -smp 2 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" \
    -drive "file=$disk,format=raw,if=virtio" -append "console=ttyS0 panic=-1 rdinit=/init" > "$work_dir/console.log" 2>&1
grep -q "^BACKWRAP_IMAGE_GUEST_RESULT=0" "$work_dir/console.log"
echo "Image qualification passed: $work_dir"
