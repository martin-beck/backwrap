#!/bin/sh
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

# Run the controlled fixture in a disposable x86_64 guest, not on the host.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
guest_timeout=${BACKWRAP_GUEST_TIMEOUT_SECONDS:-180}
case "$guest_timeout" in
    ""|*[!0-9]*|0*|????*) echo "BACKWRAP_GUEST_TIMEOUT_SECONDS must be an integer from 1 to 900" >&2; exit 1 ;;
esac
if [ "$guest_timeout" -gt 900 ]; then
    echo "BACKWRAP_GUEST_TIMEOUT_SECONDS must be an integer from 1 to 900" >&2
    exit 1
fi
guest_memory=${BACKWRAP_GUEST_MEMORY_MIB:-768}
case "$guest_memory" in
    ""|*[!0-9]*|0*|?????*) echo "BACKWRAP_GUEST_MEMORY_MIB must be an integer from 1 to 8192" >&2; exit 1 ;;
esac
if [ "$guest_memory" -gt 8192 ]; then
    echo "BACKWRAP_GUEST_MEMORY_MIB must be an integer from 1 to 8192" >&2
    exit 1
fi
test_binary=${1:?provide absolute path to the offline fixture test}
fixture_child=${2:?provide absolute path to the fixture child}
helper=${3:?provide absolute path to the execution helper}
kernel=${4:?provide absolute path to the x86_64 kernel}
identity_test=${5:?provide absolute path to the library test binary}
disk=${6:-}
helper_gate_test=${7:-}
fixture_supervisor=${8:?provide absolute path to the fixture supervisor}
restricted_payload=${9:?provide absolute path to the restricted syscall probe}
guardian=${10:?provide absolute path to the transaction guardian}
owner=${11:?provide absolute path to the transaction owner}
offline_supervisor=${12:?provide absolute path to the offline supervisor}
storage_manager=${13:?provide absolute path to the storage manager}
manager_observer=${14:?provide absolute path to the manager observer}
if [ -z "${BACKWRAP_BTRFS_CONTROL:-}" ] && [ "${BACKWRAP_REBOOT_TEST:-0}" != 1 ] && [ -z "$helper_gate_test" ]; then
    echo "Normal combined guest requires the helper-gate test executable as argument 7" >&2
    exit 1
fi
if [ -n "$helper_gate_test" ]; then
    selections=$(sed -n "s|^[[:space:]]*run_helper_gate_test \([A-Za-z0-9_][A-Za-z0-9_]*\)$|\1|p" "$script_dir/offline-guest-init.sh")
    [ -n "$selections" ] || { echo "No helper-gate selections found in guest init" >&2; exit 1; }
    [ "$(printf "%s\n" "$selections" | sort -u | wc -l)" -eq "$(printf "%s\n" "$selections" | wc -l)" ] || {
        echo "Duplicate helper-gate selection in guest init" >&2
        exit 1
    }
    listing=$(/usr/bin/timeout -k 2 10 "$helper_gate_test" --ignored --list) || {
        echo "Cannot enumerate ignored helper-gate tests: $helper_gate_test" >&2
        exit 1
    }
    for selection in $selections; do
        [ "$(printf "%s\n" "$listing" | grep -Fxc "$selection: test" || :)" -eq 1 ] || {
            echo "Missing ignored helper-gate test $selection in $helper_gate_test" >&2
            exit 1
        }
    done
fi
work_dir=$(mktemp -d "${BACKWRAP_GUEST_TMPDIR:-/srv/data/projects}/backwrap-offline-guest.XXXXXX")
root=$work_dir/root
mkdir -p "$root/bin" "$root/usr/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp" \
    "$root/usr/lib/x86_64-linux-gnu" "$root/usr/lib64"
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
cp /usr/bin/busybox "$root/bin/busybox"
cp /usr/bin/busybox "$root/usr/bin/busybox"
ln -s busybox "$root/usr/bin/sh"
ln -s busybox "$root/usr/bin/test"
for applet in sh mount umount mkdir sleep poweroff insmod true timeout; do
    ln -s busybox "$root/bin/$applet"
done
cp /usr/bin/unshare "$root/usr/bin/unshare"
ln -s ../usr/bin/unshare "$root/bin/unshare"
cp /usr/bin/bwrap "$root/usr/bin/bwrap"
if [ -n "$disk" ]; then
    cp /usr/bin/btrfs "$root/usr/bin/btrfs"
    for lib in $(ldd /usr/bin/btrfs | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do
        [ -e "$root/usr/lib/x86_64-linux-gnu/${lib##*/}" ] || cp "$lib" "$root/usr/lib/x86_64-linux-gnu/"
    done
    module_dir=${BACKWRAP_BTRFS_MODULE_DIR:?provide the matching kernel module tree}
    for module in lib/crypto/libblake2b lib/raid6/raid6_pq crypto/xor fs/btrfs/btrfs; do
        name=${module##*/}
        zstd -dc "$module_dir/$module.ko.zst" > "$root/$name.ko"
    done
fi
zstd -dc "${BACKWRAP_OVERLAY_MODULE:?provide the matching compressed overlay module}" > "$root/overlay.ko"
cp "$test_binary" "$root/offline-fixture-test"
cp "$fixture_child" "$root/offline-fixture-child"
cp "$helper" "$root/backwrap-exec-helper"
cp "$identity_test" "$root/identity-test"
if [ -n "$helper_gate_test" ]; then
    cp "$helper_gate_test" "$root/helper-gate-test"
fi
cp "$fixture_supervisor" "$root/backwrap-fixture-supervisor"
cp "$restricted_payload" "$root/backwrap-restricted-payload"
cp "$guardian" "$root/backwrap-transaction-guardian"
if [ -n "${BACKWRAP_GUARDIAN_START_TEST:-}" ]; then
    cp "$BACKWRAP_GUARDIAN_START_TEST" "$root/guardian-start-test"
fi
cp "$owner" "$root/backwrap-transaction-owner"
cp "$offline_supervisor" "$root/backwrap-offline-supervisor"
cp "$storage_manager" "$root/backwrap-storage-manager"
cp "$manager_observer" "$root/backwrap-manager-observer"
if [ -z "${BACKWRAP_BTRFS_CONTROL:-}" ] && [ "${BACKWRAP_REBOOT_TEST:-0}" != 1 ] && [ -n "$disk" ]; then
    : "${BACKWRAP_CUSTODIAN_MANAGER_TEST:?set BACKWRAP_CUSTODIAN_MANAGER_TEST to the built integration test}"
    [ -x "$BACKWRAP_CUSTODIAN_MANAGER_TEST" ] || exit 1
    cp "$BACKWRAP_CUSTODIAN_MANAGER_TEST" "$root/custodian-manager-test"
    : "${BACKWRAP_RECOVERY_MANAGER_TEST:?set BACKWRAP_RECOVERY_MANAGER_TEST to the built recovery manager integration test}"
    [ -x "$BACKWRAP_RECOVERY_MANAGER_TEST" ] || exit 1
    cp "$BACKWRAP_RECOVERY_MANAGER_TEST" "$root/recovery-manager-test"
fi
: "${BACKWRAP_RECOVERY_CUSTODIAN:?set BACKWRAP_RECOVERY_CUSTODIAN to the built custodian binary}"
[ -x "$BACKWRAP_RECOVERY_CUSTODIAN" ] || exit 1
if [ -n "${BACKWRAP_RECOVERY_CUSTODIAN:-}" ]; then
    cp "$BACKWRAP_RECOVERY_CUSTODIAN" "$root/backwrap-recovery-custodian"
fi
: "${BACKWRAP_RECOVERY_OWNER:?set BACKWRAP_RECOVERY_OWNER to the built recovery owner binary}"
[ -x "$BACKWRAP_RECOVERY_OWNER" ] || exit 1
cp "$BACKWRAP_RECOVERY_OWNER" "$root/backwrap-recovery-owner"
if [ -n "${BACKWRAP_MANAGER_CUSTODY_TEST:-}" ]; then
    cp "$BACKWRAP_MANAGER_CUSTODY_TEST" "$root/manager-custody-test"
fi
cp "$script_dir/offline-guest-init.sh" "$root/init"
chmod +x "$root/init"
cp /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libc.so.6 \
    /lib/x86_64-linux-gnu/libselinux.so.1 /lib/x86_64-linux-gnu/libcap.so.2 \
    /lib/x86_64-linux-gnu/libpcre2-8.so.0 /lib/x86_64-linux-gnu/libmount.so.1 \
    /lib/x86_64-linux-gnu/libblkid.so.1 "$root/lib/x86_64-linux-gnu/"
cp /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
(cd "$root" && find . -print | cpio -o -H newc > "$work_dir/initramfs.cpio")
echo "Guest artifacts: $work_dir"
if [ -n "$disk" ]; then
    set -- -drive "file=$disk,format=raw,if=virtio"
else
    set --
fi
if [ -n "${BACKWRAP_BTRFS_CONTROL:-}" ]; then
    case "$BACKWRAP_BTRFS_CONTROL" in mount-only|subvolume) ;; *) echo "invalid Btrfs control" >&2; exit 1 ;; esac
    [ -n "$disk" ] || { echo "Btrfs control requires a disposable image" >&2; exit 1; }
    timeout -k 5 "$guest_timeout" qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m "$guest_memory" -smp 2 \
        -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" "$@" \
        -append "console=ttyS0 panic=-1 rdinit=/init backwrap_control=$BACKWRAP_BTRFS_CONTROL" > "$work_dir/control.log" 2>&1
    python3 "$(dirname "$0")/check_guest_log.py" --result-marker "BACKWRAP_CONTROL=$BACKWRAP_BTRFS_CONTROL RESULT=0" "$work_dir/control.log"
    echo "Btrfs control passed: $work_dir"
elif [ "${BACKWRAP_REBOOT_TEST:-0}" = 1 ]; then
    [ -n "$disk" ] || { echo "two-boot test requires a disposable Btrfs image" >&2; exit 1; }
    for phase in prepare verify; do
        timeout -k 5 "$guest_timeout" qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m "$guest_memory" -smp 2 \
            -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" "$@" \
            -append "console=ttyS0 panic=-1 rdinit=/init backwrap_phase=$phase" > "$work_dir/$phase.log" 2>&1
        python3 "$(dirname "$0")/check_guest_log.py" --result-marker "BACKWRAP_REBOOT_PHASE=$phase RESULT=0" "$work_dir/$phase.log"
    done
    echo "Two-boot guest passed: $work_dir"
else
    timeout -k 5 "$guest_timeout" qemu-system-x86_64 -machine "accel=${BACKWRAP_GUEST_ACCEL:-tcg}" -m "$guest_memory" -smp 2 \
        -nographic -no-reboot -kernel "$kernel" -initrd "$work_dir/initramfs.cpio" "$@" \
        -append "console=ttyS0 panic=-1 rdinit=/init lsm=lockdown,yama,integrity,apparmor,landlock" | tee "$work_dir/console.log"
    python3 "$(dirname "$0")/check_guest_log.py" --result-marker BACKWRAP_GUEST_RESULT=0 "$work_dir/console.log"
    if [ -n "$helper_gate_test" ]; then
        python3 "$script_dir/check_helper_gate_log.py" "$script_dir/offline-guest-init.sh" "$work_dir/console.log"
    fi
fi
