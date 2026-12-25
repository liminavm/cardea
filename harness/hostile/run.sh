#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Build the hostile loader and boot it with Cardea on QEMU's `virt` machine, from a read-only
# FAT disk QEMU makes of a directory. Prints the app's report; exits 0 only when it finished
# with no failures.
#
# Usage: harness/hostile/run.sh [seconds]
# Firmware: out/cardea.fd, or $CARDEA_FD. The serial log is kept at $CARDEA_SERIAL
# (default out/hostile-serial.log).
set -euo pipefail
cd "$(dirname "$0")/../.."

seconds=${1:-60}
fd=${CARDEA_FD:-out/cardea.fd}
serial=${CARDEA_SERIAL:-out/hostile-serial.log}

cargo build -q --release --manifest-path harness/hostile/Cargo.toml \
    --target aarch64-unknown-uefi --target-dir target/hostile
rm -rf out/hostile-esp
mkdir -p out/hostile-esp/EFI/BOOT "$(dirname "$serial")"
cp target/hostile/aarch64-unknown-uefi/release/cardea-hostile.efi \
    out/hostile-esp/EFI/BOOT/BOOTAA64.EFI
: > "$serial"

qemu-system-aarch64 -M virt -accel hvf -cpu host -m 1024 -smp 1 -bios "$fd" \
    -display none -serial "file:$serial" -monitor none -no-reboot \
    -global virtio-mmio.force-legacy=false \
    -drive "if=none,id=d0,format=raw,readonly=on,file=fat:out/hostile-esp" \
    -device virtio-blk-device,drive=d0 -device virtio-keyboard-device \
    -device virtio-gpu-device -device virtio-rng-device &
qemu=$!
# QEMU's own status is not the verdict: the trap must not replace the exit code (set -e).
trap 'kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true' EXIT

done_line=""
for _ in $(seq "$seconds"); do
    done_line=$(grep -a -m 1 "hostile: done" "$serial" || true)
    [ -n "$done_line" ] && break
    kill -0 "$qemu" 2>/dev/null || break
    sleep 1
done
grep -a "hostile:" "$serial" || true
if [ -z "$done_line" ]; then
    echo "the hostile loader never finished: the firmware died or hung under it (serial: $serial)" >&2
    grep -a -i "panic" "$serial" >&2 || true
    exit 1
fi
case "$done_line" in
    *"done, 0 failed"*) exit 0 ;;
    *) exit 1 ;;
esac
