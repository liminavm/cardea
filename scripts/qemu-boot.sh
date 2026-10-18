#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Boot a disk on QEMU's `virt` machine (HVF) with Cardea, headless, and wait for a line on the
# serial console. The disk boots in place: pass a copy (`cp -c` on APFS is free).
#
# Usage: scripts/qemu-boot.sh <disk.raw> [pattern] [seconds]
#   pattern  extended regex awaited on the serial line (default: a login prompt)
#   seconds  how long to wait before giving up (default 120)
#
# Firmware: out/cardea.fd, or $CARDEA_FD. The serial log is kept at $CARDEA_SERIAL
# (default out/qemu-serial.log). Exits 0 when the pattern appears, 1 otherwise.
set -euo pipefail
cd "$(dirname "$0")/.."

disk=${1:?usage: scripts/qemu-boot.sh <disk.raw> [pattern] [seconds]}
pattern=${2:-login:}
seconds=${3:-120}
fd=${CARDEA_FD:-out/cardea.fd}
serial=${CARDEA_SERIAL:-out/qemu-serial.log}
mkdir -p "$(dirname "$serial")"
: > "$serial"

qemu-system-aarch64 -M virt -accel hvf -cpu host -m 2048 -smp 2 -bios "$fd" \
    -display none -serial "file:$serial" -monitor none \
    -global virtio-mmio.force-legacy=false \
    -drive "if=none,id=d0,format=raw,file=$disk" -device virtio-blk-device,drive=d0 \
    -device virtio-gpu-device -device virtio-keyboard-device -device virtio-rng-device &
qemu=$!
trap 'kill "$qemu" 2>/dev/null; wait "$qemu" 2>/dev/null' EXIT

for _ in $(seq "$seconds"); do
    if grep -a -q -E "$pattern" "$serial"; then
        echo "booted: matched '$pattern' (serial log: $serial)"
        exit 0
    fi
    if ! kill -0 "$qemu" 2>/dev/null; then
        echo "QEMU exited before '$pattern' (serial log: $serial)" >&2
        exit 1
    fi
    sleep 1
done
echo "timed out after ${seconds}s waiting for '$pattern' (serial log: $serial)" >&2
exit 1
