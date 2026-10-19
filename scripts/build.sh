#!/usr/bin/env bash
# Build the firmware image: out/cardea.fd (or $CARDEA_OUT), a flat binary loaded at address 0.
# PROFILE=debug for an unoptimised build.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE="${PROFILE:-release}"
out="${CARDEA_OUT:-out/cardea.fd}"
flags=()
[ "$PROFILE" = release ] && flags=(--release)
cargo build -p cardea --target aarch64-unknown-none ${flags[@]+"${flags[@]}"}
elf="target/aarch64-unknown-none/$PROFILE/cardea"
objcopy="$(find "$(rustc --print sysroot)" -name llvm-objcopy -type f | head -n 1)"
mkdir -p "$(dirname "$out")"
"$objcopy" -O binary "$elf" "$out"
echo "$out ($(wc -c < "$out" | tr -d ' ') bytes) from $elf"
