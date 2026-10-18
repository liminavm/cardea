#!/usr/bin/env bash
# Build the firmware image: out/cardea.fd, a flat binary loaded at address 0.
# PROFILE=debug for an unoptimised build.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE="${PROFILE:-release}"
flags=()
[ "$PROFILE" = release ] && flags=(--release)
cargo build -p cardea --target aarch64-unknown-none ${flags[@]+"${flags[@]}"}
elf="target/aarch64-unknown-none/$PROFILE/cardea"
objcopy="$(find "$(rustc --print sysroot)" -name llvm-objcopy -type f | head -n 1)"
mkdir -p out
"$objcopy" -O binary "$elf" out/cardea.fd
echo "out/cardea.fd ($(wc -c < out/cardea.fd | tr -d ' ') bytes) from $elf"
