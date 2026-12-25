# Cardea

A UEFI firmware for arm64 virtual machines, in Rust. `README.md` says what it is and the machine
contract it boots on; this file is how to work on it.

Cardea is one image, not a PEI/DXE stack. The UEFI specification is the contract, and edk2 is
the **oracle** where the specification is silent: the loaders Cardea boots (shim, GRUB,
systemd-boot, the Linux EFI stub) were written and tested against edk2, so where they depend on
behaviour the specification leaves open, edk2's behaviour is the one to match. We read edk2 to
learn what a service must answer; no code is taken from it.

## Why Rust, and what follows from it

Firmware runs first, with every privilege, and parses everything put in front of it: a disk's
partition tables and file systems, the PE images it loads and measures, a variable store the OS
wrote last boot, and the arguments every loader passes to its services. A bug there is a
foothold below the OS, in code nothing inspects afterwards. The language is meant to remove whole
classes of bugs from that combination. Every rule below is that reason, applied.

**Untrusted input, and who sends it.** The disk is hostile: GPT, MBR, El Torito, FAT, PE images.
So is the variable store: the OS writes it with `SetVariable` and the next boot parses it. A
caller of boot or runtime services is untrusted in what it passes (sizes, flags, handles, GUIDs,
strings), though not in where it points: it shares our address space, so a pointer is taken as
the caller's word once it is non-null and aligned. The VMM is the platform and is trusted in
intent, but its bytes are parsed like any other: a malformed device tree, virtio response, TPM
response or ACPI table is a device error, never a hang or a corruption.

**Logic lives in a crate; the firmware is the boundary.** Everything that can run on the host
does, in a `no_std` crate under `crates/` with `unsafe_code = "forbid"`, tested there:
parsing, file systems, images, variables, the event log, consoles. `firmware/` is what cannot
leave the machine: the reset path, the MMU, device registers, the UEFI ABI, and the wiring
between them. When firmware code grows a decision that is not about the machine (which boot
option wins, what order events dispatch in, what a device path means), the decision moves into a
crate where a test can reach it.

**`unsafe` is confined to named modules.** In `firmware/` it lives in:

- `mmio.rs` — device registers, as fixed-width loads and stores (below);
- `arch.rs`, `boot.rs`, `exception.rs` — system registers, page tables, the reset path, vectors;
- `mem.rs` — the page allocator and the heap;
- `sync.rs` — `Global`, the one way to hold mutable firmware state;
- `abi.rs` — the caller contract, once: out-parameters, slices, GUID copies, pool buffers;
- `virtio/mod.rs` — the virtqueues' memory, which devices read and write by DMA;
- `machine.rs`, `peload.rs`, `main.rs` — the VMM's device tree, an image's pages while it is loaded,
  and the hand-over from the reset path, with the SMBIOS tables found there;
- the UEFI ABI: each protocol's `extern "efiapi"` entry points, the tables handed to the OS
  (`acpi.rs` and the VMM's windows it reads them from among them), and the boot manager's
  (`bds.rs`) use of installed interfaces.

An entry point is a translation, like an FFI shim. It checks what the specification says it must
(null, alignment, sizes, flag combinations), turns raw pointers into values through `abi.rs`
once, and calls safe code that never sees a pointer or an `efi::Status`. Every `unsafe` block carries a
`SAFETY:` comment naming the invariant and who upholds it. An `unsafe` block outside these places
is a design failure: the types are wrong. The lints hold this: `firmware/Cargo.toml` denies
`clippy::undocumented_unsafe_blocks` and `unsafe_op_in_unsafe_fn`, and a module with no business
holding `unsafe` says `#![forbid(unsafe_code)]`.

**Device registers are touched only through `mmio.rs`.** A volatile access leaves the instruction
to the compiler. It has picked a sign-extending load (`ldrsb`), which a hypervisor emulating the
access must sign-extend and libkrun did not, and a store with base-register writeback
(`str wzr, [x8, #0x70]!`), which reports no instruction syndrome, so no hypervisor can emulate it.
`mmio.rs` uses one plain `ldr`/`str` of the register's width, as edk2's IoLib does. Shared memory
a device reads by DMA (virtqueues, buffers) is ordinary memory and may be written with volatile
accesses and barriers.

**Make bad state unrepresentable.** UEFI is a soup of `u64`s and `usize`s: LBAs and byte offsets,
clusters and sectors, pages and bytes, physical and virtual addresses, handles, TPLs, attribute
masks. Each gets its own type, built only by the code that validated it. Inside the firmware an
error is a `Result`, and `efi::Status` exists only at the ABI. A variable's attributes are one of
the combinations the specification allows, not a mask. Where something is valid in one phase only,
its owner knows the phase and refuses in the others: `mem` hands out nothing after
`ExitBootServices`, so runtime code that allocates gets an error, never the OS's memory.

**Untrusted input never panics the firmware.** A panic stops the boot with nothing to recover
to. Malformed input is an error status: arithmetic on its values is checked, indexing goes through
`get`, a size from the input is bounded before it is allocated. `assert!` and `.expect()` are for
a violated *firmware* invariant (something we got wrong) and say which. The fuzzers hold the
crates to this.

**Answer the way the specification answers.** Loaders branch on status codes. When a service
refuses, the code and which check fires first follow the specification, and edk2 where it is
silent; a test names the code it expects and cites the section.

**Two values that must agree are one value.** A buffer and its size, a header's length field and
the bytes it covers, a count and its array. Reconcile them once, at the boundary that knows the
truth (the parser, or the ABI entry point), and pass a slice or a newtype from there on. Where
the input lets them disagree, that boundary refuses it; it never clamps or averages.

**A lifetime mismatch is a design bug.** A handle still named after its protocol is uninstalled,
an event signalled after it was closed, an `EFI_FILE_PROTOCOL` outliving its volume, memory freed
while a device still DMAs into it. The fix is structural (one owner, everything else holding a key
that fails on its own when the thing is gone), never another cleanup call at one more site. The
test of a fix is whether a future call site can still get it wrong.

**Mutable state lives in `Global`s, each owned by one module.** No `static mut` but the
translation tables in `arch.rs`, which the MMU itself walks: a `Global` turns
a re-entrant access (an event notify or a loaded image calling back in) into a loud panic rather
than two `&mut` to one thing. The only state reached around it is structures whose address the OS is handed
and keeps (the system table, runtime services, protocol interfaces), which `Global::as_ptr`
provides.

**Panics abort.** Both profiles build with `panic = "abort"` and with overflow checks, so an
overflow that escaped a check halts instead of computing with a wrapped value; the panic handler
prints the location on the serial line and halts. A loud stop is the behaviour we want for a
firmware bug.

## Checkers

Each property is held by the cheapest checker that can hold it, and every checker is armed:

- `cargo test` — the crates, on the host: unit tests beside the code, and `tests/` for whole
  images (real and hostile disks, PE files, stores, logs). The TPM crate drives the janus engine
  behind the TIS model, end to end.
- `cargo kani` — proofs in `#[cfg(kani)] mod proofs` beside the code, for properties over every
  input of a bounded size: the parsers' headers and records, checked arithmetic on offsets.
- `cargo +nightly fuzz run <target>` in `fuzz/` (its own workspace): every parser of untrusted
  input has a target, and every target holds that the parser returns, never panics, and that
  what it accepts round-trips where the format allows. `cargo check --manifest-path
  fuzz/Cargo.toml --bins` before committing: a target that stopped building fuzzes nothing.
- Miri — `cargo +nightly miri test` over the crates.
- `harness/hostile/run.sh` — a UEFI application that calls the firmware's services the way a
  buggy or malicious image may (stale handles, null arguments, scribbled mode structures,
  writes to read-only media) and reports each case; it boots on QEMU from a read-only disk. The
  firmware's ABI boundary is reachable only from an image, so a fix there starts as a failing
  case here.
- `cargo test --manifest-path harness/fat-oom/Cargo.toml` — every FAT operation with the k-th and
  every later allocation refused, for each k: it must answer success or OutOfMemory, change
  nothing when refused, and leave a volume `fsck_msdos` passes. Its own workspace, since a
  refusing global allocator takes the unsafe code the main one forbids.
- `cargo test --manifest-path harness/handles-oom/Cargo.toml` — the handle database with
  allocation refused, the same way: a refused operation answers `OutOfResources` and changes
  nothing.
- `harness/sabotage/sweep.py` — breaks each guarded property on purpose and checks its witness
  (`<package>:<test filter>`, `kani:<package>:<module::proofs::name>`, `oom:<harness>:<test
  filter>`, `lint:<package>` or `hostile:<case>`) goes red. A new guard gets an entry; an entry that survives is a hole.
- Boots, which only a machine can check: `scripts/qemu-boot.sh <disk> [pattern]` on QEMU's
  `virt` with HVF for quick iteration, and limina's suite with `LIMINA_FIRMWARE` pointing at the
  build.
  A proxy (a status, a log line) is not a boot; the guest reaching userspace, or the pixels on
  its display, is.

A parser lands with: hostile-input tests, a fuzz target, a proof for its bounded properties, and
a sabotage entry for each guard.

## Working here

- `REVIEW.md` holds the design review's setup, the risky patterns and the deliberate exceptions. Read
  it before a change to the ABI boundary or a parser, and record a new exception there.
- `scripts/build.sh` builds `out/cardea.fd`; `README.md` has the toolchain and the build
  variables.
- `git config core.hooksPath .githooks` once per clone: the pre-commit hook runs `cargo fmt
  --check`, clippy (`-D warnings`) for the host crates and for the firmware target, and checks
  the fuzz targets build.
- Commit as work finishes. Never `git add -A`. Never push without asking.

## Commit messages

`area: <imperative verb> <concrete object>`, at most 72 characters; `area` is a crate or a
firmware module. The body, wrapped at 72: the problem as observable behaviour, what the commit
changes, how it was verified. Code identifiers in backticks; no first person.

## Licensing

MIT (`LICENSE`). New files take the header `SPDX-License-Identifier: MIT`.
