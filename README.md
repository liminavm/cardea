# Cardea

A UEFI firmware for arm64 virtual machines, written in Rust. Cardea boots stock distribution
disks (shim, GRUB, systemd-boot, the Linux EFI stub) on [libkrun](https://github.com/libkrun/libkrun)
machines, and on QEMU's `virt` machine for development.

Cardea is one image, not a PEI/DXE stack: reset vector → MMU → the VMM's device tree → drivers →
boot manager → OS loader → runtime services.

## Layout

| Path | What |
|---|---|
| `firmware/` | The firmware image (`aarch64-unknown-none`): boot, the UEFI system table, boot and runtime services, drivers, boot manager |
| `crates/fat` | FAT12/16/32 with long names, read and write |
| `crates/partition` | GPT and MBR partition tables |
| `crates/pe` | PE/COFF image loading and Authenticode digests |
| `crates/varstore` | The UEFI variable store, in edk2's authenticated-variable format, and the volatile/non-volatile pair the services keep |
| `crates/devpath` | Device paths: walking, matching and building them |
| `crates/blockdev` | The block device table: disks and partitions, their media, IO through the partition chain, the interfaces handed out |
| `crates/bootmgr` | The boot manager's policy: BootNext, BootOrder, short-form expansion, default loaders |
| `crates/handles` | The handle and protocol database, and events, timers and TPLs |
| `crates/mmu` | Per-page access attributes on the identity map, splitting blocks only where a change needs it |
| `crates/tpm` | TPM 2.0 over TIS, and the TCG crypto-agile event log |
| `crates/gfx` | Framebuffer text console, font, BMP decoding |
| `harness/hostile` | A UEFI application that calls the firmware's services as a hostile image would |
| `harness/fat-oom` | The FAT driver under an allocator that refuses the k-th and every later allocation |
| `harness/handles-oom` | The handle database under the same allocator |

The libraries are `no_std` with `alloc` and are tested on the host: `cargo test`.

## Building

```sh
rustup target add aarch64-unknown-none
rustup component add llvm-tools
scripts/build.sh            # out/cardea.fd
```

`CARDEA_LOGO=<file.bmp>` embeds a boot logo (24- or 32-bit, or 8-bit palettised,
uncompressed), shown centred across the display with its centre 38.2% of the way down (where
plymouth's `bgrt` theme keeps it) and handed to an ACPI OS in the BGRT; without it the firmware
shows none. A VMM may hand over a logo of its own for the boot (`libkrun,boot-logo`, a window of
at most 4 MiB holding a BMP), shown in place of the built-in one when it parses.
`CARDEA_DEBUG=1` makes the firmware log its progress on the serial line.

The boot is quiet: loaders' text goes to the serial line, and the display keeps the logo until a
person is needed. The text is shown, from then on and with what was printed while quiet, when a
keystroke reaches a loader, when a loader keeps reading the keyboard for half a second (a menu, a
prompt), or when the firmware finds nothing to boot. A loader that draws its own screen (GRUB's
graphical menu) keeps it.

## The machine contract

Cardea reads the machine from the device tree the VMM passes in `x0` (or finds at the base of RAM,
`0x4000_0000`, where QEMU's `virt` puts it for `-bios`):

- RAM, the PL011 console, the PL031 RTC, PSCI and its conduit, virtio-mmio devices, a TPM TIS
  (`tcg,tpm-tis-mmio`);
- `libkrun,efi-variable-store`: a file-backed range holding the variable store, kept across boots;
- `libkrun,acpi-tables`: a range holding ACPI tables, RSDP first. When present the OS gets ACPI
  and not the device tree.

SMBIOS tables written by the VMM at `0x4000_F000` are passed through.

Devices are held to their specifications, and one that answers outside them is reset and left
off for the boot. Two such answers come from VMMs in use:

- a virtio used length larger than the buffers the device could write (virtio 1.2 §2.7.8.1).
  libkrun's virtio-blk reported the bytes a request moved; fixed in liminavm/libkrun `fc39c24f`.
- an MMIO load the VMM emulates without the sign extension its instruction asks for. Cardea
  issues only zero-extending loads (`firmware/src/mmio.rs`); libkrun's handling is fixed in
  liminavm/libkrun `8475caff`.

## License

MIT, see `LICENSE`.
