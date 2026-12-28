// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The machine as the VMM describes it in its device tree.
//!
//! Read once, before the MMU and the heap exist, into fixed-size storage.

use cardea_fdt::Node;

const FDT_MAGIC: u32 = 0xd00d_feed;
/// The largest device tree read: QEMU's and libkrun's are well under 1 MiB, and the header's
/// `totalsize` is the VMM's word, read before the MMU is up, so it is bounded before it names
/// a slice.
const MAX_FDT_SIZE: usize = 4 << 20;
pub const MAX_VIRTIO: usize = 32;

#[derive(Clone, Copy, Default)]
pub struct Range {
    pub base: u64,
    pub size: u64,
}

#[derive(Clone, Copy)]
pub struct Machine {
    pub fdt: Range,
    pub ram_start: u64,
    pub ram_end: u64,
    pub uart: Option<u64>,
    pub rtc: Option<u64>,
    pub tpm: Option<u64>,
    /// PSCI's conduit: `hvc` under KVM and QEMU TCG, `smc` under libkrun on macOS.
    pub psci_hvc: bool,
    pub virtio: [Range; MAX_VIRTIO],
    pub virtio_count: usize,
    pub efi_vars: Option<Range>,
    pub acpi_tables: Option<Range>,
    /// A boot logo the VMM chose (`libkrun,boot-logo`): a BMP, untrusted until parsed.
    pub boot_logo: Option<Range>,
    /// The VMM asked for the console and the loader's menu this boot (`libkrun,boot-menu`).
    pub boot_menu: bool,
    /// The VMM asked for the disc's loader before any boot option this boot
    /// (`libkrun,boot-disc`).
    pub boot_disc: bool,
    /// What the VMM adds to a Linux kernel's command line (`/chosen/libkrun,extra-bootargs`),
    /// copied out of the tree; longer than the buffer, it is not used at all.
    extra_bootargs: [u8; MAX_EXTRA_BOOTARGS],
    extra_bootargs_len: usize,
}

/// The longest `libkrun,extra-bootargs` kept.
const MAX_EXTRA_BOOTARGS: usize = 256;

impl Default for Machine {
    fn default() -> Self {
        Machine {
            fdt: Range::default(),
            ram_start: 0,
            ram_end: 0,
            uart: None,
            rtc: None,
            tpm: None,
            psci_hvc: false,
            virtio: [Range::default(); MAX_VIRTIO],
            virtio_count: 0,
            efi_vars: None,
            acpi_tables: None,
            boot_logo: None,
            boot_menu: false,
            boot_disc: false,
            extra_bootargs: [0; MAX_EXTRA_BOOTARGS],
            extra_bootargs_len: 0,
        }
    }
}

pub fn looks_like_fdt(addr: u64) -> bool {
    // libkrun and QEMU place the tree in RAM, which starts at 1 GiB on both.
    addr >= 0x4000_0000
        && addr.is_multiple_of(8)
        // SAFETY: an aligned word in RAM (where both VMMs put the tree), read before anything
        // Rust owns is placed there.
        && unsafe { be32(addr) } == FDT_MAGIC
}

/// A big-endian word at `addr`.
///
/// # Safety
/// `addr` must be 4-byte aligned and readable.
unsafe fn be32(addr: u64) -> u32 {
    // SAFETY: the caller's contract.
    u32::from_be(unsafe { core::ptr::read_volatile(addr as *const u32) })
}

fn first_reg(node: Node) -> Option<Range> {
    let r = node.reg().next()?;
    Some(Range {
        base: r.address,
        size: r.size,
    })
}

impl Machine {
    pub fn from_fdt(addr: u64) -> Option<Machine> {
        if !looks_like_fdt(addr) {
            return None;
        }
        // SAFETY: `looks_like_fdt` read the magic at `addr`; the size word follows it.
        let size = unsafe { be32(addr + 4) } as usize;
        if size > MAX_FDT_SIZE {
            return None;
        }
        // SAFETY: the VMM wrote `size` bytes of device tree at `addr`, bounded above.
        let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, size) };
        let fdt = cardea_fdt::parse(bytes).ok()?;
        let mut m = Machine {
            fdt: Range {
                base: addr,
                size: size as u64,
            },
            ..Default::default()
        };
        for node in fdt.nodes() {
            if node.name().starts_with("memory") && m.ram_end == 0 {
                if let Some(r) = first_reg(node)
                    && let Some(end) = r.base.checked_add(r.size)
                {
                    m.ram_start = r.base;
                    m.ram_end = end;
                }
                continue;
            }
            for c in node.compatible() {
                match c {
                    "arm,pl011" => m.uart = m.uart.or(first_reg(node).map(|r| r.base)),
                    "arm,pl031" => m.rtc = first_reg(node).map(|r| r.base),
                    "tcg,tpm-tis-mmio" => m.tpm = first_reg(node).map(|r| r.base),
                    "arm,psci" | "arm,psci-0.2" | "arm,psci-1.0" => {
                        m.psci_hvc = node.str_property("method") == Some("hvc");
                    }
                    "virtio,mmio" => {
                        if let Some(r) = first_reg(node)
                            && m.virtio_count < MAX_VIRTIO
                        {
                            m.virtio[m.virtio_count] = r;
                            m.virtio_count += 1;
                        }
                    }
                    "libkrun,efi-variable-store" => m.efi_vars = first_reg(node),
                    "libkrun,acpi-tables" => m.acpi_tables = first_reg(node),
                    "libkrun,boot-logo" => m.boot_logo = first_reg(node),
                    _ => continue,
                }
                break;
            }
        }
        // The console the VMM chose wins over the first UART found.
        if let Some(path) = fdt
            .find_node("/chosen")
            .and_then(|c| c.str_property("stdout-path"))
            && let Some(node) = fdt.find_node(path.split(':').next().unwrap_or(path))
            && let Some(r) = first_reg(node)
        {
            m.uart = Some(r.base);
        }
        if let Some(args) = fdt
            .find_node("/chosen")
            .and_then(|c| c.str_property("libkrun,extra-bootargs"))
            .filter(|a| !a.is_empty() && a.len() <= MAX_EXTRA_BOOTARGS)
        {
            m.extra_bootargs[..args.len()].copy_from_slice(args.as_bytes());
            m.extra_bootargs_len = args.len();
        }
        m.boot_menu = fdt
            .find_node("/chosen")
            .and_then(|c| c.property("libkrun,boot-menu"))
            .is_some();
        m.boot_disc = fdt
            .find_node("/chosen")
            .and_then(|c| c.property("libkrun,boot-disc"))
            .is_some();
        if m.ram_end == 0 {
            return None;
        }
        Some(m)
    }

    /// What the VMM asked to add to a Linux kernel's command line, if anything.
    pub fn extra_bootargs(&self) -> Option<&str> {
        let args = &self.extra_bootargs[..self.extra_bootargs_len];
        core::str::from_utf8(args).ok().filter(|a| !a.is_empty())
    }

    pub fn virtio(&self) -> &[Range] {
        &self.virtio[..self.virtio_count]
    }
}
