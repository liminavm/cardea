// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Cardea: a UEFI firmware for arm64 virtual machines.

#![no_std]
#![no_main]

extern crate alloc;

mod abi;
mod acpi;
mod arch;
mod bds;
mod block;
mod boot;
mod console;
mod devices;
mod efi;
mod exception;
mod fs;
mod gfxcon;
mod logo;
mod machine;
mod mem;
mod memattr;
mod mmio;
mod partitions;
mod peload;
mod runtime;
mod serial;
mod sync;
mod tcg;
mod vars;
mod virtio;

use core::arch::global_asm;

use r_efi::efi as uefi;

pub use cardea_crc32::crc32;

/// Verbose firmware diagnostics on the serial console.
pub const DEBUG: bool = option_env!("CARDEA_DEBUG").is_some();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where QEMU's `virt` machine and libkrun put the device tree for a firmware boot. libkrun also
/// passes it in x0; QEMU does not.
const DEFAULT_FDT: u64 = 0x4000_0000;

/// Where libkrun writes its SMBIOS 3.0 entry point (`arch::aarch64::layout::SMBIOS_START`).
const SMBIOS_ADDR: u64 = 0x4000_F000;

/// The stack images run on: boot loaders and the kernel's EFI stub assume a generous one.
const STACK_SIZE: u64 = 1 << 20;

unsafe extern "C" {
    static __image_start: u8;
    static __text_end: u8;
    static __image_end: u8;
    static __firmware_end: u8;
    fn cardea_switch_stack(top: u64, next: extern "C" fn() -> !) -> !;
}

global_asm!(
    r#"
    .section .text
    .global cardea_switch_stack
cardea_switch_stack:
    mov     sp, x0
    mov     x29, #0
    mov     x30, #0
    br      x1
"#
);

/// The firmware's own footprint in RAM: [start, end).
pub fn image_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(__image_start) as u64,
        core::ptr::addr_of!(__firmware_end) as u64,
    )
}

fn text_end() -> u64 {
    core::ptr::addr_of!(__text_end) as u64
}

static MACHINE: sync::Global<Option<machine::Machine>> = sync::Global::new(None);

pub fn machine() -> machine::Machine {
    MACHINE.with(|m| m.expect("machine described"))
}

#[unsafe(no_mangle)]
extern "C" fn cardea_main(x0: u64) -> ! {
    let fdt_addr = if machine::looks_like_fdt(x0) {
        x0
    } else {
        DEFAULT_FDT
    };
    let Some(m) = machine::Machine::from_fdt(fdt_addr) else {
        halt()
    };
    if let Some(uart) = m.uart {
        serial::init(uart as usize);
    }
    println!("Cardea UEFI firmware {VERSION}");
    arch::enable_mmu(m.ram_start, m.ram_end);
    MACHINE.set(Some(m));
    init_memory(&m);
    let stack = mem::allocate_pages(
        uefi::ALLOCATE_ANY_PAGES,
        uefi::BOOT_SERVICES_DATA,
        STACK_SIZE / mem::PAGE,
        0,
    )
    .expect("a stack for images");
    // SAFETY: the stack is fresh, `STACK_SIZE` bytes and page-aligned, and the switch never
    // returns, so nothing on the old stack is referenced again.
    unsafe { cardea_switch_stack(stack + STACK_SIZE, boot_services_phase) }
}

/// Describe RAM and the firmware-owned ranges in the UEFI memory map. The ranges come from
/// the VMM's device tree and tables: parsed, bounded, and a layout the firmware cannot run on
/// (RAM that does not hold the image) is named on the serial line before the halt, never
/// computed with.
fn init_memory(m: &machine::Machine) {
    let (start, end) = image_range();
    if m.ram_end <= m.ram_start
        || !m.ram_start.is_multiple_of(mem::PAGE)
        || !m.ram_end.is_multiple_of(mem::PAGE)
        || start < m.ram_start
        || end > m.ram_end
    {
        println!(
            "cardea: RAM {:#x}-{:#x} does not hold the firmware at {start:#x}-{end:#x}",
            m.ram_start, m.ram_end
        );
        halt()
    }
    let ram_pages = (m.ram_end - m.ram_start) / mem::PAGE;
    mem::MEMORY.with(|mm| {
        let map = &mut mm.map;
        if let Err(e) = map.add(
            m.ram_start,
            ram_pages,
            uefi::CONVENTIONAL_MEMORY,
            mem::RAM_ATTRS,
        ) {
            println!("cardea: RAM does not fit the memory map: {e:?}");
            halt()
        }
        // The device tree and SMBIOS window below the image: the tree is handed to the OS as a
        // configuration table (it copies it before ExitBootServices); SMBIOS stays for good.
        let low = (start - m.ram_start) / mem::PAGE;
        note(
            "the window below the image",
            map.retype(
                m.ram_start,
                low,
                uefi::CONVENTIONAL_MEMORY,
                uefi::BOOT_SERVICES_DATA,
                mem::Origin::Platform,
            ),
        );
        if let Some(size) = smbios_size() {
            // The whole runtime granule around the tables (the device tree shares it).
            let g = mem::RUNTIME_GRANULE;
            let first = SMBIOS_ADDR & !(g - 1);
            let last = (SMBIOS_ADDR + size).next_multiple_of(g);
            note(
                "the SMBIOS tables",
                map.retype(
                    first,
                    (last - first) / mem::PAGE,
                    uefi::BOOT_SERVICES_DATA,
                    uefi::RUNTIME_SERVICES_DATA,
                    mem::Origin::Platform,
                ),
            );
        }
        let text = (text_end() - start) / mem::PAGE;
        note(
            "the firmware's code",
            map.retype(
                start,
                text,
                uefi::CONVENTIONAL_MEMORY,
                uefi::RUNTIME_SERVICES_CODE,
                mem::Origin::Firmware,
            ),
        );
        note(
            "the firmware's data",
            map.retype(
                text_end(),
                mem::pages_for(end - text_end()),
                uefi::CONVENTIONAL_MEMORY,
                uefi::RUNTIME_SERVICES_DATA,
                mem::Origin::Firmware,
            ),
        );
        if let Some(vars) = m.efi_vars {
            // The OS maps runtime memory in its own page size, up to 64 KiB (UEFI 2.10
            // §2.3.6.1): a store not laid out in whole granules shares a page with memory it
            // reclaims.
            let g = mem::RUNTIME_GRANULE;
            if !vars.base.is_multiple_of(g) || !vars.size.is_multiple_of(g) {
                println!(
                    "cardea: the variable store at {:#x}+{:#x} is not in 64 KiB granules",
                    vars.base, vars.size
                );
            }
            match mem::add_window(
                map,
                vars.base,
                vars.size,
                uefi::RUNTIME_SERVICES_DATA,
                uefi::MEMORY_WB | uefi::MEMORY_RUNTIME,
            ) {
                Ok(w) => vars::give_window(w),
                Err(e) => note("the variable store", Err(e)),
            }
        }
        // The registers a runtime service reaches: the clock's, and the UART's, for what the
        // firmware has to say when one goes wrong. The OS maps only what is described here, so a
        // message to an undescribed UART would fault inside the OS's call. The two may share a
        // granule.
        let granule = |base: u64| base & !(mem::RUNTIME_GRANULE - 1);
        let rtc = m.rtc.map(granule);
        let uart = m.uart.map(granule).filter(|&u| Some(u) != rtc);
        for (what, base) in [("the real-time clock", rtc), ("the UART", uart)] {
            if let Some(base) = base {
                note(
                    what,
                    map.add(
                        base,
                        mem::RUNTIME_GRANULE / mem::PAGE,
                        uefi::MEMORY_MAPPED_IO,
                        uefi::MEMORY_UC | uefi::MEMORY_RUNTIME,
                    ),
                );
            }
        }
    });
}

/// A platform range the map could not take: the boot goes on without it described, and the
/// serial line says which (the OS then treats it as it treats memory it knows nothing of).
fn note(what: &str, r: Result<(), mem::Error>) {
    if let Err(e) = r {
        println!("cardea: {what} is not in the memory map: {e:?}");
    }
}

/// The size of the SMBIOS 3.0 entry point and tables the VMM left, if it left any: the entry
/// point's bytes are the VMM's, parsed like any other input.
fn smbios_size() -> Option<u64> {
    let m = MACHINE.with(|m| *m)?;
    if SMBIOS_ADDR < m.ram_start || SMBIOS_ADDR.checked_add(24)? > m.ram_end {
        return None;
    }
    // SAFETY: the 24 bytes are inside RAM, checked just above.
    let ep = unsafe { core::slice::from_raw_parts(SMBIOS_ADDR as *const u8, 24) };
    if &ep[0..5] != b"_SM3_" {
        return None;
    }
    let len = ep[6] as u64;
    let max = u32::from_le_bytes(ep[12..16].try_into().ok()?) as u64;
    let table = u64::from_le_bytes(ep[16..24].try_into().ok()?);
    let table_end = table.checked_add(max)?;
    // The tables follow the entry point and stay below the firmware image.
    (table >= SMBIOS_ADDR + len && table_end <= image_range().0).then(|| table_end - SMBIOS_ADDR)
}

extern "C" fn boot_services_phase() -> ! {
    let m = machine();
    efi::bs::init();
    memattr::install();
    runtime::init(m.rtc, m.psci_hvc);
    efi::image::init();
    vars::init(&m);
    runtime::load_monotonic_high();
    console::init();
    if m.boot_menu {
        // Before the displays attach, so they open on the text: no logo to tear down.
        console::reveal("the VMM asked for the boot menu");
    }
    if let Some(tpm) = m.tpm {
        let (start, _) = image_range();
        let end = core::ptr::addr_of!(__image_end) as u64;
        // SAFETY: the firmware's own image, between linker symbols. It is never written: what the
        // firmware writes, `.data` included, is linked outside it (`link.ld` asserts that).
        let image =
            unsafe { core::slice::from_raw_parts(start as *const u8, (end - start) as usize) };
        tcg::init(tpm, image);
    }
    devices::connect(&m);
    // A boot that opens on the text console shows no logo, and so publishes none.
    let logo = if m.boot_menu { None } else { logo::show(&m) };
    acpi::install(&m, logo);
    if smbios_size().is_some() {
        efi::tables::install_config_table(uefi::SMBIOS3_TABLE_GUID, SMBIOS_ADDR as *mut _);
    }
    if DEBUG {
        mem::MEMORY.with(|mm| {
            for r in mm.map.regions() {
                println!(
                    "  {:#014x}-{:#014x} type {:2} attr {:#x}",
                    r.start(),
                    r.end(),
                    r.kind,
                    r.attrs
                );
            }
        });
    }
    bds::boot()
}

pub fn halt() -> ! {
    loop {
        arch::wfe();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("cardea: panic: {info}");
    halt()
}
