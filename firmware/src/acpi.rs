// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Handing the OS its machine description: the VMM's ACPI tables when it provides them (and then
//! never the device tree, which arm64 Linux would otherwise prefer), else the device tree.
//!
//! The ACPI tables stay where the VMM wrote them; the window is described to the OS as ACPI
//! reclaim memory. Adding the BGRT means a new, longer XSDT, which goes in firmware memory with
//! the RSDP pointed at it. `cardea-acpi` validates the window once and does the table work;
//! this module only names the window's bytes and allocates.

use r_efi::efi;

use crate::efi::tables;
use crate::machine::Machine;
use crate::{mem, println};

/// Add the BGRT to the validated tables in `window`: copy the XSDT with one more entry into
/// ACPI reclaim memory and point the RSDP at the copy.
fn add_bgrt(window: &mut [u8], tables: cardea_acpi::Tables, logo: (u64, u32, u32)) -> bool {
    let (image, x, y) = logo;
    let Ok(bgrt) = mem::allocate_pool(efi::ACPI_RECLAIM_MEMORY, cardea_acpi::BGRT_SIZE) else {
        return false;
    };
    // SAFETY: a fresh pool allocation of `BGRT_SIZE` bytes, ours.
    let bgrt_bytes = unsafe { core::slice::from_raw_parts_mut(bgrt, cardea_acpi::BGRT_SIZE) };
    bgrt_bytes.copy_from_slice(&cardea_acpi::bgrt(image, x, y));
    let new_len = tables.xsdt_len + 8;
    let Ok(new) = mem::allocate_pool(efi::ACPI_RECLAIM_MEMORY, new_len) else {
        return false;
    };
    // SAFETY: a fresh pool allocation of `new_len` bytes, ours.
    let out = unsafe { core::slice::from_raw_parts_mut(new, new_len) };
    let xsdt = &window[tables.xsdt..tables.xsdt + tables.xsdt_len];
    if cardea_acpi::xsdt_with(xsdt, bgrt as u64, out).is_none() {
        return false;
    }
    cardea_acpi::point_rsdp_at(window, new as u64).is_some()
}

/// Install the machine description for the OS. `logo` is the boot logo as shown: the address
/// of its BMP in memory and where it was drawn.
pub fn install(m: &Machine, logo: Option<(u64, u32, u32)>) {
    if let Some(w) = m.acpi_tables
        && let Ok(size) = usize::try_from(w.size)
        && w.base.checked_add(w.size).is_some()
    {
        // SAFETY: the VMM's window, `size` bytes at `base`, as its device tree described it;
        // the only place the firmware names these bytes.
        let window = unsafe { core::slice::from_raw_parts_mut(w.base as *mut u8, size) };
        match cardea_acpi::parse(window, w.base) {
            Ok(tables) => {
                // Outside RAM, so it joins the map; were it ever inside, the OS would reuse it.
                let added = mem::MEMORY.with(|mm| {
                    mm.map.add(
                        w.base,
                        mem::pages_for(w.size),
                        efi::ACPI_RECLAIM_MEMORY,
                        efi::MEMORY_WB,
                    )
                });
                if added.is_err() {
                    println!(
                        "cardea: the ACPI window overlaps memory; not handing the tables over"
                    );
                    tables::install_config_table(efi::DTB_TABLE_GUID, m.fdt.base as *mut _);
                    return;
                }
                if let Some(logo) = logo
                    && !add_bgrt(window, tables, logo)
                {
                    println!("cardea: no room for the BGRT");
                }
                tables::install_config_table(efi::ACPI_20_TABLE_GUID, w.base as *mut _);
                crate::debug!("cardea: ACPI tables at {:#x}", w.base);
                return;
            }
            Err(e) => println!("cardea: the VMM's ACPI tables are unusable ({e:?})"),
        }
    }
    tables::install_config_table(efi::DTB_TABLE_GUID, m.fdt.base as *mut _);
}
