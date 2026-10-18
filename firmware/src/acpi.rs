// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Handing the OS its machine description: the VMM's ACPI tables when it provides them (and then
//! never the device tree, which arm64 Linux would otherwise prefer), else the device tree.
//!
//! The ACPI tables stay where the VMM wrote them; the window is described to the OS as ACPI
//! reclaim memory. Adding the BGRT means a new, longer XSDT, which goes in firmware memory with
//! the RSDP pointed at it.

use r_efi::efi;

use crate::efi::tables;
use crate::machine::Machine;
use crate::{mem, println};

const RSDP_SIZE: usize = 36;

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b))
}

fn fix_checksum(table: &mut [u8], at: usize) {
    table[at] = 0;
    table[at] = 0u8.wrapping_sub(checksum(table));
}

/// A validated RSDP (ACPI 6.5 §5.2.5) inside the VMM's window, and the XSDT it names.
fn rsdp(base: u64, size: u64) -> Option<(u64, u64)> {
    if size < RSDP_SIZE as u64 {
        return None;
    }
    let r = unsafe { core::slice::from_raw_parts(base as *const u8, RSDP_SIZE) };
    if &r[0..8] != b"RSD PTR " || r[15] < 2 || checksum(r) != 0 {
        return None;
    }
    let xsdt = u64::from_le_bytes(r[24..32].try_into().ok()?);
    let hdr = unsafe { core::slice::from_raw_parts(xsdt as *const u8, 36) };
    if &hdr[0..4] != b"XSDT" {
        return None;
    }
    let len = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as u64;
    Some((xsdt, len))
}

/// Add a table to the XSDT: copy the XSDT with one more entry into ACPI reclaim memory and
/// point the RSDP at the copy.
fn append_table(rsdp_addr: u64, table: u64) -> bool {
    let r = unsafe { core::slice::from_raw_parts_mut(rsdp_addr as *mut u8, RSDP_SIZE) };
    let old = u64::from_le_bytes(r[24..32].try_into().unwrap_or_default());
    let old_len = unsafe { core::ptr::read_unaligned((old + 4) as *const u32) } as usize;
    let new_len = old_len + 8;
    let Ok(new) = mem::allocate_pool(efi::ACPI_RECLAIM_MEMORY, new_len) else {
        return false;
    };
    let x = unsafe { core::slice::from_raw_parts_mut(new, new_len) };
    x[..old_len].copy_from_slice(unsafe { core::slice::from_raw_parts(old as *const u8, old_len) });
    x[4..8].copy_from_slice(&(new_len as u32).to_le_bytes());
    x[old_len..].copy_from_slice(&table.to_le_bytes());
    fix_checksum(x, 9);
    r[24..32].copy_from_slice(&(new as u64).to_le_bytes());
    // The ACPI 1.0 checksum covers the first 20 bytes, the extended one all 36.
    r[8] = 0;
    r[8] = 0u8.wrapping_sub(checksum(&r[..20]));
    fix_checksum(r, 32);
    true
}

/// The Boot Graphics Resource Table (ACPI 6.5 §5.2.23) for an image already on screen.
fn bgrt(image: u64, x: u32, y: u32) -> Option<u64> {
    let p = mem::allocate_pool(efi::ACPI_RECLAIM_MEMORY, 56).ok()?;
    let t = unsafe { core::slice::from_raw_parts_mut(p, 56) };
    t.fill(0);
    t[0..4].copy_from_slice(b"BGRT");
    t[4..8].copy_from_slice(&56u32.to_le_bytes());
    t[8] = 1;
    t[10..16].copy_from_slice(b"CARDEA");
    t[16..24].copy_from_slice(b"CARDEA  ");
    t[24..28].copy_from_slice(&1u32.to_le_bytes());
    t[28..32].copy_from_slice(b"CRDA");
    t[32..36].copy_from_slice(&1u32.to_le_bytes());
    // Version 1; status: displayed, no rotation; image type 0 (BMP).
    t[36..38].copy_from_slice(&1u16.to_le_bytes());
    t[38] = 1;
    t[39] = 0;
    t[40..48].copy_from_slice(&image.to_le_bytes());
    t[48..52].copy_from_slice(&x.to_le_bytes());
    t[52..56].copy_from_slice(&y.to_le_bytes());
    fix_checksum(t, 9);
    Some(p as u64)
}

/// Install the machine description for the OS. `logo` is the boot logo as shown: the address
/// of its BMP in memory and where it was drawn.
pub fn install(m: &Machine, logo: Option<(u64, u32, u32)>) {
    if let Some(w) = m.acpi_tables
        && let Some(_) = rsdp(w.base, w.size)
    {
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
            println!("cardea: the ACPI window overlaps memory; not handing the tables over");
            tables::install_config_table(efi::DTB_TABLE_GUID, m.fdt.base as *mut _);
            return;
        }
        if let Some((image, x, y)) = logo
            && let Some(t) = bgrt(image, x, y)
            && !append_table(w.base, t)
        {
            println!("cardea: no room for the BGRT");
        }
        tables::install_config_table(efi::ACPI_20_TABLE_GUID, w.base as *mut _);
        crate::debug!("cardea: ACPI tables at {:#x}", w.base);
        return;
    }
    tables::install_config_table(efi::DTB_TABLE_GUID, m.fdt.base as *mut _);
}
