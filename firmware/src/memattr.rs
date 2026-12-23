// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! EFI_MEMORY_ATTRIBUTE_PROTOCOL (UEFI 2.10 §37.7): read-only, execute-never and no-access per
//! page of RAM, which shim, GRUB and the kernel's EFI stub apply to the images they load.
//!
//! The attributes are the translation tables' own (`cardea_mmu`). Memory starts with none and
//! keeps them until its owner changes them or frees it: freed pages lose theirs, so the firmware
//! never hands out memory that faults. Statuses follow edk2's `ArmPkg` CpuDxe: anything but RAM
//! is UNSUPPORTED, and a Get over pages that differ is NO_MAPPING.
//!
//! The firmware's own runtime memory is described to the OS in the EFI_MEMORY_ATTRIBUTES_TABLE
//! (UEFI 2.10 §4.6.4), from which Linux maps runtime code read-only and runtime data
//! execute-never (`drivers/firmware/efi/memattr.c`).

use core::ffi::c_void;
use core::ptr::null_mut;

use cardea_memmap::published::{self, Publisher};
use cardea_mmu::{Access, Error, PAGE, Tables};
use r_efi::efi::{self, Handle, PhysicalAddress, Status};
use r_efi::protocols::memory_attribute as ma;

use crate::abi::Out;
use crate::efi::bs::DESCRIPTOR_SIZE;
use crate::efi::{handles, tables};
use crate::sync::Global;
use crate::{arch, mem};

/// The attributes the protocol takes.
const KNOWN: u64 = efi::MEMORY_RO | efi::MEMORY_XP | efi::MEMORY_RP;
const ALL: Access = Access::READ_ONLY
    .union(Access::NO_EXECUTE)
    .union(Access::NO_ACCESS);

/// The live tables: identity-mapped, new ones from boot-services pages.
struct Live;

impl Tables for Live {
    fn table(&mut self, pa: u64) -> &mut [u64; 512] {
        // SAFETY: `cardea_mmu` names only translation tables: the firmware's own, or pages
        // `alloc` returned; they are identity-mapped, page-aligned, and nothing else holds a
        // reference to them while it works.
        unsafe { &mut *(pa as *mut [u64; 512]) }
    }

    fn alloc(&mut self) -> Option<u64> {
        let pa =
            mem::allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, 1, 0).ok()?;
        // SAFETY: the page was just allocated, whole and identity-mapped.
        unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE as usize) };
        Some(pa)
    }

    fn free(&mut self, pa: u64) {
        // Not `mem::free_pages`: that clears attributes, which would come back here. A page
        // `alloc` returned has none.
        let _ = mem::MEMORY.with(|m| {
            let f = m.map.begin_free(pa, 1, mem::Origin::Firmware)?;
            m.map.end_free(f)
        });
    }

    fn replace_live(&mut self, table: u64, index: usize, new: u64) {
        arch::replace_live(table + index as u64 * 8, new);
    }

    fn flush(&mut self, _base: u64, _len: u64) {
        arch::flush_tlb();
    }
}

fn access(attributes: u64) -> Access {
    let mut a = Access::NONE;
    if attributes & efi::MEMORY_RO != 0 {
        a = a.union(Access::READ_ONLY);
    }
    if attributes & efi::MEMORY_XP != 0 {
        a = a.union(Access::NO_EXECUTE);
    }
    if attributes & efi::MEMORY_RP != 0 {
        a = a.union(Access::NO_ACCESS);
    }
    a
}

fn attributes(a: Access) -> u64 {
    let mut bits = 0;
    if a.contains(Access::READ_ONLY) {
        bits |= efi::MEMORY_RO;
    }
    if a.contains(Access::NO_EXECUTE) {
        bits |= efi::MEMORY_XP;
    }
    if a.contains(Access::NO_ACCESS) {
        bits |= efi::MEMORY_RP;
    }
    bits
}

fn status(e: Error) -> Status {
    match e {
        Error::Unaligned => Status::INVALID_PARAMETER,
        Error::Unmapped | Error::NotNormal => Status::UNSUPPORTED,
        Error::Mixed => Status::NO_MAPPING,
        Error::OutOfMemory => Status::OUT_OF_RESOURCES,
    }
}

fn in_ram(base: u64, len: u64) -> bool {
    let m = crate::machine();
    base >= m.ram_start && base.checked_add(len).is_some_and(|end| end <= m.ram_end)
}

unsafe extern "efiapi" fn get_memory_attributes(
    _this: *mut ma::Protocol,
    base: PhysicalAddress,
    len: u64,
    out: *mut u64,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut out) = (unsafe { Out::new(out) }) else {
        return Status::INVALID_PARAMETER;
    };
    if len == 0 {
        return Status::INVALID_PARAMETER;
    }
    if !in_ram(base, len) {
        return Status::UNSUPPORTED;
    }
    match arch::mmu().get(&mut Live, base, len) {
        Ok(a) => {
            out.set(attributes(a));
            Status::SUCCESS
        }
        Err(e) => status(e),
    }
}

fn change(base: u64, len: u64, attrs: u64, setting: bool) -> Status {
    if len == 0 || attrs & !KNOWN != 0 {
        return Status::INVALID_PARAMETER;
    }
    if !in_ram(base, len) {
        return Status::UNSUPPORTED;
    }
    let (set, clear) = if setting {
        (access(attrs), Access::NONE)
    } else {
        (Access::NONE, access(attrs))
    };
    let s = match arch::mmu().change(&mut Live, base, len, set, clear) {
        Ok(()) => Status::SUCCESS,
        Err(e) => status(e),
    };
    crate::debug!(
        "cardea: memory attributes: {} {attrs:#x} on {base:#x}+{len:#x}: {:#x}",
        if setting { "set" } else { "clear" },
        s.as_usize()
    );
    s
}

unsafe extern "efiapi" fn set_memory_attributes(
    _this: *mut ma::Protocol,
    base: PhysicalAddress,
    len: u64,
    attrs: u64,
) -> Status {
    change(base, len, attrs, true)
}

unsafe extern "efiapi" fn clear_memory_attributes(
    _this: *mut ma::Protocol,
    base: PhysicalAddress,
    len: u64,
    attrs: u64,
) -> Status {
    change(base, len, attrs, false)
}

static PROTOCOL: Global<ma::Protocol> = Global::new(ma::Protocol {
    get_memory_attributes,
    set_memory_attributes,
    clear_memory_attributes,
});

pub fn install() {
    let mut h: Handle = null_mut();
    if let Err(e) = handles::install_many(
        &mut h,
        &[(ma::PROTOCOL_GUID, PROTOCOL.as_ptr() as *mut c_void)],
    ) {
        crate::debug!("cardea: the memory attribute protocol is not installed: {e:?}");
    }
}

/// Clear every attribute of the pages at `start`, which are being freed. Whether it could: that
/// may split a block, and there may be no memory for the table.
pub fn clear_all(start: u64, len: u64) -> bool {
    arch::mmu()
        .change(&mut Live, start, len, Access::NONE, ALL)
        .is_ok()
}

/// The table installed last, freed when a later one replaces it, and the runtime regions it
/// describes.
static TABLE: Global<Option<(*mut u8, u64)>> = Global::new(None);

const HEADER: usize = 16;

/// The attributes the table gives a region of the memory map, if it describes it: every runtime
/// region, code read-only (and so executable), data execute-never.
fn table_attributes(r: &cardea_memmap::Region) -> Option<u64> {
    if r.attrs & efi::MEMORY_RUNTIME == 0 {
        return None;
    }
    match r.kind {
        efi::RUNTIME_SERVICES_CODE => Some(efi::MEMORY_RUNTIME | efi::MEMORY_RO),
        efi::RUNTIME_SERVICES_DATA => Some(efi::MEMORY_RUNTIME | efi::MEMORY_XP),
        _ => None,
    }
}

/// Install a memory attributes table describing the map as it is now: at ReadyToBoot, after the
/// firmware's own runtime memory is laid out. Without memory for it the OS gets the previous
/// one, or none; it then maps runtime memory by type alone.
pub fn install_table() {
    let described = runtime_regions();
    let count = mem::MEMORY.with(|m| {
        m.map
            .regions()
            .iter()
            .filter(|r| table_attributes(r).is_some())
            .count()
    });
    let size = HEADER + count * DESCRIPTOR_SIZE;
    let Ok(p) = mem::allocate_pool(efi::BOOT_SERVICES_DATA, size) else {
        crate::debug!("cardea: no memory for the memory attributes table");
        return;
    };
    // SAFETY: `size` bytes just allocated from the pool, owned here until installed.
    let buf = unsafe { core::slice::from_raw_parts_mut(p, size) };
    buf.fill(0);
    // A pool allocation adds no runtime region, so the count still holds; `take` keeps it so.
    let n = mem::MEMORY.with(|m| {
        let mut n = 0;
        for (r, a) in m
            .map
            .regions()
            .iter()
            .filter_map(|r| table_attributes(r).map(|a| (r, a)))
            .take(count)
        {
            let d = &mut buf[HEADER + n * DESCRIPTOR_SIZE..][..DESCRIPTOR_SIZE];
            d[0..4].copy_from_slice(&r.kind.to_le_bytes());
            d[8..16].copy_from_slice(&r.start().to_le_bytes());
            d[24..32].copy_from_slice(&r.pages().to_le_bytes());
            d[32..40].copy_from_slice(&a.to_le_bytes());
            n += 1;
        }
        n
    });
    buf[0..4].copy_from_slice(&efi::MEMORY_ATTRIBUTES_TABLE_VERSION.to_le_bytes());
    buf[4..8].copy_from_slice(&(n as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&(DESCRIPTOR_SIZE as u32).to_le_bytes());
    published::replace(&mut Published, (p, described));
}

/// The memory attributes table as the OS finds it: recorded in `TABLE`, named in the
/// configuration table, freed to the pool.
struct Published;

impl Publisher for Published {
    type Table = (*mut u8, u64);

    fn record(&mut self, table: Option<Self::Table>) -> Option<Self::Table> {
        TABLE.with(|t| core::mem::replace(t, table))
    }

    fn publish(&mut self) -> bool {
        let Some((p, _)) = TABLE.with(|t| *t) else {
            return false;
        };
        tables::install_config_table(efi::MEMORY_ATTRIBUTES_TABLE_GUID, p as *mut c_void)
            == Status::SUCCESS
    }

    fn free(&mut self, (p, _): Self::Table) {
        let _ = mem::free_pool(p);
    }
}

/// The runtime regions of the map, as a fingerprint of their types and extents.
fn runtime_regions() -> u64 {
    mem::MEMORY.with(|m| {
        m.map
            .regions()
            .iter()
            .filter(|r| table_attributes(r).is_some())
            .fold(0xcbf2_9ce4_8422_2325u64, |h, r| {
                [u64::from(r.kind), r.start(), r.pages()]
                    .into_iter()
                    .fold(h, |h, v| (h ^ v).wrapping_mul(0x0000_0100_0000_01b3))
            })
    })
}

/// An image allocated or freed memory, or one was loaded or unloaded: once a table is installed,
/// it must keep describing every runtime region (as edk2 reinstalls it on runtime allocations
/// after ReadyToBoot). It runs image code: never from inside an allocation.
pub fn refresh() {
    if TABLE.with(|t| t.is_some_and(|(_, d)| d != runtime_regions())) {
        install_table();
    }
}
