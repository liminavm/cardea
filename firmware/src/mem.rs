// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI memory map, the page allocator and pool allocator built on it, and the Rust global
//! allocator (boot-services pool memory).
//!
//! The map lives in fixed storage and nothing here allocates, so the global allocator can be
//! built on it.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

use r_efi::efi;

use crate::sync::Global;

pub const PAGE: u64 = 4096;

/// AArch64 UEFI (2.10 §2.3.6.1) puts runtime-services and ACPI memory in 64 KiB-aligned,
/// 64 KiB-sized ranges, so an OS with 16 or 64 KiB pages can map them without sharing a page
/// with memory it reclaims.
pub const RUNTIME_GRANULE: u64 = 64 * 1024;
const GRANULE_PAGES: u64 = RUNTIME_GRANULE / PAGE;

/// Whether memory of this type is allocated in runtime granules.
pub fn granular(kind: u32) -> bool {
    matches!(
        kind,
        efi::RUNTIME_SERVICES_CODE
            | efi::RUNTIME_SERVICES_DATA
            | efi::ACPI_RECLAIM_MEMORY
            | efi::ACPI_MEMORY_NVS
    )
}
const MAX_DESCRIPTORS: usize = 1024;

/// Attributes of RAM: every cacheability the OS may choose.
pub const RAM_ATTRS: u64 = efi::MEMORY_UC | efi::MEMORY_WC | efi::MEMORY_WT | efi::MEMORY_WB;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub pages: u64,
    pub kind: u32,
    pub attrs: u64,
}

impl Region {
    const EMPTY: Region = Region {
        start: 0,
        pages: 0,
        kind: 0,
        attrs: 0,
    };

    fn end(&self) -> u64 {
        self.start + self.pages * PAGE
    }
}

pub struct MemoryMap {
    regions: [Region; MAX_DESCRIPTORS],
    len: usize,
    /// Changes whenever the map does: GetMemoryMap's MapKey.
    pub key: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    OutOfResources,
    NotFound,
    InvalidParameter,
}

impl MemoryMap {
    const fn new() -> Self {
        Self {
            regions: [Region::EMPTY; MAX_DESCRIPTORS],
            len: 0,
            key: 1,
        }
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.len]
    }

    fn insert(&mut self, at: usize, r: Region) -> Result<(), Error> {
        if self.len == MAX_DESCRIPTORS {
            return Err(Error::OutOfResources);
        }
        self.regions.copy_within(at..self.len, at + 1);
        self.regions[at] = r;
        self.len += 1;
        Ok(())
    }

    fn remove(&mut self, at: usize) {
        self.regions.copy_within(at + 1..self.len, at);
        self.len -= 1;
    }

    fn merge_around(&mut self, i: usize) {
        let mut i = i;
        if i > 0 {
            let (a, b) = (self.regions[i - 1], self.regions[i]);
            if a.kind == b.kind && a.attrs == b.attrs && a.end() == b.start {
                self.regions[i - 1].pages += b.pages;
                self.remove(i);
                i -= 1;
            }
        }
        if i + 1 < self.len {
            let (a, b) = (self.regions[i], self.regions[i + 1]);
            if a.kind == b.kind && a.attrs == b.attrs && a.end() == b.start {
                self.regions[i].pages += b.pages;
                self.remove(i + 1);
            }
        }
    }

    /// Add a range that is not in the map yet (RAM at boot, MMIO, firmware-owned windows).
    pub fn add(&mut self, start: u64, pages: u64, kind: u32, attrs: u64) -> Result<(), Error> {
        if pages == 0 {
            return Ok(());
        }
        let end = start + pages * PAGE;
        let at = self.regions().partition_point(|r| r.start < start);
        if (at > 0 && self.regions[at - 1].end() > start)
            || (at < self.len && self.regions[at].start < end)
        {
            return Err(Error::InvalidParameter);
        }
        self.insert(
            at,
            Region {
                start,
                pages,
                kind,
                attrs,
            },
        )?;
        self.merge_around(at);
        self.key += 1;
        Ok(())
    }

    /// Change the type of `[start, start + pages)`, which must lie within one region whose type is
    /// `from`.
    pub fn retype(&mut self, start: u64, pages: u64, from: u32, to: u32) -> Result<(), Error> {
        let end = start + pages * PAGE;
        let i = self
            .regions()
            .iter()
            .position(|r| r.start <= start && end <= r.end())
            .ok_or(Error::NotFound)?;
        let r = self.regions[i];
        if r.kind != from {
            return Err(Error::NotFound);
        }
        if r.kind == to {
            return Ok(());
        }
        // The OS maps runtime memory for runtime services; it is told which by this attribute.
        let attrs = if matches!(to, efi::RUNTIME_SERVICES_CODE | efi::RUNTIME_SERVICES_DATA) {
            r.attrs | efi::MEMORY_RUNTIME
        } else {
            r.attrs & !efi::MEMORY_RUNTIME
        };
        // Split into up to three pieces: [r.start, start) [start, end) [end, r.end).
        let head = (start - r.start) / PAGE;
        let tail = (r.end() - end) / PAGE;
        let needed = (head > 0) as usize + (tail > 0) as usize;
        if self.len + needed > MAX_DESCRIPTORS {
            return Err(Error::OutOfResources);
        }
        let mut at = i;
        if head > 0 {
            self.regions[i].pages = head;
            at += 1;
            self.insert(
                at,
                Region {
                    start,
                    pages,
                    kind: to,
                    attrs,
                },
            )?;
        } else {
            self.regions[i] = Region {
                start,
                pages,
                kind: to,
                attrs,
            };
        }
        if tail > 0 {
            self.insert(
                at + 1,
                Region {
                    start: end,
                    pages: tail,
                    kind: r.kind,
                    attrs: r.attrs,
                },
            )?;
        }
        self.merge_around(at);
        self.key += 1;
        Ok(())
    }

    /// Allocate pages of conventional memory, top-down as edk2 does.
    pub fn allocate(
        &mut self,
        how: efi::AllocateType,
        kind: u32,
        pages: u64,
        addr: u64,
    ) -> Result<u64, Error> {
        if pages == 0 {
            return Err(Error::InvalidParameter);
        }
        if granular(kind) {
            let pages = pages.next_multiple_of(GRANULE_PAGES);
            return match how {
                efi::ALLOCATE_ADDRESS if !addr.is_multiple_of(RUNTIME_GRANULE) => {
                    Err(Error::InvalidParameter)
                }
                efi::ALLOCATE_ADDRESS => {
                    self.retype(addr, pages, efi::CONVENTIONAL_MEMORY, kind)?;
                    Ok(addr)
                }
                efi::ALLOCATE_ANY_PAGES => self.allocate_aligned(kind, pages, RUNTIME_GRANULE),
                efi::ALLOCATE_MAX_ADDRESS => {
                    let size = pages * PAGE;
                    let start = self
                        .regions()
                        .iter()
                        .rev()
                        .filter(|r| r.kind == efi::CONVENTIONAL_MEMORY)
                        .find_map(|r| {
                            let top = r.end().min(addr.saturating_add(1));
                            let s = top.checked_sub(size)? & !(RUNTIME_GRANULE - 1);
                            (s >= r.start).then_some(s)
                        })
                        .ok_or(Error::OutOfResources)?;
                    self.retype(start, pages, efi::CONVENTIONAL_MEMORY, kind)?;
                    Ok(start)
                }
                _ => Err(Error::InvalidParameter),
            };
        }
        let size = pages * PAGE;
        let start = match how {
            efi::ALLOCATE_ADDRESS => {
                if !addr.is_multiple_of(PAGE) {
                    return Err(Error::NotFound);
                }
                addr
            }
            efi::ALLOCATE_ANY_PAGES | efi::ALLOCATE_MAX_ADDRESS => {
                let limit = if how == efi::ALLOCATE_ANY_PAGES {
                    u64::MAX
                } else {
                    addr.saturating_add(1)
                };
                self.regions()
                    .iter()
                    .rev()
                    .filter(|r| r.kind == efi::CONVENTIONAL_MEMORY)
                    .find_map(|r| {
                        let top = r.end().min(limit) & !(PAGE - 1);
                        (top >= r.start + size).then(|| top - size)
                    })
                    .ok_or(Error::OutOfResources)?
            }
            _ => return Err(Error::InvalidParameter),
        };
        self.retype(start, pages, efi::CONVENTIONAL_MEMORY, kind)
            .map_err(|e| match e {
                Error::NotFound => Error::NotFound,
                e => e,
            })?;
        Ok(start)
    }

    /// Allocate pages of conventional memory starting on an `align` boundary (a power of two of
    /// at least a page), top-down.
    pub fn allocate_aligned(&mut self, kind: u32, pages: u64, align: u64) -> Result<u64, Error> {
        if pages == 0 || !align.is_power_of_two() || align < PAGE {
            return Err(Error::InvalidParameter);
        }
        let (pages, align) = if granular(kind) {
            (
                pages.next_multiple_of(GRANULE_PAGES),
                align.max(RUNTIME_GRANULE),
            )
        } else {
            (pages, align)
        };
        let size = pages * PAGE;
        let start = self
            .regions()
            .iter()
            .rev()
            .filter(|r| r.kind == efi::CONVENTIONAL_MEMORY)
            .find_map(|r| {
                let s = r.end().checked_sub(size)? & !(align - 1);
                (s >= r.start).then_some(s)
            })
            .ok_or(Error::OutOfResources)?;
        self.retype(start, pages, efi::CONVENTIONAL_MEMORY, kind)?;
        Ok(start)
    }

    /// The lowest conventional range that fits, for things that must sit low in RAM.
    pub fn allocate_lowest(&mut self, kind: u32, pages: u64) -> Result<u64, Error> {
        let start = self
            .regions()
            .iter()
            .find(|r| r.kind == efi::CONVENTIONAL_MEMORY && r.pages >= pages)
            .map(|r| r.start)
            .ok_or(Error::OutOfResources)?;
        self.retype(start, pages, efi::CONVENTIONAL_MEMORY, kind)?;
        Ok(start)
    }

    pub fn free(&mut self, start: u64, pages: u64) -> Result<(), Error> {
        if !start.is_multiple_of(PAGE) || pages == 0 {
            return Err(Error::InvalidParameter);
        }
        let end = start + pages * PAGE;
        let r = *self
            .regions()
            .iter()
            .find(|r| r.start <= start && end <= r.end())
            .ok_or(Error::NotFound)?;
        if matches!(
            r.kind,
            efi::CONVENTIONAL_MEMORY | efi::MEMORY_MAPPED_IO | efi::RESERVED_MEMORY_TYPE
        ) || r.attrs & efi::MEMORY_WB == 0
        {
            return Err(Error::NotFound);
        }
        // Runtime memory went out in whole granules, and comes back the same way.
        let pages = if granular(r.kind) {
            if !start.is_multiple_of(RUNTIME_GRANULE) {
                return Err(Error::InvalidParameter);
            }
            pages.next_multiple_of(GRANULE_PAGES)
        } else {
            pages
        };
        if start + pages * PAGE > r.end() {
            return Err(Error::NotFound);
        }
        self.retype(start, pages, r.kind, efi::CONVENTIONAL_MEMORY)
    }

    pub fn kind_of(&self, addr: u64) -> Option<u32> {
        self.regions()
            .iter()
            .find(|r| r.start <= addr && addr < r.end())
            .map(|r| r.kind)
    }
}

/// Small pool allocations are carved from pages of their memory type, in power-of-two classes
/// from 32 bytes to 2 KiB; larger ones take whole pages. Each block carries a 16-byte header so
/// FreePool can find its class and type.
const CLASSES: usize = 7;
const MIN_CLASS: usize = 5;
const POOL_MAGIC: u32 = 0x6c6f_6f70;
const HEADER: usize = 16;

#[repr(C)]
struct PoolHeader {
    magic: u32,
    kind: u32,
    /// The class index, or `usize::MAX` for a page allocation (then `pages` is valid).
    class: u32,
    pages: u32,
}

#[derive(Clone, Copy)]
struct Pool {
    kind: u32,
    free: [usize; CLASSES],
}

/// One pool per memory type in use; UEFI images use a handful.
const MAX_POOLS: usize = 16;

pub struct Memory {
    pub map: MemoryMap,
    pools: [Pool; MAX_POOLS],
    npools: usize,
}

impl Memory {
    const fn new() -> Self {
        Self {
            map: MemoryMap::new(),
            pools: [Pool {
                kind: 0,
                free: [0; CLASSES],
            }; MAX_POOLS],
            npools: 0,
        }
    }

    fn pool(&mut self, kind: u32) -> Option<&mut Pool> {
        let i = match self.pools[..self.npools]
            .iter()
            .position(|p| p.kind == kind)
        {
            Some(i) => i,
            None => {
                if self.npools == MAX_POOLS {
                    return None;
                }
                self.pools[self.npools] = Pool {
                    kind,
                    free: [0; CLASSES],
                };
                self.npools += 1;
                self.npools - 1
            }
        };
        Some(&mut self.pools[i])
    }

    pub fn allocate_pool(&mut self, kind: u32, size: usize) -> Result<*mut u8, Error> {
        let total = size.checked_add(HEADER).ok_or(Error::OutOfResources)?;
        if total > 1 << (MIN_CLASS + CLASSES - 1) {
            let pages = total.div_ceil(PAGE as usize) as u64;
            let base = self.map.allocate(efi::ALLOCATE_ANY_PAGES, kind, pages, 0)?;
            let h = base as *mut PoolHeader;
            unsafe {
                h.write(PoolHeader {
                    magic: POOL_MAGIC,
                    kind,
                    class: u32::MAX,
                    pages: pages as u32,
                });
            }
            return Ok((base as usize + HEADER) as *mut u8);
        }
        let class =
            (total.next_power_of_two().trailing_zeros() as usize).max(MIN_CLASS) - MIN_CLASS;
        let block = 1usize << (class + MIN_CLASS);
        let pool = self.pool(kind).ok_or(Error::OutOfResources)?;
        if pool.free[class] == 0 {
            // Refill: split one page (one granule for runtime types) into blocks of the class.
            let refill = if granular(kind) { GRANULE_PAGES } else { 1 };
            let page =
                self.map
                    .allocate(efi::ALLOCATE_ANY_PAGES, kind, refill, 0)? as usize;
            let pool = self.pool(kind).ok_or(Error::OutOfResources)?;
            let mut a = page + (refill * PAGE) as usize - block;
            loop {
                unsafe { (a as *mut usize).write(pool.free[class]) };
                pool.free[class] = a;
                if a == page {
                    break;
                }
                a -= block;
            }
        }
        let pool = self.pool(kind).ok_or(Error::OutOfResources)?;
        let b = pool.free[class];
        pool.free[class] = unsafe { (b as *const usize).read() };
        unsafe {
            (b as *mut PoolHeader).write(PoolHeader {
                magic: POOL_MAGIC,
                kind,
                class: class as u32,
                pages: 0,
            });
        }
        Ok((b + HEADER) as *mut u8)
    }

    pub fn free_pool(&mut self, p: *mut u8) -> Result<(), Error> {
        if p.is_null() || (p as usize) < HEADER {
            return Err(Error::InvalidParameter);
        }
        let b = p as usize - HEADER;
        let h = unsafe { (b as *const PoolHeader).read() };
        if h.magic != POOL_MAGIC {
            return Err(Error::InvalidParameter);
        }
        unsafe { (b as *mut PoolHeader).write_volatile(PoolHeader { magic: 0, ..h }) };
        if h.class == u32::MAX {
            return self.map.free(b as u64, h.pages as u64);
        }
        let pool = self.pool(h.kind).ok_or(Error::InvalidParameter)?;
        let class = h.class as usize;
        if class >= CLASSES {
            return Err(Error::InvalidParameter);
        }
        unsafe { (b as *mut usize).write(pool.free[class]) };
        pool.free[class] = b;
        Ok(())
    }
}

pub static MEMORY: Global<Memory> = Global::new(Memory::new());

pub fn allocate_pages(
    how: efi::AllocateType,
    kind: u32,
    pages: u64,
    addr: u64,
) -> Result<u64, Error> {
    MEMORY.with(|m| m.map.allocate(how, kind, pages, addr))
}

pub fn allocate_aligned(kind: u32, pages: u64, align: u64) -> Result<u64, Error> {
    MEMORY.with(|m| m.map.allocate_aligned(kind, pages, align))
}

pub fn free_pages(start: u64, pages: u64) -> Result<(), Error> {
    MEMORY.with(|m| m.map.free(start, pages))
}

pub fn allocate_pool(kind: u32, size: usize) -> Result<*mut u8, Error> {
    MEMORY.with(|m| m.allocate_pool(kind, size))
}

pub fn free_pool(p: *mut u8) -> Result<(), Error> {
    MEMORY.with(|m| m.free_pool(p))
}

/// The firmware's own heap: boot-services pool memory. Runtime-services code must not use it.
struct Allocator;

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= HEADER {
            allocate_pool(efi::BOOT_SERVICES_DATA, layout.size()).unwrap_or(null_mut())
        } else if layout.align() as u64 <= PAGE {
            let pages = (layout.size() as u64).div_ceil(PAGE);
            allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, pages, 0)
                .map(|a| a as *mut u8)
                .unwrap_or(null_mut())
        } else {
            null_mut()
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = if layout.align() <= HEADER {
            free_pool(ptr)
        } else {
            free_pages(ptr as u64, (layout.size() as u64).div_ceil(PAGE))
        };
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

pub fn pages_for(bytes: u64) -> u64 {
    bytes.div_ceil(PAGE)
}
