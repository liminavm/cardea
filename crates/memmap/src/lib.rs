// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI memory map (UEFI 2.10 §7.2): a sorted array of non-overlapping regions, each a run
//! of pages of one memory type, and the page-granular allocate, free and retype operations the
//! boot services are built on. Nothing here touches memory: the map is a description, and the
//! firmware does the allocation on top of it.
//!
//! The values a caller passes (page counts, addresses) are untrusted; every operation refuses
//! what it cannot represent instead of computing with it. Three checkers hold that: the unit
//! tests, the proofs in `proofs`, and the fuzz target that drives a map with random operations
//! and checks `MemoryMap::invariant` after each.

#![no_std]

pub mod published;

pub const PAGE: u64 = 4096;
const PAGE_SHIFT: u32 = 12;

/// AArch64 UEFI (2.10 §2.3.6.1) puts runtime-services and ACPI memory in 64 KiB-aligned,
/// 64 KiB-sized ranges, so an OS with 16 or 64 KiB pages can map them without sharing a page
/// with memory it reclaims.
pub const RUNTIME_GRANULE: u64 = 64 * 1024;
const GRANULE_PAGES: u64 = RUNTIME_GRANULE / PAGE;

/// The highest address a region may reach: 48 bits of physical address space, the most the
/// firmware's page tables map. A page count or address beyond it is refused, as edk2 refuses
/// `NumberOfPages > MaxAddress >> EFI_PAGE_SHIFT`.
pub const MAX_ADDRESS: u64 = (1 << 48) - 1;
const MAX_PAGES: u64 = (MAX_ADDRESS + 1) >> PAGE_SHIFT;

// The UEFI memory types the map reasons about (r_efi's values, repeated so the crate has no
// dependency on the ABI crate).
pub const BOOT_SERVICES_DATA: u32 = 4;
pub const CONVENTIONAL_MEMORY: u32 = 7;
pub const RUNTIME_SERVICES_CODE: u32 = 5;
pub const RUNTIME_SERVICES_DATA: u32 = 6;
pub const ACPI_RECLAIM_MEMORY: u32 = 9;
pub const ACPI_MEMORY_NVS: u32 = 10;
pub const MEMORY_MAPPED_IO: u32 = 11;
pub const RESERVED_MEMORY_TYPE: u32 = 0;
pub const MEMORY_WB: u64 = 0x8;
pub const MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

/// Whether memory of this type is allocated in runtime granules.
pub const fn granular(kind: u32) -> bool {
    matches!(
        kind,
        RUNTIME_SERVICES_CODE | RUNTIME_SERVICES_DATA | ACPI_RECLAIM_MEMORY | ACPI_MEMORY_NVS
    )
}

/// A count of pages: never zero, and small enough that `bytes()` fits the address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pages(u64);

impl Pages {
    /// The sentinel for unused slots of the region array; never a live region's count.
    const EMPTY: Pages = Pages(0);

    pub const fn new(n: u64) -> Option<Pages> {
        if n == 0 || n > MAX_PAGES {
            None
        } else {
            Some(Pages(n))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    /// The byte size; at most `MAX_ADDRESS + 1`.
    pub const fn bytes(self) -> u64 {
        self.0 << PAGE_SHIFT
    }

    /// Rounded up to whole runtime granules.
    pub const fn to_granules(self) -> Option<Pages> {
        Pages::new(self.0.next_multiple_of(GRANULE_PAGES))
    }

    /// The pages needed for `bytes`, rounded up.
    pub const fn for_bytes(bytes: u64) -> Option<Pages> {
        Pages::new(bytes.div_ceil(PAGE))
    }
}

/// A physical address within the addressable range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysAddr(u64);

impl PhysAddr {
    pub const fn new(a: u64) -> Option<PhysAddr> {
        if a > MAX_ADDRESS {
            None
        } else {
            Some(PhysAddr(a))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE - 1) == 0
    }

    pub const fn is_granule_aligned(self) -> bool {
        self.0 & (RUNTIME_GRANULE - 1) == 0
    }
}

/// Who owns a region: what FreePages may release, and what it must refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Conventional memory: nobody's.
    Free,
    /// Allocated by the firmware for itself (its heap, stack, images it loaded, device buffers).
    Firmware,
    /// Described by the platform: MMIO, the variable store, tables the VMM wrote. Never freed.
    Platform,
    /// Allocated through AllocatePages by an image, which may free it.
    Image,
    /// Given back by its owner and not handed out yet ([`Freeing`]).
    Leaving,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    start: PhysAddr,
    pages: Pages,
    pub kind: u32,
    pub attrs: u64,
    pub origin: Origin,
}

impl Region {
    const EMPTY: Region = Region {
        start: PhysAddr(0),
        pages: Pages::EMPTY,
        kind: 0,
        attrs: 0,
        origin: Origin::Free,
    };

    pub const fn start(&self) -> u64 {
        self.start.0
    }

    pub const fn pages(&self) -> u64 {
        self.pages.0
    }

    /// One past the last byte; at most `MAX_ADDRESS + 1`, by the map's invariant.
    pub const fn end(&self) -> u64 {
        self.start.0 + self.pages.bytes()
    }

    fn mergeable(&self, next: &Region) -> bool {
        self.kind == next.kind
            && self.attrs == next.attrs
            && self.origin == next.origin
            && self.end() == next.start.0
    }
}

/// How AllocatePages chooses an address (UEFI 2.10 §7.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alloc {
    /// Any pages that satisfy the request.
    Any,
    /// Pages whose last byte is at or below this address.
    MaxAddress(u64),
    /// Exactly this address.
    Address(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OutOfResources,
    NotFound,
    InvalidParameter,
}

/// Pages on their way back to conventional memory: the whole extent, which for runtime memory is
/// more than was asked for. They keep whatever memory attributes their owner gave them until
/// whoever frees them clears those, over exactly this range, and then ends the free with
/// [`MemoryMap::end_free`]. Dropped instead, the pages are never handed out again.
#[must_use = "the pages stay allocated until `end_free`"]
#[derive(Debug, PartialEq, Eq)]
pub struct Freeing {
    start: PhysAddr,
    pages: Pages,
}

impl Freeing {
    pub const fn start(&self) -> u64 {
        self.start.0
    }

    pub const fn pages(&self) -> u64 {
        self.pages.0
    }

    pub const fn bytes(&self) -> u64 {
        self.pages.bytes()
    }
}

/// A memory map of at most `N` regions, in fixed storage: nothing here allocates, so the
/// firmware's allocator can be built on it.
pub struct MemoryMap<const N: usize> {
    regions: [Region; N],
    len: usize,
    /// Changes whenever the map does: GetMemoryMap's MapKey.
    pub key: usize,
}

impl<const N: usize> Default for MemoryMap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> MemoryMap<N> {
    pub const fn new() -> Self {
        Self {
            regions: [Region::EMPTY; N],
            len: 0,
            key: 1,
        }
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.len]
    }

    /// The property every operation preserves: sorted, disjoint, page-aligned regions within
    /// the addressable range, conventional memory owned by nobody and everything else by
    /// someone, and no two neighbours that should have been merged.
    pub fn invariant(&self) -> bool {
        let rs = self.regions();
        rs.iter().all(|r| {
            r.start.is_page_aligned()
                && r.pages.0 != 0
                && r.pages.0 <= MAX_PAGES
                && r.end() <= MAX_ADDRESS + 1
                && ((r.kind == CONVENTIONAL_MEMORY) == (r.origin == Origin::Free))
        }) && rs
            .windows(2)
            .all(|w| w[0].end() <= w[1].start.0 && !w[0].mergeable(&w[1]))
    }

    fn insert(&mut self, at: usize, r: Region) -> Result<(), Error> {
        if self.len == N {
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
        if i > 0 && self.regions[i - 1].mergeable(&self.regions[i]) {
            self.regions[i - 1].pages.0 += self.regions[i].pages.0;
            self.remove(i);
            i -= 1;
        }
        if i + 1 < self.len && self.regions[i].mergeable(&self.regions[i + 1]) {
            self.regions[i].pages.0 += self.regions[i + 1].pages.0;
            self.remove(i + 1);
        }
    }

    /// A page-aligned range inside the address space, or `InvalidParameter`.
    fn range(start: u64, pages: u64) -> Result<(PhysAddr, Pages), Error> {
        let start = PhysAddr::new(start).ok_or(Error::InvalidParameter)?;
        let pages = Pages::new(pages).ok_or(Error::InvalidParameter)?;
        if !start.is_page_aligned() || start.0 + pages.bytes() > MAX_ADDRESS + 1 {
            return Err(Error::InvalidParameter);
        }
        Ok((start, pages))
    }

    /// Add a range that is not in the map yet (RAM at boot, MMIO, firmware-owned windows).
    /// Conventional memory is nobody's; anything else is the platform's.
    pub fn add(&mut self, start: u64, pages: u64, kind: u32, attrs: u64) -> Result<(), Error> {
        if pages == 0 {
            return Ok(());
        }
        let (start, pages) = Self::range(start, pages)?;
        let origin = if kind == CONVENTIONAL_MEMORY {
            Origin::Free
        } else {
            Origin::Platform
        };
        let end = start.0 + pages.bytes();
        let at = self.regions().partition_point(|r| r.start < start);
        if (at > 0 && self.regions[at - 1].end() > start.0)
            || (at < self.len && self.regions[at].start.0 < end)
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
                origin,
            },
        )?;
        self.merge_around(at);
        self.key += 1;
        Ok(())
    }

    /// Change the type of `[start, start + pages)`, which must lie within one region whose type
    /// is `from`, to `to` owned by `origin`. Not to conventional memory: that is a free.
    pub fn retype(
        &mut self,
        start: u64,
        pages: u64,
        from: u32,
        to: u32,
        origin: Origin,
    ) -> Result<(), Error> {
        // Everything but conventional memory is someone's.
        if to == CONVENTIONAL_MEMORY || matches!(origin, Origin::Free | Origin::Leaving) {
            return Err(Error::InvalidParameter);
        }
        let (start, pages) = Self::range(start, pages)?;
        self.retype_checked(start, pages, from, to, origin)
    }

    fn retype_checked(
        &mut self,
        start: PhysAddr,
        pages: Pages,
        from: u32,
        to: u32,
        origin: Origin,
    ) -> Result<(), Error> {
        let end = start.0 + pages.bytes();
        let i = self
            .regions()
            .iter()
            .position(|r| r.start <= start && end <= r.end())
            .ok_or(Error::NotFound)?;
        let r = self.regions[i];
        if r.kind != from {
            return Err(Error::NotFound);
        }
        if r.kind == to && r.origin == origin {
            return Ok(());
        }
        // The OS maps runtime memory for runtime services; it is told which by this attribute.
        let attrs = if matches!(to, RUNTIME_SERVICES_CODE | RUNTIME_SERVICES_DATA) {
            r.attrs | MEMORY_RUNTIME
        } else {
            r.attrs & !MEMORY_RUNTIME
        };
        // Split into up to three pieces: [r.start, start) [start, end) [end, r.end).
        let head = (start.0 - r.start.0) >> PAGE_SHIFT;
        let tail = (r.end() - end) >> PAGE_SHIFT;
        let needed = (head > 0) as usize + (tail > 0) as usize;
        if self.len + needed > N {
            return Err(Error::OutOfResources);
        }
        let middle = Region {
            start,
            pages,
            kind: to,
            attrs,
            origin,
        };
        let mut at = i;
        if head > 0 {
            self.regions[i].pages = Pages(head);
            at += 1;
            self.insert(at, middle)?;
        } else {
            self.regions[i] = middle;
        }
        if tail > 0 {
            self.insert(
                at + 1,
                Region {
                    start: PhysAddr(end),
                    pages: Pages(tail),
                    kind: r.kind,
                    attrs: r.attrs,
                    origin: r.origin,
                },
            )?;
        }
        self.merge_around(at);
        self.key += 1;
        Ok(())
    }

    /// The page count of an allocation request: `InvalidParameter` for zero, and for a count
    /// beyond the address space `NotFound` when an address was asked for, `OutOfResources`
    /// otherwise (what edk2 answers, `CoreInternalAllocatePages`).
    fn request(how: Alloc, pages: u64) -> Result<Pages, Error> {
        if pages == 0 {
            return Err(Error::InvalidParameter);
        }
        Pages::new(pages).ok_or(match how {
            Alloc::Address(_) => Error::NotFound,
            _ => Error::OutOfResources,
        })
    }

    /// The highest conventional range of `pages` whose last byte is below `limit`, starting on
    /// an `align` boundary.
    fn find_top_down(&self, pages: Pages, align: u64, limit: u64) -> Option<PhysAddr> {
        let size = pages.bytes();
        self.regions()
            .iter()
            .rev()
            .filter(|r| r.kind == CONVENTIONAL_MEMORY)
            .find_map(|r| {
                let top = r.end().min(limit) & !(PAGE - 1);
                let s = top.checked_sub(size)? & !(align - 1);
                (s >= r.start.0).then_some(PhysAddr(s))
            })
    }

    /// Allocate pages of conventional memory, top-down as edk2 does.
    pub fn allocate(
        &mut self,
        how: Alloc,
        kind: u32,
        pages: u64,
        origin: Origin,
    ) -> Result<u64, Error> {
        if kind == CONVENTIONAL_MEMORY || matches!(origin, Origin::Free | Origin::Leaving) {
            return Err(Error::InvalidParameter);
        }
        let pages = Self::request(how, pages)?;
        let (pages, align) = if granular(kind) {
            (
                pages.to_granules().ok_or(Error::OutOfResources)?,
                RUNTIME_GRANULE,
            )
        } else {
            (pages, PAGE)
        };
        let start = match how {
            Alloc::Address(addr) => {
                // A misaligned or unrepresentable address is "not found", as edk2 answers.
                let start = PhysAddr::new(addr).ok_or(Error::NotFound)?;
                if start.0 & (align - 1) != 0 || start.0 + pages.bytes() > MAX_ADDRESS + 1 {
                    return Err(Error::NotFound);
                }
                start
            }
            Alloc::Any => self
                .find_top_down(pages, align, MAX_ADDRESS + 1)
                .ok_or(Error::OutOfResources)?,
            Alloc::MaxAddress(max) => self
                .find_top_down(pages, align, max.saturating_add(1))
                .ok_or(Error::OutOfResources)?,
        };
        self.retype_checked(start, pages, CONVENTIONAL_MEMORY, kind, origin)?;
        Ok(start.0)
    }

    /// Allocate pages of conventional memory starting on an `align` boundary (a power of two of
    /// at least a page), top-down.
    pub fn allocate_aligned(
        &mut self,
        kind: u32,
        pages: u64,
        align: u64,
        origin: Origin,
    ) -> Result<u64, Error> {
        if kind == CONVENTIONAL_MEMORY
            || matches!(origin, Origin::Free | Origin::Leaving)
            || !align.is_power_of_two()
            || align < PAGE
        {
            return Err(Error::InvalidParameter);
        }
        let pages = Self::request(Alloc::Any, pages)?;
        let (pages, align) = if granular(kind) {
            (
                pages.to_granules().ok_or(Error::OutOfResources)?,
                align.max(RUNTIME_GRANULE),
            )
        } else {
            (pages, align)
        };
        let start = self
            .find_top_down(pages, align, MAX_ADDRESS + 1)
            .ok_or(Error::OutOfResources)?;
        self.retype_checked(start, pages, CONVENTIONAL_MEMORY, kind, origin)?;
        Ok(start.0)
    }

    /// The lowest conventional range that fits, for the firmware's things that must sit low in
    /// RAM.
    pub fn allocate_lowest(&mut self, kind: u32, pages: u64) -> Result<u64, Error> {
        if kind == CONVENTIONAL_MEMORY {
            return Err(Error::InvalidParameter);
        }
        let pages = Self::request(Alloc::Any, pages)?;
        let pages = if granular(kind) {
            pages.to_granules().ok_or(Error::OutOfResources)?
        } else {
            pages
        };
        let start = self
            .regions()
            .iter()
            .find(|r| r.kind == CONVENTIONAL_MEMORY && r.pages >= pages)
            .map(|r| r.start)
            .ok_or(Error::OutOfResources)?;
        self.retype_checked(start, pages, CONVENTIONAL_MEMORY, kind, Origin::Firmware)?;
        Ok(start.0)
    }

    /// Free `[start, start + pages)`, which must have been allocated by `who`: an image's
    /// FreePages reaches only what images allocated, never the firmware's or the platform's
    /// memory (UEFI 2.10 §7.2.2: `EFI_NOT_FOUND` for pages not allocated with AllocatePages).
    /// The pages are nobody's to use, and handed to nobody, until [`MemoryMap::end_free`]: the
    /// only way back to conventional memory.
    pub fn begin_free(&mut self, start: u64, pages: u64, who: Origin) -> Result<Freeing, Error> {
        if !matches!(who, Origin::Firmware | Origin::Image) {
            return Err(Error::NotFound);
        }
        let (start, pages) = Self::range(start, pages)?;
        let end = start.0 + pages.bytes();
        let r = *self
            .regions()
            .iter()
            .find(|r| r.start <= start && end <= r.end())
            .ok_or(Error::NotFound)?;
        if r.origin != who {
            return Err(Error::NotFound);
        }
        // Runtime memory went out in whole granules, and comes back the same way.
        let pages = if granular(r.kind) {
            if !start.is_granule_aligned() {
                return Err(Error::InvalidParameter);
            }
            pages.to_granules().ok_or(Error::InvalidParameter)?
        } else {
            pages
        };
        if start.0 + pages.bytes() > r.end() {
            return Err(Error::NotFound);
        }
        let attrs_ok = r.attrs & MEMORY_WB != 0;
        if !attrs_ok {
            return Err(Error::NotFound);
        }
        self.retype_checked(start, pages, r.kind, BOOT_SERVICES_DATA, Origin::Leaving)?;
        Ok(Freeing { start, pages })
    }

    /// The pages of `f` carry no memory attributes any more: conventional memory again.
    pub fn end_free(&mut self, f: Freeing) -> Result<(), Error> {
        self.retype_checked(
            f.start,
            f.pages,
            BOOT_SERVICES_DATA,
            CONVENTIONAL_MEMORY,
            Origin::Free,
        )
    }

    pub fn kind_of(&self, addr: u64) -> Option<u32> {
        self.regions()
            .iter()
            .find(|r| r.start.0 <= addr && addr < r.end())
            .map(|r| r.kind)
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
