// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The firmware's memory: the UEFI memory map (`cardea-memmap`, where the arithmetic is
//! tested and proved), the pool allocator carved from its pages, and the Rust global allocator
//! (boot-services pool memory).
//!
//! The map lives in fixed storage and nothing here allocates, so the global allocator can be
//! built on it. Every allocation records who owns it: the firmware's own (`Origin::Firmware`,
//! freed only through `free_pages`) or an image's (`Origin::Image`, the only kind an image's
//! FreePages reaches).

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

pub use cardea_memmap::{Alloc, Error, Freeing, Origin, PAGE, RUNTIME_GRANULE, granular};
use r_efi::efi;

use crate::println;
use crate::sync::Global;

const MAX_DESCRIPTORS: usize = 1024;
pub type MemoryMap = cardea_memmap::MemoryMap<MAX_DESCRIPTORS>;

/// Attributes of RAM: every cacheability the OS may choose.
pub const RAM_ATTRS: u64 = efi::MEMORY_UC | efi::MEMORY_WC | efi::MEMORY_WT | efi::MEMORY_WB;

/// Small pool allocations are carved from pages of their memory type, in power-of-two classes
/// from 32 bytes to 2 KiB; larger ones take whole pages. Each block carries a 16-byte header so
/// FreePool can find its class and type.
const CLASSES: usize = 7;
const MIN_CLASS: usize = 5;
const POOL_MAGIC: u32 = 0x6c6f_6f70;
const HEADER: usize = 16;

/// The largest pool request honoured: a bound on what an image's size becomes before it is
/// turned into pages (anything bigger than RAM fails anyway, this just keeps the arithmetic
/// trivially in range).
const MAX_POOL_BYTES: usize = 1 << 40;

#[repr(C)]
struct PoolHeader {
    magic: u32,
    kind: u32,
    /// The class index, or `u32::MAX` for a page allocation (then `pages` is valid).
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
    /// ExitBootServices succeeded: every page is the OS's (see [`hand_over`]).
    handed_over: bool,
    pools: [Pool; MAX_POOLS],
    npools: usize,
}

impl Memory {
    const fn new() -> Self {
        Self {
            map: MemoryMap::new(),
            handed_over: false,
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

    /// Pool memory is the firmware's: an image frees it with FreePool, never FreePages.
    pub fn allocate_pool(&mut self, kind: u32, size: usize) -> Result<*mut u8, Error> {
        if size > MAX_POOL_BYTES {
            return Err(Error::OutOfResources);
        }
        let total = size + HEADER;
        if total > 1 << (MIN_CLASS + CLASSES - 1) {
            let pages = total.div_ceil(PAGE as usize) as u64;
            let base = self
                .map
                .allocate(Alloc::Any, kind, pages, Origin::Firmware)?;
            let h = base as *mut PoolHeader;
            // SAFETY: `base` is the start of `pages` fresh pages the map just handed out.
            unsafe {
                h.write(PoolHeader {
                    magic: POOL_MAGIC,
                    kind,
                    class: u32::MAX,
                    pages: u32::try_from(pages).map_err(|_| Error::OutOfResources)?,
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
            let refill = if granular(kind) {
                RUNTIME_GRANULE / PAGE
            } else {
                1
            };
            let page =
                self.map
                    .allocate(Alloc::Any, kind, refill, Origin::Firmware)? as usize;
            let pool = self.pool(kind).ok_or(Error::OutOfResources)?;
            let mut a = page + (refill * PAGE) as usize - block;
            loop {
                // SAFETY: `a` is inside the fresh pages, block-aligned, and nothing else
                // references them yet.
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
        // SAFETY: `b` came off the free list, so it is a free block of this class.
        pool.free[class] = unsafe { (b as *const usize).read() };
        // SAFETY: the block is now off the free list and ours alone; every class is at least
        // `HEADER` bytes, so the header fits.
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

    /// Take a pool block back. A block of whole pages goes back to the map, which the caller ends
    /// ([`give_back`]) once it has released `self`.
    fn free_pool(&mut self, p: *mut u8) -> Result<Option<Freeing>, Error> {
        // Every block is `HEADER`-aligned; anything else is no pointer AllocatePool returned, and
        // its header could not be read.
        if (p as usize) < HEADER || !(p as usize).is_multiple_of(HEADER) {
            return Err(Error::InvalidParameter);
        }
        let b = p as usize - HEADER;
        // SAFETY: the caller's word that `p` came from `allocate_pool`; the magic is checked
        // before anything is trusted, and a block is unmagicked when it is freed.
        let h = unsafe { (b as *const PoolHeader).read() };
        if h.magic != POOL_MAGIC {
            return Err(Error::InvalidParameter);
        }
        // SAFETY: the magic matched, so `b` is the header of a live block this allocator handed
        // out; clearing the magic makes a second free of it fail the check above.
        unsafe { (b as *mut PoolHeader).write_volatile(PoolHeader { magic: 0, ..h }) };
        if h.class == u32::MAX {
            return self
                .map
                .begin_free(b as u64, h.pages as u64, Origin::Firmware)
                .map(Some);
        }
        let pool = self.pool(h.kind).ok_or(Error::InvalidParameter)?;
        let class = h.class as usize;
        if class >= CLASSES {
            return Err(Error::InvalidParameter);
        }
        // SAFETY: the block is being freed, so nothing else references it; its first word
        // becomes the free-list link.
        unsafe { (b as *mut usize).write(pool.free[class]) };
        pool.free[class] = b;
        Ok(None)
    }
}

pub static MEMORY: Global<Memory> = Global::new(Memory::new());

/// An AllocateType and address from the ABI as the map's request.
fn request(how: efi::AllocateType, addr: u64) -> Result<Alloc, Error> {
    match how {
        efi::ALLOCATE_ANY_PAGES => Ok(Alloc::Any),
        efi::ALLOCATE_MAX_ADDRESS => Ok(Alloc::MaxAddress(addr)),
        efi::ALLOCATE_ADDRESS => Ok(Alloc::Address(addr)),
        _ => Err(Error::InvalidParameter),
    }
}

/// ExitBootServices succeeded. The OS reclaims boot-services memory and owns the map from here, so
/// nothing is allocated or freed any more: either would write to pages Linux already uses.
pub fn hand_over() {
    MEMORY.with(|m| m.handed_over = true);
}

/// Run an allocation or a free, unless the memory has been handed over: that is a firmware bug,
/// refused rather than halted on, since it runs inside a call the OS made.
fn serve<R>(f: impl FnOnce(&mut Memory) -> Result<R, Error>) -> Result<R, Error> {
    match MEMORY.with(|m| (!m.handed_over).then(|| f(m))) {
        Some(r) => r,
        None => {
            println!("cardea: memory asked for after ExitBootServices: refused");
            Err(Error::OutOfResources)
        }
    }
}

/// Pages for the firmware itself.
pub fn allocate_pages(
    how: efi::AllocateType,
    kind: u32,
    pages: u64,
    addr: u64,
) -> Result<u64, Error> {
    let how = request(how, addr)?;
    serve(|m| m.map.allocate(how, kind, pages, Origin::Firmware))
}

/// Pages for an image (AllocatePages): what its FreePages may later release.
pub fn allocate_image_pages(
    how: efi::AllocateType,
    kind: u32,
    pages: u64,
    addr: u64,
) -> Result<u64, Error> {
    let how = request(how, addr)?;
    serve(|m| m.map.allocate(how, kind, pages, Origin::Image))
}

pub fn allocate_aligned(kind: u32, pages: u64, align: u64) -> Result<u64, Error> {
    serve(|m| m.map.allocate_aligned(kind, pages, align, Origin::Firmware))
}

/// Free pages the firmware allocated.
pub fn free_pages(start: u64, pages: u64) -> Result<(), Error> {
    give_back(serve(|m| m.map.begin_free(start, pages, Origin::Firmware))?)
}

/// Free pages an image allocated (FreePages).
pub fn free_image_pages(start: u64, pages: u64) -> Result<(), Error> {
    give_back(serve(|m| m.map.begin_free(start, pages, Origin::Image))?)
}

/// End a free: the one place pages become conventional memory, once they have lost their memory
/// attributes. Clearing those may allocate a translation table, so the pages are not to be had
/// until it is done; when there is no memory for the table they are leaked, never handed out
/// read-only or unmapped.
fn give_back(f: Freeing) -> Result<(), Error> {
    if !crate::memattr::clear_all(f.start(), f.bytes()) {
        crate::debug!(
            "cardea: keeping {} freed page(s) at {:#x}: their attributes stay",
            f.pages(),
            f.start()
        );
        return Ok(());
    }
    MEMORY.with(|m| m.map.end_free(f))
}

/// `Box::new`, failing instead of halting when there is no memory.
pub fn try_box<T>(value: T) -> Result<Box<T>, cardea_fallible::OutOfMemory> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        #[expect(
            clippy::disallowed_methods,
            reason = "a zero-sized box allocates nothing"
        )]
        return Ok(Box::new(value));
    }
    // SAFETY: a layout of non-zero size, as `alloc` requires.
    let p = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    if p.is_null() {
        return Err(cardea_fallible::OutOfMemory);
    }
    // SAFETY: fresh memory of `T`'s layout from the global allocator, written once and then
    // owned by the box, which frees it with the same layout.
    unsafe {
        p.write(value);
        Ok(Box::from_raw(p))
    }
}

/// Types every bit pattern of whose size is a value, with no padding: what a page may be viewed
/// as.
///
/// # Safety
///
/// The implementor has no padding, no invalid bit patterns, and an alignment of at most a page.
pub unsafe trait Plain: Copy {}

// SAFETY: integers: no padding, every bit pattern valid, alignment at most 8.
unsafe impl Plain for u8 {}
// SAFETY: as for u8.
unsafe impl Plain for u32 {}
// SAFETY: a `#[repr(transparent)]` u32.
unsafe impl Plain for cardea_gfx::Pixel {}

/// Pages the firmware allocated and owns, zeroed: freed when dropped, unless leaked to whoever
/// is handed their address (the OS, for a table).
pub struct Pages {
    start: u64,
    pages: u64,
}

impl Pages {
    fn zeroed(start: u64, pages: u64) -> Self {
        let mut p = Pages { start, pages };
        p.as_mut_slice::<u8>().fill(0);
        p
    }

    /// `pages` pages anywhere.
    pub fn any(kind: u32, pages: u64) -> Result<Self, Error> {
        let start = allocate_pages(efi::ALLOCATE_ANY_PAGES, kind, pages, 0)?;
        Ok(Self::zeroed(start, pages))
    }

    /// `pages` pages as low in memory as they fit.
    pub fn lowest(kind: u32, pages: u64) -> Result<Self, Error> {
        let start = serve(|m| m.map.allocate_lowest(kind, pages))?;
        Ok(Self::zeroed(start, pages))
    }

    pub fn addr(&self) -> u64 {
        self.start
    }

    pub fn len(&self) -> usize {
        // The map holds only pages of this address space.
        (self.pages * PAGE) as usize
    }

    /// The pages as `T`s, as many as fit whole.
    pub fn as_mut_slice<T: Plain>(&mut self) -> &mut [T] {
        let n = self.len() / core::mem::size_of::<T>();
        // SAFETY: `pages` pages at `start`, allocated by the map for us alone and live until
        // this is dropped; page-aligned, which `Plain` bounds `T`'s alignment by, and any bytes
        // are a `T`. The borrow of `self` keeps the slice unique.
        unsafe { core::slice::from_raw_parts_mut(self.start as *mut T, n) }
    }

    /// Give the pages up for good, as the bytes they hold: for a store the firmware keeps.
    pub fn into_static(self) -> &'static mut [u8] {
        let n = self.len();
        let start = self.leak();
        // SAFETY: pages allocated for us alone and never freed; the leak consumed the only
        // owner, so this slice is the only one.
        unsafe { core::slice::from_raw_parts_mut(start as *mut u8, n) }
    }

    /// Give the pages up for the rest of the boot; their address.
    pub fn leak(self) -> u64 {
        let start = self.start;
        core::mem::forget(self);
        start
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        let _ = free_pages(self.start, self.pages);
    }
}

/// Memory outside RAM that the VMM gives the firmware (the variable store's window). It is made
/// only by [`add_window`], once its range is the map's own region, so no allocation hands it out
/// and no other `Window` covers it.
pub struct Window {
    base: u64,
    size: u64,
}

impl Window {
    /// The window's bytes, for good.
    pub fn into_static(self) -> &'static mut [u8] {
        // SAFETY: a range the map holds as its own region, outside RAM and every other region
        // (`add` refuses overlaps), which the VMM backs; `self` is the one claim on it and is
        // consumed.
        unsafe { core::slice::from_raw_parts_mut(self.base as *mut u8, self.size as usize) }
    }
}

/// Describe the VMM's window at `base` (`size` bytes, in the pages that hold them) in the map, and
/// claim it.
pub fn add_window(
    map: &mut MemoryMap,
    base: u64,
    size: u64,
    kind: u32,
    attrs: u64,
) -> Result<Window, Error> {
    if usize::try_from(size).is_err() {
        return Err(Error::InvalidParameter);
    }
    map.add(base, pages_for(size), kind, attrs)?;
    Ok(Window { base, size })
}

/// Copy the VMM's read-only window at `base` into `out`, if it lies in the low memory the
/// identity map makes normal (below `arch::LOW_NORMAL_END`, above the null page): anywhere else
/// is a device, or RAM the map hands out.
pub fn copy_low_window(base: u64, out: &mut [u8]) -> Result<(), Error> {
    let end = base
        .checked_add(out.len() as u64)
        .ok_or(Error::InvalidParameter)?;
    if base < PAGE || end > crate::arch::LOW_NORMAL_END {
        return Err(Error::InvalidParameter);
    }
    // SAFETY: `out.len()` bytes at `base`, inside the low memory the identity map makes normal
    // and the VMM backs, only read; `out` is the firmware's own memory, allocated from RAM, so
    // the two do not overlap.
    let window = unsafe { core::slice::from_raw_parts(base as *const u8, out.len()) };
    out.copy_from_slice(window);
    Ok(())
}

pub fn allocate_pool(kind: u32, size: usize) -> Result<*mut u8, Error> {
    serve(|m| m.allocate_pool(kind, size))
}

pub fn free_pool(p: *mut u8) -> Result<(), Error> {
    match serve(|m| m.free_pool(p))? {
        Some(f) => give_back(f),
        None => Ok(()),
    }
}

/// The firmware's own heap: boot-services pool memory. Runtime-services code has none: from
/// ExitBootServices on, an allocation is refused with null, which fallible code answers as
/// OUT_OF_RESOURCES.
struct Allocator;

// SAFETY: `alloc` returns blocks of at least `layout.size()` bytes at `layout.align()` (pool
// blocks are `HEADER`-aligned, pages page-aligned, larger alignments are refused with null), each
// handed out once until `dealloc` returns it; `dealloc` frees by the same rule `alloc` used.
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
