// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

use super::*;

const LOADER_DATA: u32 = 2;
const RAM: u64 = 0x4000_0000;
const RAM_PAGES: u64 = 0x1000;
const ATTRS: u64 = 0xf;

fn ram() -> MemoryMap<16> {
    let mut m = MemoryMap::new();
    m.add(RAM, RAM_PAGES, CONVENTIONAL_MEMORY, ATTRS).unwrap();
    m
}

/// Free pages that carry no memory attributes.
fn free<const N: usize>(
    m: &mut MemoryMap<N>,
    start: u64,
    pages: u64,
    who: Origin,
) -> Result<(), Error> {
    let f = m.begin_free(start, pages, who)?;
    m.end_free(f)
}

fn check<const N: usize>(m: &MemoryMap<N>) {
    assert!(m.invariant(), "{:?}", m.regions());
}

/// A page count that overflows `pages * PAGE` is refused with the code edk2 answers, and the
/// map is untouched: the request for 2^52 pages once wrapped to a zero-byte allocation that
/// "succeeded" at the end of the highest free region.
#[test]
fn huge_page_counts_are_refused() {
    let mut m = ram();
    let key = m.key;
    assert_eq!(
        m.allocate(Alloc::Any, LOADER_DATA, 1 << 52, Origin::Image),
        Err(Error::OutOfResources)
    );
    assert_eq!(
        m.allocate(Alloc::Any, LOADER_DATA, u64::MAX, Origin::Image),
        Err(Error::OutOfResources)
    );
    assert_eq!(
        m.allocate(
            Alloc::MaxAddress(u64::MAX),
            LOADER_DATA,
            1 << 52,
            Origin::Image
        ),
        Err(Error::OutOfResources)
    );
    assert_eq!(
        m.allocate(Alloc::Address(RAM), LOADER_DATA, 1 << 52, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate(
            Alloc::Address(RAM),
            RUNTIME_SERVICES_DATA,
            MAX_PAGES,
            Origin::Image
        ),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate_aligned(LOADER_DATA, 1 << 52, PAGE, Origin::Image),
        Err(Error::OutOfResources)
    );
    assert_eq!(
        m.allocate_lowest(BOOT_SERVICES_DATA, 1 << 52),
        Err(Error::OutOfResources)
    );
    assert_eq!(m.key, key);
    assert_eq!(m.regions().len(), 1);
    check(&m);
}

/// FreePages with a count that wraps the end back onto the start once inserted a conventional
/// region of 2^52 pages over a live allocation.
#[test]
fn huge_free_counts_are_refused() {
    let mut m = ram();
    let a = m
        .allocate(Alloc::Any, LOADER_DATA, 2, Origin::Image)
        .unwrap();
    assert_eq!(
        free(&mut m, a + PAGE, 1 << 52, Origin::Image),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        free(&mut m, a, u64::MAX, Origin::Image),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        free(&mut m, a, 0, Origin::Image),
        Err(Error::InvalidParameter)
    );
    assert_eq!(m.kind_of(a), Some(LOADER_DATA));
    assert_eq!(m.kind_of(a + PAGE), Some(LOADER_DATA));
    check(&m);
}

#[test]
fn zero_pages_is_invalid() {
    let mut m = ram();
    assert_eq!(
        m.allocate(Alloc::Any, LOADER_DATA, 0, Origin::Image),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.allocate(Alloc::Address(RAM), LOADER_DATA, 0, Origin::Image),
        Err(Error::InvalidParameter)
    );
}

#[test]
fn addresses_beyond_the_address_space_are_refused() {
    let mut m = ram();
    assert_eq!(
        m.add(MAX_ADDRESS + 1, 1, CONVENTIONAL_MEMORY, ATTRS),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.add(MAX_ADDRESS + 1 - PAGE, 2, CONVENTIONAL_MEMORY, ATTRS),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.allocate(
            Alloc::Address(MAX_ADDRESS + 1 - PAGE),
            LOADER_DATA,
            2,
            Origin::Image
        ),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate(
            Alloc::Address(u64::MAX - PAGE + 1),
            LOADER_DATA,
            1,
            Origin::Image
        ),
        Err(Error::NotFound)
    );
    // The very top of the address space is representable.
    m.add(MAX_ADDRESS + 1 - PAGE, 1, CONVENTIONAL_MEMORY, ATTRS)
        .unwrap();
    check(&m);
}

/// A loader frees only what loaders allocated: the firmware's own memory and the platform's
/// windows answer NOT_FOUND, as pages not allocated with AllocatePages do.
#[test]
fn images_free_only_their_own_pages() {
    let mut m = ram();
    let fw = m
        .allocate(Alloc::Any, BOOT_SERVICES_DATA, 4, Origin::Firmware)
        .unwrap();
    let img = m
        .allocate(Alloc::Any, LOADER_DATA, 4, Origin::Image)
        .unwrap();
    m.add(
        0x0900_0000,
        16,
        RUNTIME_SERVICES_DATA,
        MEMORY_WB | MEMORY_RUNTIME,
    )
    .unwrap();
    assert_eq!(free(&mut m, fw, 4, Origin::Image), Err(Error::NotFound));
    assert_eq!(
        free(&mut m, 0x0900_0000, 16, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(
        free(&mut m, 0x0900_0000, 16, Origin::Firmware),
        Err(Error::NotFound)
    );
    assert_eq!(free(&mut m, RAM, 1, Origin::Image), Err(Error::NotFound));
    assert_eq!(free(&mut m, img, 4, Origin::Firmware), Err(Error::NotFound));
    assert_eq!(free(&mut m, img, 4, Origin::Image), Ok(()));
    assert_eq!(m.kind_of(img), Some(CONVENTIONAL_MEMORY));
    assert_eq!(free(&mut m, fw, 4, Origin::Firmware), Ok(()));
    check(&m);
}

#[test]
fn conventional_memory_is_nobodys() {
    let mut m = ram();
    assert_eq!(
        m.allocate(Alloc::Any, CONVENTIONAL_MEMORY, 1, Origin::Image),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Free),
        Err(Error::InvalidParameter)
    );
    assert_eq!(free(&mut m, RAM, 1, Origin::Free), Err(Error::NotFound));
    check(&m);
}

#[test]
fn allocation_is_top_down_and_merges() {
    let mut m = ram();
    let top = RAM + RAM_PAGES * PAGE;
    let a = m
        .allocate(Alloc::Any, LOADER_DATA, 2, Origin::Image)
        .unwrap();
    assert_eq!(a, top - 2 * PAGE);
    let b = m
        .allocate(Alloc::Any, LOADER_DATA, 3, Origin::Image)
        .unwrap();
    assert_eq!(b, a - 3 * PAGE);
    // Same type, attributes and owner: one region.
    assert_eq!(m.regions().len(), 2);
    assert_eq!(m.regions()[1].pages(), 5);
    // A different owner does not merge.
    let c = m
        .allocate(Alloc::Any, LOADER_DATA, 1, Origin::Firmware)
        .unwrap();
    assert_eq!(c, b - PAGE);
    assert_eq!(m.regions().len(), 3);
    free(&mut m, a, 2, Origin::Image).unwrap();
    free(&mut m, b, 3, Origin::Image).unwrap();
    free(&mut m, c, 1, Origin::Firmware).unwrap();
    assert_eq!(m.regions().len(), 1);
    check(&m);
}

#[test]
fn max_address_bounds_the_last_byte() {
    let mut m = ram();
    let a = m
        .allocate(
            Alloc::MaxAddress(RAM + 8 * PAGE - 1),
            LOADER_DATA,
            2,
            Origin::Image,
        )
        .unwrap();
    assert_eq!(a, RAM + 6 * PAGE);
    assert_eq!(
        m.allocate(Alloc::MaxAddress(RAM - 1), LOADER_DATA, 1, Origin::Image),
        Err(Error::OutOfResources)
    );
    assert_eq!(
        m.allocate(Alloc::MaxAddress(0), LOADER_DATA, 1, Origin::Image),
        Err(Error::OutOfResources)
    );
    check(&m);
}

#[test]
fn allocate_address_splits_and_answers_not_found() {
    let mut m = ram();
    let at = RAM + 16 * PAGE;
    assert_eq!(
        m.allocate(Alloc::Address(at), LOADER_DATA, 4, Origin::Image),
        Ok(at)
    );
    assert_eq!(m.regions().len(), 3);
    // Taken, misaligned, outside RAM, and already of the requested type: all NOT_FOUND.
    assert_eq!(
        m.allocate(Alloc::Address(at + PAGE), LOADER_DATA, 1, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate(Alloc::Address(RAM + 1), LOADER_DATA, 1, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate(Alloc::Address(RAM - PAGE), LOADER_DATA, 1, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(
        m.allocate(
            Alloc::Address(RAM + 0x1000),
            RUNTIME_SERVICES_DATA,
            1,
            Origin::Image
        ),
        Err(Error::NotFound)
    );
    check(&m);
}

#[test]
fn runtime_memory_comes_in_granules() {
    let mut m = ram();
    let a = m
        .allocate(Alloc::Any, RUNTIME_SERVICES_DATA, 1, Origin::Image)
        .unwrap();
    assert_eq!(a % RUNTIME_GRANULE, 0);
    let r = m.regions().iter().find(|r| r.start() == a).unwrap();
    assert_eq!(r.pages(), RUNTIME_GRANULE / PAGE);
    assert_ne!(r.attrs & MEMORY_RUNTIME, 0);
    assert_eq!(
        free(&mut m, a + PAGE, 1, Origin::Image),
        Err(Error::InvalidParameter)
    );
    // Freeing one page gives the whole granule back, without the runtime attribute.
    free(&mut m, a, 1, Origin::Image).unwrap();
    assert_eq!(m.regions().len(), 1);
    assert_eq!(m.regions()[0].attrs, ATTRS);
    let b = m
        .allocate(Alloc::Any, RUNTIME_SERVICES_DATA, 17, Origin::Image)
        .unwrap();
    assert_eq!(
        m.regions().iter().find(|r| r.start() == b).unwrap().pages(),
        32
    );
    let g = m
        .allocate(
            Alloc::Address(RAM + 0x10000),
            ACPI_MEMORY_NVS,
            1,
            Origin::Firmware,
        )
        .unwrap();
    assert_eq!(g, RAM + 0x10000);
    assert_eq!(
        m.allocate(
            Alloc::Address(RAM + 0x1000),
            ACPI_MEMORY_NVS,
            1,
            Origin::Firmware
        ),
        Err(Error::NotFound)
    );
    check(&m);
}

#[test]
fn add_refuses_overlap() {
    let mut m = ram();
    assert_eq!(
        m.add(RAM + PAGE, 1, MEMORY_MAPPED_IO, 0),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.add(RAM - PAGE, 2, MEMORY_MAPPED_IO, 0),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        m.add(RAM + 3, 1, MEMORY_MAPPED_IO, 0),
        Err(Error::InvalidParameter)
    );
    m.add(RAM - PAGE, 1, MEMORY_MAPPED_IO, 0).unwrap();
    assert_eq!(m.regions()[0].origin, Origin::Platform);
    assert_eq!(m.add(RAM, 0, MEMORY_MAPPED_IO, 0), Ok(()));
    check(&m);
}

#[test]
fn the_map_key_tracks_changes() {
    let mut m = ram();
    let k = m.key;
    let a = m
        .allocate(Alloc::Any, LOADER_DATA, 1, Origin::Image)
        .unwrap();
    assert_ne!(m.key, k);
    let k = m.key;
    assert_eq!(
        m.allocate(Alloc::Address(a), LOADER_DATA, 1, Origin::Image),
        Err(Error::NotFound)
    );
    assert_eq!(m.key, k);
    free(&mut m, a, 1, Origin::Image).unwrap();
    assert_ne!(m.key, k);
}

#[test]
fn the_map_fills_up() {
    let mut m: MemoryMap<4> = MemoryMap::new();
    m.add(RAM, RAM_PAGES, CONVENTIONAL_MEMORY, ATTRS).unwrap();
    // Alternating owners never merge: each allocation is one more region.
    m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Image)
        .unwrap();
    m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Firmware)
        .unwrap();
    m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Image)
        .unwrap();
    assert_eq!(
        m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Firmware),
        Err(Error::OutOfResources)
    );
    // A split in the middle needs two more descriptors.
    assert_eq!(
        m.allocate(Alloc::Address(RAM + PAGE), LOADER_DATA, 1, Origin::Image),
        Err(Error::OutOfResources)
    );
    check(&m);
}

#[test]
fn pages_and_addresses_are_bounded() {
    assert_eq!(Pages::new(0), None);
    assert_eq!(Pages::new(MAX_PAGES + 1), None);
    assert_eq!(Pages::new(MAX_PAGES).unwrap().bytes(), MAX_ADDRESS + 1);
    assert_eq!(Pages::for_bytes(0), None);
    assert_eq!(Pages::for_bytes(1).unwrap().get(), 1);
    assert_eq!(Pages::for_bytes(PAGE + 1).unwrap().get(), 2);
    assert_eq!(Pages::for_bytes(u64::MAX), None);
    assert_eq!(
        Pages::new(MAX_PAGES).unwrap().to_granules().unwrap().get(),
        MAX_PAGES
    );
    assert_eq!(Pages::new(17).unwrap().to_granules().unwrap().get(), 32);
    assert_eq!(PhysAddr::new(MAX_ADDRESS + 1), None);
    assert!(PhysAddr::new(RUNTIME_GRANULE).unwrap().is_granule_aligned());
    assert!(!PhysAddr::new(PAGE).unwrap().is_granule_aligned());
}

/// What is being freed is what the map gives back, not what was asked for: freeing one page of
/// runtime memory frees its granule, and the pages next to it may carry attributes too.
#[test]
fn a_free_names_the_whole_extent_it_frees() {
    let mut m = ram();
    for (kind, asked, freed) in [
        (LOADER_DATA, 3, 3),
        (RUNTIME_SERVICES_DATA, 1, 16),
        (RUNTIME_SERVICES_CODE, 17, 32),
    ] {
        let a = m.allocate(Alloc::Any, kind, asked, Origin::Image).unwrap();
        let f = m.begin_free(a, asked, Origin::Image).unwrap();
        assert_eq!((f.start(), f.pages()), (a, freed), "type {kind}");
        assert_eq!(f.bytes(), freed * PAGE);
        m.end_free(f).unwrap();
        assert_eq!(m.kind_of(a + freed * PAGE - 1), Some(CONVENTIONAL_MEMORY));
        check(&m);
    }
}

/// Between the two halves of a free the pages may still be read-only or unmapped: nothing is
/// allocated from them, and nobody frees them again.
#[test]
fn pages_being_freed_are_handed_to_nobody() {
    let mut m = ram();
    let a = m
        .allocate(Alloc::Any, LOADER_DATA, 4, Origin::Image)
        .unwrap();
    let f = m.begin_free(a, 4, Origin::Image).unwrap();
    check(&m);
    for who in [Origin::Image, Origin::Firmware, Origin::Leaving] {
        assert_eq!(m.begin_free(a, 4, who), Err(Error::NotFound));
    }
    assert_eq!(
        m.allocate(Alloc::Address(a), LOADER_DATA, 1, Origin::Image),
        Err(Error::NotFound)
    );
    while let Ok(p) = m.allocate(Alloc::Any, LOADER_DATA, 1, Origin::Image) {
        assert!(p < a || p >= a + 4 * PAGE, "a page being freed went out");
    }
    m.end_free(f).unwrap();
    assert_eq!(
        m.allocate(Alloc::Address(a), LOADER_DATA, 4, Origin::Image),
        Ok(a)
    );
    // No other call makes conventional memory of what someone holds.
    assert_eq!(
        m.retype(a, 4, LOADER_DATA, CONVENTIONAL_MEMORY, Origin::Free),
        Err(Error::InvalidParameter)
    );
}
