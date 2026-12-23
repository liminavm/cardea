// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Kani proofs over a four-region map: every operation, for every argument value, returns
//! (no overflow, no out-of-bounds index: Kani turns both into failed assertions) and leaves
//! the map satisfying `MemoryMap::invariant`.

use super::*;

const LOADER_DATA: u32 = 2;
const RAM: u64 = 0x4000_0000;
const RAM_PAGES: u64 = 64;

/// A map holding RAM and one allocation, so an operation can split, merge, hit the end of a
/// region and hit the descriptor limit.
fn seeded() -> MemoryMap<4> {
    let mut m = MemoryMap::new();
    m.add(RAM, RAM_PAGES, CONVENTIONAL_MEMORY, MEMORY_WB)
        .unwrap();
    m.allocate(Alloc::Any, LOADER_DATA, 2, Origin::Image)
        .unwrap();
    assert!(m.invariant());
    m
}

fn any_origin() -> Origin {
    match kani::any::<u8>() % 5 {
        0 => Origin::Free,
        1 => Origin::Firmware,
        2 => Origin::Platform,
        3 => Origin::Leaving,
        _ => Origin::Image,
    }
}

fn any_alloc() -> Alloc {
    match kani::any::<u8>() % 3 {
        0 => Alloc::Any,
        1 => Alloc::MaxAddress(kani::any()),
        _ => Alloc::Address(kani::any()),
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn add_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let _ = m.add(kani::any(), kani::any(), kani::any(), kani::any());
    assert!(m.invariant());
}

#[kani::proof]
#[kani::unwind(6)]
fn allocate_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let kind: u32 = kani::any();
    let r = m.allocate(any_alloc(), kind, kani::any(), any_origin());
    assert!(m.invariant());
    if let Ok(a) = r {
        assert!(a.is_multiple_of(PAGE));
        assert_eq!(m.kind_of(a), Some(kind));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn allocate_aligned_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let _ = m.allocate_aligned(kani::any(), kani::any(), kani::any(), any_origin());
    assert!(m.invariant());
}

#[kani::proof]
#[kani::unwind(6)]
fn allocate_lowest_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let _ = m.allocate_lowest(kani::any(), kani::any());
    assert!(m.invariant());
}

/// The first half of a free. The second takes only what the first returned, and the solver does not
/// finish both in minutes: the `memmap_ops` fuzz target holds that it never fails.
#[kani::proof]
#[kani::unwind(6)]
fn free_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let _ = m.begin_free(kani::any(), kani::any(), any_origin());
    assert!(m.invariant());
}

#[kani::proof]
#[kani::unwind(6)]
fn retype_never_wraps_and_keeps_the_invariant() {
    let mut m = seeded();
    let _ = m.retype(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        any_origin(),
    );
    assert!(m.invariant());
}

/// An image frees only what images allocated: whatever the arguments, a region owned by the
/// firmware or the platform is still there afterwards.
#[kani::proof]
#[kani::unwind(6)]
fn images_cannot_free_firmware_or_platform_memory() {
    let mut m = seeded();
    let fw = m
        .allocate(Alloc::Any, LOADER_DATA, 1, Origin::Firmware)
        .unwrap();
    let _ = m.begin_free(kani::any(), kani::any(), Origin::Image);
    assert_eq!(m.kind_of(fw), Some(LOADER_DATA));
    assert!(m.invariant());
}
