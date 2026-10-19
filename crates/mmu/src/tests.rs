// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    reason = "test code: allocation failure is not what it tests"
)]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::*;

const GIB: u64 = 1 << 30;
const MIB2: u64 = 1 << 21;
const NORMAL: u64 = 1;
const ROOT: u64 = 0x1_0000_0000_0000 - 0x10_0000;
const L1: u64 = ROOT + PAGE;

/// Tables in a simulated physical memory, outside the address space they map.
struct Sim {
    tables: BTreeMap<u64, Box<[u64; ENTRIES]>>,
    next: u64,
    /// How many more tables `alloc` hands out.
    budget: usize,
    live: usize,
    replaced: Vec<(u64, usize)>,
    flushed: Vec<(u64, u64)>,
}

/// RAM as 1 GiB blocks from 1 GiB to 5 GiB, device memory below, nothing above: the shape of the
/// firmware's map.
fn machine(regime: Regime) -> (Mmu, Sim) {
    let mut s = Sim {
        tables: BTreeMap::new(),
        next: ROOT + 2 * PAGE,
        budget: usize::MAX,
        live: 0,
        replaced: Vec::new(),
        flushed: Vec::new(),
    };
    let mut l0 = Box::new([0u64; ENTRIES]);
    l0[0] = L1 | TABLE | VALID;
    let mut l1 = Box::new([0u64; ENTRIES]);
    l1[0] = (PXN | UXN) | AF | VALID;
    for (g, e) in l1.iter_mut().enumerate().take(5).skip(1) {
        *e = (g as u64 * GIB) | (NORMAL << ATTR_INDX_SHIFT) | (3 << 8) | AF | VALID;
    }
    s.tables.insert(ROOT, l0);
    s.tables.insert(L1, l1);
    (
        Mmu {
            root: ROOT,
            regime,
            normal: NORMAL,
        },
        s,
    )
}

impl Tables for Sim {
    fn table(&mut self, pa: u64) -> &mut [u64; ENTRIES] {
        self.tables.get_mut(&pa).expect("a table the sim holds")
    }

    fn alloc(&mut self) -> Option<u64> {
        if self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        let pa = self.next;
        self.next += PAGE;
        self.tables.insert(pa, Box::new([0; ENTRIES]));
        self.live += 1;
        Some(pa)
    }

    fn free(&mut self, pa: u64) {
        self.tables.remove(&pa).expect("freeing an allocated table");
        self.live -= 1;
    }

    fn replace_live(&mut self, table: u64, index: usize, new: u64) {
        let old = self.table(table)[index];
        assert_eq!(
            old & (VALID | TABLE),
            VALID,
            "only a valid block is replaced"
        );
        assert_eq!(new & (VALID | TABLE), VALID | TABLE);
        self.replaced.push((table, index));
        self.table(table)[index] = new;
    }

    fn flush(&mut self, base: u64, len: u64) {
        self.flushed.push((base, len));
    }
}

fn translate(m: &Mmu, s: &mut Sim, va: u64) -> u64 {
    let leaf = m.leaf(s, va).expect("mapped");
    (leaf.desc & OA & !(leaf.size() - 1)) | (va & (leaf.size() - 1))
}

const RO: Access = Access::READ_ONLY;
const XP: Access = Access::NO_EXECUTE;
const RP: Access = Access::NO_ACCESS;

#[test]
fn memory_starts_with_no_attributes_and_device_memory_has_none_to_give() {
    let (m, mut s) = machine(Regime::El1);
    assert_eq!(m.get(&mut s, GIB, 4 * GIB), Ok(Access::NONE));
    assert_eq!(m.get(&mut s, 0, PAGE), Err(Error::NotNormal));
    assert_eq!(m.get(&mut s, 5 * GIB, PAGE), Err(Error::Unmapped));
    assert_eq!(
        m.get(&mut s, 5 * GIB - PAGE, 2 * PAGE),
        Err(Error::Unmapped)
    );
}

#[test]
fn ranges_must_be_whole_pages() {
    let (m, mut s) = machine(Regime::El1);
    for (base, len) in [
        (GIB, 0),
        (GIB + 1, PAGE),
        (GIB, PAGE + 1),
        (!(PAGE - 1), PAGE),
        ((1 << 48) - PAGE, 2 * PAGE),
    ] {
        assert_eq!(
            m.get(&mut s, base, len),
            Err(Error::Unaligned),
            "{base:#x}+{len:#x}"
        );
        assert_eq!(
            m.change(&mut s, base, len, RO, Access::NONE),
            Err(Error::Unaligned)
        );
    }
}

#[test]
fn one_page_splits_its_block_down_to_pages_and_only_that_page_changes() {
    let (m, mut s) = machine(Regime::El1);
    let page = 2 * GIB + 5 * MIB2 + 7 * PAGE;
    m.change(&mut s, page, PAGE, RO.union(XP), Access::NONE)
        .unwrap();
    assert_eq!(
        s.live, 2,
        "one table for the 1 GiB block, one for the 2 MiB one"
    );
    assert_eq!(s.replaced.len(), 2);
    assert_eq!(m.get(&mut s, page, PAGE), Ok(RO.union(XP)));
    assert_eq!(m.get(&mut s, page - PAGE, PAGE), Ok(Access::NONE));
    assert_eq!(m.get(&mut s, page + PAGE, PAGE), Ok(Access::NONE));
    assert_eq!(m.get(&mut s, page, 2 * PAGE), Err(Error::Mixed));
    assert_eq!(m.get(&mut s, 3 * GIB, GIB), Ok(Access::NONE));
    for va in [
        page,
        page - PAGE,
        page + PAGE,
        2 * GIB,
        3 * GIB - PAGE,
        2 * GIB + MIB2,
    ] {
        assert_eq!(translate(&m, &mut s, va), va, "the map stays the identity");
    }
    assert_eq!(s.flushed, [(page, PAGE)]);
}

#[test]
fn a_change_that_alters_nothing_splits_and_flushes_nothing() {
    let (m, mut s) = machine(Regime::El1);
    m.change(&mut s, GIB + 3 * PAGE, 9 * PAGE, Access::NONE, XP.union(RO))
        .unwrap();
    assert_eq!((s.live, s.replaced.len(), s.flushed.len()), (0, 0, 0));
}

#[test]
fn whole_blocks_change_in_place() {
    let (m, mut s) = machine(Regime::El1);
    m.change(&mut s, 2 * GIB, 2 * GIB, XP, Access::NONE)
        .unwrap();
    assert_eq!((s.live, s.replaced.len()), (0, 0));
    assert_eq!(m.get(&mut s, 2 * GIB, 2 * GIB), Ok(XP));
    assert_eq!(m.get(&mut s, GIB, GIB), Ok(Access::NONE));
}

#[test]
fn a_range_across_two_gib_blocks_needs_at_most_four_tables() {
    let (m, mut s) = machine(Regime::El1);
    let base = 2 * GIB - MIB2 - 3 * PAGE;
    let end = 2 * GIB + MIB2 + 5 * PAGE;
    m.change(&mut s, base, end - base, RO, Access::NONE)
        .unwrap();
    assert_eq!(s.live, 4);
    assert_eq!(m.get(&mut s, base, end - base), Ok(RO));
    assert_eq!(m.get(&mut s, base - PAGE, PAGE), Ok(Access::NONE));
    assert_eq!(m.get(&mut s, end, PAGE), Ok(Access::NONE));
}

#[test]
fn no_access_clears_the_access_flag_and_keeps_the_rest() {
    let (m, mut s) = machine(Regime::El1);
    let page = GIB + 17 * PAGE;
    m.change(&mut s, page, PAGE, RO, Access::NONE).unwrap();
    m.change(&mut s, page, PAGE, RP, Access::NONE).unwrap();
    let leaf = m.leaf(&mut s, page).unwrap();
    assert_eq!(leaf.desc & (AF | VALID), VALID);
    assert_eq!(m.get(&mut s, page, PAGE), Ok(RO.union(RP)));
    m.change(&mut s, page, PAGE, Access::NONE, RP).unwrap();
    assert_eq!(m.get(&mut s, page, PAGE), Ok(RO));
    assert_eq!(translate(&m, &mut s, page), page);
}

#[test]
fn execute_never_is_two_bits_at_el1_and_one_at_el2() {
    for (regime, bits) in [(Regime::El1, PXN | UXN), (Regime::El2, UXN)] {
        let (m, mut s) = machine(regime);
        m.change(&mut s, GIB, PAGE, XP, Access::NONE).unwrap();
        let leaf = m.leaf(&mut s, GIB).unwrap();
        assert_eq!(leaf.desc & (PXN | UXN), bits, "{regime:?}");
        assert_eq!(m.get(&mut s, GIB, PAGE), Ok(XP));
        m.change(&mut s, GIB, PAGE, Access::NONE, XP).unwrap();
        assert_eq!(m.leaf(&mut s, GIB).unwrap().desc & (PXN | UXN), 0);
    }
}

#[test]
fn a_range_touching_device_memory_changes_nothing() {
    let (m, mut s) = machine(Regime::El1);
    let before = s.tables.clone();
    assert_eq!(
        m.change(&mut s, GIB - PAGE, 2 * PAGE, RO, Access::NONE),
        Err(Error::NotNormal)
    );
    assert_eq!(
        m.change(&mut s, 5 * GIB - PAGE, 2 * PAGE, RO, Access::NONE),
        Err(Error::Unmapped)
    );
    assert_eq!(s.tables, before);
}

#[test]
fn without_memory_for_its_tables_a_change_changes_nothing() {
    let base = 2 * GIB - MIB2 - 3 * PAGE;
    let len = 2 * MIB2 + 8 * PAGE;
    for budget in 0..4 {
        let (m, mut s) = machine(Regime::El1);
        s.budget = budget;
        let before = s.tables.clone();
        assert_eq!(
            m.change(&mut s, base, len, RO, Access::NONE),
            Err(Error::OutOfMemory),
            "with {budget} tables"
        );
        assert_eq!(s.tables, before);
        assert_eq!((s.live, s.replaced.len(), s.flushed.len()), (0, 0, 0));
    }
}

/// A small generator: the tests stay deterministic and the crate dependency-free.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }

    fn access(&mut self) -> Access {
        Access(self.next(8) as u8)
    }
}

#[test]
fn changes_agree_with_a_page_by_page_model() {
    // Eight MiB around the 2 GiB boundary: changes cross 2 MiB and 1 GiB blocks.
    const WINDOW: u64 = 2 * GIB - 4 * MIB2;
    const PAGES: usize = (8 * MIB2 / PAGE) as usize;
    for regime in [Regime::El1, Regime::El2] {
        let (m, mut s) = machine(regime);
        let mut model = [Access::NONE; PAGES];
        let mut rng = Lcg(0x5eed);
        for op in 0..400 {
            let first = rng.next(PAGES as u64);
            let n = 1 + rng.next(if op % 4 == 0 {
                PAGES as u64 - first
            } else {
                600.min(PAGES as u64 - first)
            });
            let (set, clear) = (rng.access(), rng.access());
            let (base, len) = (WINDOW + first * PAGE, n * PAGE);
            m.change(&mut s, base, len, set, clear).unwrap();
            for p in &mut model[first as usize..(first + n) as usize] {
                *p = p.union(set).without(clear);
            }
            for (i, want) in model.iter().enumerate() {
                let va = WINDOW + i as u64 * PAGE;
                assert_eq!(
                    m.get(&mut s, va, PAGE),
                    Ok(*want),
                    "{regime:?} op {op} page {i}"
                );
            }
            for _ in 0..16 {
                let va = WINDOW + rng.next(PAGES as u64) * PAGE;
                assert_eq!(translate(&m, &mut s, va), va);
            }
            assert!(
                s.live <= PAGES / ENTRIES + 4,
                "tables only where blocks were cut"
            );
        }
        assert_eq!(m.get(&mut s, 3 * GIB, 2 * GIB), Ok(Access::NONE));
        assert_eq!(m.get(&mut s, GIB, GIB - 4 * MIB2), Ok(Access::NONE));
    }
}
