// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Access attributes on the firmware's identity map: read-only, execute-never and no-access per
//! 4 KiB page (UEFI 2.10 §37.7, EFI_MEMORY_ATTRIBUTE_PROTOCOL), over translation tables that map
//! memory in 1 GiB and 2 MiB blocks (Arm ARM D8, VMSAv8-64, 4 KiB granule).
//!
//! A change splits a block only where the range covers part of it, and only when the change
//! alters that block: since a range is contiguous, only its two ends can cover part of a block,
//! so a change needs at most four new tables, all taken before any entry is written. A change
//! that cannot have them, or that meets memory it may not change, leaves every entry as it was.
//!
//! The attributes are read back from the entries themselves, never from a record kept beside
//! them. No-access clears the access flag, as edk2 does, so the entry keeps the rest of its
//! attributes and any access takes an Access Flag fault.
//!
//! Replacing a valid block with a table must go through break-before-make (Arm ARM D8.16.1);
//! [`Tables::replace_live`] is where the firmware does it. Changing permissions or the access
//! flag of a valid entry needs no break; [`Tables::flush`] makes those changes visible.

#![no_std]

#[cfg(test)]
extern crate alloc;
#[cfg(test)]
mod tests;

/// The translation granule.
pub const PAGE: u64 = 4096;
const ENTRIES: usize = 512;

const VALID: u64 = 1 << 0;
/// At levels 0-2 a table, at level 3 a page (levels 1-2 blocks have it clear).
const TABLE: u64 = 1 << 1;
const ATTR_INDX_SHIFT: u64 = 2;
const AP_RO: u64 = 1 << 7;
const AF: u64 = 1 << 10;
const CONTIGUOUS: u64 = 1 << 52;
const PXN: u64 = 1 << 53;
/// UXN at EL1; XN in the EL2 regime without E2H, where bit 53 is RES0.
const UXN: u64 = 1 << 54;
/// The output address bits of a 4 KiB-granule descriptor with 48-bit addresses.
const OA: u64 = 0x0000_ffff_ffff_f000;
/// Lower attributes (bits 2-11) and upper attributes (bits 50-63): everything a block hands
/// down to the entries that replace it, except the contiguous hint, which describes the block.
const ATTRS: u64 = (0xffc | 0xfffc_0000_0000_0000) & !CONTIGUOUS;

/// The translation regime the tables serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regime {
    /// EL1&0: execute-never is PXN (the firmware's own) and UXN.
    El1,
    /// EL2 without E2H: one execute-never bit.
    El2,
}

impl Regime {
    fn xn(self) -> u64 {
        match self {
            Regime::El1 => PXN | UXN,
            Regime::El2 => UXN,
        }
    }
}

/// A set of access attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access(u8);

impl Access {
    pub const NONE: Access = Access(0);
    /// EFI_MEMORY_RO.
    pub const READ_ONLY: Access = Access(1);
    /// EFI_MEMORY_XP.
    pub const NO_EXECUTE: Access = Access(2);
    /// EFI_MEMORY_RP.
    pub const NO_ACCESS: Access = Access(4);

    pub const fn union(self, other: Access) -> Access {
        Access(self.0 | other.0)
    }

    pub const fn without(self, other: Access) -> Access {
        Access(self.0 & !other.0)
    }

    pub const fn contains(self, other: Access) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A zero length, a base or length not in whole pages, or a range past the address space.
    Unaligned,
    /// Part of the range has no mapping.
    Unmapped,
    /// Part of the range is not normal memory (device memory has no such attributes).
    NotNormal,
    /// The range's pages do not all have the same attributes.
    Mixed,
    /// No memory for the tables a split needs.
    OutOfMemory,
}

/// The memory the tables live in, and the maintenance their changes need.
pub trait Tables {
    /// The table at physical address `pa`.
    fn table(&mut self, pa: u64) -> &mut [u64; ENTRIES];
    /// A zeroed, page-aligned page for a new table, or `None` without memory.
    fn alloc(&mut self) -> Option<u64>;
    /// Give back a page [`alloc`](Self::alloc) returned and nothing uses.
    fn free(&mut self, pa: u64);
    /// Replace the valid block at `index` of the table at `table` with `new`, a table mapping
    /// the same memory with the same attributes: break-before-make, with nothing touching the
    /// block's memory while it is unmapped.
    fn replace_live(&mut self, table: u64, index: usize, new: u64);
    /// Make permission and access-flag changes to entries mapping [base, base + len) visible.
    fn flush(&mut self, base: u64, len: u64);
}

/// The translation tables rooted at a level-0 table.
#[derive(Clone, Copy, Debug)]
pub struct Mmu {
    pub root: u64,
    pub regime: Regime,
    /// The MAIR index of normal memory; entries with another index are device memory.
    pub normal: u64,
}

/// An entry that maps memory directly: a block at level 1 or 2, or a page at level 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Leaf {
    table: u64,
    index: usize,
    level: usize,
    desc: u64,
}

fn shift(level: usize) -> u64 {
    39 - 9 * level as u64
}

impl Leaf {
    fn size(&self) -> u64 {
        1 << shift(self.level)
    }

    fn start(&self, va: u64) -> u64 {
        va & !(self.size() - 1)
    }
}

/// The checked end of [base, base + len), in whole pages.
fn end_of(base: u64, len: u64) -> Result<u64, Error> {
    if len == 0 || !base.is_multiple_of(PAGE) || !len.is_multiple_of(PAGE) {
        return Err(Error::Unaligned);
    }
    match base.checked_add(len) {
        Some(end) if end <= 1 << 48 => Ok(end),
        _ => Err(Error::Unaligned),
    }
}

/// A block to split, by level and the block's first address.
type Split = (usize, u64);

impl Mmu {
    fn leaf(&self, t: &mut impl Tables, va: u64) -> Result<Leaf, Error> {
        let mut table = self.root;
        for level in 0..4 {
            let index = ((va >> shift(level)) & (ENTRIES as u64 - 1)) as usize;
            let desc = t.table(table)[index];
            if desc & VALID == 0 {
                return Err(Error::Unmapped);
            }
            let is_table = desc & TABLE != 0;
            match (level, is_table) {
                // Level 0 has no blocks; at level 3 the bit marks a page.
                (0, false) => return Err(Error::Unmapped),
                (3, false) => return Err(Error::Unmapped),
                (3, true) | (1 | 2, false) => {
                    return Ok(Leaf {
                        table,
                        index,
                        level,
                        desc,
                    });
                }
                _ => table = desc & OA,
            }
        }
        unreachable!("level 3 always ends the walk")
    }

    fn normal(&self, desc: u64) -> bool {
        (desc >> ATTR_INDX_SHIFT) & 7 == self.normal
    }

    fn access(&self, desc: u64) -> Access {
        let mut a = Access::NONE;
        if desc & AP_RO != 0 {
            a = a.union(Access::READ_ONLY);
        }
        if desc & self.regime.xn() != 0 {
            a = a.union(Access::NO_EXECUTE);
        }
        if desc & AF == 0 {
            a = a.union(Access::NO_ACCESS);
        }
        a
    }

    fn with_access(&self, desc: u64, a: Access) -> u64 {
        let mut d = desc & !(AP_RO | self.regime.xn() | AF);
        if a.contains(Access::READ_ONLY) {
            d |= AP_RO;
        }
        if a.contains(Access::NO_EXECUTE) {
            d |= self.regime.xn();
        }
        if !a.contains(Access::NO_ACCESS) {
            d |= AF;
        }
        d
    }

    /// Every leaf of [base, end), in order: what [`get`](Self::get) and the checks before a
    /// change walk.
    fn each_leaf(
        &self,
        t: &mut impl Tables,
        base: u64,
        end: u64,
        mut f: impl FnMut(Leaf) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut va = base;
        while va < end {
            let leaf = self.leaf(t, va)?;
            f(leaf)?;
            va = leaf.start(va) + leaf.size();
        }
        Ok(())
    }

    /// The attributes of every page of [base, base + len), which must all be the same.
    pub fn get(&self, t: &mut impl Tables, base: u64, len: u64) -> Result<Access, Error> {
        let end = end_of(base, len)?;
        let mut seen: Option<Access> = None;
        self.each_leaf(t, base, end, |leaf| {
            if !self.normal(leaf.desc) {
                return Err(Error::NotNormal);
            }
            let a = self.access(leaf.desc);
            match seen {
                Some(s) if s != a => Err(Error::Mixed),
                _ => {
                    seen = Some(a);
                    Ok(())
                }
            }
        })?;
        Ok(seen.unwrap_or_default())
    }

    /// Give every page of [base, base + len) the attributes in `set` and none of those in
    /// `clear`. On an error nothing has changed.
    pub fn change(
        &self,
        t: &mut impl Tables,
        base: u64,
        len: u64,
        set: Access,
        clear: Access,
    ) -> Result<(), Error> {
        let end = end_of(base, len)?;
        let after = |a: Access| a.union(set).without(clear);
        self.each_leaf(t, base, end, |leaf| {
            if self.normal(leaf.desc) {
                Ok(())
            } else {
                Err(Error::NotNormal)
            }
        })?;

        // The blocks each end of the range cuts through, where the change alters them.
        let mut splits: [Option<Split>; 4] = [None; 4];
        let mut n = 0;
        let mut add = |s: Split| {
            if !splits[..n].contains(&Some(s)) {
                splits[n] = Some(s);
                n += 1;
            }
        };
        for b in [base, end] {
            if b == 1 << 48 {
                continue;
            }
            // `end` lies in the range's last block only when it is not that block's end.
            let Ok(leaf) = self.leaf(t, b) else {
                continue;
            };
            if leaf.start(b) == b || after(self.access(leaf.desc)) == self.access(leaf.desc) {
                continue;
            }
            if leaf.level == 1 {
                add((1, b & !((1 << 30) - 1)));
            }
            if !b.is_multiple_of(1 << 21) {
                add((2, b & !((1 << 21) - 1)));
            }
        }

        let mut pages = [0u64; 4];
        for i in 0..n {
            match t.alloc() {
                Some(pa) => pages[i] = pa,
                None => {
                    for &pa in &pages[..i] {
                        t.free(pa);
                    }
                    return Err(Error::OutOfMemory);
                }
            }
        }
        // Level-1 splits first: a level-2 split works on a block one of them made.
        let mut next = 0;
        for level in [1, 2] {
            for &(l, start) in splits[..n].iter().flatten() {
                if l == level {
                    self.split(t, start, level, pages[next]);
                    next += 1;
                }
            }
        }

        let mut changed = false;
        let mut va = base;
        while va < end {
            let leaf = self
                .leaf(t, va)
                .expect("checked mapped above, and splitting keeps it so");
            let new = self.with_access(leaf.desc, after(self.access(leaf.desc)));
            if new != leaf.desc {
                t.table(leaf.table)[leaf.index] = new;
                changed = true;
            }
            va = leaf.start(va) + leaf.size();
        }
        if changed {
            t.flush(base, end - base);
        }
        Ok(())
    }

    /// Replace the level-`level` block at `start` with a table of entries one level down that
    /// map the same memory with the same attributes, built in `page`.
    fn split(&self, t: &mut impl Tables, start: u64, level: usize, page: u64) {
        let leaf = self.leaf(t, start).expect("a block to split is mapped");
        debug_assert_eq!(leaf.level, level);
        let child = level + 1;
        let kind = if child == 3 { TABLE | VALID } else { VALID };
        let attrs = leaf.desc & ATTRS;
        let base = leaf.desc & OA & !((1 << shift(level)) - 1);
        let entries = t.table(page);
        for (i, e) in entries.iter_mut().enumerate() {
            *e = (base + ((i as u64) << shift(child))) | attrs | kind;
        }
        t.replace_live(leaf.table, leaf.index, page | TABLE | VALID);
    }
}
