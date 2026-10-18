// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The PCR a measurement names. A PC Client TPM has 24 (PFP §2.3.4), so an index above 23 is
//! not a PCR, and nothing past the boundary that validated it carries a bare integer.

/// A PCR index in `0..=23`, built only through [`PcrIndex::new`] (an untrusted value) or
/// [`PcrIndex::literal`] (a firmware constant).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PcrIndex(u8);

impl PcrIndex {
    /// The highest PCR index (edk2's `MAX_PCR_INDEX`).
    pub const MAX: u32 = 23;
    /// How many PCRs there are.
    pub const COUNT: usize = 24;

    /// `index` as a PCR, or `None` above 23: the check every untrusted index goes through.
    pub const fn new(index: u32) -> Option<PcrIndex> {
        if index <= Self::MAX {
            Some(PcrIndex(index as u8))
        } else {
            None
        }
    }

    /// A PCR the firmware names itself. An index above 23 is a firmware bug, and in a constant
    /// a compile error.
    pub const fn literal(index: u8) -> PcrIndex {
        assert!(index <= 23, "PCR index above 23");
        PcrIndex(index)
    }

    pub const fn get(self) -> u32 {
        self.0 as u32
    }

    /// The index as a position in a 24-entry table.
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// Every PCR, in order.
    pub fn all() -> impl Iterator<Item = PcrIndex> {
        (0..=23u8).map(PcrIndex)
    }
}

impl core::fmt::Display for PcrIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_0_to_23_are_pcrs() {
        assert_eq!(PcrIndex::new(0), Some(PcrIndex::literal(0)));
        assert_eq!(PcrIndex::new(23).map(PcrIndex::get), Some(23));
        assert_eq!(PcrIndex::new(24), None);
        assert_eq!(PcrIndex::new(u32::MAX), None);
        assert_eq!(PcrIndex::all().count(), PcrIndex::COUNT);
        assert_eq!(PcrIndex::literal(7).index(), 7);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `new` accepts exactly the indices below 24, and what it accepts round-trips.
    #[kani::proof]
    fn new_accepts_exactly_the_24_pcrs() {
        let i: u32 = kani::any();
        match PcrIndex::new(i) {
            Some(p) => {
                assert!(i <= 23);
                assert_eq!(p.get(), i);
                assert!(p.index() < PcrIndex::COUNT);
            }
            None => assert!(i > 23),
        }
    }
}
