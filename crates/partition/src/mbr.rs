// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Legacy MBR partition tables (UEFI 2.10 §5.2.1) with extended partitions: each extended
//! partition holds a chain of EBRs whose first entry is a logical partition (relative to that
//! EBR) and whose second entry links to the next EBR (relative to the start of the outermost
//! extended partition).

#![expect(
    clippy::disallowed_methods,
    reason = "boot-time: a disk is scanned when it is connected, before any image runs"
)]
use alloc::vec::Vec;

use crate::{
    BlockRead, Error, MbrPartition, Partition, PartitionKind, PartitionTable, TableKind, le32,
    read_block,
};

const ENTRY_OFFSET: usize = 446;
const PROTECTIVE: u8 = 0xEE;
/// Bounds the EBR walk: the chain must also strictly advance, so this only caps work on an
/// adversarial disk with a very long chain.
const MAX_LOGICAL: usize = 128;

#[derive(Clone, Copy)]
struct Entry {
    boot: u8,
    os_type: u8,
    start: u32,
    size: u32,
}

fn entry(block: &[u8], i: usize) -> Entry {
    let o = ENTRY_OFFSET + i * 16;
    Entry {
        boot: block[o],
        os_type: block[o + 4],
        start: le32(block, o + 8),
        size: le32(block, o + 12),
    }
}

impl Entry {
    fn used(&self) -> bool {
        self.os_type != 0 && self.size != 0
    }
}

/// The container types whose EBR chain edk2 walks (`EXTENDED_DOS_PARTITION`,
/// `EXTENDED_WINDOWS_PARTITION`); Linux's `0x85` is published as a partition like any other.
fn is_extended(t: u8) -> bool {
    matches!(t, 0x05 | 0x0F)
}

fn has_signature(block: &[u8]) -> bool {
    block[510] == 0x55 && block[511] == 0xAA
}

pub(crate) enum Classified {
    NotMbr,
    Protective,
    Mbr,
}

pub(crate) fn classify(block0: &[u8]) -> Classified {
    if !has_signature(block0) {
        return Classified::NotMbr;
    }
    let entries: [Entry; 4] = core::array::from_fn(|i| entry(block0, i));
    // As edk2's PartitionInstallGptChildHandles: the protective entry starts at LBA 1 (UEFI
    // 2.10 §5.2.3); its boot indicator is not looked at. A filesystem's boot code where the
    // entries would be is told apart by the entry checks in `scan`, as edk2's
    // PartitionValidMbr does, not by the boot indicator bytes.
    if entries
        .iter()
        .any(|e| e.os_type == PROTECTIVE && e.start == 1)
    {
        return Classified::Protective;
    }
    Classified::Mbr
}

pub(crate) fn scan<D: BlockRead + ?Sized>(
    disk: &mut D,
    block0: &[u8],
) -> Result<PartitionTable, Error> {
    let none = PartitionTable {
        kind: TableKind::None,
        partitions: Vec::new(),
    };
    let disk_signature = le32(block0, 440);
    let num_blocks = disk.num_blocks();
    let entries: [Entry; 4] = core::array::from_fn(|i| entry(block0, i));
    if !valid_table(&entries, num_blocks) {
        return Ok(none);
    }

    // Every entry published has `size != 0` (`used`) and ends within the disk, so `new`
    // always succeeds.
    let make = |number: u32, start: u64, size: u64, e: &Entry, logical: bool| {
        Partition::new(
            number,
            start,
            size,
            PartitionKind::Mbr(MbrPartition {
                os_type: e.os_type,
                bootable: e.boot == 0x80,
                logical,
                disk_signature,
            }),
        )
    };

    let mut partitions = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        // A protective entry that did not make this a GPT (as edk2: the guard of a GPT
        // with no partitions) spans the GPT structures and is not a partition.
        if e.used() && !is_extended(e.os_type) && e.os_type != PROTECTIVE {
            partitions.extend(make(i as u32 + 1, e.start as u64, e.size as u64, e, false));
        }
    }

    let mut next_number = 5;
    for e in entries
        .iter()
        .filter(|e| e.used() && is_extended(e.os_type))
    {
        let ext_start = e.start as u64;
        let ext_end = ext_start + e.size as u64;
        let mut ebr_lba = ext_start;
        for _ in 0..MAX_LOGICAL {
            // An unreadable EBR ends this chain and keeps what was found, as edk2 does; the
            // primaries (an ESP among them) do not depend on the extended partition's sectors.
            let Ok(ebr) = read_block(disk, ebr_lba) else {
                break;
            };
            if !has_signature(&ebr) {
                break;
            }
            let logical = entry(&ebr, 0);
            if logical.used() && !is_extended(logical.os_type) {
                let start = ebr_lba + logical.start as u64;
                let end = start + logical.size as u64;
                if logical.start != 0 && end <= ext_end {
                    partitions.extend(make(
                        next_number,
                        start,
                        logical.size as u64,
                        &logical,
                        true,
                    ));
                    next_number += 1;
                }
            }
            let link = entry(&ebr, 1);
            if !link.used() || !is_extended(link.os_type) {
                break;
            }
            let next = ext_start + link.start as u64;
            // Requiring the chain to move forward rules out cycles.
            if next <= ebr_lba || next >= ext_end {
                break;
            }
            ebr_lba = next;
        }
    }

    Ok(PartitionTable {
        kind: TableKind::Mbr { disk_signature },
        partitions,
    })
}

/// As edk2's PartitionValidMbr: one impossible primary entry (starting at 0, running past the
/// disk, or overlapping another) means this is not a partition table, and a table with no
/// entries is not one either.
fn valid_table(entries: &[Entry; 4], num_blocks: u64) -> bool {
    let mut found = false;
    for (i, e) in entries.iter().enumerate() {
        if !e.used() {
            continue;
        }
        let end = e.start as u64 + e.size as u64;
        if e.start == 0 || end > num_blocks {
            return false;
        }
        for other in &entries[i + 1..] {
            if other.used() && overlaps(e, other) {
                return false;
            }
        }
        found = true;
    }
    found
}

fn overlaps(a: &Entry, b: &Entry) -> bool {
    let (a0, a1) = (a.start as u64, a.start as u64 + a.size as u64);
    let (b0, b1) = (b.start as u64, b.start as u64 + b.size as u64);
    a0 < b1 && b0 < a1
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_entry() -> Entry {
        Entry {
            boot: kani::any(),
            os_type: kani::any(),
            start: kani::any(),
            size: kani::any(),
        }
    }

    /// For every table of four entries and every disk: a table `valid_table` accepts has at
    /// least one entry in use, every entry in use starts after block 0 and ends on the disk,
    /// and no two entries in use share a block.
    #[kani::proof]
    #[kani::unwind(5)]
    fn accepted_tables_lie_on_the_disk() {
        let entries = [any_entry(), any_entry(), any_entry(), any_entry()];
        let num_blocks: u64 = kani::any();
        if !valid_table(&entries, num_blocks) {
            return;
        }
        assert!(entries.iter().any(|e| e.used()));
        for (i, e) in entries.iter().enumerate() {
            if !e.used() {
                continue;
            }
            assert!(e.start != 0);
            assert!(e.start as u64 + e.size as u64 <= num_blocks);
            for (j, o) in entries.iter().enumerate() {
                if i != j && o.used() {
                    assert!(!overlaps(e, o));
                }
            }
        }
    }

    /// For every first block: it is protective only when an entry of type `0xEE` starts at
    /// LBA 1, and never without the boot signature.
    #[kani::proof]
    #[kani::unwind(5)]
    fn protective_means_an_ee_entry_at_lba_1() {
        let block: [u8; 512] = kani::any();
        match classify(&block) {
            Classified::NotMbr => assert!(!has_signature(&block)),
            Classified::Protective => {
                assert!(has_signature(&block));
                assert!((0..4).any(|i| {
                    let e = entry(&block, i);
                    e.os_type == PROTECTIVE && e.start == 1
                }));
            }
            Classified::Mbr => assert!(has_signature(&block)),
        }
    }
}
