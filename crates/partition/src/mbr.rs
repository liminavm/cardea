// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Legacy MBR partition tables (UEFI 2.10 §5.2.1) with extended partitions: each extended
//! partition holds a chain of EBRs whose first entry is a logical partition (relative to that
//! EBR) and whose second entry links to the next EBR (relative to the start of the outermost
//! extended partition).

use alloc::vec::Vec;

use crate::{
    BlockRead, Error, MBR_TYPE_PCAT, MbrPartition, Partition, PartitionKind, PartitionTable,
    SIGNATURE_TYPE_MBR, TableKind, le32, read_block,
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
    let mut signature = [0u8; 16];
    signature[..4].copy_from_slice(&disk_signature.to_le_bytes());
    let num_blocks = disk.num_blocks();
    let entries: [Entry; 4] = core::array::from_fn(|i| entry(block0, i));

    // As edk2's PartitionValidMbr: one impossible primary entry means this is not a partition
    // table, and a table with no entries is not one either.
    let mut found = false;
    for (i, e) in entries.iter().enumerate() {
        if !e.used() {
            continue;
        }
        let end = e.start as u64 + e.size as u64;
        if e.start == 0 || end > num_blocks {
            return Ok(none);
        }
        for other in &entries[i + 1..] {
            if other.used() && overlaps(e, other) {
                return Ok(none);
            }
        }
        found = true;
    }
    if !found {
        return Ok(none);
    }

    let make = |number: u32, start: u64, size: u64, e: &Entry, logical: bool| Partition {
        number,
        start_lba: start,
        num_blocks: size,
        mbr_type: MBR_TYPE_PCAT,
        signature_type: SIGNATURE_TYPE_MBR,
        signature,
        kind: PartitionKind::Mbr(MbrPartition {
            os_type: e.os_type,
            bootable: e.boot == 0x80,
            logical,
        }),
    };

    let mut partitions = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        // A protective entry that did not make this a GPT (as edk2: the guard of a GPT
        // with no partitions) spans the GPT structures and is not a partition.
        if e.used() && !is_extended(e.os_type) && e.os_type != PROTECTIVE {
            partitions.push(make(i as u32 + 1, e.start as u64, e.size as u64, e, false));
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
                    partitions.push(make(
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

fn overlaps(a: &Entry, b: &Entry) -> bool {
    let (a0, a1) = (a.start as u64, a.start as u64 + a.size as u64);
    let (b0, b1) = (b.start as u64, b.start as u64 + b.size as u64);
    a0 < b1 && b0 < a1
}
