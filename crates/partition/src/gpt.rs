// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! GUID Partition Tables (UEFI 2.10 §5.3): header and entry-array validation (§5.3.2) with
//! fallback to the backup header in the last block.

#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "boot-time: a disk is scanned when it is connected, before any image runs"
)]
use alloc::vec;
use alloc::vec::Vec;

use crate::{
    BlockRead, Error, GptPartition, Guid, Partition, PartitionKind, PartitionTable, TableKind,
    crc32, le16, le32, le64, read_block,
};

const SIGNATURE: &[u8; 8] = b"EFI PART";
const MIN_HEADER_SIZE: u32 = 92;
/// A hostile header must not make us allocate without bound. Real tables are 16 KiB; 1 MiB
/// leaves room for any sane layout (e.g. 4096 entries of 256 bytes).
const MAX_ARRAY_BYTES: u64 = 1 << 20;

struct Header {
    first_usable: u64,
    last_usable: u64,
    disk_guid: Guid,
    entries_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc: u32,
}

impl Header {
    fn array_bytes(&self) -> u64 {
        self.num_entries as u64 * self.entry_size as u64
    }
}

/// Parse and validate the header stored at `lba`, then read its entry array.
fn load<D: BlockRead + ?Sized>(disk: &mut D, lba: u64) -> Result<Option<(Header, Vec<u8>)>, Error> {
    let bs = disk.block_size() as u64;
    let num_blocks = disk.num_blocks();
    if lba == 0 || lba >= num_blocks {
        return Ok(None);
    }
    let mut block = read_block(disk, lba)?;
    if &block[..8] != SIGNATURE {
        return Ok(None);
    }
    let header_size = le32(&block, 12);
    if header_size < MIN_HEADER_SIZE || header_size as u64 > bs {
        return Ok(None);
    }
    let stored_crc = le32(&block, 16);
    block[16..20].fill(0);
    if crc32(&block[..header_size as usize]) != stored_crc {
        return Ok(None);
    }
    if le64(&block, 24) != lba {
        return Ok(None);
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&block[56..72]);
    let h = Header {
        first_usable: le64(&block, 40),
        last_usable: le64(&block, 48),
        disk_guid: Guid(guid),
        entries_lba: le64(&block, 72),
        num_entries: le32(&block, 80),
        entry_size: le32(&block, 84),
        entries_crc: le32(&block, 88),
    };
    let Some(array_blocks) = validate(&h, lba, bs, num_blocks) else {
        return Ok(None);
    };
    let mut array = vec![0u8; (array_blocks * bs) as usize];
    if !array.is_empty() {
        disk.read_blocks(h.entries_lba, &mut array)?;
    }
    array.truncate(h.array_bytes() as usize);
    if crc32(&array) != h.entries_crc {
        return Ok(None);
    }
    Ok(Some((h, array)))
}

/// What a header at `lba` must satisfy before its entry array is read (UEFI 2.10 §5.3.2 and
/// what keeps the reads inside the disk): entries of a sane size, an array of bounded length
/// lying inside the disk, outside the header's block and outside the usable range, and a
/// usable range inside the disk that excludes the header. Returns the array's length in
/// blocks. `bs` is a power of two of at least 512.
fn validate(h: &Header, lba: u64, bs: u64, num_blocks: u64) -> Option<u64> {
    if h.entry_size < 128 || !h.entry_size.is_power_of_two() || h.array_bytes() > MAX_ARRAY_BYTES {
        return None;
    }
    let usable_ok = h.first_usable >= 2
        && h.first_usable <= h.last_usable
        && h.last_usable < num_blocks
        && !(h.first_usable <= lba && lba <= h.last_usable);
    if !usable_ok {
        return None;
    }
    let array_blocks = h.array_bytes().div_ceil(bs);
    let array_end = h.entries_lba.checked_add(array_blocks)?;
    let array_ok = h.entries_lba != 0
        && array_end <= num_blocks
        && !(h.entries_lba <= lba && lba < array_end)
        && (array_end <= h.first_usable || h.entries_lba > h.last_usable);
    if !array_ok {
        return None;
    }
    Some(array_blocks)
}

pub(crate) fn scan<D: BlockRead + ?Sized>(disk: &mut D) -> Result<PartitionTable, Error> {
    let last = disk.num_blocks() - 1;
    let (header, array, used_backup) = match load(disk, 1)? {
        Some((h, a)) => (h, a, false),
        None => match load(disk, last)? {
            Some((h, a)) => (h, a, true),
            None => return Err(Error::CorruptGpt),
        },
    };
    let es = header.entry_size as usize;
    let mut candidates: Vec<Partition> = Vec::new();
    for (index, raw) in array.chunks_exact(es).enumerate() {
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&raw[0..16]);
        let type_guid = Guid(type_guid);
        if type_guid.is_zero() {
            continue;
        }
        let mut unique = [0u8; 16];
        unique.copy_from_slice(&raw[16..32]);
        let start = le64(raw, 32);
        let end = le64(raw, 40);
        if start > end || start < header.first_usable || end > header.last_usable {
            continue;
        }
        let mut raw_name = [0u16; 36];
        for (i, c) in raw_name.iter_mut().enumerate() {
            *c = le16(raw, 56 + i * 2);
        }
        // `start <= end < num_blocks`, so the length is at least 1 and the end fits.
        if let Some(p) = Partition::new(
            index as u32 + 1,
            start,
            end - start + 1,
            PartitionKind::Gpt(GptPartition {
                type_guid,
                unique_guid: Guid(unique),
                attributes: le64(raw, 48),
                raw_name,
            }),
        ) {
            candidates.push(p);
        }
    }

    // As edk2: both members of an overlapping pair are dropped, since neither can be trusted.
    let mut overlapping = vec![false; candidates.len()];
    for i in 0..candidates.len() {
        for j in i + 1..candidates.len() {
            let (a, b) = (&candidates[i], &candidates[j]);
            if a.start_lba() <= b.end_lba() && b.start_lba() <= a.end_lba() {
                overlapping[i] = true;
                overlapping[j] = true;
            }
        }
    }
    let partitions = candidates
        .into_iter()
        .zip(overlapping)
        .filter(|(_, o)| !o)
        .map(|(p, _)| p)
        .collect();

    Ok(PartitionTable {
        kind: TableKind::Gpt {
            disk_guid: header.disk_guid,
            used_backup,
        },
        partitions,
    })
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every header, block size and disk: a header `validate` accepts has a usable range
    /// inside the disk that excludes the header's block, and an entry array of at most
    /// `MAX_ARRAY_BYTES` lying inside the disk, outside the header's block and outside the
    /// usable range, so reading it and the partitions it names stay on the disk.
    #[kani::proof]
    fn accepted_headers_are_sane() {
        let h = Header {
            first_usable: kani::any(),
            last_usable: kani::any(),
            disk_guid: Guid::ZERO,
            entries_lba: kani::any(),
            num_entries: kani::any(),
            entry_size: kani::any(),
            entries_crc: 0,
        };
        let lba: u64 = kani::any();
        let num_blocks: u64 = kani::any();
        let bs: u64 = kani::any();
        kani::assume((512..=1 << 20).contains(&bs) && bs.is_power_of_two());
        kani::assume(lba != 0 && lba < num_blocks);
        let Some(array_blocks) = validate(&h, lba, bs, num_blocks) else {
            return;
        };
        assert!(h.array_bytes() <= MAX_ARRAY_BYTES);
        assert!(array_blocks * bs < MAX_ARRAY_BYTES + bs);
        assert!(2 <= h.first_usable && h.first_usable <= h.last_usable);
        assert!(h.last_usable < num_blocks);
        assert!(lba < h.first_usable || lba > h.last_usable);
        let end = h.entries_lba.checked_add(array_blocks).unwrap();
        assert!(h.entries_lba != 0 && end <= num_blocks);
        assert!(lba < h.entries_lba || lba >= end);
        assert!(end <= h.first_usable || h.entries_lba > h.last_usable);
    }
}
