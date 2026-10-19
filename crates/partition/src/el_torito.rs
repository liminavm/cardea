// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! El Torito (the "El Torito" Bootable CD-ROM Format Specification 1.0): every bootable entry
//! of the boot catalog's first block, read as edk2's `ElTorito.c` reads it, so the CD-ROM
//! device paths match edk2's. The disk is hostile: every field is bounded before it is used,
//! and a malformed catalog yields no entries rather than an error, as in edk2.

#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "boot-time: a disk is scanned when it is connected, before any image runs"
)]
use alloc::vec;
use alloc::vec::Vec;

use crate::{BlockRead, ElToritoEntry, Partition, PartitionKind, le16, le32};

const CD_BLOCK: u64 = 2048;
/// The volume descriptor set starts at 32 KiB (ISO 9660 §6.2.1).
const FIRST_DESCRIPTOR: u64 = 16;
/// A descriptor set has a handful of descriptors and ends with a terminator; a disk made of
/// descriptors is not read to its end.
const MAX_DESCRIPTORS: u64 = 256;
/// The header ID of a bootable entry.
const BOOTABLE: u8 = 0x88;

/// The bootable entries of `disk`'s boot catalog, in catalog order; empty when the disk
/// holds no readable El Torito volume descriptor or catalog.
pub(crate) fn scan<D: BlockRead + ?Sized>(disk: &mut D) -> Vec<Partition> {
    let bs = disk.block_size() as u64;
    let num_blocks = disk.num_blocks();
    let mut out = Vec::new();
    if bs == 0 || !CD_BLOCK.is_multiple_of(bs) {
        return out;
    }
    let per_cd = CD_BLOCK / bs;
    let mut vol_space = 0u64;
    let mut desc = vec![0u8; CD_BLOCK as usize];
    for cd_lba in FIRST_DESCRIPTOR..FIRST_DESCRIPTOR + MAX_DESCRIPTORS {
        let lba = cd_lba * per_cd;
        if lba + per_cd > num_blocks || disk.read_blocks(lba, &mut desc).is_err() {
            break;
        }
        if desc[0] == 0xff || &desc[1..6] != b"CD001" {
            break;
        }
        if desc[0] == 1 {
            vol_space = le32(&desc, 80) as u64;
        }
        if &desc[7..30] != b"EL TORITO SPECIFICATION" {
            continue;
        }
        let catalog_lba = le32(&desc, 71) as u64 * per_cd;
        if catalog_lba >= num_blocks {
            continue;
        }
        let mut cat = vec![0u8; bs as usize];
        if disk.read_blocks(catalog_lba, &mut cat).is_err() {
            continue;
        }
        // The validation entry: header ID 1, key bytes 55 AA, words summing to zero.
        let sum = (0..16).fold(0u16, |a, i| a.wrapping_add(le16(&cat, i * 2)));
        if cat[0] != 1 || cat[30] != 0x55 || cat[31] != 0xaa || sum != 0 {
            continue;
        }
        let mut boot_entry = 1u32;
        for (index, e) in cat.as_chunks::<32>().0.iter().enumerate().skip(1) {
            let lba = le32(e, 8) as u64;
            if e[0] != BOOTABLE || lba == 0 {
                continue;
            }
            let mut sectors = le16(e, 6) as u64;
            let mut sub_block = 512u64;
            match e[1] & 0x0f {
                0 => sub_block = bs,
                4 => {}
                1 => sectors = 0x50 * 0x02 * 0x0f,
                2 => sectors = 0x50 * 0x02 * 0x12,
                3 => sectors = 0x50 * 0x02 * 0x24,
                _ => {
                    sectors = 0;
                    sub_block = bs;
                }
            }
            let entry = if index == 1 { 0 } else { boot_entry };
            boot_entry = entry + 1;
            let start = lba * per_cd;
            let size = if sectors < 2 {
                // The image runs to the end of the volume (or of the disk, when the volume
                // claims more than the disk holds); an image starting past the disk has no
                // size at all.
                if vol_space * per_cd > num_blocks {
                    num_blocks.saturating_sub(start)
                } else {
                    vol_space.saturating_sub(lba) * per_cd
                }
            } else {
                (sectors * per_cd * sub_block).div_ceil(bs)
            };
            if size == 0 || start.checked_add(size).is_none_or(|end| end > num_blocks) {
                continue;
            }
            if let Some(p) = Partition::new(
                entry + 1,
                start,
                size,
                PartitionKind::ElTorito(ElToritoEntry { boot_entry: entry }),
            ) {
                out.push(p);
            }
        }
    }
    out
}
