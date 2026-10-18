// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Partitions of the firmware's disks as child BlockIo handles, in edk2 PartitionDxe's order:
//! GPT, then El Torito (an installer ISO's boot images), then MBR.

use alloc::vec;
use alloc::vec::Vec;

use r_efi::protocols::block_io;

use crate::block::{self, Backend, BlockDevice};
use crate::efi::devpath::{self, DevicePath};

const MEDIA_CDROM: u8 = 2;
const CD_BLOCK: u64 = 2048;

/// A child partition to publish: where it starts and how long it is (in the parent's blocks),
/// and the device path node that names it.
pub struct Child {
    pub start: u64,
    pub blocks: u64,
    pub node: DevicePath,
}

/// El Torito (the "El Torito" Bootable CD-ROM Format Specification 1.0): every bootable entry
/// of the boot catalog's first block, as edk2's ElTorito.c reads it, so the CD-ROM device paths
/// match edk2's.
pub fn el_torito(dev: &mut BlockDevice) -> Vec<Child> {
    let bs = dev.block_size() as u64;
    if CD_BLOCK % bs != 0 {
        return Vec::new();
    }
    let per_cd = CD_BLOCK / bs;
    let mut out = Vec::new();
    let mut vol_space = 0u64;
    let mut desc = vec![0u8; CD_BLOCK as usize];
    let mut offset = 32 * 1024u64;
    while offset + CD_BLOCK <= dev.blocks() * bs {
        if dev.read_bytes(offset, &mut desc).is_err() {
            break;
        }
        offset += CD_BLOCK;
        if desc[0] == 0xff || &desc[1..6] != b"CD001" {
            break;
        }
        if desc[0] == 1 {
            vol_space = u32::from_le_bytes([desc[80], desc[81], desc[82], desc[83]]) as u64;
        }
        if &desc[7..30] != b"EL TORITO SPECIFICATION" {
            continue;
        }
        let catalog_lba = u32::from_le_bytes([desc[71], desc[72], desc[73], desc[74]]) as u64;
        if catalog_lba * per_cd > dev.media.last_block {
            continue;
        }
        let mut cat = vec![0u8; bs as usize];
        if dev.read_bytes(catalog_lba * CD_BLOCK, &mut cat).is_err() {
            continue;
        }
        // The validation entry: header ID 1, key bytes 55 AA, words summing to zero.
        let sum = cat[..32]
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0u16, |a, w| a.wrapping_add(u16::from_le_bytes(*w)));
        if cat[0] != 1 || cat[30] != 0x55 || cat[31] != 0xaa || sum != 0 {
            continue;
        }
        let mut boot_entry = 1u32;
        for (index, e) in cat.as_chunks::<32>().0.iter().enumerate().skip(1) {
            let lba = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
            if e[0] != 0x88 || lba == 0 {
                continue;
            }
            let mut sectors = u16::from_le_bytes([e[6], e[7]]) as u64;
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
                if vol_space * per_cd > dev.media.last_block + 1 {
                    dev.media.last_block - start + 1
                } else {
                    (vol_space.saturating_sub(lba)) * per_cd
                }
            } else {
                (sectors * per_cd * sub_block).div_ceil(bs)
            };
            if size == 0 || start + size > dev.blocks() {
                continue;
            }
            let mut data = Vec::with_capacity(20);
            data.extend_from_slice(&entry.to_le_bytes());
            data.extend_from_slice(&start.to_le_bytes());
            data.extend_from_slice(&size.to_le_bytes());
            out.push(Child {
                start,
                blocks: size,
                node: DevicePath::new().node(devpath::TYPE_MEDIA, MEDIA_CDROM, &data),
            });
        }
    }
    out
}

/// Publish a child BlockIo for a partition of `parent`.
pub fn publish(parent: *mut BlockDevice, child: Child) -> *mut BlockDevice {
    let p = unsafe { &*parent };
    let media = block_io::Media {
        media_id: p.media.media_id,
        removable_media: p.media.removable_media,
        media_present: true,
        logical_partition: true,
        read_only: p.media.read_only,
        write_caching: false,
        block_size: p.media.block_size,
        io_align: 0,
        last_block: child.blocks - 1,
        lowest_aligned_lba: 0,
        logical_blocks_per_physical_block: 1,
        optimal_transfer_length_granularity: 0,
    };
    let path = DevicePath(p.path.0.clone()).append(&child.node.0);
    block::publish(
        Backend::Partition {
            parent,
            start: child.start,
        },
        media,
        path,
    )
}
