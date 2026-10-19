// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Partitions of the firmware's disks as child BlockIo handles. Which tables are tried, and in
//! what order (GPT, then El Torito, then MBR, as edk2's PartitionDxe), is `cardea_partition`'s;
//! this module publishes what it found.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "a partition reads through its parent device's raw pointer until devices have one \
              owner"
)]

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use cardea_partition::{BlockRead, MediaNode, Partition, TableKind};
use r_efi::efi::Handle;
use r_efi::protocols::block_io;

use crate::block::{self, Backend, BlockDevice};
use crate::efi::devpath::{self, DevicePath};
use crate::{fs, tcg};

struct Reader(*mut BlockDevice);

impl BlockRead for Reader {
    fn block_size(&self) -> u32 {
        unsafe { (*self.0).block_size() }
    }
    fn num_blocks(&self) -> u64 {
        unsafe { (*self.0).blocks() }
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_partition::IoError> {
        unsafe { (*self.0).read(lba, buf) }.map_err(|_| cardea_partition::IoError::Device)
    }
}

/// Discover a disk's partitions, publish them, and mount the file systems on them (or on the
/// disk itself when it has no partition table), as edk2's PartitionDxe and FatDxe do.
pub fn connect(disk: *mut BlockDevice) {
    let Ok(table) = cardea_partition::scan(&mut Reader(disk)) else {
        fs::probe(disk);
        return;
    };
    if table.partitions.is_empty() {
        fs::probe(disk);
        return;
    }
    unsafe { (*disk).gpt = matches!(table.kind, TableKind::Gpt { .. }) };
    for p in &table.partitions {
        let c = publish(disk, child(p));
        fs::probe(c);
    }
}

fn child(p: &Partition) -> Child {
    let node = match p.media_node() {
        MediaNode::HardDrive {
            mbr_type,
            signature_type,
            signature,
        } => DevicePath::new().hard_drive(&devpath::HardDrive {
            number: p.number(),
            start: p.start_lba(),
            size: p.num_blocks(),
            signature,
            mbr_type,
            signature_type,
        }),
        MediaNode::CdRom { boot_entry } => {
            let mut data = Vec::with_capacity(20);
            data.extend_from_slice(&boot_entry.to_le_bytes());
            data.extend_from_slice(&p.start_lba().to_le_bytes());
            data.extend_from_slice(&p.num_blocks().to_le_bytes());
            DevicePath::new().node(devpath::TYPE_MEDIA, MEDIA_CDROM, &data)
        }
    };
    Child {
        start: p.start_lba(),
        blocks: p.blocks(),
        node,
    }
}

/// Measure the GPT of the disk under the file system on `device` (PCR 5, once per boot).
pub fn measure_gpt_of(device: Handle) {
    let Some(dev) = fs::block_device(device) else {
        return;
    };
    let Backend::Partition { parent, .. } = (unsafe { &(*dev).backend }) else {
        return;
    };
    let parent = *parent;
    if !unsafe { (*parent).gpt } {
        return;
    }
    let p = unsafe { &mut *parent };
    let bs = p.block_size() as usize;
    let mut header = vec![0u8; bs];
    if p.read(1, &mut header).is_err() {
        return;
    }
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap_or_default());
    let count = u32::from_le_bytes(header[80..84].try_into().unwrap_or_default()) as usize;
    let size = u32::from_le_bytes(header[84..88].try_into().unwrap_or_default()) as usize;
    let Some(bytes) = count.checked_mul(size).filter(|&n| n > 0 && n <= 1 << 20) else {
        return;
    };
    let mut entries = vec![0u8; bytes.div_ceil(bs) * bs];
    if p.read(entries_lba, &mut entries).is_err() {
        return;
    }
    tcg::measure_gpt(&header, &entries[..bytes]);
}

const MEDIA_CDROM: u8 = 2;

/// A child partition to publish: where it starts and how long it is (in the parent's blocks),
/// and the device path node that names it.
pub struct Child {
    pub start: u64,
    pub blocks: NonZeroU64,
    pub node: DevicePath,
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
        last_block: child.blocks.get() - 1,
        lowest_aligned_lba: 0,
        logical_blocks_per_physical_block: 1,
        optimal_transfer_length_granularity: 0,
    };
    let path = p.path.clone().append(child.node.as_bytes());
    block::publish(
        Backend::Partition {
            parent,
            start: child.start,
        },
        media,
        path,
    )
}
