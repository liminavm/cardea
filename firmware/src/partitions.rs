// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Partitions of the firmware's disks as child BlockIo handles. Which tables are tried, and in
//! what order (GPT, then El Torito, then MBR, as edk2's PartitionDxe), is `cardea_partition`'s;
//! this module publishes what it found.

#![forbid(unsafe_code)]

use core::num::NonZeroU64;

use cardea_fallible::try_vec;

use cardea_blockdev::Key;
use cardea_partition::{BlockRead, MediaNode, Partition, TableKind};
use r_efi::efi::Handle;

use crate::block::{self, DEVICES, Interfaces};
use crate::efi::devpath::{self, DevicePath};
use crate::{fs, tcg};

/// A device as the partition scanner reads it.
struct Reader(Key);

impl BlockRead for Reader {
    fn block_size(&self) -> u32 {
        DEVICES.with(|d| d.media(self.0).block_size())
    }
    fn num_blocks(&self) -> u64 {
        DEVICES.with(|d| d.media(self.0).blocks().get())
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_partition::IoError> {
        DEVICES
            .with(|d| d.read(self.0, lba, buf))
            .map_err(|_| cardea_partition::IoError::Device)
    }
}

/// Discover a disk's partitions, publish them, and mount the file systems on them (or on the
/// disk itself when it has no partition table), as edk2's PartitionDxe and FatDxe do.
pub fn connect(disk: Key) {
    let Ok(table) = cardea_partition::scan(&mut Reader(disk)) else {
        fs::probe(disk);
        return;
    };
    if table.partitions.is_empty() {
        fs::probe(disk);
        return;
    }
    let gpt = matches!(table.kind, TableKind::Gpt { .. });
    DEVICES.with(|d| d.payload_mut(disk).gpt = gpt);
    for p in &table.partitions {
        if let Some(c) = child(p).and_then(|c| publish(disk, c)) {
            fs::probe(c);
        }
    }
}

/// A partition's place and path node; None without the memory for the node.
fn child(p: &Partition) -> Option<Child> {
    let node = match p.media_node() {
        MediaNode::HardDrive {
            mbr_type,
            signature_type,
            signature,
        } => DevicePath::new().and_then(|d| {
            d.hard_drive(&devpath::HardDrive {
                number: p.number(),
                start: p.start_lba(),
                size: p.num_blocks(),
                signature,
                mbr_type,
                signature_type,
            })
        }),
        MediaNode::CdRom { boot_entry } => {
            let mut data = [0u8; 20];
            data[..4].copy_from_slice(&boot_entry.to_le_bytes());
            data[4..12].copy_from_slice(&p.start_lba().to_le_bytes());
            data[12..].copy_from_slice(&p.num_blocks().to_le_bytes());
            DevicePath::new().and_then(|d| d.node(devpath::TYPE_MEDIA, MEDIA_CDROM, &data))
        }
    };
    Some(Child {
        start: p.start_lba(),
        blocks: p.blocks(),
        node: node.ok()?,
    })
}

/// Measure the GPT of the disk under the file system on `device` (PCR 5, once per boot).
pub fn measure_gpt_of(device: Handle) {
    let Some(parent) = fs::block_device(device).and_then(|k| DEVICES.with(|d| d.parent(k))) else {
        return;
    };
    if !DEVICES.with(|d| d.payload(parent).gpt) {
        return;
    }
    let bs = DEVICES.with(|d| d.media(parent).block_size()) as usize;
    let Ok(mut header) = try_vec(0u8, bs) else {
        return;
    };
    if DEVICES.with(|d| d.read(parent, 1, &mut header)).is_err() {
        return;
    }
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap_or_default());
    let count = u32::from_le_bytes(header[80..84].try_into().unwrap_or_default()) as usize;
    let size = u32::from_le_bytes(header[84..88].try_into().unwrap_or_default()) as usize;
    let Some(bytes) = count.checked_mul(size).filter(|&n| n > 0 && n <= 1 << 20) else {
        return;
    };
    let Ok(mut entries) = try_vec(0u8, bytes.div_ceil(bs) * bs) else {
        return;
    };
    if DEVICES
        .with(|d| d.read(parent, entries_lba, &mut entries))
        .is_err()
    {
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

/// Publish a child BlockIo for a partition of `parent`; None when it does not lie inside it or
/// there is no memory for it.
pub fn publish(parent: Key, child: Child) -> Option<Key> {
    let k = DEVICES.with(|d| {
        let path = d
            .payload(parent)
            .path
            .try_clone()
            .and_then(|p| p.append(child.node.as_bytes()))
            .ok()?;
        d.add_partition(parent, child.start, child.blocks, Interfaces::new(path))
            .ok()
    });
    let k = k?;
    block::install(k).ok()?;
    Some(k)
}
