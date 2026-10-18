// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Partition table discovery for UEFI block devices: GPT (UEFI 2.10 §5.3) and the legacy MBR
//! with extended/logical partitions (§5.2), producing everything a `HARDDRIVE_DEVICE_PATH`
//! node (§10.3.5.1) needs.
//!
//! The rules follow edk2's `PartitionDxe` where the specification leaves room: a protective or
//! hybrid MBR (an `0xEE` entry starting at LBA 1) means GPT; a GPT whose primary header or entry
//! array fails its CRC falls back to the backup at the end of the disk; GPT entries that are out
//! of the usable range or overlap another entry are skipped rather than failing the whole disk;
//! an MBR with an impossible entry is not treated as a partition table at all (so a FAT
//! "superfloppy" boot sector is not misread as one); an unreadable EBR ends its chain and keeps
//! the primaries.

#![no_std]

extern crate alloc;

mod crc32;
mod gpt;
mod mbr;

use alloc::vec::Vec;
use core::fmt;

pub use crc32::{Crc32, crc32};

/// A failed block read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// The device reported an error.
    Device,
    /// The request was outside the device or not a whole number of blocks.
    OutOfRange,
}

/// Read access to a block device, in units of its logical block.
pub trait BlockRead {
    /// Bytes per logical block: a power of two, at least 512.
    fn block_size(&self) -> u32;
    /// Number of logical blocks on the device.
    fn num_blocks(&self) -> u64;
    /// Read `buf.len() / block_size()` blocks starting at `lba`. `buf.len()` is a non-zero
    /// multiple of the block size.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError>;
}

impl<T: BlockRead + ?Sized> BlockRead for &mut T {
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }
    fn num_blocks(&self) -> u64 {
        (**self).num_blocks()
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        (**self).read_blocks(lba, buf)
    }
}

/// A disk held in memory, mostly for tests.
pub struct MemoryDisk<T> {
    data: T,
    block_size: u32,
}

impl<T: AsRef<[u8]>> MemoryDisk<T> {
    /// `data`'s length should be a multiple of `block_size`; a trailing partial block is not
    /// part of the disk.
    pub fn new(data: T, block_size: u32) -> Self {
        Self { data, block_size }
    }

    pub fn into_inner(self) -> T {
        self.data
    }
}

impl<T: AsRef<[u8]>> BlockRead for MemoryDisk<T> {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        (self.data.as_ref().len() / self.block_size as usize) as u64
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size as usize;
        if buf.is_empty() || !buf.len().is_multiple_of(bs) {
            return Err(IoError::OutOfRange);
        }
        let start = usize::try_from(lba)
            .ok()
            .and_then(|l| l.checked_mul(bs))
            .ok_or(IoError::OutOfRange)?;
        let end = start.checked_add(buf.len()).ok_or(IoError::OutOfRange)?;
        if end > self.num_blocks() as usize * bs {
            return Err(IoError::OutOfRange);
        }
        buf.copy_from_slice(&self.data.as_ref()[start..end]);
        Ok(())
    }
}

/// A GUID in its on-disk / `EFI_GUID` byte layout (first three fields little-endian).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub const ZERO: Guid = Guid([0; 16]);

    /// Build a GUID from the fields of its textual form `d1-d2-d3-d4[0..2]-d4[2..8]`.
    pub const fn from_fields(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = &self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]]),
            g[8],
            g[9],
            g[10],
            g[11],
            g[12],
            g[13],
            g[14],
            g[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The GPT partition type of an EFI System Partition.
pub const ESP_TYPE_GUID: Guid = Guid::from_fields(
    0xC12A_7328,
    0xF81F,
    0x11D2,
    [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
);

/// The MBR OS type of an EFI System Partition.
pub const ESP_MBR_TYPE: u8 = 0xEF;

/// `HARDDRIVE_DEVICE_PATH.MBRType` for a legacy MBR.
pub const MBR_TYPE_PCAT: u8 = 1;
/// `HARDDRIVE_DEVICE_PATH.MBRType` for a GPT.
pub const MBR_TYPE_GPT: u8 = 2;
/// `HARDDRIVE_DEVICE_PATH.SignatureType`: the 32-bit MBR disk signature.
pub const SIGNATURE_TYPE_MBR: u8 = 1;
/// `HARDDRIVE_DEVICE_PATH.SignatureType`: the GPT unique partition GUID.
pub const SIGNATURE_TYPE_GUID: u8 = 2;

/// GPT-specific details of a partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartition {
    pub type_guid: Guid,
    pub unique_guid: Guid,
    pub attributes: u64,
    /// The name as stored: UTF-16, NUL-padded. See [`GptPartition::name`].
    pub raw_name: [u16; 36],
}

impl GptPartition {
    /// The name up to its first NUL.
    pub fn name(&self) -> &[u16] {
        let end = self
            .raw_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.raw_name.len());
        &self.raw_name[..end]
    }
}

/// MBR-specific details of a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MbrPartition {
    pub os_type: u8,
    pub bootable: bool,
    /// A logical partition inside an extended partition.
    pub logical: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    Gpt(GptPartition),
    Mbr(MbrPartition),
}

/// One partition, with the fields of its `HARDDRIVE_DEVICE_PATH` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// UEFI numbering: GPT entry index + 1; MBR 1–4 for primaries by slot, 5+ for logicals
    /// in chain order.
    pub number: u32,
    pub start_lba: u64,
    pub num_blocks: u64,
    /// [`MBR_TYPE_PCAT`] or [`MBR_TYPE_GPT`].
    pub mbr_type: u8,
    /// [`SIGNATURE_TYPE_MBR`] or [`SIGNATURE_TYPE_GUID`].
    pub signature_type: u8,
    /// The GPT unique partition GUID, or the MBR disk signature in the first four bytes
    /// (little-endian, as stored at offset 440) and zeros after.
    pub signature: [u8; 16],
    pub kind: PartitionKind,
}

impl Partition {
    /// Whether this is an EFI System Partition by its type.
    pub fn is_esp(&self) -> bool {
        match &self.kind {
            PartitionKind::Gpt(g) => g.type_guid == ESP_TYPE_GUID,
            PartitionKind::Mbr(m) => m.os_type == ESP_MBR_TYPE,
        }
    }

    /// The last LBA of the partition (inclusive).
    pub fn end_lba(&self) -> u64 {
        self.start_lba + self.num_blocks - 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    /// No partition table: the disk is unpartitioned or holds a filesystem directly.
    None,
    Mbr {
        disk_signature: u32,
    },
    Gpt {
        disk_guid: Guid,
        /// The primary header or its entry array was corrupt and the backup was used.
        used_backup: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionTable {
    pub kind: TableKind,
    pub partitions: Vec<Partition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io(IoError),
    /// The block size is not a power of two of at least 512 bytes.
    UnsupportedBlockSize,
    /// The MBR announces a GPT but neither GPT header (with its entry array) is valid.
    CorruptGpt,
}

impl From<IoError> for Error {
    fn from(e: IoError) -> Self {
        Error::Io(e)
    }
}

/// Discover the partitions of `disk`.
pub fn scan<D: BlockRead + ?Sized>(disk: &mut D) -> Result<PartitionTable, Error> {
    let bs = disk.block_size();
    if bs < 512 || !bs.is_power_of_two() || bs > 1 << 20 {
        return Err(Error::UnsupportedBlockSize);
    }
    if disk.num_blocks() == 0 {
        return Ok(PartitionTable {
            kind: TableKind::None,
            partitions: Vec::new(),
        });
    }
    let block0 = read_block(disk, 0)?;
    match mbr::classify(&block0) {
        mbr::Classified::NotMbr => Ok(PartitionTable {
            kind: TableKind::None,
            partitions: Vec::new(),
        }),
        mbr::Classified::Protective => gpt::scan(disk),
        mbr::Classified::Mbr => mbr::scan(disk, &block0),
    }
}

fn read_block<D: BlockRead + ?Sized>(disk: &mut D, lba: u64) -> Result<Vec<u8>, IoError> {
    let mut buf = alloc::vec![0u8; disk.block_size() as usize];
    disk.read_blocks(lba, &mut buf)?;
    Ok(buf)
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn esp_guid_text_and_bytes() {
        assert_eq!(
            format!("{ESP_TYPE_GUID}"),
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
        assert_eq!(
            ESP_TYPE_GUID.0,
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B
            ]
        );
    }
}
