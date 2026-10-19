// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The firmware's block devices (UEFI 2.10 §13.9, §13.7): whole disks and the partitions on
//! them, in one table that owns them all.
//!
//! A device's geometry is the table's own [`Media`]: what the firmware hands an image as
//! `BlockIo->Media` is a copy, which the image may scribble on and which is never read back. A
//! partition names its parent by key, lies inside it (checked when it is added), and does its IO
//! by resolving the chain down to the disk first and then reaching the disk once, so nothing is
//! borrowed twice.
//!
//! Each device carries a payload, the firmware's protocol structures, in a box whose address
//! never moves: images hold pointers into it. An address an image passes back is only ever
//! looked up in the table's index of the addresses handed out ([`Devices::by_interface`]),
//! never followed. Devices are never removed during a boot, so a key is a plain index.

#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "allocates infallibly: still to be made fallible or marked boot-time"
)]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use cardea_bounds::block::{self as range, Refusal};

#[cfg(test)]
mod tests;

/// The sector size the backends address in (virtio-blk's, whatever the block size).
pub const SECTOR: u32 = 512;

/// What a disk does: transfers of whole 512-byte sectors.
pub trait Backend {
    /// Read `buf.len()` bytes, a non-zero multiple of the block size, from sector `sector`.
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), DeviceError>;
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), DeviceError>;
    fn flush(&mut self) -> Result<(), DeviceError>;
}

/// The device failed a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceError;

/// Why a request was refused or failed, in the order the protocols check (edk2's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A byte count that is not whole blocks (`EFI_BAD_BUFFER_SIZE`).
    BadBufferSize,
    /// A range past the device's last block (`EFI_INVALID_PARAMETER`).
    OutOfRange,
    /// A write to read-only media (`EFI_WRITE_PROTECTED`).
    WriteProtected,
    /// The disk failed the transfer (`EFI_DEVICE_ERROR`).
    Device,
    OutOfResources,
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::BadBufferSize => Error::BadBufferSize,
            Refusal::OutOfRange => Error::OutOfRange,
        }
    }
}

impl From<DeviceError> for Error {
    fn from(_: DeviceError) -> Self {
        Error::Device
    }
}

/// Why a device could not be added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// A block size that is not a power of two of at least 512 bytes.
    BlockSize,
    /// A disk of no blocks, or more than a block count can hold.
    Capacity,
    /// A partition that does not lie inside its parent.
    OutsideParent,
    /// No such parent.
    NoParent,
    OutOfResources,
}

/// A device's geometry, as the firmware keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Media {
    pub media_id: u32,
    pub removable: bool,
    pub logical_partition: bool,
    pub read_only: bool,
    /// A power of two, at least [`SECTOR`].
    block_size: u32,
    last_block: u64,
}

impl Media {
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn last_block(&self) -> u64 {
        self.last_block
    }

    pub fn blocks(&self) -> NonZeroU64 {
        NonZeroU64::new(self.last_block.wrapping_add(1)).unwrap_or(NonZeroU64::MAX)
    }
}

/// A device in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(usize);

enum Kind<B> {
    Disk(B),
    /// `start` in the parent's blocks, which are this device's blocks too.
    Partition {
        parent: Key,
        start: u64,
    },
}

struct Entry<B, P> {
    media: Media,
    kind: Kind<B>,
    payload: Box<P>,
}

/// Every block device, disks and partitions, in the order they were added.
pub struct Devices<B, P> {
    entries: Vec<Entry<B, P>>,
    /// The interface addresses handed out, and whose they are.
    interfaces: Vec<(usize, Key)>,
}

impl<B, P> Default for Devices<B, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B, P> Devices<B, P> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    fn entry(&self, k: Key) -> &Entry<B, P> {
        // A key is only made by `push`, and nothing is ever removed.
        &self.entries[k.0]
    }

    fn push(&mut self, e: Entry<B, P>) -> Result<Key, AddError> {
        self.entries
            .try_reserve(1)
            .map_err(|_| AddError::OutOfResources)?;
        self.entries.push(e);
        Ok(Key(self.entries.len() - 1))
    }

    /// Add a whole disk of `sectors` 512-byte sectors in blocks of `block_size` bytes; a
    /// capacity that is no whole number of blocks loses its tail.
    pub fn add_disk(
        &mut self,
        backend: B,
        block_size: u32,
        sectors: u64,
        read_only: bool,
        payload: Box<P>,
    ) -> Result<Key, AddError> {
        let last_block = check_disk(block_size, sectors)?;
        let media = Media {
            media_id: 0,
            removable: false,
            logical_partition: false,
            read_only,
            block_size,
            last_block,
        };
        self.push(Entry {
            media,
            kind: Kind::Disk(backend),
            payload,
        })
    }

    /// Add a partition of `parent`: `blocks` blocks from block `start`, which must lie inside
    /// it. It shares its parent's block size, media id and write protection.
    pub fn add_partition(
        &mut self,
        parent: Key,
        start: u64,
        blocks: NonZeroU64,
        payload: Box<P>,
    ) -> Result<Key, AddError> {
        let p = self.entries.get(parent.0).ok_or(AddError::NoParent)?.media;
        let last = start
            .checked_add(blocks.get() - 1)
            .filter(|&l| l <= p.last_block)
            .ok_or(AddError::OutsideParent)?;
        let media = Media {
            logical_partition: true,
            last_block: last - start,
            ..p
        };
        self.push(Entry {
            media,
            kind: Kind::Partition { parent, start },
            payload,
        })
    }

    /// Record `addr` as an interface of `k` handed to images.
    pub fn register_interface(&mut self, k: Key, addr: usize) -> Result<(), AddError> {
        self.interfaces
            .try_reserve(1)
            .map_err(|_| AddError::OutOfResources)?;
        self.interfaces.push((addr, k));
        Ok(())
    }

    /// The device whose interface is at `addr`, if the firmware handed one out there.
    pub fn by_interface(&self, addr: usize) -> Option<Key> {
        self.interfaces
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|&(_, k)| k)
    }

    pub fn media(&self, k: Key) -> &Media {
        &self.entry(k).media
    }

    pub fn payload(&self, k: Key) -> &P {
        &self.entry(k).payload
    }

    pub fn payload_mut(&mut self, k: Key) -> &mut P {
        &mut self.entries[k.0].payload
    }

    /// The device a partition is on, or None for a disk.
    pub fn parent(&self, k: Key) -> Option<Key> {
        match self.entry(k).kind {
            Kind::Partition { parent, .. } => Some(parent),
            Kind::Disk(_) => None,
        }
    }

    /// Every device, in the order it was added.
    pub fn keys(&self) -> impl Iterator<Item = Key> + use<B, P> {
        (0..self.entries.len()).map(Key)
    }

    /// Every disk's backend, for shutting them down.
    pub fn disks_mut(&mut self) -> impl Iterator<Item = &mut B> {
        self.entries.iter_mut().filter_map(|e| match &mut e.kind {
            Kind::Disk(b) => Some(b),
            Kind::Partition { .. } => None,
        })
    }

    /// Where block `lba` of `k` is on its disk: the disk's index and the block there. The
    /// range has been checked against `k`, and every partition lies inside its parent, so the
    /// composed block is on the disk.
    fn resolve(&self, mut k: Key, mut lba: u64) -> Result<(usize, u64), Error> {
        loop {
            match self.entry(k).kind {
                Kind::Disk(_) => return Ok((k.0, lba)),
                Kind::Partition { parent, start } => {
                    lba = start.checked_add(lba).ok_or(Error::OutOfRange)?;
                    k = parent;
                }
            }
        }
    }
}

impl<B: Backend, P> Devices<B, P> {
    fn disk(&mut self, i: usize) -> &mut B {
        match &mut self.entries[i].kind {
            Kind::Disk(b) => b,
            Kind::Partition { .. } => unreachable!("`resolve` ends at a disk"),
        }
    }

    /// Read whole blocks from block `lba` of `k`. An empty read does nothing.
    pub fn read(&mut self, k: Key, lba: u64, buf: &mut [u8]) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let m = *self.media(k);
        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;
        let (disk, lba) = self.resolve(k, lba)?;
        let sector = lba * u64::from(m.block_size / SECTOR);
        Ok(self.disk(disk).read(sector, buf)?)
    }

    /// Write whole blocks at block `lba` of `k`. The range is checked before the protection,
    /// so only a write that could happen is refused for it.
    pub fn write(&mut self, k: Key, lba: u64, buf: &[u8]) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let m = *self.media(k);
        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;
        if m.read_only {
            return Err(Error::WriteProtected);
        }
        let (disk, lba) = self.resolve(k, lba)?;
        let sector = lba * u64::from(m.block_size / SECTOR);
        Ok(self.disk(disk).write(sector, buf)?)
    }

    pub fn flush(&mut self, k: Key) -> Result<(), Error> {
        let (disk, _) = self.resolve(k, 0)?;
        Ok(self.disk(disk).flush()?)
    }

    /// Read `buf.len()` bytes from byte `offset` of `k`: whole blocks go straight to `buf`,
    /// partial ones through a bounce block.
    pub fn read_bytes(&mut self, k: Key, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let m = *self.media(k);
        range::bytes(offset, buf.len() as u64, m.block_size, m.last_block)?;
        let bs = u64::from(m.block_size);
        let end = offset + buf.len() as u64;
        let (mut pos, mut done) = (offset, 0usize);
        let mut bounce = Vec::new();
        while pos < end {
            let (lba, within) = (pos / bs, (pos % bs) as usize);
            if within == 0 && end - pos >= bs {
                let whole = ((end - pos) / bs * bs) as usize;
                self.read(k, lba, &mut buf[done..done + whole])?;
                pos += whole as u64;
                done += whole;
            } else {
                if bounce.is_empty() {
                    bounce = bounce_block(m.block_size)?;
                }
                self.read(k, lba, &mut bounce)?;
                let n = (bs as usize - within).min((end - pos) as usize);
                buf[done..done + n].copy_from_slice(&bounce[within..within + n]);
                pos += n as u64;
                done += n;
            }
        }
        Ok(())
    }

    /// Write `buf` at byte `offset` of `k`, reading back the blocks it covers only in part.
    pub fn write_bytes(&mut self, k: Key, offset: u64, buf: &[u8]) -> Result<(), Error> {
        let m = *self.media(k);
        range::bytes(offset, buf.len() as u64, m.block_size, m.last_block)?;
        if buf.is_empty() {
            return Ok(());
        }
        if m.read_only {
            return Err(Error::WriteProtected);
        }
        let bs = u64::from(m.block_size);
        let end = offset + buf.len() as u64;
        let (mut pos, mut done) = (offset, 0usize);
        let mut bounce = Vec::new();
        while pos < end {
            let (lba, within) = (pos / bs, (pos % bs) as usize);
            if within == 0 && end - pos >= bs {
                let whole = ((end - pos) / bs * bs) as usize;
                self.write(k, lba, &buf[done..done + whole])?;
                pos += whole as u64;
                done += whole;
            } else {
                if bounce.is_empty() {
                    bounce = bounce_block(m.block_size)?;
                }
                self.read(k, lba, &mut bounce)?;
                let n = (bs as usize - within).min((end - pos) as usize);
                bounce[within..within + n].copy_from_slice(&buf[done..done + n]);
                self.write(k, lba, &bounce)?;
                pos += n as u64;
                done += n;
            }
        }
        Ok(())
    }
}

/// The last block of a disk of `sectors` 512-byte sectors in blocks of `block_size` bytes, or why
/// the table refuses it: what [`Devices::add_disk`] checks, for a caller that must handle the
/// refusal before giving up its backend.
pub fn check_disk(block_size: u32, sectors: u64) -> Result<u64, AddError> {
    if !block_size.is_power_of_two() || block_size < SECTOR {
        return Err(AddError::BlockSize);
    }
    range::last_block(sectors, block_size).ok_or(AddError::Capacity)
}

fn bounce_block(block_size: u32) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(block_size as usize)
        .map_err(|_| Error::OutOfResources)?;
    v.resize(block_size as usize, 0);
    Ok(v)
}

/// A RAM disk, for tests and fuzzing: sectors of a vector, failing on request.
pub struct RamDisk {
    pub bytes: Vec<u8>,
    pub fail: bool,
}

impl RamDisk {
    pub fn new(sectors: usize) -> Self {
        Self {
            bytes: vec![0; sectors * SECTOR as usize],
            fail: false,
        }
    }

    fn span(&self, sector: u64, len: usize) -> Result<core::ops::Range<usize>, DeviceError> {
        let start = usize::try_from(sector)
            .ok()
            .and_then(|s| s.checked_mul(SECTOR as usize))
            .ok_or(DeviceError)?;
        let end = start.checked_add(len).ok_or(DeviceError)?;
        if self.fail || end > self.bytes.len() || !len.is_multiple_of(SECTOR as usize) {
            return Err(DeviceError);
        }
        Ok(start..end)
    }
}

impl Backend for RamDisk {
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        let r = self.span(sector, buf.len())?;
        buf.copy_from_slice(&self.bytes[r]);
        Ok(())
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), DeviceError> {
        let r = self.span(sector, buf.len())?;
        self.bytes[r].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        if self.fail { Err(DeviceError) } else { Ok(()) }
    }
}
