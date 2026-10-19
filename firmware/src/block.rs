// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! EFI_BLOCK_IO_PROTOCOL and EFI_DISK_IO_PROTOCOL over virtio-blk disks and their partitions.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "a partition's parent and a DiskIo's device are raw pointers until devices have \
              one owner"
)]

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use cardea_bounds::block::{self as range, Refusal};
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{self, Boolean, Handle, Status};
use r_efi::protocols::{block_io, device_path as dp, disk_io};

use crate::abi;
use crate::efi::devpath::{self, DevicePath};
use crate::efi::handles;
use crate::sync::Global;
use crate::virtio::blk::VirtioBlk;

pub enum Backend {
    Virtio(VirtioBlk),
    /// A partition: `start` and `blocks` in the parent's blocks.
    Partition {
        parent: *mut BlockDevice,
        start: u64,
    },
}

/// One BlockIo instance. The protocol is the first field so the interface pointer an image holds
/// is also a pointer to this.
#[repr(C)]
pub struct BlockDevice {
    proto: block_io::Protocol,
    pub media: block_io::Media,
    disk_io: DiskIo,
    pub backend: Backend,
    pub handle: Handle,
    pub path: DevicePath,
    /// A disk with a GPT (its partitions' path nodes carry GPT signatures).
    pub gpt: bool,
}

#[repr(C)]
struct DiskIo {
    proto: disk_io::Protocol,
    block: *mut BlockDevice,
}

/// Every block device the firmware created, disks first then their partitions, in discovery
/// order.
pub static DEVICES: Global<Vec<*mut BlockDevice>> = Global::new(Vec::new());

#[derive(Debug)]
pub struct IoError;

impl From<IoError> for Status {
    fn from(_: IoError) -> Status {
        Status::DEVICE_ERROR
    }
}

impl BlockDevice {
    pub fn block_size(&self) -> u32 {
        self.media.block_size
    }

    pub fn blocks(&self) -> u64 {
        self.media.last_block + 1
    }

    pub fn is_partition(&self) -> bool {
        self.media.logical_partition
    }

    /// The 512-byte sector of block `lba`, which the range check has put on the disk.
    fn sector(&self, lba: u64) -> u64 {
        lba * (self.block_size() / 512) as u64
    }

    pub fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if buf.is_empty() {
            return Ok(());
        }
        range::blocks(
            lba,
            buf.len() as u64,
            self.block_size(),
            self.media.last_block,
        )
        .map_err(|_| IoError)?;
        let sector = self.sector(lba);
        match &mut self.backend {
            Backend::Virtio(v) => v.read(sector, buf).map_err(|_| IoError),
            Backend::Partition { parent, start } => {
                let lba = start.checked_add(lba).ok_or(IoError)?;
                // SAFETY: a partition's parent is a leaked Box that lives for the boot.
                unsafe { (**parent).read(lba, buf) }
            }
        }
    }

    pub fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
        if self.media.read_only {
            return Err(IoError);
        }
        if buf.is_empty() {
            return Ok(());
        }
        range::blocks(
            lba,
            buf.len() as u64,
            self.block_size(),
            self.media.last_block,
        )
        .map_err(|_| IoError)?;
        let sector = self.sector(lba);
        match &mut self.backend {
            Backend::Virtio(v) => v.write(sector, buf).map_err(|_| IoError),
            Backend::Partition { parent, start } => {
                let lba = start.checked_add(lba).ok_or(IoError)?;
                // SAFETY: as in `read`.
                unsafe { (**parent).write(lba, buf) }
            }
        }
    }

    pub fn flush(&mut self) -> Result<(), IoError> {
        match &mut self.backend {
            Backend::Virtio(v) => v.flush().map_err(|_| IoError),
            // SAFETY: as in `read`.
            Backend::Partition { parent, .. } => unsafe { (**parent).flush() },
        }
    }

    /// Byte-granular access for DiskIo and the file system: whole blocks go straight to the
    /// caller's buffer, partial ones through a bounce block.
    pub fn read_bytes(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size() as u64;
        range::bytes(
            offset,
            buf.len() as u64,
            self.block_size(),
            self.media.last_block,
        )
        .map_err(|_| IoError)?;
        let end = offset + buf.len() as u64;
        let mut pos = offset;
        let mut done = 0usize;
        let mut bounce = Vec::new();
        while pos < end {
            let lba = pos / bs;
            let within = (pos % bs) as usize;
            if within == 0 && end - pos >= bs {
                let whole = ((end - pos) / bs * bs) as usize;
                self.read(lba, &mut buf[done..done + whole])?;
                pos += whole as u64;
                done += whole;
            } else {
                if bounce.is_empty() {
                    bounce = vec![0u8; bs as usize];
                }
                self.read(lba, &mut bounce)?;
                let n = ((bs as usize) - within).min((end - pos) as usize);
                buf[done..done + n].copy_from_slice(&bounce[within..within + n]);
                pos += n as u64;
                done += n;
            }
        }
        Ok(())
    }

    pub fn write_bytes(&mut self, offset: u64, buf: &[u8]) -> Result<(), IoError> {
        let bs = self.block_size() as u64;
        range::bytes(
            offset,
            buf.len() as u64,
            self.block_size(),
            self.media.last_block,
        )
        .map_err(|_| IoError)?;
        let end = offset + buf.len() as u64;
        let mut pos = offset;
        let mut done = 0usize;
        let mut bounce = Vec::new();
        while pos < end {
            let lba = pos / bs;
            let within = (pos % bs) as usize;
            if within == 0 && end - pos >= bs {
                let whole = ((end - pos) / bs * bs) as usize;
                self.write(lba, &buf[done..done + whole])?;
                pos += whole as u64;
                done += whole;
            } else {
                if bounce.is_empty() {
                    bounce = vec![0u8; bs as usize];
                }
                self.read(lba, &mut bounce)?;
                let n = ((bs as usize) - within).min((end - pos) as usize);
                bounce[within..within + n].copy_from_slice(&buf[done..done + n]);
                self.write(lba, &bounce)?;
                pos += n as u64;
                done += n;
            }
        }
        Ok(())
    }
}

/// The device behind a caller's BlockIo `This`, or None when it is null or misaligned.
fn this<'a>(p: *mut block_io::Protocol) -> Option<&'a mut BlockDevice> {
    let p = p.cast::<BlockDevice>();
    // SAFETY: non-null and aligned; the caller's word that it is a protocol this driver
    // installed (abi contract), which is the first field of a `BlockDevice`.
    (!p.is_null() && p.is_aligned()).then(|| unsafe { &mut *p })
}

/// A refused range as the protocol reports it.
fn refused(r: Refusal) -> Status {
    match r {
        Refusal::BadBufferSize => Status::BAD_BUFFER_SIZE,
        Refusal::OutOfRange => Status::INVALID_PARAMETER,
    }
}

unsafe extern "efiapi" fn reset(_this: *mut block_io::Protocol, _extended: Boolean) -> Status {
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_blocks(
    this_: *mut block_io::Protocol,
    media_id: u32,
    lba: efi::Lba,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(d) = this(this_) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != d.media.media_id {
        return Status::MEDIA_CHANGED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(r) = range::blocks(lba, size as u64, d.block_size(), d.media.last_block) {
        return refused(r);
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice_mut(buf as *mut u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    abi::status(d.read(lba, b))
}

unsafe extern "efiapi" fn write_blocks(
    this_: *mut block_io::Protocol,
    media_id: u32,
    lba: efi::Lba,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(d) = this(this_) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != d.media.media_id {
        return Status::MEDIA_CHANGED;
    }
    // edk2's order: an empty write succeeds, the size and range are checked, and only a
    // write that could happen is refused for write protection.
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(r) = range::blocks(lba, size as u64, d.block_size(), d.media.last_block) {
        return refused(r);
    }
    if d.media.read_only {
        return Status::WRITE_PROTECTED;
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice(buf as *const u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    abi::status(d.write(lba, b))
}

unsafe extern "efiapi" fn flush_blocks(this_: *mut block_io::Protocol) -> Status {
    match this(this_) {
        Some(d) => abi::status(d.flush()),
        None => Status::INVALID_PARAMETER,
    }
}

/// The device behind a caller's DiskIo `This`, or None when it is null or misaligned.
fn disk_this<'a>(p: *mut disk_io::Protocol) -> Option<&'a mut BlockDevice> {
    let p = p.cast::<DiskIo>();
    if p.is_null() || !p.is_aligned() {
        return None;
    }
    // SAFETY: non-null and aligned; the caller's word that it is a protocol this driver
    // installed (abi contract), which is the first field of a `DiskIo`.
    let block = unsafe { (*p).block };
    Some(unsafe { &mut *block })
}

unsafe extern "efiapi" fn read_disk(
    this_: *mut disk_io::Protocol,
    media_id: u32,
    offset: u64,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(d) = disk_this(this_) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != d.media.media_id {
        return Status::MEDIA_CHANGED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(r) = range::bytes(offset, size as u64, d.block_size(), d.media.last_block) {
        return refused(r);
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice_mut(buf as *mut u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    abi::status(d.read_bytes(offset, b))
}

unsafe extern "efiapi" fn write_disk(
    this_: *mut disk_io::Protocol,
    media_id: u32,
    offset: u64,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(d) = disk_this(this_) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != d.media.media_id {
        return Status::MEDIA_CHANGED;
    }
    // WriteBlocks' order, which edk2's DiskIo inherits from the BlockIo below it: an empty
    // write succeeds, the range is checked, and only a write that could happen is refused for
    // write protection.
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(r) = range::bytes(offset, size as u64, d.block_size(), d.media.last_block) {
        return refused(r);
    }
    if d.media.read_only {
        return Status::WRITE_PROTECTED;
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice(buf as *const u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    abi::status(d.write_bytes(offset, b))
}

/// Create a BlockIo + DiskIo + DevicePath handle for a device or partition and record it.
pub fn publish(backend: Backend, media: block_io::Media, path: DevicePath) -> *mut BlockDevice {
    let dev = Box::into_raw(Box::new(BlockDevice {
        proto: block_io::Protocol {
            revision: block_io::REVISION3,
            media: null_mut(),
            reset,
            read_blocks,
            write_blocks,
            flush_blocks,
        },
        media,
        disk_io: DiskIo {
            proto: disk_io::Protocol {
                revision: disk_io::REVISION,
                read_disk,
                write_disk,
            },
            block: null_mut(),
        },
        backend,
        handle: null_mut(),
        path,
        gpt: false,
    }));
    unsafe {
        let d = &mut *dev;
        d.proto.media = &d.media;
        d.disk_io.block = dev;
        let mut h: Handle = null_mut();
        let _ = handles::install_many(
            &mut h,
            &[
                (
                    dp::PROTOCOL_GUID,
                    devpath::as_interface(&d.path) as *mut c_void,
                ),
                (block_io::PROTOCOL_GUID, dev as *mut c_void),
                (
                    disk_io::PROTOCOL_GUID,
                    &mut d.disk_io as *mut DiskIo as *mut c_void,
                ),
            ],
        );
        d.handle = h;
    }
    DEVICES.with(|v| v.push(dev));
    dev
}

/// Publish a virtio disk, or None (and reset it) for a capacity that is no whole number of
/// blocks or whose byte count does not fit.
pub fn add_virtio(mut blk: VirtioBlk) -> Option<*mut BlockDevice> {
    let bs = blk.block_size;
    let Some(last_block) = range::last_block(blk.sectors, bs) else {
        blk.shutdown();
        return None;
    };
    let media = block_io::Media {
        media_id: 0,
        removable_media: false,
        media_present: true,
        logical_partition: false,
        read_only: blk.read_only,
        write_caching: false,
        block_size: bs,
        io_align: 0,
        last_block,
        lowest_aligned_lba: 0,
        logical_blocks_per_physical_block: 1,
        optimal_transfer_length_granularity: 0,
    };
    let path = DevicePath::virtio_mmio(blk.base());
    Some(publish(Backend::Virtio(blk), media, path))
}

/// Reset every virtio disk: the OS must find them as a fresh driver would.
pub fn shutdown() {
    DEVICES.with(|v| {
        for &d in v.iter() {
            // SAFETY: every pointer in DEVICES is a leaked Box that lives for the boot.
            if let Backend::Virtio(b) = unsafe { &mut (*d).backend } {
                b.shutdown();
            }
        }
    });
}
