// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! EFI_BLOCK_IO_PROTOCOL and EFI_DISK_IO_PROTOCOL over virtio-blk disks and their partitions,
//! on `cardea-blockdev`'s table.
//!
//! An image's `This` is looked up in the table's index of the interfaces handed out, never
//! followed; `BlockIo->Media` is a copy written when the device is installed, never read back.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr::null_mut;

use cardea_blockdev::{AddError, Backend, DeviceError, Devices, Error, Key};
use r_efi::efi::{self, Boolean, Handle, Status};
use r_efi::protocols::{block_io, device_path as dp, disk_io};

use crate::abi;
use crate::efi::devpath::{self, DevicePath};
use crate::efi::handles;
use crate::sync::Global;
use crate::virtio::blk::VirtioBlk;

/// What the firmware hands images for one device. The box the table keeps it in never moves, so
/// the addresses inside stay what the images were given.
#[repr(C)]
pub struct Interfaces {
    block_io: block_io::Protocol,
    /// The image's copy of the media.
    media: block_io::Media,
    disk_io: disk_io::Protocol,
    pub path: DevicePath,
    pub handle: Handle,
    /// A disk with a GPT (its partitions' path nodes carry GPT signatures).
    pub gpt: bool,
}

impl Interfaces {
    #[expect(
        clippy::disallowed_methods,
        reason = "boot-time: devices are added before any image runs"
    )]
    pub fn new(path: DevicePath) -> Box<Self> {
        Box::new(Interfaces {
            block_io: block_io::Protocol {
                revision: block_io::REVISION3,
                media: null_mut(),
                reset,
                read_blocks,
                write_blocks,
                flush_blocks,
            },
            media: NO_MEDIA,
            disk_io: disk_io::Protocol {
                revision: disk_io::REVISION,
                read_disk,
                write_disk,
            },
            path,
            handle: null_mut(),
            gpt: false,
        })
    }
}

/// Every block device: disks first as they are found, then their partitions.
pub static DEVICES: Global<Devices<VirtioBlk, Interfaces>> = Global::new(Devices::new());

impl Backend for VirtioBlk {
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        VirtioBlk::read(self, sector, buf).map_err(|_| DeviceError)
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), DeviceError> {
        VirtioBlk::write(self, sector, buf).map_err(|_| DeviceError)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        VirtioBlk::flush(self).map_err(|_| DeviceError)
    }
}

/// How a refused or failed transfer reaches the caller.
pub fn io_status(e: Error) -> Status {
    match e {
        Error::BadBufferSize => Status::BAD_BUFFER_SIZE,
        Error::OutOfRange => Status::INVALID_PARAMETER,
        Error::WriteProtected => Status::WRITE_PROTECTED,
        Error::Device => Status::DEVICE_ERROR,
        Error::OutOfResources => Status::OUT_OF_RESOURCES,
    }
}

fn result(r: Result<(), Error>) -> Status {
    r.map_or_else(io_status, |()| Status::SUCCESS)
}

/// What the image's copy holds until `install` writes it; never handed out.
const NO_MEDIA: block_io::Media = block_io::Media {
    media_id: 0,
    removable_media: false,
    media_present: false,
    logical_partition: false,
    read_only: true,
    write_caching: false,
    block_size: 512,
    io_align: 0,
    last_block: 0,
    lowest_aligned_lba: 0,
    logical_blocks_per_physical_block: 1,
    optimal_transfer_length_granularity: 0,
};

/// The image's copy of a device's media.
fn media_for(m: &cardea_blockdev::Media) -> block_io::Media {
    block_io::Media {
        media_id: m.media_id,
        removable_media: m.removable,
        media_present: true,
        logical_partition: m.logical_partition,
        read_only: m.read_only,
        write_caching: false,
        block_size: m.block_size(),
        io_align: 0,
        last_block: m.last_block(),
        lowest_aligned_lba: 0,
        logical_blocks_per_physical_block: 1,
        optimal_transfer_length_granularity: 0,
    }
}

/// The device whose interface an image passed as `This`, if the firmware handed it out.
fn device<T>(this: *mut T) -> Option<Key> {
    DEVICES.with(|d| d.by_interface(this.addr()))
}

fn media(k: Key) -> cardea_blockdev::Media {
    DEVICES.with(|d| *d.media(k))
}

unsafe extern "efiapi" fn reset(this: *mut block_io::Protocol, _extended: Boolean) -> Status {
    match device(this) {
        Some(_) => Status::SUCCESS,
        None => Status::INVALID_PARAMETER,
    }
}

unsafe extern "efiapi" fn read_blocks(
    this: *mut block_io::Protocol,
    media_id: u32,
    lba: efi::Lba,
    size: usize,
    buf: *mut c_void,
) -> Status {
    crate::virtio::gpu::present_due();
    let Some(k) = device(this) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != media(k).media_id {
        return Status::MEDIA_CHANGED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice_mut(buf as *mut u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    result(DEVICES.with(|d| d.read(k, lba, b)))
}

unsafe extern "efiapi" fn write_blocks(
    this: *mut block_io::Protocol,
    media_id: u32,
    lba: efi::Lba,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(k) = device(this) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != media(k).media_id {
        return Status::MEDIA_CHANGED;
    }
    // edk2's order: an empty write succeeds, then the size and range are checked, and only a
    // write that could happen is refused for write protection (the table's order).
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice(buf as *const u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    result(DEVICES.with(|d| d.write(k, lba, b)))
}

unsafe extern "efiapi" fn flush_blocks(this: *mut block_io::Protocol) -> Status {
    match device(this) {
        Some(k) => result(DEVICES.with(|d| d.flush(k))),
        None => Status::INVALID_PARAMETER,
    }
}

unsafe extern "efiapi" fn read_disk(
    this: *mut disk_io::Protocol,
    media_id: u32,
    offset: u64,
    size: usize,
    buf: *mut c_void,
) -> Status {
    crate::virtio::gpu::present_due();
    let Some(k) = device(this) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != media(k).media_id {
        return Status::MEDIA_CHANGED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice_mut(buf as *mut u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    result(DEVICES.with(|d| d.read_bytes(k, offset, b)))
}

unsafe extern "efiapi" fn write_disk(
    this: *mut disk_io::Protocol,
    media_id: u32,
    offset: u64,
    size: usize,
    buf: *mut c_void,
) -> Status {
    let Some(k) = device(this) else {
        return Status::INVALID_PARAMETER;
    };
    if media_id != media(k).media_id {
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
    // SAFETY: the caller's `size`-byte buffer (abi contract).
    let Some(b) = (unsafe { abi::slice(buf as *const u8, size) }) else {
        return Status::INVALID_PARAMETER;
    };
    result(DEVICES.with(|d| d.write_bytes(k, offset, b)))
}

/// Give a device added to the table its handle: the image's copy of its media, the interfaces
/// recorded as its own, and BlockIo, DiskIo and DevicePath installed.
pub fn install(k: Key) -> Result<(), AddError> {
    let protocols = DEVICES.with(|d| -> Result<_, AddError> {
        let m = media_for(d.media(k));
        let i = d.payload_mut(k);
        i.media = m;
        i.block_io.media = &i.media;
        let block_io = &mut i.block_io as *mut block_io::Protocol;
        let disk_io = &mut i.disk_io as *mut disk_io::Protocol;
        let path = devpath::as_interface(&i.path);
        d.register_interface(k, block_io.addr())?;
        d.register_interface(k, disk_io.addr())?;
        Ok([
            (dp::PROTOCOL_GUID, path as *mut c_void),
            (block_io::PROTOCOL_GUID, block_io as *mut c_void),
            (disk_io::PROTOCOL_GUID, disk_io as *mut c_void),
        ])
    })?;
    // Installing signals protocol-notify events, which may call straight back into BlockIo:
    // the table is not held across it.
    let mut h: Handle = null_mut();
    let _ = handles::install_many(&mut h, &protocols);
    DEVICES.with(|d| d.payload_mut(k).handle = h);
    Ok(())
}

/// Add and install a virtio disk; None, with the disk reset, for a block size or capacity the
/// table refuses.
pub fn add_virtio(mut blk: VirtioBlk) -> Option<Key> {
    let (bs, sectors, ro) = (blk.block_size, blk.sectors, blk.read_only);
    if cardea_blockdev::check_disk(bs, sectors).is_err() {
        blk.shutdown();
        return None;
    }
    let Ok(path) = DevicePath::virtio_mmio(blk.base()) else {
        blk.shutdown();
        return None;
    };
    let k = DEVICES
        .with(|d| d.add_disk(blk, bs, sectors, ro, Interfaces::new(path)))
        .ok()?;
    install(k).ok()?;
    Some(k)
}

/// The device installed on `h`.
pub fn by_handle(h: Handle) -> Option<Key> {
    DEVICES.with(|d| d.keys().find(|&k| d.payload(k).handle == h))
}

/// Reset every virtio disk: the OS must find them as a fresh driver would.
pub fn shutdown() {
    DEVICES.with(|d| d.disks_mut().for_each(VirtioBlk::shutdown));
}
