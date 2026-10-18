// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! EFI_BLOCK_IO_PROTOCOL and EFI_DISK_IO_PROTOCOL over virtio-blk disks and their partitions.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{self, Boolean, Handle, Status};
use r_efi::protocols::{block_io, device_path as dp, disk_io};

use crate::efi::devpath::DevicePath;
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

    pub fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size() as u64;
        if !(buf.len() as u64).is_multiple_of(bs) || lba + buf.len() as u64 / bs > self.blocks() {
            return Err(IoError);
        }
        match &mut self.backend {
            Backend::Virtio(v) => v.read(lba * bs / 512, buf).map_err(|_| IoError),
            Backend::Partition { parent, start } => unsafe { (**parent).read(*start + lba, buf) },
        }
    }

    pub fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
        let bs = self.block_size() as u64;
        if self.media.read_only
            || !(buf.len() as u64).is_multiple_of(bs)
            || lba + buf.len() as u64 / bs > self.blocks()
        {
            return Err(IoError);
        }
        match &mut self.backend {
            Backend::Virtio(v) => v.write(lba * bs / 512, buf).map_err(|_| IoError),
            Backend::Partition { parent, start } => unsafe { (**parent).write(*start + lba, buf) },
        }
    }

    pub fn flush(&mut self) -> Result<(), IoError> {
        match &mut self.backend {
            Backend::Virtio(v) => v.flush().map_err(|_| IoError),
            Backend::Partition { parent, .. } => unsafe { (**parent).flush() },
        }
    }

    /// Byte-granular access for DiskIo and the file system: whole blocks go straight to the
    /// caller's buffer, partial ones through a bounce block.
    pub fn read_bytes(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size() as u64;
        let end = offset.checked_add(buf.len() as u64).ok_or(IoError)?;
        if end > self.blocks() * bs {
            return Err(IoError);
        }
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
        let end = offset.checked_add(buf.len() as u64).ok_or(IoError)?;
        if end > self.blocks() * bs {
            return Err(IoError);
        }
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

fn this<'a>(p: *mut block_io::Protocol) -> Option<&'a mut BlockDevice> {
    (!p.is_null()).then(|| unsafe { &mut *(p as *mut BlockDevice) })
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
    if !size.is_multiple_of(d.block_size() as usize) {
        return Status::BAD_BUFFER_SIZE;
    }
    if lba > d.media.last_block || lba + (size / d.block_size() as usize) as u64 > d.blocks() {
        return Status::INVALID_PARAMETER;
    }
    let b = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, size) };
    match d.read(lba, b) {
        Ok(()) => Status::SUCCESS,
        Err(_) => Status::DEVICE_ERROR,
    }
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
    if d.media.read_only {
        return Status::WRITE_PROTECTED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if !size.is_multiple_of(d.block_size() as usize) {
        return Status::BAD_BUFFER_SIZE;
    }
    if lba > d.media.last_block || lba + (size / d.block_size() as usize) as u64 > d.blocks() {
        return Status::INVALID_PARAMETER;
    }
    let b = unsafe { core::slice::from_raw_parts(buf as *const u8, size) };
    match d.write(lba, b) {
        Ok(()) => Status::SUCCESS,
        Err(_) => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn flush_blocks(this_: *mut block_io::Protocol) -> Status {
    match this(this_).map(|d| d.flush()) {
        Some(Ok(())) => Status::SUCCESS,
        Some(Err(_)) => Status::DEVICE_ERROR,
        None => Status::INVALID_PARAMETER,
    }
}

fn disk_this<'a>(p: *mut disk_io::Protocol) -> Option<&'a mut BlockDevice> {
    (!p.is_null()).then(|| unsafe { &mut *(*(p as *mut DiskIo)).block })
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
    let b = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, size) };
    match d.read_bytes(offset, b) {
        Ok(()) => Status::SUCCESS,
        Err(_) => Status::DEVICE_ERROR,
    }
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
    if d.media.read_only {
        return Status::WRITE_PROTECTED;
    }
    if size == 0 {
        return Status::SUCCESS;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let b = unsafe { core::slice::from_raw_parts(buf as *const u8, size) };
    match d.write_bytes(offset, b) {
        Ok(()) => Status::SUCCESS,
        Err(_) => Status::DEVICE_ERROR,
    }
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
                (dp::PROTOCOL_GUID, d.path.as_ptr() as *mut c_void),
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

pub fn add_virtio(blk: VirtioBlk) -> *mut BlockDevice {
    let bs = blk.block_size;
    let media = block_io::Media {
        media_id: 0,
        removable_media: false,
        media_present: true,
        logical_partition: false,
        read_only: blk.read_only,
        write_caching: false,
        block_size: bs,
        io_align: 0,
        last_block: (blk.sectors * 512 / bs as u64).saturating_sub(1),
        lowest_aligned_lba: 0,
        logical_blocks_per_physical_block: 1,
        optimal_transfer_length_granularity: 0,
    };
    let path = DevicePath::virtio_mmio(blk.base());
    publish(Backend::Virtio(blk), media, path)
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
