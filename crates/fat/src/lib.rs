// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! FAT12/FAT16/FAT32 with VFAT long file names, read and write, shaped to back UEFI's
//! `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` and `EFI_FILE_PROTOCOL` (UEFI 2.10 §13.4–13.5).
//!
//! The on-disk format follows Microsoft's "FAT: General Overview of On-Disk Format" (v1.03):
//! FAT type by cluster count, the 8.3 basis-name and numeric-tail algorithm, LFN checksums,
//! FSInfo. Behaviour the UEFI specification leaves open follows edk2's `FatPkg` where that is
//! what OS loaders have been tested against (e.g. trailing dots and spaces are ignored in
//! names, `.` and `..` are listed in subdirectories).
//!
//! [`FileSystem`] owns the block device and a write-back cache; [`File`] handles are plain
//! values that name an entry in the filesystem's table of open files, so the firmware can keep
//! one per protocol instance and pass it back with each call. All handles to one file share
//! that entry, which is how a write through one handle is seen through another, and why a
//! handle stays valid while entries around it in the directory come and go.

#![no_std]

extern crate alloc;

mod bpb;
mod cache;
mod dirent;
mod fs;
mod name;
mod table;

pub use fs::{File, FileInfo, FileSystem, MountOptions, OpenMode, VolumeInfo};

/// A failed block operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// The device reported an error.
    Device,
    /// The request was outside the device or not a whole number of blocks.
    OutOfRange,
    /// The device refuses writes.
    WriteProtected,
}

/// A block device holding one FAT volume, starting at its LBA 0 (for a partition, the firmware
/// adapts the partition's range).
pub trait BlockDevice {
    /// Bytes per logical block: a power of two, at least 512.
    fn block_size(&self) -> u32;
    /// Number of logical blocks on the device.
    fn num_blocks(&self) -> u64;
    /// Read `buf.len() / block_size()` blocks starting at `lba`. `buf.len()` is a non-zero
    /// multiple of the block size and may be large (a whole contiguous run of a file).
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> core::result::Result<(), IoError>;
    /// Write whole blocks starting at `lba`, under the same rules as `read_blocks`.
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> core::result::Result<(), IoError>;
    /// Make previous writes durable.
    fn flush(&mut self) -> core::result::Result<(), IoError>;
    /// Whether the medium refuses writes; the volume is then mounted read-only.
    fn is_read_only(&self) -> bool {
        false
    }
}

impl<T: BlockDevice + ?Sized> BlockDevice for &mut T {
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }
    fn num_blocks(&self) -> u64 {
        (**self).num_blocks()
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> core::result::Result<(), IoError> {
        (**self).read_blocks(lba, buf)
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> core::result::Result<(), IoError> {
        (**self).write_blocks(lba, buf)
    }
    fn flush(&mut self) -> core::result::Result<(), IoError> {
        (**self).flush()
    }
    fn is_read_only(&self) -> bool {
        (**self).is_read_only()
    }
}

/// Errors from filesystem operations. Each maps onto one `EFI_STATUS`, noted per variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The block device failed (`EFI_DEVICE_ERROR`).
    Io(IoError),
    /// No FAT filesystem on the device (`EFI_UNSUPPORTED` from the driver's `Start`).
    NotFat,
    /// The on-disk structures are inconsistent: a bad cluster chain, a cycle, a directory
    /// without clusters (`EFI_VOLUME_CORRUPTED`).
    Corrupt,
    /// A path component does not exist (`EFI_NOT_FOUND`).
    NotFound,
    /// A name is empty, too long or contains a character FAT forbids, or a path is malformed
    /// (`EFI_INVALID_PARAMETER`).
    InvalidName,
    /// A path component other than the last is a file (`EFI_NOT_FOUND`).
    NotADirectory,
    /// A file operation on a directory: write, set size (`EFI_UNSUPPORTED`).
    IsADirectory,
    /// The target name already exists (`EFI_ACCESS_DENIED`).
    AlreadyExists,
    /// The operation is not allowed on this handle or entry: writing through a read-only
    /// handle, opening a read-only file for writing, deleting or renaming the root, moving a
    /// directory into itself (`EFI_ACCESS_DENIED`).
    AccessDenied,
    /// The volume or device is read-only (`EFI_WRITE_PROTECTED`).
    WriteProtected,
    /// No free clusters, or the fixed FAT12/16 root directory is full (`EFI_VOLUME_FULL`).
    VolumeFull,
    /// A file cannot be larger than 4 GiB - 1 (`EFI_VOLUME_FULL`, as edk2).
    FileTooLarge,
    /// Deleting a directory that still has entries (`EFI_WARN_DELETE_FAILURE`).
    DirectoryNotEmpty,
    /// The file was deleted through another handle (`EFI_DEVICE_ERROR`).
    Deleted,
    /// Reading with the position past the end of the file (`EFI_DEVICE_ERROR`).
    PositionPastEnd,
    /// An operation UEFI does not define for this kind of handle, e.g. a non-zero position on
    /// a directory (`EFI_UNSUPPORTED`).
    Unsupported,
    /// The handle belongs to another mounted filesystem (`EFI_INVALID_PARAMETER`).
    ForeignHandle,
    /// An allocation failed (`EFI_OUT_OF_RESOURCES`).
    OutOfMemory,
}

impl From<cardea_fallible::OutOfMemory> for Error {
    fn from(_: cardea_fallible::OutOfMemory) -> Self {
        Error::OutOfMemory
    }
}

impl From<IoError> for Error {
    fn from(e: IoError) -> Self {
        match e {
            IoError::WriteProtected => Error::WriteProtected,
            e => Error::Io(e),
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// A calendar time, as `EFI_TIME` carries it (no time zone: FAT stores local time).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

/// The source of "now" for timestamps on created and modified entries; the firmware backs it
/// with the RTC.
pub trait Clock {
    fn now(&mut self) -> Timestamp;
}

/// A clock that always returns the same time.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedClock(pub Timestamp);

impl Clock for FixedClock {
    fn now(&mut self) -> Timestamp {
        self.0
    }
}

/// Any closure returning the time is a clock, e.g. one reading the RTC.
impl<F: FnMut() -> Timestamp> Clock for F {
    fn now(&mut self) -> Timestamp {
        self()
    }
}

/// `EFI_FILE_READ_ONLY` / `ATTR_READ_ONLY`; the FAT attribute byte and the low bits of
/// `EFI_FILE_INFO.Attribute` are the same.
pub const ATTR_READ_ONLY: u8 = 0x01;
pub const ATTR_HIDDEN: u8 = 0x02;
pub const ATTR_SYSTEM: u8 = 0x04;
pub const ATTR_DIRECTORY: u8 = 0x10;
pub const ATTR_ARCHIVE: u8 = 0x20;
/// The attributes a caller may set; the others are structural.
pub const ATTR_SETTABLE: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_ARCHIVE;

/// The FAT variant of a mounted volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatType {
    Fat12,
    Fat16,
    Fat32,
}
