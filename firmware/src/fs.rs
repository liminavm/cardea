// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Simple file systems: FAT volumes on block devices, as EFI_SIMPLE_FILE_SYSTEM_PROTOCOL and
//! EFI_FILE_PROTOCOL (UEFI 2.10 §13.4, §13.5), with cardea-fat.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;

use cardea_fallible::{OutOfMemory, TryVec, try_collect, try_vec};
use cardea_fat::{self as fat, Clock, File, FileSystem, MountOptions, OpenMode, Timestamp};
use r_efi::efi::{self, Guid, Handle, Status};
use r_efi::protocols::{file, simple_file_system as sfs};

use crate::abi::{self, InOut, Out};
use crate::efi::handles;
use crate::sync::Global;
use crate::{block, mem, runtime};
use cardea_blockdev::Key;

/// A block device as cardea-fat sees it.
struct Disk(Key);

fn fat_error(e: cardea_blockdev::Error) -> cardea_fat::IoError {
    match e {
        cardea_blockdev::Error::WriteProtected => cardea_fat::IoError::WriteProtected,
        _ => cardea_fat::IoError::Device,
    }
}

impl cardea_fat::BlockDevice for Disk {
    fn block_size(&self) -> u32 {
        block::DEVICES.with(|d| d.media(self.0).block_size())
    }
    fn num_blocks(&self) -> u64 {
        block::DEVICES.with(|d| d.media(self.0).blocks().get())
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_fat::IoError> {
        block::DEVICES
            .with(|d| d.read(self.0, lba, buf))
            .map_err(fat_error)
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), cardea_fat::IoError> {
        block::DEVICES
            .with(|d| d.write(self.0, lba, buf))
            .map_err(fat_error)
    }
    fn flush(&mut self) -> Result<(), cardea_fat::IoError> {
        block::DEVICES.with(|d| d.flush(self.0)).map_err(fat_error)
    }
    fn is_read_only(&self) -> bool {
        block::DEVICES.with(|d| d.media(self.0).read_only)
    }
}

struct Rtc;

impl Clock for Rtc {
    fn now(&mut self) -> Timestamp {
        let t = runtime::now();
        Timestamp {
            year: t.year,
            month: t.month,
            day: t.day,
            hour: t.hour,
            minute: t.minute,
            second: t.second,
            nanosecond: t.nanosecond,
        }
    }
}

struct Volume {
    fs: FileSystem<Disk, Rtc>,
    handle: Handle,
}

static VOLUMES: Global<Vec<Volume>> = Global::new(Vec::new());

/// The simple file system interfaces handed out, and their volumes: a `This` an image passes is
/// one of these or nothing.
static FILE_SYSTEMS: Global<Vec<(usize, usize)>> = Global::new(Vec::new());

/// The file handles handed out and not yet closed or deleted. A `This` an image passes is one
/// of these or nothing: a handle closed once is not a handle, whatever its memory still holds.
/// (A new handle may reuse a closed one's address; the two are then the same handle.)
static OPEN: Global<Vec<usize>> = Global::new(Vec::new());

#[repr(C)]
struct FileHandle {
    proto: file::Protocol,
    vol: usize,
    file: Option<File>,
}

/// Why a file-system call refused: the FAT driver's reason, or one of the protocol's own, so no
/// FAT error is borrowed to mean another thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Fat(fat::Error),
    /// A buffer the call reads or writes is missing, or no slice spans its size.
    BadBuffer,
    /// The caller's buffer cannot hold the answer; its size now says what would.
    BufferTooSmall,
    /// A SetInfo buffer shorter than its structure, or than the Size it states.
    BadBufferSize,
    /// A SetInfo attribute or time that FAT cannot hold (edk2's FatIsValidTime).
    InvalidInfo,
    /// An information type this driver does not answer.
    UnknownInfoType,
    /// GetPosition on a directory, which has no position to report.
    DirectoryPosition,
    /// OpenVolume on a simple file system whose volume is not mounted.
    VolumeGone,
    /// No mounted volume on the device a path names.
    NoFileSystem,
    /// The path names a directory where a file is wanted.
    NotAFile,
    /// No memory for what the call needs (`EFI_OUT_OF_RESOURCES`).
    OutOfResources,
}

impl From<OutOfMemory> for Error {
    fn from(_: OutOfMemory) -> Error {
        Error::OutOfResources
    }
}

impl From<fat::Error> for Error {
    fn from(e: fat::Error) -> Error {
        Error::Fat(e)
    }
}

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        use fat::Error as F;
        match e {
            Error::Fat(e) => match e {
                F::Io(_) | F::Deleted | F::PositionPastEnd => Status::DEVICE_ERROR,
                F::ForeignHandle => Status::INVALID_PARAMETER,
                F::NotFat | F::IsADirectory | F::Unsupported => Status::UNSUPPORTED,
                F::Corrupt => Status::VOLUME_CORRUPTED,
                F::NotFound | F::NotADirectory => Status::NOT_FOUND,
                F::InvalidName => Status::INVALID_PARAMETER,
                F::AlreadyExists | F::AccessDenied => Status::ACCESS_DENIED,
                F::WriteProtected => Status::WRITE_PROTECTED,
                F::VolumeFull | F::FileTooLarge => Status::VOLUME_FULL,
                F::DirectoryNotEmpty => Status::WARN_DELETE_FAILURE,
                F::OutOfMemory => Status::OUT_OF_RESOURCES,
            },
            Error::BadBuffer | Error::InvalidInfo => Status::INVALID_PARAMETER,
            Error::BufferTooSmall => Status::BUFFER_TOO_SMALL,
            Error::BadBufferSize => Status::BAD_BUFFER_SIZE,
            Error::UnknownInfoType | Error::DirectoryPosition => Status::UNSUPPORTED,
            Error::VolumeGone => Status::DEVICE_ERROR,
            Error::NoFileSystem | Error::NotAFile => Status::NOT_FOUND,
            Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

/// How far a file name passed to Open is followed for its NUL. FAT bounds a component at 255
/// characters; this leaves room for any path of them a loader passes.
const NAME_MAX: usize = 0x8000;

/// Mount a FAT volume on `dev` if it holds one, and give its handle a simple file system.
pub fn probe(dev: Key) {
    let Ok(fs) = FileSystem::mount(Disk(dev), Rtc, MountOptions::default()) else {
        return;
    };
    let mut handle = block::DEVICES.with(|d| d.payload(dev).handle);
    // Everything is reserved before the volume is recorded, so a volume never lacks its
    // interface.
    if FILE_SYSTEMS.with(|f| f.try_reserve(1)).is_err() {
        return;
    }
    let Ok(s) = mem::try_box(sfs::Protocol {
        revision: sfs::REVISION,
        open_volume,
    }) else {
        return;
    };
    let Some(vol) = VOLUMES.with(|v| v.try_push(Volume { fs, handle }).ok().map(|()| v.len() - 1))
    else {
        return;
    };
    // Leaked: a volume's interface lives for the boot.
    let s = Box::into_raw(s);
    // Reserved above.
    let _ = FILE_SYSTEMS.with(|f| f.try_push((s.addr(), vol)));
    let _ = handles::install_many(&mut handle, &[(sfs::PROTOCOL_GUID, s as *mut c_void)]);
    crate::debug!("cardea: FAT volume on device {dev:?}");
}

/// A protocol for `f`, recorded as open; None, with `f` closed, when the heap cannot record it.
fn new_handle(vol: usize, f: File) -> Option<*mut file::Protocol> {
    let close_file = |f| VOLUMES.with(|v| v.get_mut(vol).map(|v| v.fs.close(f)));
    if OPEN.with(|o| o.try_reserve(1)).is_err() {
        close_file(f);
        return None;
    }
    let h = mem::try_box(FileHandle {
        proto: file::Protocol {
            revision: file::REVISION,
            open,
            close,
            delete,
            read,
            write,
            get_position,
            set_position,
            get_info,
            set_info,
            flush,
            open_ex,
            read_ex,
            write_ex,
            flush_ex,
        },
        vol,
        file: None,
    });
    let Ok(mut h) = h else {
        close_file(f);
        return None;
    };
    h.file = Some(f);
    let p = Box::into_raw(h);
    // Reserved above.
    let _ = OPEN.with(|o| o.try_push(p.addr()));
    Some(p as *mut file::Protocol)
}

/// The handle behind a caller's `This`, or None when it is not an open handle.
fn handle<'a>(this: *mut file::Protocol) -> Option<&'a mut FileHandle> {
    let p = this.cast::<FileHandle>();
    if !OPEN.with(|o| o.contains(&p.addr())) {
        return None;
    }
    // SAFETY: a `FileHandle` `new_handle` leaked and `release` has not taken back: live, and
    // the driver's alone between calls.
    Some(unsafe { &mut *p })
}

/// The volume behind a caller's simple file system `This`, if it is one `probe` installed.
fn volume_of(this: *mut sfs::Protocol) -> Option<usize> {
    FILE_SYSTEMS.with(|f| f.iter().find(|&&(a, _)| a == this.addr()).map(|&(_, v)| v))
}

/// Run `f` on a handle's volume and file.
fn with_file<R>(
    this: *mut file::Protocol,
    f: impl FnOnce(&mut FileSystem<Disk, Rtc>, &mut File) -> R,
) -> Option<R> {
    let h = handle(this)?;
    let file = h.file.as_mut()?;
    VOLUMES.with(|v| v.get_mut(h.vol).map(|vol| f(&mut vol.fs, file)))
}

unsafe extern "efiapi" fn open_volume(
    this: *mut sfs::Protocol,
    root: *mut *mut file::Protocol,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let (Some(vol), Some(mut root)) = (volume_of(this), unsafe { Out::new(root) }) else {
        return Status::INVALID_PARAMETER;
    };
    match VOLUMES.with(|v| v.get_mut(vol).map(|v| v.fs.root())) {
        Some(f) => {
            let Some(h) = new_handle(vol, f) else {
                return Status::OUT_OF_RESOURCES;
            };
            root.set(h);
            Status::SUCCESS
        }
        None => Error::VolumeGone.into(),
    }
}

unsafe extern "efiapi" fn open(
    this: *mut file::Protocol,
    new: *mut *mut file::Protocol,
    name: *mut u16,
    mode: u64,
    attributes: u64,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let (Some(mut new), false) = (unsafe { Out::new(new) }, name.is_null()) else {
        return Status::INVALID_PARAMETER;
    };
    let mode = match mode {
        file::MODE_READ => OpenMode::Read,
        m if m == file::MODE_READ | file::MODE_WRITE => OpenMode::ReadWrite,
        m if m == file::MODE_READ | file::MODE_WRITE | file::MODE_CREATE => OpenMode::Create,
        _ => return Status::INVALID_PARAMETER,
    };
    if mode == OpenMode::Create && attributes & (!file::VALID_ATTR | file::READ_ONLY) != 0 {
        return Status::INVALID_PARAMETER;
    }
    let Some(vol) = handle(this).map(|h| h.vol) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's NUL-terminated file name (abi contract).
    let Some(path) = (unsafe { abi::str16(name, NAME_MAX) }) else {
        return Status::INVALID_PARAMETER;
    };
    match with_file(this, |fs, from| fs.open(from, path, mode, attributes as u8)) {
        Some(Ok(f)) => {
            let Some(h) = new_handle(vol, f) else {
                return Status::OUT_OF_RESOURCES;
            };
            new.set(h);
            Status::SUCCESS
        }
        Some(Err(e)) => Error::from(e).into(),
        None => Status::INVALID_PARAMETER,
    }
}

/// Take back the handle behind a caller's `This`, which Close and Delete consume.
fn release(this: *mut file::Protocol) -> Option<(usize, File)> {
    let p: *mut FileHandle = handle(this)?;
    OPEN.with(|o| o.retain(|&a| a != p.addr()));
    // SAFETY: an open handle, which `new_handle` leaked from a Box and which is now no longer
    // recorded, so this is the only time it is taken back.
    let h = unsafe { Box::from_raw(p) };
    let vol = h.vol;
    h.file.map(|f| (vol, f))
}

unsafe extern "efiapi" fn close(this: *mut file::Protocol) -> Status {
    if let Some((vol, f)) = release(this) {
        VOLUMES.with(|v| {
            if let Some(v) = v.get_mut(vol) {
                let _ = v.fs.close(f);
            }
        });
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn delete(this: *mut file::Protocol) -> Status {
    let Some((vol, f)) = release(this) else {
        return Status::INVALID_PARAMETER;
    };
    match VOLUMES.with(|v| v.get_mut(vol).map(|v| v.fs.delete(f))) {
        Some(Ok(())) => Status::SUCCESS,
        _ => Status::WARN_DELETE_FAILURE,
    }
}

const FILE_INFO_SIZE: usize = 80;
const SYSTEM_INFO_SIZE: usize = 36;

fn put_time(b: &mut [u8], t: &Timestamp) {
    b[0..2].copy_from_slice(&t.year.to_le_bytes());
    b[2] = t.month;
    b[3] = t.day;
    b[4] = t.hour;
    b[5] = t.minute;
    b[6] = t.second;
    b[7] = 0;
    b[8..12].copy_from_slice(&t.nanosecond.to_le_bytes());
    b[12..14].copy_from_slice(&efi::UNSPECIFIED_TIMEZONE.to_le_bytes());
    b[14] = 0;
    b[15] = 0;
}

fn get_time(b: &[u8]) -> Timestamp {
    Timestamp {
        year: u16::from_le_bytes([b[0], b[1]]),
        month: b[2],
        day: b[3],
        hour: b[4],
        minute: b[5],
        second: b[6],
        nanosecond: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
    }
}

fn file_info_bytes(i: &cardea_fat::FileInfo) -> Result<Vec<u8>, OutOfMemory> {
    let size = FILE_INFO_SIZE + 2 * (i.name.len() + 1);
    let mut b = try_vec(0u8, size)?;
    b[0..8].copy_from_slice(&(size as u64).to_le_bytes());
    b[8..16].copy_from_slice(&i.size.to_le_bytes());
    b[16..24].copy_from_slice(&i.physical_size.to_le_bytes());
    put_time(&mut b[24..40], &i.create_time);
    put_time(&mut b[40..56], &i.last_access_time);
    put_time(&mut b[56..72], &i.modification_time);
    b[72..80].copy_from_slice(&(i.attributes as u64).to_le_bytes());
    for (k, c) in i.name.iter().enumerate() {
        b[80 + 2 * k..82 + 2 * k].copy_from_slice(&c.to_le_bytes());
    }
    Ok(b)
}

/// What a Read hands back: the bytes it read, or the size of the directory entry a buffer was
/// too small for.
enum ReadOut {
    Done(usize),
    TooSmall(usize),
}

unsafe extern "efiapi" fn read(
    this: *mut file::Protocol,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    crate::virtio::gpu::present_due();
    // SAFETY: the caller's in/out size (abi contract).
    let Some(mut size) = (unsafe { InOut::new(size) }) else {
        return Status::INVALID_PARAMETER;
    };
    let want = size.get();
    let r = with_file(this, |fs, f| -> Result<ReadOut, Error> {
        if fs.info(f)?.is_directory() {
            // A directory reads as its entries, one EFI_FILE_INFO per call. The entry is
            // consumed only once it is certain to be handed over: a buffer too small or
            // missing leaves it for the next call.
            let Some(next) = fs.peek_dir(f)? else {
                return Ok(ReadOut::Done(0));
            };
            let bytes = file_info_bytes(&next)?;
            if bytes.len() > want {
                return Ok(ReadOut::TooSmall(bytes.len()));
            }
            // SAFETY: the caller's buffer, which it said holds `want >= bytes.len()` bytes
            // (abi contract).
            let out =
                unsafe { abi::slice_mut(buf as *mut u8, bytes.len()) }.ok_or(Error::BadBuffer)?;
            fs.read_dir(f)?;
            out.copy_from_slice(&bytes);
            return Ok(ReadOut::Done(bytes.len()));
        }
        let out = if want == 0 {
            &mut [][..]
        } else {
            // SAFETY: the caller's `want`-byte buffer (abi contract).
            unsafe { abi::slice_mut(buf as *mut u8, want) }.ok_or(Error::BadBuffer)?
        };
        Ok(ReadOut::Done(fs.read(f, out)?))
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(e)) => e.into(),
        Some(Ok(ReadOut::Done(n))) => {
            size.set(n);
            Status::SUCCESS
        }
        Some(Ok(ReadOut::TooSmall(n))) => {
            size.set(n);
            Error::BufferTooSmall.into()
        }
    }
}

unsafe extern "efiapi" fn write(
    this: *mut file::Protocol,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    // SAFETY: the caller's in/out size (abi contract).
    let Some(mut size) = (unsafe { InOut::new(size) }) else {
        return Status::INVALID_PARAMETER;
    };
    let n = size.get();
    let data = if n == 0 {
        &[][..]
    } else {
        // SAFETY: the caller's `n`-byte buffer (abi contract).
        let Some(data) = (unsafe { abi::slice(buf as *const u8, n) }) else {
            return Status::INVALID_PARAMETER;
        };
        data
    };
    match with_file(this, |fs, f| fs.write(f, data)) {
        None => Status::INVALID_PARAMETER,
        Some(Ok(w)) => {
            size.set(w);
            Status::SUCCESS
        }
        Some(Err(e)) => {
            size.set(0);
            Error::from(e).into()
        }
    }
}

unsafe extern "efiapi" fn get_position(this: *mut file::Protocol, pos: *mut u64) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut pos) = (unsafe { Out::new(pos) }) else {
        return Status::INVALID_PARAMETER;
    };
    let r = with_file(this, |fs, f| -> Result<u64, Error> {
        if fs.info(f)?.is_directory() {
            return Err(Error::DirectoryPosition);
        }
        Ok(fs.position(f))
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(e)) => e.into(),
        Some(Ok(p)) => {
            pos.set(p);
            Status::SUCCESS
        }
    }
}

unsafe extern "efiapi" fn set_position(this: *mut file::Protocol, pos: u64) -> Status {
    let r = with_file(this, |fs, f| {
        let pos = if pos == u64::MAX {
            fs.info(f)?.size
        } else {
            pos
        };
        fs.set_position(f, pos)
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Ok(())) => Status::SUCCESS,
        Some(Err(e)) => Error::from(e).into(),
    }
}

unsafe extern "efiapi" fn get_info(
    this: *mut file::Protocol,
    kind: *mut Guid,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    // SAFETY: the caller's information type, copied, and its in/out size (abi contract).
    let (Some(kind), Some(mut size)) = (unsafe { abi::read(kind) }, unsafe { InOut::new(size) })
    else {
        return Status::INVALID_PARAMETER;
    };
    let r = with_file(this, |fs, f| -> Result<Vec<u8>, Error> {
        if kind == file::INFO_ID {
            return Ok(file_info_bytes(&fs.info(f)?)?);
        }
        if kind == file::SYSTEM_INFO_ID {
            let v = fs.volume_info()?;
            let len = SYSTEM_INFO_SIZE + 2 * (v.label.len() + 1);
            let mut b = try_vec(0u8, len)?;
            b[0..8].copy_from_slice(&(len as u64).to_le_bytes());
            b[8] = v.read_only as u8;
            b[16..24].copy_from_slice(&v.volume_size.to_le_bytes());
            b[24..32].copy_from_slice(&v.free_space.to_le_bytes());
            b[32..36].copy_from_slice(&v.block_size.to_le_bytes());
            for (k, c) in v.label.iter().enumerate() {
                b[36 + 2 * k..38 + 2 * k].copy_from_slice(&c.to_le_bytes());
            }
            return Ok(b);
        }
        if kind == file::SYSTEM_VOLUME_LABEL_ID {
            let l = fs.volume_label()?;
            let mut b = try_vec(0u8, 2 * (l.len() + 1))?;
            for (k, c) in l.iter().enumerate() {
                b[2 * k..2 * k + 2].copy_from_slice(&c.to_le_bytes());
            }
            return Ok(b);
        }
        Err(Error::UnknownInfoType)
    });
    let bytes = match r {
        None => return Status::INVALID_PARAMETER,
        Some(Err(e)) => return e.into(),
        Some(Ok(b)) => b,
    };
    // As every variable-size UEFI output: the size says what is needed, then a buffer too
    // small or missing refuses.
    let have = size.get();
    size.set(bytes.len());
    if have < bytes.len() {
        return Error::BufferTooSmall.into();
    }
    // SAFETY: the caller's buffer, which it said holds `have >= bytes.len()` bytes (abi
    // contract).
    let Some(out) = (unsafe { abi::slice_mut(buf as *mut u8, bytes.len()) }) else {
        return Error::BadBuffer.into();
    };
    out.copy_from_slice(&bytes);
    Status::SUCCESS
}

/// The `Size` field an EFI_FILE_INFO or EFI_FILE_SYSTEM_INFO buffer opens with.
fn info_size(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap_or_default())
}

/// An EFI_TIME of a SetInfo buffer: None when it is all zero (the time stays), the time when
/// it is one FAT can hold, else `EFI_INVALID_PARAMETER` (edk2's FatIsValidTime).
fn time_update(b: &[u8]) -> Result<Option<Timestamp>, Error> {
    if b[..16].iter().all(|&x| x == 0) {
        return Ok(None);
    }
    let t = get_time(b);
    let days = match t.month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if t.year.is_multiple_of(4)
            && (!t.year.is_multiple_of(100) || t.year.is_multiple_of(400)) =>
        {
            29
        }
        2 => 28,
        _ => 0,
    };
    let valid = (1980..=2107).contains(&t.year)
        && (1..=days).contains(&t.day)
        && t.hour <= 23
        && t.minute <= 59
        && t.second <= 59
        && t.nanosecond <= 999_999_999;
    if valid {
        Ok(Some(t))
    } else {
        Err(Error::InvalidInfo)
    }
}

fn units(b: &[u8]) -> Result<Vec<u16>, OutOfMemory> {
    try_collect(
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&c| c != 0),
    )
}

unsafe extern "efiapi" fn set_info(
    this: *mut file::Protocol,
    kind: *mut Guid,
    size: usize,
    buf: *mut c_void,
) -> Status {
    // SAFETY: the caller's information type, copied, and its `size`-byte buffer (abi contract).
    let (Some(kind), Some(b)) = (unsafe { abi::read(kind) }, unsafe {
        abi::slice(buf as *const u8, size)
    }) else {
        return Status::INVALID_PARAMETER;
    };
    let r = with_file(this, |fs, f| -> Result<(), Error> {
        if kind == file::INFO_ID {
            // As edk2's FatSetFileInfo: the buffer holds at least a name's terminator, and
            // the structure's own Size does not run past the buffer.
            if size < FILE_INFO_SIZE + 2 || info_size(b) > size as u64 {
                return Err(Error::BadBufferSize);
            }
            let cur = fs.info(f)?;
            let new_size = u64::from_le_bytes(b[8..16].try_into().unwrap_or_default());
            let attrs = u64::from_le_bytes(b[72..80].try_into().unwrap_or_default());
            if attrs & !file::VALID_ATTR != 0 {
                return Err(Error::InvalidInfo);
            }
            let (c, a, m) = (
                time_update(&b[24..40])?,
                time_update(&b[40..56])?,
                time_update(&b[56..72])?,
            );
            let name = units(&b[FILE_INFO_SIZE..])?;
            if !name.is_empty() && name != cur.name {
                fs.rename(f, &name)?;
            }
            if attrs as u8 != cur.attributes {
                fs.set_attributes(f, attrs as u8)?;
            }
            if !cur.is_directory() && new_size != cur.size {
                fs.set_size(f, new_size)?;
            }
            if c.is_some_and(|t| t != cur.create_time)
                || a.is_some_and(|t| t != cur.last_access_time)
                || m.is_some_and(|t| t != cur.modification_time)
            {
                fs.set_times(f, c, a, m)?;
            }
            return Ok(());
        }
        if kind == file::SYSTEM_INFO_ID {
            if size < SYSTEM_INFO_SIZE + 2 || info_size(b) > size as u64 {
                return Err(Error::BadBufferSize);
            }
            return Ok(fs.set_volume_label(&units(&b[SYSTEM_INFO_SIZE..])?)?);
        }
        if kind == file::SYSTEM_VOLUME_LABEL_ID {
            return Ok(fs.set_volume_label(&units(b)?)?);
        }
        Err(Error::UnknownInfoType)
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(e)) => e.into(),
        Some(Ok(())) => Status::SUCCESS,
    }
}

unsafe extern "efiapi" fn flush(this: *mut file::Protocol) -> Status {
    match with_file(this, |fs, _| fs.flush()) {
        None => Status::INVALID_PARAMETER,
        Some(Ok(())) => Status::SUCCESS,
        Some(Err(e)) => Error::from(e).into(),
    }
}

// The asynchronous (revision 2) calls; the protocol reports revision 1, so callers do not use
// them.
unsafe extern "efiapi" fn open_ex(
    _this: *mut file::Protocol,
    _new: *mut *mut file::Protocol,
    _name: *mut u16,
    _mode: u64,
    _attributes: u64,
    _token: *mut file::IoToken,
) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn read_ex(_this: *mut file::Protocol, _t: *mut file::IoToken) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn write_ex(_this: *mut file::Protocol, _t: *mut file::IoToken) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn flush_ex(_this: *mut file::Protocol, _t: *mut file::IoToken) -> Status {
    Status::UNSUPPORTED
}

/// Read a whole file from the file system on `device`.
pub fn read_file(device: Handle, path: &[u16]) -> Result<Vec<u8>, Error> {
    VOLUMES
        .with(|v| {
            let vol = v
                .iter_mut()
                .find(|v| v.handle == device)
                .ok_or(Error::NoFileSystem)?;
            let root = vol.fs.root();
            let r = (|| -> Result<Vec<u8>, Error> {
                let mut f = vol.fs.open(&root, path, OpenMode::Read, 0)?;
                let r = (|| {
                    let info = vol.fs.info(&f)?;
                    if info.is_directory() {
                        return Err(Error::NotAFile);
                    }
                    // The size is the directory entry's word, from a hostile disk: ask the
                    // allocator rather than panic on its answer.
                    let size = info.size as usize;
                    let mut data = try_vec(0u8, size)?;
                    let mut done = 0;
                    while done < data.len() {
                        let n = vol.fs.read(&mut f, &mut data[done..])?;
                        if n == 0 {
                            break;
                        }
                        done += n;
                    }
                    data.truncate(done);
                    Ok(data)
                })();
                let _ = vol.fs.close(f);
                r
            })();
            let _ = vol.fs.close(root);
            r
        })
        .inspect(|_| crate::partitions::measure_gpt_of(device))
}

/// Every handle with a simple file system, in discovery order.
pub fn file_systems() -> Vec<Handle> {
    handles::handles_with(&sfs::PROTOCOL_GUID)
}

/// The block device behind a handle.
pub fn block_device(h: Handle) -> Option<Key> {
    block::by_handle(h)
}
