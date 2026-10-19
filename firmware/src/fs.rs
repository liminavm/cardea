// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Simple file systems: FAT volumes on block devices, as EFI_SIMPLE_FILE_SYSTEM_PROTOCOL and
//! EFI_FILE_PROTOCOL (UEFI 2.10 §13.4, §13.5), with cardea-fat.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

use cardea_fat::{Clock, Error, File, FileSystem, MountOptions, OpenMode, Timestamp};
use r_efi::efi::{self, Guid, Handle, Status};
use r_efi::protocols::{file, simple_file_system as sfs};

use crate::block::BlockDevice;
use crate::efi::handles;
use crate::sync::Global;
use crate::{block, runtime};

/// A block device as cardea-fat sees it.
struct Disk(*mut BlockDevice);

impl cardea_fat::BlockDevice for Disk {
    fn block_size(&self) -> u32 {
        unsafe { (*self.0).block_size() }
    }
    fn num_blocks(&self) -> u64 {
        unsafe { (*self.0).blocks() }
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_fat::IoError> {
        unsafe { (*self.0).read(lba, buf) }.map_err(|_| cardea_fat::IoError::Device)
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), cardea_fat::IoError> {
        if self.is_read_only() {
            return Err(cardea_fat::IoError::WriteProtected);
        }
        unsafe { (*self.0).write(lba, buf) }.map_err(|_| cardea_fat::IoError::Device)
    }
    fn flush(&mut self) -> Result<(), cardea_fat::IoError> {
        unsafe { (*self.0).flush() }.map_err(|_| cardea_fat::IoError::Device)
    }
    fn is_read_only(&self) -> bool {
        unsafe { (*self.0).media.read_only }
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

#[repr(C)]
struct Sfs {
    proto: sfs::Protocol,
    vol: usize,
}

#[repr(C)]
struct FileHandle {
    proto: file::Protocol,
    vol: usize,
    file: Option<File>,
}

fn status(e: Error) -> Status {
    match e {
        Error::Io(_) | Error::Deleted | Error::PositionPastEnd => Status::DEVICE_ERROR,
        Error::ForeignHandle => Status::INVALID_PARAMETER,
        Error::NotFat | Error::IsADirectory | Error::Unsupported => Status::UNSUPPORTED,
        Error::Corrupt => Status::VOLUME_CORRUPTED,
        Error::NotFound | Error::NotADirectory => Status::NOT_FOUND,
        Error::InvalidName => Status::INVALID_PARAMETER,
        Error::AlreadyExists | Error::AccessDenied => Status::ACCESS_DENIED,
        Error::WriteProtected => Status::WRITE_PROTECTED,
        Error::VolumeFull | Error::FileTooLarge => Status::VOLUME_FULL,
        Error::DirectoryNotEmpty => Status::WARN_DELETE_FAILURE,
    }
}

/// Mount a FAT volume on `dev` if it holds one, and give its handle a simple file system.
pub fn probe(dev: *mut BlockDevice) {
    let Ok(fs) = FileSystem::mount(Disk(dev), Rtc, MountOptions::default()) else {
        return;
    };
    let mut handle = unsafe { (*dev).handle };
    let vol = VOLUMES.with(|v| {
        v.push(Volume { fs, handle });
        v.len() - 1
    });
    let s = Box::into_raw(Box::new(Sfs {
        proto: sfs::Protocol {
            revision: sfs::REVISION,
            open_volume,
        },
        vol,
    }));
    let _ = handles::install_many(&mut handle, &[(sfs::PROTOCOL_GUID, s as *mut c_void)]);
    crate::debug!("cardea: FAT volume on {:#x}", dev as usize);
}

fn new_handle(vol: usize, f: File) -> *mut file::Protocol {
    Box::into_raw(Box::new(FileHandle {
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
        file: Some(f),
    })) as *mut file::Protocol
}

/// The handle behind a caller's `This`, once it is non-null.
fn handle<'a>(this: *mut file::Protocol) -> Option<&'a mut FileHandle> {
    // SAFETY: non-null; the caller's word that it is a protocol this driver installed, which
    // is the first field of a `FileHandle`.
    (!this.is_null()).then(|| unsafe { &mut *(this as *mut FileHandle) })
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

/// Why an entry point refused: the file system's reason, or a status of the protocol's own
/// (a buffer, a size, an argument), so no file-system error is borrowed to mean another thing.
enum Fail {
    Fs(Error),
    Efi(Status),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Fail {
        Fail::Fs(e)
    }
}

fn fail(f: Fail) -> Status {
    match f {
        Fail::Fs(e) => status(e),
        Fail::Efi(s) => s,
    }
}

unsafe extern "efiapi" fn open_volume(
    this: *mut sfs::Protocol,
    root: *mut *mut file::Protocol,
) -> Status {
    if this.is_null() || root.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let vol = unsafe { (*(this as *mut Sfs)).vol };
    match VOLUMES.with(|v| v.get_mut(vol).map(|v| v.fs.root())) {
        Some(f) => {
            unsafe { *root = new_handle(vol, f) };
            Status::SUCCESS
        }
        None => Status::DEVICE_ERROR,
    }
}

unsafe fn ucs2<'a>(p: *const u16) -> &'a [u16] {
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

unsafe extern "efiapi" fn open(
    this: *mut file::Protocol,
    new: *mut *mut file::Protocol,
    name: *mut u16,
    mode: u64,
    attributes: u64,
) -> Status {
    if new.is_null() || name.is_null() {
        return Status::INVALID_PARAMETER;
    }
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
    // SAFETY: non-null; the caller's word that it is a NUL-terminated string.
    let path = unsafe { ucs2(name) };
    match with_file(this, |fs, from| fs.open(from, path, mode, attributes as u8)) {
        Some(Ok(f)) => {
            unsafe { *new = new_handle(vol, f) };
            Status::SUCCESS
        }
        Some(Err(e)) => status(e),
        None => Status::INVALID_PARAMETER,
    }
}

fn release(this: *mut file::Protocol) -> Option<(usize, File)> {
    if this.is_null() {
        return None;
    }
    let h = unsafe { Box::from_raw(this as *mut FileHandle) };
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

fn file_info_bytes(i: &cardea_fat::FileInfo) -> Vec<u8> {
    let size = FILE_INFO_SIZE + 2 * (i.name.len() + 1);
    let mut b = vec![0u8; size];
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
    b
}

/// Copy `bytes` out to a caller's (size, buffer), as every variable-size UEFI output does.
unsafe fn give(bytes: &[u8], size: *mut usize, buf: *mut c_void) -> Status {
    let have = unsafe { *size };
    unsafe { *size = bytes.len() };
    if have < bytes.len() {
        return Status::BUFFER_TOO_SMALL;
    }
    if buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn read(
    this: *mut file::Protocol,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    if size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: non-null; the caller's word for the rest.
    let want = unsafe { *size };
    let r = with_file(this, |fs, f| -> Result<Result<usize, Vec<u8>>, Fail> {
        if fs.info(f)?.is_directory() {
            // A directory reads as its entries, one EFI_FILE_INFO per call. The entry is
            // consumed only once it is certain to be handed over: a buffer too small or
            // missing leaves it for the next call.
            let Some(next) = fs.peek_dir(f)? else {
                return Ok(Ok(0));
            };
            let bytes = file_info_bytes(&next);
            if bytes.len() > want {
                return Ok(Err(bytes));
            }
            if buf.is_null() {
                return Err(Fail::Efi(Status::INVALID_PARAMETER));
            }
            fs.read_dir(f)?;
            return Ok(Err(bytes));
        }
        if want > 0 && buf.is_null() {
            return Err(Fail::Efi(Status::INVALID_PARAMETER));
        }
        let out = if want == 0 {
            &mut [][..]
        } else {
            // SAFETY: non-null; the caller's word for `want` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, want) }
        };
        Ok(Ok(fs.read(f, out)?))
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(f)) => fail(f),
        Some(Ok(Ok(n))) => {
            // SAFETY: non-null, checked above.
            unsafe { *size = n };
            Status::SUCCESS
        }
        // SAFETY: `size` is non-null; `give` checks `buf`.
        Some(Ok(Err(entry))) => unsafe { give(&entry, size, buf) },
    }
}

unsafe extern "efiapi" fn write(
    this: *mut file::Protocol,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    if size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let n = unsafe { *size };
    if n > 0 && buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let data = if n == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buf as *const u8, n) }
    };
    match with_file(this, |fs, f| fs.write(f, data)) {
        None => Status::INVALID_PARAMETER,
        Some(Ok(w)) => {
            unsafe { *size = w };
            Status::SUCCESS
        }
        Some(Err(e)) => {
            unsafe { *size = 0 };
            status(e)
        }
    }
}

unsafe extern "efiapi" fn get_position(this: *mut file::Protocol, pos: *mut u64) -> Status {
    if pos.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match with_file(this, |fs, f| {
        Ok::<_, Error>((fs.info(f)?.is_directory(), fs.position(f)))
    }) {
        None => Status::INVALID_PARAMETER,
        Some(Err(e)) => status(e),
        Some(Ok((true, _))) => Status::UNSUPPORTED,
        Some(Ok((false, p))) => {
            unsafe { *pos = p };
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
        Some(Err(e)) => status(e),
    }
}

unsafe extern "efiapi" fn get_info(
    this: *mut file::Protocol,
    kind: *mut Guid,
    size: *mut usize,
    buf: *mut c_void,
) -> Status {
    if kind.is_null() || size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let kind = unsafe { *kind };
    let r = with_file(this, |fs, f| -> Result<Vec<u8>, Error> {
        if kind == file::INFO_ID {
            return Ok(file_info_bytes(&fs.info(f)?));
        }
        if kind == file::SYSTEM_INFO_ID {
            let v = fs.volume_info()?;
            let len = SYSTEM_INFO_SIZE + 2 * (v.label.len() + 1);
            let mut b = vec![0u8; len];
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
            let mut b = vec![0u8; 2 * (l.len() + 1)];
            for (k, c) in l.iter().enumerate() {
                b[2 * k..2 * k + 2].copy_from_slice(&c.to_le_bytes());
            }
            return Ok(b);
        }
        Err(Error::Unsupported)
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(e)) => status(e),
        Some(Ok(b)) => unsafe { give(&b, size, buf) },
    }
}

/// The `Size` field an EFI_FILE_INFO or EFI_FILE_SYSTEM_INFO buffer opens with.
fn info_size(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap_or_default())
}

/// An EFI_TIME of a SetInfo buffer: None when it is all zero (the time stays), the time when
/// it is one FAT can hold, else `EFI_INVALID_PARAMETER` (edk2's FatIsValidTime).
fn time_update(b: &[u8]) -> Result<Option<Timestamp>, Fail> {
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
        Err(Fail::Efi(Status::INVALID_PARAMETER))
    }
}

fn units(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .collect()
}

unsafe extern "efiapi" fn set_info(
    this: *mut file::Protocol,
    kind: *mut Guid,
    size: usize,
    buf: *mut c_void,
) -> Status {
    if kind.is_null() || buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: non-null; the caller's word that it is a GUID.
    let kind = unsafe { *kind };
    // SAFETY: non-null; the caller's word for `size` bytes.
    let b = unsafe { core::slice::from_raw_parts(buf as *const u8, size) };
    let r = with_file(this, |fs, f| -> Result<(), Fail> {
        if kind == file::INFO_ID {
            // As edk2's FatSetFileInfo: the buffer holds at least a name's terminator, and
            // the structure's own Size does not run past the buffer.
            if size < FILE_INFO_SIZE + 2 || info_size(b) > size as u64 {
                return Err(Fail::Efi(Status::BAD_BUFFER_SIZE));
            }
            let cur = fs.info(f)?;
            let new_size = u64::from_le_bytes(b[8..16].try_into().unwrap_or_default());
            let attrs = u64::from_le_bytes(b[72..80].try_into().unwrap_or_default());
            if attrs & !file::VALID_ATTR != 0 {
                return Err(Fail::Efi(Status::INVALID_PARAMETER));
            }
            let (c, a, m) = (
                time_update(&b[24..40])?,
                time_update(&b[40..56])?,
                time_update(&b[56..72])?,
            );
            let name = units(&b[FILE_INFO_SIZE..]);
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
                return Err(Fail::Efi(Status::BAD_BUFFER_SIZE));
            }
            return Ok(fs.set_volume_label(&units(&b[SYSTEM_INFO_SIZE..]))?);
        }
        if kind == file::SYSTEM_VOLUME_LABEL_ID {
            return Ok(fs.set_volume_label(&units(b))?);
        }
        Err(Fail::Fs(Error::Unsupported))
    });
    match r {
        None => Status::INVALID_PARAMETER,
        Some(Err(f)) => fail(f),
        Some(Ok(())) => Status::SUCCESS,
    }
}

unsafe extern "efiapi" fn flush(this: *mut file::Protocol) -> Status {
    match with_file(this, |fs, _| fs.flush()) {
        None => Status::INVALID_PARAMETER,
        Some(Ok(())) => Status::SUCCESS,
        Some(Err(e)) => status(e),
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
pub fn read_file(device: Handle, path: &[u16]) -> Result<Vec<u8>, Status> {
    VOLUMES
        .with(|v| {
            let vol = v
                .iter_mut()
                .find(|v| v.handle == device)
                .ok_or(Status::NOT_FOUND)?;
            let root = vol.fs.root();
            let r = (|| -> Result<Vec<u8>, Status> {
                let mut f = vol
                    .fs
                    .open(&root, path, OpenMode::Read, 0)
                    .map_err(status)?;
                let r = (|| {
                    let info = vol.fs.info(&f).map_err(status)?;
                    if info.is_directory() {
                        return Err(Status::NOT_FOUND);
                    }
                    // The size is the directory entry's word, from a hostile disk: ask the
                    // allocator rather than panic on its answer.
                    let size = info.size as usize;
                    let mut data = Vec::new();
                    data.try_reserve_exact(size)
                        .map_err(|_| Status::OUT_OF_RESOURCES)?;
                    data.resize(size, 0);
                    let mut done = 0;
                    while done < data.len() {
                        let n = vol.fs.read(&mut f, &mut data[done..]).map_err(status)?;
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
pub fn block_device(h: Handle) -> Option<*mut BlockDevice> {
    block::DEVICES.with(|v| v.iter().copied().find(|&d| unsafe { (*d).handle } == h))
}
