// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The hostile loader: a UEFI application that calls the firmware's services the way a buggy or
//! malicious image may, and reports on the console what came back. Each case prints
//! `hostile: PASS <name>` or `hostile: FAIL <name>: <why>`; the run ends with
//! `hostile: done, <n> failed` and a shutdown. A firmware that panics or hangs never prints the
//! last line, which `run.sh` counts as a failure.
//!
//! It boots from a read-only disk (`run.sh`), so it may also probe write protection.
//!
//! Its last cases run after ExitBootServices, as the OS does, on the firmware's own page tables:
//! there is no console by then, so they report straight to the UART of QEMU's `virt` machine.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::fmt::{self, Write};
use core::ptr::{null, null_mut};

use r_efi::efi::{self, Guid, Handle, Status, SystemTable};
use r_efi::protocols::{
    disk_io, file, graphics_output as gop, loaded_image, memory_attribute as ma,
    simple_file_system as sfs, simple_text_input_ex as stix, simple_text_output as sto,
};

static mut ST: *mut SystemTable = null_mut();
static mut IMAGE: Handle = null_mut();

fn st() -> &'static SystemTable {
    // SAFETY: set once at entry from the firmware's system table, which outlives the app.
    unsafe { &*ST }
}

fn bs() -> &'static efi::BootServices {
    // SAFETY: the system table's boot services, valid until ExitBootServices; the cases after it
    // use what `leave` kept.
    unsafe { &*st().boot_services }
}

/// QEMU `virt`'s PL011, and its virtio-mmio slots (`hw/arm/virt.c`, `a15memmap`).
const UART: usize = 0x0900_0000;
const VIRTIO_MMIO: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;

/// Boot services and a protocol, kept past ExitBootServices as a careless runtime driver would.
struct Kept {
    disk: *mut block_io::Protocol,
    allocate_pool: efi::BootAllocatePool,
    allocate_pages: efi::BootAllocatePages,
}
static mut KEPT: Option<Kept> = None;

fn uart_put(b: u8) {
    // SAFETY: the machine's UART, which the firmware's page tables map as a device.
    unsafe {
        while core::ptr::read_volatile((UART + 0x18) as *const u32) & (1 << 5) != 0 {}
        core::ptr::write_volatile(UART as *mut u32, b as u32);
    }
}

/// Console output, through the firmware's ConOut (which also reaches the serial line).
struct Con;

impl Write for Con {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if st().con_out.is_null() {
            s.bytes().for_each(uart_put);
            return Ok(());
        }
        let mut buf = [0u16; 128];
        let mut n = 0;
        for c in s.encode_utf16().chain("\0".encode_utf16()) {
            if c == b'\n' as u16 {
                buf[n] = b'\r' as u16;
                n += 1;
            }
            buf[n] = c;
            n += 1;
            if n >= buf.len() - 2 || c == 0 {
                buf[n] = 0;
                let out = st().con_out;
                // SAFETY: the firmware's ConOut and a NUL-terminated buffer.
                unsafe { ((*out).output_string)(out, buf.as_mut_ptr()) };
                n = 0;
            }
        }
        Ok(())
    }
}

macro_rules! say {
    ($($a:tt)*) => {{ let _ = writeln!(Con, $($a)*); }};
}

fn protocol<T>(h: Handle, guid: &Guid) -> Option<*mut T> {
    let mut p: *mut c_void = null_mut();
    // SAFETY: HandleProtocol with a valid out-parameter.
    let s = unsafe { (bs().handle_protocol)(h, guid as *const Guid as *mut Guid, &mut p) };
    (s == Status::SUCCESS && !p.is_null()).then_some(p as *mut T)
}

/// The device the app was loaded from.
fn device() -> Option<Handle> {
    // SAFETY: IMAGE is the app's own handle.
    let li = protocol::<loaded_image::Protocol>(unsafe { IMAGE }, &loaded_image::PROTOCOL_GUID)?;
    // SAFETY: the firmware's loaded-image protocol for this app.
    Some(unsafe { (*li).device_handle })
}

fn utf16<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (o, c) in out.iter_mut().zip(s.encode_utf16()) {
        *o = c;
    }
    out
}

type Case = fn() -> Result<(), &'static str>;

/// Open `\EFI\BOOT\BOOTAA64.EFI` (this app) from `root`.
fn open_self(root: *mut file::Protocol) -> Result<*mut file::Protocol, &'static str> {
    let mut name = utf16::<32>("\\EFI\\BOOT\\BOOTAA64.EFI");
    let mut f: *mut file::Protocol = null_mut();
    // SAFETY: an open directory, a NUL-terminated name and an out-parameter.
    let s = unsafe { ((*root).open)(root, &mut f, name.as_mut_ptr(), file::MODE_READ, 0) };
    if s != Status::SUCCESS {
        return Err("Open failed");
    }
    Ok(f)
}

fn read_two(f: *mut file::Protocol) -> Status {
    let mut buf = [0u8; 2];
    let mut size = buf.len();
    // SAFETY: the firmware's file protocol and a buffer of `size` bytes.
    unsafe { ((*f).read)(f, &mut size, buf.as_mut_ptr().cast()) }
}

/// A file that was closed is no longer a file: closing it again must not reach the file it
/// was, which another open handle may still hold, nor may reading through it succeed.
fn a_closed_file_reaches_nothing() -> Result<(), &'static str> {
    let dev = device().ok_or("no boot device")?;
    let fs = protocol::<sfs::Protocol>(dev, &sfs::PROTOCOL_GUID).ok_or("no file system")?;
    let mut root: *mut file::Protocol = null_mut();
    // SAFETY: the firmware's file system protocol and an out-parameter.
    if unsafe { ((*fs).open_volume)(fs, &mut root) } != Status::SUCCESS {
        return Err("OpenVolume failed");
    }
    let a = open_self(root)?;
    let b = open_self(root)?;
    // The handle's functions, kept before Close: the image's copy of a table it was given.
    // SAFETY: the open file's protocol.
    let (read, close) = unsafe { ((*a).read, (*a).close) };
    // SAFETY: an open file, then deliberately the same one again: the case under test.
    unsafe {
        close(a);
        close(a);
    }
    let mut buf = [0u8; 2];
    let mut size = buf.len();
    // SAFETY: deliberately the closed file.
    let stale = unsafe { read(a, &mut size, buf.as_mut_ptr().cast()) };
    let other = read_two(b);
    // SAFETY: the second file and the root directory, still open.
    unsafe {
        ((*b).close)(b);
        ((*root).close)(root);
    }
    if other != Status::SUCCESS {
        return Err("closing one handle twice broke another handle on the same file");
    }
    if stale == Status::SUCCESS {
        return Err("Read through a closed file succeeded");
    }
    Ok(())
}

type RegisterKeyNotify = unsafe extern "efiapi" fn(
    *mut stix::Protocol,
    *mut stix::KeyData,
    Option<stix::KeyNotifyFunction>,
    *mut *mut c_void,
) -> Status;

unsafe extern "efiapi" fn ignore_key(_: *mut stix::KeyData) -> Status {
    Status::SUCCESS
}

/// RegisterKeyNotify needs a key to watch and a function to call, and UnregisterKeyNotify only
/// takes what it handed out (UEFI 2.10 §12.2.5, §12.2.6).
fn register_key_notify_needs_a_key_and_a_function() -> Result<(), &'static str> {
    let stix = protocol::<stix::Protocol>(st().console_in_handle, &stix::PROTOCOL_GUID)
        .ok_or("no SimpleTextInputEx on ConIn")?;
    // SAFETY: the protocol's own function, called with the C signature, whose function
    // argument is a nullable pointer.
    let register: RegisterKeyNotify = unsafe { core::mem::transmute((*stix).register_key_notify) };
    let mut key = stix::KeyData::default();
    let mut handle: *mut c_void = null_mut();
    // SAFETY: as above.
    let s = unsafe { register(stix, null_mut(), Some(ignore_key), &mut handle) };
    if s != Status::INVALID_PARAMETER {
        return Err("a null KeyData was accepted");
    }
    // SAFETY: as above.
    let s = unsafe { register(stix, &mut key, None, &mut handle) };
    if s != Status::INVALID_PARAMETER {
        return Err("a null notification function was accepted");
    }
    // SAFETY: as above, a well-formed registration, then its removal.
    let s = unsafe { register(stix, &mut key, Some(ignore_key), &mut handle) };
    if s != Status::SUCCESS {
        return Err("a well-formed registration was refused");
    }
    // SAFETY: the registration just made, removed once, then again.
    let first = unsafe { ((*stix).unregister_key_notify)(stix, handle) };
    // SAFETY: as above.
    let second = unsafe { ((*stix).unregister_key_notify)(stix, handle) };
    if first != Status::SUCCESS {
        return Err("a registration could not be removed");
    }
    if second != Status::INVALID_PARAMETER {
        return Err("a registration was removed twice");
    }
    // SAFETY: a handle RegisterKeyNotify never gave out.
    let bogus = unsafe { ((*stix).unregister_key_notify)(stix, 0x5a5a0 as *mut c_void) };
    if bogus != Status::INVALID_PARAMETER {
        return Err("an unknown registration was removed");
    }
    Ok(())
}

/// `ConOut->Mode` is the image's to read and, being plain memory, to scribble on: a mode number
/// past the table must not bring the firmware down.
fn a_scribbled_console_mode_is_survived() -> Result<(), &'static str> {
    let out = st().con_out;
    // SAFETY: the firmware's ConOut and its mode structure.
    let mode = unsafe { (*out).mode };
    // SAFETY: as above.
    let saved = unsafe { (*mode).mode };
    // SAFETY: deliberately a mode number the firmware never gave out.
    unsafe { (*mode).mode = 1000 };
    let mut s = utf16::<4>("x");
    // SAFETY: the firmware's ConOut and a NUL-terminated string.
    unsafe { ((*out).output_string)(out, s.as_mut_ptr()) };
    // SAFETY: as above.
    unsafe { ((*out).set_cursor_position)(out, 0, 0) };
    // SAFETY: restoring what was there.
    unsafe { (*mode).mode = saved };
    // Reaching here is the test.
    let _ = sto::PROTOCOL_GUID;
    Ok(())
}

/// A write of nothing succeeds even on read-only media, as edk2's DiskIo answers it; a write of
/// something is refused for the protection, unless it is out of range.
fn an_empty_disk_write_succeeds_on_read_only_media() -> Result<(), &'static str> {
    let dev = device().ok_or("no boot device")?;
    let dio = protocol::<disk_io::Protocol>(dev, &disk_io::PROTOCOL_GUID).ok_or("no DiskIo")?;
    let bio = protocol::<r_efi::protocols::block_io::Protocol>(
        dev,
        &r_efi::protocols::block_io::PROTOCOL_GUID,
    )
    .ok_or("no BlockIo")?;
    // SAFETY: the firmware's BlockIo and its media.
    let (media_id, read_only) = unsafe { ((*(*bio).media).media_id, (*(*bio).media).read_only) };
    if !read_only {
        return Err("run.sh gives a read-only disk; this one is writable");
    }
    let mut byte = 0u8;
    // SAFETY: the firmware's DiskIo; a zero-byte write.
    let s = unsafe { ((*dio).write_disk)(dio, media_id, 0, 0, (&mut byte as *mut u8).cast()) };
    if s != Status::SUCCESS {
        return Err("an empty WriteDisk on read-only media was refused");
    }
    // SAFETY: as above; a one-byte write.
    let s = unsafe { ((*dio).write_disk)(dio, media_id, 0, 1, (&mut byte as *mut u8).cast()) };
    if s != Status::WRITE_PROTECTED {
        return Err("a WriteDisk on read-only media was not refused for the protection");
    }
    // Past the end, a write is refused for its range before the protection, and a read is
    // refused for its range rather than failing as a device error.
    // SAFETY: the firmware's BlockIo and its media.
    let (last, bs) = unsafe { ((*(*bio).media).last_block, (*(*bio).media).block_size) };
    let end = (last + 1) * u64::from(bs);
    // SAFETY: the firmware's DiskIo; a write starting at the end of the media.
    let s = unsafe { ((*dio).write_disk)(dio, media_id, end, 1, (&mut byte as *mut u8).cast()) };
    if s != Status::INVALID_PARAMETER {
        return Err("a WriteDisk past the end was not refused for its range");
    }
    // SAFETY: as above, a read.
    let s = unsafe { ((*dio).read_disk)(dio, media_id, end, 1, (&mut byte as *mut u8).cast()) };
    if s != Status::INVALID_PARAMETER {
        return Err("a ReadDisk past the end was not refused for its range");
    }
    Ok(())
}

use r_efi::protocols::block_io;

/// The boot device's BlockIo and DiskIo.
fn boot_block_io() -> Result<(*mut block_io::Protocol, *mut disk_io::Protocol), &'static str> {
    let dev = device().ok_or("no boot device")?;
    let bio = protocol::<block_io::Protocol>(dev, &block_io::PROTOCOL_GUID).ok_or("no BlockIo")?;
    let dio = protocol::<disk_io::Protocol>(dev, &disk_io::PROTOCOL_GUID).ok_or("no DiskIo")?;
    Ok((bio, dio))
}

/// Run `f` with the boot device's `Media` scribbled by `scribble`, then put it back.
fn with_scribbled_media<R>(
    bio: *mut block_io::Protocol,
    scribble: impl FnOnce(&mut block_io::Media),
    f: impl FnOnce() -> R,
) -> R {
    // SAFETY: the firmware's BlockIo and its media, which is plain memory the image is handed:
    // r-efi types it `*const`, and writing it anyway is the case under test.
    let media = unsafe { &mut *((*bio).media as *mut block_io::Media) };
    let saved = *media;
    scribble(media);
    let r = f();
    *media = saved;
    r
}

/// A `This` the firmware never handed out is refused, whatever it points at: here, a copy of a
/// real BlockIo in the app's own memory, followed by zeroes.
fn a_forged_block_io_is_refused() -> Result<(), &'static str> {
    let (bio, _) = boot_block_io()?;
    #[repr(C, align(16))]
    struct Forged([u8; 4096]);
    let mut forged = Forged([0; 4096]);
    // SAFETY: copying the protocol structure's bytes out of the firmware's interface.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bio as *const u8,
            forged.0.as_mut_ptr(),
            core::mem::size_of::<block_io::Protocol>(),
        )
    };
    let fake = forged.0.as_mut_ptr() as *mut block_io::Protocol;
    let mut buf = [0u8; 4096];
    // SAFETY: the real ReadBlocks, deliberately given the forged `This`; a media id nothing
    // has, so a firmware that reads the forgery's zeroes stops at the media check.
    let s = unsafe { ((*bio).read_blocks)(fake, 0x5a5a, 0, 512, buf.as_mut_ptr().cast()) };
    if s != Status::INVALID_PARAMETER {
        return Err("ReadBlocks took a forged This");
    }
    Ok(())
}

/// The same for a simple file system: OpenVolume through a forged `This` is refused.
fn a_forged_file_system_is_refused() -> Result<(), &'static str> {
    let dev = device().ok_or("no boot device")?;
    let fs = protocol::<sfs::Protocol>(dev, &sfs::PROTOCOL_GUID).ok_or("no file system")?;
    #[repr(C, align(16))]
    struct Forged([u8; 4096]);
    let mut forged = Forged([0xff; 4096]);
    // SAFETY: copying the protocol structure's bytes out of the firmware's interface.
    unsafe {
        core::ptr::copy_nonoverlapping(
            fs as *const u8,
            forged.0.as_mut_ptr(),
            core::mem::size_of::<sfs::Protocol>(),
        )
    };
    let fake = forged.0.as_mut_ptr() as *mut sfs::Protocol;
    let mut root: *mut file::Protocol = null_mut();
    // SAFETY: the real OpenVolume, deliberately given the forged `This`.
    let s = unsafe { ((*fs).open_volume)(fake, &mut root) };
    if s != Status::INVALID_PARAMETER {
        return Err("OpenVolume took a forged This");
    }
    Ok(())
}

/// The same for a graphics output: SetMode through a copy of the protocol is refused, and what
/// follows the copy, where the firmware's own structure keeps its mode, is left alone.
fn a_forged_graphics_output_is_refused() -> Result<(), &'static str> {
    let mut guid = gop::PROTOCOL_GUID;
    let mut p: *mut c_void = null_mut();
    // SAFETY: LocateProtocol with a GUID and an out-parameter.
    let s = unsafe { (bs().locate_protocol)(&mut guid, null_mut(), &mut p) };
    expect("LocateProtocol for the GOP", s, Status::SUCCESS)?;
    let real = p as *mut gop::Protocol;
    #[repr(C, align(16))]
    struct Forged([u8; 4096]);
    let mut forged = Forged([0x5a; 4096]);
    let head = core::mem::size_of::<gop::Protocol>();
    // SAFETY: copying the protocol structure's bytes out of the firmware's interface.
    unsafe { core::ptr::copy_nonoverlapping(real as *const u8, forged.0.as_mut_ptr(), head) };
    let fake = forged.0.as_mut_ptr() as *mut gop::Protocol;
    // SAFETY: the real SetMode, deliberately given the forged `This`; mode 0 always exists.
    let s = unsafe { ((*real).set_mode)(fake, 0) };
    if s != Status::INVALID_PARAMETER {
        return Err("SetMode took a forged This");
    }
    if forged.0[head..].iter().any(|&b| b != 0x5a) {
        return Err("SetMode wrote past a copied protocol");
    }
    Ok(())
}

/// A partition's `Media->LastBlock` grown by the image does not let a read leave the partition.
fn a_scribbled_last_block_does_not_extend_the_device() -> Result<(), &'static str> {
    let (bio, _) = boot_block_io()?;
    // SAFETY: the firmware's BlockIo and its media.
    let m = unsafe { *(*bio).media };
    if !m.logical_partition {
        return Err("run.sh boots from a partition; this device is a whole disk");
    }
    let mut buf = [0u8; 4096];
    let len = m.block_size as usize;
    let s = with_scribbled_media(
        bio,
        |media| media.last_block += 1 << 20,
        // SAFETY: the firmware's ReadBlocks, one block past the partition's real end.
        || unsafe {
            ((*bio).read_blocks)(
                bio,
                m.media_id,
                m.last_block + 1,
                len,
                buf.as_mut_ptr().cast(),
            )
        },
    );
    if s != Status::INVALID_PARAMETER {
        return Err("a read past the partition's end was served");
    }
    Ok(())
}

/// Read-only media stays read-only when the image clears `Media->ReadOnly`.
fn a_scribbled_read_only_flag_does_not_unprotect() -> Result<(), &'static str> {
    let (bio, _) = boot_block_io()?;
    // SAFETY: the firmware's BlockIo and its media.
    let m = unsafe { *(*bio).media };
    let mut buf = [0u8; 4096];
    let len = m.block_size as usize;
    let s = with_scribbled_media(
        bio,
        |media| media.read_only = false,
        // SAFETY: the firmware's WriteBlocks, one block.
        || unsafe { ((*bio).write_blocks)(bio, m.media_id, 0, len, buf.as_mut_ptr().cast()) },
    );
    if s != Status::WRITE_PROTECTED {
        return Err("a write to read-only media was not refused for the protection");
    }
    Ok(())
}

/// The block size is the device's, not what `Media->BlockSize` says now: a one-byte read
/// through DiskIo still returns the right byte.
fn a_scribbled_block_size_changes_nothing() -> Result<(), &'static str> {
    let (bio, dio) = boot_block_io()?;
    // SAFETY: the firmware's BlockIo and its media.
    let m = unsafe { *(*bio).media };
    // The reference is the device's own block, through BlockIo, not through the path under test.
    let mut block = [0u8; 4096];
    let bs = m.block_size as usize;
    if bs < 4 || bs > block.len() {
        return Err("a block size this case does not handle");
    }
    // SAFETY: the firmware's ReadBlocks, block 0 into `bs` bytes of `block`.
    let s = unsafe { ((*bio).read_blocks)(bio, m.media_id, 0, bs, block.as_mut_ptr().cast()) };
    if s != Status::SUCCESS {
        return Err("reading block 0 failed");
    }
    let want = block[3];
    let mut got = [0xaau8; 3];
    let s = with_scribbled_media(
        bio,
        |media| media.block_size = 1,
        // SAFETY: as above, into the middle byte, with a canary either side.
        || unsafe { ((*dio).read_disk)(dio, m.media_id, 3, 1, (&mut got[1] as *mut u8).cast()) },
    );
    if s != Status::SUCCESS || got[1] != want {
        return Err("a read with a scribbled block size did not return the device's byte");
    }
    if got[0] != 0xaa || got[2] != 0xaa {
        return Err("a read with a scribbled block size wrote outside its buffer");
    }
    Ok(())
}

/// Every page and pool byte the firmware could hand out, held by this app until `release`.
struct Exhausted {
    pages: [(efi::PhysicalAddress, usize); 256],
    npages: usize,
    pools: [*mut c_void; 1024],
    npools: usize,
}

static mut HELD: Exhausted = Exhausted {
    pages: [(0, 0); 256],
    npages: 0,
    pools: [null_mut(); 1024],
    npools: 0,
};

/// Take all free memory: pages in halving runs, then the pool memory the firmware's own heap
/// draws from (boot-services data). Err when memory could not be taken to the last byte.
fn exhaust() -> Result<(), &'static str> {
    // SAFETY: the app is single-threaded and no other code touches HELD.
    let h = unsafe { &mut *core::ptr::addr_of_mut!(HELD) };
    let mut run = 1usize << 20;
    while run > 0 {
        let mut a: efi::PhysicalAddress = 0;
        // SAFETY: AllocatePages with an out-parameter.
        let s = unsafe {
            (bs().allocate_pages)(efi::ALLOCATE_ANY_PAGES, efi::LOADER_DATA, run, &mut a)
        };
        if s == Status::SUCCESS {
            if h.npages == h.pages.len() {
                return Err("too many page runs to hold");
            }
            h.pages[h.npages] = (a, run);
            h.npages += 1;
        } else {
            run /= 2;
        }
    }
    let mut size = 1usize << 16;
    while size > 0 {
        let mut p: *mut c_void = null_mut();
        // SAFETY: AllocatePool with an out-parameter.
        let s = unsafe { (bs().allocate_pool)(efi::BOOT_SERVICES_DATA, size, &mut p) };
        if s == Status::SUCCESS {
            if h.npools == h.pools.len() {
                return Err("too many pool blocks to hold");
            }
            h.pools[h.npools] = p;
            h.npools += 1;
        } else {
            size /= 2;
        }
    }
    Ok(())
}

fn release() {
    // SAFETY: as in `exhaust`.
    let h = unsafe { &mut *core::ptr::addr_of_mut!(HELD) };
    for &p in &h.pools[..h.npools] {
        // SAFETY: a pool block this app allocated and still holds.
        unsafe { (bs().free_pool)(p) };
    }
    for &(a, n) in &h.pages[..h.npages] {
        // SAFETY: a page run this app allocated and still holds.
        unsafe { (bs().free_pages)(a, n) };
    }
    h.npools = 0;
    h.npages = 0;
}

/// Run `f` with no memory left for the firmware, then give the memory back. A service may
/// answer OUT_OF_RESOURCES or succeed; what it must not do is halt, which ends the run before
/// `done`. Nothing is printed while memory is held: printing allocates too.
fn starved<R>(f: impl FnOnce() -> R) -> Result<R, &'static str> {
    let e = exhaust();
    let r = if e.is_ok() { Some(f()) } else { None };
    release();
    e?;
    r.ok_or("unreachable")
}

fn survives(s: Status) -> Result<(), &'static str> {
    if s == Status::SUCCESS || s == Status::OUT_OF_RESOURCES {
        Ok(())
    } else {
        Err("a starved service answered neither SUCCESS nor OUT_OF_RESOURCES")
    }
}

fn starved_output_string_survives() -> Result<(), &'static str> {
    let mut text = utf16::<8>("x\r\n");
    let out = st().con_out;
    // SAFETY: the firmware's ConOut and a NUL-terminated string.
    survives(starved(|| unsafe {
        ((*out).output_string)(out, text.as_mut_ptr())
    })?)
}

fn starved_file_services_survive() -> Result<(), &'static str> {
    let dev = device().ok_or("no boot device")?;
    let fs = protocol::<sfs::Protocol>(dev, &sfs::PROTOCOL_GUID).ok_or("no file system")?;
    let mut root: *mut file::Protocol = null_mut();
    // SAFETY: the firmware's file system protocol and an out-parameter.
    if unsafe { ((*fs).open_volume)(fs, &mut root) } != Status::SUCCESS {
        return Err("OpenVolume failed");
    }
    // Opened with memory, used without: the services on an open file must answer too.
    let f = open_self(root)?;
    let mut statuses = [Status::SUCCESS; 4];
    starved(|| {
        let mut again: *mut file::Protocol = null_mut();
        let mut name = utf16::<32>("\\EFI\\BOOT\\BOOTAA64.EFI");
        // SAFETY: an open directory, a NUL-terminated name and an out-parameter.
        statuses[0] =
            unsafe { ((*root).open)(root, &mut again, name.as_mut_ptr(), file::MODE_READ, 0) };
        if statuses[0] == Status::SUCCESS {
            // SAFETY: the file just opened.
            unsafe { ((*again).close)(again) };
        }
        statuses[1] = read_two(f);
        let mut info = [0u64; 64];
        let mut size = core::mem::size_of_val(&info);
        let mut guid = file::INFO_ID;
        // SAFETY: an open file, the info GUID and a buffer of `size` bytes.
        statuses[2] = unsafe { ((*f).get_info)(f, &mut guid, &mut size, info.as_mut_ptr().cast()) };
        let mut size = core::mem::size_of_val(&info);
        let mut guid = file::SYSTEM_INFO_ID;
        // SAFETY: as above, for the volume's information.
        statuses[3] = unsafe { ((*f).get_info)(f, &mut guid, &mut size, info.as_mut_ptr().cast()) };
    })?;
    // SAFETY: the open file and directory.
    unsafe {
        ((*f).close)(f);
        ((*root).close)(root);
    }
    statuses.into_iter().try_for_each(survives)
}

fn starved_handle_services_survive() -> Result<(), &'static str> {
    let mut statuses = [Status::SUCCESS; 5];
    let mut notify: efi::Event = null_mut();
    let mut guid = Guid::from_fields(0x5a5a_5a5c, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
    let mut registration: *mut c_void = null_mut();
    // SAFETY: CreateEvent with no notification, then RegisterProtocolNotify on that event, with
    // out-parameters.
    let made = unsafe {
        (bs().create_event)(0, efi::TPL_APPLICATION, None, null_mut(), &mut notify)
            == Status::SUCCESS
            && (bs().register_protocol_notify)(&mut guid, notify, &mut registration)
                == Status::SUCCESS
    };
    if !made {
        return Err("a protocol-notify registration could not be made");
    }
    starved(|| {
        // Closing the event drops its registration, which needs no memory.
        // SAFETY: the event created above.
        statuses[4] = unsafe { (bs().close_event)(notify) };
        let (mut n, mut buf): (usize, *mut Handle) = (0, null_mut());
        // SAFETY: LocateHandleBuffer for every handle, with out-parameters.
        statuses[0] = unsafe {
            (bs().locate_handle_buffer)(efi::ALL_HANDLES, null_mut(), null_mut(), &mut n, &mut buf)
        };
        if statuses[0] == Status::SUCCESS {
            // SAFETY: the pool buffer the firmware returned.
            unsafe { (bs().free_pool)(buf.cast()) };
        }
        let mut guid = Guid::from_fields(0x5a5a_5a5a, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
        let mut h: Handle = null_mut();
        // SAFETY: a new handle with a NULL interface for a GUID nobody else uses.
        statuses[1] = unsafe {
            (bs().install_protocol_interface)(&mut h, &mut guid, efi::NATIVE_INTERFACE, null_mut())
        };
        if statuses[1] == Status::SUCCESS {
            // SAFETY: the interface just installed.
            statuses[2] = unsafe { (bs().uninstall_protocol_interface)(h, &mut guid, null_mut()) };
        }
        let mut ev: efi::Event = null_mut();
        // SAFETY: CreateEvent with no notification and an out-parameter.
        statuses[3] =
            unsafe { (bs().create_event)(0, efi::TPL_APPLICATION, None, null_mut(), &mut ev) };
        if statuses[3] == Status::SUCCESS {
            // SAFETY: the event just created.
            unsafe { (bs().close_event)(ev) };
        }
    })?;
    statuses.into_iter().try_for_each(survives)
}

/// InstallMultipleProtocolInterfaces and its opposite, with room for two pairs and the
/// terminator: the services are variadic, which AAPCS64 passes like named arguments.
type InstallTwo = unsafe extern "efiapi" fn(
    *mut Handle,
    *mut Guid,
    *mut c_void,
    *mut Guid,
    *mut c_void,
    *mut c_void,
) -> Status;
type UninstallTwo = unsafe extern "efiapi" fn(
    Handle,
    *mut Guid,
    *mut c_void,
    *mut Guid,
    *mut c_void,
    *mut c_void,
) -> Status;

fn multiple() -> (InstallTwo, UninstallTwo) {
    // SAFETY: the services' own addresses, called with a prefix of the variadic list they read,
    // ended by its null terminator.
    unsafe {
        (
            core::mem::transmute::<usize, InstallTwo>(
                bs().install_multiple_protocol_interfaces as usize,
            ),
            core::mem::transmute::<usize, UninstallTwo>(
                bs().uninstall_multiple_protocol_interfaces as usize,
            ),
        )
    }
}

fn has(h: Handle, guid: &mut Guid) -> bool {
    // SAFETY: OpenProtocol asking only whether the handle has the protocol.
    let s = unsafe {
        (bs().open_protocol)(
            h,
            guid,
            null_mut(),
            null_mut(),
            null_mut(),
            efi::OPEN_PROTOCOL_TEST_PROTOCOL,
        )
    };
    s == Status::SUCCESS
}

/// Several protocols are uninstalled together or not at all: a pair that is not there leaves
/// the handle and its other protocol as they were.
fn a_refused_uninstall_of_several_protocols_keeps_the_handle() -> Result<(), &'static str> {
    let (_, uninstall) = multiple();
    let mut a = Guid::from_fields(0x5a5a_5a5d, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
    let mut b = Guid::from_fields(0x5a5a_5a5e, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
    let mut h: Handle = null_mut();
    // SAFETY: a new handle with a NULL interface for a GUID nobody else uses.
    let s = unsafe {
        (bs().install_protocol_interface)(&mut h, &mut a, efi::NATIVE_INTERFACE, null_mut())
    };
    expect("InstallProtocolInterface", s, Status::SUCCESS)?;
    // SAFETY: two pairs and the terminator; the second protocol is deliberately not installed.
    let s = unsafe { uninstall(h, &mut a, null_mut(), &mut b, null_mut(), null_mut()) };
    let kept = has(h, &mut a);
    // SAFETY: the interface installed above, if the service left it there.
    let last = unsafe { (bs().uninstall_protocol_interface)(h, &mut a, null_mut()) };
    expect(
        "a pair that is not installed was not refused",
        s,
        Status::INVALID_PARAMETER,
    )?;
    if !kept {
        return Err("a refused uninstall took the handle's protocol");
    }
    expect("UninstallProtocolInterface", last, Status::SUCCESS)
}

/// Without memory several protocols are installed together, or OUT_OF_RESOURCES is the answer:
/// never SUCCESS for a handle that was not made. And LocateDevicePath finds what is there.
fn starved_multiple_installs_do_all_or_nothing() -> Result<(), &'static str> {
    let (install, uninstall) = multiple();
    let mut a = Guid::from_fields(0x5a5a_5a5d, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
    let mut b = Guid::from_fields(0x5a5a_5a5e, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
    let mut path = protocol::<r_efi::protocols::device_path::Protocol>(
        device().ok_or("no boot device")?,
        &r_efi::protocols::device_path::PROTOCOL_GUID,
    )
    .ok_or("the boot device has no path")?;
    let mut h: Handle = null_mut();
    let mut found: Handle = null_mut();
    let mut fs_guid = sfs::PROTOCOL_GUID;
    let (installed, both, removed, located) = starved(|| {
        // SAFETY: two pairs of GUIDs nobody else uses with NULL interfaces, and the terminator.
        let s = unsafe { install(&mut h, &mut a, null_mut(), &mut b, null_mut(), null_mut()) };
        let both = !h.is_null() && has(h, &mut a) && has(h, &mut b);
        let r = if both {
            // SAFETY: the pairs just installed.
            unsafe { uninstall(h, &mut a, null_mut(), &mut b, null_mut(), null_mut()) }
        } else {
            Status::SUCCESS
        };
        // SAFETY: LocateDevicePath with an in/out path and an out-parameter.
        let l = unsafe { (bs().locate_device_path)(&mut fs_guid, &mut path, &mut found) };
        (s, both, r, l)
    })?;
    survives(installed)?;
    if (installed == Status::SUCCESS) != both {
        return Err("a starved install's answer and its handle disagree");
    }
    expect(
        "a starved uninstall of both failed",
        removed,
        Status::SUCCESS,
    )?;
    expect(
        "a starved LocateDevicePath missed the boot device",
        located,
        Status::SUCCESS,
    )
}

fn starved_variable_services_survive() -> Result<(), &'static str> {
    let mut statuses = [Status::SUCCESS; 3];
    let rt = st().runtime_services;
    starved(|| {
        let mut name = utf16::<16>("HostileStarved");
        let mut guid = Guid::from_fields(0x5a5a_5a5b, 0x5a5a, 0x5a5a, 0x5a, 0x5a, &[0x5a; 6]);
        let mut data = [0x5au8; 64];
        let attrs = efi::VARIABLE_BOOTSERVICE_ACCESS;
        // SAFETY: SetVariable with a NUL-terminated name and a buffer of the size given.
        statuses[0] = unsafe {
            ((*rt).set_variable)(
                name.as_mut_ptr(),
                &mut guid,
                attrs,
                data.len(),
                data.as_mut_ptr().cast(),
            )
        };
        let mut size = data.len();
        // SAFETY: GetVariable with out-parameters and a buffer of `size` bytes.
        let s = unsafe {
            ((*rt).get_variable)(
                name.as_mut_ptr(),
                &mut guid,
                null_mut(),
                &mut size,
                data.as_mut_ptr().cast(),
            )
        };
        statuses[1] = if s == Status::NOT_FOUND && statuses[0] != Status::SUCCESS {
            Status::SUCCESS
        } else {
            s
        };
        if statuses[0] == Status::SUCCESS {
            // SAFETY: SetVariable with no data deletes it.
            statuses[2] =
                unsafe { ((*rt).set_variable)(name.as_mut_ptr(), &mut guid, attrs, 0, null_mut()) };
        }
    })?;
    statuses.into_iter().try_for_each(survives)
}

fn starved_load_image_survives() -> Result<(), &'static str> {
    // SAFETY: IMAGE is the app's own handle.
    let me = unsafe { IMAGE };
    let lidp = protocol::<r_efi::protocols::device_path::Protocol>(
        me,
        &r_efi::protocols::loaded_image_device_path::PROTOCOL_GUID,
    )
    .ok_or("no loaded image device path")?;
    let mut s = Status::SUCCESS;
    starved(|| {
        let mut h: Handle = null_mut();
        // SAFETY: LoadImage of this app's own file by its full path, with an out-parameter.
        s = unsafe { (bs().load_image)(false.into(), me, lidp, null_mut(), 0, &mut h) };
        if s == Status::SUCCESS {
            // SAFETY: the image just loaded, never started.
            unsafe { (bs().unload_image)(h) };
        }
    })?;
    survives(s)
}

fn memory_attribute() -> Result<*mut ma::Protocol, &'static str> {
    let mut p: *mut c_void = null_mut();
    let mut guid = ma::PROTOCOL_GUID;
    // SAFETY: LocateProtocol with a valid out-parameter.
    let s = unsafe { (bs().locate_protocol)(&mut guid, null_mut(), &mut p) };
    if s != Status::SUCCESS || p.is_null() {
        return Err("no memory attribute protocol");
    }
    Ok(p as *mut ma::Protocol)
}

const PAGE: u64 = 4096;
const RO: u64 = efi::MEMORY_RO;
const XP: u64 = efi::MEMORY_XP;
const RP: u64 = efi::MEMORY_RP;

/// Three fresh pages of loader data.
fn three_pages() -> Result<u64, &'static str> {
    let mut a: efi::PhysicalAddress = 0;
    // SAFETY: AllocatePages with an out-parameter.
    let s = unsafe { (bs().allocate_pages)(efi::ALLOCATE_ANY_PAGES, efi::LOADER_DATA, 3, &mut a) };
    (s == Status::SUCCESS)
        .then_some(a)
        .ok_or("AllocatePages failed")
}

fn get(m: *mut ma::Protocol, base: u64, len: u64) -> Result<u64, Status> {
    let mut a = 0u64;
    // SAFETY: the firmware's protocol and an out-parameter.
    match unsafe { ((*m).get_memory_attributes)(m, base, len, &mut a) } {
        Status::SUCCESS => Ok(a),
        s => Err(s),
    }
}

fn set(m: *mut ma::Protocol, base: u64, len: u64, attrs: u64) -> Status {
    // SAFETY: the firmware's protocol; the range is the caller's to describe.
    unsafe { ((*m).set_memory_attributes)(m, base, len, attrs) }
}

fn clear(m: *mut ma::Protocol, base: u64, len: u64, attrs: u64) -> Status {
    // SAFETY: as for `set`.
    unsafe { ((*m).clear_memory_attributes)(m, base, len, attrs) }
}

fn expect(what: &'static str, got: Status, want: Status) -> Result<(), &'static str> {
    if got == want { Ok(()) } else { Err(what) }
}

/// What Set and Clear change is what Get reads back, page by page; bad arguments and memory
/// that is not RAM are refused; and pages given back lose their attributes.
fn memory_attributes_read_back_what_was_set() -> Result<(), &'static str> {
    let m = memory_attribute()?;
    let base = three_pages()?;
    let mid = base + PAGE;
    let r = (|| {
        if get(m, base, 3 * PAGE) != Ok(0) {
            return Err("fresh pages already have attributes");
        }
        expect(
            "Get of no bytes",
            get(m, base, 0).err().unwrap_or(Status::SUCCESS),
            Status::INVALID_PARAMETER,
        )?;
        // SAFETY: the firmware's protocol, with a null out-parameter on purpose.
        let s = unsafe { ((*m).get_memory_attributes)(m, base, PAGE, null_mut()) };
        expect("Get into null", s, Status::INVALID_PARAMETER)?;
        expect(
            "Set of an unknown attribute",
            set(m, mid, PAGE, efi::MEMORY_UC),
            Status::INVALID_PARAMETER,
        )?;
        expect(
            "Set from mid-page",
            set(m, mid + 8, PAGE, RO),
            Status::INVALID_PARAMETER,
        )?;
        expect(
            "Set of part of a page",
            set(m, mid, PAGE / 2, RO),
            Status::INVALID_PARAMETER,
        )?;
        expect(
            "Set of no bytes",
            set(m, mid, 0, RO),
            Status::INVALID_PARAMETER,
        )?;
        expect(
            "Set of memory that is not RAM",
            set(m, 0, PAGE, RO),
            Status::UNSUPPORTED,
        )?;
        expect(
            "Get of memory that is not RAM",
            get(m, 0, PAGE).err().unwrap_or(Status::SUCCESS),
            Status::UNSUPPORTED,
        )?;

        expect("Set RO|XP", set(m, mid, PAGE, RO | XP), Status::SUCCESS)?;
        if get(m, mid, PAGE) != Ok(RO | XP) {
            return Err("Get does not read back RO|XP");
        }
        if get(m, base, PAGE) != Ok(0) || get(m, mid + PAGE, PAGE) != Ok(0) {
            return Err("Set changed the pages next to its range");
        }
        if get(m, base, 3 * PAGE) != Err(Status::NO_MAPPING) {
            return Err("Get over pages that differ is not NO_MAPPING");
        }
        expect("Set RP", set(m, mid, PAGE, RP), Status::SUCCESS)?;
        if get(m, mid, PAGE) != Ok(RO | XP | RP) {
            return Err("Get does not read back RO|XP|RP");
        }
        expect("Clear RP|RO", clear(m, mid, PAGE, RP | RO), Status::SUCCESS)?;
        if get(m, mid, PAGE) != Ok(XP) {
            return Err("Clear RP|RO left something but XP");
        }
        expect("Clear XP", clear(m, mid, PAGE, XP), Status::SUCCESS)?;
        if get(m, base, 3 * PAGE) != Ok(0) {
            return Err("Clear did not restore the pages");
        }
        expect(
            "Set RO before the free",
            set(m, mid, PAGE, RO | RP),
            Status::SUCCESS,
        )?;
        Ok(())
    })();
    // SAFETY: the pages this case allocated.
    unsafe { (bs().free_pages)(base, 3) };
    r?;
    let mut a: efi::PhysicalAddress = mid;
    // SAFETY: AllocatePages at an address, with an out-parameter.
    let s = unsafe { (bs().allocate_pages)(efi::ALLOCATE_ADDRESS, efi::LOADER_DATA, 1, &mut a) };
    if s != Status::SUCCESS {
        return Err("the freed page could not be allocated again");
    }
    let again = get(m, mid, PAGE);
    // SAFETY: the page just allocated.
    unsafe { (bs().free_pages)(mid, 1) };
    if again != Ok(0) {
        return Err("a freed page kept its attributes");
    }
    Ok(())
}

/// FreePool of a pointer AllocatePool cannot have returned is refused, not read as a block.
fn free_pool_refuses_a_misaligned_pointer() -> Result<(), &'static str> {
    let mut p: *mut c_void = null_mut();
    // SAFETY: AllocatePool with an out-parameter.
    let s = unsafe { (bs().allocate_pool)(efi::LOADER_DATA, 64, &mut p) };
    expect("AllocatePool", s, Status::SUCCESS)?;
    // SAFETY: deliberately not the block's address, though inside it; the block itself after.
    let (inside, block) = unsafe { ((bs().free_pool)(p.byte_add(17)), (bs().free_pool)(p)) };
    expect(
        "FreePool of a misaligned pointer",
        inside,
        Status::INVALID_PARAMETER,
    )?;
    expect("FreePool", block, Status::SUCCESS)
}

/// Whether the page at `at`, which was freed, comes back without attributes.
fn page_is_clean(m: *mut ma::Protocol, at: u64) -> Result<(), &'static str> {
    let mut a: efi::PhysicalAddress = at;
    // SAFETY: AllocatePages at an address, with an out-parameter.
    let s = unsafe { (bs().allocate_pages)(efi::ALLOCATE_ADDRESS, efi::LOADER_DATA, 1, &mut a) };
    expect(
        "a freed page could not be allocated again",
        s,
        Status::SUCCESS,
    )?;
    let attributes = get(m, at, PAGE);
    // SAFETY: the page just allocated.
    unsafe { (bs().free_pages)(at, 1) };
    if attributes != Ok(0) {
        return Err("a freed page kept its attributes");
    }
    Ok(())
}

/// Pages given back through FreePool lose their attributes as FreePages' do, and so does the
/// rest of the granule a page of runtime memory is freed with.
fn a_freed_pool_block_loses_its_attributes() -> Result<(), &'static str> {
    let m = memory_attribute()?;
    let mut p: *mut c_void = null_mut();
    // SAFETY: AllocatePool with an out-parameter.
    let s = unsafe { (bs().allocate_pool)(efi::LOADER_DATA, 4 * PAGE as usize, &mut p) };
    expect("AllocatePool", s, Status::SUCCESS)?;
    // The first page boundary in the block: a page that is the block's alone.
    let page = (p as u64).next_multiple_of(PAGE);
    let set_pool = set(m, page, PAGE, RO);
    // SAFETY: the block just allocated.
    let s = unsafe { (bs().free_pool)(p) };
    expect("Set RO on a pool page", set_pool, Status::SUCCESS)?;
    expect("FreePool", s, Status::SUCCESS)?;
    page_is_clean(m, page)?;

    let mut a: efi::PhysicalAddress = 0;
    // SAFETY: AllocatePages with an out-parameter.
    let s = unsafe {
        (bs().allocate_pages)(
            efi::ALLOCATE_ANY_PAGES,
            efi::RUNTIME_SERVICES_DATA,
            1,
            &mut a,
        )
    };
    expect("AllocatePages of runtime data", s, Status::SUCCESS)?;
    let set_granule = set(m, a + PAGE, PAGE, RO);
    // SAFETY: the page just allocated.
    unsafe { (bs().free_pages)(a, 1) };
    expect("Set RO in the granule", set_granule, Status::SUCCESS)?;
    page_is_clean(m, a + PAGE)
}

/// With no memory for the tables a split needs, Set answers OUT_OF_RESOURCES and changes
/// nothing, or succeeds; it never halts.
fn starved_memory_attributes_survive() -> Result<(), &'static str> {
    let m = memory_attribute()?;
    let base = three_pages()?;
    let mid = base + PAGE;
    let r = starved(|| (set(m, mid, PAGE, RO), get(m, mid, PAGE)));
    let after = get(m, mid, PAGE);
    let _ = clear(m, mid, PAGE, RO);
    // SAFETY: the pages this case allocated.
    unsafe { (bs().free_pages)(base, 3) };
    let (s, read) = r?;
    match s {
        Status::SUCCESS if read == Ok(RO) && after == Ok(RO) => Ok(()),
        Status::OUT_OF_RESOURCES if read == Ok(0) && after == Ok(0) => Ok(()),
        Status::SUCCESS | Status::OUT_OF_RESOURCES => {
            Err("a starved Set's answer and its pages disagree")
        }
        _ => Err("a starved Set answered neither SUCCESS nor OUT_OF_RESOURCES"),
    }
}

/// A descriptor of the memory map or the memory attributes table: (type, start, pages,
/// attributes), read from its bytes.
fn descriptor(bytes: &[u8]) -> (u32, u64, u64, u64) {
    let u64_at = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap_or([0; 8]));
    (
        u32::from_le_bytes(bytes[0..4].try_into().unwrap_or([0; 4])),
        u64_at(8),
        u64_at(24),
        u64_at(32),
    )
}

fn runtime(kind: u32, attrs: u64) -> bool {
    attrs & efi::MEMORY_RUNTIME != 0
        && (kind == efi::RUNTIME_SERVICES_CODE || kind == efi::RUNTIME_SERVICES_DATA)
}

/// The EFI_MEMORY_ATTRIBUTES_TABLE describes every runtime region of the memory map, each
/// exactly, code read-only and data execute-never, in descriptors the OS accepts
/// (Linux's `efi_memattr_init` and `entry_is_valid`) — also after an image allocates runtime
/// memory past ReadyToBoot, and after it frees it.
fn the_memory_attributes_table_describes_runtime_memory() -> Result<(), &'static str> {
    table_describes_runtime_memory()?;
    let mut a: efi::PhysicalAddress = 0;
    // SAFETY: AllocatePages with an out-parameter.
    let s = unsafe {
        (bs().allocate_pages)(
            efi::ALLOCATE_ANY_PAGES,
            efi::RUNTIME_SERVICES_DATA,
            2,
            &mut a,
        )
    };
    if s != Status::SUCCESS {
        return Err("AllocatePages of runtime data failed");
    }
    let grown = table_describes_runtime_memory();
    // SAFETY: the pages just allocated.
    unsafe { (bs().free_pages)(a, 2) };
    grown.map_err(|_| "the table misses runtime memory allocated after ReadyToBoot")?;
    table_describes_runtime_memory()
        .map_err(|_| "the table still describes runtime memory that was freed")
}

fn table_describes_runtime_memory() -> Result<(), &'static str> {
    let st = st();
    // SAFETY: the firmware's configuration table, `number_of_table_entries` long.
    let tables =
        unsafe { core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries) };
    let table = tables
        .iter()
        .find(|t| t.vendor_guid == efi::MEMORY_ATTRIBUTES_TABLE_GUID)
        .ok_or("no memory attributes table")?
        .vendor_table as *const u8;
    // SAFETY: the table's 16-byte header.
    let header = unsafe { core::slice::from_raw_parts(table, 16) };
    let word = |o: usize| u32::from_le_bytes(header[o..o + 4].try_into().unwrap_or([0; 4]));
    let (version, count, desc) = (word(0), word(4) as usize, word(8) as usize);

    let mut map = [0u8; 32 * 1024];
    let mut size = map.len();
    let (mut key, mut map_desc, mut map_version) = (0usize, 0usize, 0u32);
    // SAFETY: GetMemoryMap into a buffer of `size` bytes, with out-parameters.
    let s = unsafe {
        (bs().get_memory_map)(
            &mut size,
            map.as_mut_ptr().cast(),
            &mut key,
            &mut map_desc,
            &mut map_version,
        )
    };
    if s != Status::SUCCESS || map_desc < 40 {
        return Err("GetMemoryMap failed");
    }
    if version != efi::MEMORY_ATTRIBUTES_TABLE_VERSION {
        return Err("the table's version is not 2");
    }
    if desc < 40 || desc > map_desc {
        return Err("the table's descriptors are not the map's size");
    }
    // SAFETY: the table's descriptors, `count` of `desc` bytes after the header.
    let entries = unsafe { core::slice::from_raw_parts(table.add(16), count * desc) };
    let regions = &map[..size];
    let mut described = 0;
    for e in entries.chunks_exact(desc) {
        let (kind, start, pages, attrs) = descriptor(e);
        let want = if kind == efi::RUNTIME_SERVICES_CODE {
            efi::MEMORY_RUNTIME | efi::MEMORY_RO
        } else {
            efi::MEMORY_RUNTIME | efi::MEMORY_XP
        };
        if !runtime(kind, attrs) || attrs != want {
            return Err("an entry is not runtime code read-only or runtime data execute-never");
        }
        let exact = regions.chunks_exact(map_desc).any(|r| {
            let (rk, rs, rp, ra) = descriptor(r);
            runtime(rk, ra) && rk == kind && rs == start && rp == pages
        });
        if !exact {
            return Err("an entry is not exactly a runtime region of the memory map");
        }
        described += 1;
    }
    let runtime_regions = regions
        .chunks_exact(map_desc)
        .filter(|r| {
            let (k, _, _, a) = descriptor(r);
            runtime(k, a)
        })
        .count();
    if described != runtime_regions {
        return Err("a runtime region of the memory map is missing from the table");
    }
    Ok(())
}

const X18: u64 = 0x5eed_0018_c0de_0018;

/// Call `f` with up to five arguments and `X18` in x18; returns what x18 held when it returned.
fn x18_after(f: usize, args: [usize; 5]) -> u64 {
    let x18: u64;
    // SAFETY: `f` is a runtime service taking these arguments under the efiapi convention; the
    // asm keeps the app's own x18 on the stack around the call.
    unsafe {
        core::arch::asm!(
            "str x18, [sp, #-16]!",
            "mov x18, x20",
            "blr x9",
            "mov x21, x18",
            "ldr x18, [sp], #16",
            in("x9") f,
            in("x20") X18,
            lateout("x21") x18,
            inlateout("x0") args[0] => _,
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            clobber_abi("C"),
        )
    };
    x18
}

/// x18 is the platform register: Linux keeps its shadow call stack there and checks the
/// runtime services leave it as they found it (`__efi_rt_asm_wrapper`).
fn runtime_services_keep_x18() -> Result<(), &'static str> {
    let rt = st().runtime_services;
    let mut time = core::mem::MaybeUninit::<efi::Time>::uninit();
    // SAFETY: the firmware's runtime services table.
    let (get_time, get_variable, next_name) = unsafe {
        (
            (*rt).get_time as usize,
            (*rt).get_variable as usize,
            (*rt).get_next_variable_name as usize,
        )
    };
    let mut name = utf16::<16>("BootOrder");
    let mut guid = efi::GLOBAL_VARIABLE;
    let mut attrs = 0u32;
    let mut data = [0u8; 256];
    let mut size = data.len();
    let mut next = [0u16; 128];
    let mut next_size = core::mem::size_of_val(&next);
    let mut next_guid = efi::GLOBAL_VARIABLE;
    let calls = [
        (
            "GetTime",
            get_time,
            [time.as_mut_ptr() as usize, 0, 0, 0, 0],
        ),
        (
            "GetVariable",
            get_variable,
            [
                name.as_mut_ptr() as usize,
                &mut guid as *mut _ as usize,
                &mut attrs as *mut _ as usize,
                &mut size as *mut _ as usize,
                data.as_mut_ptr() as usize,
            ],
        ),
        (
            "GetNextVariableName",
            next_name,
            [
                &mut next_size as *mut _ as usize,
                next.as_mut_ptr() as usize,
                &mut next_guid as *mut _ as usize,
                0,
                0,
            ],
        ),
    ];
    for (what, f, args) in calls {
        let x18 = x18_after(f, args);
        if x18 != X18 {
            say!("hostile: {what} returned with x18 = {x18:#x}");
            return Err("a runtime service changed x18");
        }
    }
    Ok(())
}

const CASES: &[(&str, Case)] = &[
    (
        "a_closed_file_reaches_nothing",
        a_closed_file_reaches_nothing,
    ),
    (
        "register_key_notify_needs_a_key_and_a_function",
        register_key_notify_needs_a_key_and_a_function,
    ),
    (
        "an_empty_disk_write_succeeds_on_read_only_media",
        an_empty_disk_write_succeeds_on_read_only_media,
    ),
    ("a_forged_block_io_is_refused", a_forged_block_io_is_refused),
    (
        "a_forged_graphics_output_is_refused",
        a_forged_graphics_output_is_refused,
    ),
    (
        "a_forged_file_system_is_refused",
        a_forged_file_system_is_refused,
    ),
    (
        "a_scribbled_last_block_does_not_extend_the_device",
        a_scribbled_last_block_does_not_extend_the_device,
    ),
    (
        "a_scribbled_read_only_flag_does_not_unprotect",
        a_scribbled_read_only_flag_does_not_unprotect,
    ),
    (
        "a_scribbled_block_size_changes_nothing",
        a_scribbled_block_size_changes_nothing,
    ),
    (
        "starved_output_string_survives",
        starved_output_string_survives,
    ),
    (
        "starved_file_services_survive",
        starved_file_services_survive,
    ),
    (
        "starved_handle_services_survive",
        starved_handle_services_survive,
    ),
    (
        "a_refused_uninstall_of_several_protocols_keeps_the_handle",
        a_refused_uninstall_of_several_protocols_keeps_the_handle,
    ),
    (
        "starved_multiple_installs_do_all_or_nothing",
        starved_multiple_installs_do_all_or_nothing,
    ),
    (
        "starved_variable_services_survive",
        starved_variable_services_survive,
    ),
    ("starved_load_image_survives", starved_load_image_survives),
    (
        "memory_attributes_read_back_what_was_set",
        memory_attributes_read_back_what_was_set,
    ),
    (
        "free_pool_refuses_a_misaligned_pointer",
        free_pool_refuses_a_misaligned_pointer,
    ),
    (
        "a_freed_pool_block_loses_its_attributes",
        a_freed_pool_block_loses_its_attributes,
    ),
    (
        "starved_memory_attributes_survive",
        starved_memory_attributes_survive,
    ),
    (
        "the_memory_attributes_table_describes_runtime_memory",
        the_memory_attributes_table_describes_runtime_memory,
    ),
    ("runtime_services_keep_x18", runtime_services_keep_x18),
    (
        "the_secure_boot_state_is_the_firmwares",
        the_secure_boot_state_is_the_firmwares,
    ),
    // Last: a firmware that dies here leaves the cases before it reported.
    (
        "a_scribbled_console_mode_is_survived",
        a_scribbled_console_mode_is_survived,
    ),
];

/// What the firmware says about Secure Boot, and measures into PCR 7, is not a caller's to change:
/// SecureBoot cannot be deleted, nor made non-volatile to outlive the boot, and a platform key
/// without its signature is no key.
fn the_secure_boot_state_is_the_firmwares() -> Result<(), &'static str> {
    const NV_BS_RT: u32 = efi::VARIABLE_NON_VOLATILE | BS_RT;
    const BS_RT: u32 = efi::VARIABLE_BOOTSERVICE_ACCESS | efi::VARIABLE_RUNTIME_ACCESS;
    // SAFETY: the firmware's runtime services table.
    let rt = unsafe { &*st().runtime_services };
    let mut guid = efi::GLOBAL_VARIABLE;
    let mut one = [1u8];
    let mut set = |name: &mut [u16; 32], attributes: u32, len: usize| {
        // SAFETY: a NUL-terminated name, a GUID and `len` (at most 1) bytes of data.
        unsafe {
            (rt.set_variable)(
                name.as_mut_ptr(),
                &mut guid,
                attributes,
                len,
                one.as_mut_ptr().cast(),
            )
        }
    };
    let mut secure_boot = utf16::<32>("SecureBoot");
    if set(&mut secure_boot, 0, 0) != Status::WRITE_PROTECTED {
        return Err("SecureBoot can be deleted");
    }
    if set(&mut secure_boot, NV_BS_RT, 1) != Status::WRITE_PROTECTED
        || set(&mut secure_boot, BS_RT, 1) != Status::WRITE_PROTECTED
    {
        return Err("SecureBoot can be written");
    }
    if set(&mut utf16::<32>("PK"), NV_BS_RT, 1) != Status::INVALID_PARAMETER {
        return Err("a platform key without a signature is accepted");
    }
    Ok(())
}

/// Call ExitBootServices as an OS loader does: again with a fresh map when a notification changed
/// it.
fn leave() -> Result<(), &'static str> {
    static mut MAP: [u64; 8192] = [0; 8192];
    let kept = Kept {
        disk: boot_block_io()?.0,
        allocate_pool: bs().allocate_pool,
        allocate_pages: bs().allocate_pages,
    };
    let (get_memory_map, exit) = (bs().get_memory_map, bs().exit_boot_services);
    for _ in 0..3 {
        let (mut size, mut key, mut desc, mut version) = (8192 * 8, 0usize, 0usize, 0u32);
        // SAFETY: a static buffer of `size` bytes and out-parameters; then the app's own handle.
        unsafe {
            let map = (&raw mut MAP).cast();
            if get_memory_map(&mut size, map, &mut key, &mut desc, &mut version) != Status::SUCCESS
            {
                return Err("GetMemoryMap failed");
            }
            if exit(IMAGE, key) == Status::SUCCESS {
                KEPT = Some(kept);
                return Ok(());
            }
        }
    }
    Err("ExitBootServices kept refusing")
}

/// Memory is the OS's after ExitBootServices: the firmware hands out none of it, whoever asks.
fn no_memory_is_handed_out_after_exit_boot_services() -> Result<(), &'static str> {
    // SAFETY: set by `leave`, which these cases run after.
    let Some(kept) = (unsafe { &*(&raw const KEPT) }) else {
        return Err("ExitBootServices was not called");
    };
    let mut p: *mut c_void = null_mut();
    let mut a = 0u64;
    // SAFETY: the firmware's own functions, with out-parameters: calling them this late is the
    // case under test.
    let (pool, pages) = unsafe {
        (
            (kept.allocate_pool)(efi::BOOT_SERVICES_DATA, 64, &mut p),
            (kept.allocate_pages)(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, 1, &mut a),
        )
    };
    if pool == Status::SUCCESS {
        return Err("the pool handed out the OS's memory");
    }
    if pages == Status::SUCCESS {
        return Err("the page allocator handed out the OS's memory");
    }
    Ok(())
}

/// A disk is the OS's after ExitBootServices: a read through a kept BlockIo is refused, at once and
/// not after waiting on a device the firmware has reset.
fn a_read_after_exit_boot_services_fails_at_once() -> Result<(), &'static str> {
    // SAFETY: set by `leave`, which these cases run after.
    let Some(kept) = (unsafe { &*(&raw const KEPT) }) else {
        return Err("ExitBootServices was not called");
    };
    let ticks = || {
        let t: u64;
        // SAFETY: reads the virtual counter.
        unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nostack)) };
        t
    };
    let per_second: u64;
    // SAFETY: reads the counter's frequency.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) per_second, options(nomem, nostack)) };
    let mut sector = [0u8; 4096];
    let start = ticks();
    // SAFETY: the firmware's protocol, still in memory the app has not reused, and a buffer of the
    // block size `media` names, which is at most a page here.
    let s = unsafe {
        let media = (*kept.disk).media;
        let size = (*media).block_size as usize;
        ((*kept.disk).read_blocks)(
            kept.disk,
            (*media).media_id,
            0,
            size,
            sector.as_mut_ptr().cast(),
        )
    };
    if s == Status::SUCCESS {
        return Err("the disk was still read");
    }
    if ticks() - start > per_second {
        return Err("the read waited on a device that is the OS's");
    }
    Ok(())
}

/// The OS's drivers find every virtio device in its reset state, with no queue the device could
/// still write through.
fn every_device_is_reset_for_the_os() -> Result<(), &'static str> {
    let mut devices = 0;
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO + slot * VIRTIO_MMIO_STRIDE;
        // SAFETY: the machine's virtio-mmio registers, mapped as devices.
        let (id, status) = unsafe {
            (
                core::ptr::read_volatile((base + 0x08) as *const u32),
                core::ptr::read_volatile((base + 0x70) as *const u32),
            )
        };
        if id == 0 {
            continue;
        }
        devices += 1;
        if status != 0 {
            return Err("a device still has the firmware's driver on it");
        }
    }
    // The run's own disk, keyboard, display and entropy source: fewer means the wrong place was
    // looked at.
    if devices < 4 {
        return Err("the machine's virtio devices were not found");
    }
    Ok(())
}

/// The cases that run once the OS owns the machine.
const CASES_AFTER: &[(&str, Case)] = &[
    (
        "no_memory_is_handed_out_after_exit_boot_services",
        no_memory_is_handed_out_after_exit_boot_services,
    ),
    (
        "a_read_after_exit_boot_services_fails_at_once",
        a_read_after_exit_boot_services_fails_at_once,
    ),
    (
        "every_device_is_reset_for_the_os",
        every_device_is_reset_for_the_os,
    ),
];

/// Run `cases`, report each, and answer how many failed.
fn run(cases: &[(&str, Case)]) -> usize {
    let mut failed = 0;
    for (name, case) in cases {
        match case() {
            Ok(()) => say!("hostile: PASS {name}"),
            Err(why) => {
                failed += 1;
                say!("hostile: FAIL {name}: {why}");
            }
        }
    }
    failed
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, system_table: *mut SystemTable) -> Status {
    // SAFETY: the firmware's arguments, stored once before anything reads them.
    unsafe {
        ST = system_table;
        IMAGE = image;
    }
    say!("hostile: start, {} cases", CASES.len() + CASES_AFTER.len());
    let mut failed = run(CASES);
    match leave() {
        Ok(()) => failed += run(CASES_AFTER),
        Err(why) => {
            failed += 1;
            say!("hostile: FAIL leaving boot services: {why}");
        }
    }
    say!("hostile: done, {failed} failed");
    // SAFETY: the firmware's runtime services; a shutdown does not return.
    unsafe {
        ((*st().runtime_services).reset_system)(efi::RESET_SHUTDOWN, Status::SUCCESS, 0, null_mut())
    };
    let _ = null::<u8>();
    Status::SUCCESS
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    say!("hostile: FAIL the app itself panicked: {info}");
    loop {
        core::hint::spin_loop();
    }
}
