// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! LoadImage, StartImage, Exit and UnloadImage (UEFI 2.10 §7.4), and the loaded-image protocols.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::ffi::c_void;
use core::ptr::null_mut;

use cardea_fallible::{TryVec, try_to_vec};
use r_efi::efi::{self, Boolean, Handle, Status};
use r_efi::protocols::{device_path as dp, loaded_image, loaded_image_device_path};

use super::{bs, devpath, handles, tables};
use crate::abi::{self, Out};
use crate::sync::Global;
use crate::{fs, mem, peload, println};

// `cardea_call_image(entry, handle, system_table, jump)` saves the callee-saved state in `jump`
// and calls the image's entry point. It returns once: either with the entry point's status, or
// with the status `cardea_exit_image(jump, status)` passes when the image calls Exit from
// anywhere down its stack.
global_asm!(
    r#"
    .section .text
    .global cardea_call_image
cardea_call_image:
    stp     x19, x20, [x3, #0]
    stp     x21, x22, [x3, #16]
    stp     x23, x24, [x3, #32]
    stp     x25, x26, [x3, #48]
    stp     x27, x28, [x3, #64]
    stp     x29, x30, [x3, #80]
    mov     x9, sp
    str     x9, [x3, #96]
    stp     d8, d9, [x3, #104]
    stp     d10, d11, [x3, #120]
    stp     d12, d13, [x3, #136]
    stp     d14, d15, [x3, #152]
    mov     x19, x3
    mov     x9, x0
    mov     x0, x1
    mov     x1, x2
    blr     x9
    mov     x1, x19
    b       1f

    .global cardea_exit_image
cardea_exit_image:
    mov     x2, x0
    mov     x0, x1
    mov     x1, x2
1:  ldp     x19, x20, [x1, #0]
    ldp     x21, x22, [x1, #16]
    ldp     x23, x24, [x1, #32]
    ldp     x25, x26, [x1, #48]
    ldp     x27, x28, [x1, #64]
    ldp     x29, x30, [x1, #80]
    ldr     x9, [x1, #96]
    mov     sp, x9
    ldp     d8, d9, [x1, #104]
    ldp     d10, d11, [x1, #120]
    ldp     d12, d13, [x1, #136]
    ldp     d14, d15, [x1, #152]
    ret
"#
);

unsafe extern "C" {
    fn cardea_call_image(
        entry: u64,
        handle: Handle,
        st: *mut efi::SystemTable,
        jump: *mut JumpBuffer,
    ) -> Status;
    fn cardea_exit_image(jump: *mut JumpBuffer, status: Status) -> !;
}

#[repr(C)]
pub struct JumpBuffer([u64; 21]);

/// Where an image is in its life: the only state `Exit` can act on is `Running`, and only
/// while the image is the innermost one running.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Loaded, not started: UnloadImage and Exit both just unload it.
    Loaded,
    /// Its entry point is on the stack; the buffer `Exit` returns through lives in the
    /// `start_image` frame that called it.
    Running(*mut JumpBuffer),
    /// A driver whose entry point returned success: stays until unloaded.
    Resident,
}

struct Image {
    handle: Handle,
    loaded: *mut loaded_image::Protocol,
    path: *mut dp::Protocol,
    entry: u64,
    base: u64,
    pages: u64,
    subsystem: u16,
    state: State,
    exit_data: (usize, *mut u16),
}

static IMAGES: Global<Vec<Image>> = Global::new(Vec::new());
static FIRMWARE: Global<Handle> = Global::new(null_mut());
/// The images whose entry points are on the stack, outermost first: `Exit` is honoured only
/// for the last, as edk2 honours it only for `mCurrentImage`. An `Exit` for an outer image would
/// unwind through the inner ones' frames and leave their jump buffers pointing into dead stack.
static RUNNING: Global<Vec<Handle>> = Global::new(Vec::new());

/// The firmware's own image handle: the agent for its own protocol opens and the parent of the
/// boot manager's images.
pub fn firmware_handle() -> Handle {
    FIRMWARE.with(|h| *h)
}

#[expect(
    clippy::disallowed_methods,
    reason = "boot-time: runs before any image"
)]
pub fn init() {
    let mut h: Handle = null_mut();
    let li = Box::into_raw(Box::new(loaded_image::Protocol {
        revision: loaded_image::REVISION,
        parent_handle: null_mut(),
        system_table: tables::system_table(),
        device_handle: null_mut(),
        file_path: null_mut(),
        reserved: null_mut(),
        load_options_size: 0,
        load_options: null_mut(),
        image_base: crate::image_range().0 as *mut c_void,
        image_size: crate::image_range().1 - crate::image_range().0,
        image_code_type: efi::RUNTIME_SERVICES_CODE,
        image_data_type: efi::RUNTIME_SERVICES_DATA,
        unload: None,
    }));
    let _ = handles::install_many(&mut h, &[(loaded_image::PROTOCOL_GUID, li as *mut c_void)]);
    FIRMWARE.set(h);
}

/// Name the image containing `addr`, for exception reports: it needs no memory, and says nothing
/// when the exception interrupted the image list itself.
pub fn describe_address(addr: u64) {
    let found = IMAGES.try_with(|v| {
        v.iter()
            .find(|i| addr >= i.base && addr - i.base < i.pages * mem::PAGE)
            .map(|i| (i.base, i.path))
    });
    let Some((base, path)) = found.flatten() else {
        return;
    };
    println!("  in the image at {base:#x}, +{:#x}", addr - base);
    if !path.is_null() {
        // SAFETY: the path `load` built and leaked for this image, kept until it is unloaded.
        let p = unsafe { abi::device_path(path) };
        println!("  loaded from {}", devpath::file_path_text(p));
    }
}

/// Run `f` on the file the innermost running image was loaded from, for exception reports: like
/// [`describe_address`] it needs no memory, and does nothing when the lists are in use.
pub fn with_running_file(f: impl FnOnce(devpath::FilePathText<'_>)) {
    let Some(handle) = RUNNING.try_with(|r| r.last().copied()).flatten() else {
        return;
    };
    let path = IMAGES.try_with(|v| v.iter().find(|i| i.handle == handle).map(|i| i.path));
    if let Some(path) = path.flatten().filter(|p| !p.is_null()) {
        // SAFETY: the path `load` built and leaked for this image, kept until it is unloaded.
        f(devpath::file_path_text(unsafe { abi::device_path(path) }));
    }
}

/// Read an image from the file system a device path names.
fn read_from_path(path: &[u8]) -> Result<(Vec<u8>, Handle, usize), Status> {
    let (dev, n) =
        bs::locate_device_path_in(&r_efi::protocols::simple_file_system::PROTOCOL_GUID, path)
            .ok_or(Status::NOT_FOUND)?;
    let rest = &path[n..];
    let file = devpath::file_path(rest)
        .map_err(|_| Status::OUT_OF_RESOURCES)?
        .ok_or(Status::NOT_FOUND)?;
    let data = fs::read_file(dev, &file)?;
    Ok((data, dev, n))
}

pub unsafe extern "efiapi" fn load_image(
    _boot_policy: Boolean,
    parent: Handle,
    path: *mut dp::Protocol,
    source: *mut c_void,
    size: usize,
    out: *mut Handle,
) -> Status {
    // UEFI 2.10 §7.4.1: the parent must be an image handle, and one of the path and the
    // buffer must be given; a buffer with no size is not a loadable image (edk2's order).
    // SAFETY: the caller's out-parameter (abi contract).
    let out = unsafe { Out::new(out) };
    let Some(mut out) = out.filter(|_| {
        handles::key(parent).is_some_and(|k| handles::DB.with(|db| db.is_image(k)))
            && !(path.is_null() && source.is_null())
    }) else {
        return Status::INVALID_PARAMETER;
    };
    if !source.is_null() && size == 0 {
        return Status::LOAD_ERROR;
    }
    // SAFETY: the caller's optional device path (abi contract).
    let Ok(full) = try_to_vec(unsafe { abi::device_path(path) }) else {
        return Status::OUT_OF_RESOURCES;
    };
    let loaded = if source.is_null() {
        load_from_path(parent, &full)
    } else {
        // SAFETY: the caller's `size`-byte buffer (abi contract); it is read in place, never
        // copied.
        let Some(source) = (unsafe { abi::slice(source as *const u8, size) }) else {
            return Status::INVALID_PARAMETER;
        };
        let device = bs::locate_device_path_in(&dp::PROTOCOL_GUID, &full);
        load(
            source,
            parent,
            device.map(|d| d.0).unwrap_or(null_mut()),
            &full,
            device.map(|d| d.1).unwrap_or(0),
        )
    };
    match loaded {
        Ok(h) => {
            out.set(h);
            Status::SUCCESS
        }
        Err(s) => s,
    }
}

/// Give an image that is loaded and not yet started its load options, which it keeps for good.
pub fn set_load_options(h: Handle, options: &[u8]) -> Result<(), Status> {
    let size = u32::try_from(options.len()).map_err(|_| Status::INVALID_PARAMETER)?;
    let li = IMAGES
        .with(|v| {
            v.iter()
                .find(|i| i.handle == h && i.state == State::Loaded)
                .map(|i| i.loaded)
        })
        .ok_or(Status::INVALID_PARAMETER)?;
    let opts = try_to_vec(options)
        .map_err(|_| Status::OUT_OF_RESOURCES)?
        .leak();
    // SAFETY: the loaded-image protocol `load` built and leaked for this image, kept until it is
    // unloaded; the image has not started, so nothing else is using it.
    unsafe {
        (*li).load_options = opts.as_mut_ptr() as *mut c_void;
        (*li).load_options_size = size;
    }
    Ok(())
}

/// Load the image a device path names from the file system the path names, as LoadImage does
/// with no source buffer. `full` is the path's bytes; its nodes are parsed within them.
pub fn load_from_path(parent: Handle, full: &[u8]) -> Result<Handle, Status> {
    if full.is_empty() {
        return Err(Status::NOT_FOUND);
    }
    let (data, device, consumed) = read_from_path(full)?;
    load(&data, parent, device, full, consumed)
}

/// Load an image from memory and give it a handle. `full` is its device path, of which the first
/// `consumed` bytes name `device`.
pub fn load(
    bytes: &[u8],
    parent: Handle,
    device: Handle,
    full: &[u8],
    consumed: usize,
) -> Result<Handle, Status> {
    // An image that cannot be measured is not loaded (edk2's DxeTpm2MeasureBootHandler).
    crate::tcg::measure_image(bytes, full)?;
    // What the image's record needs is allocated before the image's own pages, so a load that
    // runs out of memory leaves nothing behind.
    let oom = |_| Status::OUT_OF_RESOURCES;
    let rest = devpath::DevicePath::new()
        .and_then(|p| match full.is_empty() {
            true => Ok(p),
            false => p.append(&full[consumed.min(full.len())..]),
        })
        .map_err(oom)?;
    let full_path = match full.is_empty() {
        true => None,
        false => Some(
            devpath::DevicePath::new()
                .and_then(|p| p.append(full))
                .map_err(oom)?,
        ),
    };
    IMAGES
        .with(|v| v.try_reserve(1))
        .map_err(|_| Status::OUT_OF_RESOURCES)?;
    let mut li = mem::try_box(loaded_image::Protocol {
        revision: loaded_image::REVISION,
        parent_handle: parent,
        system_table: tables::system_table(),
        device_handle: device,
        file_path: null_mut(),
        reserved: null_mut(),
        load_options_size: 0,
        load_options: null_mut(),
        image_base: null_mut(),
        image_size: 0,
        image_code_type: efi::LOADER_CODE,
        image_data_type: efi::LOADER_DATA,
        unload: None,
    })
    .map_err(oom)?;
    let loaded = peload::load(bytes)?;
    (li.image_code_type, li.image_data_type) = match loaded.subsystem {
        11 => (efi::BOOT_SERVICES_CODE, efi::BOOT_SERVICES_DATA),
        12 => (efi::RUNTIME_SERVICES_CODE, efi::RUNTIME_SERVICES_DATA),
        _ => (efi::LOADER_CODE, efi::LOADER_DATA),
    };
    li.image_base = loaded.base as *mut c_void;
    li.image_size = loaded.pages * mem::PAGE;
    li.file_path = devpath::leak(rest);
    let full_path = full_path.map_or(null_mut(), devpath::leak);
    let li = Box::into_raw(li);
    let protos = [
        (loaded_image::PROTOCOL_GUID, li as *mut c_void),
        (
            loaded_image_device_path::PROTOCOL_GUID,
            full_path as *mut c_void,
        ),
    ];
    let n = if full_path.is_null() { 1 } else { 2 };
    let mut h: Handle = null_mut();
    if let Err(e) = handles::install_many(&mut h, &protos[..n]) {
        // The interfaces are on no handle and stay allocated; the image's pages are what matters,
        // and nothing can reach them.
        let _ = mem::free_pages(loaded.base, loaded.pages);
        return Err(e.into());
    }
    // Reserved above.
    let _ = IMAGES.with(|v| {
        v.try_push(Image {
            handle: h,
            loaded: li,
            path: full_path,
            entry: loaded.entry,
            base: loaded.base,
            pages: loaded.pages,
            subsystem: loaded.subsystem,
            state: State::Loaded,
            exit_data: (0, null_mut()),
        })
    });
    crate::debug!(
        "cardea: loaded image at {:#x}, entry {:#x}",
        loaded.base,
        loaded.entry
    );
    // A runtime driver's pages are runtime memory.
    crate::memattr::refresh();
    Ok(h)
}

pub unsafe extern "efiapi" fn start_image(
    handle: Handle,
    exit_size: *mut usize,
    exit_data: *mut *mut u16,
) -> Status {
    // The buffer `Exit` returns through lives in this frame: both the entry point's return
    // and `cardea_exit_image` land here, and nothing is allocated to start an image.
    let mut jump = JumpBuffer([0; 21]);
    let jump_ptr: *mut JumpBuffer = &mut jump;
    // SAFETY: the caller's optional out-parameters (abi contract), checked before the image
    // runs and written after it returns.
    let (Ok(exit_size), Ok(exit_data)) = (unsafe { Out::optional(exit_size) }, unsafe {
        Out::optional(exit_data)
    }) else {
        return Status::INVALID_PARAMETER;
    };
    let entry = IMAGES.with(|v| {
        let i = v.iter_mut().find(|i| i.handle == handle)?;
        if i.state != State::Loaded {
            return None;
        }
        i.state = State::Running(jump_ptr);
        Some(i.entry)
    });
    let Some(entry) = entry else {
        return Status::INVALID_PARAMETER;
    };
    add_kernel_args(handle);
    let pushed = RUNNING.with(|r| r.try_push(handle));
    if pushed.is_err() {
        IMAGES.with(|v| {
            if let Some(i) = v.iter_mut().find(|i| i.handle == handle) {
                i.state = State::Loaded;
            }
        });
        return Status::OUT_OF_RESOURCES;
    }
    // An image that returns or exits at a raised TPL leaves the firmware at the TPL it started
    // the image at, as edk2 does.
    let tpl = super::events::current_tpl();
    // SAFETY: `entry` is the entry point `peload` relocated into the image's pages, which stay
    // until it is unloaded; `jump` lives in this frame, which outlives the call, and an `Exit`
    // returns through it to here.
    let status = unsafe { cardea_call_image(entry, handle, tables::system_table(), jump_ptr) };
    RUNNING.with(|r| r.pop());
    if super::events::current_tpl() != tpl {
        super::events::restore_tpl(tpl);
    }
    let (data, subsystem) = IMAGES.with(|v| {
        v.iter()
            .find(|i| i.handle == handle)
            .map(|i| (i.exit_data, i.subsystem))
            .unwrap_or(((0, null_mut()), 10))
    });
    if let Some(mut s) = exit_size {
        s.set(data.0);
    }
    if let Some(mut d) = exit_data {
        d.set(data.1);
    }
    // An application is unloaded when it returns; a driver that succeeded stays resident.
    if subsystem == 10 || status != Status::SUCCESS {
        unload(handle);
    } else {
        IMAGES.with(|v| {
            if let Some(i) = v.iter_mut().find(|i| i.handle == handle) {
                i.state = State::Resident;
            }
        });
    }
    status
}

/// Add what the VMM asked for (`libkrun,extra-bootargs`) to a Linux kernel's command line. A
/// loader sets the load options between LoadImage and StartImage, so they are final only here.
fn add_kernel_args(handle: Handle) {
    let m = crate::machine();
    let Some(extra) = m.extra_bootargs() else {
        return;
    };
    let Some((loaded, base)) = IMAGES.with(|v| {
        v.iter()
            .find(|i| i.handle == handle)
            .map(|i| (i.loaded, i.base))
    }) else {
        return;
    };
    // SAFETY: the image's pages start with its headers (`peload` copies them), at least a page,
    // and stay until it is unloaded.
    let header = unsafe { core::slice::from_raw_parts(base as *const u8, 0x40) };
    if !cardea_pe::is_linux_arm64(header) {
        return;
    }
    // SAFETY: the loaded-image protocol `load` built for this image; the options are the
    // loader's buffer of the size it gave, or none.
    let current = unsafe {
        match (*loaded).load_options.is_null() {
            true => &[][..],
            false => core::slice::from_raw_parts(
                (*loaded).load_options as *const u8,
                (*loaded).load_options_size as usize,
            ),
        }
    };
    let Ok(options) = cardea_bootmgr::append_to_options(current, extra) else {
        return;
    };
    let Ok(size) = u32::try_from(options.len()) else {
        return;
    };
    let options = options.leak();
    // SAFETY: as above; the image has not started, so nothing else reads the options yet, and
    // the new buffer is leaked to last as long as the image.
    unsafe {
        (*loaded).load_options = options.as_mut_ptr() as *mut c_void;
        (*loaded).load_options_size = size;
    }
    println!("cardea: adding `{extra}` to the kernel's command line");
}

pub unsafe extern "efiapi" fn exit(
    handle: Handle,
    status: Status,
    size: usize,
    data: *mut u16,
) -> Status {
    let current = RUNNING.with(|r| r.last().copied());
    let state = IMAGES.with(|v| v.iter().find(|i| i.handle == handle).map(|i| i.state));
    match state {
        None => Status::INVALID_PARAMETER,
        Some(State::Loaded) => {
            unload(handle);
            Status::SUCCESS
        }
        // Only the image whose entry point is innermost on the stack may exit (UEFI 2.10
        // §7.4.5 and edk2's `CoreExit`: `Image != mCurrentImage` is EFI_INVALID_PARAMETER).
        Some(State::Running(jump)) if current == Some(handle) => {
            IMAGES.with(|v| {
                if let Some(i) = v.iter_mut().find(|i| i.handle == handle) {
                    i.exit_data = (size, data);
                }
            });
            // SAFETY: the image is the innermost running one, so its `start_image` frame, which
            // holds `jump`, is still on the stack; unwinding to it drops only the image's frames.
            unsafe { cardea_exit_image(jump, status) }
        }
        Some(State::Running(_)) | Some(State::Resident) => Status::INVALID_PARAMETER,
    }
}

pub unsafe extern "efiapi" fn unload_image(handle: Handle) -> Status {
    let found = IMAGES.with(|v| {
        v.iter()
            .find(|i| i.handle == handle)
            // SAFETY: `loaded` is the protocol `load` boxed for this image; it is never freed.
            .map(|i| (unsafe { (*i.loaded).unload }, i.state))
    });
    match found {
        None => Status::INVALID_PARAMETER,
        Some((_, State::Loaded)) => {
            unload(handle);
            Status::SUCCESS
        }
        Some((Some(f), _)) => {
            // SAFETY: the Unload function the image set in its own loaded-image protocol, called
            // while the image is still loaded.
            let s = unsafe { f(handle) };
            if s == Status::SUCCESS {
                unload(handle);
            }
            s
        }
        Some((None, _)) => Status::UNSUPPORTED,
    }
}

/// Forget an image: its record, the protocols it opened (an image that is gone holds nothing),
/// the protocols on its handle, and its memory.
fn unload(handle: Handle) {
    let img = IMAGES.with(|v| {
        let pos = v.iter().position(|i| i.handle == handle)?;
        Some(v.remove(pos))
    });
    let Some(img) = img else {
        return;
    };
    handles::close_opens_by(handle);
    let _ = handles::uninstall(
        handle,
        &[(loaded_image::PROTOCOL_GUID, img.loaded as *mut c_void)],
    );
    if !img.path.is_null() {
        let _ = handles::uninstall(
            handle,
            &[(
                loaded_image_device_path::PROTOCOL_GUID,
                img.path as *mut c_void,
            )],
        );
    }
    let _ = mem::free_pages(img.base, img.pages);
    crate::memattr::refresh();
}
