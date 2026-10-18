// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-gpu 2D (virtio 1.2 §5.7) as EFI_GRAPHICS_OUTPUT_PROTOCOL.
//!
//! The firmware draws into a shadow framebuffer in guest memory, attached as the backing of one
//! host resource on scanout 0, and moves damaged rectangles to the host with TRANSFER_TO_HOST_2D
//! and RESOURCE_FLUSH. Writes to that memory are invisible until flushed, so GOP is Blt-only and
//! offers no linear framebuffer to the OS, as edk2's VirtioGpuDxe does.
//!
//! It never sends GET_EDID: the host takes the first one as the OS driver having arrived.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{self, Handle, Status};
use r_efi::protocols::{device_path as dp, graphics_output as gop};

use super::{Buf, Queue, Transport};
use crate::efi::devpath::DevicePath;
use crate::efi::handles;
use crate::mem;
use crate::sync::Global;

const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;

const FORMAT_B8G8R8X8_UNORM: u32 = 2;
const RESOURCE_ID: u32 = 1;

/// The resolution used when the host does not say what it wants.
const DEFAULT_MODE: (u32, u32) = (1280, 800);
const STANDARD_MODES: [(u32, u32); 3] = [(1024, 768), (1280, 800), (1920, 1080)];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Header {
    kind: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    ring_idx: u8,
    padding: [u8; 3],
}

impl Header {
    fn cmd(kind: u32) -> Header {
        Header {
            kind,
            ..Default::default()
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayOne {
    rect: Rect,
    enabled: u32,
    flags: u32,
}

#[repr(C)]
struct DisplayInfo {
    hdr: Header,
    modes: [DisplayOne; 16],
}

#[repr(C)]
struct Create2d {
    hdr: Header,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
struct AttachBacking {
    hdr: Header,
    resource_id: u32,
    nr_entries: u32,
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
struct ResourceOnly {
    hdr: Header,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
struct SetScanout {
    hdr: Header,
    rect: Rect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
struct Transfer {
    hdr: Header,
    rect: Rect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
struct Flush {
    hdr: Header,
    rect: Rect,
    resource_id: u32,
    padding: u32,
}

pub struct Gpu {
    transport: Transport,
    queue: Queue,
    modes: Vec<(u32, u32)>,
    pub width: u32,
    pub height: u32,
    pub fb: *mut u32,
    fb_pages: u64,
    live: bool,
}

#[repr(C)]
struct Gop {
    proto: gop::Protocol,
    mode: gop::Mode,
    info: gop::ModeInformation,
    path: DevicePath,
}

static GPU: Global<Option<Gpu>> = Global::new(None);
static mut GOP: *mut Gop = null_mut();

impl Gpu {
    fn command<T>(&mut self, cmd: &T) -> bool {
        let mut resp = Header::default();
        self.queue
            .request(&[Buf::out(cmd), Buf::inp(&mut resp)])
            .is_ok()
            && resp.kind == RESP_OK_NODATA
    }

    fn display_size(&mut self) -> Option<(u32, u32)> {
        let cmd = Header::cmd(CMD_GET_DISPLAY_INFO);
        let mut info = DisplayInfo {
            hdr: Header::default(),
            modes: [DisplayOne::default(); 16],
        };
        self.queue
            .request(&[Buf::out(&cmd), Buf::inp(&mut info)])
            .ok()?;
        if info.hdr.kind != RESP_OK_DISPLAY_INFO {
            return None;
        }
        let m = info.modes[0];
        (m.enabled != 0 && m.rect.width >= 640 && m.rect.height >= 480)
            .then_some((m.rect.width, m.rect.height))
    }

    fn release(&mut self) {
        if !self.live {
            return;
        }
        let off = SetScanout {
            hdr: Header::cmd(CMD_SET_SCANOUT),
            rect: Rect::default(),
            scanout_id: 0,
            resource_id: 0,
        };
        self.command(&off);
        self.command(&ResourceOnly {
            hdr: Header::cmd(CMD_RESOURCE_DETACH_BACKING),
            resource_id: RESOURCE_ID,
            padding: 0,
        });
        self.command(&ResourceOnly {
            hdr: Header::cmd(CMD_RESOURCE_UNREF),
            resource_id: RESOURCE_ID,
            padding: 0,
        });
        let _ = mem::free_pages(self.fb as u64, self.fb_pages);
        self.live = false;
    }

    fn set_mode(&mut self, width: u32, height: u32) -> bool {
        self.release();
        let bytes = width as u64 * height as u64 * 4;
        let pages = mem::pages_for(bytes);
        let Ok(fb) =
            mem::allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, pages, 0)
        else {
            return false;
        };
        unsafe { core::ptr::write_bytes(fb as *mut u8, 0, bytes as usize) };
        let ok = self.command(&Create2d {
            hdr: Header::cmd(CMD_RESOURCE_CREATE_2D),
            resource_id: RESOURCE_ID,
            format: FORMAT_B8G8R8X8_UNORM,
            width,
            height,
        }) && self.command(&AttachBacking {
            hdr: Header::cmd(CMD_RESOURCE_ATTACH_BACKING),
            resource_id: RESOURCE_ID,
            nr_entries: 1,
            addr: fb,
            length: bytes as u32,
            padding: 0,
        }) && self.command(&SetScanout {
            hdr: Header::cmd(CMD_SET_SCANOUT),
            rect: Rect {
                x: 0,
                y: 0,
                width,
                height,
            },
            scanout_id: 0,
            resource_id: RESOURCE_ID,
        });
        if !ok {
            let _ = mem::free_pages(fb, pages);
            return false;
        }
        self.width = width;
        self.height = height;
        self.fb = fb as *mut u32;
        self.fb_pages = pages;
        self.live = true;
        self.flush(0, 0, width, height);
        true
    }

    /// Show the rectangle on the host.
    pub fn flush(&mut self, x: u32, y: u32, w: u32, h: u32) {
        if !self.live || w == 0 || h == 0 {
            return;
        }
        let rect = Rect {
            x,
            y,
            width: w.min(self.width - x.min(self.width)),
            height: h.min(self.height - y.min(self.height)),
        };
        self.command(&Transfer {
            hdr: Header::cmd(CMD_TRANSFER_TO_HOST_2D),
            rect,
            offset: (y as u64 * self.width as u64 + x as u64) * 4,
            resource_id: RESOURCE_ID,
            padding: 0,
        });
        self.command(&Flush {
            hdr: Header::cmd(CMD_RESOURCE_FLUSH),
            rect,
            resource_id: RESOURCE_ID,
            padding: 0,
        });
    }
}

/// Run `f` on the display, if there is one.
pub fn with_display<R>(f: impl FnOnce(&mut Gpu) -> R) -> Option<R> {
    GPU.with(|g| g.as_mut().filter(|g| g.live).map(f))
}

fn update_mode_info(gop: &mut Gop, mode: u32, g: &Gpu) {
    gop.info = gop::ModeInformation {
        version: 0,
        horizontal_resolution: g.width,
        vertical_resolution: g.height,
        pixel_format: gop::PIXEL_BLT_ONLY,
        pixel_information: gop::PixelBitmask {
            red_mask: 0,
            green_mask: 0,
            blue_mask: 0,
            reserved_mask: 0,
        },
        pixels_per_scan_line: g.width,
    };
    gop.mode.mode = mode;
    gop.mode.frame_buffer_base = 0;
    gop.mode.frame_buffer_size = 0;
}

unsafe extern "efiapi" fn query_mode(
    _this: *mut gop::Protocol,
    mode: u32,
    size: *mut usize,
    info: *mut *mut gop::ModeInformation,
) -> Status {
    if size.is_null() || info.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let Some((w, h)) = GPU.with(|g| g.as_ref().and_then(|g| g.modes.get(mode as usize).copied()))
    else {
        return Status::INVALID_PARAMETER;
    };
    let Ok(p) = mem::allocate_pool(
        efi::BOOT_SERVICES_DATA,
        core::mem::size_of::<gop::ModeInformation>(),
    ) else {
        return Status::OUT_OF_RESOURCES;
    };
    unsafe {
        (p as *mut gop::ModeInformation).write(gop::ModeInformation {
            version: 0,
            horizontal_resolution: w,
            vertical_resolution: h,
            pixel_format: gop::PIXEL_BLT_ONLY,
            pixel_information: gop::PixelBitmask {
                red_mask: 0,
                green_mask: 0,
                blue_mask: 0,
                reserved_mask: 0,
            },
            pixels_per_scan_line: w,
        });
        *info = p as *mut gop::ModeInformation;
        *size = core::mem::size_of::<gop::ModeInformation>();
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_mode(this: *mut gop::Protocol, mode: u32) -> Status {
    let ok = GPU.with(|g| {
        let g = g.as_mut()?;
        let (w, h) = *g.modes.get(mode as usize)?;
        g.set_mode(w, h).then_some(())?;
        let gop = unsafe { &mut *(this as *mut Gop) };
        update_mode_info(gop, mode, g);
        Some(())
    });
    if ok.is_none() {
        return Status::UNSUPPORTED;
    }
    crate::gfxcon::resized();
    Status::SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe extern "efiapi" fn blt(
    _this: *mut gop::Protocol,
    buf: *mut gop::BltPixel,
    op: gop::BltOperation,
    sx: usize,
    sy: usize,
    dx: usize,
    dy: usize,
    w: usize,
    h: usize,
    delta: usize,
) -> Status {
    if w == 0 || h == 0 {
        return Status::INVALID_PARAMETER;
    }
    let r = GPU.with(|g| {
        let g = g.as_mut().filter(|g| g.live)?;
        let (fw, fh) = (g.width as usize, g.height as usize);
        let fb = g.fb;
        let stride = if delta == 0 { w } else { delta / 4 };
        let px = |x: usize, y: usize| unsafe { fb.add(y * fw + x) };
        match op {
            gop::BLT_VIDEO_FILL => {
                if buf.is_null() || dx + w > fw || dy + h > fh {
                    return None;
                }
                let c = unsafe { (buf as *const u32).read_unaligned() };
                for y in dy..dy + h {
                    for x in dx..dx + w {
                        unsafe { *px(x, y) = c };
                    }
                }
                g.flush(dx as u32, dy as u32, w as u32, h as u32);
            }
            gop::BLT_VIDEO_TO_BLT_BUFFER => {
                if buf.is_null() || sx + w > fw || sy + h > fh {
                    return None;
                }
                for y in 0..h {
                    for x in 0..w {
                        unsafe {
                            (buf as *mut u32)
                                .add((dy + y) * stride + dx + x)
                                .write_unaligned(*px(sx + x, sy + y))
                        };
                    }
                }
            }
            gop::BLT_BUFFER_TO_VIDEO => {
                if buf.is_null() || dx + w > fw || dy + h > fh {
                    return None;
                }
                for y in 0..h {
                    for x in 0..w {
                        unsafe {
                            *px(dx + x, dy + y) = (buf as *const u32)
                                .add((sy + y) * stride + sx + x)
                                .read_unaligned()
                        };
                    }
                }
                g.flush(dx as u32, dy as u32, w as u32, h as u32);
            }
            gop::BLT_VIDEO_TO_VIDEO => {
                if sx + w > fw || sy + h > fh || dx + w > fw || dy + h > fh {
                    return None;
                }
                let rows: Vec<usize> = if dy > sy {
                    (0..h).rev().collect()
                } else {
                    (0..h).collect()
                };
                for y in rows {
                    unsafe { core::ptr::copy(px(sx, sy + y), px(dx, dy + y), w) };
                }
                g.flush(dx as u32, dy as u32, w as u32, h as u32);
            }
            _ => return None,
        }
        Some(())
    });
    match r {
        Some(()) => Status::SUCCESS,
        None => Status::INVALID_PARAMETER,
    }
}

pub fn add(t: Transport) {
    if GPU.with(|g| g.is_some()) || t.negotiate(0).is_none() {
        return;
    }
    let Some(queue) = t.queue(0, 8) else {
        return;
    };
    t.driver_ok();
    let mut g = Gpu {
        transport: t,
        queue,
        modes: Vec::new(),
        width: 0,
        height: 0,
        fb: null_mut(),
        fb_pages: 0,
        live: false,
    };
    let preferred = g.display_size().unwrap_or(DEFAULT_MODE);
    g.modes.push(preferred);
    for m in STANDARD_MODES {
        if m != preferred {
            g.modes.push(m);
        }
    }
    if !g.set_mode(preferred.0, preferred.1) {
        t.reset();
        return;
    }
    let gp = Box::into_raw(Box::new(Gop {
        proto: gop::Protocol {
            query_mode,
            set_mode,
            blt,
            mode: null_mut(),
        },
        mode: gop::Mode {
            max_mode: g.modes.len() as u32,
            mode: 0,
            info: null_mut(),
            size_of_info: core::mem::size_of::<gop::ModeInformation>(),
            frame_buffer_base: 0,
            frame_buffer_size: 0,
        },
        info: unsafe { core::mem::zeroed() },
        path: DevicePath::virtio_mmio(t.base),
    }));
    unsafe {
        let gop = &mut *gp;
        update_mode_info(gop, 0, &g);
        gop.mode.info = &mut gop.info;
        gop.proto.mode = &mut gop.mode;
        GOP = gp;
    }
    GPU.set(Some(g));
    let mut h: Handle = null_mut();
    unsafe {
        let _ = handles::install_many(
            &mut h,
            &[
                (dp::PROTOCOL_GUID, (*gp).path.as_ptr() as *mut c_void),
                (gop::PROTOCOL_GUID, gp as *mut c_void),
            ],
        );
    }
}

/// Reset the device so the OS driver finds it fresh.
pub fn shutdown() {
    GPU.with(|g| {
        if let Some(g) = g {
            g.transport.reset();
            g.live = false;
        }
    });
}
