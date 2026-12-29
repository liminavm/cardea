// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-gpu 2D (virtio 1.2 §5.7) as EFI_GRAPHICS_OUTPUT_PROTOCOL.
//!
//! The firmware draws into a shadow framebuffer in guest memory, attached as the backing of one
//! host resource on scanout 0, and moves damaged rectangles to the host with TRANSFER_TO_HOST_2D
//! and RESOURCE_FLUSH. Writes to that memory are invisible until flushed, so GOP is Blt-only and
//! offers no linear framebuffer to the OS, as edk2's VirtioGpuDxe does.
//!
//! Each flush costs the host a frame, and a loader may draw a character per Blt, so damage is
//! coalesced: shown at most every [`SHOW_INTERVAL_US`], and whatever is pending is shown when
//! the loader waits ([`present`]) and before the OS takes the device.
//!
//! It never sends GET_EDID: the host takes the first one as the OS driver having arrived.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

use cardea_gfx::{Coalescer, LinearFramebuffer, Notice, Pixel, Rect as Area};
use r_efi::efi::{self, Handle, Status};
use r_efi::protocols::{device_path as dp, graphics_output as gop};

use cardea_bounds::blt::{self, Op};

use super::{Buf, Queue, Transport};
use crate::abi::{self, Out, status};
use crate::efi::devpath::{self, DevicePath};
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
/// The largest display edge accepted from the host; the shadow framebuffer is allocated from
/// it, and its byte count must fit the backing's 32-bit length.
const MAX_EDGE: u32 = 16384;
const STANDARD_MODES: [(u32, u32); 3] = [(1024, 768), (1280, 800), (1920, 1080)];
/// How long drawing may stay unshown while the loader keeps drawing: about a frame.
pub const SHOW_INTERVAL_US: u64 = 16_000;

/// Bytes per pixel of a Blt buffer.
const PIXEL: usize = core::mem::size_of::<gop::BltPixel>();

/// Why a GOP service refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    /// No display, or no such mode, for SetMode.
    Unsupported,
    /// Arguments the display cannot honour, or no display for QueryMode.
    Invalid,
    /// The device refused a command, or has no display for Blt.
    Device,
    OutOfResources,
}

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        match e {
            Error::Unsupported => Status::UNSUPPORTED,
            Error::Invalid => Status::INVALID_PARAMETER,
            Error::Device => Status::DEVICE_ERROR,
            Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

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
    queue: Queue,
    modes: Vec<(u32, u32)>,
    pub width: u32,
    pub height: u32,
    /// The framebuffer, while the scanout shows it.
    fb: Option<mem::Pages>,
    /// Drawing not shown yet.
    pending: Coalescer,
    /// A loader has drawn on the display itself (a graphical menu): what is on it is the
    /// loader's, not the firmware's.
    loader_drew: bool,
    /// The one interface installed for the display, leaked for the boot: the only `This` that
    /// names it, and where its mode is described.
    interface: *mut Gop,
}

#[repr(C)]
struct Gop {
    proto: gop::Protocol,
    mode: gop::Mode,
    info: gop::ModeInformation,
    path: DevicePath,
}

static GPU: Global<Option<Gpu>> = Global::new(None);

impl Gpu {
    fn command<T>(&mut self, cmd: &T) -> bool {
        let mut resp = Header::default();
        self.queue
            .request(&[Buf::device_reads(cmd), Buf::device_writes(&mut resp)])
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
            .request(&[Buf::device_reads(&cmd), Buf::device_writes(&mut info)])
            .ok()?;
        if info.hdr.kind != RESP_OK_DISPLAY_INFO {
            return None;
        }
        let m = info.modes[0];
        let (w, h) = (m.rect.width, m.rect.height);
        (m.enabled != 0 && (640..=MAX_EDGE).contains(&w) && (480..=MAX_EDGE).contains(&h))
            .then_some((w, h))
    }

    fn release(&mut self) {
        if self.fb.is_none() {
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
        // Only now that the device has let go of them.
        self.fb = None;
    }

    fn set_mode(&mut self, width: u32, height: u32) -> bool {
        self.release();
        if width > MAX_EDGE || height > MAX_EDGE {
            return false;
        }
        let bytes = width as u64 * height as u64 * 4;
        let Ok(length) = u32::try_from(bytes) else {
            return false;
        };
        let Ok(fb) = mem::Pages::any(efi::BOOT_SERVICES_DATA, mem::pages_for(bytes)) else {
            return false;
        };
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
            addr: fb.addr(),
            length,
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
            // The device may have been given the pages: they are taken back from it before
            // they are freed.
            self.fb = Some(fb);
            self.release();
            return false;
        }
        self.width = width;
        self.height = height;
        self.fb = Some(fb);
        self.pending = Coalescer::new(SHOW_INTERVAL_US);
        // A black screen is not a picture yet: it goes out with the first drawing on it (the
        // logo, at boot), so the host never shows the empty frame in between.
        self.pending.hold(Area::new(0, 0, width, height));
        true
    }

    /// The rectangle changed: it reaches the host with the next show.
    pub fn damage(&mut self, x: u32, y: u32, w: u32, h: u32) {
        if self.fb.is_none() || w == 0 || h == 0 {
            return;
        }
        let area = Area::new(
            x,
            y,
            w.min(self.width - x.min(self.width)),
            h.min(self.height - y.min(self.height)),
        );
        if let Some(r) = self.pending.add(area, crate::arch::micros()) {
            self.send(r);
        }
    }

    /// Show what has been held back for a frame or more.
    fn show_due(&mut self) {
        if let Some(r) = self.pending.due(crate::arch::micros()) {
            self.send(r);
        }
    }

    /// Show everything drawn so far.
    fn show(&mut self) {
        if let Some(r) = self.pending.take(crate::arch::micros()) {
            self.send(r);
        }
    }

    fn send(&mut self, area: Area) {
        if self.fb.is_none() || area.is_empty() {
            return;
        }
        let (x, y) = (area.x, area.y);
        let rect = Rect {
            x,
            y,
            width: area.width,
            height: area.height,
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

/// Show whatever drawing is still held back: the loader is waiting, so this is the moment.
pub fn present() {
    with_display(Gpu::show);
}

/// Show drawing held back for a frame or more: the loader is busy rather than waiting (reading
/// its kernel after clearing the screen) and would otherwise leave the old picture up.
pub fn present_due() {
    with_display(Gpu::show_due);
}

/// Whether a loader has drawn on the display through Blt rather than the text console.
pub fn loader_drew() -> bool {
    GPU.with(|g| g.as_ref().is_some_and(|g| g.loader_drew))
}

/// Run `f` on the display, if there is one.
pub fn with_display<R>(f: impl FnOnce(&mut Gpu) -> R) -> Option<R> {
    GPU.with(|g| g.as_mut().filter(|g| g.fb.is_some()).map(f))
}

/// Clear the display and show `notice` on it, at once: for the exception report, so nothing when
/// the exception interrupted the driver itself, or when the display is the OS's already.
pub fn show_notice(notice: &Notice) {
    GPU.try_with(|g| {
        let Some(g) = g.as_mut().filter(|g| g.fb.is_some()) else {
            return;
        };
        let (w, h) = (g.width, g.height);
        if let Ok(mut fb) = LinearFramebuffer::new(g.pixels(), w, h, w as usize) {
            notice.draw(&mut fb);
        }
        g.damage(0, 0, w, h);
        g.show();
    });
}

/// What QueryMode and the mode structure say about a `width`×`height` mode: Blt-only.
fn mode_info(width: u32, height: u32) -> gop::ModeInformation {
    gop::ModeInformation {
        version: 0,
        horizontal_resolution: width,
        vertical_resolution: height,
        pixel_format: gop::PIXEL_BLT_ONLY,
        pixel_information: gop::PixelBitmask {
            red_mask: 0,
            green_mask: 0,
            blue_mask: 0,
            reserved_mask: 0,
        },
        pixels_per_scan_line: width,
    }
}

fn update_mode_info(gop: &mut Gop, mode: u32, g: &Gpu) {
    gop.info = mode_info(g.width, g.height);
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
    // SAFETY: the caller's out-parameters (abi contract).
    let (Some(mut size), Some(mut info)) = (unsafe { Out::new(size) }, unsafe { Out::new(info) })
    else {
        return Status::INVALID_PARAMETER;
    };
    status(pooled_mode_info(mode).map(|p| {
        info.set(p);
        size.set(core::mem::size_of::<gop::ModeInformation>());
    }))
}

/// Mode `mode`'s information in pool memory the caller frees.
fn pooled_mode_info(mode: u32) -> Result<*mut gop::ModeInformation, Error> {
    let (w, h) = GPU
        .with(|g| g.as_ref().and_then(|g| g.modes.get(mode as usize).copied()))
        .ok_or(Error::Invalid)?;
    abi::pool_copy(&[mode_info(w, h)]).map_err(|_| Error::OutOfResources)
}

unsafe extern "efiapi" fn set_mode(this: *mut gop::Protocol, mode: u32) -> Status {
    let r = GPU.with(|g| {
        let g = g.as_mut().ok_or(Error::Unsupported)?;
        // An image's copy of the protocol has the image's own memory after it, not a mode.
        if this.cast::<Gop>() != g.interface {
            return Err(Error::Invalid);
        }
        let (w, h) = *g.modes.get(mode as usize).ok_or(Error::Unsupported)?;
        if !g.set_mode(w, h) {
            return Err(Error::Device);
        }
        // SAFETY: the `Gop` `add` leaked and recorded, live for the boot; nothing in the
        // firmware holds a reference to it, and no image runs during the call.
        let gop = unsafe { &mut *g.interface };
        update_mode_info(gop, mode, g);
        Ok(())
    });
    if let Err(e) = r {
        return e.into();
    }
    crate::gfxcon::resized();
    Status::SUCCESS
}

impl Gpu {
    /// The framebuffer's pixels in the display's own order; empty when there is none.
    pub fn pixels(&mut self) -> &mut [Pixel] {
        let len = self.width as usize * self.height as usize;
        match &mut self.fb {
            // `set_mode` sized the pages for the mode.
            Some(p) => &mut p.as_mut_slice()[..len],
            None => &mut [],
        }
    }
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
    let op = match op {
        gop::BLT_VIDEO_FILL => Op::VideoFill,
        gop::BLT_VIDEO_TO_BLT_BUFFER => Op::VideoToBuffer,
        gop::BLT_BUFFER_TO_VIDEO => Op::BufferToVideo,
        gop::BLT_VIDEO_TO_VIDEO => Op::VideoToVideo,
        _ => return Status::INVALID_PARAMETER,
    };
    if op != Op::VideoToVideo && buf.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let buf = buf as *mut u8;
    let r: Result<(), Error> = GPU.with(|g| {
        // No framebuffer to blit to: the device's failure, not the caller's arguments.
        let g = g.as_mut().filter(|g| g.fb.is_some()).ok_or(Error::Device)?;
        let fw = g.width as usize;
        // Every index below comes from the plan: inside the display, and no offset wraps.
        let p = blt::plan(op, sx, sy, dx, dy, w, h, delta, fw, g.height as usize)
            .map_err(|_| Error::Invalid)?;
        let v = p.video;
        // The bytes of the caller's buffer a buffer operation's window reaches, through its last
        // pixel: `plan` showed that sum does not wrap.
        let span = || p.buffer_offset(h - 1, w - 1) + PIXEL;
        let fb = g.pixels();
        match op {
            Op::VideoFill => {
                // SAFETY: the caller's fill pixel (abi contract); `read` takes any alignment.
                let c = unsafe { abi::read(buf as *const u32) }.ok_or(Error::Invalid)?;
                for y in 0..h {
                    let row = blt::video_index(fw, v.x, v.y + y);
                    fb[row..row + w].fill(Pixel(c));
                }
            }
            Op::VideoToBuffer => {
                // SAFETY: the caller's buffer, which it vouches spans the window (abi contract);
                // bytes need no alignment.
                let out = unsafe { abi::slice_mut(buf, span()) }.ok_or(Error::Invalid)?;
                for y in 0..h {
                    for x in 0..w {
                        let c = fb[blt::video_index(fw, v.x + x, v.y + y)].0;
                        let o = p.buffer_offset(y, x);
                        out[o..o + PIXEL].copy_from_slice(&c.to_ne_bytes());
                    }
                }
            }
            Op::BufferToVideo => {
                // SAFETY: the caller's buffer, which it vouches spans the window (abi contract);
                // bytes need no alignment.
                let src = unsafe { abi::slice(buf as *const u8, span()) }.ok_or(Error::Invalid)?;
                for y in 0..h {
                    for x in 0..w {
                        let o = p.buffer_offset(y, x);
                        let mut c = [0; PIXEL];
                        c.copy_from_slice(&src[o..o + PIXEL]);
                        fb[blt::video_index(fw, v.x + x, v.y + y)] = Pixel(u32::from_ne_bytes(c));
                    }
                }
            }
            Op::VideoToVideo => {
                let s = p.source;
                // Bottom-up when the copy moves down, so no source row is overwritten first.
                let down = v.y > s.y;
                for i in 0..h {
                    let y = if down { h - 1 - i } else { i };
                    let from = blt::video_index(fw, s.x, s.y + y);
                    let to = blt::video_index(fw, v.x, v.y + y);
                    fb.copy_within(from..from + w, to);
                }
            }
        }
        if op != Op::VideoToBuffer {
            g.loader_drew = true;
            g.damage(v.x as u32, v.y as u32, w as u32, h as u32);
        }
        Ok(())
    });
    status(r)
}

#[expect(
    clippy::disallowed_methods,
    reason = "boot-time: devices are added before any image runs"
)]
pub fn add(t: Transport) {
    if GPU.with(|g| g.is_some()) || t.negotiate(0).is_none() {
        return;
    }
    let Ok(path) = DevicePath::virtio_mmio(t.base) else {
        t.reset();
        return;
    };
    let Some(queue) = t.queue(0, 2, 8) else {
        t.reset();
        return;
    };
    t.driver_ok();
    let mut g = Gpu {
        queue,
        modes: Vec::new(),
        width: 0,
        height: 0,
        fb: None,
        pending: Coalescer::new(SHOW_INTERVAL_US),
        loader_drew: false,
        interface: null_mut(),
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
        info: mode_info(0, 0),
        path,
    }));
    // SAFETY: `gp` is the Box leaked above, which nothing else references yet.
    unsafe {
        let gop = &mut *gp;
        update_mode_info(gop, 0, &g);
        gop.mode.info = &mut gop.info;
        gop.proto.mode = &mut gop.mode;
    }
    g.interface = gp;
    GPU.set(Some(g));
    let mut h: Handle = null_mut();
    // SAFETY: `gp` is a leaked Box the handle database keeps for the rest of the boot.
    unsafe {
        let _ = handles::install_many(
            &mut h,
            &[
                (
                    dp::PROTOCOL_GUID,
                    devpath::as_interface(&(*gp).path) as *mut c_void,
                ),
                (gop::PROTOCOL_GUID, gp as *mut c_void),
            ],
        );
    }
}

/// Show whatever is still held back and give the display up, before the device goes to the OS: the
/// host keeps the last frame until the OS's driver draws.
pub fn last_frame() {
    GPU.with(|g| {
        if let Some(mut g) = g.take() {
            g.show();
            // Freeing them would change the memory map inside an ExitBootServices
            // notification; they are boot-services data, which the OS takes back anyway.
            g.fb.map(mem::Pages::leak);
        }
    });
}
