// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot logo, centred on the display, and its copy for the OS's BGRT.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the framebuffer and the logo's pages are raw pointers until the Gpu and the \
              page allocator hand out slices"
)]

use cardea_gfx::{Bmp, LinearFramebuffer, Pixel, draw_bmp_centered};
use r_efi::efi;

use crate::mem;
use crate::virtio::gpu;

static LOGO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logo.bmp"));

/// Draw the logo, if the firmware was built with one and there is a display. Returns where the
/// BGRT should say it is: the address of a copy of the BMP and the offset it was drawn at.
///
/// The copy goes in the lowest free memory, as boot-services data: arm64 Linux reuses memory
/// from the top before it reads the BGRT, and kernels before 7.1 accept no other memory type
/// for the image.
pub fn show() -> Option<(u64, u32, u32)> {
    if LOGO.is_empty() {
        return None;
    }
    let bmp = Bmp::parse(LOGO).ok()?;
    let rect = gpu::with_display(|g| {
        let len = g.width as usize * g.height as usize;
        let buf = unsafe { core::slice::from_raw_parts_mut(g.fb as *mut Pixel, len) };
        let mut fb =
            LinearFramebuffer::with_flush(buf, g.width, g.height, g.width as usize, |_| {}).ok()?;
        let r = draw_bmp_centered(&mut fb, &bmp).ok()?;
        Some(r)
    })
    .flatten()?;
    gpu::with_display(|g| g.flush(rect.x, rect.y, rect.width, rect.height));
    let copy = mem::MEMORY
        .with(|m| {
            m.map
                .allocate_lowest(efi::BOOT_SERVICES_DATA, mem::pages_for(LOGO.len() as u64))
        })
        .ok()?;
    unsafe { core::ptr::copy_nonoverlapping(LOGO.as_ptr(), copy as *mut u8, LOGO.len()) };
    Some((copy, rect.x, rect.y))
}
