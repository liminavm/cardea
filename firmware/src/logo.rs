// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot logo: drawn at boot where the OS splash expects it, and handed to the OS through
//! the BGRT so the splash continues from the same picture.

use cardea_gfx::{Bmp, LinearFramebuffer, Rect, draw_logo};
use r_efi::efi;

use crate::mem;
use crate::virtio::gpu;

static LOGO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logo.bmp"));

/// Draw the logo on the display, if there are both.
fn draw() -> Option<Rect> {
    if LOGO.is_empty() {
        return None;
    }
    let bmp = Bmp::parse(LOGO).ok()?;
    let rect = gpu::with_display(|g| {
        let (w, h) = (g.width, g.height);
        let mut fb = LinearFramebuffer::with_flush(g.pixels(), w, h, w as usize, |_| {}).ok()?;
        draw_logo(&mut fb, &bmp).ok()
    })
    .flatten()?;
    gpu::with_display(|g| g.damage(rect.x, rect.y, rect.width, rect.height));
    Some(rect)
}

/// Draw the logo, if the firmware was built with one and there is a display. Returns where the
/// BGRT should say it is: the address of a copy of the BMP and the offset it was drawn at.
///
/// The copy goes in the lowest free memory, as boot-services data: arm64 Linux reuses memory
/// from the top before it reads the BGRT, and kernels before 7.1 accept no other memory type
/// for the image.
pub fn show() -> Option<(u64, u32, u32)> {
    let rect = draw()?;
    let mut copy =
        mem::Pages::lowest(efi::BOOT_SERVICES_DATA, mem::pages_for(LOGO.len() as u64)).ok()?;
    copy.as_mut_slice::<u8>()[..LOGO.len()].copy_from_slice(LOGO);
    // The OS's, through the BGRT.
    Some((copy.leak(), rect.x, rect.y))
}

/// Draw the logo again on a screen a mode change cleared.
pub fn redraw() {
    draw();
}
