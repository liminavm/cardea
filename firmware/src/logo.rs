// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot logo: drawn at boot where the OS splash expects it, and handed to the OS through
//! the BGRT so the splash continues from the same picture.
//!
//! The VMM may choose the logo (`libkrun,boot-logo`, one per VM); it is copied out of the VMM's
//! window and parsed from the copy, and anything the BMP parser refuses gets the built-in logo
//! instead.

#![forbid(unsafe_code)]

use cardea_gfx::{Bmp, LinearFramebuffer, Rect, draw_logo};
use r_efi::efi;

use crate::machine::Machine;
use crate::sync::Global;
use crate::virtio::gpu;
use crate::{mem, println};

static LOGO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logo.bmp"));

/// The largest logo a VMM may hand over: libkrun's window.
const MAX_VMM_LOGO: u64 = 4 << 20;

/// The logo this boot shows, once `show` chose it; a mode change redraws it.
static SHOWN: Global<Option<&'static [u8]>> = Global::new(None);

/// The VMM's logo, copied into the lowest free memory as boot-services data (where the BGRT's
/// image must be), if it is a BMP this firmware draws.
fn vmm_logo(m: &Machine) -> Option<&'static [u8]> {
    let w = m.boot_logo?;
    let len = usize::try_from(w.size)
        .ok()
        .filter(|_| (1..=MAX_VMM_LOGO).contains(&w.size))?;
    let mut copy = mem::Pages::lowest(efi::BOOT_SERVICES_DATA, mem::pages_for(w.size)).ok()?;
    if mem::copy_low_window(w.base, &mut copy.as_mut_slice::<u8>()[..len]).is_err() {
        println!(
            "cardea: the VMM's boot logo at {:#x}+{:#x} is outside its memory",
            w.base, w.size
        );
        return None;
    }
    // Parsed from the copy, which the VMM cannot change under the parse.
    if let Err(e) = Bmp::parse(&copy.as_mut_slice::<u8>()[..len]) {
        println!("cardea: the VMM's boot logo is unusable ({e:?}); showing the firmware's");
        return None;
    }
    Some(&copy.into_static()[..len])
}

/// Draw `logo` on the display, if there is one.
fn draw(logo: &[u8]) -> Option<Rect> {
    let bmp = Bmp::parse(logo).ok()?;
    let rect = gpu::with_display(|g| {
        let (w, h) = (g.width, g.height);
        let mut fb = LinearFramebuffer::with_flush(g.pixels(), w, h, w as usize, |_| {}).ok()?;
        draw_logo(&mut fb, &bmp).ok()
    })
    .flatten()?;
    gpu::with_display(|g| g.damage(rect.x, rect.y, rect.width, rect.height));
    Some(rect)
}

/// Draw the logo, the VMM's or the built-in one, if there is one and a display. Returns where
/// the BGRT should say it is: the address of a copy of the BMP and the offset it was drawn at.
///
/// The copy goes in the lowest free memory, as boot-services data: arm64 Linux reuses memory
/// from the top before it reads the BGRT, and kernels before 7.1 accept no other memory type
/// for the image.
pub fn show(m: &Machine) -> Option<(u64, u32, u32)> {
    let vmm = vmm_logo(m);
    let logo = vmm.unwrap_or(LOGO);
    if logo.is_empty() {
        return None;
    }
    SHOWN.set(Some(logo));
    let rect = draw(logo)?;
    let at = match vmm {
        Some(copy) => copy.as_ptr() as u64,
        None => {
            let mut copy =
                mem::Pages::lowest(efi::BOOT_SERVICES_DATA, mem::pages_for(LOGO.len() as u64))
                    .ok()?;
            copy.as_mut_slice::<u8>()[..LOGO.len()].copy_from_slice(LOGO);
            copy.leak()
        }
    };
    // The OS's, through the BGRT.
    Some((at, rect.x, rect.y))
}

/// Draw the logo again on a screen a mode change cleared.
pub fn redraw() {
    if let Some(logo) = SHOWN.with(|s| *s) {
        draw(logo);
    }
}
