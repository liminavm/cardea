// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Cardea's graphics: the framebuffer abstraction, the UEFI text console drawn on it, the
//! console font, and BMP decoding for the boot logo.
//!
//! - [`framebuffer`]: [`Framebuffer`], the trait the firmware implements over GOP /
//!   virtio-gpu (BGRX pixels, fill / blit / copy, and an explicit [`Framebuffer::flush`] so
//!   changes reach the host in one batch per operation), plus [`LinearFramebuffer`] for plain
//!   memory.
//! - [`console`]: [`TextConsole`], `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` semantics modelled on
//!   edk2's GraphicsConsoleDxe.
//! - [`font`]: 8x16 glyphs from Spleen 8x16 by Frederic Cambus
//!   (<https://github.com/fcambus/spleen>, BSD-2-Clause; the licence is in
//!   `fonts/LICENSE-spleen`, the BDF source in `fonts/`, the converter in `tools/bdf2rs.py`).
//! - [`bmp`]: BMP parsing/decoding and the boot logo's placement; the raw file stays
//!   available for the ACPI BGRT table.
//! - [`notice`]: the message a boot that crashed leaves on the display.
//! - [`quiet`]: quiet boot, the logo kept on the display while loaders print.

#![no_std]

extern crate alloc;

pub mod bmp;
pub mod console;
pub mod font;
pub mod framebuffer;
pub mod notice;
pub mod quiet;

pub use bmp::{Bmp, BmpError, draw_bmp, draw_logo, logo_position};
pub use console::{ConsoleError, ModeState, Output, TextConsole, TextMode};
pub use framebuffer::{Coalescer, Damage, Framebuffer, LinearFramebuffer, Pixel, Rect};
pub use notice::Notice;
pub use quiet::{QuietBoot, TextGrid};
