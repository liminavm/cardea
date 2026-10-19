// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The graphical text console on the GOP display: a [`TextSink`] that draws cells with
//! cardea-gfx's font and palette, in the text modes cardea-gfx lays out for the screen size.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the framebuffer is a raw pointer until the Gpu owns it as a slice"
)]

use alloc::boxed::Box;
use alloc::vec::Vec;

use cardea_gfx::console::PALETTE;
use cardea_gfx::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use cardea_gfx::{Damage, Framebuffer, LinearFramebuffer, Pixel, Rect, TextConsole, TextMode};

use crate::console::{self, TextSink};
use crate::virtio::gpu::{self, Gpu};

struct GfxSink {
    modes: Vec<TextMode>,
    mode: usize,
    cursor: Option<(usize, usize)>,
    damage: Damage,
}

/// Draw on the display's framebuffer.
fn with_fb<R>(f: impl FnOnce(&mut LinearFramebuffer<'_>) -> R) -> Option<R> {
    gpu::with_display(|g: &mut Gpu| {
        let len = g.width as usize * g.height as usize;
        let buf = unsafe { core::slice::from_raw_parts_mut(g.fb as *mut Pixel, len) };
        let mut fb = LinearFramebuffer::new(buf, g.width, g.height, g.width as usize).ok()?;
        Some(f(&mut fb))
    })
    .flatten()
}

impl GfxSink {
    fn current(&self) -> &TextMode {
        &self.modes[self.mode]
    }

    fn cell(&self, col: usize, row: usize) -> Rect {
        let m = self.current();
        Rect::new(
            m.delta_x + col as u32 * GLYPH_WIDTH,
            m.delta_y + row as u32 * GLYPH_HEIGHT,
            GLYPH_WIDTH,
            GLYPH_HEIGHT,
        )
    }

    /// Invert the cursor cell's bottom two rows: an underline that shows on any colours.
    fn toggle_cursor(&mut self) {
        let Some((col, row)) = self.cursor else {
            return;
        };
        let m = self.current();
        if col >= m.columns as usize || row >= m.rows as usize {
            return;
        }
        let r = self.cell(col, row);
        let line = Rect::new(r.x, r.y + GLYPH_HEIGHT - 2, GLYPH_WIDTH, 2);
        with_fb(|fb| {
            let mut px = [Pixel(0); (GLYPH_WIDTH * 2) as usize];
            fb.read_rect(line, &mut px, GLYPH_WIDTH as usize);
            for p in px.iter_mut() {
                p.0 ^= 0x00ff_ffff;
            }
            fb.blit(line, &px, GLYPH_WIDTH as usize);
        });
        self.damage.add(line);
    }
}

impl TextSink for GfxSink {
    fn modes(&self) -> Vec<(usize, usize)> {
        self.modes
            .iter()
            .map(|m| (m.columns as usize, m.rows as usize))
            .collect()
    }

    fn set_mode(&mut self, mode: usize) {
        if self.modes.get(mode).is_some_and(|m| m.columns != 0) {
            self.mode = mode;
        }
        self.cursor = None;
    }

    fn put(&mut self, c: u16, attr: u8, col: usize, row: usize) {
        let m = self.current();
        if col >= m.columns as usize || row >= m.rows as usize {
            return;
        }
        if self.cursor == Some((col, row)) {
            self.cursor = None;
        }
        let glyph = font::glyph_or_replacement(c);
        let fg = PALETTE[(attr & 0x0f) as usize];
        let bg = PALETTE[((attr >> 4) & 0x07) as usize];
        let mut px = [bg; (GLYPH_WIDTH * GLYPH_HEIGHT) as usize];
        for (y, bits) in glyph.iter().enumerate() {
            for x in 0..GLYPH_WIDTH as usize {
                if bits & (0x80 >> x) != 0 {
                    px[y * GLYPH_WIDTH as usize + x] = fg;
                }
            }
        }
        let r = self.cell(col, row);
        with_fb(|fb| fb.blit(r, &px, GLYPH_WIDTH as usize));
        self.damage.add(r);
    }

    fn scroll_up(&mut self, attr: u8) {
        self.toggle_cursor();
        self.cursor = None;
        let area = self.current().area();
        let bg = PALETTE[((attr >> 4) & 0x07) as usize];
        with_fb(|fb| {
            fb.copy_rect(
                Rect::new(
                    area.x,
                    area.y + GLYPH_HEIGHT,
                    area.width,
                    area.height - GLYPH_HEIGHT,
                ),
                area.x,
                area.y,
            );
            fb.fill_rect(
                Rect::new(
                    area.x,
                    area.bottom() - GLYPH_HEIGHT,
                    area.width,
                    GLYPH_HEIGHT,
                ),
                bg,
            );
        });
        self.damage.add(area);
    }

    fn clear(&mut self, attr: u8) {
        let bg = PALETTE[((attr >> 4) & 0x07) as usize];
        self.cursor = None;
        if let Some(r) = with_fb(|fb| {
            let all = fb.bounds();
            fb.fill_rect(all, bg);
            all
        }) {
            self.damage.add(r);
        }
    }

    fn cursor(&mut self, col: usize, row: usize, visible: bool) {
        let want = visible.then_some((col, row));
        if want == self.cursor {
            return;
        }
        self.toggle_cursor();
        self.cursor = want;
        self.toggle_cursor();
    }

    fn flush(&mut self) {
        if let Some(r) = self.damage.take() {
            gpu::with_display(|g| g.flush(r.x, r.y, r.width, r.height));
        }
    }
}

/// Join the console once the display is up.
pub fn attach() {
    let Some((w, h)) = gpu::with_display(|g| (g.width, g.height)) else {
        return;
    };
    let Ok(tc) = TextConsole::new(w, h) else {
        return;
    };
    let modes = (0..tc.max_mode())
        .filter_map(|i| tc.mode_info(i).copied())
        .collect();
    console::add_sink(Box::new(GfxSink {
        modes,
        mode: 0,
        cursor: None,
        damage: Damage::new(),
    }));
}

/// The display changed mode: the console's geometry follows the new size.
pub fn resized() {
    console::remove_sinks();
    attach();
}
