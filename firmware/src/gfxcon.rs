// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The graphical text console on the GOP display: a [`TextSink`] that draws cells with
//! cardea-gfx's font and palette, in the text modes cardea-gfx lays out for the screen size.
//!
//! While the boot is quiet (`cardea_gfx::quiet`) the sink draws nothing: the text goes into a
//! [`TextGrid`] and the display keeps the logo, until [`TextSink::reveal`] paints the grid.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use cardea_gfx::console::{DEFAULT_ATTRIBUTE, PALETTE};
use cardea_gfx::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use cardea_gfx::{
    Damage, Framebuffer, LinearFramebuffer, Pixel, Rect, TextConsole, TextGrid, TextMode,
};

use cardea_fallible::{OutOfMemory, try_collect};

use crate::console::{self, TextSink};
use crate::mem;
use crate::virtio::gpu::{self, Gpu};

struct GfxSink {
    modes: Vec<TextMode>,
    mode: usize,
    cursor: Option<(usize, usize)>,
    damage: Damage,
    /// The text while the boot is quiet; `None` once it is shown.
    hidden: Option<TextGrid>,
}

/// Draw on the display's framebuffer.
fn with_fb<R>(f: impl FnOnce(&mut LinearFramebuffer<'_>) -> R) -> Option<R> {
    gpu::with_display(|g: &mut Gpu| {
        let (w, h) = (g.width, g.height);
        let mut fb = LinearFramebuffer::new(g.pixels(), w, h, w as usize).ok()?;
        Some(f(&mut fb))
    })
    .flatten()
}

impl GfxSink {
    fn current(&self) -> &TextMode {
        &self.modes[self.mode]
    }

    /// A grid for the current mode's text, or an empty one without the memory for it: the text
    /// is then on the serial line only, and a reveal shows a cleared screen.
    fn grid(&self, attr: u8) -> TextGrid {
        let m = self.current();
        TextGrid::new(m.columns as usize, m.rows as usize, attr)
            .or_else(|_| TextGrid::new(0, 0, attr))
            .expect("an empty grid needs no memory")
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

    fn draw_cell(&mut self, c: u16, attr: u8, col: usize, row: usize) {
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

    fn draw_clear(&mut self, attr: u8) {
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
}

impl TextSink for GfxSink {
    fn modes(&self) -> Result<Vec<(usize, usize)>, OutOfMemory> {
        try_collect(
            self.modes
                .iter()
                .map(|m| (m.columns as usize, m.rows as usize)),
        )
    }

    fn set_mode(&mut self, mode: usize) {
        if self.modes.get(mode).is_some_and(|m| m.columns != 0) {
            self.mode = mode;
        }
        self.cursor = None;
        if let Some(g) = &self.hidden {
            self.hidden = Some(self.grid(g.background()));
        }
    }

    fn put(&mut self, c: u16, attr: u8, col: usize, row: usize) {
        match &mut self.hidden {
            Some(g) => g.put(c, attr, col, row),
            None => self.draw_cell(c, attr, col, row),
        }
    }

    fn scroll_up(&mut self, attr: u8) {
        if let Some(g) = &mut self.hidden {
            g.scroll_up(attr);
            return;
        }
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
        match &mut self.hidden {
            Some(g) => g.clear(attr),
            None => self.draw_clear(attr),
        }
    }

    fn cursor(&mut self, col: usize, row: usize, visible: bool) {
        // No cursor over the logo; the reveal places it.
        if self.hidden.is_some() {
            return;
        }
        let want = visible.then_some((col, row));
        if want == self.cursor {
            return;
        }
        self.toggle_cursor();
        self.cursor = want;
        self.toggle_cursor();
    }

    fn reveal(&mut self) {
        let Some(g) = self.hidden.take() else {
            return;
        };
        // A loader drawing its own screen (GRUB's graphical menu) prints nothing worth painting
        // over it: the text console only picks up from here.
        if gpu::loader_drew() {
            return;
        }
        self.draw_clear(g.background());
        for (col, row, cell) in g.cells() {
            if cell.c != b' ' as u16 || cell.attr != g.background() {
                self.draw_cell(cell.c, cell.attr, col, row);
            }
        }
    }

    fn flush(&mut self) {
        if let Some(r) = self.damage.take() {
            gpu::with_display(|g| g.damage(r.x, r.y, r.width, r.height));
        }
    }
}

/// Join the console once the display is up. Without the memory for it the console stays on
/// the serial terminal alone.
pub fn attach() {
    let Some((w, h)) = gpu::with_display(|g| (g.width, g.height)) else {
        return;
    };
    let Ok(tc) = TextConsole::new(w, h) else {
        return;
    };
    let Ok(modes) = try_collect((0..tc.max_mode()).filter_map(|i| tc.mode_info(i).copied())) else {
        return;
    };
    let mut sink = GfxSink {
        modes,
        mode: 0,
        cursor: None,
        damage: Damage::new(),
        hidden: None,
    };
    if console::is_quiet() {
        sink.hidden = Some(sink.grid(DEFAULT_ATTRIBUTE));
    }
    let Ok(sink) = mem::try_box(sink) else {
        return;
    };
    let _ = console::add_sink(sink);
}

/// The display changed mode: the console's geometry follows the new size, and a quiet boot
/// keeps its logo on the cleared screen.
pub fn resized() {
    console::remove_sinks();
    attach();
    if console::is_quiet() {
        crate::logo::redraw();
    }
}
