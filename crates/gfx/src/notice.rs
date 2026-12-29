// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A last message on the display: a few lines, centred on a cleared screen, for a boot that
//! stopped and has nothing else to show.
//!
//! It is drawn from the exception handler, so it allocates nothing and depends on no console
//! state: the text lives in the [`Notice`] itself.

use core::fmt::{self, Write};

use crate::console::PALETTE;
use crate::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::{Framebuffer, Rect};

/// The most lines a notice holds; further ones are dropped.
pub const LINES: usize = 8;
/// The longest line, in characters: what the narrowest display (640 pixels) shows. A longer one
/// is cut.
pub const COLUMNS: usize = 80;

#[derive(Clone, Copy)]
struct Line {
    text: [u16; COLUMNS],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            let Some(cell) = self.text.get_mut(self.len) else {
                break;
            };
            // The font has no glyph past the BMP: such a character shows as the replacement.
            *cell = u16::try_from(u32::from(c)).unwrap_or(0xFFFD);
            self.len += 1;
        }
        Ok(())
    }
}

/// The message.
pub struct Notice {
    lines: [Line; LINES],
    count: usize,
}

impl Default for Notice {
    fn default() -> Self {
        Notice::new()
    }
}

impl Notice {
    pub const fn new() -> Notice {
        Notice {
            lines: [Line {
                text: [0; COLUMNS],
                len: 0,
            }; LINES],
            count: 0,
        }
    }

    /// Add a line; an empty one is a gap.
    pub fn line(&mut self, text: fmt::Arguments<'_>) {
        if let Some(l) = self.lines.get_mut(self.count) {
            // `Line` cuts what does not fit and never fails.
            let _ = l.write_fmt(text);
            self.count += 1;
        }
    }

    /// Clear the display and draw the lines, each centred, the block centred top to bottom. What
    /// a small display has no room for is left out.
    pub fn draw<F: Framebuffer + ?Sized>(&self, fb: &mut F) {
        let (fg, bg) = (PALETTE[0x0f], PALETTE[0]);
        let all = fb.bounds();
        fb.fill_rect(all, bg);
        let columns = (all.width / GLYPH_WIDTH) as usize;
        let rows = (all.height / GLYPH_HEIGHT) as usize;
        let lines = &self.lines[..self.count.min(rows)];
        let top = (all.height - lines.len() as u32 * GLYPH_HEIGHT) / 2;
        for (row, line) in lines.iter().enumerate() {
            let text = &line.text[..line.len.min(columns)];
            let left = (all.width - text.len() as u32 * GLYPH_WIDTH) / 2;
            for (col, &c) in text.iter().enumerate() {
                let mut px = [bg; (GLYPH_WIDTH * GLYPH_HEIGHT) as usize];
                for (y, bits) in font::glyph_or_replacement(c).iter().enumerate() {
                    for x in 0..GLYPH_WIDTH as usize {
                        if bits & (0x80 >> x) != 0 {
                            px[y * GLYPH_WIDTH as usize + x] = fg;
                        }
                    }
                }
                let cell = Rect::new(
                    left + col as u32 * GLYPH_WIDTH,
                    top + row as u32 * GLYPH_HEIGHT,
                    GLYPH_WIDTH,
                    GLYPH_HEIGHT,
                );
                fb.blit(cell, &px, GLYPH_WIDTH as usize);
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use crate::{LinearFramebuffer, Pixel};
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Draw on a `w`×`h` display full of a loader's picture, and return its pixels.
    fn drawn(n: &Notice, w: u32, h: u32) -> Vec<Pixel> {
        let mut px = vec![Pixel(0x0012_3456); (w * h) as usize];
        n.draw(&mut LinearFramebuffer::new(&mut px, w, h, w as usize).unwrap());
        px
    }

    /// The bounds of what is drawn: left, top, right, bottom, inclusive.
    fn ink(px: &[Pixel], w: u32) -> Option<(u32, u32, u32, u32)> {
        px.iter()
            .enumerate()
            .filter(|(_, p)| **p != PALETTE[0])
            .map(|(i, _)| (i as u32 % w, i as u32 / w))
            .fold(None, |b, (x, y)| {
                let (l, t, r, d) = b.unwrap_or((x, y, x, y));
                Some((l.min(x), t.min(y), r.max(x), d.max(y)))
            })
    }

    #[test]
    fn the_lines_are_centred_and_the_old_picture_is_gone() {
        let mut n = Notice::new();
        n.line(format_args!("{}", "HHHHHHHHHH"));
        let px = drawn(&n, 640, 480);
        assert!(px.iter().all(|p| *p == PALETTE[0] || *p == PALETTE[0x0f]));
        let (l, t, r, b) = ink(&px, 640).unwrap();
        // Ten 8x16 cells in the middle: x 280..360, y 232..248.
        assert!(
            l >= 280 && r < 360 && t >= 232 && b < 248,
            "{l} {t} {r} {b}"
        );
        assert!(l < 288 && r >= 352, "{l} {r}");
    }

    #[test]
    fn a_line_too_long_is_cut_and_a_line_too_many_dropped() {
        let long: String = "H".repeat(COLUMNS * 3);
        let mut n = Notice::new();
        for _ in 0..LINES + 3 {
            n.line(format_args!("{long}"));
        }
        assert_eq!(n.count, LINES);
        assert_eq!(n.lines[0].len, COLUMNS);
        assert!(ink(&drawn(&n, 640, 480), 640).is_some());
    }

    #[test]
    fn a_display_too_small_for_the_text_shows_what_fits() {
        let mut n = Notice::new();
        for _ in 0..LINES {
            n.line(format_args!("{}", "HHHHHHHHHH"));
        }
        for (w, h) in [(1, 1), (7, 15), (8, 16), (33, 40), (79, 127)] {
            drawn(&n, w, h);
        }
        assert!(ink(&drawn(&n, 8, 16), 8).is_some());
    }

    #[test]
    fn a_character_the_font_lacks_is_replaced() {
        let mut n = Notice::new();
        n.line(format_args!("{}", '\u{1F600}'));
        assert!(ink(&drawn(&n, 640, 480), 640).is_some());
    }
}
