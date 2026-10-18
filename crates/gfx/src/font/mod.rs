// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The 8x16 console font.
//!
//! Glyphs come from Spleen 8x16 (<https://github.com/fcambus/spleen>, BSD-2-Clause, licence in
//! `fonts/LICENSE-spleen`), converted from `fonts/spleen-8x16.bdf` by `tools/bdf2rs.py` into
//! `spleen.rs`. It covers ASCII, Latin-1 Supplement and more, and every drawing character of
//! UEFI's `SimpleTextOut.h` (`BOXDRAW_*`, `BLOCKELEMENT_*`, `GEOMETRICSHAPE_*`, `ARROW_*`);
//! Spleen lacks the two horizontal pointers U+25BA/U+25C4, which the converter supplies.

mod spleen;

pub const GLYPH_WIDTH: u32 = 8;
pub const GLYPH_HEIGHT: u32 = 16;

/// One glyph: 16 rows top to bottom, bit 7 is the leftmost pixel.
pub type Glyph = [u8; 16];

/// Drawn for characters the font lacks: a hollow box with a question mark, so a missing glyph
/// is visibly distinct from any real character.
pub const REPLACEMENT: Glyph = [
    0x00, 0x00, 0xFE, 0x82, 0xBA, 0xAA, 0x8A, 0x92, 0x92, 0x82, 0x92, 0x82, 0xFE, 0x00, 0x00, 0x00,
];

/// The glyph for UTF-16 code unit `c`, if the font has one. Surrogates and control characters
/// have none.
pub fn glyph(c: u16) -> Option<&'static Glyph> {
    spleen::CODEPOINTS
        .binary_search(&c)
        .ok()
        .map(|i| &spleen::GLYPHS[i])
}

/// The glyph for `c`, or [`REPLACEMENT`].
pub fn glyph_or_replacement(c: u16) -> &'static Glyph {
    glyph(c).unwrap_or(&REPLACEMENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        assert!(spleen::CODEPOINTS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn coverage() {
        for c in (0x20..0x7F).chain(0xA0..0x100) {
            assert!(glyph(c).is_some(), "U+{c:04X}");
        }
        // SimpleTextOut.h drawing characters.
        let efi: &[u16] = &[
            0x2190, 0x2191, 0x2192, 0x2193, 0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C,
            0x2524, 0x252C, 0x2534, 0x253C, 0x2588, 0x2591, 0x25B2, 0x25BA, 0x25BC, 0x25C4,
        ];
        for &c in efi
            .iter()
            .chain((0x2550..=0x256C).collect::<alloc::vec::Vec<_>>().iter())
        {
            assert!(glyph(c).is_some(), "U+{c:04X}");
        }
        assert!(glyph(0x00).is_none());
        assert!(glyph(0x0A).is_none());
        assert!(glyph(0xD800).is_none());
    }

    #[test]
    fn known_shapes() {
        assert_eq!(glyph(b' ' as u16), Some(&[0u8; 16]));
        // FULL BLOCK is solid over the whole cell.
        assert_eq!(glyph(0x2588), Some(&[0xFFu8; 16]));
        // BOXDRAW_VERTICAL runs top to bottom.
        assert!(glyph(0x2502).unwrap().iter().all(|&r| r != 0));
        assert_eq!(glyph_or_replacement(0xE000), &REPLACEMENT);
    }
}
