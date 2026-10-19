// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A text console with `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` semantics (UEFI 2.10 §12.4), drawn on
//! a [`Framebuffer`].
//!
//! Behaviour follows edk2's `MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsole.c`:
//!
//! - Modes (`InitializeGraphicsConsoleTextMode`): mode 0 is 80x25; mode 1 is 80x50 when it fits
//!   and otherwise an *invalid* entry (QueryMode/SetMode return Unsupported, as the spec
//!   requires mode 1 to be reported even when unavailable); then edk2's fixed list 100x31,
//!   128x40, 160x42, 240x56 where they fit; last, the mode filling the whole screen.
//!   Duplicates are dropped. Each mode's text area is centred on the screen.
//! - Colours: `mGraphicsEfiColors` (0x98 for the dim colours, 0x30 for dark grey).
//! - OutputString: CR, LF (scrolling the text area at the bottom row), BS (erasing, and moving
//!   to the end of the previous row from column 0), wrapping after the last column, and the
//!   `WIDE_CHAR`/`NARROW_CHAR` markers consumed without output (only narrow glyphs exist).
//! - ClearScreen and SetMode fill the whole framebuffer, not just the text area.
//! - The cursor is an underline in the foreground colour, shown only while enabled.
//!
//! The cell geometry is 8x16 (edk2's HII font is 8x19), so mode sizes in pixels differ from
//! edk2's: 80x25 needs 640x400.
//!
//! Unlike edk2, characters the font lacks are drawn as a replacement glyph rather than
//! skipped; OutputString still reports them through [`Output::UnknownGlyph`]
//! (`EFI_WARN_UNKNOWN_GLYPH`).

use alloc::vec::Vec;

use cardea_fallible::{TryVec, try_vec};

use crate::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::framebuffer::{Damage, Framebuffer, Pixel, Rect};

/// `mGraphicsEfiColors`, indexed by the EFI colour number (`EFI_BLACK` .. `EFI_WHITE`).
pub const PALETTE: [Pixel; 16] = [
    Pixel::rgb(0x00, 0x00, 0x00), // EFI_BLACK
    Pixel::rgb(0x00, 0x00, 0x98), // EFI_BLUE
    Pixel::rgb(0x00, 0x98, 0x00), // EFI_GREEN
    Pixel::rgb(0x00, 0x98, 0x98), // EFI_CYAN
    Pixel::rgb(0x98, 0x00, 0x00), // EFI_RED
    Pixel::rgb(0x98, 0x00, 0x98), // EFI_MAGENTA
    Pixel::rgb(0x98, 0x98, 0x00), // EFI_BROWN
    Pixel::rgb(0x98, 0x98, 0x98), // EFI_LIGHTGRAY
    Pixel::rgb(0x30, 0x30, 0x30), // EFI_DARKGRAY
    Pixel::rgb(0x00, 0x00, 0xFF), // EFI_LIGHTBLUE
    Pixel::rgb(0x00, 0xFF, 0x00), // EFI_LIGHTGREEN
    Pixel::rgb(0x00, 0xFF, 0xFF), // EFI_LIGHTCYAN
    Pixel::rgb(0xFF, 0x00, 0x00), // EFI_LIGHTRED
    Pixel::rgb(0xFF, 0x00, 0xFF), // EFI_LIGHTMAGENTA
    Pixel::rgb(0xFF, 0xFF, 0x00), // EFI_YELLOW
    Pixel::rgb(0xFF, 0xFF, 0xFF), // EFI_WHITE
];

/// `EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK)`, the attribute after construction and Reset.
pub const DEFAULT_ATTRIBUTE: u8 = 0x07;

const CHAR_BACKSPACE: u16 = 0x0008;
const CHAR_LINEFEED: u16 = 0x000A;
const CHAR_CARRIAGE_RETURN: u16 = 0x000D;
const WIDE_CHAR: u16 = 0xFFF1;
const NARROW_CHAR: u16 = 0xFFF2;

/// edk2's `mGraphicsConsoleModeData` (the full-screen entry is added separately).
const EXTRA_MODES: [(u32, u32); 4] = [(100, 31), (128, 40), (160, 42), (240, 56)];

/// The rows of a cell the cursor underline covers.
const CURSOR_ROWS: core::ops::Range<u32> = 14..16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConsoleError {
    /// The framebuffer cannot hold 80x25 cells.
    ScreenTooSmall,
    /// `EFI_OUT_OF_RESOURCES`: no memory for the modes or the cells.
    OutOfMemory,
    /// `EFI_UNSUPPORTED`: no valid mode is set, the mode number is invalid, the cursor
    /// position is outside the mode, or the attribute has bits above 0x7F.
    Unsupported,
}

/// The success values of OutputString.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Output {
    /// `EFI_SUCCESS`.
    Rendered,
    /// `EFI_WARN_UNKNOWN_GLYPH`: everything was output, but some characters had no glyph and
    /// were drawn as the replacement glyph.
    UnknownGlyph,
}

/// One text mode. `columns == 0` marks an invalid slot (mode 1 when 80x50 does not fit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TextMode {
    pub columns: u32,
    pub rows: u32,
    /// Pixel offset of the text area, centring it on the screen.
    pub delta_x: u32,
    pub delta_y: u32,
}

impl TextMode {
    fn valid(&self) -> bool {
        self.columns != 0 && self.rows != 0
    }

    /// The text area in framebuffer pixels.
    pub fn area(&self) -> Rect {
        Rect::new(
            self.delta_x,
            self.delta_y,
            self.columns * GLYPH_WIDTH,
            self.rows * GLYPH_HEIGHT,
        )
    }
}

/// The fields of `EFI_SIMPLE_TEXT_OUTPUT_MODE`, for the firmware to mirror into the protocol's
/// `Mode` structure after each call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ModeState {
    pub max_mode: i32,
    /// -1 until a mode has been set.
    pub mode: i32,
    pub attribute: i32,
    pub cursor_column: i32,
    pub cursor_row: i32,
    pub cursor_visible: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Cell {
    ch: u16,
    attr: u8,
}

const BLANK: Cell = Cell {
    ch: b' ' as u16,
    attr: 0,
};

/// The console state. It holds no reference to the framebuffer; every drawing call takes it,
/// so the firmware keeps ownership of the display (GOP `Blt()` draws on it too).
pub struct TextConsole {
    width: u32,
    height: u32,
    modes: Vec<TextMode>,
    mode: Option<usize>,
    attribute: u8,
    column: u32,
    row: u32,
    cursor_visible: bool,
    /// The characters on screen, so the cell under the cursor can be redrawn when the cursor
    /// moves. Indexed `row * columns + column` for the current mode.
    cells: Vec<Cell>,
    damage: Damage,
}

impl TextConsole {
    /// A console for a `width` x `height` pixel screen. No mode is set yet (`Mode == -1`);
    /// call [`reset`](Self::reset) or [`set_mode`](Self::set_mode) before output.
    pub fn new(width: u32, height: u32) -> Result<Self, ConsoleError> {
        let max_cols = width / GLYPH_WIDTH;
        let max_rows = height / GLYPH_HEIGHT;
        if max_cols < 80 || max_rows < 25 {
            return Err(ConsoleError::ScreenTooSmall);
        }
        let make = |columns: u32, rows: u32| TextMode {
            columns,
            rows,
            delta_x: (width - columns * GLYPH_WIDTH) / 2,
            delta_y: (height - rows * GLYPH_HEIGHT) / 2,
        };
        let oom = |_| ConsoleError::OutOfMemory;
        let mut modes = Vec::new();
        modes.try_push(make(80, 25)).map_err(oom)?;
        modes
            .try_push(if max_rows >= 50 {
                make(80, 50)
            } else {
                TextMode {
                    columns: 0,
                    rows: 0,
                    delta_x: 0,
                    delta_y: 0,
                }
            })
            .map_err(oom)?;
        for (c, r) in EXTRA_MODES.into_iter().chain([(max_cols, max_rows)]) {
            if c <= max_cols
                && r <= max_rows
                && !modes.iter().any(|m| m.columns == c && m.rows == r)
            {
                modes.try_push(make(c, r)).map_err(oom)?;
            }
        }
        Ok(TextConsole {
            width,
            height,
            modes,
            mode: None,
            attribute: DEFAULT_ATTRIBUTE,
            column: 0,
            row: 0,
            cursor_visible: false,
            cells: Vec::new(),
            damage: Damage::new(),
        })
    }

    pub fn max_mode(&self) -> usize {
        self.modes.len()
    }

    /// The current mode number, if one is set.
    pub fn mode(&self) -> Option<usize> {
        self.mode
    }

    /// The geometry of mode `mode` (including invalid slots).
    pub fn mode_info(&self, mode: usize) -> Option<&TextMode> {
        self.modes.get(mode)
    }

    pub fn state(&self) -> ModeState {
        ModeState {
            max_mode: self.modes.len() as i32,
            mode: self.mode.map_or(-1, |m| m as i32),
            attribute: self.attribute as i32,
            cursor_column: self.column as i32,
            cursor_row: self.row as i32,
            cursor_visible: self.cursor_visible,
        }
    }

    /// QueryMode: `(columns, rows)`.
    pub fn query_mode(&self, mode: usize) -> Result<(usize, usize), ConsoleError> {
        match self.modes.get(mode) {
            Some(m) if m.valid() => Ok((m.columns as usize, m.rows as usize)),
            _ => Err(ConsoleError::Unsupported),
        }
    }

    /// Reset: mode 0, the attribute's background set to black.
    pub fn reset<F: Framebuffer + ?Sized>(&mut self, fb: &mut F) -> Result<(), ConsoleError> {
        self.set_mode(fb, 0)?;
        self.set_attribute(fb, (self.attribute & 0x0F) as usize)
    }

    /// SetMode: clears the screen (to black, as edk2 does) and homes the cursor. Setting the
    /// current mode again only clears the screen with the current background.
    pub fn set_mode<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
        mode: usize,
    ) -> Result<(), ConsoleError> {
        let m = *self.modes.get(mode).ok_or(ConsoleError::Unsupported)?;
        if !m.valid() {
            return Err(ConsoleError::Unsupported);
        }
        if self.mode == Some(mode) {
            return self.clear_screen(fb);
        }
        self.cells =
            try_vec(BLANK, (m.columns * m.rows) as usize).map_err(|_| ConsoleError::OutOfMemory)?;
        self.mode = Some(mode);
        self.column = 0;
        self.row = 0;
        self.fill(fb, Rect::new(0, 0, self.width, self.height), PALETTE[0]);
        self.draw_cursor(fb);
        self.damage.flush_to(fb);
        Ok(())
    }

    /// ClearScreen: the whole screen in the current background colour, cursor at (0, 0).
    pub fn clear_screen<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
    ) -> Result<(), ConsoleError> {
        self.current()?;
        let bg = PALETTE[(self.attribute >> 4) as usize];
        self.fill(fb, Rect::new(0, 0, self.width, self.height), bg);
        self.cells.fill(Cell {
            ch: b' ' as u16,
            attr: self.attribute,
        });
        self.column = 0;
        self.row = 0;
        self.draw_cursor(fb);
        self.damage.flush_to(fb);
        Ok(())
    }

    /// SetAttribute: bits 0..3 foreground, 4..6 background; anything above 0x7F is rejected.
    /// Allowed without a mode, as in edk2.
    pub fn set_attribute<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
        attribute: usize,
    ) -> Result<(), ConsoleError> {
        if attribute > 0x7F {
            return Err(ConsoleError::Unsupported);
        }
        if attribute as u8 == self.attribute {
            return Ok(());
        }
        self.attribute = attribute as u8;
        // The cursor takes the new foreground colour.
        if self.mode.is_some() {
            self.draw_cursor(fb);
            self.damage.flush_to(fb);
        }
        Ok(())
    }

    pub fn set_cursor_position<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
        column: usize,
        row: usize,
    ) -> Result<(), ConsoleError> {
        let m = self.current()?;
        if column >= m.columns as usize || row >= m.rows as usize {
            return Err(ConsoleError::Unsupported);
        }
        if (column as u32, row as u32) != (self.column, self.row) {
            self.erase_cursor(fb);
            self.column = column as u32;
            self.row = row as u32;
            self.draw_cursor(fb);
            self.damage.flush_to(fb);
        }
        Ok(())
    }

    pub fn enable_cursor<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
        visible: bool,
    ) -> Result<(), ConsoleError> {
        self.current()?;
        if visible != self.cursor_visible {
            self.cursor_visible = visible;
            if visible {
                self.draw_cursor(fb);
            } else {
                self.redraw_cell(fb, self.column, self.row);
            }
            self.damage.flush_to(fb);
        }
        Ok(())
    }

    /// TestString: whether every character of `s` (up to a NUL) can be rendered. The control
    /// characters OutputString interprets count as renderable.
    pub fn test_string(&self, s: &[u16]) -> bool {
        s.iter().take_while(|&&c| c != 0).all(|&c| {
            matches!(
                c,
                CHAR_BACKSPACE | CHAR_LINEFEED | CHAR_CARRIAGE_RETURN | WIDE_CHAR | NARROW_CHAR
            ) || font::glyph(c).is_some()
        })
    }

    /// OutputString: draws `s` up to its first NUL (or its end) and flushes the changed area
    /// once.
    pub fn output_string<F: Framebuffer + ?Sized>(
        &mut self,
        fb: &mut F,
        s: &[u16],
    ) -> Result<Output, ConsoleError> {
        let m = self.current()?;
        let mut unknown = false;
        // The cursor is redrawn once at the end rather than chasing every character.
        self.erase_cursor(fb);
        for &c in s.iter().take_while(|&&c| c != 0) {
            match c {
                CHAR_BACKSPACE => {
                    if self.column > 0 {
                        self.column -= 1;
                        self.put(fb, b' ' as u16);
                    } else if self.row > 0 {
                        self.row -= 1;
                        self.column = m.columns - 1;
                        self.put(fb, b' ' as u16);
                    }
                }
                CHAR_LINEFEED => self.line_feed(fb, &m),
                CHAR_CARRIAGE_RETURN => self.column = 0,
                WIDE_CHAR | NARROW_CHAR => {}
                _ => {
                    unknown |= font::glyph(c).is_none();
                    self.put(fb, c);
                    self.column += 1;
                    if self.column >= m.columns {
                        self.column = 0;
                        self.line_feed(fb, &m);
                    }
                }
            }
        }
        self.draw_cursor(fb);
        self.damage.flush_to(fb);
        Ok(if unknown {
            Output::UnknownGlyph
        } else {
            Output::Rendered
        })
    }

    /// Redraws the whole text area from the console's cell memory (e.g. after something else
    /// drew over the screen).
    pub fn redraw<F: Framebuffer + ?Sized>(&mut self, fb: &mut F) -> Result<(), ConsoleError> {
        let m = self.current()?;
        for row in 0..m.rows {
            for col in 0..m.columns {
                self.redraw_cell(fb, col, row);
            }
        }
        self.draw_cursor(fb);
        self.damage.flush_to(fb);
        Ok(())
    }

    fn current(&self) -> Result<TextMode, ConsoleError> {
        self.mode
            .map(|m| self.modes[m])
            .ok_or(ConsoleError::Unsupported)
    }

    fn line_feed<F: Framebuffer + ?Sized>(&mut self, fb: &mut F, m: &TextMode) {
        if self.row + 1 < m.rows {
            self.row += 1;
            return;
        }
        let area = m.area();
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
        let last = Rect::new(
            area.x,
            area.bottom() - GLYPH_HEIGHT,
            area.width,
            GLYPH_HEIGHT,
        );
        fb.fill_rect(last, PALETTE[(self.attribute >> 4) as usize]);
        self.damage.add(area);
        let cols = m.columns as usize;
        self.cells.copy_within(cols.., 0);
        let n = self.cells.len();
        self.cells[n - cols..].fill(Cell {
            ch: b' ' as u16,
            attr: self.attribute,
        });
    }

    /// Writes `c` with the current attribute at the cursor, without moving it.
    fn put<F: Framebuffer + ?Sized>(&mut self, fb: &mut F, c: u16) {
        let Ok(m) = self.current() else { return };
        let idx = (self.row * m.columns + self.column) as usize;
        if let Some(cell) = self.cells.get_mut(idx) {
            *cell = Cell {
                ch: c,
                attr: self.attribute,
            };
        }
        self.redraw_cell(fb, self.column, self.row);
    }

    fn cell_rect(&self, m: &TextMode, col: u32, row: u32) -> Rect {
        Rect::new(
            m.delta_x + col * GLYPH_WIDTH,
            m.delta_y + row * GLYPH_HEIGHT,
            GLYPH_WIDTH,
            GLYPH_HEIGHT,
        )
    }

    fn redraw_cell<F: Framebuffer + ?Sized>(&mut self, fb: &mut F, col: u32, row: u32) {
        let Ok(m) = self.current() else { return };
        let Some(&cell) = self.cells.get((row * m.columns + col) as usize) else {
            return;
        };
        let glyph = font::glyph_or_replacement(cell.ch);
        let fg = PALETTE[(cell.attr & 0x0F) as usize];
        let bg = PALETTE[((cell.attr >> 4) & 0x07) as usize];
        let mut pixels = [bg; (GLYPH_WIDTH * GLYPH_HEIGHT) as usize];
        for (y, bits) in glyph.iter().enumerate() {
            for x in 0..GLYPH_WIDTH as usize {
                if bits & (0x80 >> x) != 0 {
                    pixels[y * GLYPH_WIDTH as usize + x] = fg;
                }
            }
        }
        let rect = self.cell_rect(&m, col, row);
        fb.blit(rect, &pixels, GLYPH_WIDTH as usize);
        self.damage.add(rect);
    }

    fn erase_cursor<F: Framebuffer + ?Sized>(&mut self, fb: &mut F) {
        if self.cursor_visible {
            self.redraw_cell(fb, self.column, self.row);
        }
    }

    fn draw_cursor<F: Framebuffer + ?Sized>(&mut self, fb: &mut F) {
        if !self.cursor_visible {
            return;
        }
        let Ok(m) = self.current() else { return };
        let cell = self.cell_rect(&m, self.column, self.row);
        let bar = Rect::new(
            cell.x,
            cell.y + CURSOR_ROWS.start,
            GLYPH_WIDTH,
            CURSOR_ROWS.end - CURSOR_ROWS.start,
        );
        fb.fill_rect(bar, PALETTE[(self.attribute & 0x0F) as usize]);
        self.damage.add(bar);
    }

    fn fill<F: Framebuffer + ?Sized>(&mut self, fb: &mut F, rect: Rect, color: Pixel) {
        fb.fill_rect(rect, color);
        self.damage.add(rect);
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
    use crate::framebuffer::LinearFramebuffer;
    use alloc::vec;
    use alloc::vec::Vec;

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    struct Screen {
        buf: Vec<Pixel>,
        w: u32,
        h: u32,
        flushes: Vec<Rect>,
    }

    impl Screen {
        fn new(w: u32, h: u32) -> Self {
            Screen {
                buf: vec![Pixel(0xDEAD); (w * h) as usize],
                w,
                h,
                flushes: Vec::new(),
            }
        }

        fn with<R>(&mut self, f: impl FnOnce(&mut dyn Framebuffer) -> R) -> R {
            let flushes = &mut self.flushes;
            let mut fb = LinearFramebuffer::with_flush(
                &mut self.buf,
                self.w,
                self.h,
                self.w as usize,
                |r| flushes.push(r),
            )
            .unwrap();
            f(&mut fb)
        }

        fn px(&self, x: u32, y: u32) -> Pixel {
            self.buf[(y * self.w + x) as usize]
        }

        /// The glyph bitmap found in cell (col, row) of `con`, reading `fg` pixels as set.
        fn cell_bits(&self, con: &TextConsole, col: u32, row: u32, fg: Pixel) -> [u8; 16] {
            let m = con.mode_info(con.mode().unwrap()).unwrap();
            let mut out = [0u8; 16];
            for (y, row_bits) in out.iter_mut().enumerate() {
                for x in 0..8 {
                    let p = self.px(m.delta_x + col * 8 + x, m.delta_y + row * 16 + y as u32);
                    if p == fg {
                        *row_bits |= 0x80 >> x;
                    }
                }
            }
            out
        }
    }

    const FG: Pixel = PALETTE[7];

    #[test]
    fn mode_geometry_1024x768() {
        let con = TextConsole::new(1024, 768).unwrap();
        // 80x25, invalid 80x50 slot, 100x31, 128x40, then full screen 128x48.
        assert_eq!(con.max_mode(), 5);
        assert_eq!(con.query_mode(0), Ok((80, 25)));
        assert_eq!(con.query_mode(1), Err(ConsoleError::Unsupported));
        assert_eq!(con.query_mode(2), Ok((100, 31)));
        assert_eq!(con.query_mode(3), Ok((128, 40)));
        assert_eq!(con.query_mode(4), Ok((128, 48)));
        assert_eq!(con.query_mode(5), Err(ConsoleError::Unsupported));
        let m0 = con.mode_info(0).unwrap();
        assert_eq!(
            (m0.delta_x, m0.delta_y),
            ((1024 - 640) / 2, (768 - 400) / 2)
        );
        assert_eq!(con.state().mode, -1);
    }

    #[test]
    fn mode_geometry_1280x800() {
        let con = TextConsole::new(1280, 800).unwrap();
        // 80x50 fits exactly; the full-screen mode is 160x50.
        assert_eq!(con.query_mode(1), Ok((80, 50)));
        assert_eq!(con.query_mode(con.max_mode() - 1), Ok((160, 50)));
        assert_eq!(
            (0..con.max_mode())
                .filter_map(|m| con.query_mode(m).ok())
                .collect::<Vec<_>>(),
            [
                (80, 25),
                (80, 50),
                (100, 31),
                (128, 40),
                (160, 42),
                (160, 50)
            ]
        );
    }

    #[test]
    fn exact_80x25_screen_has_no_duplicates() {
        let con = TextConsole::new(640, 400).unwrap();
        assert_eq!(con.max_mode(), 2);
        assert_eq!(con.query_mode(0), Ok((80, 25)));
        assert!(TextConsole::new(639, 400).is_err());
        assert!(TextConsole::new(640, 399).is_err());
    }

    #[test]
    fn output_before_set_mode_is_unsupported() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            assert_eq!(
                con.output_string(fb, &utf16("x")),
                Err(ConsoleError::Unsupported)
            );
            assert_eq!(con.set_mode(fb, 7), Err(ConsoleError::Unsupported));
        });
    }

    #[test]
    fn draws_glyphs_centred() {
        let mut s = Screen::new(800, 600);
        let mut con = TextConsole::new(800, 600).unwrap();
        s.with(|fb| {
            con.set_mode(fb, 0).unwrap();
            con.output_string(fb, &utf16("A\u{2554}")).unwrap()
        });
        // The whole screen was cleared to black, outside the text area too.
        assert_eq!(s.px(0, 0), Pixel::BLACK);
        assert_eq!(s.px(799, 599), Pixel::BLACK);
        assert_eq!(
            s.cell_bits(&con, 0, 0, FG),
            *font::glyph(b'A' as u16).unwrap()
        );
        assert_eq!(s.cell_bits(&con, 1, 0, FG), *font::glyph(0x2554).unwrap());
        // 'A' is at the centred origin.
        let m = *con.mode_info(0).unwrap();
        assert_eq!((m.delta_x, m.delta_y), (80, 100));
        assert_eq!(con.state().cursor_column, 2);
    }

    #[test]
    fn attributes_colour_cells() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            // EFI_YELLOW on EFI_BLUE.
            con.set_attribute(fb, 0x1E).unwrap();
            con.output_string(fb, &utf16("\u{2588} ")).unwrap();
            assert_eq!(con.set_attribute(fb, 0x80), Err(ConsoleError::Unsupported));
        });
        assert_eq!(s.px(0, 0), PALETTE[14]);
        assert_eq!(s.px(7, 15), PALETTE[14]);
        assert_eq!(s.px(8, 0), PALETTE[1]);
        assert_eq!(PALETTE[14], Pixel::rgb(0xFF, 0xFF, 0x00));
        assert_eq!(PALETTE[1], Pixel::rgb(0, 0, 0x98));
    }

    #[test]
    fn crlf_wrap_and_scroll() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            con.output_string(fb, &utf16("A\r\nB")).unwrap();
        });
        assert_eq!(
            s.cell_bits(&con, 0, 1, FG),
            *font::glyph(b'B' as u16).unwrap()
        );
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (1, 1));

        // 80 characters fill the row and wrap the cursor to the next one.
        let line: Vec<u16> = [b'\r' as u16, b'\n' as u16]
            .into_iter()
            .chain(core::iter::repeat_n(b'x' as u16, 80))
            .collect();
        s.with(|fb| con.output_string(fb, &line).unwrap());
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (0, 3));

        // Fill to the bottom, then one more LF scrolls: 'A' (row 0) disappears and 'B' moves
        // up to row 0.
        s.with(|fb| {
            for _ in 3..24 {
                con.output_string(fb, &utf16("\n")).unwrap();
            }
            assert_eq!(con.state().cursor_row, 24);
            con.output_string(fb, &utf16("Z\n")).unwrap();
        });
        assert_eq!(con.state().cursor_row, 24);
        assert_eq!(
            s.cell_bits(&con, 0, 0, FG),
            *font::glyph(b'B' as u16).unwrap()
        );
        assert_eq!(
            s.cell_bits(&con, 0, 23, FG),
            *font::glyph(b'Z' as u16).unwrap()
        );
        assert_eq!(s.cell_bits(&con, 0, 24, FG), [0; 16]);
    }

    #[test]
    fn scroll_keeps_cell_memory_in_step() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            con.set_cursor_position(fb, 0, 24).unwrap();
            con.output_string(fb, &utf16("Q\n")).unwrap();
            // Moving the cursor over the scrolled 'Q' and away redraws it intact.
            con.enable_cursor(fb, true).unwrap();
            con.set_cursor_position(fb, 0, 23).unwrap();
            con.set_cursor_position(fb, 5, 5).unwrap();
        });
        assert_eq!(
            s.cell_bits(&con, 0, 23, FG),
            *font::glyph(b'Q' as u16).unwrap()
        );
    }

    #[test]
    fn backspace() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            con.output_string(fb, &utf16("ab\u{8}")).unwrap();
        });
        assert_eq!(con.state().cursor_column, 1);
        assert_eq!(s.cell_bits(&con, 1, 0, FG), [0; 16]);
        assert_eq!(
            s.cell_bits(&con, 0, 0, FG),
            *font::glyph(b'a' as u16).unwrap()
        );
        // From column 0, BS goes to the end of the previous row and erases it.
        s.with(|fb| {
            con.set_cursor_position(fb, 79, 0).unwrap();
            con.output_string(fb, &utf16("y")).unwrap();
            assert_eq!((con.state().cursor_column, con.state().cursor_row), (0, 1));
            con.output_string(fb, &utf16("\u{8}")).unwrap();
        });
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (79, 0));
        assert_eq!(s.cell_bits(&con, 79, 0, FG), [0; 16]);
        // At (0, 0) it does nothing.
        s.with(|fb| {
            con.set_cursor_position(fb, 0, 0).unwrap();
            con.output_string(fb, &utf16("\u{8}")).unwrap();
        });
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (0, 0));
    }

    #[test]
    fn unknown_glyph_warns_and_draws_replacement() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        let out = s.with(|fb| {
            con.reset(fb).unwrap();
            con.output_string(fb, &[0xE000, b'k' as u16, 0, b'z' as u16])
        });
        assert_eq!(out, Ok(Output::UnknownGlyph));
        assert_eq!(s.cell_bits(&con, 0, 0, FG), font::REPLACEMENT);
        // Output stopped at the NUL.
        assert_eq!(con.state().cursor_column, 2);
        assert!(con.test_string(&utf16("ok \u{2500}\u{2191}\r\n")));
        assert!(!con.test_string(&[0xE000]));
        assert!(con.test_string(&[b'a' as u16, 0, 0xE000]));
    }

    #[test]
    fn cursor_draw_and_erase() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            con.enable_cursor(fb, true).unwrap();
        });
        assert_eq!(s.px(0, 15), FG);
        assert_eq!(s.px(0, 13), Pixel::BLACK);
        s.with(|fb| con.output_string(fb, &utf16("_")).unwrap());
        // The cursor moved to cell 1; cell 0 shows only the underscore glyph.
        assert_eq!(s.px(8, 15), FG);
        assert_eq!(
            s.cell_bits(&con, 0, 0, FG),
            *font::glyph(b'_' as u16).unwrap()
        );
        s.with(|fb| con.enable_cursor(fb, false).unwrap());
        assert_eq!(s.px(8, 15), Pixel::BLACK);
    }

    #[test]
    fn clear_screen_uses_background_and_homes() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            con.output_string(fb, &utf16("hi")).unwrap();
            con.set_attribute(fb, 0x47).unwrap();
            con.clear_screen(fb).unwrap();
        });
        assert_eq!(s.px(0, 0), PALETTE[4]);
        assert_eq!(s.px(639, 399), PALETTE[4]);
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (0, 0));
        // Reset keeps the foreground, forces a black background.
        s.with(|fb| con.reset(fb).unwrap());
        assert_eq!(con.state().attribute, 0x07);
    }

    #[test]
    fn set_cursor_position_bounds() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| {
            con.reset(fb).unwrap();
            assert_eq!(
                con.set_cursor_position(fb, 80, 0),
                Err(ConsoleError::Unsupported)
            );
            assert_eq!(
                con.set_cursor_position(fb, 0, 25),
                Err(ConsoleError::Unsupported)
            );
            assert_eq!(con.set_cursor_position(fb, 79, 24), Ok(()));
        });
    }

    #[test]
    fn one_flush_per_output_call() {
        let mut s = Screen::new(640, 400);
        let mut con = TextConsole::new(640, 400).unwrap();
        s.with(|fb| con.reset(fb).unwrap());
        s.flushes.clear();
        s.with(|fb| con.output_string(fb, &utf16("hello")).unwrap());
        assert_eq!(s.flushes, [Rect::new(0, 0, 40, 16)]);
        s.flushes.clear();
        s.with(|fb| con.set_attribute(fb, 0x07).unwrap());
        assert!(s.flushes.is_empty());
    }

    #[test]
    fn switching_modes() {
        let mut s = Screen::new(1280, 800);
        let mut con = TextConsole::new(1280, 800).unwrap();
        s.with(|fb| {
            con.set_mode(fb, 1).unwrap();
            con.set_cursor_position(fb, 0, 49).unwrap();
            con.output_string(fb, &utf16("a\n")).unwrap();
            let last = con.max_mode() - 1;
            con.set_mode(fb, last).unwrap();
            con.set_cursor_position(fb, 159, 49).unwrap();
            con.output_string(fb, &utf16("b")).unwrap();
        });
        // Printing in the last cell wrapped and scrolled the full-screen mode.
        assert_eq!((con.state().cursor_column, con.state().cursor_row), (0, 49));
        assert_eq!(
            s.cell_bits(&con, 159, 48, FG),
            *font::glyph(b'b' as u16).unwrap()
        );
    }
}
