// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Quiet boot: the display keeps the boot logo while loaders print, and shows their text only
//! when someone has to read it.
//!
//! A loader's text (GRUB's "Booting …" line and its warnings, the EFI stub's notes) is for a
//! log, not for a person watching a machine start; on the display it wipes the logo the OS
//! splash continues from. So the graphics console starts *quiet*: what is printed goes to the
//! serial line as always and into a [`TextGrid`], not onto the screen. It is revealed, for the
//! rest of the boot, when a person is needed:
//!
//! - a keystroke reaches a loader ([`QuietBoot::key`]): someone is at the keyboard;
//! - a loader keeps reading the keyboard ([`QuietBoot::read`]): a menu counting down, a
//!   password prompt, an error waiting for a key. A loader that is only busy (reading a large
//!   initramfs) does not read the keyboard, so it is never revealed for being slow;
//! - the firmware itself has something to say ([`QuietBoot::reveal`]).
//!
//! On reveal the screen is repainted from the grid, so a prompt printed while quiet is there to
//! answer.

use alloc::vec::Vec;

use cardea_fallible::{OutOfMemory, try_vec};

/// How long a loader must keep reading the keyboard before it is waiting for a person.
pub const READING_US: u64 = 500_000;
/// The longest pause between two reads of one stretch of reading: a menu or a prompt polls far
/// more often than this.
pub const READ_GAP_US: u64 = 100_000;

/// Whether the console is quiet, and the reading that may end it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietBoot {
    revealed: bool,
    /// The current stretch of reading: when it began and the last read in it.
    reading: Option<(u64, u64)>,
}

impl QuietBoot {
    /// Quiet, unless `revealed`.
    pub const fn new(revealed: bool) -> QuietBoot {
        QuietBoot {
            revealed,
            reading: None,
        }
    }

    pub fn is_quiet(&self) -> bool {
        !self.revealed
    }

    /// A loader read the keyboard at `now` (microseconds, any monotonic origin). True when this
    /// read reveals the console.
    pub fn read(&mut self, now: u64) -> bool {
        if self.revealed {
            return false;
        }
        let start = match self.reading {
            Some((start, last)) if now >= last && now - last <= READ_GAP_US => start,
            _ => now,
        };
        self.reading = Some((start, now));
        now - start >= READING_US && self.reveal()
    }

    /// A keystroke reached a loader. True when this reveals the console.
    pub fn key(&mut self) -> bool {
        self.reveal()
    }

    /// Show the text from now on. True when the console was quiet until now.
    pub fn reveal(&mut self) -> bool {
        let was_quiet = !self.revealed;
        self.revealed = true;
        self.reading = None;
        was_quiet
    }
}

/// A cell of hidden text: a UCS-2 character and its EFI attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub c: u16,
    pub attr: u8,
}

/// The text a quiet console would have shown, kept so a reveal can show it.
pub struct TextGrid {
    columns: usize,
    rows: usize,
    cells: Vec<Cell>,
    /// The attribute of the last clear: the colour of every cell nothing was written to.
    background: u8,
}

impl TextGrid {
    pub fn new(columns: usize, rows: usize, attr: u8) -> Result<TextGrid, OutOfMemory> {
        let n = columns.checked_mul(rows).ok_or(OutOfMemory)?;
        let cells = try_vec(
            Cell {
                c: b' ' as u16,
                attr,
            },
            n,
        )?;
        Ok(TextGrid {
            columns,
            rows,
            cells,
            background: attr,
        })
    }

    pub fn columns(&self) -> usize {
        self.columns
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn background(&self) -> u8 {
        self.background
    }

    pub fn put(&mut self, c: u16, attr: u8, col: usize, row: usize) {
        if col < self.columns
            && let Some(cell) = self.cells.get_mut(row * self.columns + col)
        {
            *cell = Cell { c, attr };
        }
    }

    /// Move every row up one, the last row blank in `attr`'s background.
    pub fn scroll_up(&mut self, attr: u8) {
        if self.rows == 0 {
            return;
        }
        self.cells.copy_within(self.columns.., 0);
        let last = (self.rows - 1) * self.columns;
        self.cells[last..].fill(Cell {
            c: b' ' as u16,
            attr,
        });
    }

    pub fn clear(&mut self, attr: u8) {
        self.background = attr;
        self.cells.fill(Cell {
            c: b' ' as u16,
            attr,
        });
    }

    /// Every cell, with its column and row, row by row.
    pub fn cells(&self) -> impl Iterator<Item = (usize, usize, Cell)> + '_ {
        self.cells
            .iter()
            .enumerate()
            .map(|(i, &cell)| (i % self.columns.max(1), i / self.columns.max(1), cell))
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
    use alloc::vec::Vec;

    #[test]
    fn a_loader_that_keeps_reading_the_keyboard_is_revealed() {
        let mut q = QuietBoot::new(false);
        // A menu polling every millisecond for half a second.
        let mut revealed_at = None;
        for t in (1_000..=600_000).step_by(1_000) {
            if q.read(t) {
                revealed_at.get_or_insert(t);
            }
        }
        assert_eq!(revealed_at, Some(1_000 + READING_US));
        assert!(!q.is_quiet());
    }

    #[test]
    fn reads_with_long_pauses_between_them_never_reveal() {
        let mut q = QuietBoot::new(false);
        // A loader glancing at the keyboard between long file reads: each glance starts over.
        for t in (0..10_000_000).step_by(READ_GAP_US as usize + 1) {
            assert!(!q.read(t), "revealed at {t}");
        }
        assert!(q.is_quiet());
    }

    #[test]
    fn a_short_burst_of_reads_stays_quiet() {
        let mut q = QuietBoot::new(false);
        for t in (0..READING_US).step_by(10_000) {
            assert!(!q.read(t));
        }
        // The pause ends the stretch; the next one starts from zero.
        for t in (READING_US + READ_GAP_US + 1..).step_by(10_000).take(10) {
            assert!(!q.read(t));
        }
        assert!(q.is_quiet());
    }

    #[test]
    fn a_clock_that_goes_backwards_starts_a_new_stretch() {
        let mut q = QuietBoot::new(false);
        assert!(!q.read(1_000_000));
        assert!(!q.read(10));
        assert!(!q.read(READING_US));
        assert!(q.is_quiet());
    }

    #[test]
    fn a_key_or_the_firmware_reveals_once() {
        let mut q = QuietBoot::new(false);
        assert!(q.key());
        assert!(!q.key());
        assert!(!q.reveal());
        assert!(!q.read(0));
        let mut q = QuietBoot::new(false);
        assert!(q.reveal());
        assert!(!QuietBoot::new(true).is_quiet());
        assert!(!QuietBoot::new(true).clone().reveal());
    }

    fn text(g: &TextGrid) -> Vec<u8> {
        g.cells().map(|(_, _, cell)| cell.c as u8).collect()
    }

    #[test]
    fn the_grid_keeps_text_scrolls_and_clears() {
        let mut g = TextGrid::new(3, 2, 0x07).unwrap();
        g.put(b'a' as u16, 0x0f, 0, 0);
        g.put(b'b' as u16, 0x07, 2, 1);
        // Outside the grid: ignored, never wrapped into the next row.
        g.put(b'x' as u16, 0x07, 3, 0);
        g.put(b'x' as u16, 0x07, 0, 2);
        assert_eq!(text(&g), b"a    b");
        g.scroll_up(0x10);
        assert_eq!(text(&g), b"  b   ");
        assert_eq!(
            g.cells().last(),
            Some((
                2,
                1,
                Cell {
                    c: b' ' as u16,
                    attr: 0x10
                }
            ))
        );
        g.clear(0x1f);
        assert_eq!(g.background(), 0x1f);
        assert!(g.cells().all(|(_, _, c)| c
            == Cell {
                c: b' ' as u16,
                attr: 0x1f
            }));
        assert_eq!((g.columns(), g.rows()), (3, 2));
    }

    #[test]
    fn an_empty_or_impossible_grid_is_safe() {
        let mut g = TextGrid::new(0, 0, 0x07).unwrap();
        g.scroll_up(0x07);
        g.put(b'a' as u16, 0x07, 0, 0);
        assert_eq!(g.cells().count(), 0);
        assert!(TextGrid::new(usize::MAX, 2, 0x07).is_err());
    }
}
