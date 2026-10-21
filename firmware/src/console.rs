// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI console: one EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL that drives every output (the serial
//! terminal with VT100 sequences, and the graphics console when there is a display), and one
//! EFI_SIMPLE_TEXT_INPUT(_EX)_PROTOCOL fed by every input (serial and virtio keyboards).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::ptr::null_mut;

use cardea_fallible::{OutOfMemory, TryVec, try_push_back};
use cardea_gfx::QuietBoot;

use r_efi::efi::{self, Boolean, Event, Handle, Status};
use r_efi::protocols::{
    simple_text_input as sti, simple_text_input_ex as stix, simple_text_output as sto,
};

use crate::abi::{self, status};
use crate::efi::{events, handles, tables};
use crate::sync::Global;
use crate::{arch, serial};

/// A text output the console mirrors to.
pub trait TextSink {
    /// Columns and rows of each mode this output supports, mode 0 first.
    fn modes(&self) -> Result<Vec<(usize, usize)>, OutOfMemory>;
    fn set_mode(&mut self, mode: usize);
    fn put(&mut self, c: u16, attr: u8, col: usize, row: usize);
    fn scroll_up(&mut self, attr: u8);
    fn clear(&mut self, attr: u8);
    fn cursor(&mut self, col: usize, row: usize, visible: bool);
    /// The boot stopped being quiet: show the text kept while it was.
    fn reveal(&mut self);
    fn flush(&mut self);
}

/// The longest string OutputString reads looking for its NUL: edk2's
/// `PcdMaximumUnicodeStringLength`, which bounds its own string walks.
const OUTPUT_STRING_MAX: usize = 1_000_000;

/// Why a console service refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    /// No such mode, a position outside the mode, or no console.
    Unsupported,
    /// No keystroke is waiting.
    NotReady,
}

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        match e {
            Error::Unsupported => Status::UNSUPPORTED,
            Error::NotReady => Status::NOT_READY,
        }
    }
}

/// How long a lone ESC waits for the rest of a sequence before it is the Escape key: a
/// terminal sends a sequence in one burst, a human never types `[` that fast.
const ESCAPE_GRACE_US: u64 = 50_000;

struct State {
    modes: Vec<(usize, usize)>,
    /// The output's mode and cursor, as the firmware keeps them.
    view: View,
    sinks: Vec<Box<dyn TextSink>>,
    keys: VecDeque<stix::KeyData>,
    serial_escape: Vec<u8>,
    /// When the pending escape sequence began.
    serial_escape_since: u64,
    shift_state: u32,
    toggle_state: u8,
    /// Registrations handed out by RegisterKeyNotify.
    notify_registrations: usize,
    /// The registrations not yet removed.
    key_notifies: Vec<usize>,
    /// Whether the displays show the text, or keep the logo while it goes to the serial line.
    quiet: QuietBoot,
}

static STATE: Global<Option<State>> = Global::new(None);

/// The text mode and cursor. The firmware's own: `ConOut->Mode` is a copy written after every
/// call, which the image may read and, being plain memory, may also scribble on; nothing is
/// ever read back from it.
#[derive(Clone, Copy)]
struct View {
    /// An index into `State::modes`.
    mode: usize,
    /// Inside the mode's columns and rows.
    col: usize,
    row: usize,
    attr: u8,
    visible: bool,
}

impl View {
    const START: View = View {
        mode: 0,
        col: 0,
        row: 0,
        attr: 0x07,
        visible: false,
    };

    fn mirror(&self, m: &mut sto::Mode, modes: usize) {
        // Each value fits an i32: modes and cells are a display's, far below 2^31.
        m.max_mode = modes as i32;
        m.mode = self.mode as i32;
        m.attribute = i32::from(self.attr);
        m.cursor_column = self.col as i32;
        m.cursor_row = self.row as i32;
        m.cursor_visible = self.visible.into();
    }
}

/// The output protocol and its mode, as the OS holds them: one structure, one owner, at an
/// address the system table keeps.
#[repr(C)]
struct Out {
    proto: sto::Protocol,
    mode: sto::Mode,
}

static OUT: Global<Out> = Global::new(Out {
    proto: sto::Protocol {
        reset,
        output_string,
        test_string,
        query_mode,
        set_mode,
        set_attribute,
        clear_screen,
        set_cursor_position,
        enable_cursor,
        mode: null_mut(),
    },
    mode: sto::Mode {
        max_mode: 1,
        mode: 0,
        attribute: 0x07,
        cursor_column: 0,
        cursor_row: 0,
        cursor_visible: Boolean::FALSE,
    },
});

static IN: Global<sti::Protocol> = Global::new(sti::Protocol {
    reset: in_reset,
    read_key_stroke,
    wait_for_key: null_mut(),
});

static IN_EX: Global<stix::Protocol> = Global::new(stix::Protocol {
    reset: in_reset_ex,
    read_key_stroke_ex,
    wait_for_key_ex: null_mut(),
    set_state,
    // SAFETY: the same function: r-efi spells the notification argument as a fn pointer, which
    // cannot be null, where the C prototype's is a pointer an image may pass as NULL;
    // `Option` of a fn pointer has that pointer's ABI.
    register_key_notify: unsafe {
        core::mem::transmute::<RegisterKeyNotify, stix::ProtocolRegisterKeyNotify>(
            register_key_notify,
        )
    },
    unregister_key_notify,
});

/// RegisterKeyNotify as an image may call it: the key data and the function may be null.
type RegisterKeyNotify = unsafe extern "efiapi" fn(
    *mut stix::Protocol,
    *mut stix::KeyData,
    Option<stix::KeyNotifyFunction>,
    *mut *mut c_void,
) -> Status;

/// Run `f` on the console's state and its mode and cursor, then show the OS the result.
fn with<R>(f: impl FnOnce(&mut State, &mut View) -> R) -> Option<R> {
    STATE.with(|s| {
        s.as_mut().map(|s| {
            let mut v = s.view;
            let r = f(s, &mut v);
            s.view = v;
            OUT.with(|o| v.mirror(&mut o.mode, s.modes.len()));
            r
        })
    })
}

fn serial_out(bytes: &[u8]) {
    serial::write_bytes_raw(bytes);
}

/// The serial terminal as a formatting target, for its escape sequences.
struct SerialOut;

impl Write for SerialOut {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        serial_out(s.as_bytes());
        Ok(())
    }
}

/// The serial line gets VT100: colours and cursor addressing, and box drawing as plain ASCII so
/// any terminal (and any log scraper) reads it.
fn serial_char(c: u16) {
    let ascii = match c {
        0x20..=0x7e | 0x0a | 0x0d | 0x08 => Some(c as u8),
        0x2500 | 0x2550 => Some(b'-'),
        0x2502 | 0x2551 => Some(b'|'),
        0x250c..=0x256c => Some(b'+'),
        0x2580..=0x259f => Some(b'#'),
        0x25b2 | 0x2191 => Some(b'^'),
        0x25bc | 0x2193 => Some(b'v'),
        0x25ba | 0x2192 => Some(b'>'),
        0x25c4 | 0x2190 => Some(b'<'),
        _ => None,
    };
    match ascii {
        Some(b) => serial_out(&[b]),
        None => {
            let ch = char::from_u32(c as u32).unwrap_or('?');
            let mut buf = [0u8; 4];
            serial_out(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
}

fn serial_attr(attr: u8) {
    // EFI colours are IRGB; ANSI is BGR.
    const ANSI: [u8; 8] = [0, 4, 2, 6, 1, 5, 3, 7];
    let fg = attr & 0x0f;
    let bg = (attr >> 4) & 0x07;
    let _ = write!(
        SerialOut,
        "\x1b[0;{}{};{}m",
        if fg & 8 != 0 { "1;" } else { "" },
        30 + ANSI[(fg & 7) as usize],
        40 + ANSI[bg as usize]
    );
}

fn output(s: &mut State, m: &mut View, text: &[u16]) {
    let (cols, rows) = s.modes[m.mode];
    let attr = m.attr;
    for &c in text {
        let mut col = m.col;
        let mut row = m.row;
        serial_char(c);
        match c {
            0x0d => col = 0,
            0x0a => {
                if row + 1 >= rows {
                    for k in s.sinks.iter_mut() {
                        k.scroll_up(attr);
                    }
                } else {
                    row += 1;
                }
            }
            0x08 => col = col.saturating_sub(1),
            _ => {
                if col >= cols {
                    col = 0;
                    if row + 1 >= rows {
                        for k in s.sinks.iter_mut() {
                            k.scroll_up(attr);
                        }
                    } else {
                        row += 1;
                    }
                }
                for k in s.sinks.iter_mut() {
                    k.put(c, attr, col, row);
                }
                col += 1;
            }
        }
        m.col = col;
        m.row = row;
    }
    for k in s.sinks.iter_mut() {
        k.cursor(m.col, m.row, m.visible);
        k.flush();
    }
}

unsafe extern "efiapi" fn reset(_this: *mut sto::Protocol, _ext: Boolean) -> Status {
    clear();
    Status::SUCCESS
}

unsafe extern "efiapi" fn output_string(_this: *mut sto::Protocol, s: *mut u16) -> Status {
    // SAFETY: the caller's NUL-terminated string (abi contract).
    let Some(len) = (unsafe { abi::str16(s, OUTPUT_STRING_MAX) }).map(<[u16]>::len) else {
        return Status::INVALID_PARAMETER;
    };
    // A piece at a time through a copy: nothing of the caller's string is borrowed while the
    // output writes the display, where the string itself may lie.
    let mut piece = [0u16; 128];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(piece.len());
        // SAFETY: characters `done..done + n` of the string `str16` just measured.
        let Some(part) = (unsafe { abi::slice(s.wrapping_add(done).cast_const(), n) }) else {
            return Status::INVALID_PARAMETER;
        };
        piece[..n].copy_from_slice(part);
        with(|st, m| output(st, m, &piece[..n]));
        done += n;
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn test_string(_this: *mut sto::Protocol, _s: *mut u16) -> Status {
    Status::SUCCESS
}

unsafe extern "efiapi" fn query_mode(
    _this: *mut sto::Protocol,
    mode: usize,
    cols: *mut usize,
    rows: *mut usize,
) -> Status {
    // SAFETY: the caller's out-parameters (abi contract).
    let (Some(mut cols), Some(mut rows)) = (unsafe { abi::Out::new(cols) }, unsafe {
        abi::Out::new(rows)
    }) else {
        return Status::INVALID_PARAMETER;
    };
    status(mode_size(mode).map(|(c, r)| {
        cols.set(c);
        rows.set(r);
    }))
}

/// Columns and rows of text mode `mode`.
fn mode_size(mode: usize) -> Result<(usize, usize), Error> {
    match with(|s, _| s.modes.get(mode).copied()).flatten() {
        Some((c, r)) if c != 0 && r != 0 => Ok((c, r)),
        _ => Err(Error::Unsupported),
    }
}

unsafe extern "efiapi" fn set_mode(_this: *mut sto::Protocol, mode: usize) -> Status {
    status(select_mode(mode).map(|()| clear()))
}

/// Make `mode` the current text mode on every output.
fn select_mode(mode: usize) -> Result<(), Error> {
    let ok = with(|s, m| {
        if s.modes.get(mode).is_none_or(|&(c, r)| c == 0 || r == 0) {
            return false;
        }
        m.mode = mode;
        for k in s.sinks.iter_mut() {
            k.set_mode(mode);
        }
        true
    })
    .unwrap_or(false);
    if ok { Ok(()) } else { Err(Error::Unsupported) }
}

unsafe extern "efiapi" fn set_attribute(_this: *mut sto::Protocol, attr: usize) -> Status {
    if attr > 0x7f {
        return Status::UNSUPPORTED;
    }
    with(|_, m| {
        if m.attr != attr as u8 {
            m.attr = attr as u8;
            serial_attr(m.attr);
        }
    });
    Status::SUCCESS
}

unsafe extern "efiapi" fn clear_screen(_this: *mut sto::Protocol) -> Status {
    clear();
    Status::SUCCESS
}

/// Clear every output to the current background and home the cursor.
fn clear() {
    with(|s, m| {
        serial_attr(m.attr);
        serial_out(b"\x1b[2J\x1b[1;1H");
        for k in s.sinks.iter_mut() {
            k.clear(m.attr);
            k.cursor(0, 0, m.visible);
            k.flush();
        }
        m.col = 0;
        m.row = 0;
    });
}

unsafe extern "efiapi" fn set_cursor_position(
    _this: *mut sto::Protocol,
    col: usize,
    row: usize,
) -> Status {
    status(move_cursor(col, row))
}

/// Put the cursor at (`col`, `row`) of the current mode.
fn move_cursor(col: usize, row: usize) -> Result<(), Error> {
    let ok = with(|s, m| {
        let (cols, rows) = s.modes[m.mode];
        if col >= cols || row >= rows {
            return false;
        }
        m.col = col;
        m.row = row;
        let _ = write!(SerialOut, "\x1b[{};{}H", row + 1, col + 1);
        for k in s.sinks.iter_mut() {
            k.cursor(col, row, m.visible);
            k.flush();
        }
        true
    })
    .unwrap_or(false);
    if ok { Ok(()) } else { Err(Error::Unsupported) }
}

unsafe extern "efiapi" fn enable_cursor(_this: *mut sto::Protocol, visible: Boolean) -> Status {
    with(|s, m| {
        m.visible = visible.into();
        serial_out(if visible.into() {
            b"\x1b[?25h"
        } else {
            b"\x1b[?25l"
        });
        for k in s.sinks.iter_mut() {
            k.cursor(m.col, m.row, m.visible);
            k.flush();
        }
    });
    Status::SUCCESS
}

/// Print firmware text through the console, as an image would.
pub fn print(text: &str) {
    let mut piece = [0u16; 128];
    let mut units = text.encode_utf16().peekable();
    while units.peek().is_some() {
        let n = piece
            .iter_mut()
            .zip(&mut units)
            .map(|(p, u)| *p = u)
            .count();
        with(|s, m| output(s, m, &piece[..n]));
    }
}

// Input.

pub const SCAN_UP: u16 = 0x01;
pub const SCAN_DOWN: u16 = 0x02;
pub const SCAN_RIGHT: u16 = 0x03;
pub const SCAN_LEFT: u16 = 0x04;
pub const SCAN_HOME: u16 = 0x05;
pub const SCAN_END: u16 = 0x06;
pub const SCAN_INSERT: u16 = 0x07;
pub const SCAN_DELETE: u16 = 0x08;
pub const SCAN_PAGE_UP: u16 = 0x09;
pub const SCAN_PAGE_DOWN: u16 = 0x0a;
pub const SCAN_F1: u16 = 0x0b;
pub const SCAN_ESC: u16 = 0x17;

/// Queue a keystroke from any input device.
pub fn push_key(scan: u16, unicode: u16, shift: u32, toggle: u8) {
    with(|s, _| {
        // A key that finds the queue full, or no memory for it, is dropped.
        if s.keys.len() < 64 {
            let _ = try_push_back(
                &mut s.keys,
                stix::KeyData {
                    key: sti::InputKey {
                        scan_code: scan,
                        unicode_char: unicode,
                    },
                    key_state: stix::KeyState {
                        key_shift_state: shift | stix::SHIFT_STATE_VALID,
                        key_toggle_state: toggle | stix::TOGGLE_STATE_VALID,
                    },
                },
            );
        }
    });
}

/// Turn bytes from the serial line into keys: printable characters, Enter, Backspace, and the
/// VT100/xterm escape sequences for arrows, Home/End, Insert/Delete, PgUp/PgDn and F1-F12.
fn poll_serial() {
    while let Some(b) = serial::read_byte() {
        let key = with(|s, _| {
            if !s.serial_escape.is_empty() || b == 0x1b {
                if s.serial_escape.is_empty() {
                    s.serial_escape_since = arch::micros();
                }
                if s.serial_escape.try_push(b).is_err() {
                    // No memory for the sequence: it is dropped, as an unknown one is.
                    s.serial_escape.clear();
                    return None;
                }
                return decode_escape(&mut s.serial_escape);
            }
            match b {
                0x0d | 0x0a => Some((0, 0x0d)),
                0x7f | 0x08 => Some((0, 0x08)),
                0x09 => Some((0, 0x09)),
                0x20..=0x7e => Some((0, b as u16)),
                _ => None,
            }
        })
        .flatten();
        if let Some((scan, c)) = key {
            push_key(scan, c, 0, 0);
        }
    }
    // A lone ESC that no sequence followed within the grace period is the Escape key; a
    // sequence split across two reads of the line is not.
    let lone_escape = with(|s, _| {
        let lone = s.serial_escape == [0x1b]
            && arch::micros().wrapping_sub(s.serial_escape_since) > ESCAPE_GRACE_US;
        if lone {
            s.serial_escape.clear();
        }
        lone
    })
    .unwrap_or(false);
    if lone_escape {
        push_key(SCAN_ESC, 0, 0, 0);
    }
}

fn decode_escape(seq: &mut Vec<u8>) -> Option<(u16, u16)> {
    let key = match seq.as_slice() {
        [0x1b] | [0x1b, b'['] | [0x1b, b'O'] => return None,
        [0x1b, b'[', b'A'] | [0x1b, b'O', b'A'] => Some(SCAN_UP),
        [0x1b, b'[', b'B'] | [0x1b, b'O', b'B'] => Some(SCAN_DOWN),
        [0x1b, b'[', b'C'] | [0x1b, b'O', b'C'] => Some(SCAN_RIGHT),
        [0x1b, b'[', b'D'] | [0x1b, b'O', b'D'] => Some(SCAN_LEFT),
        [0x1b, b'[', b'H'] | [0x1b, b'O', b'H'] => Some(SCAN_HOME),
        [0x1b, b'[', b'F'] | [0x1b, b'O', b'F'] => Some(SCAN_END),
        [0x1b, b'O', c @ b'P'..=b'S'] => Some(SCAN_F1 + (c - b'P') as u16),
        [0x1b, b'[', rest @ ..] if rest.last() == Some(&b'~') => {
            let n: u32 = core::str::from_utf8(&rest[..rest.len() - 1])
                .ok()
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
            match n {
                1 | 7 => Some(SCAN_HOME),
                2 => Some(SCAN_INSERT),
                3 => Some(SCAN_DELETE),
                4 | 8 => Some(SCAN_END),
                5 => Some(SCAN_PAGE_UP),
                6 => Some(SCAN_PAGE_DOWN),
                11..=15 => Some(SCAN_F1 + (n - 11) as u16),
                17..=21 => Some(SCAN_F1 + 5 + (n - 17) as u16),
                23 | 24 => Some(SCAN_F1 + 10 + (n - 23) as u16),
                _ => None,
            }
        }
        [0x1b, b'[', rest @ ..]
            if rest.len() < 6 && rest.iter().all(|c| c.is_ascii_digit() || *c == b';') =>
        {
            return None;
        }
        _ => None,
    };
    seq.clear();
    key.map(|k| (k, 0))
}

fn poll_inputs() {
    poll_serial();
    crate::virtio::input::poll();
}

fn pop_key() -> Option<stix::KeyData> {
    // A loader polling for a key has finished drawing for now.
    crate::virtio::gpu::present();
    poll_inputs();
    with(|s, m| {
        let key = s.keys.pop_front();
        // A keystroke is a person at the keyboard; reading on and on is a loader waiting for one.
        let reveal = match key {
            Some(k) if k.key.scan_code != 0 || k.key.unicode_char != 0 => {
                s.quiet.key().then_some("a keystroke")
            }
            _ => s
                .quiet
                .read(arch::micros())
                .then_some("a loader reading keys"),
        };
        if let Some(why) = reveal {
            show_text(s, m, why);
        }
        key
    })
    .flatten()
}

/// The console is no longer quiet: every display shows the text from here on.
fn show_text(s: &mut State, m: &mut View, why: &str) {
    crate::debug!("cardea: console shown for {why}");
    for k in s.sinks.iter_mut() {
        k.reveal();
        k.cursor(m.col, m.row, m.visible);
        k.flush();
    }
}

/// Whether the displays keep the logo rather than show the text.
pub fn is_quiet() -> bool {
    with(|s, _| s.quiet.is_quiet()).unwrap_or(false)
}

/// Show the text on the displays for the rest of the boot: the firmware has something to say.
pub fn reveal(why: &str) {
    with(|s, m| {
        if s.quiet.reveal() {
            show_text(s, m, why);
        }
    });
}

unsafe extern "efiapi" fn wait_for_key_notify(event: Event, _ctx: *mut c_void) {
    poll_inputs();
    with(|s, m| {
        if s.quiet.read(arch::micros()) {
            show_text(s, m, "a loader waiting for keys");
        }
    });
    if with(|s, _| !s.keys.is_empty()).unwrap_or(false) {
        events::signal(event);
    }
}

unsafe extern "efiapi" fn in_reset(_this: *mut sti::Protocol, _ext: Boolean) -> Status {
    with(|s, _| s.keys.clear());
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_key_stroke(
    _this: *mut sti::Protocol,
    key: *mut sti::InputKey,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut key) = (unsafe { abi::Out::new(key) }) else {
        return Status::INVALID_PARAMETER;
    };
    status(next_keystroke().map(|k| key.set(k)))
}

/// Wait for a keystroke and take it, for the firmware's own prompts.
pub fn wait_key() {
    let ev = IN.with(|p| p.wait_for_key);
    while next_keystroke().is_err() {
        let _ = events::wait(&[ev]);
    }
}

/// The next key with a character or a scan code: a lone modifier is not a keystroke for the
/// simple protocol.
fn next_keystroke() -> Result<sti::InputKey, Error> {
    loop {
        match pop_key() {
            Some(k) if k.key.scan_code == 0 && k.key.unicode_char == 0 => continue,
            Some(k) => return Ok(k.key),
            None => return Err(Error::NotReady),
        }
    }
}

unsafe extern "efiapi" fn in_reset_ex(_this: *mut stix::Protocol, _ext: Boolean) -> Status {
    with(|s, _| s.keys.clear());
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_key_stroke_ex(
    _this: *mut stix::Protocol,
    key: *mut stix::KeyData,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut key) = (unsafe { abi::Out::new(key) }) else {
        return Status::INVALID_PARAMETER;
    };
    status(pop_key().ok_or(Error::NotReady).map(|k| key.set(k)))
}

unsafe extern "efiapi" fn set_state(
    _this: *mut stix::Protocol,
    toggle: *mut stix::KeyToggleState,
) -> Status {
    // SAFETY: the caller's toggle state (abi contract).
    let Some(t) = (unsafe { abi::read(toggle) }) else {
        return Status::INVALID_PARAMETER;
    };
    with(|s, _| s.toggle_state = t & !stix::TOGGLE_STATE_VALID);
    Status::SUCCESS
}

unsafe extern "efiapi" fn register_key_notify(
    _this: *mut stix::Protocol,
    data: *mut stix::KeyData,
    f: Option<stix::KeyNotifyFunction>,
    handle: *mut *mut c_void,
) -> Status {
    // Hot keys are an optional nicety no boot loader depends on: a well-formed registration is
    // accepted and never called. Its handle is a counter, unique and non-null, that names
    // nothing in memory.
    // SAFETY: the caller's out-parameter (abi contract).
    let (Some(mut handle), false, Some(_)) = (unsafe { abi::Out::new(handle) }, data.is_null(), f)
    else {
        return Status::INVALID_PARAMETER;
    };
    let n = with(|s, _| {
        // Aligned, so it is a valid-looking pointer, and never null.
        let n = (s.notify_registrations + 1) << 3;
        s.key_notifies.try_push(n).ok()?;
        s.notify_registrations += 1;
        Some(n)
    })
    .flatten();
    let Some(n) = n else {
        return Status::OUT_OF_RESOURCES;
    };
    handle.set(core::ptr::without_provenance_mut(n));
    Status::SUCCESS
}

unsafe extern "efiapi" fn unregister_key_notify(
    _this: *mut stix::Protocol,
    handle: *mut c_void,
) -> Status {
    let removed = with(|s, _| {
        let i = s.key_notifies.iter().position(|&n| n == handle.addr())?;
        s.key_notifies.swap_remove(i);
        Some(())
    })
    .flatten();
    match removed {
        Some(()) => Status::SUCCESS,
        None => Status::INVALID_PARAMETER,
    }
}

pub fn modifier_state() -> (u32, u8) {
    with(|s, _| (s.shift_state, s.toggle_state)).unwrap_or((0, 0))
}

pub fn set_modifier_state(shift: u32, toggle: u8) {
    with(|s, _| {
        s.shift_state = shift;
        s.toggle_state = toggle;
    });
}

/// Bring the console up with the serial terminal only; displays join with [`add_sink`].
#[expect(clippy::disallowed_macros, reason = "boot-time: runs before any image")]
pub fn init() {
    STATE.set(Some(State {
        modes: alloc::vec![(80, 25)],
        view: View::START,
        sinks: Vec::new(),
        keys: VecDeque::new(),
        serial_escape: Vec::new(),
        serial_escape_since: 0,
        shift_state: 0,
        toggle_state: 0,
        notify_registrations: 0,
        key_notifies: Vec::new(),
        quiet: QuietBoot::new(false),
    }));
    let wait = events::create(
        efi::EVT_NOTIFY_WAIT,
        efi::TPL_NOTIFY,
        Some(wait_for_key_notify),
        null_mut(),
        None,
    )
    .expect("ConIn wait event");
    let wait_ex = events::create(
        efi::EVT_NOTIFY_WAIT,
        efi::TPL_NOTIFY,
        Some(wait_for_key_notify),
        null_mut(),
        None,
    )
    .expect("ConIn wait event");
    IN.with(|i| i.wait_for_key = wait);
    IN_EX.with(|i| i.wait_for_key_ex = wait_ex);
    // The addresses the OS keeps: the protocols and the mode, inside their Globals.
    let out = OUT.as_ptr();
    // SAFETY: `as_ptr` is the Global's own address, fixed for the boot; `proto` is the first
    // field of the `repr(C)` `Out`, and `addr_of_mut!` takes the mode's address without a
    // reference.
    let mode = unsafe { core::ptr::addr_of_mut!((*out).mode) };
    OUT.with(|o| o.proto.mode = mode);
    let out = out as *mut sto::Protocol;
    let mut out_h: Handle = null_mut();
    let _ = handles::install_many(&mut out_h, &[(sto::PROTOCOL_GUID, out as *mut c_void)]);
    let mut in_h: Handle = null_mut();
    let _ = handles::install_many(
        &mut in_h,
        &[
            (sti::PROTOCOL_GUID, IN.as_ptr() as *mut c_void),
            (stix::PROTOCOL_GUID, IN_EX.as_ptr() as *mut c_void),
        ],
    );
    // SAFETY: the system table is the OS-handed structure `tables` owns; this is its setup.
    unsafe {
        let st = &mut *tables::system_table();
        st.console_out_handle = out_h;
        st.con_out = out;
        st.standard_error_handle = out_h;
        st.std_err = out;
        st.console_in_handle = in_h;
        st.con_in = IN.as_ptr();
    }
    tables::refresh_system_table_crc();
}

/// Drop the displays: the serial terminal alone, at 80x25.
pub fn remove_sinks() {
    with(|s, m| {
        s.sinks.clear();
        // Mode 0 is 80x25 whatever the outputs were.
        s.modes.truncate(1);
        m.mode = 0;
        m.col = m.col.min(79);
        m.row = m.row.min(24);
    });
}

/// Add a display to the console. Its modes replace the serial-only 80x25 list: mode 0 stays
/// 80x25 (every output supports it) and the display's larger modes follow.
pub fn add_sink(sink: Box<dyn TextSink>) -> Result<(), OutOfMemory> {
    with(|s, m| {
        let modes = sink.modes()?;
        s.sinks.try_push(sink)?;
        s.modes = modes;
        let mode = s.modes.len() - 1;
        m.mode = mode;
        for k in s.sinks.iter_mut() {
            k.set_mode(mode);
            k.clear(m.attr);
            k.flush();
        }
        m.col = 0;
        m.row = 0;
        Ok(())
    })
    .unwrap_or(Ok(()))
}
