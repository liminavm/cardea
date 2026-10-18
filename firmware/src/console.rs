// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI console: one EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL that drives every output (the serial
//! terminal with VT100 sequences, and the graphics console when there is a display), and one
//! EFI_SIMPLE_TEXT_INPUT(_EX)_PROTOCOL fed by every input (serial and virtio keyboards).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null_mut};

use r_efi::efi::{self, Boolean, Event, Handle, Status};
use r_efi::protocols::{
    simple_text_input as sti, simple_text_input_ex as stix, simple_text_output as sto,
};

use crate::efi::{events, handles, tables};
use crate::serial;
use crate::sync::Global;

/// A text output the console mirrors to.
pub trait TextSink {
    /// Columns and rows of each mode this output supports, mode 0 first.
    fn modes(&self) -> Vec<(usize, usize)>;
    fn set_mode(&mut self, mode: usize);
    fn put(&mut self, c: u16, attr: u8, col: usize, row: usize);
    fn scroll_up(&mut self, attr: u8);
    fn clear(&mut self, attr: u8);
    fn cursor(&mut self, col: usize, row: usize, visible: bool);
    fn flush(&mut self);
}

struct State {
    mode: sto::Mode,
    modes: Vec<(usize, usize)>,
    sinks: Vec<Box<dyn TextSink>>,
    keys: VecDeque<stix::KeyData>,
    serial_escape: Vec<u8>,
    /// Characters still owed to the serial line for a multi-byte UTF-8 sequence.
    shift_state: u32,
    toggle_state: u8,
}

static STATE: Global<Option<State>> = Global::new(None);

#[repr(C)]
struct Out {
    proto: sto::Protocol,
}

static mut OUT: Out = Out {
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
};

static mut MODE: sto::Mode = sto::Mode {
    max_mode: 1,
    mode: 0,
    attribute: 0x07,
    cursor_column: 0,
    cursor_row: 0,
    cursor_visible: Boolean::FALSE,
};

static mut IN: sti::Protocol = sti::Protocol {
    reset: in_reset,
    read_key_stroke,
    wait_for_key: null_mut(),
};

static mut IN_EX: stix::Protocol = stix::Protocol {
    reset: in_reset_ex,
    read_key_stroke_ex,
    wait_for_key_ex: null_mut(),
    set_state,
    register_key_notify,
    unregister_key_notify,
};

fn with<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|s| s.as_mut().map(f))
}

fn sync_mode(s: &State) {
    unsafe { *addr_of_mut!(MODE) = s.mode };
}

fn serial_out(bytes: &[u8]) {
    serial::write_bytes_raw(bytes);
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
    let mut s = alloc::format!("\x1b[0;{}", if fg & 8 != 0 { "1;" } else { "" });
    s.push_str(&alloc::format!(
        "{};{}m",
        30 + ANSI[(fg & 7) as usize],
        40 + ANSI[bg as usize]
    ));
    serial_out(s.as_bytes());
}

fn output(s: &mut State, text: &[u16]) {
    let (cols, rows) = s.modes[s.mode.mode as usize];
    let attr = s.mode.attribute as u8;
    for &c in text {
        let mut col = s.mode.cursor_column as usize;
        let mut row = s.mode.cursor_row as usize;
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
        s.mode.cursor_column = col as i32;
        s.mode.cursor_row = row as i32;
    }
    let visible = s.mode.cursor_visible.into();
    for k in s.sinks.iter_mut() {
        k.cursor(
            s.mode.cursor_column as usize,
            s.mode.cursor_row as usize,
            visible,
        );
        k.flush();
    }
    sync_mode(s);
}

unsafe fn ucs2<'a>(p: *const u16) -> &'a [u16] {
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

unsafe extern "efiapi" fn reset(_this: *mut sto::Protocol, _ext: Boolean) -> Status {
    unsafe { clear_screen(null_mut()) }
}

unsafe extern "efiapi" fn output_string(_this: *mut sto::Protocol, s: *mut u16) -> Status {
    if s.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let text = unsafe { ucs2(s) }.to_vec();
    with(|st| output(st, &text));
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
    if cols.is_null() || rows.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match with(|s| s.modes.get(mode).copied()).flatten() {
        Some((c, r)) if c != 0 && r != 0 => {
            unsafe {
                *cols = c;
                *rows = r;
            }
            Status::SUCCESS
        }
        _ => Status::UNSUPPORTED,
    }
}

unsafe extern "efiapi" fn set_mode(_this: *mut sto::Protocol, mode: usize) -> Status {
    let ok = with(|s| {
        if s.modes.get(mode).is_none_or(|&(c, r)| c == 0 || r == 0) {
            return false;
        }
        s.mode.mode = mode as i32;
        for k in s.sinks.iter_mut() {
            k.set_mode(mode);
        }
        true
    })
    .unwrap_or(false);
    if !ok {
        return Status::UNSUPPORTED;
    }
    unsafe { clear_screen(null_mut()) }
}

unsafe extern "efiapi" fn set_attribute(_this: *mut sto::Protocol, attr: usize) -> Status {
    if attr > 0x7f {
        return Status::UNSUPPORTED;
    }
    with(|s| {
        if s.mode.attribute != attr as i32 {
            s.mode.attribute = attr as i32;
            serial_attr(attr as u8);
        }
        sync_mode(s);
    });
    Status::SUCCESS
}

unsafe extern "efiapi" fn clear_screen(_this: *mut sto::Protocol) -> Status {
    with(|s| {
        let attr = s.mode.attribute as u8;
        serial_attr(attr);
        serial_out(b"\x1b[2J\x1b[1;1H");
        for k in s.sinks.iter_mut() {
            k.clear(attr);
            k.cursor(0, 0, s.mode.cursor_visible.into());
            k.flush();
        }
        s.mode.cursor_column = 0;
        s.mode.cursor_row = 0;
        sync_mode(s);
    });
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_cursor_position(
    _this: *mut sto::Protocol,
    col: usize,
    row: usize,
) -> Status {
    let ok = with(|s| {
        let (cols, rows) = s.modes[s.mode.mode as usize];
        if col >= cols || row >= rows {
            return false;
        }
        s.mode.cursor_column = col as i32;
        s.mode.cursor_row = row as i32;
        serial_out(alloc::format!("\x1b[{};{}H", row + 1, col + 1).as_bytes());
        for k in s.sinks.iter_mut() {
            k.cursor(col, row, s.mode.cursor_visible.into());
            k.flush();
        }
        sync_mode(s);
        true
    })
    .unwrap_or(false);
    if ok {
        Status::SUCCESS
    } else {
        Status::UNSUPPORTED
    }
}

unsafe extern "efiapi" fn enable_cursor(_this: *mut sto::Protocol, visible: Boolean) -> Status {
    with(|s| {
        s.mode.cursor_visible = visible;
        serial_out(if visible.into() {
            b"\x1b[?25h"
        } else {
            b"\x1b[?25l"
        });
        for k in s.sinks.iter_mut() {
            k.cursor(
                s.mode.cursor_column as usize,
                s.mode.cursor_row as usize,
                visible.into(),
            );
            k.flush();
        }
        sync_mode(s);
    });
    Status::SUCCESS
}

/// Print firmware text through the console, as an image would.
pub fn print(text: &str) {
    let v: Vec<u16> = text.encode_utf16().collect();
    with(|s| output(s, &v));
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
    with(|s| {
        if s.keys.len() < 64 {
            s.keys.push_back(stix::KeyData {
                key: sti::InputKey {
                    scan_code: scan,
                    unicode_char: unicode,
                },
                key_state: stix::KeyState {
                    key_shift_state: shift | stix::SHIFT_STATE_VALID,
                    key_toggle_state: toggle | stix::TOGGLE_STATE_VALID,
                },
            });
        }
    });
}

/// Turn bytes from the serial line into keys: printable characters, Enter, Backspace, and the
/// VT100/xterm escape sequences for arrows, Home/End, Insert/Delete, PgUp/PgDn and F1-F12.
fn poll_serial() {
    while let Some(b) = serial::read_byte() {
        let key = with(|s| {
            if !s.serial_escape.is_empty() || b == 0x1b {
                s.serial_escape.push(b);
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
    // A lone ESC (no sequence followed) is the Escape key.
    let lone_escape = with(|s| {
        let lone = s.serial_escape == [0x1b];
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
    poll_inputs();
    with(|s| s.keys.pop_front()).flatten()
}

unsafe extern "efiapi" fn wait_for_key_notify(event: Event, _ctx: *mut c_void) {
    poll_inputs();
    if with(|s| !s.keys.is_empty()).unwrap_or(false) {
        events::signal(event);
    }
}

unsafe extern "efiapi" fn in_reset(_this: *mut sti::Protocol, _ext: Boolean) -> Status {
    with(|s| s.keys.clear());
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_key_stroke(
    _this: *mut sti::Protocol,
    key: *mut sti::InputKey,
) -> Status {
    if key.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // A key with neither a character nor a scan code (a lone modifier) is not a keystroke for
    // the simple protocol.
    loop {
        match pop_key() {
            Some(k) if k.key.scan_code == 0 && k.key.unicode_char == 0 => continue,
            Some(k) => {
                unsafe { *key = k.key };
                return Status::SUCCESS;
            }
            None => return Status::NOT_READY,
        }
    }
}

unsafe extern "efiapi" fn in_reset_ex(_this: *mut stix::Protocol, _ext: Boolean) -> Status {
    with(|s| s.keys.clear());
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_key_stroke_ex(
    _this: *mut stix::Protocol,
    key: *mut stix::KeyData,
) -> Status {
    if key.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match pop_key() {
        Some(k) => {
            unsafe { *key = k };
            Status::SUCCESS
        }
        None => Status::NOT_READY,
    }
}

unsafe extern "efiapi" fn set_state(
    _this: *mut stix::Protocol,
    toggle: *mut stix::KeyToggleState,
) -> Status {
    if toggle.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let t = unsafe { *toggle };
    with(|s| s.toggle_state = t & !stix::TOGGLE_STATE_VALID);
    Status::SUCCESS
}

unsafe extern "efiapi" fn register_key_notify(
    _this: *mut stix::Protocol,
    _data: *mut stix::KeyData,
    _f: stix::KeyNotifyFunction,
    handle: *mut *mut c_void,
) -> Status {
    // Hot keys are an optional nicety no boot loader depends on; accept and never call.
    if handle.is_null() {
        return Status::INVALID_PARAMETER;
    }
    unsafe { *handle = Box::into_raw(Box::new(0u64)) as *mut c_void };
    Status::SUCCESS
}

unsafe extern "efiapi" fn unregister_key_notify(
    _this: *mut stix::Protocol,
    _handle: *mut c_void,
) -> Status {
    Status::SUCCESS
}

pub fn modifier_state() -> (u32, u8) {
    with(|s| (s.shift_state, s.toggle_state)).unwrap_or((0, 0))
}

pub fn set_modifier_state(shift: u32, toggle: u8) {
    with(|s| {
        s.shift_state = shift;
        s.toggle_state = toggle;
    });
}

/// Bring the console up with the serial terminal only; displays join with [`add_sink`].
pub fn init() {
    STATE.set(Some(State {
        mode: unsafe { *addr_of_mut!(MODE) },
        modes: alloc::vec![(80, 25)],
        sinks: Vec::new(),
        keys: VecDeque::new(),
        serial_escape: Vec::new(),
        shift_state: 0,
        toggle_state: 0,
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
    unsafe {
        IN.wait_for_key = wait;
        IN_EX.wait_for_key_ex = wait_ex;
        OUT.proto.mode = addr_of_mut!(MODE);
        let mut out_h: Handle = null_mut();
        let _ = handles::install_many(
            &mut out_h,
            &[(sto::PROTOCOL_GUID, addr_of_mut!(OUT) as *mut c_void)],
        );
        let mut in_h: Handle = null_mut();
        let _ = handles::install_many(
            &mut in_h,
            &[
                (sti::PROTOCOL_GUID, addr_of_mut!(IN) as *mut c_void),
                (stix::PROTOCOL_GUID, addr_of_mut!(IN_EX) as *mut c_void),
            ],
        );
        let st = &mut *tables::system_table();
        st.console_out_handle = out_h;
        st.con_out = addr_of_mut!(OUT) as *mut sto::Protocol;
        st.standard_error_handle = out_h;
        st.std_err = addr_of_mut!(OUT) as *mut sto::Protocol;
        st.console_in_handle = in_h;
        st.con_in = addr_of_mut!(IN);
    }
    tables::refresh_system_table_crc();
}

/// Drop the displays: the serial terminal alone, at 80x25.
pub fn remove_sinks() {
    with(|s| {
        s.sinks.clear();
        s.modes = alloc::vec![(80, 25)];
        s.mode.max_mode = 1;
        s.mode.mode = 0;
        sync_mode(s);
    });
}

/// Add a display to the console. Its modes replace the serial-only 80x25 list: mode 0 stays
/// 80x25 (every output supports it) and the display's larger modes follow.
pub fn add_sink(sink: Box<dyn TextSink>) {
    with(|s| {
        s.modes = sink.modes();
        s.mode.max_mode = s.modes.len() as i32;
        s.sinks.push(sink);
        let mode = s.modes.len() - 1;
        s.mode.mode = mode as i32;
        for k in s.sinks.iter_mut() {
            k.set_mode(mode);
            k.clear(s.mode.attribute as u8);
            k.flush();
        }
        s.mode.cursor_column = 0;
        s.mode.cursor_row = 0;
        sync_mode(s);
    });
}
