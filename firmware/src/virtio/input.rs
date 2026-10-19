// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-input keyboards (virtio 1.2 §5.8) as console input, with a US layout.
//!
//! The devices are reset at ExitBootServices: the host hands keyboard input to the guest's USB
//! HID gadget until the OS's virtio-input driver takes over, and a firmware still holding the
//! device would keep the events.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use super::{Buf, Queue, Transport};
use crate::console;
use crate::sync::Global;

const CFG_EV_BITS: u8 = 0x11;
const EV_KEY: u16 = 1;
const KEY_A: u16 = 30;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Event {
    kind: u16,
    code: u16,
    value: u32,
}

/// One keyboard: its queue and the event buffers the device fills. The buffers live with the
/// queue and the keyboard is never dropped before its device is reset, which is what the
/// device needs of them.
struct Keyboard {
    queue: Queue,
    events: Vec<Event>,
}

static KEYBOARDS: Global<Vec<Keyboard>> = Global::new(Vec::new());

const RIGHT_SHIFT: u32 = 0x01;
const LEFT_SHIFT: u32 = 0x02;
const RIGHT_CONTROL: u32 = 0x04;
const LEFT_CONTROL: u32 = 0x08;
const RIGHT_ALT: u32 = 0x10;
const LEFT_ALT: u32 = 0x20;
const RIGHT_LOGO: u32 = 0x40;
const LEFT_LOGO: u32 = 0x80;
const CAPS_LOCK: u8 = 0x04;

fn has_keys(t: &Transport) -> bool {
    t.write_config8(0, CFG_EV_BITS);
    t.write_config8(1, EV_KEY as u8);
    let size = t.config8(2) as u16;
    let byte = KEY_A / 8;
    size > byte && t.config8(8 + byte as usize) & (1 << (KEY_A % 8)) != 0
}

#[expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "boot-time: devices are added before any image runs"
)]
pub fn add(t: Transport) {
    if t.negotiate(0).is_none() {
        return;
    }
    if !has_keys(&t) {
        t.reset();
        return;
    }
    let Some(mut queue) = t.queue(0, 1, 64) else {
        t.reset();
        return;
    };
    t.driver_ok();
    let mut events = alloc::vec![Event::default(); queue.size() as usize];
    let bufs: Vec<Buf<'_>> = events.iter_mut().map(Buf::device_writes).collect();
    if queue.post_receive(&bufs).is_err() {
        queue.shutdown();
        return;
    }
    drop(bufs);
    KEYBOARDS.with(|k| k.push(Keyboard { queue, events }));
}

fn modifier(code: u16) -> u32 {
    match code {
        42 => LEFT_SHIFT,
        54 => RIGHT_SHIFT,
        29 => LEFT_CONTROL,
        97 => RIGHT_CONTROL,
        56 => LEFT_ALT,
        100 => RIGHT_ALT,
        125 => LEFT_LOGO,
        126 => RIGHT_LOGO,
        _ => 0,
    }
}

const PLAIN: &[u8; 58] =
    b"\0\x1b1234567890-=\x08\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFTED: &[u8; 58] =
    b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\r\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

/// A Linux key code as (EFI scan code, character).
fn translate(code: u16, shift: bool, caps: bool) -> Option<(u16, u16)> {
    use console::*;
    let scan = match code {
        1 => return Some((SCAN_ESC, 0)),
        59..=68 => SCAN_F1 + (code - 59),
        87 => SCAN_F1 + 10,
        88 => SCAN_F1 + 11,
        102 => SCAN_HOME,
        103 => SCAN_UP,
        104 => SCAN_PAGE_UP,
        105 => SCAN_LEFT,
        106 => SCAN_RIGHT,
        107 => SCAN_END,
        108 => SCAN_DOWN,
        109 => SCAN_PAGE_DOWN,
        110 => SCAN_INSERT,
        111 => SCAN_DELETE,
        96 => return Some((0, 0x0d)),
        98 => return Some((0, b'/' as u16)),
        _ => 0,
    };
    if scan != 0 {
        return Some((scan, 0));
    }
    let c = *PLAIN.get(code as usize)?;
    if c == 0 {
        return None;
    }
    let letter = c.is_ascii_lowercase();
    let upper = if letter { shift ^ caps } else { shift };
    let ch = if upper { SHIFTED[code as usize] } else { c };
    Some((0, ch as u16))
}

fn key(code: u16, value: u32) {
    let (mut shift, mut toggle) = console::modifier_state();
    let m = modifier(code);
    if m != 0 {
        if value == 0 {
            shift &= !m;
        } else {
            shift |= m;
        }
        console::set_modifier_state(shift, toggle);
        return;
    }
    if value == 0 {
        return;
    }
    if code == 58 {
        toggle ^= CAPS_LOCK;
        console::set_modifier_state(shift, toggle);
        return;
    }
    let shifted = shift & (LEFT_SHIFT | RIGHT_SHIFT) != 0;
    if let Some((scan, ch)) = translate(code, shifted, toggle & CAPS_LOCK != 0) {
        console::push_key(scan, ch, shift, toggle);
    }
}

/// Drain the keyboards' event queues into the console. A completion shorter than an event
/// carries none (the buffer still holds the previous one); a device that answers badly has
/// been reset by the queue and is skipped from then on.
pub fn poll() {
    // The events are taken under the keyboards' lock and handed to the console after it, a batch
    // at a time, with no heap: an image may poll with no memory left.
    loop {
        let mut pressed = [(0u16, 0u32); 64];
        let mut n = 0;
        KEYBOARDS.with(|ks| {
            for k in ks.iter_mut() {
                while n < pressed.len() {
                    let Ok(Some((i, len))) = k.queue.poll_used() else {
                        break;
                    };
                    if len as usize >= core::mem::size_of::<Event>()
                        && let Some(e) = k.events.get(i as usize).copied()
                        && e.kind == EV_KEY
                    {
                        pressed[n] = (e.code, e.value);
                        n += 1;
                    }
                    if k.queue.recycle(i).is_err() {
                        break;
                    }
                }
            }
        });
        for &(code, value) in &pressed[..n] {
            key(code, value);
        }
        if n < pressed.len() {
            break;
        }
    }
}

pub fn shutdown() {
    KEYBOARDS.with(|ks| {
        for k in ks.drain(..) {
            k.queue.shutdown();
        }
    });
}
