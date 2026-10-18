// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The virtio-mmio transport (virtio 1.2 §4.2, the non-legacy "version 2" register layout) and
//! split virtqueues (§2.7), driven by polling.

pub mod blk;
pub mod gpu;
pub mod input;
pub mod rng;

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

use r_efi::efi;

use crate::{arch, mem};

const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const DEVICE_ID: usize = 0x008;
const DEVICE_FEATURES: usize = 0x010;
const DEVICE_FEATURES_SEL: usize = 0x014;
const DRIVER_FEATURES: usize = 0x020;
const DRIVER_FEATURES_SEL: usize = 0x024;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM_MAX: usize = 0x034;
const QUEUE_NUM: usize = 0x038;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const INTERRUPT_STATUS: usize = 0x060;
const INTERRUPT_ACK: usize = 0x064;
const STATUS: usize = 0x070;
const QUEUE_DESC: usize = 0x080;
const QUEUE_DRIVER: usize = 0x090;
const QUEUE_DEVICE: usize = 0x0a0;
const CONFIG: usize = 0x100;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const STATUS_FAILED: u32 = 128;

pub const F_VERSION_1: u64 = 1 << 32;

pub const ID_NET: u32 = 1;
pub const ID_BLOCK: u32 = 2;
pub const ID_CONSOLE: u32 = 3;
pub const ID_RNG: u32 = 4;
pub const ID_GPU: u32 = 16;
pub const ID_INPUT: u32 = 18;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

/// How long a request may take before the device is declared broken.
const TIMEOUT_US: u64 = 30_000_000;

#[derive(Clone, Copy)]
pub struct Transport {
    pub base: u64,
}

impl Transport {
    fn r(&self, off: usize) -> u32 {
        unsafe { read_volatile((self.base as usize + off) as *const u32) }
    }

    fn w(&self, off: usize, v: u32) {
        unsafe { write_volatile((self.base as usize + off) as *mut u32, v) }
    }

    /// The device behind a virtio-mmio window, or None for an empty slot or a legacy device.
    pub fn probe(base: u64) -> Option<(Transport, u32)> {
        let t = Transport { base };
        if t.r(MAGIC) != 0x7472_6976 || t.r(VERSION) != 2 {
            return None;
        }
        let id = t.r(DEVICE_ID);
        (id != 0).then_some((t, id))
    }

    pub fn reset(&self) {
        self.w(STATUS, 0);
        while self.r(STATUS) != 0 {
            core::hint::spin_loop();
        }
    }

    /// Reset and negotiate: the device's features intersected with `wanted` (VERSION_1 is always
    /// required). Returns the accepted set.
    pub fn negotiate(&self, wanted: u64) -> Option<u64> {
        self.reset();
        self.w(STATUS, STATUS_ACKNOWLEDGE);
        self.w(STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        self.w(DEVICE_FEATURES_SEL, 0);
        let lo = self.r(DEVICE_FEATURES) as u64;
        self.w(DEVICE_FEATURES_SEL, 1);
        let hi = self.r(DEVICE_FEATURES) as u64;
        let offered = lo | (hi << 32);
        let accepted = offered & (wanted | F_VERSION_1);
        if accepted & F_VERSION_1 == 0 {
            self.w(STATUS, STATUS_FAILED);
            return None;
        }
        self.w(DRIVER_FEATURES_SEL, 0);
        self.w(DRIVER_FEATURES, accepted as u32);
        self.w(DRIVER_FEATURES_SEL, 1);
        self.w(DRIVER_FEATURES, (accepted >> 32) as u32);
        self.w(
            STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
        );
        if self.r(STATUS) & STATUS_FEATURES_OK == 0 {
            self.w(STATUS, STATUS_FAILED);
            return None;
        }
        Some(accepted)
    }

    pub fn driver_ok(&self) {
        self.w(
            STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
    }

    pub fn config8(&self, off: usize) -> u8 {
        unsafe { read_volatile((self.base as usize + CONFIG + off) as *const u8) }
    }

    pub fn config32(&self, off: usize) -> u32 {
        unsafe { read_volatile((self.base as usize + CONFIG + off) as *const u32) }
    }

    pub fn config64(&self, off: usize) -> u64 {
        self.config32(off) as u64 | ((self.config32(off + 4) as u64) << 32)
    }

    pub fn write_config8(&self, off: usize, v: u8) {
        unsafe { write_volatile((self.base as usize + CONFIG + off) as *mut u8, v) }
    }

    pub fn ack_interrupts(&self) {
        let s = self.r(INTERRUPT_STATUS);
        if s != 0 {
            self.w(INTERRUPT_ACK, s);
        }
    }

    /// Set up queue `index` with up to `max` entries.
    pub fn queue(&self, index: u32, max: u16) -> Option<Queue> {
        self.w(QUEUE_SEL, index);
        if self.r(QUEUE_READY) != 0 {
            return None;
        }
        let n = (self.r(QUEUE_NUM_MAX) as u16).min(max);
        if n == 0 {
            return None;
        }
        let n = 1u16 << (15 - n.leading_zeros());
        let desc_bytes = 16 * n as u64;
        let avail_bytes = 6 + 2 * n as u64;
        let used_off = (desc_bytes + avail_bytes).next_multiple_of(4);
        let used_bytes = 6 + 8 * n as u64;
        let total = used_off + used_bytes;
        let mem = mem::allocate_pages(
            efi::ALLOCATE_ANY_PAGES,
            efi::BOOT_SERVICES_DATA,
            mem::pages_for(total),
            0,
        )
        .ok()?;
        unsafe { core::ptr::write_bytes(mem as *mut u8, 0, total as usize) };
        let q = Queue {
            transport: *self,
            index,
            size: n,
            desc: mem,
            avail: mem + desc_bytes,
            used: mem + used_off,
            next_avail: 0,
            last_used: 0,
        };
        self.w(QUEUE_NUM, n as u32);
        self.w(QUEUE_DESC, q.desc as u32);
        self.w(QUEUE_DESC + 4, (q.desc >> 32) as u32);
        self.w(QUEUE_DRIVER, q.avail as u32);
        self.w(QUEUE_DRIVER + 4, (q.avail >> 32) as u32);
        self.w(QUEUE_DEVICE, q.used as u32);
        self.w(QUEUE_DEVICE + 4, (q.used >> 32) as u32);
        self.w(QUEUE_READY, 1);
        Some(q)
    }
}

/// One buffer of a request: guest-physical address (identity-mapped), length, and whether the
/// device writes it.
#[derive(Clone, Copy)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    pub device_writes: bool,
}

impl Buf {
    pub fn out<T: ?Sized>(v: &T) -> Buf {
        Buf {
            addr: v as *const T as *const u8 as u64,
            len: core::mem::size_of_val(v) as u32,
            device_writes: false,
        }
    }

    pub fn inp<T: ?Sized>(v: &mut T) -> Buf {
        Buf {
            addr: v as *mut T as *mut u8 as u64,
            len: core::mem::size_of_val(v) as u32,
            device_writes: true,
        }
    }
}

pub struct Queue {
    transport: Transport,
    index: u32,
    pub size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    next_avail: u16,
    last_used: u16,
}

#[derive(Debug)]
pub struct Timeout;

impl Queue {
    fn write_desc(&self, i: u16, b: &Buf, next: Option<u16>) {
        let d = (self.desc + 16 * i as u64) as *mut u8;
        let flags = (if next.is_some() { DESC_F_NEXT } else { 0 })
            | (if b.device_writes { DESC_F_WRITE } else { 0 });
        unsafe {
            write_volatile(d as *mut u64, b.addr);
            write_volatile(d.add(8) as *mut u32, b.len);
            write_volatile(d.add(12) as *mut u16, flags);
            write_volatile(d.add(14) as *mut u16, next.unwrap_or(0));
        }
    }

    fn used_idx(&self) -> u16 {
        unsafe { read_volatile((self.used + 2) as *const u16) }
    }

    /// Post a descriptor chain starting at descriptor `head` (the chain occupies `head` ..
    /// `head + bufs.len()`).
    fn post_at(&mut self, head: u16, bufs: &[Buf]) {
        for (k, b) in bufs.iter().enumerate() {
            let i = head + k as u16;
            let next = (k + 1 < bufs.len()).then_some(i + 1);
            self.write_desc(i, b, next);
        }
        let slot = self.next_avail % self.size;
        unsafe {
            write_volatile((self.avail + 4 + 2 * slot as u64) as *mut u16, head);
        }
        fence(Ordering::SeqCst);
        self.next_avail = self.next_avail.wrapping_add(1);
        unsafe { write_volatile((self.avail + 2) as *mut u16, self.next_avail) };
        fence(Ordering::SeqCst);
        self.transport.w(QUEUE_NOTIFY, self.index);
    }

    /// Submit one request and wait for the device to complete it. Returns the number of bytes the
    /// device wrote. Requests are serialised: the firmware never has two in flight on a queue.
    pub fn request(&mut self, bufs: &[Buf]) -> Result<u32, Timeout> {
        assert!(bufs.len() <= self.size as usize);
        self.post_at(0, bufs);
        let start = arch::micros();
        loop {
            fence(Ordering::SeqCst);
            if self.used_idx() != self.last_used {
                break;
            }
            if arch::micros() - start > TIMEOUT_US {
                return Err(Timeout);
            }
            core::hint::spin_loop();
        }
        let slot = self.last_used % self.size;
        let len = unsafe { read_volatile((self.used + 4 + 8 * slot as u64 + 4) as *const u32) };
        self.last_used = self.last_used.wrapping_add(1);
        self.transport.ack_interrupts();
        Ok(len)
    }

    /// Give the device `count` device-writable buffers to fill at its own pace (input events):
    /// descriptor `i` is buffer `i`.
    pub fn post_receive(&mut self, bufs: &[Buf]) {
        for (i, b) in bufs.iter().enumerate() {
            self.post_at(i as u16, core::slice::from_ref(b));
        }
    }

    /// A buffer the device has completed since the last call: (descriptor index, length).
    pub fn poll_used(&mut self) -> Option<(u16, u32)> {
        fence(Ordering::SeqCst);
        if self.used_idx() == self.last_used {
            return None;
        }
        let slot = self.last_used % self.size;
        let e = self.used + 4 + 8 * slot as u64;
        let id = unsafe { read_volatile(e as *const u32) } as u16;
        let len = unsafe { read_volatile((e + 4) as *const u32) };
        self.last_used = self.last_used.wrapping_add(1);
        self.transport.ack_interrupts();
        Some((id, len))
    }

    /// Hand descriptor `i` (already describing its buffer) back to the device.
    pub fn recycle(&mut self, i: u16) {
        let slot = self.next_avail % self.size;
        unsafe { write_volatile((self.avail + 4 + 2 * slot as u64) as *mut u16, i) };
        fence(Ordering::SeqCst);
        self.next_avail = self.next_avail.wrapping_add(1);
        unsafe { write_volatile((self.avail + 2) as *mut u16, self.next_avail) };
        fence(Ordering::SeqCst);
        self.transport.w(QUEUE_NOTIFY, self.index);
    }
}
