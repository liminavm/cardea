// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The virtio-mmio transport (virtio 1.2 §4.2, the non-legacy "version 2" register layout), and
//! the memory and clock a split virtqueue needs; the queue itself is `cardea-virtqueue`, tested
//! on the host against a hostile device.
//!
//! This module is one of the firmware's `unsafe` homes: the ring is memory the device reads and
//! writes by DMA, reached only through the volatile accessors of [`Ring`], and the device's
//! registers only through `mmio`.

pub mod blk;
pub mod gpu;
pub mod input;
pub mod rng;

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

pub use cardea_virtqueue::{Buf, Error, Written};
use cardea_virtqueue::{Device, Layout};
use r_efi::efi;

use crate::{arch, mem, mmio, println};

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

/// How long a request may take before the device is declared broken.
const TIMEOUT_US: u64 = 30_000_000;

/// How long a device may take to acknowledge a reset. A reset that never completes is
/// reported and abandoned rather than waited on forever: it runs on the ExitBootServices path.
const RESET_TIMEOUT_US: u64 = 1_000_000;

#[derive(Clone, Copy)]
pub struct Transport {
    pub base: u64,
}

impl Transport {
    fn r(&self, off: usize) -> u32 {
        mmio::read32(self.base + off as u64)
    }

    fn w(&self, off: usize, v: u32) {
        mmio::write32(self.base + off as u64, v)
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

    /// Reset the device and wait, with patience, for it to acknowledge. Returns whether it did.
    pub fn reset(&self) -> bool {
        self.w(STATUS, 0);
        let start = arch::micros();
        while self.r(STATUS) != 0 {
            if arch::micros().wrapping_sub(start) > RESET_TIMEOUT_US {
                println!(
                    "cardea: virtio device at {:#x} did not acknowledge a reset",
                    self.base
                );
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    /// Reset and negotiate: the device's features intersected with `wanted` (VERSION_1 is always
    /// required). Returns the accepted set.
    pub fn negotiate(&self, wanted: u64) -> Option<u64> {
        if !self.reset() {
            return None;
        }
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
        mmio::read8(self.base + (CONFIG + off) as u64)
    }

    pub fn config32(&self, off: usize) -> u32 {
        mmio::read32(self.base + (CONFIG + off) as u64)
    }

    pub fn config64(&self, off: usize) -> u64 {
        self.config32(off) as u64 | ((self.config32(off + 4) as u64) << 32)
    }

    pub fn write_config8(&self, off: usize, v: u8) {
        mmio::write8(self.base + (CONFIG + off) as u64, v)
    }

    pub fn ack_interrupts(&self) {
        let s = self.r(INTERRUPT_STATUS);
        if s != 0 {
            self.w(INTERRUPT_ACK, s);
        }
    }

    /// Set up queue `index` with between `min` and `max` entries: `min` is what one request of
    /// the driver needs, so a device offering fewer is refused here rather than asserted on
    /// later.
    pub fn queue(&self, index: u32, min: u16, max: u16) -> Option<Queue> {
        self.w(QUEUE_SEL, index);
        if self.r(QUEUE_READY) != 0 {
            return None;
        }
        let layout = Layout::pick(self.r(QUEUE_NUM_MAX), min, max)?;
        let pages = mem::pages_for(layout.total as u64);
        let base =
            mem::allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, pages, 0).ok()?;
        // SAFETY: `pages` fresh pages at `base`, ours until `free_pages`; the ring is zeroed
        // before the device learns its address.
        unsafe { core::ptr::write_bytes(base as *mut u8, 0, (pages * mem::PAGE) as usize) };
        let ring = Ring {
            transport: *self,
            base,
            pages,
        };
        self.w(QUEUE_NUM, layout.size as u32);
        self.w(QUEUE_DESC, base as u32);
        self.w(QUEUE_DESC + 4, (base >> 32) as u32);
        let avail = base + layout.avail as u64;
        self.w(QUEUE_DRIVER, avail as u32);
        self.w(QUEUE_DRIVER + 4, (avail >> 32) as u32);
        let used = base + layout.used as u64;
        self.w(QUEUE_DEVICE, used as u32);
        self.w(QUEUE_DEVICE + 4, (used >> 32) as u32);
        self.w(QUEUE_READY, 1);
        Some(Queue {
            ring,
            queue: cardea_virtqueue::Queue::new(index, layout),
        })
    }
}

/// A ring's pages and the device they belong to, as `cardea-virtqueue` reaches them. Every
/// access to the ring is a volatile load or store of one word: the device reads and writes the
/// same memory.
struct Ring {
    transport: Transport,
    base: u64,
    pages: u64,
}

impl Ring {
    fn at(&self, off: usize) -> u64 {
        self.base + off as u64
    }
}

impl Device for Ring {
    fn read_u16(&self, off: usize) -> u16 {
        // SAFETY: `off` is inside the ring `Layout` sized; the pages are mapped and ours.
        unsafe { read_volatile(self.at(off) as *const u16) }
    }
    fn read_u32(&self, off: usize) -> u32 {
        // SAFETY: as `read_u16`.
        unsafe { read_volatile(self.at(off) as *const u32) }
    }
    fn write_u16(&mut self, off: usize, v: u16) {
        // SAFETY: as `read_u16`.
        unsafe { write_volatile(self.at(off) as *mut u16, v) }
    }
    fn write_u32(&mut self, off: usize, v: u32) {
        // SAFETY: as `read_u16`.
        unsafe { write_volatile(self.at(off) as *mut u32, v) }
    }
    fn write_u64(&mut self, off: usize, v: u64) {
        // SAFETY: as `read_u16`; descriptors are 16-aligned so the address is 8-aligned.
        unsafe { write_volatile(self.at(off) as *mut u64, v) }
    }
    fn write_barrier(&self) {
        fence(Ordering::SeqCst);
    }
    fn read_barrier(&self) {
        fence(Ordering::Acquire);
    }
    fn notify(&mut self, index: u32) {
        self.transport.w(QUEUE_NOTIFY, index);
    }
    fn reset(&mut self) -> bool {
        self.transport.reset()
    }
    fn micros(&self) -> u64 {
        arch::micros()
    }
}

/// One of a device's virtqueues: the ring in its pages and the driver's view of it.
pub struct Queue {
    ring: Ring,
    queue: cardea_virtqueue::Queue,
}

impl Queue {
    pub fn size(&self) -> u16 {
        self.queue.size()
    }

    /// Submit one request and wait for the device to complete it. Returns what the device says
    /// it wrote. Requests are serialised: the firmware never has two in flight on a queue. The
    /// buffers stay lent until this returns, and it returns only once the device completed the
    /// request or was reset, so no DMA lands in them afterwards.
    pub fn request(&mut self, bufs: &[Buf<'_>]) -> Result<Written, Error> {
        let r = self.queue.request(&mut self.ring, bufs, TIMEOUT_US);
        self.ring.transport.ack_interrupts();
        if let Err(e) = r {
            println!(
                "cardea: virtio device at {:#x} failed: {e:?}; it is off",
                self.ring.transport.base
            );
        }
        r
    }

    /// Give the device buffers to fill at its own pace (input events): descriptor `i` is
    /// buffer `i`. The buffers must live as long as the device holds them: until it is reset.
    pub fn post_receive(&mut self, bufs: &[Buf<'_>]) -> Result<(), Error> {
        self.queue.post_receive(&mut self.ring, bufs)
    }

    /// A buffer the device has completed since the last call: (descriptor index, what the
    /// device says it wrote).
    pub fn poll_used(&mut self) -> Result<Option<(u16, Written)>, Error> {
        let r = self.queue.poll_used(&mut self.ring);
        if r.is_ok() {
            self.ring.transport.ack_interrupts();
        }
        r
    }

    /// Hand descriptor `i` (already describing its buffer) back to the device.
    pub fn recycle(&mut self, i: u16) -> Result<(), Error> {
        self.queue.recycle(&mut self.ring, i)
    }

    /// Reset the device so the OS finds it fresh. The ring's pages stay allocated: the OS
    /// takes every boot-services page back at ExitBootServices anyway, and nothing may free
    /// memory a device that ignored its reset could still write.
    pub fn shutdown(self) -> bool {
        let Queue { mut ring, queue } = self;
        queue.shutdown(&mut ring)
    }

    /// Give the ring's pages back after a device that acknowledged its reset.
    pub fn release(self) {
        let Queue { mut ring, queue } = self;
        if queue.shutdown(&mut ring) {
            let _ = mem::free_pages(ring.base, ring.pages);
        }
    }
}
