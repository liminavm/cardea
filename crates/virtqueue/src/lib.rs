// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Split virtqueues (virtio 1.2 §2.7), driven by polling, for a driver that never has more than
//! it posted in flight.
//!
//! The ring lives in memory the device reads and writes by DMA, so this crate never touches it
//! directly: a [`Device`] gives it the ring's words, the barriers, the doorbell, the reset and the
//! clock, and the firmware implements that trait over its pages and registers. Everything else,
//! which is the part that can be wrong, runs on the host: the layout, the descriptor chains, the
//! indices, what the device is allowed to answer, and what happens when it answers badly.
//!
//! The device is trusted in intent and parsed like anything else. A used entry naming a
//! descriptor the driver did not post, or a length longer than the buffers it could have
//! written, is [`Error::Malformed`]; a request that does not complete in time is
//! [`Error::Timeout`]. Either way the queue resets the device, and the queue is dead: every later
//! call answers [`Error::Dead`] without touching the ring.
//!
//! No DMA lands in memory its lender has back. A request's buffers are lent until it returns, and
//! it panics rather than return while a device that ignored its reset could still write them.
//! Buffers the device fills at its own pace are lent for good ([`Received`]).

#![no_std]

use core::marker::PhantomData;

/// Descriptor flag: the chain continues at `next`.
const DESC_F_NEXT: u16 = 1;
/// Descriptor flag: the device writes this buffer.
const DESC_F_WRITE: u16 = 2;

/// The largest queue this crate drives: it tracks which descriptors the device holds in a
/// fixed bitmap, and the firmware asks for far smaller rings than this.
pub const MAX_SIZE: u16 = 256;

/// The ring's memory and the device behind it, as the queue needs them.
///
/// Reads and writes are of the ring's words at byte offsets from the ring's start; the
/// implementation makes them reach memory (volatile, in the firmware). `write_barrier` orders
/// every earlier write before every later one, `read_barrier` every earlier read before every
/// later one, both against the device (`dmb ish` / `dmb ishld` on arm64).
pub trait Device {
    fn read_u16(&self, off: usize) -> u16;
    fn read_u32(&self, off: usize) -> u32;
    fn write_u16(&mut self, off: usize, v: u16);
    fn write_u32(&mut self, off: usize, v: u32);
    fn write_u64(&mut self, off: usize, v: u64);
    fn write_barrier(&self);
    fn read_barrier(&self);
    /// Tell the device the available ring of queue `index` changed.
    fn notify(&mut self, index: u32);
    /// Reset the device. Once this returns `true` the device has acknowledged and does no
    /// further DMA; `false` means it never did within the implementation's patience.
    fn reset(&mut self) -> bool;
    /// A monotonic microsecond clock.
    fn micros(&self) -> u64;
}

/// Where a queue's three parts sit, in bytes from the start of its memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub size: u16,
    pub avail: usize,
    pub used: usize,
    /// Bytes the ring needs in all.
    pub total: usize,
}

impl Layout {
    /// The layout for a ring of `size` entries (§2.7, with the used ring 4-aligned); None unless
    /// `size` is a power of two in `1..=MAX_SIZE`.
    pub fn for_size(size: u16) -> Option<Layout> {
        if size == 0 || !size.is_power_of_two() || size > MAX_SIZE {
            return None;
        }
        let n = size as usize;
        let desc = 16 * n;
        let avail = desc;
        let used = (avail + 6 + 2 * n).next_multiple_of(4);
        let total = used + 6 + 8 * n;
        Some(Layout {
            size,
            avail,
            used,
            total,
        })
    }

    /// The largest power-of-two size at most `max` and at most what the device allows, if
    /// that is at least `min`.
    pub fn pick(device_max: u32, min: u16, max: u16) -> Option<Layout> {
        let n = u16::try_from(device_max)
            .unwrap_or(u16::MAX)
            .min(max)
            .min(MAX_SIZE);
        if n == 0 || min == 0 {
            return None;
        }
        let n = 1u16 << (15 - n.leading_zeros());
        (n >= min).then(|| Layout::for_size(n)).flatten()
    }
}

/// One buffer of a request. The borrow it was made from lasts as long as the `Buf`, and a
/// request holds its buffers until the device completed it or acknowledged a reset, so the device
/// never writes a buffer its lender has taken back.
#[derive(Clone, Copy)]
pub struct Buf<'a> {
    addr: u64,
    len: u32,
    device_writes: bool,
    borrow: PhantomData<&'a mut [u8]>,
}

impl<'a> Buf<'a> {
    /// `v`'s bytes, for the device to read. The address is the value's own: the caller runs
    /// identity-mapped, so it is also what the device sees.
    pub fn device_reads<T: ?Sized>(v: &'a T) -> Buf<'a> {
        Buf {
            addr: v as *const T as *const u8 as usize as u64,
            len: u32::try_from(core::mem::size_of_val(v)).unwrap_or(u32::MAX),
            device_writes: false,
            borrow: PhantomData,
        }
    }

    /// `v`'s bytes, for the device to fill.
    pub fn device_writes<T: ?Sized>(v: &'a mut T) -> Buf<'a> {
        Buf {
            addr: v as *mut T as *mut u8 as usize as u64,
            len: u32::try_from(core::mem::size_of_val(v)).unwrap_or(u32::MAX),
            device_writes: true,
            borrow: PhantomData,
        }
    }

    pub fn addr(&self) -> u64 {
        self.addr
    }

    pub fn len(&self) -> u32 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_device_written(&self) -> bool {
        self.device_writes
    }
}

/// Buffers lent to the device for good: it may fill any it holds at any moment until it
/// acknowledges a reset, so there is no way to have their memory back, only to read them.
pub struct Received<T: 'static>(&'static mut [T]);

impl<T: Copy> Received<T> {
    /// What buffer `i` holds, if there is one.
    pub fn get(&self, i: u16) -> Option<T> {
        self.0.get(usize::from(i)).copied()
    }
}

/// What the device answered that it must not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// A used entry's descriptor index is not one the device holds.
    Id(u16),
    /// A used entry's length is more than the chain's device-writable bytes.
    Len(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The queue reset its device after an earlier error; it answers nothing any more.
    Dead,
    /// The driver asked for what the ring cannot do: more buffers than descriptors, or
    /// recycling a descriptor the device holds or that does not exist. Its own mistake, so
    /// the device is untouched.
    BadRequest,
    /// The device did not complete the request in time. It has been reset.
    Timeout,
    /// The device answered badly. It has been reset.
    Malformed(Malformed),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Live,
    Dead,
}

/// Whether a used entry is one the driver can accept: the descriptor is one the device holds
/// and the length fits the bytes it could have written.
pub fn accept_used(
    id: u16,
    len: u32,
    size: u16,
    outstanding: bool,
    writable: u32,
) -> Result<(), Malformed> {
    if id >= size || !outstanding {
        return Err(Malformed::Id(id));
    }
    if len > writable {
        return Err(Malformed::Len(len));
    }
    Ok(())
}

/// One split virtqueue. The firmware keeps one per device queue, next to the pages the ring
/// lives in.
pub struct Queue {
    index: u32,
    layout: Layout,
    next_avail: u16,
    last_used: u16,
    /// Descriptors the device currently holds (posted and not yet used).
    outstanding: [u64; (MAX_SIZE / 64) as usize],
    state: State,
}

impl Queue {
    /// A queue over zeroed memory of `layout.total` bytes that the device has been told about.
    pub fn new(index: u32, layout: Layout) -> Queue {
        Queue {
            index,
            layout,
            next_avail: 0,
            last_used: 0,
            outstanding: [0; (MAX_SIZE / 64) as usize],
            state: State::Live,
        }
    }

    pub fn size(&self) -> u16 {
        self.layout.size
    }

    pub fn is_live(&self) -> bool {
        self.state == State::Live
    }

    fn live(&self) -> Result<(), Error> {
        match self.state {
            State::Live => Ok(()),
            State::Dead => Err(Error::Dead),
        }
    }

    fn holds(&self, i: u16) -> bool {
        self.outstanding[(i / 64) as usize] & (1 << (i % 64)) != 0
    }

    fn set_held(&mut self, i: u16, held: bool) {
        let bit = 1u64 << (i % 64);
        let w = &mut self.outstanding[(i / 64) as usize];
        *w = if held { *w | bit } else { *w & !bit };
    }

    /// Reset the device and refuse everything from now on. Returns the error it was given, so
    /// a failing path reads `return self.kill(dev, e)`. Not for a request, whose buffers go
    /// back to their lender: that is [`Queue::fail_request`].
    fn kill(&mut self, dev: &mut impl Device, e: Error) -> Error {
        self.state = State::Dead;
        dev.reset();
        e
    }

    /// [`Queue::kill`] for a request, whose caller has its buffers back when it returns: with a
    /// device that may still write them there is nothing safe to return to.
    fn fail_request(&mut self, dev: &mut impl Device, e: Error) -> Error {
        self.state = State::Dead;
        assert!(
            dev.reset(),
            "a virtio device did not acknowledge its reset ({e:?}) and may still write a request's buffers"
        );
        e
    }

    fn desc_off(&self, i: u16) -> usize {
        16 * i as usize
    }

    fn write_desc(&self, dev: &mut impl Device, i: u16, b: &Buf<'_>, next: Option<u16>) {
        let d = self.desc_off(i);
        let flags = (if next.is_some() { DESC_F_NEXT } else { 0 })
            | (if b.device_writes { DESC_F_WRITE } else { 0 });
        dev.write_u64(d, b.addr);
        dev.write_u32(d + 8, b.len);
        dev.write_u16(d + 12, flags);
        dev.write_u16(d + 14, next.unwrap_or(0));
    }

    /// Hand chain `head` to the device: ring entry, barrier, index, barrier, doorbell.
    fn publish(&mut self, dev: &mut impl Device, head: u16) {
        let slot = (self.next_avail % self.layout.size) as usize;
        dev.write_u16(self.layout.avail + 4 + 2 * slot, head);
        dev.write_barrier();
        self.next_avail = self.next_avail.wrapping_add(1);
        dev.write_u16(self.layout.avail + 2, self.next_avail);
        dev.write_barrier();
        dev.notify(self.index);
    }

    fn used_idx(&self, dev: &impl Device) -> u16 {
        dev.read_u16(self.layout.used + 2)
    }

    /// The next used entry, if the device produced one: (descriptor index, bytes written).
    /// The read barrier keeps the entry's words from being read before the index that
    /// published them.
    fn take_used(&mut self, dev: &impl Device) -> Option<(u16, u32)> {
        if self.used_idx(dev) == self.last_used {
            return None;
        }
        dev.read_barrier();
        let e = self.layout.used + 4 + 8 * (self.last_used % self.layout.size) as usize;
        let id = dev.read_u32(e);
        let len = dev.read_u32(e + 4);
        self.last_used = self.last_used.wrapping_add(1);
        // An id above u16 is out of any ring's range; u16::MAX is too, so it stays malformed.
        Some((u16::try_from(id).unwrap_or(u16::MAX), len))
    }

    /// The device-writable bytes of the chain starting at `head`, from the descriptor table.
    fn writable_bytes(&self, dev: &impl Device, head: u16) -> u32 {
        let mut total = 0u32;
        let mut i = head;
        for _ in 0..self.layout.size {
            let d = self.desc_off(i);
            let flags = dev.read_u16(d + 12);
            if flags & DESC_F_WRITE != 0 {
                total = total.saturating_add(dev.read_u32(d + 8));
            }
            if flags & DESC_F_NEXT == 0 {
                break;
            }
            i = dev.read_u16(d + 14) % self.layout.size;
        }
        total
    }

    /// Submit one request (a chain of `bufs` at descriptors `0..bufs.len()`) and wait up to
    /// `timeout_us` for the device to complete it. Returns the bytes the device wrote. The
    /// buffers stay lent until this returns, and it returns only once the device completed the
    /// request or acknowledged a reset; it panics when the device does neither.
    pub fn request<'a>(
        &mut self,
        dev: &mut impl Device,
        bufs: &[Buf<'a>],
        timeout_us: u64,
    ) -> Result<u32, Error> {
        self.live()?;
        if bufs.is_empty() || bufs.len() > self.layout.size as usize {
            return Err(Error::BadRequest);
        }
        let writable = bufs
            .iter()
            .filter(|b| b.device_writes)
            .fold(0u32, |a, b| a.saturating_add(b.len));
        for (k, b) in bufs.iter().enumerate() {
            let i = k as u16;
            let next = (k + 1 < bufs.len()).then_some(i + 1);
            self.write_desc(dev, i, b, next);
        }
        self.set_held(0, true);
        self.publish(dev, 0);
        let start = dev.micros();
        let (id, len) = loop {
            if let Some(e) = self.take_used(dev) {
                break e;
            }
            if dev.micros().wrapping_sub(start) > timeout_us {
                return Err(self.fail_request(dev, Error::Timeout));
            }
            core::hint::spin_loop();
        };
        if let Err(m) = accept_used(
            id,
            len,
            self.layout.size,
            id == 0 && self.holds(0),
            writable,
        ) {
            return Err(self.fail_request(dev, Error::Malformed(m)));
        }
        self.set_held(0, false);
        Ok(len)
    }

    /// Give the device buffers to fill at its own pace (input events): descriptor `i` is
    /// `bufs[i]`, each its own chain.
    pub fn post_receive<T>(
        &mut self,
        dev: &mut impl Device,
        bufs: &'static mut [T],
    ) -> Result<Received<T>, Error> {
        self.live()?;
        if bufs.len() > self.layout.size as usize {
            return Err(Error::BadRequest);
        }
        for (k, b) in bufs.iter_mut().enumerate() {
            let i = k as u16;
            self.write_desc(dev, i, &Buf::device_writes(b), None);
            self.set_held(i, true);
            self.publish(dev, i);
        }
        Ok(Received(bufs))
    }

    /// A buffer the device has filled since the last call: (descriptor index, bytes written),
    /// or None when there is none yet.
    pub fn poll_used(&mut self, dev: &mut impl Device) -> Result<Option<(u16, u32)>, Error> {
        self.live()?;
        let Some((id, len)) = self.take_used(dev) else {
            return Ok(None);
        };
        let held = id < self.layout.size && self.holds(id);
        let writable = if held {
            self.writable_bytes(dev, id)
        } else {
            0
        };
        if let Err(m) = accept_used(id, len, self.layout.size, held, writable) {
            return Err(self.kill(dev, Error::Malformed(m)));
        }
        self.set_held(id, false);
        Ok(Some((id, len)))
    }

    /// Hand descriptor `i`, already describing its buffer, back to the device.
    pub fn recycle(&mut self, dev: &mut impl Device, i: u16) -> Result<(), Error> {
        self.live()?;
        if i >= self.layout.size || self.holds(i) {
            return Err(Error::BadRequest);
        }
        self.set_held(i, true);
        self.publish(dev, i);
        Ok(())
    }

    /// Reset the device and consume the queue: the OS finds the device as a fresh driver would.
    pub fn shutdown(self, dev: &mut impl Device) -> bool {
        dev.reset()
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A used entry is accepted only for a descriptor the device holds, inside the ring, with a
    /// length the chain's writable bytes can hold.
    #[kani::proof]
    fn used_entries_are_accepted_only_when_sound() {
        let id: u16 = kani::any();
        let len: u32 = kani::any();
        let size: u16 = kani::any();
        let outstanding: bool = kani::any();
        let writable: u32 = kani::any();
        match accept_used(id, len, size, outstanding, writable) {
            Ok(()) => assert!(id < size && outstanding && len <= writable),
            Err(Malformed::Id(i)) => assert!(i == id && (id >= size || !outstanding)),
            Err(Malformed::Len(l)) => assert!(l == len && len > writable),
        }
    }

    /// Every layout keeps the descriptor table, the available ring and the used ring apart and
    /// aligned (16, 2, 4), inside `total`.
    #[kani::proof]
    fn layouts_do_not_overlap() {
        let size: u16 = kani::any();
        if let Some(l) = Layout::for_size(size) {
            let n = l.size as usize;
            assert!(l.size == size);
            assert!(l.avail >= 16 * n);
            assert!(l.used >= l.avail + 6 + 2 * n);
            assert!(l.used % 4 == 0);
            assert!(l.total >= l.used + 6 + 8 * n);
        } else {
            assert!(size == 0 || !size.is_power_of_two() || size > MAX_SIZE);
        }
    }
}
