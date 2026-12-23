// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A fake device over a `Vec<u8>` ring, scripted to answer well or badly.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use core::cell::Cell;
use std::vec::Vec;

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Complete each posted chain with its writable length.
    Complete,
    /// Never touch the used ring.
    Never,
    /// Complete with this descriptor index instead of the posted head.
    WithId(u16),
    /// Complete with this length.
    WithLen(u32),
    /// Complete the posted head, then complete it again.
    Twice,
}

struct Fake {
    mem: Vec<u8>,
    layout: Layout,
    answer: Answer,
    seen_avail: u16,
    used_idx: u16,
    notifies: u32,
    resets: u32,
    /// Whether a reset is acknowledged; the device may still write its buffers when not.
    acknowledges: bool,
    /// Advances on every read, so a device that never answers runs out of time.
    clock: Cell<u64>,
    /// Heads the device took from the available ring, in order.
    taken: Vec<u16>,
}

impl Fake {
    fn new(size: u16, answer: Answer) -> Fake {
        let layout = Layout::for_size(size).unwrap();
        Fake {
            mem: std::vec![0; layout.total],
            layout,
            answer,
            seen_avail: 0,
            used_idx: 0,
            notifies: 0,
            resets: 0,
            acknowledges: true,
            clock: Cell::new(0),
            taken: Vec::new(),
        }
    }

    fn u16_at(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.mem[off], self.mem[off + 1]])
    }

    fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap())
    }

    fn writable_len(&self, head: u16) -> u32 {
        let mut total = 0;
        let mut i = head;
        loop {
            let d = 16 * i as usize;
            let flags = self.u16_at(d + 12);
            if flags & DESC_F_WRITE != 0 {
                total += self.u32_at(d + 8);
            }
            if flags & DESC_F_NEXT == 0 {
                return total;
            }
            i = self.u16_at(d + 14);
        }
    }

    fn push_used(&mut self, id: u16, len: u32) {
        let slot = (self.used_idx % self.layout.size) as usize;
        let e = self.layout.used + 4 + 8 * slot;
        self.mem[e..e + 4].copy_from_slice(&(id as u32).to_le_bytes());
        self.mem[e + 4..e + 8].copy_from_slice(&len.to_le_bytes());
        self.used_idx = self.used_idx.wrapping_add(1);
        let idx = self.layout.used + 2;
        self.mem[idx..idx + 2].copy_from_slice(&self.used_idx.to_le_bytes());
    }

    fn serve(&mut self) {
        let avail_idx = self.u16_at(self.layout.avail + 2);
        while self.seen_avail != avail_idx {
            let slot = (self.seen_avail % self.layout.size) as usize;
            let head = self.u16_at(self.layout.avail + 4 + 2 * slot);
            self.seen_avail = self.seen_avail.wrapping_add(1);
            self.taken.push(head);
            let len = self.writable_len(head);
            match self.answer {
                Answer::Complete => self.push_used(head, len),
                Answer::Never => {}
                Answer::WithId(id) => self.push_used(id, len),
                Answer::WithLen(l) => self.push_used(head, l),
                Answer::Twice => {
                    self.push_used(head, len);
                    self.push_used(head, len);
                }
            }
        }
    }
}

impl Device for Fake {
    fn read_u16(&self, off: usize) -> u16 {
        self.u16_at(off)
    }
    fn read_u32(&self, off: usize) -> u32 {
        self.u32_at(off)
    }
    fn write_u16(&mut self, off: usize, v: u16) {
        self.mem[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(&mut self, off: usize, v: u32) {
        self.mem[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(&mut self, off: usize, v: u64) {
        self.mem[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn write_barrier(&self) {}
    fn read_barrier(&self) {}
    fn notify(&mut self, index: u32) {
        assert_eq!(index, 0);
        self.notifies += 1;
        self.serve();
    }
    fn reset(&mut self) -> bool {
        self.resets += 1;
        self.acknowledges
    }
    fn micros(&self) -> u64 {
        let now = self.clock.get();
        self.clock.set(now + 100);
        now
    }
}

/// A request of a 16-byte header the device reads and a 64-byte buffer it writes.
fn blk_like<'a>(header: &'a [u8; 16], data: &'a mut [u8; 64]) -> [Buf<'a>; 2] {
    [Buf::device_reads(header), Buf::device_writes(data)]
}

const TIMEOUT: u64 = 1_000;

#[test]
fn layout_follows_the_specification() {
    let l = Layout::for_size(8).unwrap();
    assert_eq!(l.avail, 128);
    assert_eq!(l.used, (128usize + 6 + 16).next_multiple_of(4));
    assert_eq!(l.total, l.used + 6 + 64);
    // One entry: a 16-byte table, an 8-byte available ring (4-aligned to 24), a 14-byte used ring.
    assert_eq!(Layout::for_size(1).unwrap().total, 38);
    assert!(Layout::for_size(0).is_none());
    assert!(Layout::for_size(3).is_none());
    assert!(Layout::for_size(512).is_none());
    assert_eq!(Layout::for_size(MAX_SIZE).unwrap().size, MAX_SIZE);
}

#[test]
fn pick_rounds_down_and_requires_the_minimum() {
    assert_eq!(Layout::pick(100, 1, 16).unwrap().size, 16);
    assert_eq!(Layout::pick(12, 1, 16).unwrap().size, 8);
    assert_eq!(Layout::pick(0x1_0010, 1, 16).unwrap().size, 16);
    assert_eq!(Layout::pick(u32::MAX, 1, 64).unwrap().size, 64);
    // A device offering fewer descriptors than one request needs is refused, not asserted on.
    assert!(Layout::pick(2, 3, 16).is_none());
    assert!(Layout::pick(3, 3, 16).is_none());
    assert_eq!(Layout::pick(4, 3, 16).unwrap().size, 4);
    assert!(Layout::pick(0, 1, 16).is_none());
}

#[test]
fn a_request_completes_with_the_length_the_device_wrote() {
    let mut dev = Fake::new(8, Answer::Complete);
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Ok(64)
    );
    assert_eq!(dev.taken, [0]);
    assert_eq!(dev.resets, 0);
    assert!(q.is_live());
    // The chain was described in order with the right flags.
    assert_eq!(dev.u32_at(8), 16);
    assert_eq!(dev.u16_at(12), DESC_F_NEXT);
    assert_eq!(dev.u16_at(14), 1);
    assert_eq!(dev.u32_at(16 + 8), 64);
    assert_eq!(dev.u16_at(16 + 12), DESC_F_WRITE);
    // A second request reuses descriptor 0 and the ring advances.
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Ok(64)
    );
    assert_eq!(dev.taken, [0, 0]);
    assert_eq!(q.next_avail, 2);
    assert_eq!(q.last_used, 2);
}

#[test]
fn a_timeout_resets_the_device_and_kills_the_queue() {
    let mut dev = Fake::new(8, Answer::Never);
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Timeout)
    );
    assert_eq!(
        dev.resets, 1,
        "the device was reset before the buffers were returned"
    );
    assert!(!q.is_live());
    let notifies = dev.notifies;
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Dead)
    );
    assert_eq!(q.poll_used(&mut dev), Err(Error::Dead));
    assert_eq!(q.recycle(&mut dev, 0), Err(Error::Dead));
    assert_eq!(
        dev.notifies, notifies,
        "a dead queue never rings the doorbell"
    );
    assert_eq!(dev.resets, 1, "and resets the device once");
}

/// A device that does not acknowledge its reset may still write the request's buffers, which the
/// caller has back once the request returns: it must not return.
#[test]
#[should_panic(expected = "did not acknowledge its reset")]
fn a_request_never_returns_buffers_the_device_may_still_write() {
    let mut dev = Fake::new(8, Answer::Never);
    dev.acknowledges = false;
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    let _ = q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT);
}

#[test]
fn a_used_entry_naming_a_foreign_descriptor_is_malformed() {
    let mut dev = Fake::new(8, Answer::WithId(5));
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Malformed(Malformed::Id(5)))
    );
    assert_eq!(dev.resets, 1);
    assert!(!q.is_live());
}

#[test]
fn a_used_entry_naming_the_chain_tail_is_malformed() {
    // Descriptor 1 is in the chain, but a used entry names the head, never the tail.
    let mut dev = Fake::new(8, Answer::WithId(1));
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Malformed(Malformed::Id(1)))
    );
}

#[test]
fn a_used_entry_with_an_id_above_the_ring_is_malformed() {
    let mut dev = Fake::new(8, Answer::WithId(0x1234));
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert!(matches!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Malformed(Malformed::Id(_)))
    ));
}

#[test]
fn a_length_beyond_the_writable_bytes_is_malformed() {
    let mut dev = Fake::new(8, Answer::WithLen(65));
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Err(Error::Malformed(Malformed::Len(65)))
    );
    assert_eq!(dev.resets, 1);
    // The exact writable length is fine; a short write too.
    let mut dev = Fake::new(8, Answer::WithLen(64));
    let mut q = Queue::new(0, dev.layout);
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Ok(64)
    );
    let mut dev = Fake::new(8, Answer::WithLen(1));
    let mut q = Queue::new(0, dev.layout);
    assert_eq!(
        q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
        Ok(1)
    );
}

#[test]
fn a_request_cannot_exceed_the_ring() {
    let mut dev = Fake::new(2, Answer::Complete);
    let mut q = Queue::new(0, dev.layout);
    let header = [1u8; 16];
    let bufs = [Buf::device_reads(&header); 3];
    assert_eq!(q.request(&mut dev, &bufs, TIMEOUT), Err(Error::BadRequest));
    assert_eq!(q.request(&mut dev, &[], TIMEOUT), Err(Error::BadRequest));
    assert!(q.is_live(), "the caller's mistake is not the device's");
    assert_eq!(dev.notifies, 0);
}

#[test]
fn the_used_index_wraps_past_65535() {
    let mut dev = Fake::new(4, Answer::Complete);
    let mut q = Queue::new(0, dev.layout);
    q.next_avail = 65534;
    q.last_used = 65534;
    dev.seen_avail = 65534;
    dev.used_idx = 65534;
    let idx = dev.layout.used + 2;
    dev.mem[idx..idx + 2].copy_from_slice(&65534u16.to_le_bytes());
    let aidx = dev.layout.avail + 2;
    dev.mem[aidx..aidx + 2].copy_from_slice(&65534u16.to_le_bytes());
    let header = [1u8; 16];
    let mut data = [0u8; 64];
    for _ in 0..5 {
        assert_eq!(
            q.request(&mut dev, &blk_like(&header, &mut data), TIMEOUT),
            Ok(64)
        );
    }
    assert_eq!(q.last_used, 3);
    assert_eq!(dev.used_idx, 3);
}

#[test]
fn receive_buffers_are_polled_and_recycled() {
    let mut dev = Fake::new(4, Answer::Never);
    let mut q = Queue::new(0, dev.layout);
    let events = Vec::leak([[0u8; 8]; 4].to_vec());
    q.post_receive(&mut dev, events).unwrap();
    assert_eq!(dev.taken, [0, 1, 2, 3]);
    assert_eq!(q.poll_used(&mut dev), Ok(None));
    // The device fills 2, then 0.
    dev.push_used(2, 8);
    dev.push_used(0, 8);
    assert_eq!(q.poll_used(&mut dev), Ok(Some((2, 8))));
    assert_eq!(q.poll_used(&mut dev), Ok(Some((0, 8))));
    assert_eq!(q.poll_used(&mut dev), Ok(None));
    // Recycling one the device still holds is the driver's mistake, refused without a reset.
    assert_eq!(q.recycle(&mut dev, 1), Err(Error::BadRequest));
    assert_eq!(q.recycle(&mut dev, 9), Err(Error::BadRequest));
    assert_eq!(dev.resets, 0);
    q.recycle(&mut dev, 2).unwrap();
    q.recycle(&mut dev, 0).unwrap();
    assert_eq!(dev.taken, [0, 1, 2, 3, 2, 0]);
    // Filled again, with a length longer than the 8-byte buffer: malformed.
    dev.push_used(2, 9);
    assert_eq!(
        q.poll_used(&mut dev),
        Err(Error::Malformed(Malformed::Len(9)))
    );
    assert_eq!(dev.resets, 1);
    assert!(!q.is_live());
}

#[test]
fn a_device_completing_a_buffer_it_does_not_hold_is_malformed() {
    let mut dev = Fake::new(4, Answer::Never);
    let mut q = Queue::new(0, dev.layout);
    let events = Vec::leak([[0u8; 8]; 2].to_vec());
    q.post_receive(&mut dev, events).unwrap();
    // Descriptor 3 exists in the ring but was never posted.
    dev.push_used(3, 8);
    assert_eq!(
        q.poll_used(&mut dev),
        Err(Error::Malformed(Malformed::Id(3)))
    );
    assert_eq!(dev.resets, 1);
}

#[test]
fn a_device_completing_the_same_buffer_twice_is_malformed() {
    let mut dev = Fake::new(4, Answer::Twice);
    let mut q = Queue::new(0, dev.layout);
    let events = Vec::leak([[0u8; 8]; 1].to_vec());
    q.post_receive(&mut dev, events).unwrap();
    assert_eq!(q.poll_used(&mut dev), Ok(Some((0, 8))));
    assert_eq!(
        q.poll_used(&mut dev),
        Err(Error::Malformed(Malformed::Id(0)))
    );
}

#[test]
fn shutdown_resets_and_consumes() {
    let mut dev = Fake::new(4, Answer::Complete);
    let q = Queue::new(0, dev.layout);
    assert!(q.shutdown(&mut dev));
    assert_eq!(dev.resets, 1);
}
