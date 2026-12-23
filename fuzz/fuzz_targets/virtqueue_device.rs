// SPDX-License-Identifier: MIT

//! A hostile virtio device on the other side of a split virtqueue: it answers the driver's
//! requests with whatever the fuzzer says (good completions, foreign descriptor indices, long
//! lengths, repeats, silence), while the driver posts, polls and recycles in the order the
//! fuzzer says. The queue must never panic, must reset the device exactly once on the first bad
//! answer, and must answer nothing after that.

#![no_main]

use std::cell::Cell;

use cardea_virtqueue::{Buf, Device, Error, Layout, Queue};
use libfuzzer_sys::fuzz_target;

struct Fake<'a> {
    mem: Vec<u8>,
    layout: Layout,
    script: &'a [u8],
    at: usize,
    seen_avail: u16,
    used_idx: u16,
    resets: u32,
    clock: Cell<u64>,
}

impl Fake<'_> {
    fn next(&mut self) -> u8 {
        let b = self.script.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b
    }

    fn u16_at(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.mem[off], self.mem[off + 1]])
    }

    fn push_used(&mut self, id: u32, len: u32) {
        let slot = (self.used_idx % self.layout.size) as usize;
        let e = self.layout.used + 4 + 8 * slot;
        self.mem[e..e + 4].copy_from_slice(&id.to_le_bytes());
        self.mem[e + 4..e + 8].copy_from_slice(&len.to_le_bytes());
        self.used_idx = self.used_idx.wrapping_add(1);
        let idx = self.layout.used + 2;
        self.mem[idx..idx + 2].copy_from_slice(&self.used_idx.to_le_bytes());
    }

    /// Answer every newly available chain as the script says.
    fn serve(&mut self) {
        let avail_idx = self.u16_at(self.layout.avail + 2);
        let mut budget = 0;
        while self.seen_avail != avail_idx && budget < 512 {
            budget += 1;
            let slot = (self.seen_avail % self.layout.size) as usize;
            let head = self.u16_at(self.layout.avail + 4 + 2 * slot);
            self.seen_avail = self.seen_avail.wrapping_add(1);
            let how = self.next();
            let len = u32::from_le_bytes([self.next(), self.next(), 0, 0]);
            match how % 6 {
                0 | 1 => {
                    let id = head as u32;
                    let l = self.chain_writable(head).min(len);
                    self.push_used(id, l);
                }
                2 => {}
                3 => {
                    let id = u32::from_le_bytes([self.next(), self.next(), 0, 0]);
                    self.push_used(id, len);
                }
                4 => self.push_used(head as u32, len),
                _ => {
                    let l = self.chain_writable(head);
                    self.push_used(head as u32, l);
                    self.push_used(head as u32, l);
                }
            }
        }
    }

    fn chain_writable(&self, head: u16) -> u32 {
        let mut total = 0u32;
        let mut i = head % self.layout.size;
        for _ in 0..self.layout.size {
            let d = 16 * i as usize;
            let flags = self.u16_at(d + 12);
            let len = u32::from_le_bytes(self.mem[d + 8..d + 12].try_into().unwrap());
            if flags & 2 != 0 {
                total = total.saturating_add(len);
            }
            if flags & 1 == 0 {
                break;
            }
            i = self.u16_at(d + 14) % self.layout.size;
        }
        total
    }
}

impl Device for Fake<'_> {
    fn read_u16(&self, off: usize) -> u16 {
        self.u16_at(off)
    }
    fn read_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap())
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
    fn notify(&mut self, _index: u32) {
        self.serve();
    }
    fn reset(&mut self) -> bool {
        self.resets += 1;
        true
    }
    fn micros(&self) -> u64 {
        let now = self.clock.get();
        self.clock.set(now + 1);
        now
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let size = 1u16 << (first % 9);
    let layout = Layout::for_size(size).unwrap();
    let mut dev = Fake {
        mem: vec![0; layout.total],
        layout,
        script: rest,
        at: 0,
        seen_avail: 0,
        used_idx: 0,
        resets: 0,
        clock: Cell::new(0),
    };
    let mut q = Queue::new(0, layout);
    let events = Box::into_raw(vec![[0u8; 8]; size as usize].into_boxed_slice());
    let header = [0u8; 16];
    let mut data_buf = [0u8; 64];
    let mut dead = false;
    let mut posted = false;
    for _ in 0..64 {
        let op = dev.next();
        let r: Result<(), Error> = match op % 4 {
            0 => {
                let n = 1 + (dev.next() % 3) as usize;
                let bufs = [
                    Buf::device_reads(&header),
                    Buf::device_writes(&mut data_buf),
                    Buf::device_reads(&header),
                ];
                q.request(&mut dev, &bufs[..n], 8).map(|_| ())
            }
            1 if !posted => {
                // SAFETY: made below for this run, borrowed only here, and freed after the
                // queue and the fake device, which holds no more than addresses.
                let r = q.post_receive(&mut dev, unsafe { &mut *events }).map(|_| ());
                posted = r.is_ok();
                r
            }
            1 | 2 => q.poll_used(&mut dev).map(|_| ()),
            _ => {
                let i = u16::from_le_bytes([dev.next(), dev.next()]);
                q.recycle(&mut dev, i)
            }
        };
        match r {
            Err(Error::Dead) => assert!(dead, "Dead before anything killed the queue"),
            Err(Error::Timeout | Error::Malformed(_)) => {
                assert!(!dead, "a dead queue answered with a fresh error");
                dead = true;
                assert_eq!(dev.resets, 1, "the first failure resets the device once");
            }
            Err(Error::BadRequest) | Ok(()) => {
                assert!(!dead, "a dead queue did something");
            }
        }
        assert_eq!(q.is_live(), !dead);
        assert_eq!(dev.resets, u32::from(dead));
    }
    // SAFETY: made above; the one borrow of it ended with the call it was lent to.
    drop(unsafe { Box::from_raw(events) });
});
