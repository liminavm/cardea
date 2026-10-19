// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Test doubles behind the `mock` feature: a TIS register file (written from the PC Client
//! Platform TPM Profile's FIFO state machine) and a delay that only counts. The crate's own
//! tests and the fuzz targets drive the TIS driver through them.

#![expect(
    clippy::disallowed_methods,
    reason = "test support: a mock TPM behind the `mock` feature, never in the firmware"
)]
use alloc::vec::Vec;

use crate::tis::{Delay, Mmio, access, reg, sts};

/// What the TPM behind the mock register file does with a command.
pub trait Backend {
    fn execute(&mut self, cmd: &[u8]) -> Vec<u8>;
}

impl<F: FnMut(&[u8]) -> Vec<u8>> Backend for F {
    fn execute(&mut self, cmd: &[u8]) -> Vec<u8> {
        self(cmd)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Ready,
    Reception(Vec<u8>),
    Completion(Vec<u8>, usize),
}

/// Faults the mock can be told to have.
#[derive(Default, Clone, Copy)]
pub struct Faults {
    /// Nothing at the address: every read is all ones.
    pub absent: bool,
    /// The locality is never granted.
    pub never_grant: bool,
    /// `tpmGo` never produces a response.
    pub never_respond: bool,
    /// The response is cut short of its header's size.
    pub short_response: bool,
}

/// A TIS register file at locality 0, with a burst count of at most `burst`.
pub struct MockTis<B: Backend> {
    pub backend: B,
    pub burst: usize,
    pub capacity: usize,
    pub faults: Faults,
    pub active: bool,
    pub phase: Phase,
    /// Every command the backend executed.
    pub executed: Vec<Vec<u8>>,
    /// MMIO accesses, to tell that a refused command never reached the device.
    pub accesses: usize,
}

impl<B: Backend> MockTis<B> {
    pub fn new(backend: B) -> Self {
        MockTis {
            backend,
            burst: 7,
            capacity: 4096,
            faults: Faults::default(),
            active: false,
            phase: Phase::Idle,
            executed: Vec::new(),
            accesses: 0,
        }
    }

    fn expects_more(cmd: &[u8], capacity: usize) -> bool {
        if cmd.len() >= capacity {
            return false;
        }
        cmd.len() < 6 || u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize > cmd.len()
    }

    fn sts(&self) -> u32 {
        let (bits, avail) = match &self.phase {
            Phase::Idle => (0, 0),
            Phase::Ready => (sts::COMMAND_READY, self.capacity),
            Phase::Reception(c) => (
                if Self::expects_more(c, self.capacity) {
                    sts::EXPECT
                } else {
                    0
                },
                self.capacity - c.len(),
            ),
            Phase::Completion(r, read) => {
                let left = r.len() - read;
                (if left > 0 { sts::DATA_AVAIL } else { 0 }, left)
            }
        };
        sts::VALID | bits | ((avail.min(self.burst) as u32) << sts::BURST_SHIFT)
    }

    fn write_sts(&mut self, v: u8) {
        let v = u32::from(v);
        if v & sts::COMMAND_READY != 0 {
            self.phase = Phase::Ready;
        } else if v & sts::GO != 0 {
            if let Phase::Reception(c) = &self.phase
                && !Self::expects_more(c, self.capacity)
                && !self.faults.never_respond
            {
                let c = c.clone();
                let mut r = self.backend.execute(&c);
                self.executed.push(c);
                if self.faults.short_response {
                    r.truncate(r.len().saturating_sub(1));
                }
                self.phase = Phase::Completion(r, 0);
            }
        } else if v & sts::RESPONSE_RETRY != 0
            && let Phase::Completion(_, read) = &mut self.phase
        {
            *read = 0;
        }
    }
}

impl<B: Backend> Mmio for MockTis<B> {
    fn read8(&mut self, offset: usize) -> u8 {
        self.accesses += 1;
        if self.faults.absent {
            return 0xFF;
        }
        match offset {
            reg::ACCESS => {
                access::VALID
                    | if self.active {
                        access::ACTIVE_LOCALITY
                    } else {
                        0
                    }
            }
            _ if !self.active => 0xFF,
            reg::DATA_FIFO => match &mut self.phase {
                Phase::Completion(r, read) if *read < r.len() => {
                    *read += 1;
                    r[*read - 1]
                }
                _ => 0xFF,
            },
            o if (reg::STS..reg::STS + 4).contains(&o) => {
                (self.sts() >> (8 * (o - reg::STS))) as u8
            }
            _ => 0,
        }
    }

    fn write8(&mut self, offset: usize, value: u8) {
        self.accesses += 1;
        if self.faults.absent {
            return;
        }
        match offset {
            reg::ACCESS => {
                if value & access::REQUEST_USE != 0 && !self.faults.never_grant {
                    self.active = true;
                }
                if value & access::ACTIVE_LOCALITY != 0 && self.active {
                    self.active = false;
                    self.phase = Phase::Idle;
                }
            }
            _ if !self.active => {}
            reg::STS => self.write_sts(value),
            reg::DATA_FIFO => {
                if self.phase == Phase::Ready {
                    self.phase = Phase::Reception(Vec::new());
                }
                if let Phase::Reception(c) = &mut self.phase
                    && Self::expects_more(c, self.capacity)
                {
                    c.push(value);
                }
            }
            _ => {}
        }
    }

    fn read32(&mut self, offset: usize) -> u32 {
        u32::from_le_bytes([0, 1, 2, 3].map(|i| self.read8(offset + i)))
    }

    fn write32(&mut self, offset: usize, value: u32) {
        // Only the low byte of the registers the driver writes carries anything.
        self.write8(offset, value as u8);
    }
}

impl<B: Backend> Mmio for &mut MockTis<B> {
    fn read8(&mut self, offset: usize) -> u8 {
        (**self).read8(offset)
    }
    fn write8(&mut self, offset: usize, value: u8) {
        (**self).write8(offset, value)
    }
    fn read32(&mut self, offset: usize) -> u32 {
        (**self).read32(offset)
    }
    fn write32(&mut self, offset: usize, value: u32) {
        (**self).write32(offset, value)
    }
}

/// A delay that does not wait, and adds up how long it was asked to.
#[derive(Default)]
pub struct Clock {
    pub waited_us: u64,
}

impl Delay for Clock {
    fn delay_us(&mut self, us: u32) {
        self.waited_us += u64::from(us);
    }
}

impl Delay for &mut Clock {
    fn delay_us(&mut self, us: u32) {
        self.waited_us += u64::from(us);
    }
}
