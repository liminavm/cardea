// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-blk (virtio 1.2 §5.2).

use super::{Buf, Queue, Transport};

const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;

const S_OK: u8 = 0;

/// The most a single request moves: large enough that an initramfs reads in a few dozen round
/// trips, small enough for any device's segment limits.
const MAX_REQUEST: usize = 1 << 20;

#[repr(C)]
struct Header {
    kind: u32,
    reserved: u32,
    sector: u64,
}

pub struct VirtioBlk {
    transport: Transport,
    queue: Queue,
    pub block_size: u32,
    /// Capacity in 512-byte sectors.
    pub sectors: u64,
    pub read_only: bool,
    flush: bool,
}

#[derive(Debug)]
pub struct IoError;

impl VirtioBlk {
    pub fn new(transport: Transport) -> Option<VirtioBlk> {
        let features = transport.negotiate(F_RO | F_BLK_SIZE | F_FLUSH)?;
        let queue = transport.queue(0, 16)?;
        transport.driver_ok();
        let block_size = if features & F_BLK_SIZE != 0 {
            transport.config32(20)
        } else {
            512
        };
        Some(VirtioBlk {
            transport,
            sectors: transport.config64(0),
            block_size: if block_size.is_power_of_two() && block_size >= 512 {
                block_size
            } else {
                512
            },
            read_only: features & F_RO != 0,
            flush: features & F_FLUSH != 0,
            queue,
        })
    }

    pub fn base(&self) -> u64 {
        self.transport.base
    }

    fn rw(&mut self, kind: u32, sector: u64, addr: u64, len: usize) -> Result<(), IoError> {
        let mut done = 0usize;
        while done < len {
            let chunk = (len - done).min(MAX_REQUEST);
            let header = Header {
                kind,
                reserved: 0,
                sector: sector + (done / 512) as u64,
            };
            let mut status = 0xffu8;
            let data = Buf {
                addr: addr + done as u64,
                len: chunk as u32,
                device_writes: kind == T_IN,
            };
            self.queue
                .request(&[Buf::out(&header), data, Buf::inp(&mut status)])
                .map_err(|_| IoError)?;
            if status != S_OK {
                return Err(IoError);
            }
            done += chunk;
        }
        Ok(())
    }

    /// Read `buf.len()` bytes starting at 512-byte sector `sector`.
    pub fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.rw(T_IN, sector, buf.as_mut_ptr() as u64, buf.len())
    }

    pub fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), IoError> {
        if self.read_only {
            return Err(IoError);
        }
        self.rw(T_OUT, sector, buf.as_ptr() as u64, buf.len())
    }

    pub fn flush(&mut self) -> Result<(), IoError> {
        if !self.flush {
            return Ok(());
        }
        let header = Header {
            kind: T_FLUSH,
            reserved: 0,
            sector: 0,
        };
        let mut status = 0xffu8;
        self.queue
            .request(&[Buf::out(&header), Buf::inp(&mut status)])
            .map_err(|_| IoError)?;
        if status == S_OK { Ok(()) } else { Err(IoError) }
    }

    pub fn shutdown(&self) {
        self.transport.reset();
    }
}
