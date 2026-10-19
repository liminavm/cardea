// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-blk (virtio 1.2 §5.2).

#![forbid(unsafe_code)]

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

/// The largest logical block accepted from a device. Every bounce buffer the block layer and
/// the partition scanner allocate is one block, so this bounds those allocations; and a block
/// must fit in one request.
const MAX_BLOCK_SIZE: u32 = 64 * 1024;

/// A read or write is a header, one data segment and a status byte.
const DESCRIPTORS_PER_REQUEST: u16 = 3;

#[repr(C)]
struct Header {
    kind: u32,
    reserved: u32,
    sector: u64,
}

pub struct VirtioBlk {
    transport: Transport,
    /// None once the device was reset for the OS.
    queue: Option<Queue>,
    pub block_size: u32,
    /// Capacity in 512-byte sectors.
    pub sectors: u64,
    pub read_only: bool,
    flush: bool,
}

#[derive(Debug)]
pub struct IoError;

/// A logical block size the driver accepts, as edk2's VirtioBlkDxe does: whole 512-byte
/// sectors, and a capacity of whole blocks; bounded besides.
fn usable_block_size(block_size: u32, sectors: u64) -> Option<u32> {
    if block_size == 0 || !block_size.is_multiple_of(512) || block_size > MAX_BLOCK_SIZE {
        return None;
    }
    if !sectors.is_multiple_of((block_size / 512) as u64) {
        return None;
    }
    Some(block_size)
}

impl VirtioBlk {
    pub fn new(transport: Transport) -> Option<VirtioBlk> {
        let features = transport.negotiate(F_RO | F_BLK_SIZE | F_FLUSH)?;
        let queue = transport.queue(0, DESCRIPTORS_PER_REQUEST, 16)?;
        transport.driver_ok();
        let sectors = transport.config64(0);
        let block_size = if features & F_BLK_SIZE != 0 {
            transport.config32(20)
        } else {
            512
        };
        let Some(block_size) = usable_block_size(block_size, sectors) else {
            transport.reset();
            return None;
        };
        Some(VirtioBlk {
            transport,
            sectors,
            block_size,
            read_only: features & F_RO != 0,
            flush: features & F_FLUSH != 0,
            queue: Some(queue),
        })
    }

    pub fn base(&self) -> u64 {
        self.transport.base
    }

    fn rw(&mut self, kind: u32, sector: u64, addr: u64, len: usize) -> Result<(), IoError> {
        // The device transfers whole sectors (virtio 1.2 §5.2.6): anything else is a caller's
        // mistake, refused here rather than sent.
        if !len.is_multiple_of(512) {
            return Err(IoError);
        }
        let queue = self.queue.as_mut().ok_or(IoError)?;
        let mut done = 0usize;
        while done < len {
            let chunk = (len - done).min(MAX_REQUEST);
            let header = Header {
                kind,
                reserved: 0,
                sector: sector.checked_add((done / 512) as u64).ok_or(IoError)?,
            };
            let mut status = 0xffu8;
            let data = Buf::raw(addr + done as u64, chunk as u32, kind == T_IN);
            queue
                .request(&[
                    Buf::device_reads(&header),
                    data,
                    Buf::device_writes(&mut status),
                ])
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
        let queue = self.queue.as_mut().ok_or(IoError)?;
        let header = Header {
            kind: T_FLUSH,
            reserved: 0,
            sector: 0,
        };
        let mut status = 0xffu8;
        queue
            .request(&[Buf::device_reads(&header), Buf::device_writes(&mut status)])
            .map_err(|_| IoError)?;
        if status == S_OK { Ok(()) } else { Err(IoError) }
    }

    /// Reset the device for the OS; every later request is an error.
    pub fn shutdown(&mut self) {
        match self.queue.take() {
            Some(q) => {
                q.shutdown();
            }
            None => {
                self.transport.reset();
            }
        }
    }
}
