// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A write-back page cache over the block device, addressed in bytes.
//!
//! Every device request is a round trip to the VMM, so small metadata accesses (FAT entries,
//! directory entries) go through fixed-size pages kept in LRU order, and large data transfers
//! go straight between the device and the caller's buffer in one request per contiguous run.
//! The direct path stays coherent with the cache: a direct read is patched with any cached
//! (possibly dirty) pages it covers, and a direct write refreshes the cached copies it covers.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::{BlockDevice, IoError};

/// The cache unit when the device's blocks are smaller: amortises a round trip over a few
/// neighbouring sectors, which for FAT and directory entries are usually needed next.
const MIN_PAGE: usize = 4096;

struct Slot {
    page: u64,
    data: Vec<u8>,
    dirty: bool,
    last_used: u64,
}

pub(crate) struct Cache {
    page_size: usize,
    block_size: usize,
    device_bytes: u64,
    capacity: usize,
    slots: Vec<Slot>,
    /// page index → slot index
    map: BTreeMap<u64, usize>,
    tick: u64,
    /// Blocks were written since the last device flush.
    unflushed: bool,
}

impl Cache {
    pub(crate) fn new(block_size: u32, num_blocks: u64, cache_bytes: usize) -> Self {
        let block_size = block_size as usize;
        let page_size = block_size.max(MIN_PAGE);
        Cache {
            page_size,
            block_size,
            device_bytes: num_blocks.saturating_mul(block_size as u64),
            capacity: (cache_bytes / page_size).max(16),
            slots: Vec::new(),
            map: BTreeMap::new(),
            tick: 0,
            unflushed: false,
        }
    }

    pub(crate) fn device_bytes(&self) -> u64 {
        self.device_bytes
    }

    fn check_range(&self, off: u64, len: usize) -> Result<(), IoError> {
        match off.checked_add(len as u64) {
            Some(end) if end <= self.device_bytes => Ok(()),
            _ => Err(IoError::OutOfRange),
        }
    }

    fn page_len(&self, page: u64) -> usize {
        let start = page * self.page_size as u64;
        (self.device_bytes - start).min(self.page_size as u64) as usize
    }

    /// The slot holding `page`, loading it unless `overwrite` says the caller is about to
    /// replace the whole page.
    fn slot<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        page: u64,
        overwrite: bool,
    ) -> Result<usize, IoError> {
        self.tick += 1;
        if let Some(&i) = self.map.get(&page) {
            self.slots[i].last_used = self.tick;
            return Ok(i);
        }
        let len = self.page_len(page);
        let i = if self.slots.len() < self.capacity {
            self.slots.push(Slot {
                page,
                data: vec![0; len],
                dirty: false,
                last_used: 0,
            });
            self.slots.len() - 1
        } else {
            let (i, _) = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used)
                .ok_or(IoError::Device)?;
            if self.slots[i].dirty {
                self.write_slot(dev, i)?;
            }
            let old = self.slots[i].page;
            self.map.remove(&old);
            let s = &mut self.slots[i];
            s.page = page;
            s.data.resize(len, 0);
            s.dirty = false;
            i
        };
        if !overwrite {
            let lba = page * self.page_size as u64 / self.block_size as u64;
            if let Err(e) = dev.read_blocks(lba, &mut self.slots[i].data) {
                // Leave the slot unmapped so a later access retries the read.
                self.slots[i].last_used = 0;
                self.slots[i].page = u64::MAX;
                return Err(e);
            }
        }
        self.slots[i].last_used = self.tick;
        self.map.insert(page, i);
        Ok(i)
    }

    fn write_slot<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        i: usize,
    ) -> Result<(), IoError> {
        let s = &mut self.slots[i];
        let lba = s.page * self.page_size as u64 / self.block_size as u64;
        self.unflushed = true;
        dev.write_blocks(lba, &s.data)?;
        s.dirty = false;
        Ok(())
    }

    pub(crate) fn contains(&self, off: u64) -> bool {
        self.map.contains_key(&(off / self.page_size as u64))
    }

    /// Load the uncached pages of `[off, off + len)` with one device request per stretch of
    /// missing pages, so walking a long FAT costs a few round trips rather than one per page.
    /// At most half the cache is filled, so a prefetch cannot evict its own pages.
    pub(crate) fn prefetch<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        len: u64,
    ) -> Result<(), IoError> {
        let ps = self.page_size as u64;
        let end = off.saturating_add(len).min(self.device_bytes);
        if off >= end {
            return Ok(());
        }
        let last = (end - 1) / ps;
        let mut budget = (self.capacity / 2) as u64;
        let mut page = off / ps;
        while page <= last && budget > 0 {
            if self.map.contains_key(&page) {
                page += 1;
                budget -= 1;
                continue;
            }
            let mut run_end = page;
            while run_end <= last && run_end - page < budget && !self.map.contains_key(&run_end) {
                run_end += 1;
            }
            let start = page * ps;
            let stop = (run_end * ps).min(self.device_bytes);
            let mut buf = vec![0u8; (stop - start) as usize];
            dev.read_blocks(start / self.block_size as u64, &mut buf)?;
            for p in page..run_end {
                let i = self.slot(dev, p, true)?;
                let o = ((p - page) * ps) as usize;
                let s = &mut self.slots[i];
                let n = s.data.len();
                s.data.copy_from_slice(&buf[o..o + n]);
            }
            budget -= run_end - page;
            page = run_end;
        }
        Ok(())
    }

    /// Read through the cache: for metadata and the unaligned ends of data transfers.
    pub(crate) fn read<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        buf: &mut [u8],
    ) -> Result<(), IoError> {
        self.check_range(off, buf.len())?;
        let ps = self.page_size as u64;
        let mut done = 0;
        while done < buf.len() {
            let pos = off + done as u64;
            let page = pos / ps;
            let in_page = (pos % ps) as usize;
            let i = self.slot(dev, page, false)?;
            let data = &self.slots[i].data;
            let n = (data.len() - in_page).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&data[in_page..in_page + n]);
            done += n;
        }
        Ok(())
    }

    /// Write through the cache (write-back).
    pub(crate) fn write<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        data: &[u8],
    ) -> Result<(), IoError> {
        self.check_range(off, data.len())?;
        let ps = self.page_size as u64;
        let mut done = 0;
        while done < data.len() {
            let pos = off + done as u64;
            let page = pos / ps;
            let in_page = (pos % ps) as usize;
            let page_len = self.page_len(page);
            let n = (page_len - in_page).min(data.len() - done);
            let whole = in_page == 0 && n == page_len;
            let i = self.slot(dev, page, whole)?;
            let s = &mut self.slots[i];
            s.data[in_page..in_page + n].copy_from_slice(&data[done..done + n]);
            s.dirty = true;
            done += n;
        }
        Ok(())
    }

    /// Fill a range with one byte value, through the cache for partial pages and directly for
    /// whole ones.
    pub(crate) fn fill<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        len: u64,
        value: u8,
    ) -> Result<(), IoError> {
        const CHUNK: usize = 64 * 1024;
        let chunk = vec![value; CHUNK];
        let mut done = 0u64;
        while done < len {
            let n = (len - done).min(CHUNK as u64) as usize;
            self.write_bulk(dev, off + done, &chunk[..n])?;
            done += n as u64;
        }
        Ok(())
    }

    /// The whole pages inside `[off, off + len)`, as a page range, and the byte counts of the
    /// unaligned head and tail around them.
    fn split(&self, off: u64, len: usize) -> Option<(u64, u64, usize, usize)> {
        let ps = self.page_size as u64;
        let end = off + len as u64;
        let first = off.div_ceil(ps);
        let last = end / ps;
        if last <= first {
            return None;
        }
        Some((
            first,
            last,
            (first * ps - off) as usize,
            (end - last * ps) as usize,
        ))
    }

    /// Read a large range: one device request for its page-aligned middle.
    pub(crate) fn read_bulk<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        buf: &mut [u8],
    ) -> Result<(), IoError> {
        self.check_range(off, buf.len())?;
        let Some((first, last, head, tail)) = self.split(off, buf.len()) else {
            return self.read(dev, off, buf);
        };
        let ps = self.page_size as u64;
        let mid_len = buf.len() - head - tail;
        self.read(dev, off, &mut buf[..head])?;
        {
            let mid = &mut buf[head..head + mid_len];
            dev.read_blocks(first * ps / self.block_size as u64, mid)?;
            for (&page, &i) in self.map.range(first..last) {
                let o = ((page - first) * ps) as usize;
                let data = &self.slots[i].data;
                mid[o..o + data.len()].copy_from_slice(data);
            }
        }
        let tail_off = off + (head + mid_len) as u64;
        self.read(dev, tail_off, &mut buf[head + mid_len..])
    }

    /// Write a large range: one device request for its page-aligned middle.
    pub(crate) fn write_bulk<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        data: &[u8],
    ) -> Result<(), IoError> {
        self.check_range(off, data.len())?;
        let Some((first, last, head, tail)) = self.split(off, data.len()) else {
            return self.write(dev, off, data);
        };
        let ps = self.page_size as u64;
        let mid_len = data.len() - head - tail;
        self.write(dev, off, &data[..head])?;
        {
            let mid = &data[head..head + mid_len];
            self.unflushed = true;
            dev.write_blocks(first * ps / self.block_size as u64, mid)?;
            for (&page, &i) in self.map.range(first..last) {
                let o = ((page - first) * ps) as usize;
                let s = &mut self.slots[i];
                let n = s.data.len();
                s.data.copy_from_slice(&mid[o..o + n]);
                s.dirty = false;
            }
        }
        let tail_off = off + (head + mid_len) as u64;
        self.write(dev, tail_off, &data[head + mid_len..])
    }

    /// Write back every dirty page, in disk order, then flush the device.
    pub(crate) fn flush<D: BlockDevice + ?Sized>(&mut self, dev: &mut D) -> Result<(), IoError> {
        let dirty: Vec<usize> = self
            .map
            .values()
            .copied()
            .filter(|&i| self.slots[i].dirty)
            .collect();
        for i in dirty {
            self.write_slot(dev, i)?;
        }
        if self.unflushed {
            dev.flush()?;
            self.unflushed = false;
        }
        Ok(())
    }
}
