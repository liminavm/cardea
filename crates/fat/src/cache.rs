// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A write-back page cache over the block device, addressed in bytes.
//!
//! Every device request is a round trip to the VMM, so small metadata accesses (FAT entries,
//! directory entries) go through fixed-size pages kept in LRU order, and large data transfers
//! go straight between the device and the caller's buffer in one request per contiguous run.
//! The direct path stays coherent with the cache: a direct read is patched with any cached
//! (possibly dirty) pages it covers, and a direct write refreshes the cached copies it covers.
//!
//! The cache grows a slot at a time up to its capacity; when memory for another slot is not
//! there, it evicts one instead, so once one slot exists no access fails for want of memory.

use alloc::vec::Vec;

use cardea_fallible::{TryVec, try_vec};

use crate::{BlockDevice, Error, IoError};

/// The cache unit when the device's blocks are smaller: amortises a round trip over a few
/// neighbouring sectors, which for FAT and directory entries are usually needed next.
const MIN_PAGE: usize = 4096;

/// The page of a slot that holds none.
const UNMAPPED: u64 = u64::MAX;

struct Slot {
    page: u64,
    /// Allocated for a whole page, so moving the slot to a page of another length (the
    /// device's last) never allocates.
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
            tick: 0,
            unflushed: false,
        }
    }

    pub(crate) fn device_bytes(&self) -> u64 {
        self.device_bytes
    }

    fn check_range(&self, off: u64, len: usize) -> Result<(), Error> {
        match off.checked_add(len as u64) {
            Some(end) if end <= self.device_bytes => Ok(()),
            _ => Err(IoError::OutOfRange.into()),
        }
    }

    fn page_len(&self, page: u64) -> usize {
        let start = page * self.page_size as u64;
        (self.device_bytes - start).min(self.page_size as u64) as usize
    }

    fn find(&self, page: u64) -> Option<usize> {
        self.slots.iter().position(|s| s.page == page)
    }

    /// A new, unmapped slot, if the cache is below capacity and memory allows.
    fn grow(&mut self) -> Option<usize> {
        if self.slots.len() >= self.capacity {
            return None;
        }
        let data = try_vec(0u8, self.page_size).ok()?;
        self.slots
            .try_push(Slot {
                page: UNMAPPED,
                data,
                dirty: false,
                last_used: 0,
            })
            .ok()?;
        Some(self.slots.len() - 1)
    }

    /// The slot holding `page`, loading it unless `overwrite` says the caller is about to
    /// replace the whole page.
    fn slot<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        page: u64,
        overwrite: bool,
    ) -> Result<usize, Error> {
        self.tick += 1;
        if let Some(i) = self.find(page) {
            self.slots[i].last_used = self.tick;
            return Ok(i);
        }
        let len = self.page_len(page);
        let i = match self.grow() {
            Some(i) => i,
            None => {
                // No slot at all only when not even the first could be allocated.
                let (i, _) = self
                    .slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.last_used)
                    .ok_or(Error::OutOfMemory)?;
                if self.slots[i].dirty {
                    self.write_slot(dev, i)?;
                }
                i
            }
        };
        let s = &mut self.slots[i];
        s.page = UNMAPPED;
        // Within the whole page the buffer was allocated for: this never allocates.
        s.data.try_resize(len, 0)?;
        s.page = page;
        s.dirty = false;
        if !overwrite {
            let lba = page * self.page_size as u64 / self.block_size as u64;
            if let Err(e) = dev.read_blocks(lba, &mut self.slots[i].data) {
                // Leave the slot unmapped so a later access retries the read.
                self.slots[i].last_used = 0;
                self.slots[i].page = UNMAPPED;
                return Err(e.into());
            }
        }
        self.slots[i].last_used = self.tick;
        Ok(i)
    }

    fn write_slot<D: BlockDevice + ?Sized>(&mut self, dev: &mut D, i: usize) -> Result<(), Error> {
        let s = &mut self.slots[i];
        let lba = s.page * self.page_size as u64 / self.block_size as u64;
        self.unflushed = true;
        dev.write_blocks(lba, &s.data)?;
        s.dirty = false;
        Ok(())
    }

    pub(crate) fn contains(&self, off: u64) -> bool {
        self.find(off / self.page_size as u64).is_some()
    }

    /// Load the uncached pages of `[off, off + len)` with one device request per stretch of
    /// missing pages, so walking a long FAT costs a few round trips rather than one per page.
    /// At most half the cache is filled, so a prefetch cannot evict its own pages.
    pub(crate) fn prefetch<D: BlockDevice + ?Sized>(
        &mut self,
        dev: &mut D,
        off: u64,
        len: u64,
    ) -> Result<(), Error> {
        let ps = self.page_size as u64;
        let end = off.saturating_add(len).min(self.device_bytes);
        if off >= end {
            return Ok(());
        }
        let last = (end - 1) / ps;
        let mut budget = (self.capacity / 2) as u64;
        let mut page = off / ps;
        while page <= last && budget > 0 {
            if self.find(page).is_some() {
                page += 1;
                budget -= 1;
                continue;
            }
            let mut run_end = page;
            while run_end <= last && run_end - page < budget && self.find(run_end).is_none() {
                run_end += 1;
            }
            let start = page * ps;
            let stop = (run_end * ps).min(self.device_bytes);
            // Without memory for the run, its pages load one at a time as they are read.
            let Ok(mut buf) = try_vec(0u8, (stop - start) as usize) else {
                return Ok(());
            };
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
    ) -> Result<(), Error> {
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
    ) -> Result<(), Error> {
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
    ) -> Result<(), Error> {
        const CHUNK: usize = 64 * 1024;
        // Without memory for a chunk, the range is filled a sector at a time through the
        // cache: more requests, the same result.
        let heap = try_vec(value, CHUNK).ok();
        let sector = [value; 512];
        let chunk: &[u8] = heap.as_deref().unwrap_or(&sector);
        let mut done = 0u64;
        while done < len {
            let n = (len - done).min(chunk.len() as u64) as usize;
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
    ) -> Result<(), Error> {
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
            for s in self
                .slots
                .iter()
                .filter(|s| (first..last).contains(&s.page))
            {
                let o = ((s.page - first) * ps) as usize;
                mid[o..o + s.data.len()].copy_from_slice(&s.data);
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
    ) -> Result<(), Error> {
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
            for s in self
                .slots
                .iter_mut()
                .filter(|s| (first..last).contains(&s.page))
            {
                let o = ((s.page - first) * ps) as usize;
                let n = s.data.len();
                s.data.copy_from_slice(&mid[o..o + n]);
                s.dirty = false;
            }
        }
        let tail_off = off + (head + mid_len) as u64;
        self.write(dev, tail_off, &data[head + mid_len..])
    }

    /// Write back every dirty page, in disk order, then flush the device.
    pub(crate) fn flush<D: BlockDevice + ?Sized>(&mut self, dev: &mut D) -> Result<(), Error> {
        // Sorting in place moves slots, whose indices no caller keeps across calls.
        self.slots.sort_unstable_by_key(|s| s.page);
        for i in 0..self.slots.len() {
            if self.slots[i].dirty {
                self.write_slot(dev, i)?;
            }
        }
        if self.unflushed {
            dev.flush()?;
            self.unflushed = false;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use alloc::vec;

    struct Dev {
        data: Vec<u8>,
        reads: usize,
        writes: usize,
    }

    impl BlockDevice for Dev {
        fn block_size(&self) -> u32 {
            512
        }
        fn num_blocks(&self) -> u64 {
            (self.data.len() / 512) as u64
        }
        fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
            let o = lba as usize * 512;
            buf.copy_from_slice(&self.data[o..o + buf.len()]);
            self.reads += 1;
            Ok(())
        }
        fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
            let o = lba as usize * 512;
            self.data[o..o + buf.len()].copy_from_slice(buf);
            self.writes += 1;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), IoError> {
            Ok(())
        }
    }

    fn dev() -> Dev {
        Dev {
            data: (0..64 * 1024).map(|i| (i / 512) as u8).collect(),
            reads: 0,
            writes: 0,
        }
    }

    #[test]
    fn direct_read_sees_dirty_pages() {
        let mut d = dev();
        let mut c = Cache::new(512, d.num_blocks(), 64 * 1024);
        c.write(&mut d, 5000, b"dirty").unwrap();
        assert_eq!(d.writes, 0);
        let mut buf = vec![0u8; 40000];
        c.read_bulk(&mut d, 100, &mut buf).unwrap();
        assert_eq!(&buf[4900..4905], b"dirty");
        assert_eq!(buf[0], (100 / 512) as u8);
        assert_eq!(buf[39999], (40099 / 512) as u8);
    }

    #[test]
    fn direct_write_refreshes_cached_pages() {
        let mut d = dev();
        let mut c = Cache::new(512, d.num_blocks(), 64 * 1024);
        c.write(&mut d, 8192 + 10, b"old").unwrap();
        let data = vec![0xAB; 3 * 4096];
        c.write_bulk(&mut d, 4096, &data).unwrap();
        let mut b = [0u8; 3];
        c.read(&mut d, 8192 + 10, &mut b).unwrap();
        assert_eq!(b, [0xAB; 3]);
        // The stale dirty copy must not be written back over the direct write.
        c.flush(&mut d).unwrap();
        assert_eq!(&d.data[8192 + 10..8192 + 13], &[0xAB; 3]);
    }

    #[test]
    fn eviction_writes_back_and_bounds_hold() {
        let mut d = Dev {
            data: vec![0; 32 * 4096],
            reads: 0,
            writes: 0,
        };
        let mut c = Cache::new(512, d.num_blocks(), 16 * 4096);
        for p in 0..16u64 {
            c.write(&mut d, p * 4096, &[p as u8 + 100]).unwrap();
        }
        assert_eq!(d.writes, 0);
        // Touching more pages than fit forces the dirty ones out.
        let mut b = [0u8; 1];
        for p in 16..32u64 {
            c.read(&mut d, p * 4096, &mut b).unwrap();
        }
        assert_eq!(d.writes, 16);
        for p in 0..16usize {
            assert_eq!(d.data[p * 4096], p as u8 + 100);
        }
        c.read(&mut d, 0, &mut b).unwrap();
        assert_eq!(b[0], 100);
        assert!(c.read(&mut d, 32 * 4096 - 1, &mut [0u8; 2]).is_err());
        assert!(c.read(&mut d, u64::MAX, &mut b).is_err());
    }

    #[test]
    fn a_slot_that_cannot_be_allocated_is_out_of_memory() {
        let mut d = dev();
        let mut c = Cache::new(512, d.num_blocks(), 64 * 1024);
        // A page no allocation can hold: the first slot is refused, and with none to evict
        // the read reports it.
        c.page_size = isize::MAX as usize + 1;
        assert_eq!(c.read(&mut d, 0, &mut [0u8; 1]), Err(Error::OutOfMemory));
        assert_eq!(d.reads, 0);
    }

    #[test]
    fn prefetch_is_one_request_per_gap() {
        let mut d = dev();
        let mut c = Cache::new(512, d.num_blocks(), 64 * 1024);
        let mut b = [0u8; 1];
        c.read(&mut d, 3 * 4096, &mut b).unwrap();
        let before = d.reads;
        c.prefetch(&mut d, 0, 6 * 4096).unwrap();
        assert_eq!(d.reads - before, 2);
        let before = d.reads;
        for p in 0..6 {
            c.read(&mut d, p * 4096 + 7, &mut b).unwrap();
            assert_eq!(b[0], (p * 8) as u8);
        }
        assert_eq!(d.reads, before);
    }
}
