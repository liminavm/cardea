// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The volume: the device, its cache and layout, and the File Allocation Table itself
//! (FAT specification §4): entry access for all three widths, cluster chains walked with a
//! bound so a cyclic chain is an error rather than a hang, allocation and freeing with every
//! FAT copy kept identical, and the FAT32 FSInfo hints (§5).

use alloc::vec::Vec;

use cardea_fallible::{OutOfMemory, TryVec};

use crate::bpb::Layout;
use crate::cache::Cache;
use crate::{BlockDevice, Error, FatType, Result};

/// A run of physically contiguous clusters within a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    /// Index of the run's first cluster within the chain.
    pub index: u32,
    pub cluster: u32,
    pub len: u32,
}

/// Map a chain index to its cluster.
pub(crate) fn cluster_at(extents: &[Extent], index: u32) -> Option<(u32, u32)> {
    let i = extents.partition_point(|e| e.index + e.len <= index);
    let e = extents.get(i)?;
    if index < e.index {
        return None;
    }
    let skip = index - e.index;
    // (cluster, clusters left in this run from it)
    Some((e.cluster + skip, e.len - skip))
}

pub(crate) fn chain_len(extents: &[Extent]) -> u32 {
    extents.last().map_or(0, |e| e.index + e.len)
}

pub(crate) fn push_cluster(
    extents: &mut Vec<Extent>,
    cluster: u32,
) -> core::result::Result<(), OutOfMemory> {
    let index = chain_len(extents);
    if let Some(last) = extents.last_mut()
        && last.cluster.checked_add(last.len) == Some(cluster)
    {
        last.len += 1;
        return Ok(());
    }
    extents.try_push(Extent {
        index,
        cluster,
        len: 1,
    })
}

/// The most runs a chain may be split into before it is refused as corrupt: 12 MiB of
/// `Extent`s. A maximally fragmented 60 MiB initramfs on 512-byte clusters is ~122k runs,
/// so this leaves eight times that; real chains are mostly a handful of runs.
pub(crate) const MAX_EXTENTS: usize = 1 << 20;

/// A cluster chain as walked: its runs, and whether the walk reached the end-of-chain mark
/// (`false` when it stopped at the caller's bound with the chain going on).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chain {
    pub extents: Vec<Extent>,
    pub complete: bool,
}

impl Chain {
    pub(crate) fn empty() -> Self {
        Chain {
            extents: Vec::new(),
            complete: true,
        }
    }
}

/// Keep the first `n` clusters of a chain.
pub(crate) fn truncate_extents(extents: &mut Vec<Extent>, n: u32) {
    extents.retain(|e| e.index < n);
    if let Some(last) = extents.last_mut()
        && last.index + last.len > n
    {
        last.len = n - last.index;
    }
}

const FSINFO_LEAD: u32 = 0x4161_5252;
const FSINFO_STRUCT: u32 = 0x6141_7272;
const FSINFO_TRAIL: u32 = 0xAA55_0000;

pub(crate) struct Volume<D> {
    pub dev: D,
    pub cache: Cache,
    pub layout: Layout,
    /// Exact free-cluster count when known.
    pub free_count: Option<u32>,
    /// Where the next allocation starts looking.
    pub next_free: u32,
    pub fsinfo_dirty: bool,
}

impl<D: BlockDevice> Volume<D> {
    pub(crate) fn new(dev: D, cache: Cache, layout: Layout) -> Result<Self> {
        let mut v = Volume {
            dev,
            cache,
            layout,
            free_count: None,
            next_free: 2,
            fsinfo_dirty: false,
        };
        if let Some(off) = v.layout.fsinfo_offset {
            let mut s = [0u8; 512];
            v.cache.read(&mut v.dev, off, &mut s)?;
            let rd = |o: usize| u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]);
            if rd(0) == FSINFO_LEAD && rd(484) == FSINFO_STRUCT && rd(508) == FSINFO_TRAIL {
                // The free count is only a hint, and one the volume may have written
                // wrongly; the table is the truth, so the count comes from a scan (as edk2's
                // FatPkg computes it). Only the next-free hint is taken.
                let next = rd(492);
                if v.layout.is_valid_cluster(next) {
                    v.next_free = next;
                }
            } else {
                v.layout.fsinfo_offset = None;
            }
        }
        Ok(v)
    }

    fn eoc(&self) -> u32 {
        match self.layout.fat_type {
            FatType::Fat12 => 0xFFF,
            FatType::Fat16 => 0xFFFF,
            FatType::Fat32 => 0x0FFF_FFFF,
        }
    }

    fn is_eoc(&self, v: u32) -> bool {
        match self.layout.fat_type {
            FatType::Fat12 => v >= 0xFF8,
            FatType::Fat16 => v >= 0xFFF8,
            FatType::Fat32 => v >= 0x0FFF_FFF8,
        }
    }

    fn entry_offset(&self, fat: u8, c: u32) -> u64 {
        let within = match self.layout.fat_type {
            FatType::Fat12 => c as u64 * 3 / 2,
            FatType::Fat16 => c as u64 * 2,
            FatType::Fat32 => c as u64 * 4,
        };
        self.layout.fat_offset + fat as u64 * self.layout.fat_size + within
    }

    fn read_fat(&self) -> u8 {
        self.layout.active_fat.unwrap_or(0)
    }

    /// Read FAT bytes, prefetching ahead on a miss: chains and scans run forward.
    fn fat_read(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        const AHEAD: u64 = 128 * 1024;
        if !self.cache.contains(off) {
            let fat_end =
                self.layout.fat_offset + (self.read_fat() as u64 + 1) * self.layout.fat_size;
            let len = fat_end.saturating_sub(off).min(AHEAD);
            self.cache.prefetch(&mut self.dev, off, len)?;
        }
        self.cache.read(&mut self.dev, off, buf)
    }

    /// The raw FAT entry for cluster `c`.
    pub(crate) fn fat_get(&mut self, c: u32) -> Result<u32> {
        let off = self.entry_offset(self.read_fat(), c);
        Ok(match self.layout.fat_type {
            FatType::Fat12 => {
                let mut b = [0u8; 2];
                self.fat_read(off, &mut b)?;
                let v = u16::from_le_bytes(b) as u32;
                if c & 1 == 1 { v >> 4 } else { v & 0xFFF }
            }
            FatType::Fat16 => {
                let mut b = [0u8; 2];
                self.fat_read(off, &mut b)?;
                u16::from_le_bytes(b) as u32
            }
            FatType::Fat32 => {
                let mut b = [0u8; 4];
                self.fat_read(off, &mut b)?;
                u32::from_le_bytes(b) & 0x0FFF_FFFF
            }
        })
    }

    /// Set the FAT entry for `c` in every FAT copy in use.
    pub(crate) fn fat_set(&mut self, c: u32, value: u32) -> Result<()> {
        let fats = match self.layout.active_fat {
            Some(a) => a..a + 1,
            None => 0..self.layout.num_fats,
        };
        for fat in fats {
            let off = self.entry_offset(fat, c);
            match self.layout.fat_type {
                FatType::Fat12 => {
                    let mut b = [0u8; 2];
                    self.cache.read(&mut self.dev, off, &mut b)?;
                    let mut v = u16::from_le_bytes(b);
                    v = if c & 1 == 1 {
                        (v & 0x000F) | ((value as u16 & 0xFFF) << 4)
                    } else {
                        (v & 0xF000) | (value as u16 & 0xFFF)
                    };
                    self.cache.write(&mut self.dev, off, &v.to_le_bytes())?;
                }
                FatType::Fat16 => {
                    self.cache
                        .write(&mut self.dev, off, &(value as u16).to_le_bytes())?;
                }
                FatType::Fat32 => {
                    // The top four bits are reserved and must be preserved.
                    let mut b = [0u8; 4];
                    self.cache.read(&mut self.dev, off, &mut b)?;
                    let old = u32::from_le_bytes(b);
                    let v = (old & 0xF000_0000) | (value & 0x0FFF_FFFF);
                    self.cache.write(&mut self.dev, off, &v.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }

    /// The cluster after `c`, or `None` at the end of the chain.
    pub(crate) fn next(&mut self, c: u32) -> Result<Option<u32>> {
        let v = self.fat_get(c)?;
        if self.is_eoc(v) {
            Ok(None)
        } else if self.layout.is_valid_cluster(v) {
            Ok(Some(v))
        } else {
            // Free, bad (…F7), reserved, or past the last cluster: not a valid link.
            Err(Error::Corrupt)
        }
    }

    /// The runs of the chain starting at `first` (empty for cluster 0), walking at most
    /// `limit` clusters: what the caller will address, so a hostile chain costs no more than
    /// the file it claims to be. The walk is bounded in memory by `MAX_EXTENTS`, and a cycle
    /// is found by Brent's algorithm within a few times its length, whatever the bound.
    pub(crate) fn extents(&mut self, first: u32, limit: u32) -> Result<Chain> {
        let mut chain = Chain::empty();
        if first == 0 {
            return Ok(chain);
        }
        if !self.layout.is_valid_cluster(first) {
            return Err(Error::Corrupt);
        }
        let mut c = first;
        let mut walked = 0u32;
        // Brent: the tortoise sits at the last power-of-two step; the hare is `c`'s link.
        let (mut tortoise, mut power, mut lam) = (first, 1u32, 1u32);
        loop {
            if walked == limit {
                chain.complete = false;
                return Ok(chain);
            }
            push_cluster(&mut chain.extents, c)?;
            if chain.extents.len() > MAX_EXTENTS {
                // Too fragmented to address with a bounded table.
                return Err(Error::Corrupt);
            }
            walked += 1;
            let Some(n) = self.next(c)? else {
                return Ok(chain);
            };
            if n == tortoise {
                return Err(Error::Corrupt);
            }
            if lam == power {
                tortoise = n;
                power = power.saturating_mul(2);
                lam = 0;
            }
            lam += 1;
            c = n;
        }
    }

    /// Visit FAT entries `from..to` in order, reading the table a page at a time; stop early
    /// when `f` returns `true`.
    fn scan(&mut self, from: u32, to: u32, mut f: impl FnMut(u32, u32) -> bool) -> Result<()> {
        if self.layout.fat_type == FatType::Fat12 {
            for c in from..to {
                let v = self.fat_get(c)?;
                if f(c, v) {
                    break;
                }
            }
            return Ok(());
        }
        let width = if self.layout.fat_type == FatType::Fat16 {
            2
        } else {
            4
        };
        let mut buf = [0u8; 4096];
        let per = (buf.len() / width) as u32;
        let mut c = from;
        while c < to {
            let n = per.min(to - c);
            let off = self.entry_offset(self.read_fat(), c);
            let bytes = &mut buf[..n as usize * width];
            self.fat_read(off, bytes)?;
            for (i, e) in bytes.chunks_exact(width).enumerate() {
                let v = if width == 2 {
                    u16::from_le_bytes([e[0], e[1]]) as u32
                } else {
                    u32::from_le_bytes([e[0], e[1], e[2], e[3]]) & 0x0FFF_FFFF
                };
                if f(c + i as u32, v) {
                    return Ok(());
                }
            }
            c += n;
        }
        Ok(())
    }

    pub(crate) fn free_clusters(&mut self) -> Result<u32> {
        if let Some(n) = self.free_count {
            return Ok(n);
        }
        let mut n = 0;
        let end = self.layout.max_cluster() + 1;
        self.scan(2, end, |_, v| {
            if v == 0 {
                n += 1;
            }
            false
        })?;
        self.free_count = Some(n);
        Ok(n)
    }

    /// Allocate `n` clusters as one chain and link it after `after` (the current last
    /// cluster of a chain), preferring the clusters right after it so files stay contiguous.
    /// Nothing is changed if there are not enough free clusters, or not enough memory to list
    /// them: the table is written only once all are found.
    pub(crate) fn allocate(&mut self, n: u32, after: Option<u32>) -> Result<Vec<u32>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if let Some(free) = self.free_count
            && free < n
        {
            return Err(Error::VolumeFull);
        }
        let end = self.layout.max_cluster() + 1;
        let mut found: Vec<u32> = Vec::new();
        let start = match after {
            Some(a) if a + 1 < end => a + 1,
            _ => self.next_free.clamp(2, end - 1),
        };
        let want = n as usize;
        let mut oom = false;
        for (from, to) in [(start, end), (2, start)] {
            if found.len() == want || oom {
                break;
            }
            self.scan(from, to, |c, v| {
                if v == 0 && found.try_push(c).is_err() {
                    oom = true;
                }
                oom || found.len() == want
            })?;
        }
        if oom {
            return Err(Error::OutOfMemory);
        }
        if found.len() < want {
            return Err(Error::VolumeFull);
        }
        let eoc = self.eoc();
        for i in 0..found.len() {
            let v = found.get(i + 1).copied().unwrap_or(eoc);
            self.fat_set(found[i], v)?;
        }
        if let Some(a) = after {
            self.fat_set(a, found[0])?;
        }
        if let Some(free) = self.free_count.as_mut() {
            *free -= n;
        }
        let last = found[found.len() - 1];
        self.next_free = if last + 1 < end { last + 1 } else { 2 };
        self.fsinfo_dirty = true;
        Ok(found)
    }

    /// Free the chain starting at `first`.
    pub(crate) fn free_chain(&mut self, first: u32) -> Result<()> {
        if first == 0 {
            return Ok(());
        }
        if !self.layout.is_valid_cluster(first) {
            return Err(Error::Corrupt);
        }
        let mut c = first;
        for _ in 0..self.layout.cluster_count {
            // A link back into the part already freed (a cycle) reads as free here: stop
            // before counting a cluster twice.
            if self.fat_get(c)? == 0 {
                return Err(Error::Corrupt);
            }
            let next = self.next(c);
            self.fat_set(c, 0)?;
            if let Some(free) = self.free_count.as_mut() {
                *free += 1;
            }
            self.fsinfo_dirty = true;
            match next? {
                Some(n) => c = n,
                None => return Ok(()),
            }
        }
        Err(Error::Corrupt)
    }

    /// End the chain at `last` and free whatever followed it.
    pub(crate) fn truncate_after(&mut self, last: u32) -> Result<()> {
        let next = self.next(last)?;
        let eoc = self.eoc();
        self.fat_set(last, eoc)?;
        match next {
            Some(n) => self.free_chain(n),
            None => Ok(()),
        }
    }

    pub(crate) fn flush(&mut self) -> Result<()> {
        if self.fsinfo_dirty
            && let Some(off) = self.layout.fsinfo_offset
        {
            // What is written back is a count taken from the table, never the hint read.
            let free = self.free_clusters()?;
            self.cache
                .write(&mut self.dev, off + 488, &free.to_le_bytes())?;
            self.cache
                .write(&mut self.dev, off + 492, &self.next_free.to_le_bytes())?;
        }
        self.fsinfo_dirty = false;
        self.cache.flush(&mut self.dev)?;
        Ok(())
    }

    /// Read `buf.len()` bytes at a volume offset, through the cache.
    pub(crate) fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.cache.read(&mut self.dev, off, buf)
    }

    pub(crate) fn write(&mut self, off: u64, data: &[u8]) -> Result<()> {
        self.cache.write(&mut self.dev, off, data)
    }
}
