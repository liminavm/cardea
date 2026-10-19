// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The filesystem object and its operations, one per `EFI_FILE_PROTOCOL` function.
//!
//! Open files and directories live in a table of nodes. A node is identified by its parent
//! node and the index of its short entry in the parent directory, and holds what handles
//! share: first cluster, size, attributes, the cached cluster runs. Every [`File`] handle
//! refers to a node and keeps only its own position, and every node holds a reference on its
//! parent, so `..` is always the directory the node was reached through and a moved node can
//! be re-pointed in one place. Metadata changes are written to the directory entry at once
//! (through the cache), so the on-disk entry and the node never disagree for long.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use cardea_fallible::{TryVec, try_to_vec};

use crate::bpb::{self, Layout};
use crate::cache::Cache;
use crate::dirent::{self, ENTRY_SIZE, RawEntry};
use crate::name;
use crate::table::{self, Extent, Volume};
use crate::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_READ_ONLY, ATTR_SETTABLE, BlockDevice, Clock, Error,
    FatType, Result, Timestamp,
};

/// The FAT specification's limit on directory size.
const MAX_DIR_ENTRIES: u32 = 65536;
const ROOT: usize = 0;

static NEXT_MOUNT_ID: AtomicU32 = AtomicU32::new(1);

/// Mount-time settings.
#[derive(Clone, Copy, Debug)]
pub struct MountOptions {
    /// Bytes of block cache (FAT, directories, partial data blocks).
    pub cache_bytes: usize,
    /// Refuse every modification even if the device accepts writes.
    pub read_only: bool,
}

impl Default for MountOptions {
    fn default() -> Self {
        MountOptions {
            cache_bytes: 1 << 20,
            read_only: false,
        }
    }
}

/// How to open a file: `EFI_FILE_MODE_READ`, `READ | WRITE`, or `READ | WRITE | CREATE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    Read,
    ReadWrite,
    /// Create the last path component if it does not exist (as a directory when the
    /// attributes passed to [`FileSystem::open`] include [`ATTR_DIRECTORY`]); open it if it
    /// does.
    Create,
}

/// An open file or directory. Not `Clone`: every handle holds a reference on its node and is
/// given back with [`FileSystem::close`] or [`FileSystem::delete`].
#[derive(Debug)]
pub struct File {
    /// The filesystem that issued it, so a handle given to another mount is refused rather
    /// than read as an index into the wrong table.
    mount: u32,
    node: usize,
    pos: u64,
    writable: bool,
}

impl File {
    /// Whether the handle was opened for writing.
    pub fn is_writable(&self) -> bool {
        self.writable
    }
}

/// What `EFI_FILE_INFO` reports for an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// UTF-16, no terminator. Empty for the root directory.
    pub name: Vec<u16>,
    pub size: u64,
    /// Bytes allocated: the size rounded up to whole clusters (for directories, their
    /// clusters).
    pub physical_size: u64,
    pub create_time: Timestamp,
    pub last_access_time: Timestamp,
    pub modification_time: Timestamp,
    /// FAT attribute byte; its bits are the low bits of `EFI_FILE_INFO.Attribute`.
    pub attributes: u8,
}

impl FileInfo {
    pub fn is_directory(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
    }
}

/// What `EFI_FILE_SYSTEM_INFO` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub label: Vec<u16>,
    pub volume_size: u64,
    pub free_space: u64,
    /// The cluster size, which `EFI_FILE_SYSTEM_INFO.BlockSize` reports.
    pub block_size: u32,
    pub read_only: bool,
    pub fat_type: FatType,
}

struct Node {
    refs: u32,
    parent: usize,
    /// Index of the short entry in the parent directory.
    entry: u32,
    /// Index of the first LFN entry belonging to it (== `entry` without a long name).
    first_slot: u32,
    first_cluster: u32,
    size: u32,
    attr: u8,
    deleted: bool,
    extents: Option<table::Chain>,
}

/// The clusters a directory can address: the specification's entry limit, in clusters.
fn dir_chain_limit(cluster_size: u64) -> u32 {
    (MAX_DIR_ENTRIES as u64 * ENTRY_SIZE)
        .div_ceil(cluster_size)
        .max(1) as u32
}

impl Node {
    fn is_dir(&self) -> bool {
        self.attr & ATTR_DIRECTORY != 0
    }
}

/// A short entry found in a directory, with the long name that precedes it.
struct Record {
    entry: u32,
    first_slot: u32,
    raw: RawEntry,
    long: Option<Vec<u16>>,
}

impl Record {
    fn display_name(&self) -> Result<Vec<u16>> {
        Ok(match &self.long {
            Some(l) => try_to_vec(l)?,
            None => try_to_vec(&name::short_display(&self.raw.name(), self.raw.nt()))?,
        })
    }

    fn matches(&self, wanted: &[u16]) -> bool {
        if let Some(l) = &self.long
            && name::eq_ignore_case(l, wanted)
        {
            return true;
        }
        name::eq_ignore_case(&name::short_display(&self.raw.name(), 0), wanted)
    }
}

/// A mounted FAT volume.
pub struct FileSystem<D, C> {
    mount_id: u32,
    vol: Volume<D>,
    clock: C,
    nodes: Vec<Option<Node>>,
    read_only: bool,
}

fn is_sep(u: u16) -> bool {
    u == b'\\' as u16 || u == b'/' as u16
}

const DOT: &[u16] = &[b'.' as u16];
const DOTDOT: &[u16] = &[b'.' as u16, b'.' as u16];

impl<D: BlockDevice, C: Clock> FileSystem<D, C> {
    /// Mount the FAT volume on `dev`.
    pub fn mount(mut dev: D, clock: C, options: MountOptions) -> Result<Self> {
        let bs = dev.block_size();
        if bs < 512 || !bs.is_power_of_two() || bs > 1 << 16 {
            return Err(Error::NotFat);
        }
        let mut cache = Cache::new(bs, dev.num_blocks(), options.cache_bytes);
        let mut boot = [0u8; 512];
        cache.read(&mut dev, 0, &mut boot).map_err(|e| match e {
            Error::Io(crate::IoError::OutOfRange) => Error::NotFat,
            e => e,
        })?;
        let layout: Layout = bpb::parse(&boot, cache.device_bytes())?;
        let read_only = options.read_only || dev.is_read_only();
        let root_cluster = layout.root_cluster;
        let mut nodes = Vec::new();
        nodes.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        let vol = Volume::new(dev, cache, layout)?;
        nodes.try_push(Some(Node {
            refs: 1,
            parent: ROOT,
            entry: 0,
            first_slot: 0,
            first_cluster: root_cluster,
            size: 0,
            attr: ATTR_DIRECTORY,
            deleted: false,
            extents: None,
        }))?;
        Ok(FileSystem {
            mount_id: NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed),
            vol,
            clock,
            nodes,
            read_only,
        })
    }

    /// Write everything back and hand the device back.
    pub fn unmount(mut self) -> Result<D> {
        self.vol.flush()?;
        Ok(self.vol.dev)
    }

    /// The underlying device, e.g. for statistics. Cached writes may not have reached it.
    pub fn device(&self) -> &D {
        &self.vol.dev
    }

    pub fn fat_type(&self) -> FatType {
        self.vol.layout.fat_type
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// A handle on the root directory (`OpenVolume`).
    pub fn root(&mut self) -> File {
        if let Some(Some(r)) = self.nodes.get_mut(ROOT) {
            r.refs += 1;
        }
        File {
            mount: self.mount_id,
            node: ROOT,
            pos: 0,
            writable: !self.read_only,
        }
    }

    // ---- node table ----

    fn check(&self, file: &File) -> Result<()> {
        if file.mount != self.mount_id {
            return Err(Error::ForeignHandle);
        }
        Ok(())
    }

    fn node(&self, i: usize) -> Result<&Node> {
        self.nodes
            .get(i)
            .and_then(Option::as_ref)
            .ok_or(Error::Deleted)
    }

    fn node_mut(&mut self, i: usize) -> Result<&mut Node> {
        self.nodes
            .get_mut(i)
            .and_then(Option::as_mut)
            .ok_or(Error::Deleted)
    }

    fn live(&self, i: usize) -> Result<&Node> {
        let n = self.node(i)?;
        if n.deleted {
            return Err(Error::Deleted);
        }
        Ok(n)
    }

    fn acquire(&mut self, i: usize) {
        if let Some(Some(n)) = self.nodes.get_mut(i) {
            n.refs += 1;
        }
    }

    fn release(&mut self, mut i: usize) {
        loop {
            let Some(Some(n)) = self.nodes.get_mut(i) else {
                return;
            };
            n.refs = n.refs.saturating_sub(1);
            if i == ROOT || n.refs > 0 {
                return;
            }
            let parent = n.parent;
            self.nodes[i] = None;
            i = parent;
        }
    }

    /// Make sure the next new node has a place in the table.
    fn reserve_node(&mut self) -> Result<()> {
        if !self.nodes.iter().any(Option::is_none) {
            self.nodes.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        }
        Ok(())
    }

    /// The node for `rec` in directory `dir`, with a new reference.
    fn acquire_child(&mut self, dir: usize, rec: &Record) -> Result<usize> {
        let found = self.nodes.iter().position(|n| {
            n.as_ref()
                .is_some_and(|n| !n.deleted && n.parent == dir && n.entry == rec.entry)
        });
        if let Some(i) = found
            && i != ROOT
        {
            self.acquire(i);
            return Ok(i);
        }
        let fat32 = self.vol.layout.fat_type == FatType::Fat32;
        let attr = rec.raw.attr();
        let first_cluster = rec.raw.cluster(fat32);
        let is_dir = attr & ATTR_DIRECTORY != 0;
        if (is_dir && first_cluster == 0)
            || (first_cluster != 0 && !self.vol.layout.is_valid_cluster(first_cluster))
        {
            return Err(Error::Corrupt);
        }
        let node = Node {
            refs: 1,
            parent: dir,
            entry: rec.entry,
            first_slot: rec.first_slot,
            first_cluster,
            size: if is_dir { 0 } else { rec.raw.size() },
            attr,
            deleted: false,
            extents: None,
        };
        // Reserved before the reference on `dir` is taken, so a failure leaves none behind.
        self.reserve_node()?;
        self.acquire(dir);
        let i = match self.nodes.iter().position(Option::is_none) {
            Some(free) => {
                self.nodes[free] = Some(node);
                free
            }
            None => {
                self.nodes.try_push(Some(node))?;
                self.nodes.len() - 1
            }
        };
        Ok(i)
    }

    fn is_fixed_root(&self, i: usize) -> bool {
        i == ROOT && self.vol.layout.fat_type != FatType::Fat32
    }

    /// How far a node's chain is walked for reading: what its contents can address, so a
    /// hostile chain costs no more than the entry claims.
    fn chain_limit(&self, i: usize) -> Result<u32> {
        let n = self.node(i)?;
        let cs = self.cluster_size();
        Ok(if n.is_dir() {
            dir_chain_limit(cs)
        } else {
            (n.size as u64).div_ceil(cs) as u32
        })
    }

    /// Node `i`'s chain, walked and cached: bounded by [`chain_limit`](Self::chain_limit),
    /// or in `full` to its real end for the operations that extend it. Memory stays bounded
    /// and cycles are caught either way (`Volume::extents`).
    fn chain(&mut self, i: usize, full: bool) -> Result<&table::Chain> {
        let cached = self
            .node(i)?
            .extents
            .as_ref()
            .is_some_and(|c| c.complete || !full);
        if !cached {
            let first = self.node(i)?.first_cluster;
            let limit = if full {
                self.vol.layout.cluster_count
            } else {
                self.chain_limit(i)?
            };
            let chain = self.vol.extents(first, limit)?;
            self.node_mut(i)?.extents = Some(chain);
        }
        self.node(i)?.extents.as_ref().ok_or(Error::Corrupt)
    }

    /// The runs a read of node `i` can address.
    fn extents(&mut self, i: usize) -> Result<&Vec<Extent>> {
        Ok(&self.chain(i, false)?.extents)
    }

    /// The whole chain of node `i`, for appending to it.
    fn full_extents(&mut self, i: usize) -> Result<&Vec<Extent>> {
        Ok(&self.chain(i, true)?.extents)
    }

    fn cluster_size(&self) -> u64 {
        self.vol.layout.cluster_size as u64
    }

    // ---- directories ----

    /// Byte offset on the volume of entry `index` of directory `dir`, or `None` past its end.
    fn entry_offset(&mut self, dir: usize, index: u32) -> Result<Option<u64>> {
        if self.is_fixed_root(dir) {
            let l = &self.vol.layout;
            return Ok((index < l.root_entries).then(|| l.root_offset + index as u64 * ENTRY_SIZE));
        }
        if index >= MAX_DIR_ENTRIES {
            return Ok(None);
        }
        let cs = self.cluster_size();
        let byte = index as u64 * ENTRY_SIZE;
        let ext = self.extents(dir)?;
        Ok(table::cluster_at(ext, (byte / cs) as u32)
            .map(|(c, _)| (c, byte % cs))
            .map(|(c, within)| self.vol.layout.cluster_offset(c) + within))
    }

    fn read_raw(&mut self, dir: usize, index: u32) -> Result<Option<RawEntry>> {
        let Some(off) = self.entry_offset(dir, index)? else {
            return Ok(None);
        };
        let mut e = [0u8; 32];
        self.vol.read(off, &mut e)?;
        Ok(Some(RawEntry(e)))
    }

    fn write_raw(&mut self, dir: usize, index: u32, e: &RawEntry) -> Result<()> {
        let off = self.entry_offset(dir, index)?.ok_or(Error::Corrupt)?;
        self.vol.write(off, &e.0)
    }

    /// The next short entry (other than a volume label) at or after `index`.
    fn next_record(&mut self, dir: usize, mut index: u32) -> Result<Option<Record>> {
        let mut units = [0u16; 13 * 20];
        let mut lfn_count = 0u8; // ordinals in the run being collected
        let mut expect = 0u8; // next ordinal expected, counting down to 1
        let mut csum = 0u8;
        let mut start = 0u32;
        let mut active = false;
        loop {
            let Some(raw) = self.read_raw(dir, index)? else {
                return Ok(None);
            };
            if raw.is_end() {
                return Ok(None);
            }
            if raw.is_free() {
                active = false;
            } else if raw.is_lfn() {
                let ord = raw.0[0];
                let seq = ord & 0x1F;
                let u = name::lfn_units(&raw.0);
                if ord & 0x40 != 0 && (1..=20).contains(&seq) {
                    active = true;
                    lfn_count = seq;
                    expect = seq;
                    csum = raw.0[13];
                    start = index;
                    units = [0xFFFF; 13 * 20];
                }
                if active && ord & 0x1F == expect && expect >= 1 && raw.0[13] == csum {
                    let at = (expect as usize - 1) * 13;
                    units[at..at + 13].copy_from_slice(&u);
                    expect -= 1;
                } else {
                    active = false;
                }
            } else if raw.is_volume_label() {
                active = false;
            } else {
                let mut long = None;
                let mut first_slot = index;
                if active && expect == 0 && name::lfn_checksum(&raw.name()) == csum {
                    let all = &units[..lfn_count as usize * 13];
                    let len = all.iter().position(|&c| c == 0).unwrap_or(all.len());
                    // Twenty full entries spell 260 units; a name longer than the format
                    // allows is not a long name (the entry keeps its short one), so every
                    // name a listing reports is one `open` accepts.
                    if len > 0 && len <= name::MAX_LONG {
                        long = Some(try_to_vec(&all[..len])?);
                        first_slot = start;
                    }
                }
                return Ok(Some(Record {
                    entry: index,
                    first_slot,
                    raw,
                    long,
                }));
            }
            index += 1;
        }
    }

    fn find(&mut self, dir: usize, wanted: &[u16]) -> Result<Option<Record>> {
        let mut index = 0;
        while let Some(rec) = self.next_record(dir, index)? {
            index = rec.entry + 1;
            if !rec.raw.is_dot() && rec.matches(wanted) {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    fn short_names(&mut self, dir: usize) -> Result<Vec<[u8; 11]>> {
        let mut out = Vec::new();
        let mut index = 0;
        while let Some(raw) = self.read_raw(dir, index)? {
            if raw.is_end() {
                break;
            }
            if !raw.is_free() && !raw.is_lfn() {
                out.try_push(raw.name())?;
            }
            index += 1;
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Allocate `n` zeroed clusters and append them to directory `dir`'s chain.
    fn grow_dir(&mut self, dir: usize, n: u32) -> Result<()> {
        let last = {
            let ext = self.full_extents(dir)?;
            let len = table::chain_len(ext);
            if len == 0 {
                return Err(Error::Corrupt);
            }
            table::cluster_at(ext, len - 1).map(|(c, _)| c)
        };
        let new = self.vol.allocate(n, last)?;
        self.record_allocation(dir, last, &new)?;
        let cs = self.cluster_size();
        for &c in &new {
            let off = self.vol.layout.cluster_offset(c);
            self.vol.cache.fill(&mut self.vol.dev, off, cs, 0)?;
        }
        Ok(())
    }

    /// Add `new`, just linked after `last` (or the start of a chain), to node `i`'s cached
    /// runs. Without memory for them the clusters are unlinked and freed again, so a failure
    /// leaves the chain as it was.
    fn record_allocation(&mut self, i: usize, last: Option<u32>, new: &[u32]) -> Result<()> {
        let Some(chain) = self.node_mut(i)?.extents.as_mut() else {
            return Ok(());
        };
        let have = table::chain_len(&chain.extents);
        if new
            .iter()
            .all(|&c| table::push_cluster(&mut chain.extents, c).is_ok())
        {
            return Ok(());
        }
        table::truncate_extents(&mut chain.extents, have);
        match (last, new.first()) {
            (Some(l), _) => self.vol.truncate_after(l)?,
            (None, Some(&first)) => self.vol.free_chain(first)?,
            (None, None) => {}
        }
        Err(Error::OutOfMemory)
    }

    /// How many entries directory `dir` can hold as it stands.
    fn dir_capacity(&mut self, dir: usize) -> Result<u32> {
        if self.is_fixed_root(dir) {
            return Ok(self.vol.layout.root_entries);
        }
        let per_cluster = self.cluster_size() / ENTRY_SIZE;
        let clusters = table::chain_len(self.extents(dir)?) as u64;
        Ok((clusters * per_cluster).min(MAX_DIR_ENTRIES as u64) as u32)
    }

    /// Find (or make, by growing the directory) `n` consecutive free entries, and claim them:
    /// the caller writes every one of them next. The first END entry (first byte 0) is the
    /// directory's logical end (FAT specification §6): whatever lies behind it is unreachable,
    /// so the run may extend through it, never starts behind it, and the directory is
    /// terminated again right after the run.
    fn claim_run(&mut self, dir: usize, n: u32) -> Result<u32> {
        let mut run_start = 0;
        let mut run = 0;
        let mut index = 0;
        let mut at_end = false;
        while let Some(raw) = self.read_raw(dir, index)? {
            if raw.is_end() {
                at_end = true;
                break;
            }
            if raw.is_free() {
                if run == 0 {
                    run_start = index;
                }
                run += 1;
                if run == n {
                    return Ok(run_start);
                }
            } else {
                run = 0;
            }
            index += 1;
        }
        // The run continues from `index` through the END entries (or the directory is full
        // to its capacity and must grow).
        if run == 0 {
            run_start = index;
        }
        let capacity = if at_end {
            self.dir_capacity(dir)?
        } else {
            index
        };
        let run_end = run_start as u64 + n as u64;
        if run_end > capacity as u64 {
            if self.is_fixed_root(dir) {
                return Err(Error::VolumeFull);
            }
            let missing = (run_end - capacity as u64) * ENTRY_SIZE;
            let clusters = missing.div_ceil(self.cluster_size()) as u32;
            let new_cap = capacity as u64 + clusters as u64 * self.cluster_size() / ENTRY_SIZE;
            if new_cap > MAX_DIR_ENTRIES as u64 {
                return Err(Error::VolumeFull);
            }
            self.grow_dir(dir, clusters)?;
        }
        if at_end {
            // Re-terminate behind the run, so the bytes behind the old END stay unreachable.
            // (A grown cluster is zero already; the write is then a no-op.)
            let after = run_end as u32;
            if let Some(off) = self.entry_offset(dir, after)? {
                self.vol.write(off, &[0u8; ENTRY_SIZE as usize])?;
            }
        }
        Ok(run_start)
    }

    /// Write a new entry named `long` (already validated) into `dir`, with the long-name
    /// entries it needs. Returns (short entry index, first slot).
    fn insert_entry(&mut self, dir: usize, long: &[u16], mut raw: RawEntry) -> Result<(u32, u32)> {
        let (short, lfn) = match name::exact_short(long) {
            Some(s) => (s, Vec::new()),
            None => {
                let (basis, lossy) = name::basis(long);
                let taken = self.short_names(dir)?;
                let is_taken = |s: &[u8; 11]| taken.binary_search(s).is_ok();
                let short = if !lossy && !is_taken(&basis) {
                    basis
                } else {
                    (1..=999_999)
                        .map(|n| name::with_tail(&basis, n))
                        .find(|s| !is_taken(s))
                        .ok_or(Error::VolumeFull)?
                };
                (short, name::lfn_entries(long, name::lfn_checksum(&short))?)
            }
        };
        raw.set_name(&short);
        raw.0[12] = 0;
        let slots = lfn.len() as u32 + 1;
        let start = self.claim_run(dir, slots)?;
        for (k, e) in lfn.iter().enumerate() {
            self.write_raw(dir, start + k as u32, &RawEntry(*e))?;
        }
        let entry = start + slots - 1;
        self.write_raw(dir, entry, &raw)?;
        Ok((entry, start))
    }

    fn remove_entries(&mut self, dir: usize, first_slot: u32, entry: u32) -> Result<()> {
        for index in first_slot..=entry {
            let off = self.entry_offset(dir, index)?.ok_or(Error::Corrupt)?;
            self.vol.write(off, &[dirent::FREE])?;
        }
        Ok(())
    }

    /// Apply `f` to node `i`'s directory entry.
    fn update_entry(&mut self, i: usize, f: impl FnOnce(&mut RawEntry)) -> Result<()> {
        if i == ROOT {
            return Ok(());
        }
        let (parent, entry) = {
            let n = self.node(i)?;
            (n.parent, n.entry)
        };
        let mut raw = self.read_raw(parent, entry)?.ok_or(Error::Corrupt)?;
        f(&mut raw);
        self.write_raw(parent, entry, &raw)
    }

    fn is_empty_dir(&mut self, dir: usize) -> Result<bool> {
        let mut index = 0;
        while let Some(rec) = self.next_record(dir, index)? {
            if !rec.raw.is_dot() {
                return Ok(false);
            }
            index = rec.entry + 1;
        }
        Ok(true)
    }

    // ---- paths ----

    fn components(path: &[u16]) -> impl Iterator<Item = &[u16]> {
        let end = path.iter().position(|&u| u == 0).unwrap_or(path.len());
        path[..end].split(|&u| is_sep(u)).filter(|c| !c.is_empty())
    }

    fn is_absolute(path: &[u16]) -> bool {
        path.first().is_some_and(|&u| is_sep(u))
    }

    /// Step from directory `dir` (whose reference the caller passes on) to the component
    /// `comp`; the result carries one reference.
    fn step(&mut self, dir: usize, comp: &[u16]) -> Result<usize> {
        if !self.live(dir)?.is_dir() {
            self.release(dir);
            return Err(Error::NotADirectory);
        }
        if comp == DOT {
            return Ok(dir);
        }
        if comp == DOTDOT {
            if dir == ROOT {
                self.release(dir);
                return Err(Error::NotFound);
            }
            let parent = self.node(dir)?.parent;
            self.acquire(parent);
            self.release(dir);
            return Ok(parent);
        }
        let wanted = name::trim(comp);
        let found = if wanted.is_empty() {
            Ok(None)
        } else {
            self.find(dir, wanted)
        };
        let result = match found {
            Ok(Some(rec)) => self.acquire_child(dir, &rec),
            Ok(None) => Err(Error::NotFound),
            Err(e) => Err(e),
        };
        self.release(dir);
        result
    }

    /// Resolve every component but the last; returns the directory reached (one reference)
    /// and the last component, if any.
    fn walk_to_parent<'p>(
        &mut self,
        start: usize,
        path: &'p [u16],
    ) -> Result<(usize, Option<&'p [u16]>)> {
        let mut cur = if Self::is_absolute(path) { ROOT } else { start };
        self.live(cur)?;
        self.acquire(cur);
        let mut comps = Self::components(path);
        let Some(mut last) = comps.next() else {
            return Ok((cur, None));
        };
        for c in comps {
            cur = self.step(cur, last)?;
            last = c;
        }
        Ok((cur, Some(last)))
    }

    // ---- open / close ----

    /// Open `path` relative to the directory `from` (`EFI_FILE_PROTOCOL.Open`). A path that
    /// starts with `\` (or `/`) starts at the root. `attributes` matter only when creating.
    pub fn open(
        &mut self,
        from: &File,
        path: &[u16],
        mode: OpenMode,
        attributes: u8,
    ) -> Result<File> {
        self.check(from)?;
        let writable = mode != OpenMode::Read;
        if writable && self.read_only {
            return Err(Error::WriteProtected);
        }
        let (dir, last) = self.walk_to_parent(from.node, path)?;
        let (node, created) = match last {
            None => (dir, false),
            Some(c) if c == DOT || c == DOTDOT => (self.step(dir, c)?, false),
            Some(c) => self.step_or_create(dir, c, mode, attributes)?,
        };
        let n = self.live(node)?;
        // As edk2: a file created read-only can still be written through the handle that
        // created it.
        if writable && !created && n.attr & ATTR_READ_ONLY != 0 && node != ROOT {
            self.release(node);
            return Err(Error::AccessDenied);
        }
        Ok(File {
            mount: self.mount_id,
            node,
            pos: 0,
            writable,
        })
    }

    /// Like `step`, but create the entry when it is missing and `mode` says so.
    fn step_or_create(
        &mut self,
        dir: usize,
        comp: &[u16],
        mode: OpenMode,
        attributes: u8,
    ) -> Result<(usize, bool)> {
        if mode != OpenMode::Create {
            return Ok((self.step(dir, comp)?, false));
        }
        self.acquire(dir);
        match self.step(dir, comp) {
            Err(Error::NotFound) => {}
            other => {
                self.release(dir);
                return Ok((other?, false));
            }
        }
        let result = self.create(dir, comp, attributes);
        self.release(dir);
        Ok((result?, true))
    }

    fn create(&mut self, dir: usize, comp: &[u16], attributes: u8) -> Result<usize> {
        if !self.live(dir)?.is_dir() {
            return Err(Error::NotADirectory);
        }
        let long = name::validate(comp).ok_or(Error::InvalidName)?;
        // The node's place is reserved before anything is written, so the entry is not
        // created only for its handle to fail.
        self.reserve_node()?;
        let now = self.clock.now();
        let is_dir = attributes & ATTR_DIRECTORY != 0;
        let mut cluster = 0;
        if is_dir {
            cluster = self.vol.allocate(1, None)?[0];
            if let Err(e) = self.init_dir_cluster(cluster, dir, &now) {
                let _ = self.vol.free_chain(cluster);
                return Err(e);
            }
        }
        let attr =
            (attributes & ATTR_SETTABLE) | if is_dir { ATTR_DIRECTORY } else { ATTR_ARCHIVE };
        let raw = RawEntry::new(&[b' '; 11], attr, cluster, &now);
        let (entry, first_slot) = match self.insert_entry(dir, long, raw) {
            Ok(x) => x,
            Err(e) => {
                if cluster != 0 {
                    let _ = self.vol.free_chain(cluster);
                }
                return Err(e);
            }
        };
        let raw = self.read_raw(dir, entry)?.ok_or(Error::Corrupt)?;
        self.acquire_child(
            dir,
            &Record {
                entry,
                first_slot,
                raw,
                long: None,
            },
        )
    }

    /// Zero a new directory cluster and write its `.` and `..` entries.
    fn init_dir_cluster(&mut self, cluster: u32, parent: usize, now: &Timestamp) -> Result<()> {
        let off = self.vol.layout.cluster_offset(cluster);
        let cs = self.cluster_size();
        self.vol.cache.fill(&mut self.vol.dev, off, cs, 0)?;
        // `..` of a directory in the root is 0, also on FAT32.
        let parent_cluster = if parent == ROOT {
            0
        } else {
            self.node(parent)?.first_cluster
        };
        let dot = RawEntry::new(b".          ", ATTR_DIRECTORY, cluster, now);
        let dotdot = RawEntry::new(b"..         ", ATTR_DIRECTORY, parent_cluster, now);
        self.vol.write(off, &dot.0)?;
        self.vol.write(off + ENTRY_SIZE, &dotdot.0)
    }

    /// Close a handle (`EFI_FILE_PROTOCOL.Close`), writing back everything cached.
    pub fn close(&mut self, file: File) -> Result<()> {
        self.check(&file)?;
        self.release(file.node);
        if self.read_only {
            return Ok(());
        }
        self.vol.flush()
    }

    /// Write back everything cached (`EFI_FILE_PROTOCOL.Flush`).
    pub fn flush(&mut self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.vol.flush()
    }

    /// Delete the file or empty directory and close the handle (`EFI_FILE_PROTOCOL.Delete`).
    /// The handle is closed whatever the result.
    pub fn delete(&mut self, file: File) -> Result<()> {
        self.check(&file)?;
        let i = file.node;
        let result = self.delete_node(&file);
        self.release(i);
        let flushed = if self.read_only {
            Ok(())
        } else {
            self.vol.flush()
        };
        result.and(flushed)
    }

    fn delete_node(&mut self, file: &File) -> Result<()> {
        let i = file.node;
        // As edk2 (FatPkg `Delete.c`): a read-only handle is refused as write-protected
        // before the root is refused as access denied.
        if !file.writable || self.read_only {
            return Err(Error::WriteProtected);
        }
        if i == ROOT {
            return Err(Error::AccessDenied);
        }
        let (parent, entry, first_slot, first_cluster, is_dir) = {
            let n = self.live(i)?;
            (n.parent, n.entry, n.first_slot, n.first_cluster, n.is_dir())
        };
        if is_dir && !self.is_empty_dir(i)? {
            return Err(Error::DirectoryNotEmpty);
        }
        self.remove_entries(parent, first_slot, entry)?;
        let n = self.node_mut(i)?;
        n.deleted = true;
        n.extents = None;
        self.vol.free_chain(first_cluster)
    }

    // ---- data ----

    /// Read from the current position (`EFI_FILE_PROTOCOL.Read` on a file). Returns the
    /// number of bytes read: less than `buf.len()` only at the end of the file.
    pub fn read(&mut self, file: &mut File, buf: &mut [u8]) -> Result<usize> {
        self.check(file)?;
        let n = self.live(file.node)?;
        if n.is_dir() {
            return Err(Error::IsADirectory);
        }
        let size = n.size as u64;
        if file.pos > size {
            return Err(Error::PositionPastEnd);
        }
        let len = (size - file.pos).min(buf.len() as u64) as usize;
        self.transfer(file.node, file.pos, Data::Read(&mut buf[..len]))?;
        file.pos += len as u64;
        Ok(len)
    }

    /// Write at the current position, extending the file as needed (`EFI_FILE_PROTOCOL.Write`).
    /// A position past the end leaves a zero-filled gap.
    pub fn write(&mut self, file: &mut File, data: &[u8]) -> Result<usize> {
        self.check_writable(file)?;
        let i = file.node;
        if self.live(i)?.is_dir() {
            return Err(Error::IsADirectory);
        }
        if data.is_empty() {
            return Ok(0);
        }
        // The position is the caller's: `SetPosition` accepts any value, so the end is
        // computed checked, and a file is at most `u32::MAX` bytes (as edk2: `EFI_VOLUME_FULL`).
        let end = file
            .pos
            .checked_add(data.len() as u64)
            .filter(|&e| e <= u32::MAX as u64)
            .ok_or(Error::FileTooLarge)?;
        let size = self.node(i)?.size as u64;
        self.ensure_allocated(i, end)?;
        if file.pos > size {
            self.transfer(i, size, Data::Zero(file.pos - size))?;
        }
        self.transfer(i, file.pos, Data::Write(data))?;
        let new_size = size.max(end) as u32;
        self.node_mut(i)?.size = new_size;
        let now = self.clock.now();
        let cluster = self.node(i)?.first_cluster;
        self.update_entry(i, |e| {
            e.set_size(new_size);
            e.set_cluster(cluster);
            e.set_modified(&now);
            e.set_accessed(&now);
            e.set_attr(e.attr() | ATTR_ARCHIVE);
        })?;
        file.pos = end;
        Ok(data.len())
    }

    fn check_writable(&self, file: &File) -> Result<()> {
        self.check(file)?;
        if self.read_only {
            return Err(Error::WriteProtected);
        }
        if !file.writable {
            return Err(Error::AccessDenied);
        }
        self.live(file.node)?;
        Ok(())
    }

    /// Make the chain of file `i` cover `bytes`.
    fn ensure_allocated(&mut self, i: usize, bytes: u64) -> Result<()> {
        let cs = self.cluster_size();
        let need = bytes.div_ceil(cs) as u32;
        let (have, last) = {
            // The whole chain: appending after a bounded walk would cut the chain where the
            // size ends and orphan what a damaged entry still links beyond it.
            let ext = self.full_extents(i)?;
            let have = table::chain_len(ext);
            let last = have
                .checked_sub(1)
                .and_then(|l| table::cluster_at(ext, l))
                .map(|(c, _)| c);
            (have, last)
        };
        if need <= have {
            return Ok(());
        }
        self.node_mut(i)?
            .extents
            .get_or_insert_with(table::Chain::empty);
        let new = self.vol.allocate(need - have, last)?;
        self.record_allocation(i, last, &new)?;
        let n = self.node_mut(i)?;
        if n.first_cluster == 0 {
            n.first_cluster = new[0];
        }
        let first = n.first_cluster;
        self.update_entry(i, |e| e.set_cluster(first))
    }

    /// Move data between the caller and file `i` at byte `pos`, one device request per
    /// contiguous run of clusters.
    fn transfer(&mut self, i: usize, pos: u64, mut data: Data<'_>) -> Result<()> {
        let cs = self.cluster_size();
        let total = data.len();
        let mut done = 0u64;
        while done < total {
            let at = pos + done;
            let (cluster, run) = {
                let ext = self.extents(i)?;
                table::cluster_at(ext, (at / cs) as u32).ok_or(Error::Corrupt)?
            };
            let within = at % cs;
            let n = (run as u64 * cs - within).min(total - done);
            let off = self.vol.layout.cluster_offset(cluster) + within;
            let (lo, hi) = (done as usize, (done + n) as usize);
            let dev = &mut self.vol.dev;
            match &mut data {
                Data::Read(b) => self.vol.cache.read_bulk(dev, off, &mut b[lo..hi])?,
                Data::Write(b) => self.vol.cache.write_bulk(dev, off, &b[lo..hi])?,
                Data::Zero(_) => self.vol.cache.fill(dev, off, n, 0)?,
            }
            done += n;
        }
        Ok(())
    }

    /// The current position (`GetPosition`).
    pub fn position(&self, file: &File) -> u64 {
        file.pos
    }

    /// Set the position (`SetPosition`): `u64::MAX` means the end of the file; directories
    /// accept only 0, which restarts the listing.
    pub fn set_position(&mut self, file: &mut File, pos: u64) -> Result<()> {
        self.check(file)?;
        let n = self.live(file.node)?;
        if n.is_dir() {
            if pos != 0 {
                return Err(Error::Unsupported);
            }
            file.pos = 0;
        } else {
            file.pos = if pos == u64::MAX { n.size as u64 } else { pos };
        }
        Ok(())
    }

    // ---- directories as seen by callers ----

    /// The next entry of a directory (`EFI_FILE_PROTOCOL.Read` on a directory), or `None`
    /// at the end. `.` and `..` are listed in subdirectories; volume labels and long-name
    /// fragments are not.
    pub fn read_dir(&mut self, file: &mut File) -> Result<Option<FileInfo>> {
        let Some(rec) = self.peek_dir_record(file)? else {
            return Ok(None);
        };
        // The position moves only once the entry can be reported.
        let info = self.record_info(&rec)?;
        file.pos = (rec.entry as u64 + 1) * ENTRY_SIZE;
        Ok(Some(info))
    }

    /// The entry [`read_dir`](Self::read_dir) would return, without advancing: for
    /// `EFI_BUFFER_TOO_SMALL`, where the caller must be able to retry the same entry.
    pub fn peek_dir(&mut self, file: &File) -> Result<Option<FileInfo>> {
        let r = self.peek_dir_record(file)?;
        r.map(|rec| self.record_info(&rec)).transpose()
    }

    fn peek_dir_record(&mut self, file: &File) -> Result<Option<Record>> {
        self.check(file)?;
        if !self.live(file.node)?.is_dir() {
            return Err(Error::NotADirectory);
        }
        let index = u32::try_from(file.pos / ENTRY_SIZE).unwrap_or(u32::MAX);
        self.next_record(file.node, index)
    }

    fn record_info(&mut self, rec: &Record) -> Result<FileInfo> {
        let fat32 = self.vol.layout.fat_type == FatType::Fat32;
        let attr = rec.raw.attr();
        let cs = self.cluster_size();
        let (size, physical) = if attr & ATTR_DIRECTORY != 0 {
            // A listing must not fail because one subdirectory's chain is damaged.
            let c = rec.raw.cluster(fat32);
            let phys = if c == 0 {
                0
            } else {
                match self.vol.extents(c, dir_chain_limit(cs)) {
                    Ok(ch) => table::chain_len(&ch.extents) as u64 * cs,
                    Err(Error::OutOfMemory) => return Err(Error::OutOfMemory),
                    Err(_) => 0,
                }
            };
            (phys, phys)
        } else {
            let s = rec.raw.size() as u64;
            (s, s.div_ceil(cs) * cs)
        };
        Ok(FileInfo {
            name: rec.display_name()?,
            size,
            physical_size: physical,
            create_time: rec.raw.created(),
            last_access_time: rec.raw.accessed(),
            modification_time: rec.raw.modified(),
            attributes: attr & !dirent::ATTR_VOLUME_ID,
        })
    }

    /// `GetInfo(EFI_FILE_INFO)` for an open handle.
    pub fn info(&mut self, file: &File) -> Result<FileInfo> {
        self.check(file)?;
        let i = file.node;
        self.live(i)?;
        if i == ROOT {
            let cs = self.cluster_size();
            let size = if self.is_fixed_root(ROOT) {
                self.vol.layout.root_entries as u64 * ENTRY_SIZE
            } else {
                table::chain_len(self.extents(ROOT)?) as u64 * cs
            };
            return Ok(FileInfo {
                name: Vec::new(),
                size,
                physical_size: size,
                create_time: Timestamp::default(),
                last_access_time: Timestamp::default(),
                modification_time: Timestamp::default(),
                attributes: ATTR_DIRECTORY,
            });
        }
        let (parent, entry, first_slot) = {
            let n = self.node(i)?;
            (n.parent, n.entry, n.first_slot)
        };
        let rec = match self.next_record(parent, first_slot)? {
            Some(r) if r.entry == entry => r,
            _ => {
                let raw = self.read_raw(parent, entry)?.ok_or(Error::Corrupt)?;
                Record {
                    entry,
                    first_slot: entry,
                    raw,
                    long: None,
                }
            }
        };
        let mut info = self.record_info(&rec)?;
        if !info.is_directory() {
            // The node is authoritative for size; the entry is written with it, but this
            // keeps the two from ever being reported differently.
            let cs = self.cluster_size();
            let size = self.node(i)?.size as u64;
            info.size = size;
            info.physical_size = size.div_ceil(cs) * cs;
        }
        Ok(info)
    }

    // ---- SetInfo ----

    /// Change a file's size (`SetInfo` with a new `FileSize`): growing zero-fills, shrinking
    /// frees the clusters past the new end.
    pub fn set_size(&mut self, file: &File, size: u64) -> Result<()> {
        self.check_writable(file)?;
        let i = file.node;
        if self.live(i)?.is_dir() {
            return Err(Error::IsADirectory);
        }
        if size > u32::MAX as u64 {
            return Err(Error::FileTooLarge);
        }
        let cur = self.node(i)?.size as u64;
        let cs = self.cluster_size();
        if size > cur {
            self.ensure_allocated(i, size)?;
            self.transfer(i, cur, Data::Zero(size - cur))?;
        } else if size < cur {
            let keep = size.div_ceil(cs) as u32;
            let first = self.node(i)?.first_cluster;
            let have = table::chain_len(self.extents(i)?);
            if keep == 0 {
                self.vol.free_chain(first)?;
                let n = self.node_mut(i)?;
                n.first_cluster = 0;
                n.extents = Some(table::Chain::empty());
            } else if keep < have {
                let (last, _) =
                    table::cluster_at(self.extents(i)?, keep - 1).ok_or(Error::Corrupt)?;
                self.vol.truncate_after(last)?;
                if let Some(chain) = self.node_mut(i)?.extents.as_mut() {
                    table::truncate_extents(&mut chain.extents, keep);
                    chain.complete = true;
                }
            }
        }
        let n = self.node_mut(i)?;
        n.size = size as u32;
        let first = n.first_cluster;
        let now = self.clock.now();
        self.update_entry(i, |e| {
            e.set_size(size as u32);
            e.set_cluster(first);
            e.set_modified(&now);
            e.set_attr(e.attr() | ATTR_ARCHIVE);
        })
    }

    /// Change the attributes (`SetInfo` with new `Attribute` bits). The directory bit must
    /// match the entry; only [`ATTR_SETTABLE`] bits change.
    pub fn set_attributes(&mut self, file: &File, attributes: u8) -> Result<()> {
        self.check_writable(file)?;
        let i = file.node;
        let n = self.live(i)?;
        if (attributes & ATTR_DIRECTORY != 0) != n.is_dir() {
            return Err(Error::AccessDenied);
        }
        if i == ROOT {
            return Ok(());
        }
        let attr = (n.attr & !ATTR_SETTABLE) | (attributes & ATTR_SETTABLE);
        self.node_mut(i)?.attr = attr;
        self.update_entry(i, |e| e.set_attr(attr))
    }

    /// Change the timestamps (`SetInfo` with new times); `None` leaves one unchanged.
    pub fn set_times(
        &mut self,
        file: &File,
        create: Option<Timestamp>,
        access: Option<Timestamp>,
        modify: Option<Timestamp>,
    ) -> Result<()> {
        self.check_writable(file)?;
        self.update_entry(file.node, |e| {
            if let Some(t) = create {
                e.set_created(&t);
            }
            if let Some(t) = access {
                e.set_accessed(&t);
            }
            if let Some(t) = modify {
                e.set_modified(&t);
            }
        })
    }

    /// Rename or move (`SetInfo` with a new `FileName`). A name starting with `\` is a path
    /// from the root and may move the entry to another directory; otherwise it is relative
    /// to the directory holding the entry. Open handles follow the entry.
    pub fn rename(&mut self, file: &File, new_path: &[u16]) -> Result<()> {
        self.check_writable(file)?;
        let i = file.node;
        if i == ROOT {
            return Err(Error::AccessDenied);
        }
        let parent = self.node(i)?.parent;
        let (target, last) = self.walk_to_parent(parent, new_path)?;
        let result = match last {
            Some(c) if c != DOT && c != DOTDOT => self.rename_into(i, target, c),
            _ => Err(Error::InvalidName),
        };
        self.release(target);
        result
    }

    fn rename_into(&mut self, i: usize, target: usize, comp: &[u16]) -> Result<()> {
        if !self.live(target)?.is_dir() {
            return Err(Error::NotADirectory);
        }
        let long = name::validate(comp).ok_or(Error::InvalidName)?;
        let (old_parent, old_entry, old_first, is_dir) = {
            let n = self.node(i)?;
            (n.parent, n.entry, n.first_slot, n.is_dir())
        };
        if let Some(existing) = self.find(target, long)?
            && !(target == old_parent && existing.entry == old_entry)
        {
            return Err(Error::AlreadyExists);
        }
        if is_dir {
            // Refuse to move a directory under itself.
            let mut a = target;
            for _ in 0..self.nodes.len() {
                if a == i {
                    return Err(Error::AccessDenied);
                }
                if a == ROOT {
                    break;
                }
                a = self.node(a)?.parent;
            }
        }
        let raw = self
            .read_raw(old_parent, old_entry)?
            .ok_or(Error::Corrupt)?;
        if is_dir && target != old_parent {
            // Its `..` is rewritten below: its chain is walked before anything is written.
            self.extents(i)?;
        }
        // The new entries go in before the old ones go, so a failure part-way leaves the file
        // reachable under at least one name.
        let (entry, first_slot) = self.insert_entry(target, long, raw)?;
        self.remove_entries(old_parent, old_first, old_entry)?;
        if is_dir && target != old_parent {
            let dotdot = if target == ROOT {
                0
            } else {
                self.node(target)?.first_cluster
            };
            if let Some(mut e) = self.read_raw(i, 1)?
                && e.is_dot()
            {
                e.set_cluster(dotdot);
                self.write_raw(i, 1, &e)?;
            }
        }
        let n = self.node_mut(i)?;
        n.entry = entry;
        n.first_slot = first_slot;
        if old_parent != target {
            n.parent = target;
            self.acquire(target);
            self.release(old_parent);
        }
        Ok(())
    }

    // ---- volume ----

    /// `GetInfo(EFI_FILE_SYSTEM_INFO)`. The first call on a volume without a valid FSInfo
    /// free count scans the FAT.
    pub fn volume_info(&mut self) -> Result<VolumeInfo> {
        let label = self.volume_label()?;
        let cs = self.vol.layout.cluster_size as u64;
        let free = self.vol.free_clusters()? as u64;
        Ok(VolumeInfo {
            label,
            volume_size: self.vol.layout.cluster_count as u64 * cs,
            free_space: free * cs,
            block_size: self.vol.layout.cluster_size,
            read_only: self.read_only,
            fat_type: self.vol.layout.fat_type,
        })
    }

    fn label_entry(&mut self) -> Result<Option<(u32, RawEntry)>> {
        let mut index = 0;
        while let Some(raw) = self.read_raw(ROOT, index)? {
            if raw.is_end() {
                break;
            }
            if !raw.is_free() && raw.is_volume_label() {
                return Ok(Some((index, raw)));
            }
            index += 1;
        }
        Ok(None)
    }

    /// The volume label: the root directory's label entry, else the boot sector's.
    pub fn volume_label(&mut self) -> Result<Vec<u16>> {
        let raw = match self.label_entry()? {
            Some((_, e)) => e.name(),
            None => self.vol.layout.label,
        };
        if &raw == b"NO NAME    " {
            return Ok(Vec::new());
        }
        Ok(try_to_vec(&name::label_display(&raw))?)
    }

    /// Set the volume label (`SetInfo(EFI_FILE_SYSTEM_VOLUME_LABEL)`) in the root directory;
    /// an empty label removes it. Up to 11 characters valid in short names (and spaces);
    /// lower case is upper-cased.
    pub fn set_volume_label(&mut self, label: &[u16]) -> Result<()> {
        if self.read_only {
            return Err(Error::WriteProtected);
        }
        let label = &label[..label.iter().position(|&u| u == 0).unwrap_or(label.len())];
        if label.len() > 11 {
            return Err(Error::InvalidName);
        }
        let mut raw = [b' '; 11];
        for (o, &u) in raw.iter_mut().zip(label) {
            let b = u8::try_from(name::upcase(u)).map_err(|_| Error::InvalidName)?;
            if !(b == b' ' || name::valid_short_char(b)) {
                return Err(Error::InvalidName);
            }
            *o = b;
        }
        let existing = self.label_entry()?;
        if label.iter().all(|&u| u == b' ' as u16) {
            if let Some((index, _)) = existing {
                self.remove_entries(ROOT, index, index)?;
            }
            return Ok(());
        }
        let now = self.clock.now();
        match existing {
            Some((index, mut e)) => {
                e.set_name(&raw);
                e.set_modified(&now);
                self.write_raw(ROOT, index, &e)
            }
            None => {
                let mut e = RawEntry([0; 32]);
                e.set_name(&raw);
                e.set_attr(dirent::ATTR_VOLUME_ID);
                e.set_modified(&now);
                let index = self.claim_run(ROOT, 1)?;
                self.write_raw(ROOT, index, &e)
            }
        }
    }
}

enum Data<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
    Zero(u64),
}

impl Data<'_> {
    fn len(&self) -> u64 {
        match self {
            Data::Read(b) => b.len() as u64,
            Data::Write(b) => b.len() as u64,
            Data::Zero(n) => *n,
        }
    }
}
