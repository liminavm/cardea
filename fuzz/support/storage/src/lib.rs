// SPDX-License-Identifier: MIT

//! Support for the storage fuzz targets: a FAT formatter, an in-memory block device that
//! serves both crates, a byte cursor over the fuzz input, and a mini-fsck that checks what a
//! sequence of operations left on disk against what the format requires.

use cardea_fat::FatType;

/// A disk in memory, counting requests; one implementation for both crates' device traits.
pub struct MemDevice {
    pub data: Vec<u8>,
    pub block_size: u32,
    pub read_only: bool,
}

impl MemDevice {
    pub fn new(data: Vec<u8>, block_size: u32) -> Self {
        MemDevice {
            data,
            block_size,
            read_only: false,
        }
    }

    fn range(&self, lba: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let bs = self.block_size as usize;
        if bs == 0 || len == 0 || !len.is_multiple_of(bs) {
            return None;
        }
        let start = usize::try_from(lba).ok()?.checked_mul(bs)?;
        let end = start.checked_add(len)?;
        (end <= self.data.len() / bs * bs).then_some(start..end)
    }
}

impl cardea_fat::BlockDevice for MemDevice {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        (self.data.len() / self.block_size.max(1) as usize) as u64
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_fat::IoError> {
        let r = self
            .range(lba, buf.len())
            .ok_or(cardea_fat::IoError::OutOfRange)?;
        buf.copy_from_slice(&self.data[r]);
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), cardea_fat::IoError> {
        if self.read_only {
            return Err(cardea_fat::IoError::WriteProtected);
        }
        let r = self
            .range(lba, buf.len())
            .ok_or(cardea_fat::IoError::OutOfRange)?;
        self.data[r].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), cardea_fat::IoError> {
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

impl cardea_partition::BlockRead for MemDevice {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        (self.data.len() / self.block_size.max(1) as usize) as u64
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), cardea_partition::IoError> {
        let r = self
            .range(lba, buf.len())
            .ok_or(cardea_partition::IoError::OutOfRange)?;
        buf.copy_from_slice(&self.data[r]);
        Ok(())
    }
}

/// A cursor over the fuzz input; past its end every read is zero.
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cursor { data, pos: 0 }
    }
    pub fn done(&self) -> bool {
        self.pos >= self.data.len()
    }
    pub fn u8(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    pub fn u64(&mut self) -> u64 {
        (self.u32() as u64) << 32 | self.u32() as u64
    }
    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let end = (self.pos + n).min(self.data.len());
        let s = &self.data[self.pos.min(end)..end];
        self.pos += n;
        s
    }
}

/// Format a FAT volume: 512-byte sectors, two FATs, the layout `mkfs.fat` uses; FAT32 gets an
/// FSInfo sector and a backup boot sector.
pub fn mkfs(fat: FatType, total_sectors: u32, sectors_per_cluster: u8) -> Vec<u8> {
    let bps = 512u32;
    let spc = sectors_per_cluster as u32;
    let (reserved, root_entries) = match fat {
        FatType::Fat32 => (32u32, 0u32),
        _ => (1, 512),
    };
    let root_secs = (root_entries * 32).div_ceil(bps);
    let entry_bits = match fat {
        FatType::Fat12 => 12,
        FatType::Fat16 => 16,
        FatType::Fat32 => 32,
    };
    let mut fat_secs = 1u32;
    let clusters = loop {
        let data = total_sectors - reserved - root_secs - 2 * fat_secs;
        let clusters = data / spc;
        let need = ((clusters as u64 + 2) * entry_bits).div_ceil(8 * bps as u64) as u32;
        if need <= fat_secs {
            break clusters;
        }
        fat_secs = need;
    };
    let mut img = vec![0u8; total_sectors as usize * bps as usize];
    let b = &mut img[..512];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"CARDEA  ");
    b[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
    b[13] = sectors_per_cluster;
    b[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    b[16] = 2;
    b[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
    if total_sectors < 65536 {
        b[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
    } else {
        b[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    }
    b[21] = 0xF8;
    let ext = if fat == FatType::Fat32 {
        b[36..40].copy_from_slice(&fat_secs.to_le_bytes());
        b[44..48].copy_from_slice(&2u32.to_le_bytes());
        b[48..50].copy_from_slice(&1u16.to_le_bytes());
        b[50..52].copy_from_slice(&6u16.to_le_bytes());
        64
    } else {
        b[22..24].copy_from_slice(&(fat_secs as u16).to_le_bytes());
        36
    };
    b[ext] = 0x80;
    b[ext + 2] = 0x29;
    b[ext + 7..ext + 18].copy_from_slice(b"NO NAME    ");
    b[510] = 0x55;
    b[511] = 0xAA;
    let fat_start = (reserved * bps) as usize;
    for copy in 0..2 {
        let f = &mut img[fat_start + (copy * fat_secs * bps) as usize..];
        match fat {
            FatType::Fat12 => f[..3].copy_from_slice(&[0xF8, 0xFF, 0xFF]),
            FatType::Fat16 => f[..4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]),
            FatType::Fat32 => {
                f[..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
                f[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
                f[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            }
        }
    }
    if fat == FatType::Fat32 {
        let fsinfo = &mut img[512..1024];
        fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
        fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
        fsinfo[488..492].copy_from_slice(&(clusters - 1).to_le_bytes());
        fsinfo[492..496].copy_from_slice(&3u32.to_le_bytes());
        fsinfo[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
        let (head, tail) = img.split_at_mut(6 * 512);
        tail[..1024].copy_from_slice(&head[..1024]);
    }
    img
}

/// The geometry of a volume formatted by [`mkfs`] (or any FAT12/16/32 boot sector).
struct Geometry {
    bps: usize,
    cs: usize,
    fat_off: usize,
    fat_bytes: usize,
    nfats: usize,
    root_off: usize,
    root_entries: usize,
    data_off: usize,
    clusters: u32,
    fat: FatType,
    root_cluster: u32,
    fsinfo: Option<usize>,
}

fn geometry(img: &[u8]) -> Geometry {
    let le16 = |o: usize| u16::from_le_bytes([img[o], img[o + 1]]) as usize;
    let le32 = |o: usize| u32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]);
    let bps = le16(11);
    let spc = img[13] as usize;
    let reserved = le16(14);
    let nfats = img[16] as usize;
    let root_entries = le16(17);
    let total = if le16(19) != 0 { le16(19) } else { le32(32) as usize };
    let fat_secs = if le16(22) != 0 { le16(22) } else { le32(36) as usize };
    let root_secs = (root_entries * 32).div_ceil(bps);
    let data_start = reserved + nfats * fat_secs + root_secs;
    let clusters = ((total - data_start) / spc) as u32;
    let fat = if clusters < 4085 {
        FatType::Fat12
    } else if clusters < 65525 {
        FatType::Fat16
    } else {
        FatType::Fat32
    };
    Geometry {
        bps,
        cs: bps * spc,
        fat_off: reserved * bps,
        fat_bytes: fat_secs * bps,
        nfats,
        root_off: (reserved + nfats * fat_secs) * bps,
        root_entries,
        data_off: data_start * bps,
        clusters,
        fat,
        root_cluster: if fat == FatType::Fat32 { le32(44) } else { 0 },
        fsinfo: (fat == FatType::Fat32 && le16(48) != 0 && le16(48) < reserved)
            .then(|| le16(48) * bps),
    }
}

/// What the format requires of a volume our operations wrote: every FAT copy identical, every
/// chain reachable from the root walkable with no cluster used twice and no cycle, every
/// file's chain at least as long as its size, and the FSInfo free count (when set) equal to
/// the table's. Returns the first violation.
pub fn fsck(img: &[u8]) -> Result<(), String> {
    let g = geometry(img);
    for i in 1..g.nfats {
        let a = &img[g.fat_off..g.fat_off + g.fat_bytes];
        let b = &img[g.fat_off + i * g.fat_bytes..g.fat_off + (i + 1) * g.fat_bytes];
        if a != b {
            return Err(format!("FAT copy {i} differs"));
        }
    }
    let fat_get = |c: u32| -> u32 {
        let o = g.fat_off;
        match g.fat {
            FatType::Fat12 => {
                let i = o + c as usize * 3 / 2;
                let v = u16::from_le_bytes([img[i], img[i + 1]]) as u32;
                if c & 1 == 1 { v >> 4 } else { v & 0xFFF }
            }
            FatType::Fat16 => {
                let i = o + c as usize * 2;
                u16::from_le_bytes([img[i], img[i + 1]]) as u32
            }
            FatType::Fat32 => {
                let i = o + c as usize * 4;
                u32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]) & 0x0FFF_FFFF
            }
        }
    };
    let eoc = |v: u32| match g.fat {
        FatType::Fat12 => v >= 0xFF8,
        FatType::Fat16 => v >= 0xFFF8,
        FatType::Fat32 => v >= 0x0FFF_FFF8,
    };
    let max = g.clusters + 1;
    let mut used = vec![false; max as usize + 1];
    // The chain from `first`, marking clusters used; a second use, a bad link or a cycle is an
    // error.
    let follow = |first: u32, used: &mut Vec<bool>| -> Result<Vec<u32>, String> {
        let mut out = Vec::new();
        let mut c = first;
        loop {
            if !(2..=max).contains(&c) {
                return Err(format!("link to cluster {c} outside 2..={max}"));
            }
            if used[c as usize] {
                return Err(format!("cluster {c} used twice (or a cycle)"));
            }
            used[c as usize] = true;
            out.push(c);
            let v = fat_get(c);
            if eoc(v) {
                return Ok(out);
            }
            c = v;
        }
    };
    fn walk(
        img: &[u8],
        g: &Geometry,
        entries: &[u8],
        used: &mut Vec<bool>,
        follow: &dyn Fn(u32, &mut Vec<bool>) -> Result<Vec<u32>, String>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 32 {
            return Err("directories nested deeper than 32".into());
        }
        for e in entries.chunks_exact(32) {
            if e[0] == 0 {
                break;
            }
            if e[0] == 0xE5 || e[11] & 0x3F == 0x0F || e[11] & 0x08 != 0 || e[0] == b'.' {
                continue;
            }
            let lo = u16::from_le_bytes([e[26], e[27]]) as u32;
            let hi = if g.fat == FatType::Fat32 {
                u16::from_le_bytes([e[20], e[21]]) as u32
            } else {
                0
            };
            let first = hi << 16 | lo;
            let size = u32::from_le_bytes([e[28], e[29], e[30], e[31]]) as u64;
            let name = String::from_utf8_lossy(&e[..11]).into_owned();
            if e[11] & 0x10 != 0 {
                if first == 0 {
                    return Err(format!("directory {name:?} without a cluster"));
                }
                let chain = follow(first, used)?;
                let mut bytes = Vec::with_capacity(chain.len() * g.cs);
                for c in chain {
                    let o = g.data_off + (c as usize - 2) * g.cs;
                    bytes.extend_from_slice(&img[o..o + g.cs]);
                }
                walk(img, g, &bytes, used, follow, depth + 1)?;
            } else if first != 0 {
                let chain = follow(first, used)?;
                if ((chain.len() * g.cs) as u64) < size {
                    return Err(format!(
                        "file {name:?}: size {size} but only {} clusters",
                        chain.len()
                    ));
                }
            } else if size != 0 {
                return Err(format!("file {name:?}: size {size} without a cluster"));
            }
        }
        Ok(())
    }
    let root: Vec<u8> = if g.fat == FatType::Fat32 {
        let chain = follow(g.root_cluster, &mut used)?;
        let mut bytes = Vec::new();
        for c in chain {
            let o = g.data_off + (c as usize - 2) * g.cs;
            bytes.extend_from_slice(&img[o..o + g.cs]);
        }
        bytes
    } else {
        img[g.root_off..g.root_off + g.root_entries * 32].to_vec()
    };
    walk(img, &g, &root, &mut used, &follow, 0)?;
    let free = (2..=max).filter(|&c| fat_get(c) == 0).count() as u32;
    if let Some(off) = g.fsinfo {
        let stored = u32::from_le_bytes([img[off + 488], img[off + 489], img[off + 490], img[off + 491]]);
        if stored != 0xFFFF_FFFF && stored != free {
            return Err(format!("FSInfo says {stored} free clusters, the table has {free}"));
        }
    }
    let _ = g.bps;
    Ok(())
}
