// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Test support: in-memory and file-backed devices that count requests, a small FAT
//! formatter, and the macOS `newfs_msdos` / `fsck_msdos` oracles when present.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
#![allow(dead_code)]

use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use cardea_fat::{
    BlockDevice, Error, FatType, File, FileInfo, FileSystem, FixedClock, IoError, MountOptions,
    OpenMode, Timestamp,
};

pub struct MemDevice {
    pub data: Vec<u8>,
    pub block_size: u32,
    pub reads: usize,
    pub writes: usize,
    pub flushes: usize,
    pub read_only: bool,
}

impl MemDevice {
    pub fn new(data: Vec<u8>, block_size: u32) -> Self {
        MemDevice {
            data,
            block_size,
            reads: 0,
            writes: 0,
            flushes: 0,
            read_only: false,
        }
    }

    fn range(&self, lba: u64, len: usize) -> Result<std::ops::Range<usize>, IoError> {
        let bs = self.block_size as usize;
        if len == 0 || !len.is_multiple_of(bs) {
            return Err(IoError::OutOfRange);
        }
        let start = lba as usize * bs;
        let end = start + len;
        if end > self.data.len() / bs * bs {
            return Err(IoError::OutOfRange);
        }
        Ok(start..end)
    }
}

impl BlockDevice for MemDevice {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        (self.data.len() / self.block_size as usize) as u64
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let r = self.range(lba, buf.len())?;
        self.reads += 1;
        buf.copy_from_slice(&self.data[r]);
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
        if self.read_only {
            return Err(IoError::WriteProtected);
        }
        let r = self.range(lba, buf.len())?;
        self.writes += 1;
        self.data[r].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.flushes += 1;
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// A read-only device over an image file, for the large fixtures.
pub struct FileDevice {
    file: std::fs::File,
    blocks: u64,
    pub reads: usize,
}

impl FileDevice {
    pub fn open(path: &Path) -> Option<Self> {
        let file = std::fs::File::open(path).ok()?;
        let blocks = file.metadata().ok()?.len() / 512;
        Some(FileDevice {
            file,
            blocks,
            reads: 0,
        })
    }
}

impl BlockDevice for FileDevice {
    fn block_size(&self) -> u32 {
        512
    }
    fn num_blocks(&self) -> u64 {
        self.blocks
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if lba + (buf.len() / 512) as u64 > self.blocks {
            return Err(IoError::OutOfRange);
        }
        self.reads += 1;
        self.file
            .read_exact_at(buf, lba * 512)
            .map_err(|_| IoError::Device)
    }
    fn write_blocks(&mut self, _: u64, _: &[u8]) -> Result<(), IoError> {
        Err(IoError::WriteProtected)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        true
    }
}

pub fn fixtures_dir() -> PathBuf {
    std::env::var_os("CARDEA_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                "/private/tmp/claude-501/-Users-kov-Projects-limina/df036c0c-4ab4-45aa-b348-b1e9c5a7849d/scratchpad/fixtures",
            )
        })
}

/// Where images handed to the external tools are written.
pub fn scratch_dir() -> PathBuf {
    let dir = std::env::var_os("CARDEA_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cardea-fat"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub const NOW: Timestamp = Timestamp {
    year: 2026,
    month: 10,
    day: 18,
    hour: 12,
    minute: 34,
    second: 56,
    nanosecond: 0,
};

pub type Fs = FileSystem<MemDevice, FixedClock>;

pub fn mount(dev: MemDevice) -> Fs {
    FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap()
}

pub fn u(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

pub fn s(u: &[u16]) -> String {
    String::from_utf16(u).unwrap()
}

pub fn open(fs: &mut Fs, from: &File, path: &str, mode: OpenMode) -> Result<File, Error> {
    fs.open(from, &u(path), mode, 0)
}

pub fn mkdir(fs: &mut Fs, from: &File, path: &str) -> File {
    fs.open(from, &u(path), OpenMode::Create, cardea_fat::ATTR_DIRECTORY)
        .unwrap()
}

pub fn list(fs: &mut Fs, dir: &mut File) -> Vec<FileInfo> {
    fs.set_position(dir, 0).unwrap();
    let mut out = Vec::new();
    while let Some(e) = fs.read_dir(dir).unwrap() {
        out.push(e);
    }
    out
}

pub fn names(fs: &mut Fs, dir: &mut File) -> Vec<String> {
    list(fs, dir).iter().map(|e| s(&e.name)).collect()
}

pub fn read_all(fs: &mut Fs, f: &mut File) -> Vec<u8> {
    fs.set_position(f, 0).unwrap();
    let size = fs.info(f).unwrap().size as usize;
    let mut buf = vec![0u8; size + 10];
    let n = fs.read(f, &mut buf).unwrap();
    assert_eq!(n, size);
    buf.truncate(n);
    buf
}

/// Deterministic test data.
pub fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Format a FAT volume in memory: 512-byte sectors, two FATs, the layout `mkfs.fat` uses.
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
    let actual = match clusters {
        c if c < 4085 => FatType::Fat12,
        c if c < 65525 => FatType::Fat16,
        _ => FatType::Fat32,
    };
    assert_eq!(actual, fat, "geometry gives {clusters} clusters");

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
    b[24..26].copy_from_slice(&32u16.to_le_bytes());
    b[26..28].copy_from_slice(&64u16.to_le_bytes());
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
    b[ext + 3..ext + 7].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    b[ext + 7..ext + 18].copy_from_slice(b"NO NAME    ");
    b[ext + 18..ext + 26].copy_from_slice(match fat {
        FatType::Fat12 => b"FAT12   ",
        FatType::Fat16 => b"FAT16   ",
        FatType::Fat32 => b"FAT32   ",
    });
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
                f[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // root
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

/// A FAT12 volume of 2 MiB, a FAT16 of 16 MiB and a FAT32 of 40 MiB, with one-sector
/// clusters so chains are long.
pub fn small_volumes() -> Vec<(FatType, Vec<u8>)> {
    vec![
        (FatType::Fat12, mkfs(FatType::Fat12, 4096, 1)),
        (FatType::Fat16, mkfs(FatType::Fat16, 32768, 1)),
        (FatType::Fat32, mkfs(FatType::Fat32, 81920, 1)),
    ]
}

pub fn have_tool(path: &str) -> bool {
    Path::new(path).exists()
}

/// Create an image with `newfs_msdos`; `None` when the tool is missing.
pub fn newfs(name: &str, fat: FatType, sectors: u32, spc: u32) -> Option<Vec<u8>> {
    if !have_tool("/sbin/newfs_msdos") {
        eprintln!("skipping newfs_msdos image: /sbin/newfs_msdos not found");
        return None;
    }
    let path = scratch_dir().join(name);
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(sectors as u64 * 512).unwrap();
    drop(f);
    let fat_arg = match fat {
        FatType::Fat12 => "12",
        FatType::Fat16 => "16",
        FatType::Fat32 => "32",
    };
    let out = Command::new("/sbin/newfs_msdos")
        .args([
            "-F",
            fat_arg,
            "-c",
            &spc.to_string(),
            "-s",
            &sectors.to_string(),
        ])
        .args(["-v", "CARDEA"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success(), "newfs_msdos failed: {out:?}");
    Some(std::fs::read(&path).unwrap())
}

/// Every FAT copy must be identical (`fsck_msdos` does not compare them).
pub fn assert_fats_identical(img: &[u8]) {
    let bps = u16::from_le_bytes([img[11], img[12]]) as usize;
    let reserved = u16::from_le_bytes([img[14], img[15]]) as usize;
    let nfats = img[16] as usize;
    let fat16 = u16::from_le_bytes([img[22], img[23]]) as usize;
    let fat_secs = if fat16 != 0 {
        fat16
    } else {
        u32::from_le_bytes([img[36], img[37], img[38], img[39]]) as usize
    };
    let fat =
        |i: usize| &img[(reserved + i * fat_secs) * bps..(reserved + (i + 1) * fat_secs) * bps];
    for i in 1..nfats {
        assert!(fat(0) == fat(i), "FAT copy {i} differs from FAT 0");
    }
}

/// Run `fsck_msdos -n` on `img` (written to the scratch dir as `name`) and require a clean
/// result: exit status 0 and nothing but the phase banners and the summary line (it exits 0
/// on some findings it declines to fix, e.g. a wrong FSInfo free count). Also checks the FAT
/// copies, which it does not. Skips the tool when it is missing.
pub fn fsck(name: &str, img: &[u8]) {
    assert_fats_identical(img);
    if !have_tool("/sbin/fsck_msdos") {
        eprintln!("skipping fsck of {name}: /sbin/fsck_msdos not found");
        return;
    }
    let path = scratch_dir().join(name);
    std::fs::write(&path, img).unwrap();
    let out = Command::new("/sbin/fsck_msdos")
        .arg("-n")
        .arg(&path)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("fsck_msdos -n {}:\n{text}", path.display());
    let suspicious = text.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        !(l.starts_with("** ") || l.starts_with("warning: ") && l.contains(" files, "))
    });
    assert!(
        out.status.success() && !suspicious,
        "fsck_msdos reported problems on {}:\n{text}",
        path.display()
    );
}

/// A large device of which only the written blocks exist; the rest reads as zeros. For
/// volumes whose size, not contents, is the point (a FAT of tens of MiB).
pub struct SparseDevice {
    pub block_size: u32,
    pub num_blocks: u64,
    blocks: std::collections::BTreeMap<u64, Vec<u8>>,
    pub reads: usize,
    pub writes: usize,
}

impl SparseDevice {
    pub fn new(block_size: u32, num_blocks: u64) -> Self {
        SparseDevice {
            block_size,
            num_blocks,
            blocks: std::collections::BTreeMap::new(),
            reads: 0,
            writes: 0,
        }
    }

    /// Write `bytes` at a byte offset.
    pub fn put(&mut self, off: u64, bytes: &[u8]) {
        let bs = self.block_size as u64;
        for (i, b) in bytes.iter().enumerate() {
            let pos = off + i as u64;
            let blk = self
                .blocks
                .entry(pos / bs)
                .or_insert_with(|| vec![0; bs as usize]);
            blk[(pos % bs) as usize] = *b;
        }
    }
}

impl BlockDevice for SparseDevice {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size as usize;
        if buf.is_empty()
            || !buf.len().is_multiple_of(bs)
            || lba + (buf.len() / bs) as u64 > self.num_blocks
        {
            return Err(IoError::OutOfRange);
        }
        self.reads += 1;
        for (i, chunk) in buf.chunks_mut(bs).enumerate() {
            match self.blocks.get(&(lba + i as u64)) {
                Some(b) => chunk.copy_from_slice(b),
                None => chunk.fill(0),
            }
        }
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
        let bs = self.block_size as usize;
        if buf.is_empty()
            || !buf.len().is_multiple_of(bs)
            || lba + (buf.len() / bs) as u64 > self.num_blocks
        {
            return Err(IoError::OutOfRange);
        }
        self.writes += 1;
        for (i, chunk) in buf.chunks(bs).enumerate() {
            self.blocks.insert(lba + i as u64, chunk.to_vec());
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// Byte offsets of the first FAT and of the data area of a FAT32 volume laid out by
/// [`fat32_sparse`].
pub struct SparseLayout {
    pub fat_off: u64,
    pub data_off: u64,
}

/// An empty FAT32 volume of `total` 512-byte sectors (one FAT, 32 reserved sectors, no
/// FSInfo) on a sparse device, with `spc` sectors per cluster.
pub fn fat32_sparse(total: u32, spc: u8) -> (SparseDevice, SparseLayout) {
    let bps = 512u32;
    let reserved = 32u32;
    let mut fat_secs = 1u32;
    let clusters = loop {
        let clusters = (total - reserved - fat_secs) / spc as u32;
        let need = ((clusters as u64 + 2) * 4).div_ceil(bps as u64) as u32;
        if need <= fat_secs {
            break clusters;
        }
        fat_secs = need;
    };
    assert!(clusters >= 65525, "{clusters} clusters is not FAT32");
    let mut b = [0u8; 512];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
    b[13] = spc;
    b[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    b[16] = 1;
    b[32..36].copy_from_slice(&total.to_le_bytes());
    b[36..40].copy_from_slice(&fat_secs.to_le_bytes());
    b[44..48].copy_from_slice(&2u32.to_le_bytes());
    b[48..50].copy_from_slice(&0xFFFFu16.to_le_bytes());
    b[510] = 0x55;
    b[511] = 0xAA;
    let mut dev = SparseDevice::new(512, total as u64);
    dev.put(0, &b);
    let fat_off = reserved as u64 * 512;
    dev.put(fat_off, &0x0FFF_FFF8u32.to_le_bytes());
    dev.put(fat_off + 4, &0x0FFF_FFFFu32.to_le_bytes());
    dev.put(fat_off + 8, &0x0FFF_FFFFu32.to_le_bytes());
    let data_off = (reserved + fat_secs) as u64 * 512;
    (dev, SparseLayout { fat_off, data_off })
}

/// A 32-byte short entry at a byte offset of a sparse device.
pub fn put_entry32(
    dev: &mut SparseDevice,
    off: u64,
    name: &[u8; 11],
    attr: u8,
    cluster: u32,
    size: u32,
) {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    dev.put(off, &e);
}
