// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Malformed and hostile images: every failure must be an error, never a panic or a hang.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod common;

use cardea_fat::{Error, FatType, FileSystem, FixedClock, MountOptions, OpenMode};
use common::*;

struct Geometry {
    fat_off: usize,
    fat_bytes: usize,
    root_off: usize,
    data_off: usize,
}

fn geometry(img: &[u8]) -> Geometry {
    let reserved = u16::from_le_bytes([img[14], img[15]]) as usize;
    let root_entries = u16::from_le_bytes([img[17], img[18]]) as usize;
    let fat16 = u16::from_le_bytes([img[22], img[23]]) as usize;
    let fat_secs = if fat16 != 0 {
        fat16
    } else {
        u32::from_le_bytes([img[36], img[37], img[38], img[39]]) as usize
    };
    let root_off = (reserved + 2 * fat_secs) * 512;
    Geometry {
        fat_off: reserved * 512,
        fat_bytes: fat_secs * 512,
        root_off,
        data_off: root_off + root_entries * 32,
    }
}

/// Set a FAT16 entry in both copies.
fn set_fat16(img: &mut [u8], c: usize, v: u16) {
    let g = geometry(img);
    for copy in 0..2 {
        let o = g.fat_off + copy * g.fat_bytes + c * 2;
        img[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
}

fn put_entry(img: &mut [u8], off: usize, name: &[u8; 11], attr: u8, cluster: u16, size: u32) {
    let e = &mut img[off..off + 32];
    e.fill(0);
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn cluster_chain_cycle() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    let g = geometry(&img);
    put_entry(&mut img, g.root_off, b"LOOP    BIN", 0x20, 3, 100_000);
    set_fat16(&mut img, 3, 4);
    set_fat16(&mut img, 4, 5);
    set_fat16(&mut img, 5, 3);
    // A directory whose chain loops on itself.
    put_entry(&mut img, g.root_off + 32, b"LOOPDIR    ", 0x10, 6, 0);
    set_fat16(&mut img, 6, 6);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut f = open(&mut fs, &root, "loop.bin", OpenMode::ReadWrite).unwrap();
    let mut buf = vec![0u8; 100_000];
    assert_eq!(fs.read(&mut f, &mut buf).unwrap_err(), Error::Corrupt);
    assert_eq!(fs.write(&mut f, b"x").unwrap_err(), Error::Corrupt);
    assert_eq!(fs.set_size(&f, 10).unwrap_err(), Error::Corrupt);
    assert_eq!(fs.delete(f).unwrap_err(), Error::Corrupt);
    let mut d = open(&mut fs, &root, "loopdir", OpenMode::ReadWrite).unwrap();
    assert_eq!(fs.read_dir(&mut d).unwrap_err(), Error::Corrupt);
    assert_eq!(
        open(&mut fs, &d, "x", OpenMode::Create).unwrap_err(),
        Error::Corrupt
    );
}

#[test]
fn bad_links_and_sizes() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    let g = geometry(&img);
    // Links past the last cluster, to a free cluster, to a bad cluster, and a first cluster
    // out of range.
    put_entry(&mut img, g.root_off, b"PASTEND BIN", 0x20, 3, 2000);
    set_fat16(&mut img, 3, 0xFFF0);
    put_entry(&mut img, g.root_off + 32, b"TOFREE  BIN", 0x20, 7, 2000);
    set_fat16(&mut img, 7, 8);
    put_entry(&mut img, g.root_off + 64, b"TOBAD   BIN", 0x20, 9, 2000);
    set_fat16(&mut img, 9, 0xFFF7);
    put_entry(&mut img, g.root_off + 96, b"FIRSTBADBIN", 0x20, 0xFFF0, 10);
    // A size larger than the chain.
    put_entry(&mut img, g.root_off + 128, b"SHORT   BIN", 0x20, 11, 5000);
    set_fat16(&mut img, 11, 0xFFFF);
    // A directory without clusters.
    put_entry(&mut img, g.root_off + 160, b"NOCLUS     ", 0x10, 0, 0);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut buf = vec![0u8; 5000];
    for name in ["pastend.bin", "tofree.bin", "tobad.bin", "short.bin"] {
        let mut f = open(&mut fs, &root, name, OpenMode::Read).unwrap();
        assert_eq!(
            fs.read(&mut f, &mut buf).unwrap_err(),
            Error::Corrupt,
            "{name}"
        );
    }
    assert_eq!(
        open(&mut fs, &root, "firstbad.bin", OpenMode::Read).unwrap_err(),
        Error::Corrupt
    );
    assert_eq!(
        open(&mut fs, &root, "noclus", OpenMode::Read).unwrap_err(),
        Error::Corrupt
    );
    // The listing still works and reports what it can.
    let mut root = root;
    assert_eq!(names(&mut fs, &mut root).len(), 6);
}

#[test]
fn malformed_boot_sectors() {
    let good = mkfs(FatType::Fat16, 32768, 1);
    let mount_err = |img: Vec<u8>| {
        FileSystem::mount(
            MemDevice::new(img, 512),
            FixedClock(NOW),
            MountOptions::default(),
        )
        .err()
    };
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut img = good.clone();
        f(&mut img);
        img
    };
    assert_eq!(mount_err(vec![0u8; 512 * 64]), Some(Error::NotFat));
    assert_eq!(mount_err(vec![0u8; 100]), Some(Error::NotFat));
    assert_eq!(mount_err(mutate(&|i| i[12] = 0)), Some(Error::NotFat)); // bytes/sector
    assert_eq!(mount_err(mutate(&|i| i[13] = 0)), Some(Error::NotFat)); // sectors/cluster
    assert_eq!(mount_err(mutate(&|i| i[13] = 3)), Some(Error::NotFat));
    assert_eq!(mount_err(mutate(&|i| i[16] = 0)), Some(Error::NotFat)); // FATs
    assert_eq!(
        mount_err(mutate(&|i| i[14..16].fill(0))),
        Some(Error::NotFat)
    );
    assert_eq!(
        mount_err(mutate(&|i| i[17..19].fill(0))),
        Some(Error::NotFat)
    ); // root entries
    // A FAT too small for the clusters.
    assert_eq!(mount_err(mutate(&|i| i[22] = 2)), Some(Error::Corrupt));
    // Everything past the reserved area claimed by FATs.
    assert_eq!(
        mount_err(mutate(
            &|i| i[22..24].copy_from_slice(&0xFFFFu16.to_le_bytes())
        )),
        Some(Error::NotFat)
    );
    // A FAT32 root cluster out of range.
    let mut f32 = mkfs(FatType::Fat32, 81920, 1);
    f32[44..48].copy_from_slice(&0x0FFF_FFF0u32.to_le_bytes());
    assert_eq!(mount_err(f32), Some(Error::Corrupt));
    // A bogus FSInfo free count is ignored rather than trusted.
    let mut f32 = mkfs(FatType::Fat32, 81920, 1);
    f32[512 + 488..512 + 492].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut fs = mount(MemDevice::new(f32, 512));
    assert!(fs.volume_info().unwrap().free_space > 0);
}

#[test]
fn truncated_device() {
    // The boot sector claims 16 MiB; the device holds 4.
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    img.truncate(4 << 20);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut f = open(&mut fs, &root, "f", OpenMode::Create).unwrap();
    // Allocation stays inside the device.
    let free = fs.volume_info().unwrap().free_space;
    assert!(free < 4 << 20);
    fs.write(&mut f, &vec![1u8; free as usize]).unwrap();
    assert_eq!(fs.write(&mut f, b"x").unwrap_err(), Error::VolumeFull);
    fs.close(f).unwrap();
}

#[test]
fn directory_entry_pointing_at_an_ancestor() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    let g = geometry(&img);
    put_entry(&mut img, g.root_off, b"A          ", 0x10, 2, 0);
    set_fat16(&mut img, 2, 0xFFFF);
    let a = g.data_off;
    put_entry(&mut img, a, b".          ", 0x10, 2, 0);
    put_entry(&mut img, a + 32, b"..         ", 0x10, 0, 0);
    // "A\SELF" is A again.
    put_entry(&mut img, a + 64, b"SELF       ", 0x10, 2, 0);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let deep = "a\\self\\self\\self\\self\\self\\self\\self";
    let mut d = open(&mut fs, &root, deep, OpenMode::Read).unwrap();
    assert_eq!(names(&mut fs, &mut d), vec![".", "..", "SELF"]);
    // A non-empty directory cannot be deleted through its alias either.
    let w = open(&mut fs, &root, "a\\self", OpenMode::ReadWrite).unwrap();
    assert_eq!(fs.delete(w).unwrap_err(), Error::DirectoryNotEmpty);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A volume with some structure to break: nested directories, long names, multi-cluster
/// files.
fn populated(fat: FatType) -> Vec<u8> {
    let img = match fat {
        FatType::Fat12 => mkfs(fat, 4096, 1),
        FatType::Fat16 => mkfs(fat, 32768, 1),
        FatType::Fat32 => mkfs(fat, 81920, 1),
    };
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let d = mkdir(&mut fs, &root, "EFI");
    let b = mkdir(&mut fs, &d, "Boot loaders");
    for (i, dir) in [&root, &d, &b].into_iter().enumerate() {
        for j in 0..6 {
            let mut f = open(
                &mut fs,
                dir,
                &format!("file with long name {j}.efi"),
                OpenMode::Create,
            )
            .unwrap();
            fs.write(&mut f, &pattern(700 * (j + 1), (i * 10 + j) as u32))
                .unwrap();
            fs.close(f).unwrap();
        }
    }
    fs.close(b).unwrap();
    fs.close(d).unwrap();
    fs.close(root).unwrap();
    fs.unmount().unwrap().data
}

/// Exercise everything on a possibly broken volume, ignoring errors.
fn torture(fs: &mut Fs) {
    let root = fs.root();
    let mut stack = vec![(root, 0)];
    let mut visited = 0;
    while let Some((mut dir, depth)) = stack.pop() {
        let mut entries = 0;
        while let Ok(Some(e)) = fs.read_dir(&mut dir) {
            entries += 1;
            visited += 1;
            if entries > 300 || visited > 2000 {
                break;
            }
            if e.name.iter().all(|&c| c == '.' as u16) {
                continue;
            }
            let Ok(mut h) = fs.open(&dir, &e.name, OpenMode::ReadWrite, 0) else {
                continue;
            };
            let _ = fs.info(&h);
            if e.is_directory() {
                if depth < 6 {
                    stack.push((h, depth + 1));
                } else {
                    let _ = fs.close(h);
                }
                continue;
            }
            let mut buf = vec![0u8; 16384];
            let _ = fs.read(&mut h, &mut buf);
            let _ = fs.set_position(&mut h, 100);
            let _ = fs.write(&mut h, b"scribble");
            let _ = fs.set_size(&h, 10);
            if visited % 3 == 0 {
                let _ = fs.rename(&h, &u("renamed by torture"));
            }
            if visited % 4 == 0 {
                let _ = fs.delete(h);
            } else {
                let _ = fs.close(h);
            }
        }
        if let Ok(h) = fs.open(&dir, &u("new file"), OpenMode::Create, 0) {
            let mut h = h;
            let _ = fs.write(&mut h, &[0x5A; 3000]);
            let _ = fs.close(h);
        }
        if let Ok(h) = fs.open(
            &dir,
            &u("new dir"),
            OpenMode::Create,
            cardea_fat::ATTR_DIRECTORY,
        ) {
            let _ = fs.delete(h);
        }
        let _ = fs.close(dir);
    }
    let _ = fs.volume_info();
    let _ = fs.set_volume_label(&u("FUZZ"));
    let _ = fs.flush();
}

#[test]
fn fuzzed_images_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    // CARDEA_FUZZ_ITERS raises the count for a longer soak.
    let iters: usize = std::env::var("CARDEA_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    for fat in [FatType::Fat12, FatType::Fat16, FatType::Fat32] {
        let mut mounted = 0;
        let base = populated(fat);
        let g = geometry(&base);
        let regions = [
            (0usize, 512usize),
            (g.fat_off, 512),
            (g.fat_off + 512, 1024),
            (g.root_off, 1024),
            (g.data_off, 8192),
        ];
        for _ in 0..iters {
            let mut img = base.clone();
            for _ in 0..1 + rng.below(12) {
                let (start, len) = regions[rng.below(regions.len())];
                let off = start + rng.below(len);
                match rng.below(3) {
                    0 => img[off] = rng.next() as u8,
                    1 => img[off] ^= 1 << rng.below(8),
                    _ => img[off] = [0x00, 0xFF, 0xE5, 0x0F, 0x10, 0x2E][rng.below(6)],
                }
            }
            if let Ok(mut fs) = FileSystem::mount(
                MemDevice::new(img, 512),
                FixedClock(NOW),
                MountOptions::default(),
            ) {
                mounted += 1;
                torture(&mut fs);
            }
        }
        eprintln!("{fat:?}: {mounted} of {iters} mutated images mounted");
    }
}

/// FSInfo's free count is a hint the volume may have written wrongly; the count reported and
/// written back comes from the table itself.
#[test]
fn fsinfo_free_count_is_not_trusted_over_the_fat() {
    let mut f32 = mkfs(FatType::Fat32, 81920, 1);
    let probe = mount(MemDevice::new(f32.clone(), 512));
    let mut probe = probe;
    let vi = probe.volume_info().unwrap();
    let cluster_count = (vi.volume_size / 512) as u32;
    // Claim every cluster free, although the root directory holds one.
    f32[512 + 488..512 + 492].copy_from_slice(&cluster_count.to_le_bytes());
    let mut fs = mount(MemDevice::new(f32, 512));
    let vi = fs.volume_info().unwrap();
    assert_eq!(vi.free_space, vi.volume_size - 512);
    let root = fs.root();
    let mut f = open(&mut fs, &root, "f", OpenMode::Create).unwrap();
    fs.write(&mut f, &[1u8; 2048]).unwrap();
    fs.delete(f).unwrap();
    let vi = fs.volume_info().unwrap();
    assert_eq!(vi.free_space, vi.volume_size - 512);
    fs.close(root).unwrap();
    // The scanned count is what reaches FSInfo.
    let dev = fs.unmount().unwrap();
    let stored = u32::from_le_bytes(dev.data[512 + 488..512 + 492].try_into().unwrap());
    assert_eq!(stored, cluster_count - 1);
}

/// Entries behind a directory's END marker (first byte 0) are unreachable by definition
/// (FAT specification §6); a new entry must never be placed behind it, and the marker must
/// still terminate the directory after the entry is written.
#[test]
fn new_entries_never_land_behind_the_end_marker() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    let g = geometry(&img);
    put_entry(&mut img, g.root_off, b"A          ", 0x20, 0, 0);
    // Entry 1 is END; entry 2 looks used; entries 3.. are END again.
    put_entry(&mut img, g.root_off + 64, b"GARBAGE    ", 0x20, 0, 0);
    let mut fs = mount(MemDevice::new(img, 512));
    let mut root = fs.root();
    let name = "needs three slots.txt";
    let h = open(&mut fs, &root, name, OpenMode::Create).unwrap();
    fs.close(h).unwrap();
    let h = open(&mut fs, &root, name, OpenMode::Read).unwrap();
    fs.close(h).unwrap();
    assert_eq!(names(&mut fs, &mut root), vec!["A", name]);
    // A one-slot entry and the volume label take the same path.
    let h = open(&mut fs, &root, "B", OpenMode::Create).unwrap();
    fs.close(h).unwrap();
    fs.set_volume_label(&u("LBL")).unwrap();
    assert_eq!(names(&mut fs, &mut root), vec!["A", name, "B"]);
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    fsck("end-marker.img", &dev.data);
}

/// A hostile chain must cost what the entry claims to address, not what the volume holds:
/// listing a directory whose subdirectories loop on themselves walks at most a directory's
/// worth of clusters per entry. A self-loop never leaves its FAT page, so device reads
/// measure nothing here; the old walk spent one extent per cluster of the volume (16.7M of
/// them, ~0.5 s and 200 MB) per entry, so the oracle is time, with a wide margin: the 16
/// entries of the root cluster took ~8 s before, and take milliseconds now.
#[test]
fn cyclic_subdirectories_list_in_bounded_work() {
    // 2^24 sectors, 1-sector clusters: ~16.7M clusters, a 64 MiB FAT.
    let (mut dev, l) = fat32_sparse(1 << 24, 1);
    let n = 16u32;
    for i in 0..n {
        let c = 3 + i;
        dev.put(l.fat_off + c as u64 * 4, &c.to_le_bytes());
        let mut name = *b"D          ";
        name[1] = b'A' + i as u8;
        put_entry32(&mut dev, l.data_off + i as u64 * 32, &name, 0x10, c, 0);
    }
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let mut root = fs.root();
    let start = std::time::Instant::now();
    let mut count = 0;
    while fs.read_dir(&mut root).unwrap().is_some() {
        count += 1;
    }
    let took = start.elapsed();
    assert_eq!(count, n);
    assert!(
        took < std::time::Duration::from_secs(1),
        "{took:?} for {n} entries"
    );
}

/// A cycle is found within a few times its length, whatever size the entry claims, with
/// no memory spent on the clusters walked: the old walk materialised one extent per cluster
/// of the volume (67M here, ~800 MB and seconds) before reporting the cycle.
#[test]
fn cyclic_chain_under_a_huge_size_is_refused_cheaply() {
    let (mut dev, l) = fat32_sparse(1 << 26, 1);
    dev.put(l.fat_off + 3 * 4, &5u32.to_le_bytes());
    dev.put(l.fat_off + 5 * 4, &3u32.to_le_bytes());
    put_entry32(&mut dev, l.data_off, b"CYC     BIN", 0x20, 3, u32::MAX);
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let root = fs.root();
    let mut f = fs.open(&root, &u("CYC.BIN"), OpenMode::Read, 0).unwrap();
    let mut b = [0u8; 1];
    let start = std::time::Instant::now();
    assert_eq!(fs.read(&mut f, &mut b).unwrap_err(), Error::Corrupt);
    let took = start.elapsed();
    assert!(took < std::time::Duration::from_millis(500), "{took:?}");
}

/// A chain split into more runs than the extent table may hold is refused rather than
/// materialised.
#[test]
fn over_fragmented_chain_is_refused() {
    let (mut dev, l) = fat32_sparse(1 << 24, 1);
    // Every other cluster: one run per cluster, (1 << 20) + 1 of them.
    let runs = (1u32 << 20) + 1;
    let mut c = 3u32;
    for _ in 0..runs {
        dev.put(l.fat_off + c as u64 * 4, &(c + 2).to_le_bytes());
        c += 2;
    }
    dev.put(l.fat_off + c as u64 * 4, &0x0FFF_FFFFu32.to_le_bytes());
    put_entry32(&mut dev, l.data_off, b"FRAG    BIN", 0x20, 3, u32::MAX);
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let root = fs.root();
    let mut f = fs.open(&root, &u("FRAG.BIN"), OpenMode::Read, 0).unwrap();
    let mut b = [0u8; 1];
    assert_eq!(fs.read(&mut f, &mut b).unwrap_err(), Error::Corrupt);
}

/// Write LFN entry `ord` (with the 0x40 last marker where the caller sets it) carrying 13
/// units, for the short entry whose checksum is `csum`.
fn put_lfn(img: &mut [u8], off: usize, ord: u8, units: &[u16; 13], csum: u8) {
    let e = &mut img[off..off + 32];
    e.fill(0);
    e[0] = ord;
    e[11] = 0x0F;
    e[13] = csum;
    let slots: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (slot, u) in slots.iter().zip(units) {
        e[*slot..*slot + 2].copy_from_slice(&u.to_le_bytes());
    }
}

fn short_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// Twenty full long-name entries with no terminator spell a 260-unit name, longer than any
/// name the format allows (255). Such an entry keeps only its short name: every name a
/// listing reports must open again.
#[test]
fn over_long_names_fall_back_to_the_short_name() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    let g = geometry(&img);
    let short = *b"LONG    TXT";
    let csum = short_checksum(&short);
    for i in 0..20u8 {
        let ord = 20 - i;
        let units = [b'a' as u16 + ord as u16; 13];
        put_lfn(
            &mut img,
            g.root_off + i as usize * 32,
            if i == 0 { ord | 0x40 } else { ord },
            &units,
            csum,
        );
    }
    put_entry(&mut img, g.root_off + 20 * 32, &short, 0x20, 0, 0);
    let mut fs = mount(MemDevice::new(img, 512));
    let mut root = fs.root();
    let listed = names(&mut fs, &mut root);
    assert_eq!(listed, vec!["LONG.TXT"]);
    for name in &listed {
        let h = open(&mut fs, &root, name, OpenMode::Read).unwrap();
        fs.close(h).unwrap();
    }
}

/// A chain is walked only as far as the entry addresses: a 512-byte file and a
/// subdirectory, both at the head of a chain running linearly through a 64 MiB FAT, cost
/// a few FAT pages to open, read and list, not the whole table.
#[test]
fn long_chains_cost_what_the_entry_addresses() {
    let (mut dev, l) = fat32_sparse(1 << 24, 1);
    // Clusters 3.. link to their successor, up to the last cluster of the volume.
    let last = (1u32 << 24) - 64;
    let mut c = 3u32;
    let mut chunk = Vec::with_capacity(1 << 20);
    while c < last {
        chunk.clear();
        let end = (c + (1 << 18)).min(last);
        for n in c..end {
            chunk.extend_from_slice(&(n + 1).to_le_bytes());
        }
        dev.put(l.fat_off + c as u64 * 4, &chunk);
        c = end;
    }
    dev.put(l.fat_off + last as u64 * 4, &0x0FFF_FFFFu32.to_le_bytes());
    put_entry32(&mut dev, l.data_off, b"SMALL   BIN", 0x20, 3, 512);
    put_entry32(&mut dev, l.data_off + 32, b"SUBDIR     ", 0x10, 3, 0);
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let mut root = fs.root();
    let before = fs.device().reads;
    let mut f = fs.open(&root, &u("SMALL.BIN"), OpenMode::Read, 0).unwrap();
    let mut b = [0u8; 512];
    assert_eq!(fs.read(&mut f, &mut b).unwrap(), 512);
    fs.close(f).unwrap();
    let mut infos = Vec::new();
    while let Some(e) = fs.read_dir(&mut root).unwrap() {
        infos.push(e);
    }
    assert_eq!(infos.len(), 2);
    assert_eq!(infos[1].physical_size, 4096 * 512);
    let reads = fs.device().reads - before;
    // A directory's physical size walks at most a directory's worth of clusters (4096
    // here, 16 KiB of FAT); the whole table is 131072 sectors.
    assert!(reads < 1024, "{reads} device reads");
}
