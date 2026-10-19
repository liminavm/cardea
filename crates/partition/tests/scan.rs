// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
use cardea_partition::{
    BlockRead, ESP_TYPE_GUID, Error, Guid, IoError, MBR_TYPE_GPT, MBR_TYPE_PCAT, MediaNode,
    MemoryDisk, PartitionKind, SIGNATURE_TYPE_GUID, SIGNATURE_TYPE_MBR, TableKind, crc32, scan,
};

/// A large disk of which only a few byte ranges are populated; the rest reads as zeros.
struct SparseDisk {
    block_size: u32,
    num_blocks: u64,
    chunks: Vec<(u64, Vec<u8>)>,
}

impl BlockRead for SparseDisk {
    fn block_size(&self) -> u32 {
        self.block_size
    }
    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let bs = self.block_size as u64;
        if !(buf.len() as u64).is_multiple_of(bs) || lba + buf.len() as u64 / bs > self.num_blocks {
            return Err(IoError::OutOfRange);
        }
        buf.fill(0);
        let start = lba * bs;
        let end = start + buf.len() as u64;
        for (off, data) in &self.chunks {
            let (c0, c1) = (*off, *off + data.len() as u64);
            let (s, e) = (start.max(c0), end.min(c1));
            if s < e {
                buf[(s - start) as usize..(e - start) as usize]
                    .copy_from_slice(&data[(s - c0) as usize..(e - c0) as usize]);
            }
        }
        Ok(())
    }
}

/// The first 34 and last 33 blocks of a 40 GiB Debian disk (GPT, 512-byte blocks): the
/// protective MBR, both headers and both entry arrays, nothing else.
fn debian_disk() -> SparseDisk {
    const HEAD: &[u8] = include_bytes!("data/debian-gpt-head.bin");
    const TAIL: &[u8] = include_bytes!("data/debian-gpt-tail.bin");
    let size: u64 = 40 << 30;
    SparseDisk {
        block_size: 512,
        num_blocks: size / 512,
        chunks: vec![
            (0, HEAD.to_vec()),
            (size - TAIL.len() as u64, TAIL.to_vec()),
        ],
    }
}

fn check_debian(disk: &mut SparseDisk, expect_backup: bool) {
    let t = scan(disk).unwrap();
    match t.kind {
        TableKind::Gpt {
            disk_guid,
            used_backup,
        } => {
            assert_eq!(used_backup, expect_backup);
            assert_eq!(
                disk_guid.to_string(),
                "A0D69230-7657-440E-A9B1-81D1EC7E29FD"
            );
        }
        k => panic!("expected GPT, got {k:?}"),
    }
    let spans: Vec<(u32, u64, u64)> = t
        .partitions
        .iter()
        .map(|p| (p.number(), p.start_lba(), p.num_blocks()))
        .collect();
    assert_eq!(
        spans,
        vec![
            (1, 2048, 32768),
            (2, 34816, 2000896),
            (3, 2035712, 2000896),
            (4, 4036608, 79847424)
        ]
    );
    let esp: Vec<u32> = t
        .partitions
        .iter()
        .filter(|p| p.is_esp())
        .map(|p| p.number())
        .collect();
    assert_eq!(esp, vec![2]);
    for p in &t.partitions {
        let PartitionKind::Gpt(g) = p.kind() else {
            panic!()
        };
        assert_eq!(
            p.media_node(),
            MediaNode::HardDrive {
                mbr_type: MBR_TYPE_GPT,
                signature_type: SIGNATURE_TYPE_GUID,
                signature: g.unique_guid.0,
            }
        );
    }
}

#[test]
fn debian_gpt() {
    let mut disk = debian_disk();
    // The primary header's stored CRC, recomputed independently.
    let mut h = disk.chunks[0].1[512..512 + 92].to_vec();
    let stored = u32::from_le_bytes(h[16..20].try_into().unwrap());
    h[16..20].fill(0);
    assert_eq!(crc32(&h), stored);
    check_debian(&mut disk, false);
}

#[test]
fn debian_gpt_falls_back_to_backup() {
    let mut disk = debian_disk();
    disk.chunks[0].1[512 + 40] ^= 1; // first usable LBA: header CRC now fails
    check_debian(&mut disk, true);

    let mut disk = debian_disk();
    disk.chunks[0].1[1024 + 100] ^= 1; // a name byte: entry-array CRC now fails
    check_debian(&mut disk, true);

    let mut disk = debian_disk();
    disk.chunks[0].1[512..1024].fill(0);
    let tail = disk.chunks[1].1.len();
    disk.chunks[1].1[tail - 512] ^= 1; // and the backup signature
    assert_eq!(scan(&mut disk), Err(Error::CorruptGpt));
}

// ---- in-memory GPT construction ----

struct GptEntry {
    type_guid: Guid,
    unique: Guid,
    start: u64,
    end: u64,
    name: &'static str,
}

fn put_header(disk: &mut [u8], bs: usize, lba: u64, alt: u64, entries_lba: u64, array: &[u8]) {
    let nblocks = (disk.len() / bs) as u64;
    let array_blocks = (array.len() as u64).div_ceil(bs as u64);
    let mut h = vec![0u8; 92];
    h[..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&lba.to_le_bytes());
    h[32..40].copy_from_slice(&alt.to_le_bytes());
    h[40..48].copy_from_slice(&(2 + array_blocks).to_le_bytes());
    h[48..56].copy_from_slice(&(nblocks - 2 - array_blocks).to_le_bytes());
    h[56..72].copy_from_slice(&[0x11; 16]);
    h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    h[80..84].copy_from_slice(&((array.len() / 128) as u32).to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&crc32(array).to_le_bytes());
    let c = crc32(&h);
    h[16..20].copy_from_slice(&c.to_le_bytes());
    let o = lba as usize * bs;
    disk[o..o + 92].copy_from_slice(&h);
    let a = entries_lba as usize * bs;
    disk[a..a + array.len()].copy_from_slice(array);
}

fn build_gpt(bs: usize, nblocks: usize, entries: &[GptEntry]) -> Vec<u8> {
    let mut disk = vec![0u8; bs * nblocks];
    // Protective MBR.
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((nblocks - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    let mut array = vec![0u8; 128 * 128];
    for (i, e) in entries.iter().enumerate() {
        let r = &mut array[i * 128..(i + 1) * 128];
        r[0..16].copy_from_slice(&e.type_guid.0);
        r[16..32].copy_from_slice(&e.unique.0);
        r[32..40].copy_from_slice(&e.start.to_le_bytes());
        r[40..48].copy_from_slice(&e.end.to_le_bytes());
        r[48..56].copy_from_slice(&(1u64 << 63).to_le_bytes());
        for (j, c) in e.name.encode_utf16().enumerate() {
            r[56 + j * 2..58 + j * 2].copy_from_slice(&c.to_le_bytes());
        }
    }
    let array_blocks = array.len().div_ceil(bs) as u64;
    let last = nblocks as u64 - 1;
    put_header(&mut disk, bs, 1, last, 2, &array);
    put_header(&mut disk, bs, last, 1, last - array_blocks, &array);
    disk
}

const LINUX: Guid = Guid::from_fields(
    0x0FC6_3DAF,
    0x8483,
    0x4772,
    [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4],
);

fn sample_entries(first: u64) -> Vec<GptEntry> {
    vec![
        GptEntry {
            type_guid: ESP_TYPE_GUID,
            unique: Guid([1; 16]),
            start: first,
            end: first + 99,
            name: "EFI System",
        },
        GptEntry {
            type_guid: Guid::ZERO,
            unique: Guid::ZERO,
            start: 0,
            end: 0,
            name: "",
        },
        GptEntry {
            type_guid: LINUX,
            unique: Guid([3; 16]),
            start: first + 100,
            end: first + 199,
            name: "root",
        },
    ]
}

#[test]
fn gpt_512_and_4096() {
    for (bs, first) in [(512usize, 34u64), (4096, 6)] {
        let disk = build_gpt(bs, 400, &sample_entries(first));
        let t = scan(&mut MemoryDisk::new(&disk[..], bs as u32)).unwrap();
        assert_eq!(
            t.kind,
            TableKind::Gpt {
                disk_guid: Guid([0x11; 16]),
                used_backup: false
            }
        );
        assert_eq!(t.partitions.len(), 2);
        let esp = &t.partitions[0];
        assert!(esp.is_esp());
        assert_eq!(
            (esp.number(), esp.start_lba(), esp.num_blocks()),
            (1, first, 100)
        );
        assert!(matches!(
            esp.media_node(),
            MediaNode::HardDrive { signature, .. } if signature == [1; 16]
        ));
        let PartitionKind::Gpt(g) = esp.kind() else {
            panic!()
        };
        assert_eq!(String::from_utf16(g.name()).unwrap(), "EFI System");
        assert_eq!(g.attributes, 1 << 63);
        // The unused slot keeps its number: entry index + 1.
        assert_eq!(t.partitions[1].number(), 3);
        assert!(!t.partitions[1].is_esp());

        // Corrupt the primary array: backup at the end of the disk is used.
        let mut bad = disk.clone();
        bad[2 * bs] ^= 0xFF;
        let t2 = scan(&mut MemoryDisk::new(&bad[..], bs as u32)).unwrap();
        assert!(matches!(
            t2.kind,
            TableKind::Gpt {
                used_backup: true,
                ..
            }
        ));
        assert_eq!(t2.partitions, t.partitions);
    }
}

#[test]
fn gpt_skips_bad_entries() {
    let mut entries = sample_entries(34);
    entries.push(GptEntry {
        type_guid: LINUX,
        unique: Guid([4; 16]),
        start: 300,
        end: 10_000, // past the last usable LBA
        name: "big",
    });
    entries.push(GptEntry {
        type_guid: LINUX,
        unique: Guid([5; 16]),
        start: 250,
        end: 240, // end before start
        name: "backwards",
    });
    entries.push(GptEntry {
        type_guid: LINUX,
        unique: Guid([6; 16]),
        start: 260,
        end: 280,
        name: "a",
    });
    entries.push(GptEntry {
        type_guid: LINUX,
        unique: Guid([7; 16]),
        start: 270,
        end: 290, // overlaps "a": both go
        name: "b",
    });
    let disk = build_gpt(512, 400, &entries);
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    let nums: Vec<u32> = t.partitions.iter().map(|p| p.number()).collect();
    assert_eq!(nums, vec![1, 3]);
}

#[test]
fn gpt_hostile_header_is_rejected() {
    let mut disk = build_gpt(512, 400, &sample_entries(34));
    // A header claiming 2^32-1 entries with a valid CRC: must not allocate, falls back.
    let h = &mut disk[512..512 + 92];
    h[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
    h[16..20].fill(0);
    let c = crc32(h);
    h[16..20].copy_from_slice(&c.to_le_bytes());
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert!(matches!(
        t.kind,
        TableKind::Gpt {
            used_backup: true,
            ..
        }
    ));
}

#[test]
fn hybrid_mbr_means_gpt() {
    let mut disk = build_gpt(512, 400, &sample_entries(34));
    // Move the 0xEE entry to slot 2 and put a FAT entry in slot 1, as gdisk's hybrid MBR does.
    let ee: Vec<u8> = disk[446..462].to_vec();
    disk[462..478].copy_from_slice(&ee);
    disk[446..462].fill(0);
    disk[446 + 4] = 0x0C;
    disk[446 + 8..446 + 12].copy_from_slice(&34u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&100u32.to_le_bytes());
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert!(matches!(t.kind, TableKind::Gpt { .. }));
    assert_eq!(t.partitions.len(), 2);
}

// ---- MBR ----

fn mbr_entry(block: &mut [u8], slot: usize, boot: u8, t: u8, start: u32, size: u32) {
    let o = 446 + slot * 16;
    block[o] = boot;
    block[o + 4] = t;
    block[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    block[o + 12..o + 16].copy_from_slice(&size.to_le_bytes());
    block[510] = 0x55;
    block[511] = 0xAA;
}

#[test]
fn fedora_style_mbr() {
    // The stock Fedora aarch64 raw image layout.
    let nblocks = 34816 + 1024000 + 2097152 + 1000;
    let mut b0 = vec![0u8; 512];
    b0[440..444].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    mbr_entry(&mut b0, 0, 0x80, 0x06, 34816, 1024000);
    mbr_entry(&mut b0, 1, 0, 0xEA, 34816 + 1024000, 2097152);
    mbr_entry(&mut b0, 2, 0, 0x83, 34816 + 1024000 + 2097152, 1000);
    let mut disk = SparseDisk {
        block_size: 512,
        num_blocks: nblocks,
        chunks: vec![(0, b0)],
    };
    let t = scan(&mut disk).unwrap();
    assert_eq!(
        t.kind,
        TableKind::Mbr {
            disk_signature: 0xDEAD_BEEF
        }
    );
    assert_eq!(t.partitions.len(), 3);
    let p = &t.partitions[0];
    assert_eq!(
        (p.number(), p.start_lba(), p.num_blocks()),
        (1, 34816, 1024000)
    );
    let MediaNode::HardDrive {
        mbr_type,
        signature_type,
        signature,
    } = p.media_node()
    else {
        panic!()
    };
    assert_eq!(
        (mbr_type, signature_type),
        (MBR_TYPE_PCAT, SIGNATURE_TYPE_MBR)
    );
    assert_eq!(&signature[..4], &[0xEF, 0xBE, 0xAD, 0xDE]);
    assert_eq!(&signature[4..], &[0; 12]);
    assert_eq!(
        p.kind(),
        &PartitionKind::Mbr(cardea_partition::MbrPartition {
            os_type: 0x06,
            bootable: true,
            logical: false,
            disk_signature: 0xDEAD_BEEF,
        })
    );
    // Type 0x06 is FAT16, not the ESP type.
    assert!(!p.is_esp());
    assert_eq!(t.partitions[2].number(), 3);
}

#[test]
fn mbr_esp_and_logicals() {
    let bs = 4096usize;
    let mut disk = vec![0u8; bs * 1000];
    mbr_entry(&mut disk[..bs], 0, 0, 0xEF, 1, 99);
    // Slot 2 left empty; slot 3 is the extended partition 200..1000.
    mbr_entry(&mut disk[..bs], 2, 0, 0x0F, 200, 800);
    // EBR chain at 200 -> 400 -> 600 (empty logical) -> 700.
    let ebr = |disk: &mut Vec<u8>, at: usize, t: u8, rel: u32, size: u32, next: u32| {
        let blk = &mut disk[at * bs..(at + 1) * bs];
        mbr_entry(blk, 0, 0, t, rel, size);
        if next != 0 {
            mbr_entry(blk, 1, 0, 0x05, next, 10);
        }
    };
    ebr(&mut disk, 200, 0x83, 8, 100, 200);
    ebr(&mut disk, 400, 0x82, 1, 50, 400);
    ebr(&mut disk, 600, 0x00, 0, 0, 500);
    ebr(&mut disk, 700, 0x0C, 2, 2000, 0); // too big for the extended partition: skipped
    let t = scan(&mut MemoryDisk::new(&disk[..], bs as u32)).unwrap();
    let got: Vec<(u32, u64, u64, bool)> = t
        .partitions
        .iter()
        .map(|p| (p.number(), p.start_lba(), p.num_blocks(), p.is_esp()))
        .collect();
    assert_eq!(
        got,
        vec![(1, 1, 99, true), (5, 208, 100, false), (6, 401, 50, false)]
    );
}

#[test]
fn ebr_cycle_terminates() {
    let mut disk = vec![0u8; 512 * 1000];
    mbr_entry(&mut disk[..512], 0, 0, 0x05, 100, 900);
    // EBR at 100 links to 300, which links back to 100.
    mbr_entry(&mut disk[100 * 512..101 * 512], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut disk[100 * 512..101 * 512], 1, 0, 0x05, 200, 10);
    mbr_entry(&mut disk[300 * 512..301 * 512], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut disk[300 * 512..301 * 512], 1, 0, 0x05, 0, 10);
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    let nums: Vec<u32> = t.partitions.iter().map(|p| p.number()).collect();
    assert_eq!(nums, vec![5, 6]);
}

#[test]
fn not_a_partition_table() {
    // Blank disk.
    let disk = vec![0u8; 512 * 64];
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::None);

    // A FAT boot sector: boot code where the entries would be.
    let mut fat = vec![0u8; 512 * 64];
    for (i, b) in fat[0x3E..510].iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    fat[510] = 0x55;
    fat[511] = 0xAA;
    let t = scan(&mut MemoryDisk::new(&fat[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::None);

    // An entry past the end of the disk invalidates the table.
    let mut d = vec![0u8; 512 * 64];
    mbr_entry(&mut d[..512], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut d[..512], 1, 0, 0x83, 20, 100);
    let t = scan(&mut MemoryDisk::new(&d[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::None);

    // Overlapping primaries too.
    let mut d = vec![0u8; 512 * 64];
    mbr_entry(&mut d[..512], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut d[..512], 1, 0, 0x83, 5, 10);
    let t = scan(&mut MemoryDisk::new(&d[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::None);
}

#[test]
fn bad_block_size_and_tiny_disks() {
    let d = vec![0u8; 1000];
    assert_eq!(
        scan(&mut MemoryDisk::new(&d[..], 1000)),
        Err(Error::UnsupportedBlockSize)
    );
    let empty: [u8; 0] = [];
    let t = scan(&mut MemoryDisk::new(&empty[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::None);
    // A protective MBR on a one-block disk: no room for any GPT header.
    let mut one = vec![0u8; 512];
    mbr_entry(&mut one, 0, 0, 0xEE, 1, 1);
    assert_eq!(
        scan(&mut MemoryDisk::new(&one[..], 512)),
        Err(Error::CorruptGpt)
    );
}

#[test]
fn fuzz_never_panics() {
    let base = build_gpt(512, 200, &sample_entries(34));
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..3000 {
        let mut d = base.clone();
        for _ in 0..(next() % 8 + 1) {
            // Concentrate on the MBR, both headers and the start of the array.
            let region = [0usize, 512, 1024, 199 * 512][(next() % 4) as usize];
            let off = region + (next() % 512) as usize;
            d[off] = next() as u8;
        }
        let _ = scan(&mut MemoryDisk::new(&d[..], 512));
    }
}

/// A disk whose block `fail_lba` cannot be read.
struct FailingDisk {
    inner: MemoryDisk<Vec<u8>>,
    fail_lba: u64,
}

impl BlockRead for FailingDisk {
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let n = buf.len() as u64 / self.block_size() as u64;
        if (lba..lba + n).contains(&self.fail_lba) {
            return Err(IoError::Device);
        }
        self.inner.read_blocks(lba, buf)
    }
}

/// An unreadable EBR ends that chain but keeps every primary and every logical found so
/// far, as edk2's `PartitionDxe/Mbr.c` does (the primaries are installed before the chain
/// is walked, and a read error only ends the walk).
#[test]
fn ebr_read_error_keeps_the_primaries() {
    let mut disk = vec![0u8; 512 * 1000];
    mbr_entry(&mut disk[..512], 0, 0x80, 0xEF, 1, 50);
    mbr_entry(&mut disk[..512], 1, 0, 0x05, 100, 900);
    mbr_entry(&mut disk[100 * 512..101 * 512], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut disk[100 * 512..101 * 512], 1, 0, 0x05, 200, 10);
    // The second EBR, at 300, is unreadable.
    let mut d = FailingDisk {
        inner: MemoryDisk::new(disk, 512),
        fail_lba: 300,
    };
    let t = scan(&mut d).unwrap();
    let got: Vec<(u32, u64, bool)> = t
        .partitions
        .iter()
        .map(|p| (p.number(), p.start_lba(), p.is_esp()))
        .collect();
    assert_eq!(got, vec![(1, 1, true), (5, 101, false)]);
    // The first EBR unreadable: the primaries alone.
    d.fail_lba = 100;
    let nums: Vec<u32> = scan(&mut d)
        .unwrap()
        .partitions
        .iter()
        .map(|p| p.number())
        .collect();
    assert_eq!(nums, vec![1]);
}

/// The protective MBR edk2 accepts (`PartitionDxe/Gpt.c`): an `0xEE` entry starting at LBA 1.
/// One starting elsewhere is an ordinary MBR entry, which the MBR scan then skips
/// (`Mbr.c`: the guard entry of a GPT with no partitions).
#[test]
fn protective_mbr_needs_start_lba_1() {
    let mut disk = build_gpt(512, 400, &sample_entries(34));
    disk[446 + 8..446 + 12].copy_from_slice(&2u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&398u32.to_le_bytes());
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert!(matches!(t.kind, TableKind::Mbr { .. }), "{:?}", t.kind);
    assert!(t.partitions.is_empty());
    // A boot flag on the protective entry does not matter.
    let mut disk = build_gpt(512, 400, &sample_entries(34));
    disk[446] = 0x80;
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert!(matches!(t.kind, TableKind::Gpt { .. }));
    assert_eq!(t.partitions.len(), 2);
}

/// edk2's `PartitionValidMbr` judges a table by its entries' starts, sizes and overlaps,
/// not by the boot indicator byte; and only `0x05` and `0x0F` are extended containers.
#[test]
fn mbr_validity_follows_edk2() {
    let mut d = vec![0u8; 512 * 64];
    mbr_entry(&mut d[..512], 0, 0x01, 0x83, 1, 10);
    mbr_entry(&mut d[..512], 1, 0x7F, 0x85, 20, 10);
    let t = scan(&mut MemoryDisk::new(&d[..], 512)).unwrap();
    assert!(matches!(t.kind, TableKind::Mbr { .. }), "{:?}", t.kind);
    let got: Vec<(u32, u64, bool)> = t
        .partitions
        .iter()
        .map(|p| {
            let PartitionKind::Mbr(m) = p.kind() else {
                panic!()
            };
            (p.number(), p.start_lba(), m.logical)
        })
        .collect();
    // Type 0x85 is published as it is, not expanded.
    assert_eq!(got, vec![(1, 1, false), (2, 20, false)]);
}

// ---- El Torito ----

/// An ISO 9660 descriptor set with an El Torito boot record on a 512-byte-block disk: the
/// primary volume descriptor claiming `vol_space` CD blocks, the boot record pointing at a
/// catalog at CD block 20, and a terminator. `entries` are (media type, sector count, load
/// RBA) for the initial entry and the further bootable entries.
fn build_iso(nblocks: usize, vol_space: u32, entries: &[(u8, u16, u32)]) -> Vec<u8> {
    let mut d = vec![0u8; 512 * nblocks];
    let desc = |d: &mut Vec<u8>, i: usize, ty: u8| {
        let o = 32768 + i * 2048;
        d[o] = ty;
        d[o + 1..o + 6].copy_from_slice(b"CD001");
        o
    };
    let pvd = desc(&mut d, 0, 1);
    d[pvd + 80..pvd + 84].copy_from_slice(&vol_space.to_le_bytes());
    let br = desc(&mut d, 1, 0);
    d[br + 7..br + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
    d[br + 71..br + 75].copy_from_slice(&20u32.to_le_bytes());
    desc(&mut d, 2, 0xff);
    let cat = 20 * 2048;
    d[cat] = 1;
    d[cat + 30] = 0x55;
    d[cat + 31] = 0xaa;
    let sum = (0..16).filter(|&i| i != 14).fold(0u16, |a, i| {
        a.wrapping_add(u16::from_le_bytes([d[cat + i * 2], d[cat + i * 2 + 1]]))
    });
    d[cat + 28..cat + 30].copy_from_slice(&(0u16.wrapping_sub(sum)).to_le_bytes());
    for (i, &(media, sectors, rba)) in entries.iter().enumerate() {
        let e = cat + 32 * (i + 1);
        d[e] = 0x88;
        d[e + 1] = media;
        d[e + 6..e + 8].copy_from_slice(&sectors.to_le_bytes());
        d[e + 8..e + 12].copy_from_slice(&rba.to_le_bytes());
    }
    d
}

#[test]
fn el_torito_images_are_found() {
    // No-emulation image of 8 sectors at CD block 40, and a 1.44M floppy-emulation one at
    // 100, whose size the emulation type dictates.
    let disk = build_iso(20_000, 5000, &[(0, 8, 40), (2, 1, 100)]);
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::ElTorito);
    let got: Vec<(u32, u64, u64, MediaNode)> = t
        .partitions
        .iter()
        .map(|p| (p.number(), p.start_lba(), p.num_blocks(), p.media_node()))
        .collect();
    assert_eq!(
        got,
        vec![
            (1, 160, 32, MediaNode::CdRom { boot_entry: 0 }),
            (
                2,
                400,
                0x50 * 0x02 * 0x12 * 4,
                MediaNode::CdRom { boot_entry: 1 }
            ),
        ]
    );
    assert!(!t.partitions[0].is_esp());
}

/// edk2's order: a valid GPT first, then El Torito, then the MBR (an isohybrid image has
/// both an MBR and a catalog, and boots as a CD).
#[test]
fn el_torito_comes_after_gpt_and_before_mbr() {
    let mut iso = build_iso(2000, 500, &[(0, 8, 40)]);
    mbr_entry(&mut iso[..512], 0, 0x80, 0xEF, 1, 100);
    let t = scan(&mut MemoryDisk::new(&iso[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::ElTorito);
    assert_eq!(t.partitions.len(), 1);

    let mut gpt = build_gpt(512, 2000, &sample_entries(34));
    let iso = build_iso(2000, 500, &[(0, 8, 40)]);
    gpt[32768..].copy_from_slice(&iso[32768..]);
    let t = scan(&mut MemoryDisk::new(&gpt[..], 512)).unwrap();
    assert!(matches!(t.kind, TableKind::Gpt { .. }));
    // A protective MBR whose GPT is corrupt on both ends: El Torito if there is one, the
    // error otherwise.
    gpt[512] ^= 1;
    gpt[1999 * 512] ^= 1;
    let t = scan(&mut MemoryDisk::new(&gpt[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::ElTorito);
    gpt[32768..32768 + 3 * 2048].fill(0);
    assert_eq!(
        scan(&mut MemoryDisk::new(&gpt[..], 512)),
        Err(Error::CorruptGpt)
    );
}

/// Hostile catalog entries: an image starting past the end of the disk on a volume that
/// claims more than the disk holds (which subtracted the start from the last block), one
/// whose size overflows, and one that runs past the disk; each is skipped, never computed.
#[test]
fn el_torito_entries_outside_the_disk_are_skipped() {
    let disk = build_iso(
        2000,
        u32::MAX,
        &[
            (0, 0, 600),
            (0, 0, 10_000),
            (0, u16::MAX, u32::MAX),
            (0, 0, 400),
        ],
    );
    let t = scan(&mut MemoryDisk::new(&disk[..], 512)).unwrap();
    assert_eq!(t.kind, TableKind::ElTorito);
    let got: Vec<(u32, u64, u64)> = t
        .partitions
        .iter()
        .map(|p| (p.number(), p.start_lba(), p.num_blocks()))
        .collect();
    // Only the last: it runs from CD block 400 (device block 1600) to the end of the disk.
    assert_eq!(got, vec![(4, 1600, 400)]);
}
