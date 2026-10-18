// SPDX-License-Identifier: MIT

//! A GPT header and entry array, with the CRCs recomputed by the harness so the input reaches
//! the checks behind them: whatever the header claims, the scan must return, and an accepted
//! table's partitions lie inside the disk and do not overlap.

#![no_main]

use cardea_fuzz_storage::{Cursor, MemDevice};
use cardea_partition::{TableKind, crc32, scan};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let bs = [512usize, 1024, 4096][(c.u8() % 3) as usize];
    let nblocks = 2 + (c.u16() % 512) as usize;
    let mut disk = vec![0u8; bs * nblocks];
    // A protective MBR.
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((nblocks - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    // The header: the fuzzer's bytes, signature and CRC supplied.
    let mut header = c.bytes(bs.min(128)).to_vec();
    header.resize(bs, 0);
    header[..8].copy_from_slice(b"EFI PART");
    let last = (nblocks - 1) as u64;
    let where_ = c.u8();
    let lba = if where_ & 1 == 0 { 1 } else { last };
    if where_ & 2 == 0 {
        header[24..32].copy_from_slice(&lba.to_le_bytes());
    }
    // The entry array: wherever the header points, if that is on the disk.
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let num = u32::from_le_bytes(header[80..84].try_into().unwrap()) as u64;
    let size = u32::from_le_bytes(header[84..88].try_into().unwrap()) as u64;
    let array_bytes = num.saturating_mul(size);
    if array_bytes <= 1 << 20 && entries_lba < nblocks as u64 {
        let start = entries_lba as usize * bs;
        let end = (start + array_bytes as usize).min(disk.len());
        let fill = c.bytes(end - start);
        disk[start..start + fill.len()].copy_from_slice(fill);
        if end - start == array_bytes as usize {
            let crc = crc32(&disk[start..end]);
            header[88..92].copy_from_slice(&crc.to_le_bytes());
        }
    }
    let hsize = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    if where_ & 4 == 0 && (92..=bs).contains(&hsize) {
        header[16..20].fill(0);
        let crc = crc32(&header[..hsize]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
    }
    let o = lba as usize * bs;
    disk[o..o + bs].copy_from_slice(&header);
    let mut dev = MemDevice::new(disk, bs as u32);
    let Ok(t) = scan(&mut dev) else {
        return;
    };
    if let TableKind::Gpt { .. } = t.kind {
        for (i, a) in t.partitions.iter().enumerate() {
            assert!(a.end_lba() < nblocks as u64);
            assert!(a.start_lba() >= 2);
            for b in &t.partitions[i + 1..] {
                assert!(a.end_lba() < b.start_lba() || b.end_lba() < a.start_lba());
            }
        }
    }
});
