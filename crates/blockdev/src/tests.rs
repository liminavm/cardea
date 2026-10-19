// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

type Table = Devices<RamDisk, u32>;

/// A disk of `sectors` sectors whose byte `i` is `i as u8 ^ (i >> 8) as u8`.
fn disk(t: &mut Table, sectors: usize, block_size: u32, read_only: bool) -> Key {
    let mut d = RamDisk::new(sectors);
    for (i, b) in d.bytes.iter_mut().enumerate() {
        *b = i as u8 ^ (i >> 8) as u8;
    }
    t.add_disk(d, block_size, sectors as u64, read_only, Box::new(0))
        .unwrap()
}

fn bytes_of(t: &mut Table, k: Key) -> Vec<u8> {
    let m = *t.media(k);
    let mut v = vec![0u8; (m.blocks().get() * u64::from(m.block_size())) as usize];
    t.read(k, 0, &mut v).unwrap();
    v
}

fn blocks(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

#[test]
fn a_disk_takes_its_geometry_from_its_capacity() {
    let mut t = Table::new();
    let k = disk(&mut t, 64, 4096, false);
    let m = t.media(k);
    assert_eq!((m.block_size(), m.last_block()), (4096, 7));
    assert!(!m.logical_partition);
    // A block size that is no power of two of at least a sector, and an empty disk, are refused.
    for bs in [0, 256, 768] {
        assert_eq!(
            t.add_disk(RamDisk::new(8), bs, 8, false, Box::new(0)).err(),
            Some(AddError::BlockSize)
        );
    }
    assert_eq!(
        t.add_disk(RamDisk::new(8), 4096, 7, false, Box::new(0))
            .err(),
        Some(AddError::Capacity)
    );
}

#[test]
fn a_partition_reads_its_blocks_of_the_disk() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    let p = t.add_partition(d, 10, blocks(20), Box::new(1)).unwrap();
    let m = *t.media(p);
    assert_eq!((m.block_size(), m.last_block()), (512, 19));
    assert!(m.logical_partition);
    let whole = bytes_of(&mut t, d);
    assert_eq!(bytes_of(&mut t, p), whole[10 * 512..30 * 512]);
    // A partition of a partition composes both offsets.
    let q = t.add_partition(p, 5, blocks(3), Box::new(2)).unwrap();
    assert_eq!(bytes_of(&mut t, q), whole[15 * 512..18 * 512]);
    assert_eq!(t.parent(q), Some(p));
    assert_eq!(t.parent(d), None);
}

#[test]
fn a_partition_must_lie_inside_its_parent() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    assert_eq!(
        t.add_partition(d, 60, blocks(5), Box::new(0)).err(),
        Some(AddError::OutsideParent)
    );
    assert_eq!(
        t.add_partition(d, u64::MAX, blocks(2), Box::new(0)).err(),
        Some(AddError::OutsideParent)
    );
    assert!(t.add_partition(d, 60, blocks(4), Box::new(0)).is_ok());
    assert_eq!(
        t.add_partition(Key(99), 0, blocks(1), Box::new(0)).err(),
        Some(AddError::NoParent)
    );
}

#[test]
fn reads_stay_inside_their_device() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    let p = t.add_partition(d, 10, blocks(20), Box::new(0)).unwrap();
    let mut buf = vec![0u8; 512];
    assert_eq!(t.read(p, 20, &mut buf), Err(Error::OutOfRange));
    assert_eq!(t.read(p, u64::MAX, &mut buf), Err(Error::OutOfRange));
    let mut two = vec![0u8; 1024];
    assert_eq!(t.read(p, 19, &mut two), Err(Error::OutOfRange));
    let mut odd = vec![0u8; 513];
    assert_eq!(t.read(p, 0, &mut odd), Err(Error::BadBufferSize));
    assert_eq!(t.read(p, 0, &mut []), Ok(()));
    assert_eq!(t.read(p, 19, &mut buf), Ok(()));
}

#[test]
fn a_write_is_refused_for_its_range_before_its_protection() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, true);
    let p = t.add_partition(d, 10, blocks(20), Box::new(0)).unwrap();
    assert!(t.media(p).read_only);
    let buf = vec![7u8; 512];
    assert_eq!(t.write(p, 0, &buf), Err(Error::WriteProtected));
    assert_eq!(t.write(p, 20, &buf), Err(Error::OutOfRange));
    assert_eq!(t.write(p, 0, &buf[..100]), Err(Error::BadBufferSize));
    assert_eq!(t.write_bytes(p, 3, &buf[..9]), Err(Error::WriteProtected));
    assert_eq!(
        t.write_bytes(p, 20 * 512, &buf[..1]),
        Err(Error::OutOfRange)
    );
    assert_eq!(t.write_bytes(p, 3, &[]), Ok(()));
}

#[test]
fn a_partition_write_lands_in_its_blocks_only() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    let p = t.add_partition(d, 10, blocks(20), Box::new(0)).unwrap();
    let before = bytes_of(&mut t, d);
    t.write(p, 2, &[0xee; 1024]).unwrap();
    let after = bytes_of(&mut t, d);
    assert_eq!(after[12 * 512..14 * 512], [0xee; 1024]);
    assert_eq!(after[..12 * 512], before[..12 * 512]);
    assert_eq!(after[14 * 512..], before[14 * 512..]);
}

#[test]
fn byte_access_matches_the_bytes_at_any_offset() {
    for bs in [512u32, 4096] {
        let mut t = Table::new();
        let d = disk(&mut t, 64, bs, false);
        let parts = (64 * 512 / bs as u64) / 2;
        let p = t.add_partition(d, 1, blocks(parts), Box::new(0)).unwrap();
        let mut model = bytes_of(&mut t, p);
        let len = model.len() as u64;
        for (off, n) in [
            (0u64, 1usize),
            (3, 9),
            (511, 2),
            (bs as u64 - 1, bs as usize + 2),
            (100, 3 * bs as usize),
            (len - 5, 5),
        ] {
            let mut got = vec![0u8; n];
            t.read_bytes(p, off, &mut got).unwrap();
            assert_eq!(got, model[off as usize..off as usize + n], "read {off}+{n}");
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + off as usize) as u8).collect();
            t.write_bytes(p, off, &data).unwrap();
            model[off as usize..off as usize + n].copy_from_slice(&data);
            assert_eq!(bytes_of(&mut t, p), model, "write {off}+{n}");
        }
        let mut one = [0u8; 1];
        assert_eq!(t.read_bytes(p, len, &mut one), Err(Error::OutOfRange));
        assert_eq!(t.read_bytes(p, u64::MAX, &mut one), Err(Error::OutOfRange));
    }
}

#[test]
fn a_failing_disk_fails_its_partitions() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    let p = t.add_partition(d, 10, blocks(20), Box::new(0)).unwrap();
    t.disks_mut().for_each(|b| b.fail = true);
    let mut buf = vec![0u8; 512];
    assert_eq!(t.read(p, 0, &mut buf), Err(Error::Device));
    assert_eq!(t.write(p, 0, &buf), Err(Error::Device));
    assert_eq!(t.flush(p), Err(Error::Device));
    assert_eq!(t.read_bytes(p, 1, &mut buf[..3]), Err(Error::Device));
}

#[test]
fn only_registered_interfaces_name_a_device() {
    let mut t = Table::new();
    let d = disk(&mut t, 64, 512, false);
    let p = t.add_partition(d, 10, blocks(20), Box::new(5)).unwrap();
    t.register_interface(d, 0x1000).unwrap();
    t.register_interface(p, 0x2000).unwrap();
    t.register_interface(p, 0x2100).unwrap();
    assert_eq!(t.by_interface(0x1000), Some(d));
    assert_eq!(t.by_interface(0x2100), Some(p));
    assert_eq!(t.by_interface(0x2008), None);
    assert_eq!(t.by_interface(0), None);
    assert_eq!(*t.payload(p), 5);
    *t.payload_mut(p) = 6;
    assert_eq!(*t.payload(p), 6);
    assert_eq!(t.keys().collect::<Vec<_>>(), [d, p]);
}

#[test]
fn a_payload_never_moves() {
    let mut t = Table::new();
    let d = disk(&mut t, 8, 512, false);
    let at = t.payload(d) as *const u32 as usize;
    for _ in 0..100 {
        disk(&mut t, 8, 512, false);
    }
    assert_eq!(t.payload(d) as *const u32 as usize, at);
}
