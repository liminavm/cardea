// SPDX-License-Identifier: MIT

//! Partitions and transfers, arbitrary, against a model that is a byte slice per device: what a
//! device reads is exactly its slice of the disk, a write changes exactly its range, a refused
//! request changes nothing, and nothing ever reaches past the disk or panics.

#![no_main]

use std::num::NonZeroU64;

use arbitrary::Arbitrary;
use cardea_blockdev::{Devices, Error, Key, RamDisk};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Op {
    Partition {
        parent: u8,
        start: u16,
        blocks: u16,
    },
    Read {
        device: u8,
        lba: u32,
        blocks: u8,
    },
    Write {
        device: u8,
        lba: u32,
        blocks: u8,
        fill: u8,
    },
    ReadBytes {
        device: u8,
        offset: u32,
        len: u16,
    },
    WriteBytes {
        device: u8,
        offset: u32,
        len: u16,
        fill: u8,
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    sectors: u8,
    big_blocks: bool,
    read_only: bool,
    ops: Vec<Op>,
}

fuzz_target!(|input: Input| {
    let bs: u32 = if input.big_blocks { 4096 } else { 512 };
    let sectors = u64::from(input.sectors) + 8;
    let mut disk = RamDisk::new(sectors as usize);
    for (i, b) in disk.bytes.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut t: Devices<RamDisk, ()> = Devices::new();
    let Ok(root) = t.add_disk(disk, bs, sectors, input.read_only, Box::new(())) else {
        return;
    };
    let mut model: Vec<u8> = (0..sectors as usize * 512).map(|i| i as u8).collect();
    // Each device's byte range of the disk.
    let blocks = sectors * 512 / u64::from(bs);
    let mut spans: Vec<(Key, u64, u64)> = vec![(root, 0, blocks * u64::from(bs))];
    let pick = |spans: &Vec<(Key, u64, u64)>, i: u8| spans[usize::from(i) % spans.len()];
    for op in input.ops {
        match op {
            Op::Partition {
                parent,
                start,
                blocks,
            } => {
                let (k, at, len) = pick(&spans, parent);
                let (start, n) = (u64::from(start), u64::from(blocks));
                let Some(nz) = NonZeroU64::new(n) else {
                    continue;
                };
                let fits = (start + n) * u64::from(bs) <= len;
                match t.add_partition(k, start, nz, Box::new(())) {
                    Ok(p) => {
                        assert!(fits);
                        spans.push((p, at + start * u64::from(bs), n * u64::from(bs)));
                    }
                    Err(_) => assert!(!fits),
                }
            }
            Op::Read {
                device,
                lba,
                blocks,
            } => {
                let (k, at, len) = pick(&spans, device);
                let mut buf = vec![0u8; usize::from(blocks) * bs as usize];
                let r = t.read(k, u64::from(lba), &mut buf);
                let off = u64::from(lba) * u64::from(bs);
                if buf.is_empty() {
                    assert_eq!(r, Ok(()));
                } else if off + buf.len() as u64 <= len {
                    assert_eq!(r, Ok(()));
                    let s = (at + off) as usize;
                    assert_eq!(buf, model[s..s + buf.len()]);
                } else {
                    assert_eq!(r, Err(Error::OutOfRange));
                }
            }
            Op::Write {
                device,
                lba,
                blocks,
                fill,
            } => {
                let (k, at, len) = pick(&spans, device);
                let buf = vec![fill; usize::from(blocks) * bs as usize];
                let r = t.write(k, u64::from(lba), &buf);
                let off = u64::from(lba) * u64::from(bs);
                if buf.is_empty() {
                    assert_eq!(r, Ok(()));
                } else if off + buf.len() as u64 > len {
                    assert_eq!(r, Err(Error::OutOfRange));
                } else if input.read_only {
                    assert_eq!(r, Err(Error::WriteProtected));
                } else {
                    assert_eq!(r, Ok(()));
                    let s = (at + off) as usize;
                    model[s..s + buf.len()].copy_from_slice(&buf);
                }
            }
            Op::ReadBytes {
                device,
                offset,
                len: n,
            } => {
                let (k, at, len) = pick(&spans, device);
                let mut buf = vec![0u8; usize::from(n)];
                let r = t.read_bytes(k, u64::from(offset), &mut buf);
                if u64::from(offset) + u64::from(n) <= len {
                    assert_eq!(r, Ok(()));
                    let s = (at + u64::from(offset)) as usize;
                    assert_eq!(buf, model[s..s + buf.len()]);
                } else {
                    assert_eq!(r, Err(Error::OutOfRange));
                }
            }
            Op::WriteBytes {
                device,
                offset,
                len: n,
                fill,
            } => {
                let (k, at, len) = pick(&spans, device);
                let buf = vec![fill; usize::from(n)];
                let r = t.write_bytes(k, u64::from(offset), &buf);
                if u64::from(offset) + u64::from(n) > len {
                    assert_eq!(r, Err(Error::OutOfRange));
                } else if buf.is_empty() {
                    assert_eq!(r, Ok(()));
                } else if input.read_only {
                    assert_eq!(r, Err(Error::WriteProtected));
                } else {
                    assert_eq!(r, Ok(()));
                    let s = (at + u64::from(offset)) as usize;
                    model[s..s + buf.len()].copy_from_slice(&buf);
                }
            }
        }
    }
    // Nothing was ever written outside what the model says.
    let mut whole = vec![0u8; (blocks * u64::from(bs)) as usize];
    t.read(root, 0, &mut whole).unwrap();
    assert_eq!(whole, model[..whole.len()]);
});
