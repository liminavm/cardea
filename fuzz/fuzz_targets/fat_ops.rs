// SPDX-License-Identifier: MIT

//! A caller's operations on a sound volume: an arbitrary script of opens, reads, writes at
//! arbitrary positions, truncations, renames, deletes and metadata changes, with arbitrary
//! arguments. Nothing may panic, and what is left on disk must pass the mini-fsck: identical
//! FAT copies, every chain walkable and used once, every file's chain covering its size, the
//! FSInfo count equal to the table's.

#![no_main]

use cardea_fat::{
    ATTR_DIRECTORY, ATTR_SETTABLE, FatType, File, FileSystem, FixedClock, MountOptions, OpenMode,
    Timestamp,
};
use cardea_fuzz_storage::{Cursor, MemDevice, fsck, mkfs};
use libfuzzer_sys::fuzz_target;

const NOW: Timestamp = Timestamp {
    year: 2026,
    month: 10,
    day: 18,
    hour: 1,
    minute: 2,
    second: 3,
    nanosecond: 0,
};

const NAMES: [&str; 8] = [
    "A",
    "readme.txt",
    "A long file name.txt",
    "dir",
    "dir\\inner",
    "\\dir\\inner\\deep.bin",
    "..",
    "EFI\\BOOT\\BOOTAA64.EFI",
];

fn name(c: &mut Cursor) -> Vec<u16> {
    let sel = c.u8();
    if sel & 0x80 == 0 {
        return NAMES[(sel % 8) as usize].encode_utf16().collect();
    }
    let n = (sel & 0x7F) as usize % 40;
    (0..n).map(|_| c.u16()).collect()
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let (fat, img) = match c.u8() % 3 {
        0 => (FatType::Fat12, mkfs(FatType::Fat12, 4096, 1)),
        1 => (FatType::Fat16, mkfs(FatType::Fat16, 16384, 2)),
        _ => (FatType::Fat32, mkfs(FatType::Fat32, 81920, 1)),
    };
    let mut fs = FileSystem::mount(
        MemDevice::new(img, 512),
        FixedClock(NOW),
        MountOptions::default(),
    )
    .unwrap();
    assert_eq!(fs.fat_type(), fat);
    let mut handles: Vec<Option<File>> = vec![Some(fs.root())];
    let mut steps = 0;
    while !c.done() && steps < 400 {
        steps += 1;
        let h = (c.u8() as usize) % handles.len();
        let op = c.u8() % 16;
        match op {
            0 | 1 => {
                let Some(from) = &handles[h] else { continue };
                let mode =
                    [OpenMode::Read, OpenMode::ReadWrite, OpenMode::Create][(c.u8() % 3) as usize];
                let attr = c.u8() & (ATTR_SETTABLE | ATTR_DIRECTORY);
                let path = name(&mut c);
                if let Ok(f) = fs.open(from, &path, mode, attr)
                    && handles.len() < 16
                {
                    handles.push(Some(f));
                }
            }
            2 => {
                if let Some(f) = &mut handles[h] {
                    let mut buf = vec![0u8; (c.u16() as usize) % 20000];
                    let _ = fs.read(f, &mut buf);
                }
            }
            3 | 4 => {
                if let Some(f) = &mut handles[h] {
                    let n = (c.u16() as usize) % 20000;
                    let v = c.u8();
                    let _ = fs.write(f, &vec![v; n]);
                }
            }
            5 => {
                if let Some(f) = &mut handles[h] {
                    let pos = match c.u8() % 4 {
                        0 => u64::MAX,
                        1 => c.u64(),
                        _ => c.u16() as u64,
                    };
                    let _ = fs.set_position(f, pos);
                }
            }
            6 => {
                if let Some(f) = &handles[h] {
                    let size = match c.u8() % 3 {
                        0 => c.u64(),
                        _ => c.u16() as u64 * 3,
                    };
                    let _ = fs.set_size(f, size);
                }
            }
            7 => {
                if let Some(f) = &handles[h] {
                    let to = name(&mut c);
                    let _ = fs.rename(f, &to);
                }
            }
            8 => {
                if h != 0
                    && let Some(f) = handles[h].take()
                {
                    let _ = fs.delete(f);
                }
            }
            9 => {
                if h != 0
                    && let Some(f) = handles[h].take()
                {
                    let _ = fs.close(f);
                }
            }
            10 => {
                if let Some(f) = &handles[h] {
                    let _ = fs.set_attributes(f, c.u8());
                }
            }
            11 => {
                if let Some(f) = &handles[h] {
                    let t = Timestamp {
                        year: c.u16(),
                        month: c.u8(),
                        day: c.u8(),
                        hour: c.u8(),
                        minute: c.u8(),
                        second: c.u8(),
                        nanosecond: c.u32(),
                    };
                    let _ = fs.set_times(f, Some(t), Some(t), Some(t));
                }
            }
            12 => {
                if let Some(f) = &mut handles[h] {
                    let _ = fs.set_position(f, 0);
                    for _ in 0..(c.u8() % 32) {
                        if !matches!(fs.read_dir(f), Ok(Some(_))) {
                            break;
                        }
                    }
                    let _ = fs.peek_dir(f);
                }
            }
            13 => {
                let _ = fs.volume_info();
                let _ = fs.volume_label();
            }
            14 => {
                let label = name(&mut c);
                let _ = fs.set_volume_label(&label);
            }
            _ => {
                let _ = fs.flush();
                if let Some(f) = &handles[h] {
                    let _ = fs.info(f);
                }
            }
        }
    }
    for f in handles.into_iter().flatten() {
        let _ = fs.close(f);
    }
    let dev = fs.unmount().unwrap();
    if let Err(e) = fsck(&dev.data) {
        panic!("fsck: {e}");
    }
    // Everything the script left behind can be mounted and walked again.
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let mut root = fs.root();
    let mut n = 0;
    while let Some(e) = fs.read_dir(&mut root).unwrap() {
        n += 1;
        assert!(n <= 65536);
        if e.is_directory() {
            continue;
        }
        let mut f = fs.open(&root, &e.name, OpenMode::Read, 0).unwrap();
        let mut buf = vec![0u8; e.size as usize];
        assert_eq!(fs.read(&mut f, &mut buf).unwrap(), e.size as usize);
        fs.close(f).unwrap();
    }
});
