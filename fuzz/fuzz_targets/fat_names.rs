// SPDX-License-Identifier: MIT

//! Names a caller passes, in every shape UTF-16 allows: creating an entry must either refuse
//! the name or produce one that the listing shows and that opens again, with its short name
//! and long-name entries consistent (the mini-fsck walks what was written).

#![no_main]

use cardea_fat::{
    ATTR_DIRECTORY, Error, FatType, FileSystem, FixedClock, MountOptions, OpenMode, Timestamp,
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

fn is_sep(u: u16) -> bool {
    u == b'\\' as u16 || u == b'/' as u16
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let img = mkfs(FatType::Fat16, 16384, 1);
    let mut fs = FileSystem::mount(
        MemDevice::new(img, 512),
        FixedClock(NOW),
        MountOptions::default(),
    )
    .unwrap();
    let root = fs.root();
    let mut created: Vec<Vec<u16>> = Vec::new();
    for _ in 0..24 {
        if c.done() {
            break;
        }
        let n = (c.u8() as usize) % 300;
        let name: Vec<u16> = (0..n)
            .map(|_| match c.u8() % 4 {
                0 => c.u8() as u16,
                1 => b'a' as u16 + (c.u8() % 26) as u16,
                _ => c.u16(),
            })
            .collect();
        let attr = if c.u8() & 1 == 0 { 0 } else { ATTR_DIRECTORY };
        match fs.open(&root, &name, OpenMode::Create, attr) {
            Ok(h) => {
                fs.close(h).unwrap();
                // A single non-empty component (an empty path opens the directory itself)
                // names exactly one entry.
                let end = name.iter().position(|&u| u == 0).unwrap_or(name.len());
                let comp = &name[..end];
                let dots = comp == [b'.' as u16] || comp == [b'.' as u16, b'.' as u16];
                if !comp.is_empty() && !dots && !comp.iter().any(|&u| is_sep(u)) {
                    created.push(comp.to_vec());
                }
            }
            Err(
                Error::InvalidName | Error::NotFound | Error::VolumeFull | Error::NotADirectory,
            ) => {}
            Err(e) => panic!("{e:?} creating {name:?}"),
        }
    }
    let mut label = Vec::new();
    for _ in 0..(c.u8() % 14) {
        label.push(c.u16());
    }
    let _ = fs.set_volume_label(&label);
    let _ = fs.volume_label();
    // Every created name opens again, and appears in the listing (trimmed of trailing dots
    // and spaces, as it was stored).
    let mut listed: Vec<Vec<u16>> = Vec::new();
    let mut root = root;
    while let Some(e) = fs.read_dir(&mut root).unwrap() {
        listed.push(e.name);
    }
    for name in &created {
        let h = fs
            .open(&root, name, OpenMode::Read, 0)
            .unwrap_or_else(|e| panic!("{e:?} reopening {name:?}"));
        fs.close(h).unwrap();
        let mut end = name.len();
        while end > 0 && (name[end - 1] == b' ' as u16 || name[end - 1] == b'.' as u16) {
            end -= 1;
        }
        let trimmed = &name[..end];
        assert!(
            listed.iter().any(|l| l.len() == trimmed.len()
                && l.iter().zip(trimmed).all(|(a, b)| upper(*a) == upper(*b))),
            "{name:?} is not listed"
        );
    }
    for name in &listed {
        let h = fs
            .open(&root, name, OpenMode::Read, 0)
            .unwrap_or_else(|e| panic!("{e:?} opening listed {name:?}"));
        fs.close(h).unwrap();
    }
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    if let Err(e) = fsck(&dev.data) {
        panic!("fsck: {e}");
    }
});

fn upper(u: u16) -> u16 {
    char::from_u32(u as u32)
        .and_then(|ch| {
            let mut up = ch.to_uppercase();
            match (up.next(), up.next()) {
                (Some(x), None) if (x as u32) < 0x10000 => Some(x as u16),
                _ => None,
            }
        })
        .unwrap_or(u)
}
