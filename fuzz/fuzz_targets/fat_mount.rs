// SPDX-License-Identifier: MIT

//! A hostile FAT image: a populated FAT12 volume with the fuzzer's bytes written over its boot
//! sector, FATs, root and data, then mounted, listed, read and written. Everything must
//! return, and nothing may allocate more than a budget: a hostile chain or directory must
//! cost what it claims, not what the volume holds.

#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use cardea_fat::{
    ATTR_DIRECTORY, FatType, FileSystem, FixedClock, MountOptions, OpenMode, Timestamp,
};
use cardea_fuzz_storage::{Cursor, MemDevice, mkfs};
use libfuzzer_sys::fuzz_target;

/// Live bytes allocated by the target: the budget a hostile image must stay within.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
const BUDGET: usize = 64 << 20;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        assert!(
            live <= BUDGET,
            "{live} bytes live: over the {BUDGET}-byte budget"
        );
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const NOW: Timestamp = Timestamp {
    year: 2026,
    month: 10,
    day: 18,
    hour: 1,
    minute: 2,
    second: 3,
    nanosecond: 0,
};

fn u(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// A 2 MiB FAT12 volume with directories, long names and multi-cluster files.
fn template() -> &'static Vec<u8> {
    static T: OnceLock<Vec<u8>> = OnceLock::new();
    T.get_or_init(|| {
        let img = mkfs(FatType::Fat12, 4096, 1);
        let mut fs = FileSystem::mount(
            MemDevice::new(img, 512),
            FixedClock(NOW),
            MountOptions::default(),
        )
        .unwrap();
        let root = fs.root();
        let d = fs
            .open(&root, &u("EFI"), OpenMode::Create, ATTR_DIRECTORY)
            .unwrap();
        let b = fs
            .open(&d, &u("Boot loaders"), OpenMode::Create, ATTR_DIRECTORY)
            .unwrap();
        for (i, dir) in [&root, &d, &b].into_iter().enumerate() {
            for j in 0..4 {
                let mut f = fs
                    .open(
                        dir,
                        &u(&format!("file with long name {j}.efi")),
                        OpenMode::Create,
                        0,
                    )
                    .unwrap();
                let data: Vec<u8> = (0..700 * (j + 1)).map(|k| (k * 7 + i + j) as u8).collect();
                fs.write(&mut f, &data).unwrap();
                fs.close(f).unwrap();
            }
        }
        fs.close(b).unwrap();
        fs.close(d).unwrap();
        fs.close(root).unwrap();
        fs.unmount().unwrap().data
    })
}

/// Byte ranges worth corrupting: the boot sector, the FATs, the root and the first data.
const REGIONS: [(usize, usize); 5] = [
    (0, 512),
    (512, 512),
    (1024, 2048),
    (7 * 512, 4096),
    (39 * 512, 8192),
];

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let mut img = template().clone();
    let bs = [512u32, 4096][(c.u8() & 1) as usize];
    let patches = c.u8() % 24;
    for _ in 0..patches {
        let (start, len) = REGIONS[(c.u8() % 5) as usize];
        let off = start + (c.u16() as usize % len);
        img[off] = c.u8();
    }
    let Ok(mut fs) = FileSystem::mount(
        MemDevice::new(img, bs),
        FixedClock(NOW),
        MountOptions::default(),
    ) else {
        return;
    };
    let _ = fs.volume_info();
    let _ = fs.volume_label();
    // Walk the tree, reading every file and poking every handle; bounded so a hostile
    // self-referential directory ends.
    let root = fs.root();
    let mut stack = vec![(root, 0u8)];
    let mut visited = 0u32;
    while let Some((mut dir, depth)) = stack.pop() {
        let mut entries = 0;
        while let Ok(Some(e)) = fs.read_dir(&mut dir) {
            entries += 1;
            visited += 1;
            if entries > 200 || visited > 1000 {
                break;
            }
            if e.name.iter().all(|&ch| ch == b'.' as u16) {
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
            let mut buf = vec![0u8; 8192];
            let _ = fs.read(&mut h, &mut buf);
            let _ = fs.set_position(&mut h, c.u64());
            let _ = fs.write(&mut h, &buf[..(c.u8() as usize * 7)]);
            let _ = fs.set_size(&h, c.u16() as u64);
            match c.u8() % 4 {
                0 => {
                    let _ = fs.rename(&h, &u("renamed"));
                    let _ = fs.close(h);
                }
                1 => {
                    let _ = fs.delete(h);
                }
                _ => {
                    let _ = fs.close(h);
                }
            }
        }
        if let Ok(mut h) = fs.open(&dir, &u("new file"), OpenMode::Create, 0) {
            let _ = fs.write(&mut h, &[0x5A; 3000]);
            let _ = fs.close(h);
        }
        if let Ok(h) = fs.open(&dir, &u("new dir"), OpenMode::Create, ATTR_DIRECTORY) {
            let _ = fs.delete(h);
        }
        let _ = fs.close(dir);
    }
    let _ = fs.set_volume_label(&u("FUZZ"));
    let _ = fs.flush();
    let _ = fs.unmount();
});
