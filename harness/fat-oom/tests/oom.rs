// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Allocation failure: every operation is run with the k-th and every later allocation
//! refused, for each k until the operation no longer reaches one. The answer must be success or
//! `Error::OutOfMemory` (an infallible allocation left in the crate aborts this binary), and a
//! refused operation must have changed nothing a caller can see: no half-created entry, no
//! clusters lost, a volume `fsck_msdos` passes.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is injected, not handled, here"
)]
#[path = "../../../crates/fat/tests/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use cardea_fat::{ATTR_DIRECTORY, Error, File, FileSystem, FixedClock, MountOptions, OpenMode};
use common::*;

/// The system allocator, refusing on this thread every allocation from the `ARM`-th on.
struct Refusing;

thread_local! {
    static ARM: Cell<Option<usize>> = const { Cell::new(None) };
    static SEEN: Cell<usize> = const { Cell::new(0) };
    static REFUSED: Cell<bool> = const { Cell::new(false) };
}

fn refuse() -> bool {
    ARM.try_with(|arm| {
        let Some(k) = arm.get() else {
            return false;
        };
        let n = SEEN.get();
        SEEN.set(n + 1);
        let refuse = n >= k;
        if refuse {
            REFUSED.set(true);
        }
        refuse
    })
    .unwrap_or(false)
}

unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Refusing = Refusing;

/// Run `f` with allocation `k` and every later one refused; whether any was.
fn refusing<T>(k: usize, f: impl FnOnce() -> T) -> (T, bool) {
    SEEN.set(0);
    REFUSED.set(false);
    ARM.set(Some(k));
    let r = f();
    ARM.set(None);
    (r, REFUSED.get())
}

/// The tree every operation starts from: `dir` with a few long names, a file with data and
/// a subdirectory in it.
fn setup(img: &[u8]) -> (Fs, File) {
    let mut fs = mount(MemDevice::new(img.to_vec(), 512));
    let root = fs.root();
    let d = mkdir(&mut fs, &root, "dir");
    fs.close(d).unwrap();
    for k in 0..5 {
        let f = open(
            &mut fs,
            &root,
            &format!("dir\\neighbour number {k}.txt"),
            OpenMode::Create,
        )
        .unwrap();
        fs.close(f).unwrap();
    }
    let mut f = open(&mut fs, &root, "dir\\existing file.txt", OpenMode::Create).unwrap();
    fs.write(&mut f, &pattern(3000, 1)).unwrap();
    fs.close(f).unwrap();
    let d = mkdir(&mut fs, &root, "dir\\sub directory");
    fs.close(d).unwrap();
    (fs, root)
}

fn exists(fs: &mut Fs, root: &File, path: &str) -> bool {
    match open(fs, root, path, OpenMode::Read) {
        Ok(f) => {
            fs.close(f).unwrap();
            true
        }
        Err(Error::NotFound) => false,
        Err(e) => panic!("open {path}: {e:?}"),
    }
}

fn free(fs: &mut Fs) -> u64 {
    fs.volume_info().unwrap().free_space
}

/// What each operation needs prepared before allocation is refused, so the operation itself
/// allocates only what the filesystem does.
struct Prepared {
    path: Vec<u16>,
    file: Option<File>,
    data: Vec<u8>,
    count: usize,
}

struct Case {
    name: &'static str,
    prepare: fn(&mut Fs, &File) -> Prepared,
    run: fn(&mut Fs, &File, &mut Prepared) -> Result<(), Error>,
    /// Checks after a refused run, with allocation allowed again; `free` is the free space
    /// before the run.
    refused: fn(&mut Fs, &File, &mut Prepared, u64),
}

fn plain(path: &str) -> Prepared {
    Prepared {
        path: u(path),
        file: None,
        data: Vec::new(),
        count: 0,
    }
}

fn opened(fs: &mut Fs, root: &File, path: &str, mode: OpenMode) -> Prepared {
    Prepared {
        path: u(path),
        file: Some(open(fs, root, path, mode).unwrap()),
        data: pattern(20_000, 2),
        count: 0,
    }
}

fn open_close(
    fs: &mut Fs,
    root: &File,
    p: &Prepared,
    mode: OpenMode,
    attr: u8,
) -> Result<(), Error> {
    let f = fs.open(root, &p.path, mode, attr)?;
    fs.close(f)
}

const CASES: &[Case] = &[
    Case {
        name: "create",
        prepare: |_, _| plain("dir\\a new file with a long name.txt"),
        run: |fs, root, p| open_close(fs, root, p, OpenMode::Create, 0),
        refused: |fs, root, _, before| {
            assert!(!exists(fs, root, "dir\\a new file with a long name.txt"));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "mkdir",
        prepare: |_, _| plain("dir\\a new directory"),
        run: |fs, root, p| open_close(fs, root, p, OpenMode::Create, ATTR_DIRECTORY),
        refused: |fs, root, _, before| {
            assert!(!exists(fs, root, "dir\\a new directory"));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "open",
        prepare: |_, _| plain("dir\\existing file.txt"),
        run: |fs, root, p| open_close(fs, root, p, OpenMode::Read, 0),
        refused: |_, _, _, _| {},
    },
    Case {
        name: "write",
        prepare: |fs, root| {
            let mut p = opened(fs, root, "dir\\existing file.txt", OpenMode::ReadWrite);
            fs.set_position(p.file.as_mut().unwrap(), u64::MAX).unwrap();
            p
        },
        run: |fs, _, p| fs.write(p.file.as_mut().unwrap(), &p.data).map(drop),
        refused: |fs, _, p, before| {
            let f = p.file.as_mut().unwrap();
            assert_eq!(fs.info(f).unwrap().size, 3000);
            assert_eq!(read_all(fs, f), pattern(3000, 1));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "write_fragmented",
        prepare: |fs, root| {
            let mut a = open(fs, root, "dir\\frag.txt", OpenMode::Create).unwrap();
            let mut b = open(fs, root, "dir\\other.txt", OpenMode::Create).unwrap();
            for _ in 0..4 {
                fs.write(&mut a, &[7u8; 512]).unwrap();
                fs.write(&mut b, &[8u8; 512]).unwrap();
            }
            fs.close(b).unwrap();
            fs.close(a).unwrap();
            let mut p = opened(fs, root, "dir\\frag.txt", OpenMode::ReadWrite);
            fs.set_position(p.file.as_mut().unwrap(), u64::MAX).unwrap();
            p
        },
        run: |fs, _, p| fs.write(p.file.as_mut().unwrap(), &p.data).map(drop),
        refused: |fs, _, p, before| {
            let f = p.file.as_mut().unwrap();
            assert_eq!(fs.info(f).unwrap().size, 2048);
            assert_eq!(read_all(fs, f), vec![7u8; 2048]);
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "set_size",
        prepare: |fs, root| opened(fs, root, "dir\\existing file.txt", OpenMode::ReadWrite),
        run: |fs, _, p| fs.set_size(p.file.as_ref().unwrap(), 200_000),
        refused: |fs, _, p, before| {
            assert_eq!(fs.info(p.file.as_ref().unwrap()).unwrap().size, 3000);
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "read_dir",
        prepare: |fs, root| opened(fs, root, "dir", OpenMode::Read),
        run: |fs, _, p| {
            let d = p.file.as_mut().unwrap();
            while fs.read_dir(d)?.is_some() {
                p.count += 1;
            }
            Ok(())
        },
        refused: |fs, _, p, _| {
            // The entry that could not be reported is reported next: nothing is skipped.
            let d = p.file.as_mut().unwrap();
            while fs.read_dir(d).unwrap().is_some() {
                p.count += 1;
            }
            // `.`, `..`, five neighbours, the file and the subdirectory.
            assert_eq!(p.count, 9);
        },
    },
    Case {
        name: "info",
        prepare: |fs, root| opened(fs, root, "dir\\existing file.txt", OpenMode::Read),
        run: |fs, _, p| fs.info(p.file.as_ref().unwrap()).map(drop),
        refused: |_, _, _, _| {},
    },
    Case {
        name: "rename",
        prepare: |fs, root| {
            let mut p = opened(fs, root, "dir\\existing file.txt", OpenMode::ReadWrite);
            p.path = u("\\moved to the root with a long name.txt");
            p
        },
        run: |fs, _, p| fs.rename(p.file.as_ref().unwrap(), &p.path),
        refused: |fs, root, _, before| {
            assert!(exists(fs, root, "dir\\existing file.txt"));
            assert!(!exists(fs, root, "moved to the root with a long name.txt"));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "rename_dir",
        prepare: |fs, root| {
            let mut p = opened(fs, root, "dir\\sub directory", OpenMode::ReadWrite);
            p.path = u("\\moved directory");
            p
        },
        run: |fs, _, p| fs.rename(p.file.as_ref().unwrap(), &p.path),
        refused: |fs, root, _, before| {
            assert!(exists(fs, root, "dir\\sub directory"));
            assert!(!exists(fs, root, "moved directory"));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "delete",
        prepare: |fs, root| opened(fs, root, "dir\\existing file.txt", OpenMode::ReadWrite),
        run: |fs, _, p| fs.delete(p.file.take().unwrap()),
        refused: |fs, root, _, before| {
            assert!(exists(fs, root, "dir\\existing file.txt"));
            assert_eq!(free(fs), before);
        },
    },
    Case {
        name: "volume_info",
        prepare: |fs, _| {
            fs.set_volume_label(&u("cardea")).unwrap();
            plain("")
        },
        run: |fs, _, _| fs.volume_info().map(drop),
        refused: |_, _, _, _| {},
    },
];

#[test]
fn every_operation_answers_out_of_memory_and_changes_nothing() {
    for (fat, img) in small_volumes() {
        for case in CASES {
            for k in 0.. {
                let (mut fs, root) = setup(&img);
                let mut p = (case.prepare)(&mut fs, &root);
                let before = free(&mut fs);
                let (result, refused) = refusing(k, || (case.run)(&mut fs, &root, &mut p));
                if !refused {
                    assert_eq!(result, Ok(()), "{fat:?} {}", case.name);
                    eprintln!("SWEEP {fat:?} {}: {k} refusal points", case.name);
                    break;
                }
                match result {
                    Ok(()) => {
                        // A degraded path (sector-wise fill, no prefetch, eviction) still
                        // wrote what it was asked to.
                        if let Some(f) = p.file.as_mut()
                            && case.name.starts_with("write")
                        {
                            let all = read_all(&mut fs, f);
                            assert_eq!(&all[all.len() - p.data.len()..], &p.data[..]);
                        }
                        if case.name == "set_size" {
                            let f = p.file.as_mut().unwrap();
                            let all = read_all(&mut fs, f);
                            assert_eq!(all.len(), 200_000);
                            assert!(all[3000..].iter().all(|&b| b == 0));
                        }
                        if case.name == "mkdir" {
                            let root2 = fs.root();
                            let mut d =
                                open(&mut fs, &root2, "dir\\a new directory", OpenMode::Read)
                                    .unwrap();
                            assert_eq!(names(&mut fs, &mut d), [".", ".."]);
                            fs.close(d).unwrap();
                            fs.close(root2).unwrap();
                        }
                    }
                    Err(Error::OutOfMemory) => (case.refused)(&mut fs, &root, &mut p, before),
                    Err(e) => panic!("{fat:?} {} refused at {k}: {e:?}", case.name),
                }
                if let Some(f) = p.file.take() {
                    fs.close(f).unwrap();
                }
                fs.close(root).unwrap();
                let dev = fs.unmount().unwrap();
                {
                    fsck(&format!("oom-{fat:?}-{}-{k}.img", case.name), &dev.data);
                }
            }
        }
    }
}

#[test]
fn mount_answers_out_of_memory() {
    for (fat, img) in small_volumes() {
        for k in 0.. {
            let dev = MemDevice::new(img.clone(), 512);
            let (result, refused) = refusing(k, || {
                FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).map(drop)
            });
            if !refused {
                assert_eq!(result, Ok(()), "{fat:?}");
                assert!(k > 0, "{fat:?}: mount allocates nothing");
                break;
            }
            assert_eq!(result, Err(Error::OutOfMemory), "{fat:?} refused at {k}");
        }
    }
}

/// Once the cache holds a page, reading and writing metadata needs no memory: a full cache
/// evicts instead of growing.
#[test]
fn the_cache_evicts_when_it_cannot_grow() {
    let img = mkfs(cardea_fat::FatType::Fat16, 32768, 1);
    let (mut fs, root) = setup(&img);
    let mut f = open(
        &mut fs,
        &root,
        "dir\\existing file.txt",
        OpenMode::ReadWrite,
    )
    .unwrap();
    // The file's runs are walked (and kept) by a first read.
    assert_eq!(read_all(&mut fs, &mut f), pattern(3000, 1));
    let data = pattern(1000, 3);
    let (r, _) = refusing(0, || {
        fs.set_position(&mut f, 0)?;
        fs.write(&mut f, &data)?;
        fs.flush()
    });
    assert_eq!(r, Ok(()));
    let mut buf = vec![0u8; 1000];
    fs.set_position(&mut f, 0).unwrap();
    assert_eq!(fs.read(&mut f, &mut buf).unwrap(), 1000);
    assert_eq!(buf, data);
    fs.close(f).unwrap();
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    fsck("oom-cache-evicts.img", &dev.data);
}
