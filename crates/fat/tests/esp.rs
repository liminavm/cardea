// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Reading a real Fedora 44 aarch64 EFI System Partition (FAT16, 500 MB).

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod common;

use cardea_fat::{Error, FatType, FileSystem, FixedClock, MountOptions, OpenMode};
use common::{FileDevice, NOW, fixtures_dir, s, u};

/// The reason these tests are ignored: the fixture is 500 MB and lives outside the tree.
const IGNORED: &str = "needs f44-esp.img under CARDEA_FIXTURES (500 MB, not in tree); \
                       cargo test -p cardea-fat --test esp -- --ignored";

fn esp() -> FileSystem<FileDevice, FixedClock> {
    let path = fixtures_dir().join("f44-esp.img");
    let dev = FileDevice::open(&path)
        .unwrap_or_else(|| panic!("{} not found: {IGNORED}", path.display()));
    FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap()
}

#[test]
#[ignore = "needs f44-esp.img under CARDEA_FIXTURES (500 MB, not in tree)"]
fn fedora_esp_listing_and_bootloader() {
    let mut fs = esp();
    assert_eq!(fs.fat_type(), FatType::Fat16);
    assert!(fs.is_read_only());

    let mut root = fs.root();
    let mut root_names = Vec::new();
    while let Some(e) = fs.read_dir(&mut root).unwrap() {
        root_names.push(s(&e.name));
    }
    eprintln!("root: {root_names:?}");
    assert!(root_names.iter().any(|n| n == "EFI"));

    let mut boot = fs
        .open(&root, &u("\\EFI\\BOOT"), OpenMode::Read, 0)
        .unwrap();
    let mut boot_names = Vec::new();
    while let Some(e) = fs.read_dir(&mut boot).unwrap() {
        boot_names.push((s(&e.name), e.size, e.is_directory()));
    }
    eprintln!("EFI/BOOT: {boot_names:?}");
    assert_eq!(boot_names[0].0, ".");
    assert_eq!(boot_names[1].0, "..");
    assert!(boot_names.iter().any(|(n, _, _)| n == "BOOTAA64.EFI"));

    // Case-insensitive, forward slashes, relative to a subdirectory handle.
    let mut f = fs
        .open(&boot, &u("bootaa64.efi"), OpenMode::Read, 0)
        .unwrap();
    let info = fs.info(&f).unwrap();
    let expected = std::fs::read(fixtures_dir().join("pe/BOOTAA64.EFI")).ok();
    let mut data = vec![0u8; info.size as usize];
    let reads_before = fs_reads(&fs);
    let n = fs.read(&mut f, &mut data).unwrap();
    let reads = fs_reads(&fs) - reads_before;
    assert_eq!(n as u64, info.size);
    eprintln!("BOOTAA64.EFI: {} bytes in {reads} device reads", info.size);
    // A 1 MiB file: one request per contiguous run plus the FAT pages to find the runs.
    assert!(reads < 16, "{reads} device reads");
    match expected {
        Some(e) => assert_eq!(data, e, "BOOTAA64.EFI differs from the fixture copy"),
        None => eprintln!("skipping comparison: pe/BOOTAA64.EFI fixture missing"),
    }
    assert_eq!(fs.read(&mut f, &mut data[..10]).unwrap(), 0);

    let shim = fs
        .open(&root, &u("/EFI/fedora/shimaa64.efi"), OpenMode::Read, 0)
        .unwrap();
    assert_eq!(fs.info(&shim).unwrap().size, info.size);
    let cfg = fs.open(&root, &u("EFI\\fedora\\grub.cfg"), OpenMode::Read, 0);
    assert!(cfg.is_ok());

    assert_eq!(
        fs.open(&root, &u("EFI\\BOOT\\BOOTAA64.EFI"), OpenMode::ReadWrite, 0)
            .unwrap_err(),
        Error::WriteProtected
    );
    assert_eq!(
        fs.open(&root, &u("EFI\\nope"), OpenMode::Read, 0)
            .unwrap_err(),
        Error::NotFound
    );

    let vi = fs.volume_info().unwrap();
    eprintln!(
        "label {:?}, size {}, free {}",
        s(&vi.label),
        vi.volume_size,
        vi.free_space
    );
    assert!(vi.free_space > 0 && vi.free_space < vi.volume_size);
}

fn fs_reads(fs: &FileSystem<FileDevice, FixedClock>) -> usize {
    fs.device().reads
}

/// Walk the whole tree and read every file, checking the walk is consistent.
#[test]
#[ignore = "needs f44-esp.img under CARDEA_FIXTURES (500 MB, not in tree)"]
fn fedora_esp_full_walk() {
    let mut fs = esp();
    let root = fs.root();
    let mut stack = vec![(root, String::new())];
    let mut files = 0;
    let mut bytes = 0u64;
    while let Some((mut dir, path)) = stack.pop() {
        while let Some(e) = fs.read_dir(&mut dir).unwrap() {
            let name = s(&e.name);
            if name == "." || name == ".." {
                continue;
            }
            let mut h = fs.open(&dir, &e.name, OpenMode::Read, 0).unwrap();
            if e.is_directory() {
                stack.push((h, format!("{path}/{name}")));
            } else {
                let mut buf = vec![0u8; e.size as usize];
                assert_eq!(fs.read(&mut h, &mut buf).unwrap() as u64, e.size);
                files += 1;
                bytes += e.size;
                fs.close(h).unwrap();
            }
        }
        fs.close(dir).unwrap();
    }
    eprintln!("read {files} files, {bytes} bytes");
    assert!(files > 10);
}
