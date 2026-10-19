// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Writing on FAT12/16/32 volumes, checked by reading back and by `fsck_msdos -n`.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod common;

use cardea_fat::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READ_ONLY, Error, FatType, FileSystem,
    FixedClock, MountOptions, OpenMode, Timestamp,
};
use common::*;

/// Raw 32-byte entries of a directory cluster, for checking what was put on disk.
fn raw_entries(img: &[u8], offset: usize, count: usize) -> Vec<[u8; 32]> {
    (0..count)
        .map(|i| {
            img[offset + i * 32..offset + i * 32 + 32]
                .try_into()
                .unwrap()
        })
        .collect()
}

/// The scenario every volume goes through.
fn exercise(fs: &mut Fs, cluster: usize) {
    let mut root = fs.root();

    // A plain 8.3 name and a long one.
    let mut a = open(fs, &root, "HELLO.TXT", OpenMode::Create).unwrap();
    assert_eq!(fs.write(&mut a, b"hello, world\n").unwrap(), 13);
    let mut b = open(fs, &root, "A rather long file name.data", OpenMode::Create).unwrap();
    let big = pattern(cluster * 5 + 123, 1);
    assert_eq!(fs.write(&mut b, &big).unwrap(), big.len());
    assert_eq!(read_all(fs, &mut b), big);

    // Writes that straddle cluster boundaries, at odd offsets.
    fs.set_position(&mut b, (cluster - 7) as u64).unwrap();
    fs.write(&mut b, &[0xAA; 20]).unwrap();
    let mut expect = big.clone();
    expect[cluster - 7..cluster + 13].fill(0xAA);
    assert_eq!(read_all(fs, &mut b), expect);

    // Append at EOF via u64::MAX, then a write past EOF leaves a zero gap.
    fs.set_position(&mut b, u64::MAX).unwrap();
    assert_eq!(fs.position(&b), expect.len() as u64);
    fs.write(&mut b, b"tail").unwrap();
    expect.extend_from_slice(b"tail");
    let gap_at = expect.len() as u64 + 3 * cluster as u64 + 5;
    fs.set_position(&mut b, gap_at).unwrap();
    fs.write(&mut b, b"after gap").unwrap();
    expect.resize(gap_at as usize, 0);
    expect.extend_from_slice(b"after gap");
    assert_eq!(read_all(fs, &mut b), expect);

    // Truncate in the middle of a cluster, then extend with zeros through set_size.
    fs.set_size(&b, (cluster * 2 + 1) as u64).unwrap();
    expect.truncate(cluster * 2 + 1);
    assert_eq!(read_all(fs, &mut b), expect);
    fs.set_size(&b, (cluster * 4) as u64).unwrap();
    expect.resize(cluster * 4, 0);
    assert_eq!(read_all(fs, &mut b), expect);
    let info = fs.info(&b).unwrap();
    assert_eq!(info.size, (cluster * 4) as u64);
    assert_eq!(info.physical_size, (cluster * 4) as u64);
    assert_eq!(s(&info.name), "A rather long file name.data");
    assert_eq!(info.modification_time.year, 2026);

    // Truncate to zero frees the chain; writing again reallocates.
    let mut c = open(fs, &root, "zero.bin", OpenMode::Create).unwrap();
    fs.write(&mut c, &pattern(cluster * 3, 2)).unwrap();
    fs.set_size(&c, 0).unwrap();
    assert_eq!(read_all(fs, &mut c), b"");
    fs.set_position(&mut c, 0).unwrap();
    fs.write(&mut c, b"again").unwrap();
    assert_eq!(read_all(fs, &mut c), b"again");
    fs.close(c).unwrap();

    // An empty file stays at cluster 0.
    let e = open(fs, &root, "empty", OpenMode::Create).unwrap();
    fs.close(e).unwrap();

    // Directories, nested, with files in them; create on an existing entry opens it.
    let d = mkdir(fs, &root, "Some Directory");
    let mut sub = mkdir(fs, &d, "sub");
    let mut f = open(fs, &sub, "inner file.txt", OpenMode::Create).unwrap();
    fs.write(&mut f, b"inner").unwrap();
    fs.close(f).unwrap();
    let again = open(
        fs,
        &root,
        "some directory\\SUB\\INNER FILE.TXT",
        OpenMode::Create,
    )
    .unwrap();
    assert_eq!(fs.info(&again).unwrap().size, 5);
    fs.close(again).unwrap();
    assert_eq!(names(fs, &mut sub), vec![".", "..", "inner file.txt"]);
    let dotdot = open(fs, &sub, "..\\..\\HELLO.TXT", OpenMode::Read).unwrap();
    fs.close(dotdot).unwrap();

    // Enough entries to grow a directory past one cluster.
    let per_cluster = cluster / 32;
    for i in 0..per_cluster + 3 {
        let h = open(
            fs,
            &sub,
            &format!("file number {i:03}.txt"),
            OpenMode::Create,
        )
        .unwrap();
        fs.close(h).unwrap();
    }
    assert_eq!(names(fs, &mut sub).len(), per_cluster + 6);
    for i in (0..per_cluster + 3).step_by(2) {
        let h = open(
            fs,
            &sub,
            &format!("file number {i:03}.txt"),
            OpenMode::ReadWrite,
        )
        .unwrap();
        fs.delete(h).unwrap();
    }

    // Rename in place, then across directories with a path from the root.
    fs.rename(&a, &u("greeting.txt")).unwrap();
    assert_eq!(s(&fs.info(&a).unwrap().name), "greeting.txt");
    fs.rename(&a, &u("\\Some Directory\\sub\\moved.txt"))
        .unwrap();
    assert_eq!(
        open(fs, &root, "greeting.txt", OpenMode::Read).unwrap_err(),
        Error::NotFound
    );
    let mut m = open(
        fs,
        &root,
        "\\some directory\\sub\\MOVED.TXT",
        OpenMode::Read,
    )
    .unwrap();
    assert_eq!(read_all(fs, &mut m), b"hello, world\n");
    fs.close(m).unwrap();
    // The handle followed the entry.
    fs.set_position(&mut a, u64::MAX).unwrap();
    fs.write(&mut a, b"more\n").unwrap();
    fs.close(a).unwrap();

    // Move a directory out of its parent: its `..` must follow.
    let moved = open(fs, &d, "sub", OpenMode::ReadWrite).unwrap();
    fs.rename(&moved, &u("\\top level")).unwrap();
    let up = open(fs, &moved, "..", OpenMode::Read).unwrap();
    assert_eq!(fs.info(&up).unwrap().name, Vec::<u16>::new()); // the root
    fs.close(up).unwrap();
    // ...and not into itself.
    assert_eq!(
        fs.rename(&moved, &u("\\top level\\x")).unwrap_err(),
        Error::AccessDenied
    );
    fs.close(moved).unwrap();

    // Deleting a non-empty directory is refused; empty ones go.
    let tl = open(fs, &root, "top level", OpenMode::ReadWrite).unwrap();
    assert_eq!(fs.delete(tl).unwrap_err(), Error::DirectoryNotEmpty);
    let gone = mkdir(fs, &d, "to be deleted");
    fs.delete(gone).unwrap();
    fs.close(sub).unwrap();
    fs.close(d).unwrap();
    fs.close(b).unwrap();

    let listing = names(fs, &mut root);
    for want in [
        "A rather long file name.data",
        "zero.bin",
        "empty",
        "Some Directory",
        "top level",
    ] {
        assert!(
            listing.iter().any(|n| n == want),
            "{want} missing from {listing:?}"
        );
    }
    fs.close(root).unwrap();
}

#[test]
fn scenario_on_formatted_volumes() {
    for (fat, img) in small_volumes() {
        let mut fs = mount(MemDevice::new(img, 512));
        assert_eq!(fs.fat_type(), fat);
        exercise(&mut fs, 512);
        let dev = fs.unmount().unwrap();
        fsck(&format!("scenario-{fat:?}.img"), &dev.data);

        // Everything is there after a fresh mount.
        let mut fs = mount(dev);
        let root = fs.root();
        let mut f = open(&mut fs, &root, "top level\\moved.txt", OpenMode::Read).unwrap();
        assert_eq!(read_all(&mut fs, &mut f), b"hello, world\nmore\n");
    }
}

#[test]
fn scenario_on_newfs_msdos_volumes() {
    for (fat, sectors, spc) in [
        (FatType::Fat12, 4000u32, 2u32),
        (FatType::Fat16, 40960, 4),
        (FatType::Fat32, 140_000, 1),
    ] {
        let Some(img) = newfs(&format!("newfs-{fat:?}.img"), fat, sectors, spc) else {
            return;
        };
        let mut fs = mount(MemDevice::new(img, 512));
        assert_eq!(fs.fat_type(), fat);
        assert_eq!(s(&fs.volume_info().unwrap().label), "CARDEA");
        exercise(&mut fs, 512 * spc as usize);
        let dev = fs.unmount().unwrap();
        fsck(&format!("newfs-{fat:?}-after.img"), &dev.data);
    }
}

#[test]
fn short_names_and_long_name_entries() {
    let img = mkfs(FatType::Fat16, 32768, 1);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    for n in [
        "README.TXT",
        "readme2.txt",
        "Long File Name.txt",
        "Long File Name 2.txt",
        "LONGFI~1.TXT.x",
        "a+b.c",
    ] {
        let h = open(&mut fs, &root, n, OpenMode::Create).unwrap();
        fs.close(h).unwrap();
    }
    // Creating an existing name (any case) opens it.
    let h = open(&mut fs, &root, "readme.txt", OpenMode::Create).unwrap();
    fs.close(h).unwrap();
    // Short names are matched too.
    let h = open(&mut fs, &root, "LONGFI~2.TXT", OpenMode::Read).unwrap();
    assert_eq!(s(&fs.info(&h).unwrap().name), "Long File Name 2.txt");
    fs.close(h).unwrap();
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();

    // Root directory of this geometry: reserved 1 + 2 FATs of 128 sectors.
    let root_off = (1 + 2 * 128) * 512;
    let e = raw_entries(&dev.data, root_off, 14);
    let short = |e: &[u8; 32]| String::from_utf8_lossy(&e[..11]).into_owned();
    // README.TXT fits 8.3 in upper case: one plain entry.
    assert_eq!(short(&e[0]), "README  TXT");
    // readme2.txt: one LFN entry then the basis name, no tail needed.
    assert_eq!(e[1][11], 0x0F);
    assert_eq!(short(&e[2]), "README2 TXT");
    // Long names get numeric tails and an LFN whose checksum matches.
    assert_eq!(e[3][0], 0x42);
    assert_eq!(short(&e[5]), "LONGFI~1TXT");
    assert_eq!(short(&e[8]), "LONGFI~2TXT");
    let csum = e[5][..11]
        .iter()
        .fold(0u8, |s, &b| s.rotate_right(1).wrapping_add(b));
    assert_eq!(e[3][13], csum);
    assert_eq!(e[4][13], csum);
    // "LONGFI~1.TXT.x": basis "LONGFI~1X" with a lossy tail.
    assert_eq!(short(&e[11]), "LONGFI~1X  ");
    assert_eq!(short(&e[13]), "A_B~1   C  ");
    fsck("short-names.img", &dev.data);
}

#[test]
fn nt_lower_case_flags_are_honoured() {
    let mut img = mkfs(FatType::Fat12, 4096, 1);
    let fat_secs = u16::from_le_bytes([img[22], img[23]]) as usize;
    let root_off = (1 + 2 * fat_secs) * 512;
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(b"KERNEL  IMG");
    e[12] = 0x08; // lower-case base
    img[root_off..root_off + 32].copy_from_slice(&e);
    e[..11].copy_from_slice(b"CONFIG  TXT");
    e[12] = 0x18; // both
    img[root_off + 32..root_off + 64].copy_from_slice(&e);
    let mut fs = mount(MemDevice::new(img, 512));
    let mut root = fs.root();
    assert_eq!(names(&mut fs, &mut root), vec!["kernel.IMG", "config.txt"]);
    // Lookup stays case-insensitive.
    let h = open(&mut fs, &root, "KERNEL.img", OpenMode::Read).unwrap();
    fs.close(h).unwrap();
}

#[test]
fn shared_handles_see_each_other() {
    for (fat, img) in small_volumes() {
        let mut fs = mount(MemDevice::new(img, 512));
        let root = fs.root();
        let mut w = open(&mut fs, &root, "shared.log", OpenMode::Create).unwrap();
        let mut r = open(&mut fs, &root, "SHARED.LOG", OpenMode::Read).unwrap();
        fs.write(&mut w, &pattern(3000, 3)).unwrap();
        assert_eq!(fs.info(&r).unwrap().size, 3000);
        let mut buf = vec![0u8; 4000];
        assert_eq!(fs.read(&mut r, &mut buf).unwrap(), 3000);
        assert_eq!(&buf[..3000], &pattern(3000, 3)[..]);

        // Siblings come and go around the open file.
        for i in 0..40 {
            let h = open(&mut fs, &root, &format!("sibling {i}"), OpenMode::Create).unwrap();
            fs.delete(h).unwrap();
        }
        let h = open(
            &mut fs,
            &root,
            "a new sibling with a long name",
            OpenMode::Create,
        )
        .unwrap();
        fs.close(h).unwrap();
        fs.write(&mut w, b"more").unwrap();
        assert_eq!(fs.info(&r).unwrap().size, 3004);
        assert_eq!(fs.read(&mut r, &mut buf).unwrap(), 4);

        // Truncation through one handle is visible to the other.
        fs.set_size(&w, 10).unwrap();
        assert_eq!(fs.info(&r).unwrap().size, 10);
        assert_eq!(
            fs.read(&mut r, &mut buf).unwrap_err(),
            Error::PositionPastEnd
        );

        // Read-only handles cannot write.
        assert_eq!(fs.write(&mut r, b"x").unwrap_err(), Error::AccessDenied);
        assert_eq!(fs.set_size(&r, 0).unwrap_err(), Error::AccessDenied);

        // Deleting through one handle leaves the other dead, and the name reusable.
        fs.delete(w).unwrap();
        assert_eq!(fs.info(&r).unwrap_err(), Error::Deleted);
        assert_eq!(fs.read(&mut r, &mut buf).unwrap_err(), Error::Deleted);
        let mut n = open(&mut fs, &root, "shared.log", OpenMode::Create).unwrap();
        assert_eq!(fs.info(&n).unwrap().size, 0);
        fs.write(&mut n, b"new").unwrap();
        assert_eq!(fs.info(&r).unwrap_err(), Error::Deleted);
        fs.close(r).unwrap();
        fs.close(n).unwrap();
        fs.close(root).unwrap();
        let dev = fs.unmount().unwrap();
        fsck(&format!("shared-{fat:?}.img"), &dev.data);
    }
}

#[test]
fn attributes_times_and_read_only_files() {
    let img = mkfs(FatType::Fat32, 81920, 1);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut f = fs
        .open(&root, &u("locked"), OpenMode::Create, ATTR_READ_ONLY)
        .unwrap();
    // The creating handle may write.
    fs.write(&mut f, b"data").unwrap();
    let info = fs.info(&f).unwrap();
    assert_eq!(info.attributes, ATTR_READ_ONLY | ATTR_ARCHIVE);
    assert_eq!(info.create_time.year, 2026);
    let t = Timestamp {
        year: 2001,
        month: 2,
        day: 3,
        hour: 4,
        minute: 5,
        second: 6,
        nanosecond: 0,
    };
    fs.set_times(&f, None, None, Some(t)).unwrap();
    assert_eq!(fs.info(&f).unwrap().modification_time, t);
    fs.close(f).unwrap();
    assert_eq!(
        open(&mut fs, &root, "locked", OpenMode::ReadWrite).unwrap_err(),
        Error::AccessDenied
    );
    let r = open(&mut fs, &root, "locked", OpenMode::Read).unwrap();
    assert_eq!(fs.set_attributes(&r, 0).unwrap_err(), Error::AccessDenied);
    fs.close(r).unwrap();

    let d = mkdir(&mut fs, &root, "dir");
    assert_eq!(fs.set_attributes(&d, 0).unwrap_err(), Error::AccessDenied);
    fs.set_attributes(&d, ATTR_DIRECTORY | ATTR_HIDDEN).unwrap();
    assert_eq!(
        fs.info(&d).unwrap().attributes,
        ATTR_DIRECTORY | ATTR_HIDDEN
    );
    let mut dd = d;
    assert_eq!(fs.write(&mut dd, b"x").unwrap_err(), Error::IsADirectory);
    assert_eq!(fs.set_position(&mut dd, 5).unwrap_err(), Error::Unsupported);
    fs.close(dd).unwrap();

    // Invalid names.
    for bad in ["a:b", "x?", "...", "a\"b"] {
        let e = open(&mut fs, &root, bad, OpenMode::Create).unwrap_err();
        assert!(
            matches!(e, Error::InvalidName | Error::NotFound),
            "{bad}: {e:?}"
        );
    }
    let long: String = "n".repeat(256);
    assert_eq!(
        open(&mut fs, &root, &long, OpenMode::Create).unwrap_err(),
        Error::InvalidName
    );
    let ok: String = "n".repeat(255);
    let h = open(&mut fs, &root, &ok, OpenMode::Create).unwrap();
    assert_eq!(fs.info(&h).unwrap().name.len(), 255);
    fs.close(h).unwrap();
    // Trailing dots and spaces are ignored, as on Windows and in edk2.
    let h = open(&mut fs, &root, "dir. . ", OpenMode::Read).unwrap();
    fs.close(h).unwrap();
    // A file in the middle of a path.
    assert_eq!(
        open(&mut fs, &root, "locked\\x", OpenMode::Create).unwrap_err(),
        Error::NotADirectory
    );
    assert_eq!(
        open(&mut fs, &root, "missing\\x", OpenMode::Create).unwrap_err(),
        Error::NotFound
    );
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    fsck("attributes.img", &dev.data);
}

#[test]
fn volume_label_and_free_space() {
    for (fat, img) in small_volumes() {
        let mut fs = mount(MemDevice::new(img, 512));
        let before = fs.volume_info().unwrap();
        assert_eq!(before.label, Vec::<u16>::new());
        fs.set_volume_label(&u("my disk")).unwrap();
        assert_eq!(s(&fs.volume_info().unwrap().label), "MY DISK");
        assert_eq!(
            fs.set_volume_label(&u("much too long")).unwrap_err(),
            Error::InvalidName
        );

        let root = fs.root();
        let mut f = open(&mut fs, &root, "f", OpenMode::Create).unwrap();
        fs.write(&mut f, &vec![1u8; 512 * 10 + 1]).unwrap();
        let after = fs.volume_info().unwrap();
        assert_eq!(before.free_space - after.free_space, 512 * 11, "{fat:?}");
        fs.delete(f).unwrap();
        assert_eq!(fs.volume_info().unwrap().free_space, before.free_space);
        fs.close(root).unwrap();
        let dev = fs.unmount().unwrap();
        fsck(&format!("label-{fat:?}.img"), &dev.data);

        // The free count survives a remount (FSInfo on FAT32, a scan otherwise).
        let mut fs = mount(dev);
        assert_eq!(fs.volume_info().unwrap().free_space, before.free_space);
    }
}

#[test]
fn volume_full_and_root_full() {
    // FAT12 with a 512-entry fixed root.
    let img = mkfs(FatType::Fat12, 4096, 1);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut n = 0;
    loop {
        match open(&mut fs, &root, &format!("F{n}"), OpenMode::Create) {
            Ok(h) => fs.close(h).unwrap(),
            Err(e) => {
                assert_eq!(e, Error::VolumeFull);
                break;
            }
        }
        n += 1;
    }
    assert_eq!(n, 512);
    let mut fs = mount(MemDevice::new(mkfs(FatType::Fat12, 4096, 1), 512));
    let root = fs.root();
    let mut f = open(&mut fs, &root, "big", OpenMode::Create).unwrap();
    let free = fs.volume_info().unwrap().free_space;
    assert_eq!(
        fs.write(&mut f, &vec![0u8; free as usize + 1]).unwrap_err(),
        Error::VolumeFull
    );
    // Nothing was allocated by the failed write; an exact fit works.
    assert_eq!(fs.volume_info().unwrap().free_space, free);
    assert_eq!(
        fs.write(&mut f, &vec![7u8; free as usize]).unwrap(),
        free as usize
    );
    assert_eq!(fs.volume_info().unwrap().free_space, 0);
    fs.close(f).unwrap();
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    fsck("full.img", &dev.data);
}

#[test]
fn read_only_volume() {
    let img = mkfs(FatType::Fat16, 32768, 1);
    let mut dev = MemDevice::new(img, 512);
    dev.read_only = true;
    let mut fs = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    assert!(fs.is_read_only());
    let root = fs.root();
    assert!(!root.is_writable());
    assert_eq!(
        open(&mut fs, &root, "x", OpenMode::Create).unwrap_err(),
        Error::WriteProtected
    );
    assert_eq!(
        fs.set_volume_label(&u("X")).unwrap_err(),
        Error::WriteProtected
    );
    fs.close(root).unwrap();
}

/// A 512-byte-sector FAT on a 4 KiB-block device.
#[test]
fn large_block_device() {
    let img = mkfs(FatType::Fat32, 81920, 1);
    let mut fs = mount(MemDevice::new(img, 4096));
    exercise(&mut fs, 512);
    let dev = fs.unmount().unwrap();
    fsck("4k-device.img", &dev.data);
}

/// A 60 MiB file (the size of an initramfs) on each FAT width that can hold it.
#[test]
fn large_file_round_trip() {
    for (fat, img) in [
        (FatType::Fat16, mkfs(FatType::Fat16, 160_000, 4)),
        (FatType::Fat32, mkfs(FatType::Fat32, 200_000, 1)),
    ] {
        let mut fs = mount(MemDevice::new(img, 512));
        assert_eq!(fs.fat_type(), fat);
        let root = fs.root();
        let data = pattern(60 << 20, 9);
        let mut f = open(&mut fs, &root, "initramfs-6.17.img", OpenMode::Create).unwrap();
        // Written in uneven chunks, the way a loader or installer would.
        for chunk in data.chunks(1_000_003) {
            fs.write(&mut f, chunk).unwrap();
        }
        fs.close(f).unwrap();
        fs.close(root).unwrap();
        let dev = fs.unmount().unwrap();
        fsck(&format!("large-{fat:?}.img"), &dev.data);

        let mut fs = mount(dev);
        let root = fs.root();
        let mut f = open(&mut fs, &root, "INITRAMFS-6.17.IMG", OpenMode::Read).unwrap();
        let reads = fs.device().reads;
        let mut back = vec![0u8; data.len()];
        assert_eq!(fs.read(&mut f, &mut back).unwrap(), data.len());
        let reads = fs.device().reads - reads;
        eprintln!("{fat:?}: 60 MiB read in {reads} device reads");
        // The file is one contiguous run: a handful of requests for FAT pages and the ends.
        assert!(reads < 16, "{reads} device reads");
        assert!(back == data);
    }
}

#[test]
fn handles_are_bound_to_their_filesystem_and_closures_are_clocks() {
    let mut a = mount(MemDevice::new(mkfs(FatType::Fat12, 4096, 1), 512));
    let mut ticks = 0u8;
    let clock = move || {
        ticks += 1;
        Timestamp {
            year: 2030,
            month: 1,
            day: 1,
            hour: 0,
            minute: ticks,
            second: 0,
            nanosecond: 0,
        }
    };
    let mut b = FileSystem::mount(
        MemDevice::new(mkfs(FatType::Fat12, 4096, 1), 512),
        clock,
        MountOptions::default(),
    )
    .unwrap();
    let ra = a.root();
    let rb = b.root();
    assert_eq!(
        b.open(&ra, &u("x"), OpenMode::Create, 0).unwrap_err(),
        Error::ForeignHandle
    );
    let f = b.open(&rb, &u("x"), OpenMode::Create, 0).unwrap();
    assert_eq!(b.info(&f).unwrap().create_time.year, 2030);
    assert_eq!(a.info(&f).unwrap_err(), Error::ForeignHandle);
    assert_eq!(a.close(f).unwrap_err(), Error::ForeignHandle);
    a.close(ra).unwrap();
    b.close(rb).unwrap();
}

/// A caller may seek anywhere (`SetPosition` allows past EOF); a write from there must be
/// refused as `FileTooLarge`, never overflow the end computation.
#[test]
fn write_at_a_position_near_u64_max_is_too_large() {
    let img = mkfs(FatType::Fat16, 32768, 1);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut f = open(&mut fs, &root, "x", OpenMode::Create).unwrap();
    let free = fs.volume_info().unwrap().free_space;
    for pos in [u64::MAX - 1, u64::MAX - 1000, u32::MAX as u64, 1 << 40] {
        fs.set_position(&mut f, pos).unwrap();
        assert_eq!(
            fs.write(&mut f, b"ab").unwrap_err(),
            Error::FileTooLarge,
            "{pos}"
        );
    }
    // Nothing was allocated or resized by the refused writes.
    assert_eq!(fs.info(&f).unwrap().size, 0);
    assert_eq!(fs.volume_info().unwrap().free_space, free);
    fs.close(f).unwrap();
}

/// `Delete` refuses in edk2's order (FatPkg `Delete.c`): a read-only handle is
/// `EFI_WRITE_PROTECTED` first, then the root is `EFI_ACCESS_DENIED`.
#[test]
fn delete_refuses_in_edk2_order() {
    let img = mkfs(FatType::Fat16, 32768, 1);
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let w = open(&mut fs, &root, "f", OpenMode::Create).unwrap();
    fs.close(w).unwrap();
    let r = open(&mut fs, &root, "f", OpenMode::Read).unwrap();
    assert_eq!(fs.delete(r).unwrap_err(), Error::WriteProtected);
    // A writable handle on the root: the root itself is refused.
    assert_eq!(fs.delete(root).unwrap_err(), Error::AccessDenied);
    // On a read-only volume every handle is read-only, so the root is WriteProtected too.
    let mut dev = MemDevice::new(mkfs(FatType::Fat16, 32768, 1), 512);
    dev.read_only = true;
    let mut ro = FileSystem::mount(dev, FixedClock(NOW), MountOptions::default()).unwrap();
    let root = ro.root();
    assert_eq!(ro.delete(root).unwrap_err(), Error::WriteProtected);
}

/// A file whose chain runs past its size (an interrupted write left the size behind) is
/// extended after the chain's real end, as edk2 does, never cut at the size.
#[test]
fn append_follows_a_chain_longer_than_the_size() {
    let mut img = mkfs(FatType::Fat16, 32768, 1);
    // Root at reserved 1 + 2 FATs of 128 sectors; data right after the 512-entry root.
    let root_off = (1 + 2 * 128) * 512;
    let data_off = root_off + 512 * 32;
    let fat_off = 512;
    let set = |img: &mut Vec<u8>, c: usize, v: u16| {
        for copy in 0..2 {
            let o = fat_off + copy * 128 * 512 + c * 2;
            img[o..o + 2].copy_from_slice(&v.to_le_bytes());
        }
    };
    set(&mut img, 2, 3);
    set(&mut img, 3, 4);
    set(&mut img, 4, 0xFFFF);
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(b"SHORT   BIN");
    e[11] = 0x20;
    e[26..28].copy_from_slice(&2u16.to_le_bytes());
    e[28..32].copy_from_slice(&10u32.to_le_bytes());
    img[root_off..root_off + 32].copy_from_slice(&e);
    img[data_off..data_off + 10].copy_from_slice(b"0123456789");
    let mut fs = mount(MemDevice::new(img, 512));
    let root = fs.root();
    let mut f = open(&mut fs, &root, "short.bin", OpenMode::ReadWrite).unwrap();
    fs.set_position(&mut f, u64::MAX).unwrap();
    let more = pattern(2000, 4);
    fs.write(&mut f, &more).unwrap();
    let back = read_all(&mut fs, &mut f);
    assert_eq!(&back[..10], b"0123456789");
    assert_eq!(&back[10..], &more[..]);
    fs.close(f).unwrap();
    fs.close(root).unwrap();
    let dev = fs.unmount().unwrap();
    // Clusters 2, 3, 4 are still the file's, followed by the new ones.
    let fat16 =
        |c: usize| u16::from_le_bytes([dev.data[fat_off + c * 2], dev.data[fat_off + c * 2 + 1]]);
    assert_eq!((fat16(2), fat16(3)), (3, 4));
    assert_ne!(fat16(4), 0xFFFF);
    fsck("longer-chain.img", &dev.data);
}
