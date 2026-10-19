// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn node(kind: u8, sub: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![kind, sub];
    v.extend_from_slice(&((data.len() + 4) as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

fn file_node(name: &str) -> Vec<u8> {
    let mut d: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    d.extend_from_slice(&[0, 0]);
    node(TYPE_MEDIA, MEDIA_FILEPATH, &d)
}

fn path(nodes: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<u8> = nodes.concat();
    v.extend_from_slice(&END);
    v
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn a_walk_yields_the_nodes_before_the_end_node() {
    let p = path(&[node(1, 4, &[7; 20]), file_node("a")]);
    let ns: Vec<_> = nodes(&p).map(Result::unwrap).collect();
    assert_eq!(ns.len(), 2);
    assert!(ns[0].is(1, 4));
    assert_eq!(ns[0].data(), &[7; 20]);
    assert_eq!(ns[1].bytes(), &file_node("a")[..]);
}

#[test]
fn a_walk_stops_at_an_instance_end() {
    let mut p = node(1, 4, &[1; 4]);
    p.extend_from_slice(&[TYPE_END, END_INSTANCE, 4, 0]);
    p.extend_from_slice(&path(&[node(1, 4, &[2; 4])]));
    assert_eq!(nodes(&p).count(), 1);
}

#[test]
fn a_walk_reports_a_node_that_cannot_be_right_once() {
    // Fewer than a header's bytes.
    assert_eq!(
        nodes(&[1, 4, 8]).collect::<Vec<_>>(),
        [Err(Error::Truncated)]
    );
    // A length below the header would never advance: refused, not looped on.
    assert_eq!(
        nodes(&[1, 4, 0, 0, 9, 9]).collect::<Vec<_>>(),
        [Err(Error::BadNodeLength)]
    );
    assert_eq!(
        nodes(&[1, 4, 3, 0]).collect::<Vec<_>>(),
        [Err(Error::BadNodeLength)]
    );
    // A length past the bytes.
    let mut p = node(1, 4, &[0; 8]);
    p.truncate(10);
    assert_eq!(nodes(&p).collect::<Vec<_>>(), [Err(Error::BadNodeLength)]);
    // After a good node, the bad one ends the walk; valid_nodes keeps what came before.
    let mut p = node(1, 4, &[0; 4]);
    p.extend_from_slice(&[4, 4, 200, 0]);
    assert_eq!(nodes(&p).count(), 2);
    assert_eq!(valid_nodes(&p).count(), 1);
}

#[test]
fn a_walk_over_every_cut_of_a_path_stays_inside_it() {
    let p = path(&[node(1, 4, &[3; 24]), file_node("\\EFI\\BOOT\\BOOTAA64.EFI")]);
    for len in 0..=p.len() {
        let cut = &p[..len];
        let total: usize = valid_nodes(cut).map(|n| n.bytes().len()).sum();
        assert!(total <= cut.len());
    }
}

#[test]
fn a_prefix_matches_whole_nodes_only() {
    let dev = path(&[node(1, 4, &[1; 24])]);
    let full = path(&[node(1, 4, &[1; 24]), file_node("x")]);
    assert_eq!(prefix_len(&dev, &full), Some(28));
    assert_eq!(prefix_len(&full, &dev), None);
    assert_eq!(
        prefix_len(&DevicePath::new().unwrap().into_bytes(), &full),
        Some(0)
    );
    let other = path(&[node(1, 4, &[2; 24])]);
    assert_eq!(prefix_len(&other, &full), None);
}

#[test]
fn a_file_path_joins_its_nodes_with_one_separator() {
    let p = path(&[file_node("\\EFI"), file_node("BOOT"), file_node("\\x.efi")]);
    assert_eq!(file_path(&p).unwrap(), Some(utf16("\\EFI\\BOOT\\x.efi")));
    assert_eq!(
        file_path(&path(&[file_node("a\\"), file_node("b")])).unwrap(),
        Some(utf16("a\\b"))
    );
    // A non-file node among them, or none at all, names no file.
    assert_eq!(
        file_path(&path(&[node(1, 4, &[0; 4]), file_node("a")])).unwrap(),
        None
    );
    assert_eq!(
        file_path(&DevicePath::new().unwrap().into_bytes()).unwrap(),
        None
    );
    assert!(names_a_file(&path(&[node(1, 4, &[0; 4]), file_node("a")])));
    assert!(!names_a_file(&path(&[node(1, 4, &[0; 4])])));
}

#[test]
fn file_path_text_is_for_humans() {
    let p = path(&[
        node(1, 4, &[0; 4]),
        file_node("\\EFI\\fedora\\shimaa64.efi"),
    ]);
    assert_eq!(
        file_path_text(&p).to_string(),
        "\\EFI\\fedora\\shimaa64.efi"
    );
    // An unpaired surrogate still prints.
    let bad = path(&[node(
        TYPE_MEDIA,
        MEDIA_FILEPATH,
        &[0x00, 0xd8, 0x41, 0, 0, 0],
    )]);
    assert_eq!(file_path_text(&bad).to_string(), "?A");
}

#[test]
fn a_hard_drive_node_round_trips() {
    let hd = HardDrive {
        number: 2,
        start: 0x800,
        size: 0x10_0000,
        signature: [9; 16],
        mbr_type: 2,
        signature_type: 2,
    };
    let p = DevicePath::virtio_mmio(0xa00_0000)
        .unwrap()
        .hard_drive(&hd)
        .unwrap();
    let last = valid_nodes(p.as_bytes()).last().unwrap();
    assert_eq!(HardDrive::parse(&last), Some(hd));
    // A resized partition is the same one.
    let moved = HardDrive {
        start: 1,
        size: 2,
        ..hd
    };
    assert_eq!(moved.identity(), hd.identity());
    // Any other length is not a hard-drive node.
    let short = path(&[node(TYPE_MEDIA, MEDIA_HARDDRIVE, &[0; 37])]);
    assert_eq!(HardDrive::parse(&valid_nodes(&short).next().unwrap()), None);
}

#[test]
fn the_virtio_mmio_path_is_edk2s() {
    let p = DevicePath::virtio_mmio(0x0a00_3e00).unwrap();
    let mut want = vec![TYPE_HARDWARE, HW_VENDOR, 28, 0];
    want.extend_from_slice(&[
        0x9e, 0xca, 0x7d, 0x83, 0x74, 0xe8, 0x82, 0x4d, 0xb2, 0x9a, 0x23, 0xfe, 0x0e, 0x23, 0xd1,
        0xe2,
    ]);
    want.extend_from_slice(&0x0a00_3e00u64.to_le_bytes());
    want.extend_from_slice(&END);
    assert_eq!(p.as_bytes(), &want[..]);
}

#[test]
fn appending_bytes_always_gives_an_ended_path() {
    // A boot option's path with no end node: what the OS wrote, cut short.
    let unended = [node(1, 4, &[5; 24]), file_node("x")].concat();
    let p = DevicePath::new().unwrap().append(&unended).unwrap();
    assert_eq!(
        p.as_bytes(),
        &path(&[node(1, 4, &[5; 24]), file_node("x")])[..]
    );
    // A malformed tail is left out.
    let mut tail = unended.clone();
    tail.extend_from_slice(&[4, 4, 0xff, 0xff, 1, 2]);
    assert_eq!(DevicePath::new().unwrap().append(&tail).unwrap(), p);
    // A well-formed path appends to itself unchanged, whatever follows its end node.
    let mut trailing = path(&[node(1, 4, &[5; 24]), file_node("x")]);
    trailing.extend_from_slice(b"optional data");
    assert_eq!(DevicePath::new().unwrap().append(&trailing).unwrap(), p);
    assert_eq!(DevicePath::new().unwrap().append(p.as_bytes()).unwrap(), p);
}

#[test]
fn a_built_path_walks_to_its_end() {
    let p = DevicePath::vendor_hw(&[3; 16])
        .and_then(|p| p.node(TYPE_MEDIA, MEDIA_CDROM, &[0; 20]))
        .and_then(|p| p.file(&utf16("\\EFI\\BOOT\\BOOTAA64.EFI")))
        .unwrap();
    assert!(nodes(p.as_bytes()).all(|n| n.is_ok()));
    assert_eq!(valid_nodes(p.as_bytes()).count(), 3);
    assert_eq!(&p.as_bytes()[p.as_bytes().len() - 4..], &END);
}
