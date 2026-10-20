// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use alloc::vec::Vec;
use std::vec;

use super::*;

/// The shape of QEMU's `virt` tree: 2/2 cells at the root, a UART with an alias, a memory node,
/// PSCI, `/chosen`, and a bus with cells of its own.
fn virt() -> Vec<u8> {
    let mut b = Builder::new();
    b.begin_node("")
        .u32_property("#address-cells", 2)
        .u32_property("#size-cells", 2)
        .str_property("compatible", &["linux,dummy-virt"])
        .begin_node("psci")
        .str_property("compatible", &["arm,psci-1.0", "arm,psci-0.2", "arm,psci"])
        .str_property("method", &["hvc"])
        .end_node()
        .begin_node("memory@40000000")
        .cells_property("reg", &[0, 0x4000_0000, 0, 0x8000_0000])
        .end_node()
        .begin_node("pl011@9000000")
        .str_property("compatible", &["arm,pl011", "arm,primecell"])
        .cells_property("reg", &[0, 0x0900_0000, 0, 0x1000])
        .end_node()
        .begin_node("soc")
        .u32_property("#address-cells", 1)
        .u32_property("#size-cells", 1)
        .begin_node("virtio_mmio@a000000")
        .str_property("compatible", &["virtio,mmio"])
        .cells_property("reg", &[0x0a00_0000, 0x200])
        .end_node()
        .end_node()
        .begin_node("aliases")
        .str_property("serial0", &["/pl011@9000000"])
        .end_node()
        .begin_node("chosen")
        .str_property("stdout-path", &["/pl011@9000000"])
        .end_node()
        .end_node();
    b.finish()
}

/// Rewrite the header word `i` of `tree`.
fn set_field(tree: &mut [u8], i: usize, v: u32) {
    tree[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
}

fn field(tree: &[u8], i: usize) -> usize {
    be32(tree, i * 4).unwrap() as usize
}

/// A tree whose structure block is `words`, then the end token, with `strings`.
fn raw(words: &[u32], strings: &[u8]) -> Vec<u8> {
    let mut structs: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    structs.extend_from_slice(&END.to_be_bytes());
    let struct_off = HEADER_SIZE + 16;
    let strings_off = struct_off + structs.len();
    let total = strings_off + strings.len();
    let mut t = vec![0u8; struct_off];
    for (i, w) in [
        MAGIC,
        total as u32,
        struct_off as u32,
        strings_off as u32,
        HEADER_SIZE as u32,
        17,
        16,
        0,
        strings.len() as u32,
        structs.len() as u32,
    ]
    .iter()
    .enumerate()
    {
        set_field(&mut t, i, *w);
    }
    t.extend_from_slice(&structs);
    t.extend_from_slice(strings);
    t
}

#[test]
fn a_virt_tree_reads_back() {
    let tree = virt();
    let fdt = parse(&tree).unwrap();
    let names: Vec<_> = fdt.nodes().map(|n| (n.name(), n.depth())).collect();
    assert_eq!(
        names,
        [
            ("", 0),
            ("psci", 1),
            ("memory@40000000", 1),
            ("pl011@9000000", 1),
            ("soc", 1),
            ("virtio_mmio@a000000", 2),
            ("aliases", 1),
            ("chosen", 1),
        ]
    );
    let uart = fdt.find_node("/pl011@9000000").unwrap();
    assert_eq!(
        uart.compatible().collect::<Vec<_>>(),
        ["arm,pl011", "arm,primecell"]
    );
    assert_eq!(
        uart.reg().collect::<Vec<_>>(),
        [Reg {
            address: 0x0900_0000,
            size: 0x1000
        }]
    );
    let psci = fdt.find_node("/psci").unwrap();
    assert_eq!(psci.str_property("method"), Some("hvc"));
    assert_eq!(psci.compatible().count(), 3);
    let chosen = fdt.find_node("/chosen").unwrap();
    assert_eq!(chosen.str_property("stdout-path"), Some("/pl011@9000000"));
    assert_eq!(fdt.find_node("/").unwrap().name(), "");
    assert_eq!(fdt.find_node("/missing").map(|n| n.name()), None);
}

#[test]
fn a_child_reads_reg_in_its_parents_cells() {
    let tree = virt();
    let fdt = parse(&tree).unwrap();
    let mem = fdt.find_node("/memory@40000000").unwrap();
    assert_eq!(
        mem.reg().next(),
        Some(Reg {
            address: 0x4000_0000,
            size: 0x8000_0000
        })
    );
    // One cell each under `/soc`, which says so before its child.
    let virtio = fdt.find_node("/soc/virtio_mmio@a000000").unwrap();
    assert_eq!(
        virtio.reg().collect::<Vec<_>>(),
        [Reg {
            address: 0x0a00_0000,
            size: 0x200
        }]
    );
}

#[test]
fn a_root_that_says_nothing_has_the_default_cells() {
    let mut b = Builder::new();
    b.begin_node("")
        .begin_node("dev@10")
        .cells_property("reg", &[0, 0x10, 0x20, 0, 0x30, 0x40])
        .end_node()
        .end_node();
    let tree = b.finish();
    let fdt = parse(&tree).unwrap();
    let regs: Vec<_> = fdt.find_node("/dev@10").unwrap().reg().collect();
    assert_eq!(
        regs,
        [
            Reg {
                address: 0x10,
                size: 0x20
            },
            Reg {
                address: 0x30,
                size: 0x40
            }
        ]
    );
}

#[test]
fn a_reg_that_does_not_fit_has_no_entries() {
    for (address, size, reg) in [
        (3u32, 1u32, vec![0u32, 0, 1, 2]),
        (1, 3, vec![1, 0, 0, 2]),
        (0, 0, vec![1, 2]),
        (0, 1, vec![1]),
        (1, 1, vec![1, 2, 3]),
    ] {
        let mut b = Builder::new();
        b.begin_node("")
            .u32_property("#address-cells", address)
            .u32_property("#size-cells", size)
            .begin_node("dev")
            .cells_property("reg", &reg)
            .end_node()
            .end_node();
        let tree = b.finish();
        let fdt = parse(&tree).unwrap();
        assert_eq!(
            fdt.find_node("/dev").unwrap().reg().count(),
            0,
            "{address}/{size} cells, reg {reg:?}"
        );
    }
}

#[test]
fn an_alias_names_a_node() {
    let tree = virt();
    let fdt = parse(&tree).unwrap();
    assert_eq!(fdt.find_node("serial0").unwrap().name(), "pl011@9000000");
    assert_eq!(fdt.find_node("serial1").map(|n| n.name()), None);
}

#[test]
fn a_component_without_a_unit_address_matches_one_with() {
    let tree = virt();
    let fdt = parse(&tree).unwrap();
    assert_eq!(fdt.find_node("/pl011").unwrap().name(), "pl011@9000000");
    assert_eq!(fdt.find_node("/pl011@9000001").map(|n| n.name()), None);
    // A unit address in the path is never dropped to match a node that has none.
    assert_eq!(fdt.find_node("/chosen@0").map(|n| n.name()), None);
}

#[test]
fn a_lookup_leaves_a_branch_that_does_not_lead_to_the_path() {
    let mut b = Builder::new();
    b.begin_node("")
        .begin_node("bus@1")
        .begin_node("a")
        .end_node()
        .end_node()
        .begin_node("bus@2")
        .begin_node("b")
        .end_node()
        .end_node()
        .end_node();
    let tree = b.finish();
    let fdt = parse(&tree).unwrap();
    let b = fdt.find_node("/bus/b").unwrap();
    assert_eq!((b.name(), b.depth()), ("b", 2));
    assert_eq!(fdt.find_node("/bus/c").map(|n| n.name()), None);
    // A node of the right name at the wrong depth is not the one asked for.
    assert_eq!(fdt.find_node("/a").map(|n| n.name()), None);
}

#[test]
fn nops_are_skipped_everywhere() {
    let mut b = Builder::new();
    b.nop()
        .begin_node("")
        .nop()
        .str_property("model", &["x"])
        .nop()
        .begin_node("chosen")
        .nop()
        .end_node()
        .nop()
        .end_node()
        .nop();
    let tree = b.finish();
    let fdt = parse(&tree).unwrap();
    assert_eq!(fdt.nodes().count(), 2);
    assert_eq!(fdt.find_node("/").unwrap().str_property("model"), Some("x"));
}

#[test]
fn a_string_property_must_be_one_terminated_string() {
    let mut b = Builder::new();
    b.begin_node("")
        .property("open", b"abc")
        .property("two", b"a\0b\0")
        .property("empty", b"\0")
        .property("nothing", b"")
        .property("bad-utf8", b"\xff\0")
        .str_property("compatible", &["vendor,\u{0}x"])
        .end_node();
    let tree = b.finish();
    let fdt = parse(&tree).unwrap();
    let root = fdt.find_node("/").unwrap();
    assert_eq!(root.str_property("open"), None);
    assert_eq!(root.str_property("two"), None);
    assert_eq!(root.str_property("empty"), Some(""));
    assert_eq!(root.str_property("nothing"), None);
    assert_eq!(root.str_property("bad-utf8"), None);
    // A compatible list is split at every NUL.
    assert_eq!(root.compatible().collect::<Vec<_>>(), ["vendor,", "x"]);
}

#[test]
fn a_compatible_that_is_not_terminated_has_no_strings() {
    let mut b = Builder::new();
    b.begin_node("")
        .property("compatible", b"arm,pl011")
        .end_node();
    let tree = b.finish();
    let fdt = parse(&tree).unwrap();
    assert_eq!(fdt.find_node("/").unwrap().compatible().count(), 0);
}

#[test]
fn a_broken_header_is_refused() {
    let tree = virt();
    assert_eq!(parse(&tree[..HEADER_SIZE - 1]).err(), Some(Error::TooShort));
    let mut t = tree.clone();
    t[0] ^= 1;
    assert_eq!(parse(&t).err(), Some(Error::BadMagic));
    // The header's size is longer than the bytes, or shorter than a header.
    for total in [tree.len() + 1, HEADER_SIZE - 1, 0, u32::MAX as usize] {
        let mut t = tree.clone();
        set_field(&mut t, 1, total as u32);
        assert_eq!(parse(&t).err(), Some(Error::TooShort), "totalsize {total}");
    }
    for (version, last) in [(16, 16), (17, 18), (1, 1)] {
        let mut t = tree.clone();
        set_field(&mut t, 5, version);
        set_field(&mut t, 6, last);
        assert_eq!(parse(&t).err(), Some(Error::BadVersion), "{version}/{last}");
    }
    // A later version that stays compatible with 17 is read.
    let mut t = tree.clone();
    set_field(&mut t, 5, 18);
    assert!(parse(&t).is_ok());
}

#[test]
fn bytes_past_the_trees_size_are_not_read() {
    let mut tree = virt();
    tree.extend_from_slice(&[0xff; 64]);
    let fdt = parse(&tree).unwrap();
    assert_eq!(fdt.nodes().count(), 8);
}

#[test]
fn a_block_outside_the_tree_is_refused() {
    let tree = virt();
    let total = tree.len() as u32;
    let struct_off = field(&tree, 2) as u32;
    let struct_size = field(&tree, 9) as u32;
    let strings_size = field(&tree, 8) as u32;
    for (i, v) in [
        (2, total),
        (2, u32::MAX - 3),
        (9, struct_size + 4 + (total - struct_off - struct_size)),
        (9, u32::MAX - 3),
        (3, total),
        (3, u32::MAX),
        (8, strings_size + 1),
        (8, u32::MAX),
        // Not in whole words.
        (2, struct_off + 1),
        (9, struct_size - 1),
    ] {
        let mut t = tree.clone();
        set_field(&mut t, i, v);
        assert_eq!(parse(&t).err(), Some(Error::BadBlock), "field {i} = {v:#x}");
    }
}

#[test]
fn a_broken_token_is_refused() {
    // An unknown token.
    assert_eq!(
        parse(&raw(&[BEGIN_NODE, 0, 7, END_NODE], b"")).err(),
        Some(Error::BadToken)
    );
    // A property whose value runs past the structure block.
    assert_eq!(
        parse(&raw(&[BEGIN_NODE, 0, PROP, 64, 0, END_NODE], b"x\0")).err(),
        Some(Error::BadToken)
    );
    assert_eq!(
        parse(&raw(&[BEGIN_NODE, 0, PROP, u32::MAX, 0, END_NODE], b"x\0")).err(),
        Some(Error::BadToken)
    );
    // A property cut short before its name offset.
    assert_eq!(
        parse(&raw(&[BEGIN_NODE, 0, END_NODE, PROP], b"")).err(),
        Some(Error::BadToken)
    );
}

#[test]
fn a_broken_name_is_refused() {
    // A property name past the strings block, or with no NUL before its end.
    for (off, strings) in [(2u32, &b"x\0"[..]), (u32::MAX, b"x\0"), (0, b"abc")] {
        assert_eq!(
            parse(&raw(&[BEGIN_NODE, 0, PROP, 0, off, END_NODE], strings)).err(),
            Some(Error::BadName),
            "name at {off} in {strings:?}"
        );
    }
    let bad = raw(&[BEGIN_NODE, 0, PROP, 0, 0, END_NODE], b"\xff\0");
    assert_eq!(parse(&bad).err(), Some(Error::BadName));
    // A node name with no NUL before the end of the structure block.
    let mut t = raw(&[BEGIN_NODE], b"");
    let end = t.len();
    t[end - 4..end].copy_from_slice(b"node");
    set_field(&mut t, 9, 8);
    assert_eq!(parse(&t).err(), Some(Error::BadName));
    // A node name that is not UTF-8.
    let mut b = Builder::new();
    b.begin_node("").begin_node("ab").end_node().end_node();
    let mut t = b.finish();
    let at = t.windows(3).position(|w| w == b"ab\0").unwrap();
    t[at] = 0xff;
    assert_eq!(parse(&t).err(), Some(Error::BadName));
}

#[test]
fn nodes_that_do_not_nest_are_refused() {
    let cases: [&[u32]; 7] = [
        // An end with no node open.
        &[BEGIN_NODE, 0, END_NODE, END_NODE],
        // The end token inside a node.
        &[BEGIN_NODE, 0],
        // A property outside any node.
        &[PROP, 0, 0, BEGIN_NODE, 0, END_NODE],
        // A property after the node's first child.
        &[BEGIN_NODE, 0, BEGIN_NODE, 0, END_NODE, PROP, 0, 0, END_NODE],
        // Two roots.
        &[BEGIN_NODE, 0, END_NODE, BEGIN_NODE, 0, END_NODE],
        // No root.
        &[],
        // Only nops.
        &[NOP, NOP],
    ];
    for words in cases {
        assert_eq!(
            parse(&raw(words, b"x\0")).err(),
            Some(Error::BadNesting),
            "{words:?}"
        );
    }
    // Anything after the end token.
    let mut t = raw(&[BEGIN_NODE, 0, END_NODE], b"");
    let struct_size = field(&t, 9);
    let struct_off = field(&t, 2);
    t.splice(
        struct_off + struct_size..struct_off + struct_size,
        NOP.to_be_bytes(),
    );
    set_field(&mut t, 9, (struct_size + 4) as u32);
    let total = field(&t, 1);
    set_field(&mut t, 1, (total + 4) as u32);
    let strings_off = field(&t, 3);
    set_field(&mut t, 3, (strings_off + 4) as u32);
    assert_eq!(parse(&t).err(), Some(Error::BadNesting));
}

#[test]
fn nesting_is_bounded() {
    let tree = |depth: usize| {
        let mut b = Builder::new();
        for _ in 0..depth {
            b.begin_node("n");
        }
        for _ in 0..depth {
            b.end_node();
        }
        b.finish()
    };
    let deepest = tree(MAX_DEPTH);
    let fdt = parse(&deepest).unwrap();
    assert_eq!(fdt.nodes().last().unwrap().depth(), MAX_DEPTH - 1);
    assert_eq!(parse(&tree(MAX_DEPTH + 1)).err(), Some(Error::TooDeep));
}
