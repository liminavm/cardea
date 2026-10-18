// SPDX-License-Identifier: MIT

//! A hostile disk's partition tables: GPT, El Torito and MBR scanning must return, never
//! panic, and what they accept must lie inside the disk, not overlap (GPT), and scan the same
//! way twice.

#![no_main]

use cardea_fuzz_storage::MemDevice;
use cardea_partition::{PartitionKind, TableKind, scan};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, disk)) = data.split_first() else {
        return;
    };
    let bs = [512u32, 1024, 2048, 4096][(sel & 3) as usize];
    let mut dev = MemDevice::new(disk.to_vec(), bs);
    let blocks = disk.len() as u64 / bs as u64;
    let Ok(t) = scan(&mut dev) else {
        return;
    };
    let mut numbers = Vec::new();
    for p in &t.partitions {
        assert!(p.num_blocks() > 0);
        assert!(p.end_lba() < blocks, "{p:?} past the {blocks}-block disk");
        assert!(p.end_lba() >= p.start_lba());
        let _ = (p.is_esp(), p.media_node());
        assert!(
            !numbers.contains(&p.number()),
            "duplicate number {}",
            p.number()
        );
        numbers.push(p.number());
        match (&t.kind, p.kind()) {
            (TableKind::Gpt { .. }, PartitionKind::Gpt(g)) => {
                let _ = g.name();
            }
            (TableKind::Mbr { disk_signature }, PartitionKind::Mbr(m)) => {
                assert_eq!(m.disk_signature, *disk_signature);
            }
            (TableKind::ElTorito, PartitionKind::ElTorito(_)) => {}
            (k, p) => panic!("table {k:?} holds a {p:?}"),
        }
    }
    if let TableKind::Gpt { .. } = t.kind {
        for (i, a) in t.partitions.iter().enumerate() {
            for b in &t.partitions[i + 1..] {
                assert!(
                    a.end_lba() < b.start_lba() || b.end_lba() < a.start_lba(),
                    "GPT partitions overlap: {a:?} {b:?}"
                );
            }
        }
    }
    let again = scan(&mut dev).unwrap();
    assert_eq!(again, t);
});
