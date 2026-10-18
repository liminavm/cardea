// SPDX-License-Identifier: MIT

//! A caller's arguments to Blt and to the block and disk I/O protocols: whatever they are, the
//! bounds functions return, and what they accept is inside the display, the buffer and the disk.

#![no_main]

use cardea_bounds::blt::{self, Op};
use cardea_bounds::block;
use libfuzzer_sys::fuzz_target;

fn word(data: &[u8], i: usize) -> u64 {
    let mut b = [0u8; 8];
    for (k, out) in b.iter_mut().enumerate() {
        *out = data.get(8 * i + k).copied().unwrap_or(0);
    }
    u64::from_le_bytes(b)
}

fuzz_target!(|data: &[u8]| {
    let Some(&first) = data.first() else {
        return;
    };
    let op = match first % 4 {
        0 => Op::VideoFill,
        1 => Op::VideoToBuffer,
        2 => Op::BufferToVideo,
        _ => Op::VideoToVideo,
    };
    let v: Vec<usize> = (1..10).map(|i| word(data, i) as usize).collect();
    let (sx, sy, dx, dy, w, h, delta, fw, fh) =
        (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8]);
    if let Ok(p) = blt::plan(op, sx, sy, dx, dy, w, h, delta, fw, fh) {
        let pixels = fw.checked_mul(fh).expect("a plan over a display that fits");
        for r in [p.video, p.source] {
            let x = r.x.checked_add(w - 1).unwrap();
            let y = r.y.checked_add(h - 1).unwrap();
            assert!(x < fw && y < fh);
            assert!(blt::video_index(fw, x, y) < pixels);
        }
        if matches!(op, Op::BufferToVideo | Op::VideoToBuffer) {
            let wide = (p.buffer_y as u128 + (h - 1) as u128) * p.delta as u128
                + (p.buffer_x as u128 + (w - 1) as u128) * 4;
            assert_eq!(p.buffer_offset(h - 1, w - 1) as u128, wide);
        }
    }
    let (lba, bytes, last_block, sectors) = (word(data, 10), word(data, 11), word(data, 12), word(data, 13));
    let block_size = word(data, 14) as u32;
    if let Ok(count) = block::blocks(lba, bytes, block_size, last_block) {
        assert!(count >= 1);
        assert_eq!(count as u128 * block_size as u128, bytes as u128);
        assert!(lba as u128 + count as u128 - 1 <= last_block as u128);
    }
    if block::bytes(lba, bytes, block_size, last_block).is_ok() {
        assert!(lba as u128 + bytes as u128 <= (last_block as u128 + 1) * block_size as u128);
    }
    if let Some(last) = block::last_block(sectors, block_size) {
        assert!((last as u128 + 1) * block_size as u128 <= sectors as u128 * 512);
    }
});
