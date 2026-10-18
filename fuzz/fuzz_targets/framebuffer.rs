// SPDX-License-Identifier: MIT

//! The framebuffer primitives with rectangles a GOP `Blt()` caller could name, on surfaces of
//! every small size and stride: nothing panics, and nothing outside the surface's rows is
//! written (the stride padding stays as it was).

#![no_main]

use arbitrary::Arbitrary;
use cardea_gfx::{Framebuffer, LinearFramebuffer, Pixel, Rect};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug, Clone, Copy)]
struct R {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl R {
    fn rect(self, big: bool) -> Rect {
        if big {
            Rect::new(self.x, self.y, self.w, self.h)
        } else {
            Rect::new(self.x % 12, self.y % 12, self.w % 12, self.h % 12)
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    Fill(R, bool),
    Blit(R, bool, u8),
    Read(R, bool, u8),
    Copy(R, bool, u32, u32),
    Flush(R, bool),
}

#[derive(Arbitrary, Debug)]
struct Run {
    width: u8,
    height: u8,
    extra_stride: u8,
    ops: Vec<Op>,
}

const PAD: Pixel = Pixel(0xDEAD_BEEF);

fuzz_target!(|run: Run| {
    let w = u32::from(run.width % 9);
    let h = u32::from(run.height % 9);
    let stride = w as usize + usize::from(run.extra_stride % 3);
    let mut buf = vec![PAD; stride * h as usize];
    let Ok(mut fb) = LinearFramebuffer::new(&mut buf, w, h, stride) else {
        return;
    };
    let src = vec![Pixel(7); 64];
    let mut dst = vec![Pixel(9); 64];
    for op in run.ops {
        match op {
            Op::Fill(r, big) => fb.fill_rect(r.rect(big), Pixel(3)),
            Op::Blit(r, big, s) => fb.blit(r.rect(big), &src, usize::from(s % 9)),
            Op::Read(r, big, s) => fb.read_rect(r.rect(big), &mut dst, usize::from(s % 9)),
            Op::Copy(r, big, x, y) => fb.copy_rect(r.rect(big), x, y),
            Op::Flush(r, big) => fb.flush(r.rect(big)),
        }
    }
    drop(fb);
    for row in buf.chunks(stride.max(1)) {
        for &p in &row[w as usize..] {
            assert_eq!(p, PAD, "the stride padding was written");
        }
    }
});
