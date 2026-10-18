// SPDX-License-Identifier: MIT

//! A BMP as the logo file: parsing, decoding every row and drawing it, centred and at a
//! corner, on a small surface must return, never panic.

#![no_main]

use cardea_gfx::{Bmp, LinearFramebuffer, Pixel, draw_bmp, draw_bmp_centered};
use libfuzzer_sys::fuzz_target;

const MAX_PIXELS: u64 = 1 << 22;

fuzz_target!(|data: &[u8]| {
    let Ok(bmp) = Bmp::parse(data) else {
        return;
    };
    assert_eq!(bmp.raw(), data);
    if u64::from(bmp.width()) * u64::from(bmp.height()) > MAX_PIXELS {
        return;
    }
    let decoded = bmp.decode();
    let mut row = vec![Pixel::BLACK; bmp.width() as usize];
    let mut rows_ok = true;
    for y in 0..bmp.height() {
        rows_ok &= bmp.decode_row(y, &mut row).is_ok();
    }
    // The whole image decodes exactly when every row does.
    assert_eq!(decoded.is_ok(), rows_ok);
    let mut buf = vec![Pixel::BLACK; 64 * 48];
    let mut fb = LinearFramebuffer::new(&mut buf, 64, 48, 64).unwrap();
    let _ = draw_bmp_centered(&mut fb, &bmp);
    let _ = draw_bmp(&mut fb, &bmp, 60, 40);
    let _ = draw_bmp(&mut fb, &bmp, 0, 0);
});
