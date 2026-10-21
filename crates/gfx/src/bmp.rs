// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! BMP decoding for the boot logo.
//!
//! Supported: a `BITMAPFILEHEADER` followed by a `BITMAPINFOHEADER` (or a larger V4/V5 header,
//! whose first 40 bytes are the same), uncompressed (`BI_RGB`), at 8 bits per pixel with a
//! palette, 24 or 32 bits per pixel; bottom-up (positive height) and top-down (negative
//! height). This is the subset edk2's `BmpSupportLib` (`TranslateBmpToGopBlt`) handles minus
//! 1- and 4-bit images, and what ACPI's BGRT expects of a logo image (ACPI 6.5 §5.2.23).
//!
//! [`Bmp`] borrows the file bytes and keeps them reachable via [`Bmp::raw`], because the
//! firmware must also publish the untouched BMP through BGRT. Every offset and size is
//! checked against the buffer before use, so a hostile file yields an error, not a panic.

#![expect(
    clippy::disallowed_methods,
    reason = "boot-time: the logo is decoded before any image runs"
)]
use alloc::vec::Vec;

use crate::framebuffer::{Damage, Framebuffer, Pixel, Rect};

const FILE_HEADER_LEN: usize = 14;
const INFO_HEADER_LEN: usize = 40;
const BI_RGB: u32 = 0;

/// Images wider or taller than this are refused, bounding every allocation and multiplication
/// regardless of what the header claims.
pub const MAX_DIMENSION: u32 = 16384;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BmpError {
    /// Shorter than the headers, or not starting with `BM`.
    NotBmp,
    /// The info header is smaller than `BITMAPINFOHEADER` or extends past the data.
    BadHeader,
    /// Zero, negative-width, or larger than [`MAX_DIMENSION`].
    BadDimensions,
    /// Compressed, or a bit depth other than 8, 24 or 32.
    Unsupported,
    /// The palette does not fit in the file, or is empty for an 8-bit image.
    BadPalette,
    /// A pixel indexes past the end of the palette.
    BadPaletteIndex,
    /// The pixel array extends past the end of the data.
    Truncated,
    /// The image does not fit on the framebuffer at the requested place.
    DoesNotFit,
}

/// A parsed, validated BMP.
#[derive(Clone, Copy, Debug)]
pub struct Bmp<'a> {
    raw: &'a [u8],
    width: u32,
    height: u32,
    bits_per_pixel: u16,
    top_down: bool,
    pixels: &'a [u8],
    row_stride: usize,
    palette: &'a [u8],
}

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

impl<'a> Bmp<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, BmpError> {
        if raw.len() < FILE_HEADER_LEN + INFO_HEADER_LEN || &raw[..2] != b"BM" {
            return Err(BmpError::NotBmp);
        }
        let bad = BmpError::BadHeader;
        let pixel_offset = le32(raw, 10).ok_or(bad)? as usize;
        let header_len = le32(raw, 14).ok_or(bad)? as usize;
        if header_len < INFO_HEADER_LEN || FILE_HEADER_LEN.saturating_add(header_len) > raw.len() {
            return Err(bad);
        }
        let width = le32(raw, 18).ok_or(bad)? as i32;
        let height = le32(raw, 22).ok_or(bad)? as i32;
        let planes = le16(raw, 26).ok_or(bad)?;
        let bits_per_pixel = le16(raw, 28).ok_or(bad)?;
        let compression = le32(raw, 30).ok_or(bad)?;
        let colors_used = le32(raw, 46).ok_or(bad)?;

        if planes != 1 {
            return Err(bad);
        }
        if compression != BI_RGB || !matches!(bits_per_pixel, 8 | 24 | 32) {
            return Err(BmpError::Unsupported);
        }
        let top_down = height < 0;
        let height = height.unsigned_abs();
        if width <= 0 || height == 0 || width as u32 > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(BmpError::BadDimensions);
        }
        let width = width as u32;

        // Rows are padded to four bytes. With the dimension cap none of this can overflow,
        // but the checked forms keep that true if the cap ever changes.
        let row_stride = (width as usize)
            .checked_mul(bits_per_pixel as usize)
            .and_then(|b| b.checked_add(31))
            .map(|b| b / 32 * 4)
            .ok_or(BmpError::BadDimensions)?;
        let pixel_len = row_stride
            .checked_mul(height as usize)
            .ok_or(BmpError::BadDimensions)?;
        let pixels = pixel_offset
            .checked_add(pixel_len)
            .and_then(|end| raw.get(pixel_offset..end))
            .ok_or(BmpError::Truncated)?;

        let palette = if bits_per_pixel == 8 {
            let count = match colors_used {
                0 => 256,
                n if n <= 256 => n as usize,
                _ => return Err(BmpError::BadPalette),
            };
            let start = FILE_HEADER_LEN + header_len;
            let end = start + count * 4;
            // The palette sits between the headers and the pixels.
            if end > pixel_offset {
                return Err(BmpError::BadPalette);
            }
            raw.get(start..end).ok_or(BmpError::BadPalette)?
        } else {
            &[]
        };

        Ok(Bmp {
            raw,
            width,
            height,
            bits_per_pixel,
            top_down,
            pixels,
            row_stride,
            palette,
        })
    }

    /// The whole file, as given to [`parse`](Self::parse) (what BGRT points at).
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn bits_per_pixel(&self) -> u16 {
        self.bits_per_pixel
    }

    /// Decodes display row `y` (0 = top) into `out`, which must hold `width` pixels.
    pub fn decode_row(&self, y: u32, out: &mut [Pixel]) -> Result<(), BmpError> {
        if y >= self.height || out.len() < self.width as usize {
            return Err(BmpError::BadDimensions);
        }
        let stored = if self.top_down {
            y
        } else {
            self.height - 1 - y
        };
        let start = stored as usize * self.row_stride;
        let row = self
            .pixels
            .get(start..start + self.row_stride)
            .ok_or(BmpError::Truncated)?;
        let out = &mut out[..self.width as usize];
        match self.bits_per_pixel {
            8 => {
                for (o, &i) in out.iter_mut().zip(row) {
                    let e = self
                        .palette
                        .get(i as usize * 4..i as usize * 4 + 3)
                        .ok_or(BmpError::BadPaletteIndex)?;
                    *o = Pixel::rgb(e[2], e[1], e[0]);
                }
            }
            24 => {
                for (o, p) in out.iter_mut().zip(row.as_chunks::<3>().0) {
                    *o = Pixel::rgb(p[2], p[1], p[0]);
                }
            }
            _ => {
                // The fourth byte is reserved in BI_RGB; it is not alpha.
                for (o, p) in out.iter_mut().zip(row.as_chunks::<4>().0) {
                    *o = Pixel::rgb(p[2], p[1], p[0]);
                }
            }
        }
        Ok(())
    }

    /// The whole image, top row first, `width` pixels per row.
    pub fn decode(&self) -> Result<Vec<Pixel>, BmpError> {
        let w = self.width as usize;
        let mut out = Vec::new();
        out.try_reserve_exact(w * self.height as usize)
            .map_err(|_| BmpError::BadDimensions)?;
        out.resize(w * self.height as usize, Pixel::BLACK);
        for (y, row) in out.chunks_exact_mut(w).enumerate() {
            self.decode_row(y as u32, row)?;
        }
        Ok(out)
    }
}

/// Where the boot logo goes on a `screen_w` x `screen_h` screen: centred across, its centre
/// 38.2% of the way down, the place Windows asks of a BGRT logo and the one plymouth's `bgrt`
/// theme re-centres a logo to. Publishing exactly this keeps the splash that follows from moving
/// it. A logo taller than twice the space above that line is centred instead; `None` if it does
/// not fit. (The bottom never overflows: with `height <= screen_h`, 0.382·H − h/2 ≤ H − h.)
pub fn logo_position(screen_w: u32, screen_h: u32, width: u32, height: u32) -> Option<(u32, u32)> {
    let x = screen_w.checked_sub(width)? / 2;
    let room = screen_h.checked_sub(height)?;
    let golden = (u64::from(screen_h) * 382 / 1000) as u32;
    let y = golden.checked_sub(height / 2).unwrap_or(room / 2);
    Some((x, y))
}

/// Draws `bmp` with its top-left corner at (`x`, `y`), one row at a time (no full-image
/// allocation), then flushes once. Returns the drawn rectangle — its origin is the BGRT
/// `Image Offset X/Y`.
///
/// On a decoding error part of the image may already be drawn; the drawn part is flushed.
pub fn draw_bmp<F: Framebuffer + ?Sized>(
    fb: &mut F,
    bmp: &Bmp<'_>,
    x: u32,
    y: u32,
) -> Result<Rect, BmpError> {
    let rect = Rect::new(x, y, bmp.width(), bmp.height());
    if rect.intersect(&fb.bounds()) != Some(rect) {
        return Err(BmpError::DoesNotFit);
    }
    let mut row = Vec::new();
    row.try_reserve_exact(bmp.width() as usize)
        .map_err(|_| BmpError::BadDimensions)?;
    row.resize(bmp.width() as usize, Pixel::BLACK);
    let mut damage = Damage::new();
    let mut result = Ok(rect);
    for dy in 0..bmp.height() {
        if let Err(e) = bmp.decode_row(dy, &mut row) {
            result = Err(e);
            break;
        }
        let line = Rect::new(x, y + dy, bmp.width(), 1);
        fb.blit(line, &row, row.len());
        damage.add(line);
    }
    damage.flush_to(fb);
    result
}

/// [`draw_bmp`] at the [`logo_position`].
pub fn draw_logo<F: Framebuffer + ?Sized>(fb: &mut F, bmp: &Bmp<'_>) -> Result<Rect, BmpError> {
    let (x, y) = logo_position(fb.width(), fb.height(), bmp.width(), bmp.height())
        .ok_or(BmpError::DoesNotFit)?;
    draw_bmp(fb, bmp, x, y)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every header and every file of up to 72 bytes, `parse` returns, and what it
    /// accepts names a pixel array and a palette inside the file, the palette before the
    /// pixels.
    #[kani::proof]
    #[kani::unwind(4)]
    fn parse_stays_inside_the_file() {
        let bytes: [u8; 72] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 72);
        let raw = &bytes[..len];
        if let Ok(b) = Bmp::parse(raw) {
            let base = raw.as_ptr() as usize;
            let pixels = b.pixels.as_ptr() as usize;
            assert!(pixels >= base && pixels + b.pixels.len() <= base + len);
            assert!(b.pixels.len() == b.row_stride * b.height as usize);
            if !b.palette.is_empty() {
                let palette = b.palette.as_ptr() as usize;
                assert!(palette >= base && palette + b.palette.len() <= pixels);
            }
            assert!(b.width >= 1 && b.width <= MAX_DIMENSION);
            assert!(b.height >= 1 && b.height <= MAX_DIMENSION);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
pub(crate) mod tests {
    use super::*;
    use crate::framebuffer::LinearFramebuffer;
    use alloc::vec;

    /// Builds a BMP. `rows` are the stored rows (already in file order), each unpadded.
    pub(crate) fn build(
        width: i32,
        height: i32,
        bpp: u16,
        palette: &[[u8; 4]],
        rows: &[Vec<u8>],
    ) -> Vec<u8> {
        let stride = (width.unsigned_abs() as usize * bpp as usize).div_ceil(32) * 4;
        let pixel_offset = 14 + 40 + palette.len() * 4;
        let mut d = Vec::new();
        d.extend_from_slice(b"BM");
        d.extend_from_slice(&((pixel_offset + stride * rows.len()) as u32).to_le_bytes());
        d.extend_from_slice(&[0; 4]);
        d.extend_from_slice(&(pixel_offset as u32).to_le_bytes());
        d.extend_from_slice(&40u32.to_le_bytes());
        d.extend_from_slice(&width.to_le_bytes());
        d.extend_from_slice(&height.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&bpp.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        d.extend_from_slice(&0u32.to_le_bytes()); // image size
        d.extend_from_slice(&[0; 8]); // resolution
        d.extend_from_slice(&(palette.len() as u32).to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        for p in palette {
            d.extend_from_slice(p);
        }
        for r in rows {
            let mut r = r.clone();
            r.resize(stride, 0);
            d.extend_from_slice(&r);
        }
        d
    }

    const RED: Pixel = Pixel::rgb(0xFF, 0, 0);
    const GREEN: Pixel = Pixel::rgb(0, 0xFF, 0);
    const BLUE: Pixel = Pixel::rgb(0, 0, 0xFF);
    const WHITE: Pixel = Pixel::rgb(0xFF, 0xFF, 0xFF);

    #[test]
    fn decode_24_bottom_up() {
        // Stored bottom row first: bottom = [blue, white], top = [red, green].
        let data = build(
            2,
            2,
            24,
            &[],
            &[
                vec![0xFF, 0, 0, 0xFF, 0xFF, 0xFF],
                vec![0, 0, 0xFF, 0, 0xFF, 0],
            ],
        );
        let bmp = Bmp::parse(&data).unwrap();
        assert_eq!(bmp.raw(), &data[..]);
        assert_eq!(bmp.decode().unwrap(), [RED, GREEN, BLUE, WHITE]);
    }

    #[test]
    fn decode_32_top_down() {
        let data = build(
            1,
            -2,
            32,
            &[],
            &[vec![0, 0, 0xFF, 0x7F], vec![0xFF, 0, 0, 0]],
        );
        assert_eq!(Bmp::parse(&data).unwrap().decode().unwrap(), [RED, BLUE]);
    }

    #[test]
    fn decode_8_palettized() {
        let pal = [[0, 0, 0xFF, 0], [0, 0xFF, 0, 0]];
        let data = build(3, 1, 8, &pal, &[vec![1, 0, 1]]);
        assert_eq!(
            Bmp::parse(&data).unwrap().decode().unwrap(),
            [GREEN, RED, GREEN]
        );
        let data = build(1, 1, 8, &pal, &[vec![2]]);
        assert_eq!(
            Bmp::parse(&data).unwrap().decode(),
            Err(BmpError::BadPaletteIndex)
        );
    }

    #[test]
    fn hostile_headers() {
        let good = build(2, 2, 24, &[], &[vec![0; 6], vec![0; 6]]);
        assert!(Bmp::parse(&good).is_ok());
        assert_eq!(Bmp::parse(&good[..20]).err(), Some(BmpError::NotBmp));
        assert_eq!(
            Bmp::parse(&good[..good.len() - 1]).err(),
            Some(BmpError::Truncated)
        );

        let patch = |at: usize, bytes: &[u8]| {
            let mut d = good.clone();
            d[at..at + bytes.len()].copy_from_slice(bytes);
            Bmp::parse(&d).err()
        };
        assert_eq!(patch(0, b"XX"), Some(BmpError::NotBmp));
        assert_eq!(
            patch(10, &u32::MAX.to_le_bytes()),
            Some(BmpError::Truncated)
        );
        assert_eq!(patch(14, &12u32.to_le_bytes()), Some(BmpError::BadHeader));
        assert_eq!(
            patch(14, &u32::MAX.to_le_bytes()),
            Some(BmpError::BadHeader)
        );
        assert_eq!(
            patch(18, &0i32.to_le_bytes()),
            Some(BmpError::BadDimensions)
        );
        assert_eq!(
            patch(18, &(-2i32).to_le_bytes()),
            Some(BmpError::BadDimensions)
        );
        assert_eq!(
            patch(22, &i32::MIN.to_le_bytes()),
            Some(BmpError::BadDimensions)
        );
        assert_eq!(
            patch(18, &i32::MAX.to_le_bytes()),
            Some(BmpError::BadDimensions)
        );
        assert_eq!(patch(26, &2u16.to_le_bytes()), Some(BmpError::BadHeader));
        assert_eq!(patch(28, &16u16.to_le_bytes()), Some(BmpError::Unsupported));
        assert_eq!(patch(30, &1u32.to_le_bytes()), Some(BmpError::Unsupported));
        // Large claimed dimensions with a tiny buffer.
        assert_eq!(
            patch(22, &16384i32.to_le_bytes()),
            Some(BmpError::Truncated)
        );

        // An 8-bit image whose palette would overlap the pixels or run off the end.
        let pal8 = build(1, 1, 8, &[[0; 4]], &[vec![0]]);
        let mut d = pal8.clone();
        d[46..50].copy_from_slice(&200u32.to_le_bytes());
        assert_eq!(Bmp::parse(&d).err(), Some(BmpError::BadPalette));
        // Two entries fit in the file (over the pixel byte) but not before the pixels.
        d[46..50].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(Bmp::parse(&d).err(), Some(BmpError::BadPalette));
        d[46..50].copy_from_slice(&257u32.to_le_bytes());
        assert_eq!(Bmp::parse(&d).err(), Some(BmpError::BadPalette));
    }

    #[test]
    fn exhaustive_truncation_never_panics() {
        let pal = [[1, 2, 3, 0]; 4];
        let data = build(5, -3, 8, &pal, &vec![vec![0, 1, 2, 3, 0]; 3]);
        for len in 0..=data.len() {
            if let Ok(b) = Bmp::parse(&data[..len]) {
                let _ = b.decode();
            }
        }
        // And every single-byte corruption of the headers.
        for at in 0..14 + 40 {
            for v in [0u8, 0x7F, 0x80, 0xFF] {
                let mut d = data.clone();
                d[at] = v;
                if let Ok(b) = Bmp::parse(&d) {
                    let _ = b.decode();
                }
            }
        }
    }

    #[test]
    fn draw_logo_and_flush() {
        let data = build(2, -1, 24, &[], &[vec![0, 0, 0xFF, 0xFF, 0, 0]]);
        let bmp = Bmp::parse(&data).unwrap();
        let mut buf = vec![Pixel::BLACK; 6 * 5];
        let mut flushes = Vec::new();
        let mut fb = LinearFramebuffer::with_flush(&mut buf, 6, 5, 6, |r| flushes.push(r)).unwrap();
        let r = draw_logo(&mut fb, &bmp).unwrap();
        // 0.382 * 5 = 1.91: row 1.
        assert_eq!(r, Rect::new(2, 1, 2, 1));
        assert_eq!(fb.pixel(2, 1), Some(RED));
        assert_eq!(fb.pixel(3, 1), Some(BLUE));
        assert_eq!(fb.pixel(1, 1), Some(Pixel::BLACK));
        assert_eq!(draw_bmp(&mut fb, &bmp, 5, 0), Err(BmpError::DoesNotFit));
        assert_eq!(flushes, [r]);

        let mut small = vec![Pixel::BLACK; 1];
        let mut fb = LinearFramebuffer::new(&mut small, 1, 1, 1).unwrap();
        assert_eq!(draw_logo(&mut fb, &bmp), Err(BmpError::DoesNotFit));
    }

    #[test]
    fn the_logo_sits_centred_across_and_at_the_golden_section_down() {
        // limina's 256x256 logo on a 1280x800 window: plymouth's re-centring puts it at
        // 0.382 * 800 - 128 = 177.6, so publishing 177 keeps it where it is.
        assert_eq!(logo_position(1280, 800, 256, 256), Some((512, 177)));
        assert_eq!(logo_position(2560, 1440, 512, 512), Some((1024, 294)));
        // Odd sizes round down, as the centring does.
        assert_eq!(logo_position(1281, 801, 255, 255), Some((513, 178)));
    }

    #[test]
    fn a_logo_too_tall_for_the_golden_section_is_centred_and_one_too_big_is_refused() {
        // 0.382 * 100 = 38, less than half of 90: centred in the 10 rows left.
        assert_eq!(logo_position(100, 100, 50, 90), Some((25, 5)));
        assert_eq!(logo_position(100, 100, 100, 100), Some((0, 0)));
        assert_eq!(logo_position(100, 100, 101, 10), None);
        assert_eq!(logo_position(100, 100, 10, 101), None);
        assert_eq!(
            logo_position(u32::MAX, u32::MAX, 2, 2),
            Some((u32::MAX / 2 - 1, 1_640_677_505))
        );
    }
}
