// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! `EFI_GRAPHICS_OUTPUT_PROTOCOL.Blt` (UEFI 2.10 §12.9): which pixels an operation may touch.
//!
//! The checks are edk2's (`VirtioGpuDxe/Gop.c`): a rectangle is inside the display when its
//! origin is at most the display's size and its extent at most what is left, which never wraps.
//! The caller's buffer has no known size (the caller vouches for it), but every offset into it is
//! computed here and shown not to overflow.

/// A rectangle of pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Fill `video` with one pixel.
    VideoFill,
    /// Copy `video` into the buffer at (`buffer_x`, `buffer_y`).
    VideoToBuffer,
    /// Copy the buffer at (`buffer_x`, `buffer_y`) into `video`.
    BufferToVideo,
    /// Copy `source` to `video`, both on the display.
    VideoToVideo,
}

/// `Blt` arguments the display can honour. Every pixel of `video` and `source` is on the
/// display, and every buffer offset of a `w`×`h` window at (`buffer_x`, `buffer_y`) with row
/// pitch `delta` fits a `usize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub op: Op,
    /// The display rectangle written (or, for `VideoToBuffer`, read).
    pub video: Rect,
    /// Where `VideoToVideo` reads from; equal to `video` for the other operations.
    pub source: Rect,
    pub buffer_x: usize,
    pub buffer_y: usize,
    /// Bytes per row of the caller's buffer.
    pub delta: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

const PIXEL: usize = 4;

/// `w`×`h` at (`x`, `y`) lies inside a `fw`×`fh` display.
fn fits(x: usize, y: usize, w: usize, h: usize, fw: usize, fh: usize) -> bool {
    x <= fw && w <= fw - x && y <= fh && h <= fh - y
}

/// The plan for a `Blt`, or `Invalid` (`EFI_INVALID_PARAMETER`): an empty rectangle, one
/// outside the `fw`×`fh` display, a `fw`×`fh` display whose pixel count does not fit, or
/// buffer offsets that would wrap.
#[allow(clippy::too_many_arguments)]
pub fn plan(
    op: Op,
    sx: usize,
    sy: usize,
    dx: usize,
    dy: usize,
    w: usize,
    h: usize,
    delta: usize,
    fw: usize,
    fh: usize,
) -> Result<Plan, Invalid> {
    if w == 0 || h == 0 || fw.checked_mul(fh).is_none() {
        return Err(Invalid);
    }
    let (video, source, buffer_x, buffer_y) = match op {
        Op::VideoFill => {
            let v = Rect { x: dx, y: dy, w, h };
            (v, v, 0, 0)
        }
        Op::BufferToVideo => (
            Rect { x: dx, y: dy, w, h },
            Rect { x: dx, y: dy, w, h },
            sx,
            sy,
        ),
        Op::VideoToBuffer => (
            Rect { x: sx, y: sy, w, h },
            Rect { x: sx, y: sy, w, h },
            dx,
            dy,
        ),
        Op::VideoToVideo => (
            Rect { x: dx, y: dy, w, h },
            Rect { x: sx, y: sy, w, h },
            0,
            0,
        ),
    };
    if !fits(video.x, video.y, w, h, fw, fh) || !fits(source.x, source.y, w, h, fw, fh) {
        return Err(Invalid);
    }
    // Delta is the buffer's row pitch in bytes; zero means the rows are packed (§12.9).
    let delta = match delta {
        0 => w.checked_mul(PIXEL).ok_or(Invalid)?,
        d => d,
    };
    if matches!(op, Op::BufferToVideo | Op::VideoToBuffer) {
        // The last byte the window reaches: row `buffer_y + h - 1`, column `buffer_x + w`.
        let last_row = buffer_y.checked_add(h - 1).ok_or(Invalid)?;
        let cols = buffer_x.checked_add(w).ok_or(Invalid)?;
        last_row
            .checked_mul(delta)
            .and_then(|r| r.checked_add(cols.checked_mul(PIXEL)?))
            .ok_or(Invalid)?;
    }
    Ok(Plan {
        op,
        video,
        source,
        buffer_x,
        buffer_y,
        delta,
    })
}

impl Plan {
    /// The byte offset in the caller's buffer of pixel (`col`, `row`) of the window, for
    /// `row < h` and `col < w`. Cannot overflow: `plan` checked the window's last byte.
    pub fn buffer_offset(&self, row: usize, col: usize) -> usize {
        (self.buffer_y + row) * self.delta + (self.buffer_x + col) * PIXEL
    }
}

/// The index in a `fw`-wide framebuffer of display pixel (`x`, `y`). Cannot overflow for a
/// pixel of a plan's rectangle on the display `plan` was given.
pub fn video_index(fw: usize, x: usize, y: usize) -> usize {
    y * fw + x
}

#[cfg(test)]
mod tests {
    use super::*;

    const FW: usize = 1280;
    const FH: usize = 800;

    #[test]
    fn a_rectangle_inside_the_display_is_planned() {
        let p = plan(Op::VideoFill, 0, 0, 10, 20, 100, 50, 0, FW, FH).unwrap();
        assert_eq!(
            p.video,
            Rect {
                x: 10,
                y: 20,
                w: 100,
                h: 50
            }
        );
        let p = plan(Op::VideoFill, 0, 0, FW - 100, FH - 50, 100, 50, 0, FW, FH).unwrap();
        assert_eq!(video_index(FW, p.video.x + 99, p.video.y + 49), FW * FH - 1);
    }

    #[test]
    fn an_origin_past_the_edge_is_refused_without_wrapping() {
        // `dx + w` wraps to 1 here; the edk2 form does not.
        assert_eq!(
            plan(Op::BufferToVideo, 0, 0, usize::MAX - 1, 0, 3, 1, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoToVideo, 0, 0, 0, usize::MAX - 1, 1, 3, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoToVideo, usize::MAX, 0, 0, 0, 1, 1, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoToBuffer, FW - 1, 0, 0, 0, 2, 1, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoFill, 0, 0, FW, 0, 1, 1, 0, FW, FH),
            Err(Invalid)
        );
    }

    #[test]
    fn empty_rectangles_and_impossible_displays_are_refused() {
        assert_eq!(
            plan(Op::VideoFill, 0, 0, 0, 0, 0, 1, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoFill, 0, 0, 0, 0, 1, 0, 0, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::VideoFill, 0, 0, 0, 0, 1, 1, 0, usize::MAX, 2),
            Err(Invalid)
        );
    }

    #[test]
    fn buffer_offsets_follow_delta_and_never_wrap() {
        let p = plan(Op::BufferToVideo, 2, 3, 0, 0, 4, 2, 100, FW, FH).unwrap();
        assert_eq!(p.buffer_offset(0, 0), 3 * 100 + 2 * 4);
        assert_eq!(p.buffer_offset(1, 3), 4 * 100 + 5 * 4);
        // A zero delta means packed rows.
        let p = plan(Op::VideoToBuffer, 0, 0, 1, 1, 4, 2, 0, FW, FH).unwrap();
        assert_eq!(p.delta, 16);
        // Row 1 of a window at (1, 1): two rows down, one pixel in.
        assert_eq!(p.buffer_offset(1, 0), 2 * 16 + 4);
        // A window whose last byte would not fit a usize.
        assert_eq!(
            plan(Op::BufferToVideo, 0, usize::MAX / 4, 0, 0, 1, 1, 8, FW, FH),
            Err(Invalid)
        );
        assert_eq!(
            plan(Op::BufferToVideo, usize::MAX, 0, 0, 0, 1, 1, 8, FW, FH),
            Err(Invalid)
        );
        // A last row that would wrap to 0.
        assert_eq!(
            plan(Op::BufferToVideo, 0, usize::MAX, 0, 0, 1, 2, 8, FW, FH),
            Err(Invalid)
        );
        // Delta is not used by the fill and the video copy, however wild.
        assert!(plan(Op::VideoFill, 0, 0, 0, 0, 1, 1, usize::MAX, FW, FH).is_ok());
        assert!(plan(Op::VideoToVideo, 0, 0, 0, 0, 1, 1, usize::MAX, FW, FH).is_ok());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every operation and every origin (unbounded) with sizes of up to 2^16 pixels and a
    /// pitch of up to 2^20 bytes: a plan's display pixels index a framebuffer of `fw * fh`
    /// pixels, and its buffer offsets are computed for every pixel of the window without
    /// overflow (Kani fails any arithmetic that wraps).
    #[kani::proof]
    fn planned_pixels_are_inside_the_display_and_offsets_fit() {
        let op = match kani::any::<u8>() % 4 {
            0 => Op::VideoFill,
            1 => Op::VideoToBuffer,
            2 => Op::BufferToVideo,
            _ => Op::VideoToVideo,
        };
        let (sx, sy, dx, dy): (usize, usize, usize, usize) = kani::any();
        let (w, h, delta, fw, fh): (usize, usize, usize, usize, usize) = kani::any();
        kani::assume(w <= 1 << 16 && h <= 1 << 16 && fw <= 1 << 16 && fh <= 1 << 16);
        kani::assume(delta <= 1 << 20);
        let Ok(p) = plan(op, sx, sy, dx, dy, w, h, delta, fw, fh) else {
            return;
        };
        let pixels = fw * fh;
        let row: usize = kani::any();
        let col: usize = kani::any();
        kani::assume(row < h && col < w);
        for r in [p.video, p.source] {
            let x = r.x + col;
            let y = r.y + row;
            assert!(x < fw && y < fh);
            assert!(video_index(fw, x, y) < pixels);
        }
        if matches!(op, Op::BufferToVideo | Op::VideoToBuffer) {
            let last = p.buffer_offset(h - 1, w - 1);
            assert!(p.buffer_offset(row, col) <= last);
        }
    }
}
