// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The pixel surface everything in this crate draws on.
//!
//! The pixel format is the one `EFI_GRAPHICS_OUTPUT_BLT_PIXEL` defines (UEFI 2.10 §12.9,
//! `PixelBlueGreenRedReserved8BitPerColor`): one little-endian `u32` per pixel holding
//! `0x00RRGGBB`, i.e. bytes B, G, R, X in memory. The same layout serves a GOP framebuffer, a
//! GOP `Blt()` buffer and a virtio-gpu `B8G8R8X8_UNORM` resource, so no conversion is ever
//! needed between them.
//!
//! Damage: on virtio-gpu every flush is a `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH` round trip
//! through the hypervisor, so drawing code never flushes per primitive. It accumulates a
//! [`Damage`] and calls [`Framebuffer::flush`] once per high-level operation (one
//! `OutputString()`, one logo draw).

/// One BGRX pixel, layout-compatible with `EFI_GRAPHICS_OUTPUT_BLT_PIXEL`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
#[repr(transparent)]
pub struct Pixel(pub u32);

impl Pixel {
    pub const BLACK: Pixel = Pixel(0);

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Pixel(((r as u32) << 16) | ((g as u32) << 8) | b as u32)
    }

    pub const fn r(self) -> u8 {
        (self.0 >> 16) as u8
    }

    pub const fn g(self) -> u8 {
        (self.0 >> 8) as u8
    }

    pub const fn b(self) -> u8 {
        self.0 as u8
    }
}

/// An axis-aligned rectangle in pixels. Arithmetic on the edges saturates, so a hostile or
/// absurd rectangle degrades into an empty or clipped one instead of overflowing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Exclusive right edge.
    pub const fn right(&self) -> u32 {
        self.x.saturating_add(self.width)
    }

    /// Exclusive bottom edge.
    pub const fn bottom(&self) -> u32 {
        self.y.saturating_add(self.height)
    }

    /// The overlap of two rectangles, or `None` when they do not overlap. An empty overlap has
    /// no position, so it is not a `Rect`: a caller that subtracts the overlap's origin from
    /// its own (to find where the clipped part starts in a source buffer) cannot be handed an
    /// origin outside itself.
    pub fn intersect(&self, other: &Rect) -> Option<Rect> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let r = self.right().min(other.right());
        let b = self.bottom().min(other.bottom());
        (r > x && b > y).then(|| Rect::new(x, y, r - x, b - y))
    }

    /// The smallest rectangle covering both; an empty operand is ignored.
    pub fn union(&self, other: &Rect) -> Rect {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let r = self.right().max(other.right());
        let b = self.bottom().max(other.bottom());
        Rect::new(x, y, r - x, b - y)
    }

    pub fn contains(&self, x: u32, y: u32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
}

/// Accumulated changed area, kept as one bounding rectangle.
///
/// A bounding box over-approximates scattered updates, but the console's updates are
/// contiguous (a run of cells, or the whole text area after a scroll), and one larger
/// transfer is cheaper than several hypervisor round trips.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Damage {
    bounds: Rect,
}

impl Damage {
    pub const fn new() -> Self {
        Damage {
            bounds: Rect::new(0, 0, 0, 0),
        }
    }

    pub fn add(&mut self, rect: Rect) {
        self.bounds = self.bounds.union(&rect);
    }

    pub fn is_empty(&self) -> bool {
        self.bounds.is_empty()
    }

    pub fn bounds(&self) -> Option<Rect> {
        (!self.bounds.is_empty()).then_some(self.bounds)
    }

    /// Returns the accumulated area and resets the tracker.
    pub fn take(&mut self) -> Option<Rect> {
        let r = self.bounds();
        self.bounds = Rect::default();
        r
    }

    /// Flushes the accumulated area (if any) to `fb` and resets the tracker.
    pub fn flush_to<F: Framebuffer + ?Sized>(&mut self, fb: &mut F) {
        if let Some(r) = self.take() {
            fb.flush(r);
        }
    }
}

/// Damage held back until it is worth a trip to the host.
///
/// A loader may draw a character per call (GRUB's console does, a cell at a time), and every
/// flush costs the host a frame. Drawing is shown at most once per interval; whatever is still
/// pending is shown when the caller [`take`](Coalescer::take)s it, which the firmware does
/// whenever the loader waits. Times are in any monotonic unit, the interval in the same one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Coalescer {
    damage: Damage,
    shown_at: Option<u64>,
    interval: u64,
}

impl Coalescer {
    pub const fn new(interval: u64) -> Self {
        Coalescer {
            damage: Damage::new(),
            shown_at: None,
            interval,
        }
    }

    /// Records `rect`, drawn at `now`. Returns the area to show when the interval since the
    /// last show has passed (or nothing has been shown yet), and holds it back otherwise.
    pub fn add(&mut self, rect: Rect, now: u64) -> Option<Rect> {
        self.damage.add(rect);
        self.due(now)
    }

    /// Records `rect` without showing it, however long it has been: drawing that is not a
    /// picture yet, such as a freshly cleared screen the boot logo is about to go on. The next
    /// draw or wait shows it with whatever followed.
    pub fn hold(&mut self, rect: Rect) {
        self.damage.add(rect);
    }

    /// What is pending, if it has waited out the interval: for a caller that is busy rather
    /// than waiting, such as a loader reading its kernel after clearing the screen.
    pub fn due(&mut self, now: u64) -> Option<Rect> {
        let due = self
            .shown_at
            .is_none_or(|t| now.saturating_sub(t) >= self.interval);
        if due { self.take(now) } else { None }
    }

    /// Everything pending, to be shown at `now`.
    pub fn take(&mut self, now: u64) -> Option<Rect> {
        let r = self.damage.take();
        if r.is_some() {
            self.shown_at = Some(now);
        }
        r
    }
}

/// A drawable surface, implemented by the firmware over GOP / virtio-gpu.
///
/// The drawing primitives must clip to the surface: this crate only ever passes in-bounds
/// rectangles, but an implementation backing `EFI_GRAPHICS_OUTPUT_PROTOCOL.Blt()` will see
/// caller-chosen ones. They do not flush; [`flush`](Framebuffer::flush) makes a region
/// visible.
pub trait Framebuffer {
    fn width(&self) -> u32;
    fn height(&self) -> u32;

    /// Fills `rect` with `color`.
    fn fill_rect(&mut self, rect: Rect, color: Pixel);

    /// Copies `src` (row-major, `src_stride` pixels per row) into `rect`. Pixels of `rect`
    /// the source does not cover are left untouched.
    fn blit(&mut self, rect: Rect, src: &[Pixel], src_stride: usize);

    /// Copies the `src` rectangle so that its top-left corner lands at (`dst_x`, `dst_y`).
    /// Source and destination may overlap (this is how the console scrolls).
    fn copy_rect(&mut self, src: Rect, dst_x: u32, dst_y: u32);

    /// Makes `rect` visible on the display. The default does nothing, which is right for a
    /// directly scanned-out framebuffer.
    fn flush(&mut self, _rect: Rect) {}

    fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width(), self.height())
    }
}

/// A [`Framebuffer`] over linear memory (a GOP `FrameBufferBase`, a virtio-gpu backing store,
/// or a test buffer), with an optional flush callback for hosts that need one.
pub struct LinearFramebuffer<'a, F: FnMut(Rect) = fn(Rect)> {
    buf: &'a mut [Pixel],
    width: u32,
    height: u32,
    stride: usize,
    on_flush: F,
}

fn no_flush(_: Rect) {}

/// Why a [`LinearFramebuffer`] could not be created.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LayoutError {
    /// `stride` is smaller than `width`.
    StrideTooSmall,
    /// The buffer is too small for `stride * height` pixels.
    BufferTooSmall,
}

impl<'a> LinearFramebuffer<'a, fn(Rect)> {
    /// `stride` is in pixels (GOP `PixelsPerScanLine`).
    pub fn new(
        buf: &'a mut [Pixel],
        width: u32,
        height: u32,
        stride: usize,
    ) -> Result<Self, LayoutError> {
        Self::with_flush(buf, width, height, stride, no_flush)
    }
}

impl<'a, F: FnMut(Rect)> LinearFramebuffer<'a, F> {
    /// Like [`new`](LinearFramebuffer::new), calling `on_flush` for every flushed region.
    pub fn with_flush(
        buf: &'a mut [Pixel],
        width: u32,
        height: u32,
        stride: usize,
        on_flush: F,
    ) -> Result<Self, LayoutError> {
        if stride < width as usize {
            return Err(LayoutError::StrideTooSmall);
        }
        let needed = stride
            .checked_mul(height as usize)
            .ok_or(LayoutError::BufferTooSmall)?;
        if buf.len() < needed {
            return Err(LayoutError::BufferTooSmall);
        }
        Ok(LinearFramebuffer {
            buf,
            width,
            height,
            stride,
            on_flush,
        })
    }

    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<Pixel> {
        if x < self.width && y < self.height {
            Some(self.buf[y as usize * self.stride + x as usize])
        } else {
            None
        }
    }

    /// Copies `rect` (clipped) out into `dst` with `dst_stride` pixels per row — the
    /// `EfiBltVideoToBltBuffer` direction, which [`Framebuffer`] does not need.
    pub fn read_rect(&self, rect: Rect, dst: &mut [Pixel], dst_stride: usize) {
        let Some(clip) = rect.intersect(&self.bounds()) else {
            return;
        };
        let (ox, oy) = ((clip.x - rect.x) as usize, (clip.y - rect.y) as usize);
        for row in 0..clip.height as usize {
            let Some(d) = row_slice_mut(dst, dst_stride, oy + row, ox, clip.width as usize) else {
                return;
            };
            let s = (clip.y as usize + row) * self.stride + clip.x as usize;
            d.copy_from_slice(&self.buf[s..s + clip.width as usize]);
        }
    }

    fn row_start(&self, x: u32, y: u32) -> usize {
        y as usize * self.stride + x as usize
    }
}

/// `width` pixels of row `row` at column `col` of a strided buffer, if all of it exists.
fn row_slice_mut(
    buf: &mut [Pixel],
    stride: usize,
    row: usize,
    col: usize,
    width: usize,
) -> Option<&mut [Pixel]> {
    let start = row.checked_mul(stride)?.checked_add(col)?;
    let end = start.checked_add(width)?;
    buf.get_mut(start..end)
}

fn row_slice(
    buf: &[Pixel],
    stride: usize,
    row: usize,
    col: usize,
    width: usize,
) -> Option<&[Pixel]> {
    let start = row.checked_mul(stride)?.checked_add(col)?;
    let end = start.checked_add(width)?;
    buf.get(start..end)
}

impl<F: FnMut(Rect)> Framebuffer for LinearFramebuffer<'_, F> {
    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    fn fill_rect(&mut self, rect: Rect, color: Pixel) {
        let Some(clip) = rect.intersect(&self.bounds()) else {
            return;
        };
        for y in clip.y..clip.bottom() {
            let s = self.row_start(clip.x, y);
            self.buf[s..s + clip.width as usize].fill(color);
        }
    }

    fn blit(&mut self, rect: Rect, src: &[Pixel], src_stride: usize) {
        let Some(clip) = rect.intersect(&self.bounds()) else {
            return;
        };
        let (ox, oy) = ((clip.x - rect.x) as usize, (clip.y - rect.y) as usize);
        for row in 0..clip.height as usize {
            let Some(s) = row_slice(src, src_stride, oy + row, ox, clip.width as usize) else {
                return;
            };
            let d = self.row_start(clip.x, clip.y + row as u32);
            self.buf[d..d + clip.width as usize].copy_from_slice(s);
        }
    }

    fn copy_rect(&mut self, src: Rect, dst_x: u32, dst_y: u32) {
        // Clip the source, then the destination, keeping the two the same size.
        let Some(src) = src.intersect(&self.bounds()) else {
            return;
        };
        let Some(dst) = Rect::new(dst_x, dst_y, src.width, src.height).intersect(&self.bounds())
        else {
            return;
        };
        if dst.x != dst_x || dst.y != dst_y {
            // The destination's top-left is off the surface: nothing to copy that would land.
            return;
        }
        let (w, h) = (dst.width as usize, dst.height as usize);
        let copy_row = |fb: &mut Self, row: usize| {
            let s = fb.row_start(src.x, src.y + row as u32);
            let d = fb.row_start(dst.x, dst.y + row as u32);
            fb.buf.copy_within(s..s + w, d);
        };
        // Overlapping rows must be visited away from the destination.
        if dst.y > src.y {
            for row in (0..h).rev() {
                copy_row(self, row);
            }
        } else {
            for row in 0..h {
                copy_row(self, row);
            }
        }
    }

    fn flush(&mut self, rect: Rect) {
        if let Some(clip) = rect.intersect(&self.bounds()) {
            (self.on_flush)(clip);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_rect() -> Rect {
        Rect::new(kani::any(), kani::any(), kani::any(), kani::any())
    }

    fn inside(inner: &Rect, outer: &Rect) -> bool {
        inner.x >= outer.x
            && inner.y >= outer.y
            && inner.right() <= outer.right()
            && inner.bottom() <= outer.bottom()
    }

    /// For every pair of rectangles the overlap lies inside both and is never empty, and the
    /// union covers both.
    #[kani::proof]
    fn intersect_and_union_bound_their_operands() {
        let (a, b) = (any_rect(), any_rect());
        if let Some(i) = a.intersect(&b) {
            assert!(!i.is_empty());
            assert!(inside(&i, &a) && inside(&i, &b));
        } else {
            assert!(
                a.is_empty()
                    || b.is_empty()
                    || a.right() <= b.x
                    || b.right() <= a.x
                    || a.bottom() <= b.y
                    || b.bottom() <= a.y
            );
        }
        let u = a.union(&b);
        if !a.is_empty() && !b.is_empty() {
            assert!(inside(&a, &u) && inside(&b, &u));
        }
    }

    /// Every primitive returns for every rectangle a caller can name, on a 4x4 surface: no
    /// overflow, no index outside the buffer, no source overrun.
    #[kani::proof]
    #[kani::unwind(6)]
    fn primitives_clip_every_rectangle() {
        let mut buf = [Pixel::BLACK; 16];
        let mut fb = LinearFramebuffer::new(&mut buf, 4, 4, 4).unwrap();
        let rect = any_rect();
        let src = [Pixel(1); 4];
        let mut dst = [Pixel(2); 4];
        let stride: usize = kani::any();
        kani::assume(stride <= 4);
        fb.fill_rect(rect, Pixel(3));
        fb.blit(rect, &src, stride);
        fb.read_rect(rect, &mut dst, stride);
        fb.copy_rect(rect, kani::any(), kani::any());
        fb.flush(rect);
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn coalescer_shows_the_first_draw_and_holds_the_rest_for_the_interval() {
        let mut c = Coalescer::new(16);
        let a = Rect::new(0, 0, 8, 16);
        let b = Rect::new(8, 0, 8, 16);
        let far = Rect::new(100, 100, 8, 16);
        assert_eq!(c.add(a, 1000), Some(a));
        assert_eq!(c.add(b, 1005), None);
        assert_eq!(c.add(far, 1010), None);
        // Due again: everything held back goes in one rectangle.
        assert_eq!(c.add(a, 1016), Some(Rect::new(0, 0, 108, 116)));
    }

    #[test]
    fn coalescer_take_shows_what_is_pending_and_restarts_the_interval() {
        let mut c = Coalescer::new(16);
        let a = Rect::new(0, 0, 8, 16);
        assert_eq!(c.take(0), None);
        assert_eq!(c.add(a, 0), Some(a));
        assert_eq!(c.add(a, 4), None);
        assert_eq!(c.take(5), Some(a));
        assert_eq!(c.take(6), None);
        // The take at 5 was a show: the next draw waits for 5 + 16.
        assert_eq!(c.add(a, 20), None);
        assert_eq!(c.add(a, 21), Some(a));
    }

    #[test]
    fn coalescer_due_shows_held_damage_only_once_the_interval_has_passed() {
        let mut c = Coalescer::new(16);
        let a = Rect::new(0, 0, 8, 16);
        assert_eq!(c.due(0), None);
        assert_eq!(c.add(a, 0), Some(a));
        assert_eq!(c.add(a, 4), None);
        assert_eq!(c.due(10), None);
        assert_eq!(c.due(16), Some(a));
        assert_eq!(c.due(40), None);
    }

    #[test]
    fn coalescer_hold_shows_nothing_until_the_next_draw_shows_both() {
        let mut c = Coalescer::new(16);
        let screen = Rect::new(0, 0, 64, 48);
        let logo = Rect::new(16, 8, 8, 8);
        c.hold(screen);
        // Nothing has been shown, so a draw would be due at once, but a hold never shows.
        c.hold(screen);
        assert_eq!(c.add(logo, 1000), Some(screen));
        let mut c = Coalescer::new(16);
        c.hold(screen);
        assert_eq!(c.take(5), Some(screen));
    }

    #[test]
    fn coalescer_survives_a_clock_that_goes_backwards() {
        let mut c = Coalescer::new(16);
        let a = Rect::new(0, 0, 8, 16);
        assert_eq!(c.add(a, 100), Some(a));
        assert_eq!(c.add(a, 50), None);
        assert_eq!(c.take(60), Some(a));
    }

    #[test]
    fn rect_ops() {
        let a = Rect::new(0, 0, 10, 10);
        let b = Rect::new(5, 5, 10, 10);
        assert_eq!(a.intersect(&b), Some(Rect::new(5, 5, 5, 5)));
        assert_eq!(a.union(&b), Rect::new(0, 0, 15, 15));
        assert_eq!(a.intersect(&Rect::new(10, 0, 5, 5)), None);
        assert_eq!(a.intersect(&Rect::new(2, 2, 0, 5)), None);
        assert_eq!(Rect::default().union(&b), b);
        let huge = Rect::new(u32::MAX - 1, 0, u32::MAX, 1);
        assert_eq!(huge.right(), u32::MAX);
    }

    #[test]
    fn damage_accumulates_and_resets() {
        let mut d = Damage::new();
        assert!(d.take().is_none());
        d.add(Rect::new(8, 16, 8, 16));
        d.add(Rect::new(0, 0, 0, 5));
        d.add(Rect::new(24, 16, 8, 16));
        assert_eq!(d.take(), Some(Rect::new(8, 16, 24, 16)));
        assert!(d.is_empty());
    }

    #[test]
    fn layout_validation() {
        let mut buf = vec![Pixel::BLACK; 100];
        assert_eq!(
            LinearFramebuffer::new(&mut buf, 10, 10, 9).err(),
            Some(LayoutError::StrideTooSmall)
        );
        assert_eq!(
            LinearFramebuffer::new(&mut buf, 10, 11, 10).err(),
            Some(LayoutError::BufferTooSmall)
        );
        assert!(LinearFramebuffer::new(&mut buf, 10, 10, 10).is_ok());
    }

    #[test]
    fn fill_blit_clip() {
        let mut buf = vec![Pixel::BLACK; 12 * 8];
        let mut fb = LinearFramebuffer::new(&mut buf, 10, 8, 12).unwrap();
        fb.fill_rect(Rect::new(8, 6, 100, 100), Pixel(1));
        assert_eq!(fb.pixel(9, 7), Some(Pixel(1)));
        assert_eq!(fb.pixel(7, 7), Some(Pixel::BLACK));
        // The stride padding is never written.
        assert_eq!(buf[7 * 12 + 10], Pixel::BLACK);
        let mut fb = LinearFramebuffer::new(&mut buf, 10, 8, 12).unwrap();
        let src: Vec<Pixel> = (0..9).map(Pixel).collect();
        fb.blit(Rect::new(8, 0, 3, 3), &src, 3);
        assert_eq!(fb.pixel(8, 0), Some(Pixel(0)));
        assert_eq!(fb.pixel(9, 2), Some(Pixel(7)));
        // A short source is not overrun.
        fb.blit(Rect::new(0, 0, 4, 4), &src, 4);
        assert_eq!(fb.pixel(0, 1), Some(Pixel(4)));
        assert_eq!(fb.pixel(0, 2), Some(Pixel::BLACK));
    }

    #[test]
    fn copy_rect_overlapping() {
        let mut buf: Vec<Pixel> = (0..16).map(Pixel).collect();
        let mut fb = LinearFramebuffer::new(&mut buf, 4, 4, 4).unwrap();
        // Scroll up by one row.
        fb.copy_rect(Rect::new(0, 1, 4, 3), 0, 0);
        assert_eq!(fb.pixel(0, 0), Some(Pixel(4)));
        assert_eq!(fb.pixel(3, 2), Some(Pixel(15)));
        // Scroll down by one row.
        let mut buf: Vec<Pixel> = (0..16).map(Pixel).collect();
        let mut fb = LinearFramebuffer::new(&mut buf, 4, 4, 4).unwrap();
        fb.copy_rect(Rect::new(0, 0, 4, 3), 0, 1);
        assert_eq!(fb.pixel(0, 1), Some(Pixel(0)));
        assert_eq!(fb.pixel(3, 3), Some(Pixel(11)));
        // A destination off the surface is ignored, an oversized one clipped.
        fb.copy_rect(Rect::new(0, 0, 4, 4), 9, 9);
        fb.copy_rect(Rect::new(0, 0, 4, 4), 2, 0);
        assert_eq!(fb.pixel(2, 0), Some(Pixel(0)));
    }

    #[test]
    fn flush_callback_is_clipped() {
        let mut buf = vec![Pixel::BLACK; 16];
        let mut seen = Vec::new();
        let mut fb = LinearFramebuffer::with_flush(&mut buf, 4, 4, 4, |r| seen.push(r)).unwrap();
        fb.flush(Rect::new(2, 2, 10, 10));
        fb.flush(Rect::new(5, 5, 1, 1));
        assert_eq!(seen, [Rect::new(2, 2, 2, 2)]);
    }

    #[test]
    fn rectangles_entirely_off_the_surface_are_ignored() {
        // A GOP Blt() caller chooses the rectangle; one that misses the surface altogether
        // must be a no-op, not an underflow of (clip - rect).
        let mut buf: Vec<Pixel> = (0..16).map(Pixel).collect();
        let before = buf.clone();
        let src = vec![Pixel(7); 4];
        let mut dst = vec![Pixel(9); 4];
        let mut fb = LinearFramebuffer::new(&mut buf, 4, 4, 4).unwrap();
        for rect in [
            Rect::new(10, 10, 2, 2),
            Rect::new(4, 0, 1, 1),
            Rect::new(0, 4, 1, 1),
            Rect::new(u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        ] {
            fb.blit(rect, &src, 2);
            fb.read_rect(rect, &mut dst, 2);
            fb.fill_rect(rect, Pixel(5));
            fb.copy_rect(rect, 0, 0);
            fb.copy_rect(Rect::new(0, 0, 2, 2), rect.x, rect.y);
            fb.flush(rect);
        }
        // An empty rectangle on the surface is equally nothing.
        let empty = Rect::new(1, 1, 0, 3);
        fb.blit(empty, &src, 2);
        fb.read_rect(empty, &mut dst, 2);
        fb.fill_rect(empty, Pixel(5));
        fb.copy_rect(empty, 0, 0);
        fb.flush(empty);
        assert_eq!(dst, [Pixel(9); 4]);
        assert_eq!(buf, before);
    }

    #[test]
    fn read_rect_clips() {
        let mut buf: Vec<Pixel> = (0..16).map(Pixel).collect();
        let fb = LinearFramebuffer::new(&mut buf, 4, 4, 4).unwrap();
        let mut out = vec![Pixel(99); 4];
        fb.read_rect(Rect::new(3, 3, 2, 2), &mut out, 2);
        assert_eq!(out, [Pixel(15), Pixel(99), Pixel(99), Pixel(99)]);
    }
}
