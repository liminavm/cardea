// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI calling boundary: what a service's caller passes, turned once into values the
//! firmware's safe code takes.
//!
//! # The contract
//!
//! A caller shares the firmware's address space and is trusted in where it points, not in what it
//! passes (`CLAUDE.md`). So a pointer that is non-null and aligned for its type is taken to point
//! at a valid object of that type for the duration of the call, and a pointer with a count at that
//! many objects. Everything else (null, misalignment, a count no slice can span) is refused here,
//! before the firmware relies on it. A call site's `SAFETY:` says which argument it converts; this
//! is the contract it relies on.
//!
//! What this module hands out lives only for the call: an entry point converts its arguments,
//! calls safe code, and returns. Anything the firmware keeps past the call (an interface, a notify
//! context, a handle) stays a raw pointer in storage and is never converted here.
//!
//! Out-parameters are [`Out`] and [`InOut`], not `&mut T`: the caller's memory may be
//! uninitialised, two out-parameters of one call may overlap, and several services must write one
//! before failing (a size before `BUFFER_TOO_SMALL`). Values that may sit in packed memory, like a
//! GUID inside a device path, are copied with [`read`], never borrowed.

use core::marker::PhantomData;

use r_efi::efi::Status;
use r_efi::protocols::device_path as dp;

use crate::efi::devpath::{END_ENTIRE, TYPE_END};
use crate::mem;

/// How far a device path is followed: no path a loader passes comes near it.
const DEVICE_PATH_MAX: usize = 0x10000;

/// Whether `p` may be taken as pointing at a `T`: non-null and aligned for it.
fn usable<T>(p: *const T) -> bool {
    !p.is_null() && p.is_aligned()
}

/// Whether `n` objects of `T` fit in a slice.
fn spannable<T>(n: usize) -> bool {
    n.checked_mul(core::mem::size_of::<T>())
        .is_some_and(|b| b <= isize::MAX as usize)
}

/// A copy of the `T` at `p`, or None when `p` is null. `p` need not be aligned.
///
/// # Safety
/// A non-null `p` points at a readable `T` (the caller's word).
pub unsafe fn read<T: Copy>(p: *const T) -> Option<T> {
    // SAFETY: the function's contract; `read_unaligned` takes any alignment.
    (!p.is_null()).then(|| unsafe { p.read_unaligned() })
}

/// The `n` objects at `p`, or None when `p` is null or misaligned or no slice spans `n`.
///
/// # Safety
/// A usable `p` points at `n` readable `T`s that nothing writes during `'a` (the caller's word),
/// and `'a` ends before the entry point returns.
pub unsafe fn slice<'a, T>(p: *const T, n: usize) -> Option<&'a [T]> {
    // SAFETY: the function's contract, for a pointer `usable` and a count `spannable` accept.
    (usable(p) && spannable::<T>(n)).then(|| unsafe { core::slice::from_raw_parts(p, n) })
}

/// The `n` objects at `p`, writable, or None when `p` is null or misaligned or no slice spans
/// `n`.
///
/// # Safety
/// A usable `p` points at `n` writable `T`s that nothing else reads or writes during `'a` (the
/// caller's word), and `'a` ends before the entry point returns.
pub unsafe fn slice_mut<'a, T>(p: *mut T, n: usize) -> Option<&'a mut [T]> {
    // SAFETY: the function's contract, for a pointer `usable` and a count `spannable` accept.
    (usable(p) && spannable::<T>(n)).then(|| unsafe { core::slice::from_raw_parts_mut(p, n) })
}

/// The bytes of the device path at `p`, through its end node, or none for a null `p`. A walk that
/// meets a node shorter than its header, or passes `DEVICE_PATH_MAX`, stops there: the parsers
/// refuse a path that lacks its end node.
///
/// # Safety
/// A non-null `p` points at a device path (the caller's word): nodes whose length fields chain to
/// an end node, readable for `'a`, and `'a` ends before the entry point returns unless the path
/// is one the firmware itself keeps (an installed interface, an image's path).
pub unsafe fn device_path<'a>(p: *const dp::Protocol) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let base = p as *const u8;
    let mut off = 0usize;
    loop {
        // SAFETY: the function's contract: the walk is inside the path up to its end node, and
        // a node's four header bytes precede its length check.
        let header = unsafe { base.add(off).cast::<[u8; 4]>().read_unaligned() };
        let len = u16::from_le_bytes([header[2], header[3]]) as usize;
        if len < 4 || off + len > DEVICE_PATH_MAX {
            break;
        }
        off += len;
        if header[0] == TYPE_END && header[1] == END_ENTIRE {
            break;
        }
    }
    // SAFETY: the walk above read the path's bytes up to `off`.
    unsafe { core::slice::from_raw_parts(base, off) }
}

/// The NUL-terminated UCS-2 string at `p`, without its NUL, or None when `p` is null or
/// misaligned or no NUL comes within `max` characters.
///
/// # Safety
/// A usable `p` points at characters readable up to their NUL or `max` (the caller's word), that
/// nothing writes during `'a`, and `'a` ends before the entry point returns.
pub unsafe fn str16<'a>(p: *const u16, max: usize) -> Option<&'a [u16]> {
    if !usable(p) {
        return None;
    }
    let max = max.min(isize::MAX as usize / 2);
    let mut n = 0;
    // SAFETY: the function's contract: every character up to the NUL, within `max`, is
    // readable.
    while unsafe { p.add(n).read() } != 0 {
        n += 1;
        if n >= max {
            return None;
        }
    }
    // SAFETY: the `n` characters just read.
    Some(unsafe { core::slice::from_raw_parts(p, n) })
}

/// An out-parameter: the firmware writes it and never reads it.
pub struct Out<'a, T> {
    p: *mut T,
    call: PhantomData<&'a mut T>,
}

impl<'a, T> Out<'a, T> {
    /// The out-parameter at `p`, or None when `p` is null or misaligned.
    ///
    /// # Safety
    /// A usable `p` points at a writable `T` for `'a` (the caller's word), and `'a` ends before
    /// the entry point returns.
    pub unsafe fn new(p: *mut T) -> Option<Self> {
        usable(p).then_some(Out {
            p,
            call: PhantomData,
        })
    }

    /// An optional out-parameter: None when `p` is null, which the caller passes to say it does
    /// not want the value. A misaligned `p` is not an absent one: it is refused, as a required
    /// one is.
    ///
    /// # Safety
    /// As for [`Out::new`].
    pub unsafe fn optional(p: *mut T) -> Result<Option<Self>, Misaligned> {
        if p.is_null() {
            return Ok(None);
        }
        // SAFETY: the function's contract.
        unsafe { Out::new(p) }.map(Some).ok_or(Misaligned)
    }

    pub fn set(&mut self, v: T) {
        // SAFETY: `new`'s contract: `p` is usable and writable for `'a`. The old value is not
        // dropped: it is the caller's, possibly uninitialised.
        unsafe { self.p.write(v) }
    }
}

/// An optional pointer the caller passed misaligned for its type.
#[derive(Debug)]
pub struct Misaligned;

impl From<Misaligned> for Status {
    fn from(_: Misaligned) -> Status {
        Status::INVALID_PARAMETER
    }
}

/// An in/out parameter, like a buffer size: read on entry, written on the way out.
pub struct InOut<'a, T: Copy> {
    p: *mut T,
    call: PhantomData<&'a mut T>,
}

impl<'a, T: Copy> InOut<'a, T> {
    /// The parameter at `p`, or None when `p` is null or misaligned.
    ///
    /// # Safety
    /// A usable `p` points at a readable and writable `T` for `'a` (the caller's word), and `'a`
    /// ends before the entry point returns.
    pub unsafe fn new(p: *mut T) -> Option<Self> {
        usable(p).then_some(InOut {
            p,
            call: PhantomData,
        })
    }

    pub fn get(&self) -> T {
        // SAFETY: `new`'s contract: `p` is usable and readable for `'a`.
        unsafe { self.p.read() }
    }

    pub fn set(&mut self, v: T) {
        // SAFETY: `new`'s contract: `p` is usable and writable for `'a`.
        unsafe { self.p.write(v) }
    }
}

/// A copy of `items` in boot-services pool memory, which the caller frees with FreePool: how a
/// service hands back an array it built (LocateHandleBuffer, OpenProtocolInformation).
pub fn pool_copy<T: Copy>(items: &[T]) -> Result<*mut T, mem::Error> {
    let bytes = core::mem::size_of_val(items).max(1);
    let p = mem::allocate_pool(r_efi::efi::BOOT_SERVICES_DATA, bytes)? as *mut T;
    debug_assert!(p.is_aligned(), "pool blocks are aligned for any UEFI type");
    // SAFETY: a fresh pool block of at least `items`' size, aligned for any type the ABI passes,
    // that nothing else references yet.
    unsafe { core::ptr::copy_nonoverlapping(items.as_ptr(), p, items.len()) };
    Ok(p)
}

/// `len` bytes of boot-services pool memory, filled by `fill` from a zeroed slice and the block's
/// address (for buffers that point into themselves), which the caller frees with FreePool.
pub fn pool_bytes(len: usize, fill: impl FnOnce(&mut [u8], usize)) -> Result<*mut u8, mem::Error> {
    let p = mem::allocate_pool(r_efi::efi::BOOT_SERVICES_DATA, len.max(1))?;
    // SAFETY: a fresh pool block of at least `len` bytes that nothing else references yet.
    let bytes = unsafe { core::slice::from_raw_parts_mut(p, len) };
    bytes.fill(0);
    fill(bytes, p as usize);
    Ok(p)
}

/// SUCCESS for `Ok`, the error's status otherwise.
pub fn status<T, E: Into<Status>>(r: Result<T, E>) -> Status {
    match r {
        Ok(_) => Status::SUCCESS,
        Err(e) => e.into(),
    }
}
