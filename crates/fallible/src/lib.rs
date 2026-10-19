// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Allocation that reports failure instead of halting.
//!
//! A failed allocation through `alloc`'s ordinary API (`Vec::push`, `vec!`, `to_vec`,
//! `format!`) ends in `handle_alloc_error`, which halts the firmware. An image can take every free
//! page and then call a service; that service must answer `EFI_OUT_OF_RESOURCES`, as edk2's do.
//! The workspace's `clippy.toml` disallows the infallible API; this crate is where the fallible
//! forms live, and the only code allowed to call the infallible one, each call after the
//! reservation that makes it unable to allocate.

#![no_std]
#![expect(
    clippy::disallowed_methods,
    reason = "the fallible forms: each infallible call follows the reservation it needs"
)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

#[cfg(test)]
mod tests;

/// An allocation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfMemory;

/// The fallible forms of `Vec`'s growing methods.
pub trait TryVec<T> {
    fn try_push(&mut self, value: T) -> Result<(), OutOfMemory>;
    fn try_insert(&mut self, index: usize, value: T) -> Result<(), OutOfMemory>;
    fn try_extend_from_slice(&mut self, other: &[T]) -> Result<(), OutOfMemory>
    where
        T: Clone;
    fn try_resize(&mut self, len: usize, value: T) -> Result<(), OutOfMemory>
    where
        T: Clone;
    /// Append every item, reserving for each one an iterator does not promise up front.
    fn try_extend<I: IntoIterator<Item = T>>(&mut self, items: I) -> Result<(), OutOfMemory>;
}

impl<T> TryVec<T> for Vec<T> {
    fn try_push(&mut self, value: T) -> Result<(), OutOfMemory> {
        self.try_reserve(1).map_err(|_| OutOfMemory)?;
        self.push(value);
        Ok(())
    }

    fn try_insert(&mut self, index: usize, value: T) -> Result<(), OutOfMemory> {
        self.try_reserve(1).map_err(|_| OutOfMemory)?;
        self.insert(index, value);
        Ok(())
    }

    fn try_extend_from_slice(&mut self, other: &[T]) -> Result<(), OutOfMemory>
    where
        T: Clone,
    {
        self.try_reserve(other.len()).map_err(|_| OutOfMemory)?;
        self.extend_from_slice(other);
        Ok(())
    }

    fn try_resize(&mut self, len: usize, value: T) -> Result<(), OutOfMemory>
    where
        T: Clone,
    {
        if let Some(more) = len.checked_sub(self.len()) {
            self.try_reserve(more).map_err(|_| OutOfMemory)?;
        }
        self.resize(len, value);
        Ok(())
    }

    fn try_extend<I: IntoIterator<Item = T>>(&mut self, items: I) -> Result<(), OutOfMemory> {
        let items = items.into_iter();
        self.try_reserve(items.size_hint().0)
            .map_err(|_| OutOfMemory)?;
        for item in items {
            self.try_push(item)?;
        }
        Ok(())
    }
}

/// `vec![value; len]`.
pub fn try_vec<T: Clone>(value: T, len: usize) -> Result<Vec<T>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| OutOfMemory)?;
    v.resize(len, value);
    Ok(v)
}

/// `slice.to_vec()`.
pub fn try_to_vec<T: Clone>(slice: &[T]) -> Result<Vec<T>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_reserve_exact(slice.len()).map_err(|_| OutOfMemory)?;
    v.extend_from_slice(slice);
    Ok(v)
}

/// `items.collect::<Vec<_>>()`.
pub fn try_collect<T, I: IntoIterator<Item = T>>(items: I) -> Result<Vec<T>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_extend(items)?;
    Ok(v)
}

/// `VecDeque::push_back`.
pub fn try_push_back<T>(q: &mut VecDeque<T>, value: T) -> Result<(), OutOfMemory> {
    q.try_reserve(1).map_err(|_| OutOfMemory)?;
    q.push_back(value);
    Ok(())
}

/// Counts what a formatting would write, without writing it.
struct Measure(usize);

impl Write for Measure {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 = self.0.checked_add(s.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

/// `format!`: formats once to measure, reserves exactly, and formats again into the
/// reservation. The arguments must format the same both times, as any `Display` without
/// interior state does.
pub fn try_format(args: fmt::Arguments<'_>) -> Result<String, OutOfMemory> {
    let mut m = Measure(0);
    m.write_fmt(args).map_err(|_| OutOfMemory)?;
    let mut s = String::new();
    s.try_reserve_exact(m.0).map_err(|_| OutOfMemory)?;
    // Writing a String fails only by allocating, which the reservation makes unnecessary; a
    // formatting that grew between the two passes is refused rather than grown into.
    let cap = s.capacity();
    s.write_fmt(args).map_err(|_| OutOfMemory)?;
    if s.capacity() != cap {
        return Err(OutOfMemory);
    }
    Ok(s)
}

/// `try_format(format_args!(...))`.
#[macro_export]
macro_rules! try_format {
    ($($arg:tt)*) => {
        $crate::try_format(::core::format_args!($($arg)*))
    };
}
