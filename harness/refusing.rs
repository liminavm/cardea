// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A global allocator that refuses the k-th and every later allocation, for the harnesses that
//! run a crate without memory. A harness that includes it is its own workspace: replacing the
//! allocator takes the unsafe code the main workspace forbids.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The system allocator, refusing on this thread every allocation from the `ARM`-th on.
struct Refusing;

thread_local! {
    static ARM: Cell<Option<usize>> = const { Cell::new(None) };
    static SEEN: Cell<usize> = const { Cell::new(0) };
    static REFUSED: Cell<bool> = const { Cell::new(false) };
}

fn refuse() -> bool {
    ARM.try_with(|arm| {
        let Some(k) = arm.get() else {
            return false;
        };
        let n = SEEN.get();
        SEEN.set(n + 1);
        let refuse = n >= k;
        if refuse {
            REFUSED.set(true);
        }
        refuse
    })
    .unwrap_or(false)
}

unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Refusing = Refusing;

/// Run `f` with allocation `k` and every later one refused; whether any was.
pub fn refusing<T>(k: usize, f: impl FnOnce() -> T) -> (T, bool) {
    SEEN.set(0);
    REFUSED.set(false);
    ARM.set(Some(k));
    let r = f();
    ARM.set(None);
    (r, REFUSED.get())
}
