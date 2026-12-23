// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Global state for a firmware that runs on one CPU with interrupts masked.
//!
//! There is no concurrency, but there is re-entrancy: an image the firmware calls (and every
//! event notification function) calls back into boot services. So state is reached only through
//! short closures that never call out of the firmware, and a re-entrant access is a firmware bug
//! that panics rather than corrupting state.

use core::cell::{Cell, UnsafeCell};

pub struct Global<T> {
    busy: Cell<bool>,
    value: UnsafeCell<T>,
}

// SAFETY: one CPU, no interrupts; `with` refuses re-entrant access.
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub const fn new(value: T) -> Self {
        Self {
            busy: Cell::new(false),
            value: UnsafeCell::new(value),
        }
    }

    #[track_caller]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        assert!(!self.busy.get(), "re-entrant access to firmware state");
        self.busy.set(true);
        // SAFETY: exclusive by the flag above.
        let r = f(unsafe { &mut *self.value.get() });
        self.busy.set(false);
        r
    }

    /// [`Global::with`], or None while the value is in use: for the exception report, which may
    /// interrupt anything.
    pub fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        (!self.busy.get()).then(|| self.with(f))
    }

    pub fn set(&self, value: T) {
        self.with(|v| *v = value);
    }

    /// A raw pointer to the value, for structures the OS is handed (the system table, protocol
    /// interfaces) whose address must stay fixed.
    pub fn as_ptr(&self) -> *mut T {
        self.value.get()
    }
}
