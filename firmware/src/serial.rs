// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The PL011 UART: the firmware's diagnostic log, and a terminal for the UEFI console.

use core::fmt;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicUsize, Ordering};

const DR: usize = 0x000;
const FR: usize = 0x018;
const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;

pub struct Pl011 {
    base: usize,
}

impl Pl011 {
    pub fn put(&self, b: u8) {
        unsafe {
            while read_volatile((self.base + FR) as *const u32) & FR_TXFF != 0 {}
            write_volatile((self.base + DR) as *mut u32, b as u32);
        }
    }

    pub fn get(&self) -> Option<u8> {
        unsafe {
            if read_volatile((self.base + FR) as *const u32) & FR_RXFE != 0 {
                None
            } else {
                Some(read_volatile((self.base + DR) as *const u32) as u8)
            }
        }
    }
}

/// The UART's base address, 0 until the device tree names it. Plain loads and stores (no
/// exclusives), so the panic and exception paths can always print, MMU or not.
static BASE: AtomicUsize = AtomicUsize::new(0);

pub fn init(base: usize) {
    BASE.store(base, Ordering::Relaxed);
}

pub fn base() -> Option<usize> {
    match BASE.load(Ordering::Relaxed) {
        0 => None,
        b => Some(b),
    }
}

fn uart() -> Option<Pl011> {
    base().map(|base| Pl011 { base })
}

pub fn write_bytes(s: &[u8]) {
    if let Some(u) = uart() {
        for &b in s {
            if b == b'\n' {
                u.put(b'\r');
            }
            u.put(b);
        }
    }
}

/// Bytes as they are: the UEFI console sends its own CR/LF.
pub fn write_bytes_raw(s: &[u8]) {
    if let Some(u) = uart() {
        for &b in s {
            u.put(b);
        }
    }
}

pub fn read_byte() -> Option<u8> {
    uart().and_then(|u| u.get())
}

pub struct Writer;

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = write!($crate::serial::Writer, $($arg)*);
    }};
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => {{
        $crate::print!($($arg)*);
        $crate::print!("\n");
    }};
}

/// Diagnostics that only matter when debugging the firmware itself.
#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => {{
        if $crate::DEBUG {
            $crate::println!($($arg)*);
        }
    }};
}
