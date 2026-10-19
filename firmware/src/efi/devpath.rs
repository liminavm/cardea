// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Device paths (UEFI 2.10 §10): `cardea-devpath`, and handing a path to the OS as a protocol
//! interface.

#![forbid(unsafe_code)]

pub use cardea_devpath::*;
use r_efi::protocols::device_path as dp;

/// The interface pointer for a path a device record keeps: valid while the record holds it.
pub fn as_interface(p: &DevicePath) -> *mut dp::Protocol {
    p.as_bytes().as_ptr() as *mut dp::Protocol
}

/// Leak a path, so a protocol interface can point at it for the handle's lifetime.
pub fn leak(p: DevicePath) -> *mut dp::Protocol {
    p.into_bytes().leak().as_mut_ptr() as *mut dp::Protocol
}
