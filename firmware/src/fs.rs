// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Simple file systems: FAT volumes on block devices.

use alloc::vec::Vec;

use r_efi::efi::{Handle, Status};

/// Read a whole file from the file system on `device`.
pub fn read_file(_device: Handle, _path: &[u16]) -> Result<Vec<u8>, Status> {
    Err(Status::NOT_FOUND)
}

/// Every handle with a simple file system, in discovery order.
pub fn file_systems() -> Vec<Handle> {
    crate::efi::handles::handles_with(&r_efi::protocols::simple_file_system::PROTOCOL_GUID)
}
