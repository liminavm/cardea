// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Placing a PE/COFF image in memory for LoadImage.

use r_efi::efi::Status;

pub struct Loaded {
    pub base: u64,
    pub pages: u64,
    pub entry: u64,
    pub subsystem: u16,
}

pub fn load(_bytes: &[u8]) -> Result<Loaded, Status> {
    Err(Status::UNSUPPORTED)
}
