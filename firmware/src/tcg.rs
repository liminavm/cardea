// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Measured boot: the TPM, its event log and EFI_TCG2_PROTOCOL.

pub fn measure_image(_bytes: &[u8], _base: u64, _size: u64, _path: &[u8]) {}

/// The first boot attempt: the separators and pre-boot events.
pub fn ready_to_boot() {}

pub fn calling_boot_option() {}

pub fn returning_from_boot_option() {}
