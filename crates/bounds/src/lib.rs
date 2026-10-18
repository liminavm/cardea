// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The bounds decisions the firmware's protocol entry points make on a caller's arguments,
//! as pure functions a proof can reach: a `Blt` rectangle against the display and the caller's
//! buffer, and a block or byte range against a disk.
//!
//! A caller of EFI_GRAPHICS_OUTPUT_PROTOCOL or EFI_BLOCK_IO_PROTOCOL is untrusted in what it
//! passes. Each function here either refuses the arguments or returns a plan whose every index
//! is inside the memory it names, with no arithmetic that could wrap: the proofs beside the
//! code hold that for every input of a bounded size, and the firmware computes nothing on its
//! own from the raw arguments.

#![no_std]

pub mod block;
pub mod blt;
