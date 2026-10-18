// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI core: system table, boot services, protocol database, events and images.

pub mod bs;
pub mod devpath;
pub mod events;
pub mod handles;
pub mod image;
pub mod tables;
