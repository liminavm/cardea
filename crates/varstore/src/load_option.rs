// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! `EFI_LOAD_OPTION`, the payload of `Boot####`, `Driver####` and `SysPrep####` variables
//! (UEFI specification, "Load Options"):
//!
//! ```text
//! UINT32   Attributes;
//! UINT16   FilePathListLength;        // bytes of FilePathList
//! CHAR16   Description[];             // NUL-terminated
//! EFI_DEVICE_PATH_PROTOCOL FilePathList[];
//! UINT8    OptionalData[];            // the rest of the variable
//! ```
//!
//! Parsing borrows the variable data and never allocates; [`encode`] writes into a caller
//! buffer and [`build`] (feature `alloc`) returns a vector.

use crate::Name;

pub const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;
pub const LOAD_OPTION_FORCE_RECONNECT: u32 = 0x0000_0002;
pub const LOAD_OPTION_HIDDEN: u32 = 0x0000_0008;
pub const LOAD_OPTION_CATEGORY: u32 = 0x0000_1F00;
pub const LOAD_OPTION_CATEGORY_BOOT: u32 = 0x0000_0000;
pub const LOAD_OPTION_CATEGORY_APP: u32 = 0x0000_0100;

/// Device path node type `END_DEVICE_PATH_TYPE` and subtype `END_ENTIRE_DEVICE_PATH_SUBTYPE`.
pub const END_DEVICE_PATH_TYPE: u8 = 0x7F;
pub const END_ENTIRE_DEVICE_PATH_SUBTYPE: u8 = 0xFF;

/// Why a load option did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOptionError {
    /// Shorter than the fixed fields.
    Truncated,
    /// The description has no NUL terminator.
    UnterminatedDescription,
    /// `FilePathListLength` runs past the end of the data.
    FilePathTooLong,
}

/// A parsed `EFI_LOAD_OPTION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadOption<'a> {
    pub attributes: u32,
    /// Without its NUL.
    pub description: Name<'a>,
    /// The packed device paths (`FilePathListLength` bytes).
    pub file_path_list: &'a [u8],
    pub optional_data: &'a [u8],
}

impl<'a> LoadOption<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, LoadOptionError> {
        if data.len() < 6 {
            return Err(LoadOptionError::Truncated);
        }
        let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let file_path_length = usize::from(u16::from_le_bytes([data[4], data[5]]));
        let rest = &data[6..];
        let nul = rest
            .as_chunks::<2>()
            .0
            .iter()
            .position(|c| *c == [0, 0])
            .ok_or(LoadOptionError::UnterminatedDescription)?;
        let description = Name(&rest[..2 * nul]);
        let paths = &rest[2 * nul + 2..];
        if file_path_length > paths.len() {
            return Err(LoadOptionError::FilePathTooLong);
        }
        let (file_path_list, optional_data) = paths.split_at(file_path_length);
        Ok(LoadOption {
            attributes,
            description,
            file_path_list,
            optional_data,
        })
    }

    pub fn is_active(&self) -> bool {
        self.attributes & LOAD_OPTION_ACTIVE != 0
    }

    pub fn is_hidden(&self) -> bool {
        self.attributes & LOAD_OPTION_HIDDEN != 0
    }

    pub fn category(&self) -> u32 {
        self.attributes & LOAD_OPTION_CATEGORY
    }

    /// The nodes of the first device path in [`file_path_list`](Self::file_path_list).
    pub fn device_path(&self) -> DevicePathNodes<'a> {
        DevicePathNodes {
            rest: self.file_path_list,
        }
    }
}

/// One `EFI_DEVICE_PATH_PROTOCOL` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePathNode<'a> {
    pub node_type: u8,
    pub sub_type: u8,
    /// The node's bytes after its 4-byte header.
    pub data: &'a [u8],
}

/// Iterator over device path nodes, ending before the End Entire node. Yields `Err(())` once
/// and stops if a node's length is impossible.
#[derive(Clone)]
pub struct DevicePathNodes<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for DevicePathNodes<'a> {
    type Item = Result<DevicePathNode<'a>, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < 4 {
            self.rest = &[];
            return Some(Err(()));
        }
        let (node_type, sub_type) = (self.rest[0], self.rest[1]);
        let len = usize::from(u16::from_le_bytes([self.rest[2], self.rest[3]]));
        if len < 4 || len > self.rest.len() {
            self.rest = &[];
            return Some(Err(()));
        }
        if node_type == END_DEVICE_PATH_TYPE && sub_type == END_ENTIRE_DEVICE_PATH_SUBTYPE {
            self.rest = &[];
            return None;
        }
        let node = DevicePathNode {
            node_type,
            sub_type,
            data: &self.rest[4..len],
        };
        self.rest = &self.rest[len..];
        Some(Ok(node))
    }
}

/// Size of the encoding of a load option with these parts.
pub fn encoded_len(description: &[u16], file_path_list: &[u8], optional_data: &[u8]) -> usize {
    6 + 2 * (description.len() + 1) + file_path_list.len() + optional_data.len()
}

/// Writes an `EFI_LOAD_OPTION` into `out`, returning its length, or `Err(needed)` when `out` is
/// too small. `description` is given without its NUL and must not contain one, and
/// `file_path_list` must fit `FilePathListLength`; violations return `Err(0)`.
pub fn encode(
    attributes: u32,
    description: &[u16],
    file_path_list: &[u8],
    optional_data: &[u8],
    out: &mut [u8],
) -> Result<usize, usize> {
    if description.contains(&0) {
        return Err(0);
    }
    let path_len = u16::try_from(file_path_list.len()).map_err(|_| 0usize)?;
    let len = encoded_len(description, file_path_list, optional_data);
    let out = out.get_mut(..len).ok_or(len)?;
    out[0..4].copy_from_slice(&attributes.to_le_bytes());
    out[4..6].copy_from_slice(&path_len.to_le_bytes());
    let mut at = 6;
    for u in description.iter().chain(core::iter::once(&0)) {
        out[at..at + 2].copy_from_slice(&u.to_le_bytes());
        at += 2;
    }
    out[at..at + file_path_list.len()].copy_from_slice(file_path_list);
    at += file_path_list.len();
    out[at..].copy_from_slice(optional_data);
    Ok(len)
}

/// [`encode`] into a new vector; `None` on the same invalid input.
#[cfg(any(test, feature = "alloc"))]
pub fn build(
    attributes: u32,
    description: &[u16],
    file_path_list: &[u8],
    optional_data: &[u8],
) -> Option<alloc::vec::Vec<u8>> {
    let mut v = alloc::vec![0u8; encoded_len(description, file_path_list, optional_data)];
    encode(
        attributes,
        description,
        file_path_list,
        optional_data,
        &mut v,
    )
    .ok()?;
    Some(v)
}
