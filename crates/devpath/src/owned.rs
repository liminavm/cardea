// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Owned device paths, and what reading one produces.

#![expect(
    clippy::disallowed_methods,
    reason = "allocates infallibly: still to be made fallible or marked boot-time"
)]
use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    END, HW_VENDOR, HardDrive, MEDIA_FILEPATH, MEDIA_HARDDRIVE, TYPE_HARDWARE, TYPE_MEDIA,
    VIRTIO_MMIO_TRANSPORT, file_path_chars, valid_nodes,
};

/// An owned device path: well-formed nodes followed by one end node. Built only by appending
/// nodes, so it always walks to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePath(Vec<u8>);

impl Default for DevicePath {
    fn default() -> Self {
        Self::new()
    }
}

impl DevicePath {
    /// The empty path: an end node alone.
    pub fn new() -> Self {
        Self(END.to_vec())
    }

    /// The path's bytes, end node included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The path with a node added before its end node.
    ///
    /// # Panics
    /// If `data` cannot fit a node's 16-bit length: the firmware builds nodes of fixed shapes and
    /// short names, so that is a firmware bug.
    pub fn node(mut self, kind: u8, sub: u8, data: &[u8]) -> Self {
        let len = u16::try_from(data.len() + 4).expect("a device path node fits its length field");
        self.0.truncate(self.0.len() - END.len());
        self.0.extend_from_slice(&[kind, sub]);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(data);
        self.0.extend_from_slice(&END);
        self
    }

    /// The path with `other`'s well-formed nodes added before its end node. A node of `other`
    /// that cannot be right, and everything after it, is left out: the result is always a
    /// well-formed path.
    pub fn append(mut self, other: &[u8]) -> Self {
        self.0.truncate(self.0.len() - END.len());
        for n in valid_nodes(other) {
            self.0.extend_from_slice(n.bytes());
        }
        self.0.extend_from_slice(&END);
        self
    }

    /// `VenHw(VIRTIO_MMIO_TRANSPORT, base)`, the path of a virtio-mmio device.
    pub fn virtio_mmio(base: u64) -> Self {
        let mut d = [0u8; 24];
        d[..16].copy_from_slice(&VIRTIO_MMIO_TRANSPORT);
        d[16..].copy_from_slice(&base.to_le_bytes());
        Self::new().node(TYPE_HARDWARE, HW_VENDOR, &d)
    }

    /// `VenHw(guid)`, with `guid` in its byte form.
    pub fn vendor_hw(guid: &[u8; 16]) -> Self {
        Self::new().node(TYPE_HARDWARE, HW_VENDOR, guid)
    }

    /// The path with a hard-drive node for `hd` added.
    pub fn hard_drive(self, hd: &HardDrive) -> Self {
        self.node(TYPE_MEDIA, MEDIA_HARDDRIVE, &hd.data())
    }

    /// The path with a file-path node for `path` (UCS-2, without its NUL) added.
    pub fn file(self, path: &[u16]) -> Self {
        let mut d = Vec::with_capacity(path.len() * 2 + 2);
        for c in path.iter().chain(core::iter::once(&0)) {
            d.extend_from_slice(&c.to_le_bytes());
        }
        self.node(TYPE_MEDIA, MEDIA_FILEPATH, &d)
    }
}

/// The file the path names: its file-path nodes joined with `\` into one UCS-2 path. None when
/// a node of another kind comes among them, or there is none.
pub fn file_path(p: &[u8]) -> Option<Vec<u16>> {
    const SEP: u16 = b'\\' as u16;
    let mut out: Vec<u16> = Vec::new();
    let mut any = false;
    for n in valid_nodes(p) {
        if !n.is(TYPE_MEDIA, MEDIA_FILEPATH) {
            return None;
        }
        any = true;
        let mut part = file_path_chars(&n).peekable();
        if !out.is_empty() && out.last() != Some(&SEP) && part.peek() != Some(&SEP) {
            out.push(SEP);
        }
        out.extend(part);
    }
    any.then_some(out)
}

/// A path's file-path nodes as text, for diagnostics.
pub fn file_path_text(p: &[u8]) -> String {
    let chars = valid_nodes(p)
        .filter(|n| n.is(TYPE_MEDIA, MEDIA_FILEPATH))
        .flat_map(|n| file_path_chars(&n).collect::<Vec<_>>());
    char::decode_utf16(chars)
        .map(|c| c.unwrap_or('?'))
        .collect()
}
