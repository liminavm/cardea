// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Owned device paths, and what reading one produces.

use alloc::vec::Vec;

use cardea_fallible::{OutOfMemory, TryVec, try_to_vec};

use crate::{
    END, HW_VENDOR, HardDrive, MEDIA_FILEPATH, MEDIA_HARDDRIVE, TYPE_HARDWARE, TYPE_MEDIA,
    VIRTIO_MMIO_TRANSPORT, file_path_chars, valid_nodes,
};

/// An owned device path: well-formed nodes followed by one end node. Built only by appending
/// nodes, so it always walks to its end. Every way of building one can fail for memory.
#[derive(Debug, PartialEq, Eq)]
pub struct DevicePath(Vec<u8>);

impl DevicePath {
    /// The empty path: an end node alone.
    pub fn new() -> Result<Self, OutOfMemory> {
        Ok(Self(try_to_vec(&END)?))
    }

    pub fn try_clone(&self) -> Result<Self, OutOfMemory> {
        Ok(Self(try_to_vec(&self.0)?))
    }

    /// The path's bytes, end node included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Make room for `more` bytes of nodes, then put them where the end node is and the end
    /// node after them; nothing changes when there is no room.
    fn grow<'a>(
        mut self,
        more: usize,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, OutOfMemory> {
        self.0.try_reserve(more).map_err(|_| OutOfMemory)?;
        self.0.truncate(self.0.len() - END.len());
        for part in parts {
            self.0.try_extend_from_slice(part)?;
        }
        self.0.try_extend_from_slice(&END)?;
        Ok(self)
    }

    /// The path with a node added before its end node.
    ///
    /// # Panics
    /// If `data` cannot fit a node's 16-bit length: the firmware builds nodes of fixed shapes and
    /// short names, so that is a firmware bug.
    pub fn node(self, kind: u8, sub: u8, data: &[u8]) -> Result<Self, OutOfMemory> {
        let len = u16::try_from(data.len() + 4).expect("a device path node fits its length field");
        let len = len.to_le_bytes();
        self.grow(data.len() + 4, [&[kind, sub][..], &len[..], data])
    }

    /// The path with `other`'s well-formed nodes added before its end node. A node of `other`
    /// that cannot be right, and everything after it, is left out: the result is always a
    /// well-formed path.
    pub fn append(self, other: &[u8]) -> Result<Self, OutOfMemory> {
        let more = valid_nodes(other).map(|n| n.bytes().len()).sum();
        self.grow(more, valid_nodes(other).map(|n| n.bytes()))
    }

    /// `VenHw(VIRTIO_MMIO_TRANSPORT, base)`, the path of a virtio-mmio device.
    pub fn virtio_mmio(base: u64) -> Result<Self, OutOfMemory> {
        let mut d = [0u8; 24];
        d[..16].copy_from_slice(&VIRTIO_MMIO_TRANSPORT);
        d[16..].copy_from_slice(&base.to_le_bytes());
        Self::new()?.node(TYPE_HARDWARE, HW_VENDOR, &d)
    }

    /// `VenHw(guid)`, with `guid` in its byte form.
    pub fn vendor_hw(guid: &[u8; 16]) -> Result<Self, OutOfMemory> {
        Self::new()?.node(TYPE_HARDWARE, HW_VENDOR, guid)
    }

    /// The path with a hard-drive node for `hd` added.
    pub fn hard_drive(self, hd: &HardDrive) -> Result<Self, OutOfMemory> {
        self.node(TYPE_MEDIA, MEDIA_HARDDRIVE, &hd.data())
    }

    /// The path with a file-path node for `path` (UCS-2, without its NUL) added.
    pub fn file(self, path: &[u16]) -> Result<Self, OutOfMemory> {
        let mut d = Vec::new();
        d.try_reserve_exact(path.len() * 2 + 2)
            .map_err(|_| OutOfMemory)?;
        for c in path.iter().chain(core::iter::once(&0)) {
            d.try_extend_from_slice(&c.to_le_bytes())?;
        }
        self.node(TYPE_MEDIA, MEDIA_FILEPATH, &d)
    }
}

/// The file the path names: its file-path nodes joined with `\` into one UCS-2 path. None when
/// a node of another kind comes among them, or there is none.
pub fn file_path(p: &[u8]) -> Result<Option<Vec<u16>>, OutOfMemory> {
    const SEP: u16 = b'\\' as u16;
    let mut out: Vec<u16> = Vec::new();
    let mut any = false;
    for n in valid_nodes(p) {
        if !n.is(TYPE_MEDIA, MEDIA_FILEPATH) {
            return Ok(None);
        }
        any = true;
        let mut part = file_path_chars(&n).peekable();
        if !out.is_empty() && out.last() != Some(&SEP) && part.peek() != Some(&SEP) {
            out.try_push(SEP)?;
        }
        out.try_extend(part)?;
    }
    Ok(any.then_some(out))
}
