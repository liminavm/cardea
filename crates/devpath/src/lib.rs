// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Device paths (UEFI 2.10 §10): walking, matching and building them.
//!
//! A device path is a chain of nodes, each a 4-byte header (type, subtype, little-endian length
//! including the header) and its data, ended by an end node. The bytes come from callers, from
//! the variable store the OS writes and from the firmware's own devices; everything here works
//! on a slice and never reads past it. A walk stops at the first end node, which ends the path's
//! first instance, and reports a node whose length cannot be right.

#![no_std]

#[cfg(any(test, feature = "alloc"))]
extern crate alloc;

#[cfg(any(test, feature = "alloc"))]
mod owned;
#[cfg(any(test, feature = "alloc"))]
pub use owned::{DevicePath, file_path};

#[cfg(test)]
mod tests;

pub const TYPE_HARDWARE: u8 = 1;
pub const TYPE_ACPI: u8 = 2;
pub const TYPE_MESSAGING: u8 = 3;
pub const TYPE_MEDIA: u8 = 4;
pub const TYPE_END: u8 = 0x7f;

pub const HW_MEMMAP: u8 = 3;
pub const HW_VENDOR: u8 = 4;
pub const MEDIA_HARDDRIVE: u8 = 1;
pub const MEDIA_CDROM: u8 = 2;
pub const MEDIA_VENDOR: u8 = 3;
pub const MEDIA_FILEPATH: u8 = 4;
pub const MEDIA_PIWG_FV_FILE: u8 = 6;
pub const MEDIA_RELATIVE_OFFSET: u8 = 8;
pub const END_ENTIRE: u8 = 0xff;
pub const END_INSTANCE: u8 = 0x01;

/// The end node that closes a whole path.
pub const END: [u8; 4] = [TYPE_END, END_ENTIRE, 4, 0];

/// edk2's `gVirtioMmioTransportGuid`, in its byte form: a virtio-mmio device is VenHw(this,
/// base address), the path edk2's VirtioFdtDxe gives it, so boot entries an edk2 firmware wrote
/// still match.
pub const VIRTIO_MMIO_TRANSPORT: [u8; 16] = [
    0x9e, 0xca, 0x7d, 0x83, 0x74, 0xe8, 0x82, 0x4d, 0xb2, 0x9a, 0x23, 0xfe, 0x0e, 0x23, 0xd1, 0xe2,
];

/// One node: its header fields and its whole bytes, header included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node<'a> {
    pub kind: u8,
    pub sub: u8,
    bytes: &'a [u8],
}

impl<'a> Node<'a> {
    /// The node's bytes, header included.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The node's bytes after its header.
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[4..]
    }

    pub fn is(&self, kind: u8, sub: u8) -> bool {
        self.kind == kind && self.sub == sub
    }
}

/// Why a walk stopped before an end node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Fewer than a node header's four bytes remain.
    Truncated,
    /// A node's length is below its header or runs past the bytes.
    BadNodeLength,
}

/// The nodes of a path's first instance, in order. Yields an error once, and stops, at a node
/// that cannot be right; stops at the first end node.
#[derive(Debug, Clone)]
pub struct Nodes<'a> {
    rest: &'a [u8],
}

/// Walk the nodes of `p`.
pub fn nodes(p: &[u8]) -> Nodes<'_> {
    Nodes { rest: p }
}

impl<'a> Iterator for Nodes<'a> {
    type Item = Result<Node<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some(header) = self.rest.first_chunk::<4>() else {
            self.rest = &[];
            return Some(Err(Error::Truncated));
        };
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < 4 || len > self.rest.len() {
            self.rest = &[];
            return Some(Err(Error::BadNodeLength));
        }
        if header[0] == TYPE_END {
            self.rest = &[];
            return None;
        }
        let (bytes, rest) = self.rest.split_at(len);
        self.rest = rest;
        Some(Ok(Node {
            kind: header[0],
            sub: header[1],
            bytes,
        }))
    }
}

/// The well-formed nodes of `p`'s first instance: the walk up to its end node or to the first
/// node that cannot be right, whichever comes first.
pub fn valid_nodes(p: &[u8]) -> impl Iterator<Item = Node<'_>> {
    nodes(p).map_while(Result::ok)
}

/// If `prefix`'s nodes begin `path`'s, the byte offset in `path` just past them.
pub fn prefix_len(prefix: &[u8], path: &[u8]) -> Option<usize> {
    let mut theirs = valid_nodes(path);
    let mut off = 0usize;
    for mine in valid_nodes(prefix) {
        let other = theirs.next()?;
        if mine.bytes != other.bytes {
            return None;
        }
        off += other.bytes.len();
    }
    Some(off)
}

/// Whether any node of the path names a file.
pub fn names_a_file(p: &[u8]) -> bool {
    valid_nodes(p).any(|n| n.is(TYPE_MEDIA, MEDIA_FILEPATH))
}

/// A hard-drive media node (UEFI 2.10 §10.3.5.1): one partition of a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardDrive {
    pub number: u32,
    pub start: u64,
    pub size: u64,
    pub signature: [u8; 16],
    pub mbr_type: u8,
    pub signature_type: u8,
}

impl HardDrive {
    /// The node's length: a header and 38 bytes of data.
    pub const LEN: usize = 42;

    /// The partition `n` describes, if it is a hard-drive node of the right length.
    pub fn parse(n: &Node) -> Option<HardDrive> {
        if !n.is(TYPE_MEDIA, MEDIA_HARDDRIVE) || n.bytes.len() != Self::LEN {
            return None;
        }
        let d: &[u8; 38] = n.data().try_into().ok()?;
        Some(HardDrive {
            number: u32::from_le_bytes([d[0], d[1], d[2], d[3]]),
            start: u64::from_le_bytes(d[4..12].try_into().ok()?),
            size: u64::from_le_bytes(d[12..20].try_into().ok()?),
            signature: d[20..36].try_into().ok()?,
            mbr_type: d[36],
            signature_type: d[37],
        })
    }

    /// What names the same partition across boots, as edk2's BmMatchPartitionDevicePathNode
    /// compares: the number, the MBR type, the signature type and the signature. The start and
    /// size are left out: a resized partition is still the one the option meant.
    pub fn identity(&self) -> (u32, u8, u8, [u8; 16]) {
        (
            self.number,
            self.mbr_type,
            self.signature_type,
            self.signature,
        )
    }

    /// The node's 38 data bytes.
    pub fn data(&self) -> [u8; 38] {
        let mut d = [0u8; 38];
        d[0..4].copy_from_slice(&self.number.to_le_bytes());
        d[4..12].copy_from_slice(&self.start.to_le_bytes());
        d[12..20].copy_from_slice(&self.size.to_le_bytes());
        d[20..36].copy_from_slice(&self.signature);
        d[36] = self.mbr_type;
        d[37] = self.signature_type;
        d
    }
}

/// The UCS-2 characters of a file-path node, up to its NUL or its end.
pub fn file_path_chars<'a>(n: &Node<'a>) -> impl Iterator<Item = u16> + use<'a> {
    n.data()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
}

/// A path's file-path nodes as text, for diagnostics; it formats without allocating, so an
/// exception report can name an image when memory is gone.
pub fn file_path_text(p: &[u8]) -> FilePathText<'_> {
    FilePathText(p)
}

pub struct FilePathText<'a>(&'a [u8]);

impl core::fmt::Display for FilePathText<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        let chars = valid_nodes(self.0)
            .filter(|n| n.is(TYPE_MEDIA, MEDIA_FILEPATH))
            .flat_map(|n| file_path_chars(&n));
        for c in char::decode_utf16(chars) {
            f.write_char(c.unwrap_or('?'))?;
        }
        Ok(())
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A walk over any short path never panics, yields nodes inside the bytes in order, and
    /// ends.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_walk_stays_inside_the_bytes() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let p = &bytes[..len];
        let mut total = 0usize;
        for n in nodes(p).flatten() {
            assert!(n.bytes.len() >= 4);
            total += n.bytes.len();
            assert!(total <= p.len());
        }
    }

    /// A prefix that matches is never longer than the path it matches.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_prefix_is_inside_the_path() {
        let a: [u8; 8] = kani::any();
        let b: [u8; 8] = kani::any();
        if let Some(n) = prefix_len(&a, &b) {
            assert!(n <= b.len());
        }
    }
}
