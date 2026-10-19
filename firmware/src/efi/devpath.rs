// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Device paths (UEFI 2.10 §10): building them for the firmware's devices, walking and comparing
//! them for LocateDevicePath and the boot manager.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use alloc::vec::Vec;

use r_efi::efi::Guid;
use r_efi::protocols::device_path as dp;

pub const TYPE_HARDWARE: u8 = 1;
pub const TYPE_ACPI: u8 = 2;
pub const TYPE_MESSAGING: u8 = 3;
pub const TYPE_MEDIA: u8 = 4;
pub const TYPE_END: u8 = 0x7f;

pub const HW_MEMMAP: u8 = 3;
pub const HW_VENDOR: u8 = 4;
pub const MEDIA_HARDDRIVE: u8 = 1;
pub const MEDIA_VENDOR: u8 = 3;
pub const MEDIA_FILEPATH: u8 = 4;
pub const MEDIA_PIWG_FV_FILE: u8 = 6;
pub const MEDIA_RELATIVE_OFFSET: u8 = 8;
pub const END_ENTIRE: u8 = 0xff;
pub const END_INSTANCE: u8 = 0x01;

/// edk2's `gVirtioMmioTransportGuid`: a virtio-mmio device is VenHw(this, base address), the
/// same path edk2's VirtioFdtDxe gives it, so boot entries an edk2 firmware wrote still match.
pub const VIRTIO_MMIO_TRANSPORT: Guid = Guid::from_fields(
    0x837dca9e,
    0xe874,
    0x4d82,
    0xb2,
    0x9a,
    &[0x23, 0xfe, 0x0e, 0x23, 0xd1, 0xe2],
);

/// An owned device path: nodes followed by an end node.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DevicePath(pub Vec<u8>);

impl DevicePath {
    pub fn new() -> Self {
        let mut p = Self(Vec::new());
        p.push_end();
        p
    }

    fn push_end(&mut self) {
        self.0.extend_from_slice(&[TYPE_END, END_ENTIRE, 4, 0]);
    }

    /// Append a node before the end node.
    pub fn node(mut self, ty: u8, sub: u8, data: &[u8]) -> Self {
        let end = self.0.len() - 4;
        self.0.truncate(end);
        let len = (data.len() + 4) as u16;
        self.0.extend_from_slice(&[ty, sub]);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(data);
        self.push_end();
        self
    }

    pub fn append(mut self, other: &[u8]) -> Self {
        let end = self.0.len() - 4;
        self.0.truncate(end);
        for n in nodes(other) {
            self.0.extend_from_slice(n.bytes);
        }
        self.push_end();
        self
    }

    pub fn virtio_mmio(base: u64) -> Self {
        let mut d = Vec::with_capacity(24);
        d.extend_from_slice(VIRTIO_MMIO_TRANSPORT.as_bytes());
        d.extend_from_slice(&base.to_le_bytes());
        Self::new().node(TYPE_HARDWARE, HW_VENDOR, &d)
    }

    pub fn vendor_hw(guid: &Guid) -> Self {
        Self::new().node(TYPE_HARDWARE, HW_VENDOR, guid.as_bytes())
    }

    /// HD(number, MBR|GPT, signature, start, size).
    pub fn hard_drive(
        self,
        number: u32,
        start: u64,
        size: u64,
        signature: &[u8; 16],
        mbr_type: u8,
        signature_type: u8,
    ) -> Self {
        let mut d = Vec::with_capacity(38);
        d.extend_from_slice(&number.to_le_bytes());
        d.extend_from_slice(&start.to_le_bytes());
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(signature);
        d.push(mbr_type);
        d.push(signature_type);
        self.node(TYPE_MEDIA, MEDIA_HARDDRIVE, &d)
    }

    pub fn file(self, path: &[u16]) -> Self {
        let mut d = Vec::with_capacity(path.len() * 2 + 2);
        for c in path {
            d.extend_from_slice(&c.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0]);
        self.node(TYPE_MEDIA, MEDIA_FILEPATH, &d)
    }

    pub fn as_ptr(&self) -> *mut dp::Protocol {
        self.0.as_ptr() as *mut dp::Protocol
    }

    /// Leak the bytes so a protocol interface can point at them for the handle's lifetime.
    pub fn leak(self) -> *mut dp::Protocol {
        self.0.leak().as_mut_ptr() as *mut dp::Protocol
    }
}

#[derive(Clone, Copy)]
pub struct Node<'a> {
    pub ty: u8,
    pub sub: u8,
    pub bytes: &'a [u8],
}

impl<'a> Node<'a> {
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[4..]
    }

    pub fn is_end(&self) -> bool {
        self.ty == TYPE_END
    }
}

/// The nodes of a path up to (not including) its first end node. Malformed lengths end the walk.
pub fn nodes(p: &[u8]) -> impl Iterator<Item = Node<'_>> {
    let mut off = 0usize;
    core::iter::from_fn(move || {
        if off + 4 > p.len() {
            return None;
        }
        let ty = p[off];
        let sub = p[off + 1];
        let len = u16::from_le_bytes([p[off + 2], p[off + 3]]) as usize;
        if ty == TYPE_END || len < 4 || off + len > p.len() {
            return None;
        }
        let n = Node {
            ty,
            sub,
            bytes: &p[off..off + len],
        };
        off += len;
        Some(n)
    })
}

/// The byte length of a device path in memory, including its end node, bounded by `max`.
///
/// # Safety
/// `p` must point to a device path (or be null).
pub unsafe fn raw_len(p: *const dp::Protocol, max: usize) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut off = 0usize;
    unsafe {
        loop {
            let b = (p as *const u8).add(off);
            let ty = *b;
            let sub = *b.add(1);
            let len = u16::from_le_bytes([*b.add(2), *b.add(3)]) as usize;
            if len < 4 || off + len > max {
                return off;
            }
            off += len;
            if ty == TYPE_END && sub == END_ENTIRE {
                return off;
            }
        }
    }
}

/// Borrow a device path from an image as a byte slice (64 KiB bound).
///
/// # Safety
/// `p` must point to a device path or be null.
pub unsafe fn raw<'a>(p: *const dp::Protocol) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    unsafe {
        let len = raw_len(p, 0x10000);
        core::slice::from_raw_parts(p as *const u8, len)
    }
}

/// If `prefix`'s nodes are a prefix of `path`'s, the byte offset in `path` just past them.
pub fn prefix_len(prefix: &[u8], path: &[u8]) -> Option<usize> {
    let mut a = nodes(prefix);
    let mut off = 0usize;
    let mut b = nodes(path);
    loop {
        match a.next() {
            None => return Some(off),
            Some(na) => {
                let nb = b.next()?;
                if na.bytes != nb.bytes {
                    return None;
                }
                off += nb.bytes.len();
            }
        }
    }
}

/// The file-path nodes of a path, joined with `\` into one UTF-16 path.
pub fn file_path(p: &[u8]) -> Option<Vec<u16>> {
    let mut out: Vec<u16> = Vec::new();
    let mut any = false;
    for n in nodes(p) {
        if n.ty != TYPE_MEDIA || n.sub != MEDIA_FILEPATH {
            return None;
        }
        any = true;
        let d = n.data();
        let mut part: Vec<u16> = d
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&c| c != 0)
            .collect();
        if !out.is_empty()
            && out.last() != Some(&(b'\\' as u16))
            && part.first() != Some(&(b'\\' as u16))
        {
            out.push(b'\\' as u16);
        }
        out.append(&mut part);
    }
    any.then_some(out)
}

pub fn hard_drive_signature(n: &Node) -> Option<(u32, [u8; 16], u8)> {
    if n.ty != TYPE_MEDIA || n.sub != MEDIA_HARDDRIVE || n.bytes.len() != 42 {
        return None;
    }
    let d = n.data();
    let number = u32::from_le_bytes(d[0..4].try_into().ok()?);
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&d[20..36]);
    Some((number, sig, d[37]))
}

/// A path's file-path nodes as text, for diagnostics.
pub fn file_path_text(p: &[u8]) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    for c in char::decode_utf16(file_path_tail(p)) {
        s.push(c.unwrap_or('?'));
    }
    s
}

fn file_path_tail(p: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for n in nodes(p).filter(|n| n.ty == TYPE_MEDIA && n.sub == MEDIA_FILEPATH) {
        out.extend(
            n.data()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&c| c != 0),
        );
    }
    out
}
