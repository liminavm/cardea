// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Writing a device tree, for the tests and the fuzz targets: a tree the firmware reads is
//! always the VMM's.

#![allow(
    clippy::disallowed_methods,
    reason = "test and fuzz helper, never in the firmware: allocation failure is not its concern"
)]

use alloc::vec::Vec;

use super::{BEGIN_NODE, END, END_NODE, HEADER_SIZE, MAGIC, NOP, PROP, VERSION};

/// A device tree written token by token.
#[derive(Default)]
pub struct Builder {
    structs: Vec<u8>,
    strings: Vec<u8>,
}

impl Builder {
    pub fn new() -> Builder {
        Builder::default()
    }

    fn word(&mut self, w: u32) {
        self.structs.extend_from_slice(&w.to_be_bytes());
    }

    fn pad(&mut self) {
        while !self.structs.len().is_multiple_of(4) {
            self.structs.push(0);
        }
    }

    pub fn begin_node(&mut self, name: &str) -> &mut Builder {
        self.word(BEGIN_NODE);
        self.structs.extend_from_slice(name.as_bytes());
        self.structs.push(0);
        self.pad();
        self
    }

    pub fn end_node(&mut self) -> &mut Builder {
        self.word(END_NODE);
        self
    }

    pub fn nop(&mut self) -> &mut Builder {
        self.word(NOP);
        self
    }

    pub fn property(&mut self, name: &str, value: &[u8]) -> &mut Builder {
        let name_off = self.strings.len() as u32;
        self.strings.extend_from_slice(name.as_bytes());
        self.strings.push(0);
        self.word(PROP);
        self.word(value.len() as u32);
        self.word(name_off);
        self.structs.extend_from_slice(value);
        self.pad();
        self
    }

    pub fn u32_property(&mut self, name: &str, value: u32) -> &mut Builder {
        self.property(name, &value.to_be_bytes())
    }

    /// A property of NUL-terminated strings, one after the other.
    pub fn str_property(&mut self, name: &str, values: &[&str]) -> &mut Builder {
        let mut v = Vec::new();
        for s in values {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        self.property(name, &v)
    }

    /// A property of big-endian cells.
    pub fn cells_property(&mut self, name: &str, cells: &[u32]) -> &mut Builder {
        let v: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.property(name, &v)
    }

    /// The tree: the header, an empty memory reservation block, the structure block with its
    /// end token, and the strings.
    pub fn finish(&self) -> Vec<u8> {
        let mut structs = self.structs.clone();
        structs.extend_from_slice(&END.to_be_bytes());
        let rsvmap = HEADER_SIZE;
        let struct_off = rsvmap + 16;
        let strings_off = struct_off + structs.len();
        let total = strings_off + self.strings.len();
        let header = [
            MAGIC,
            total as u32,
            struct_off as u32,
            strings_off as u32,
            rsvmap as u32,
            VERSION,
            16,
            0,
            self.strings.len() as u32,
            structs.len() as u32,
        ];
        let mut out: Vec<u8> = header.iter().flat_map(|w| w.to_be_bytes()).collect();
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&structs);
        out.extend_from_slice(&self.strings);
        out
    }
}
