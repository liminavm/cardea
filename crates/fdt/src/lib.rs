// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The flattened device tree a VMM hands the firmware (Devicetree Specification v0.4 §5): the
//! header, the structure block and the strings block, and the nodes and properties in them.
//!
//! The VMM is trusted in intent and its bytes are parsed like any other. [`parse`] checks the
//! whole tree once (the header, both blocks, every token, the nesting and every name), so the
//! walks afterwards answer from a tree known to be well formed. It allocates nothing: the
//! firmware reads its machine from the tree before the heap exists.

#![no_std]

#[cfg(any(test, feature = "builder"))]
extern crate alloc;

#[cfg(any(test, feature = "builder"))]
mod builder;
#[cfg(any(test, feature = "builder"))]
pub use builder::Builder;

#[cfg(test)]
mod tests;

pub const MAGIC: u32 = 0xd00d_feed;
pub const HEADER_SIZE: usize = 40;
/// The deepest nesting accepted, the root at depth 1. QEMU's and libkrun's trees nest 3 deep.
pub const MAX_DEPTH: usize = 16;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// The version written since the structure block's size has a header field (§5.2).
const VERSION: u32 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than a header, or than the size the header gives.
    TooShort,
    BadMagic,
    /// Older than version 17, or not backwards compatible with it.
    BadVersion,
    /// The structure or strings block is not inside the tree, or the structure block is not in
    /// whole tokens.
    BadBlock,
    /// An unknown token, or one cut short by the end of the structure block.
    BadToken,
    /// A node or property name that is not NUL-terminated UTF-8 inside its block.
    BadName,
    /// Nodes that do not nest: an end with no node open, a property outside a node or after
    /// its first child, more than one root, or anything after the end token or none at all.
    BadNesting,
    /// Nodes nested deeper than [`MAX_DEPTH`].
    TooDeep,
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let bytes = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn align4(n: usize) -> Option<usize> {
    Some(n.checked_add(3)? & !3)
}

/// The bytes of the NUL-terminated string at `at` in `b`, and the offset just past its NUL.
fn cbytes(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let rest = b.get(at..)?;
    let len = rest.iter().position(|&c| c == 0)?;
    Some((rest.get(..len)?, at.checked_add(len)?.checked_add(1)?))
}

/// The NUL-terminated UTF-8 string at `at` in `b`.
fn cstr(b: &[u8], at: usize) -> Option<&str> {
    core::str::from_utf8(cbytes(b, at)?.0).ok()
}

#[derive(Clone, Copy)]
enum Token<'a> {
    /// A node, and its name's bytes, which [`check`] holds to UTF-8.
    Begin(&'a [u8]),
    End,
    Prop {
        name_off: usize,
        value: &'a [u8],
    },
    Nop,
    Finish,
}

/// The token at `off` in the structure block, and the offset of the next one.
fn token(structs: &[u8], off: usize) -> Result<(Token<'_>, usize), Error> {
    let tag = be32(structs, off).ok_or(Error::BadToken)?;
    let body = off.checked_add(4).ok_or(Error::BadToken)?;
    match tag {
        BEGIN_NODE => {
            let (name, end) = cbytes(structs, body).ok_or(Error::BadName)?;
            Ok((Token::Begin(name), align4(end).ok_or(Error::BadToken)?))
        }
        PROP => {
            let len = be32(structs, body).ok_or(Error::BadToken)? as usize;
            let name_off = be32(structs, body + 4).ok_or(Error::BadToken)? as usize;
            let start = body + 8;
            let end = start.checked_add(len).ok_or(Error::BadToken)?;
            let value = structs.get(start..end).ok_or(Error::BadToken)?;
            let next = align4(end).ok_or(Error::BadToken)?;
            Ok((Token::Prop { name_off, value }, next))
        }
        END_NODE => Ok((Token::End, body)),
        NOP => Ok((Token::Nop, body)),
        END => Ok((Token::Finish, body)),
        _ => Err(Error::BadToken),
    }
}

/// A device tree whose every token, name and nesting [`parse`] has checked.
#[derive(Clone, Copy, Debug)]
pub struct Fdt<'a> {
    structs: &'a [u8],
    strings: &'a [u8],
}

/// Check the device tree at the start of `bytes`, which may run past it: the tree is as long
/// as its header says.
pub fn parse(bytes: &[u8]) -> Result<Fdt<'_>, Error> {
    let field = |i: usize| be32(bytes, i * 4).ok_or(Error::TooShort);
    if field(0)? != MAGIC {
        return Err(Error::BadMagic);
    }
    let total = field(1)? as usize;
    if total < HEADER_SIZE {
        return Err(Error::TooShort);
    }
    let tree = bytes.get(..total).ok_or(Error::TooShort)?;
    let (version, last_compatible) = (field(5)?, field(6)?);
    if version < VERSION || last_compatible > VERSION {
        return Err(Error::BadVersion);
    }
    let block = |off: u32, size: u32| {
        let (off, size) = (off as usize, size as usize);
        off.checked_add(size)
            .and_then(|end| tree.get(off..end))
            .ok_or(Error::BadBlock)
    };
    let (struct_off, struct_size) = (field(2)?, field(9)?);
    if !struct_off.is_multiple_of(4) || !struct_size.is_multiple_of(4) {
        return Err(Error::BadBlock);
    }
    let structs = block(struct_off, struct_size)?;
    let strings = block(field(3)?, field(8)?)?;
    check(structs, strings)?;
    Ok(Fdt { structs, strings })
}

/// Walk the whole structure block once: every token whole, every name inside its block, one
/// root, properties before children, and the end token last.
fn check(structs: &[u8], strings: &[u8]) -> Result<(), Error> {
    let mut off = 0;
    let mut depth = 0;
    let mut roots = 0;
    // Whether the open node at each depth has had a child yet.
    let mut has_child = [false; MAX_DEPTH + 1];
    loop {
        let (t, next) = token(structs, off)?;
        match t {
            Token::Begin(name) => {
                core::str::from_utf8(name).map_err(|_| Error::BadName)?;
                if depth == 0 {
                    roots += 1;
                    if roots > 1 {
                        return Err(Error::BadNesting);
                    }
                } else {
                    has_child[depth] = true;
                }
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                has_child[depth] = false;
            }
            Token::End => {
                if depth == 0 {
                    return Err(Error::BadNesting);
                }
                depth -= 1;
            }
            Token::Prop { name_off, .. } => {
                if depth == 0 || has_child[depth] {
                    return Err(Error::BadNesting);
                }
                cstr(strings, name_off).ok_or(Error::BadName)?;
            }
            Token::Nop => {}
            Token::Finish => {
                if depth != 0 || roots != 1 || next != structs.len() {
                    return Err(Error::BadNesting);
                }
                return Ok(());
            }
        }
        off = next;
    }
}

impl<'a> Fdt<'a> {
    /// Every node, the root first, in the order of the tree.
    pub fn nodes(&self) -> Nodes<'a> {
        Nodes {
            fdt: *self,
            off: 0,
            depth: 0,
            cells: [Cells::DEFAULT; MAX_DEPTH + 1],
        }
    }

    /// The node at `path`: absolute (`/chosen`, `/soc/uart@1000`), or an alias from `/aliases`
    /// (§3.3). A component without a unit address matches a node whose name has one.
    pub fn find_node(&self, path: &str) -> Option<Node<'a>> {
        if path.starts_with('/') {
            return self.find_absolute(path);
        }
        let target = self.find_absolute("/aliases")?.str_property(path)?;
        target
            .starts_with('/')
            .then(|| self.find_absolute(target))?
    }

    fn find_absolute(&self, path: &str) -> Option<Node<'a>> {
        let components = || path.split('/').filter(|c| !c.is_empty());
        let want = components().count();
        // How many components the nodes on the current path have matched.
        let mut matched = 0;
        for node in self.nodes() {
            if node.depth == 0 {
                if want == 0 {
                    return Some(node);
                }
                continue;
            }
            // Back up out of a branch the walk has left.
            matched = matched.min(node.depth - 1);
            if node.depth == matched + 1
                && components()
                    .nth(matched)
                    .is_some_and(|c| name_matches(node.name, c))
            {
                matched += 1;
                if matched == want {
                    return Some(node);
                }
            }
        }
        None
    }
}

fn name_matches(name: &str, component: &str) -> bool {
    name == component || (!component.contains('@') && name.split('@').next() == Some(component))
}

/// `#address-cells` and `#size-cells`: how a node's children write their `reg` (§2.3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cells {
    address: u32,
    size: u32,
}

impl Cells {
    /// What a node that does not say has (§2.3.5).
    const DEFAULT: Cells = Cells {
        address: 2,
        size: 1,
    };
}

/// A walk over every node of a tree.
pub struct Nodes<'a> {
    fdt: Fdt<'a>,
    off: usize,
    /// How many nodes are open.
    depth: usize,
    /// The cells each open node declares for its children, by depth.
    cells: [Cells; MAX_DEPTH + 1],
}

impl<'a> Iterator for Nodes<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        loop {
            let (t, next) = token(self.fdt.structs, self.off).ok()?;
            self.off = next;
            match t {
                Token::Begin(name) => {
                    let parent = self.cells.get(self.depth).copied()?;
                    self.depth += 1;
                    *self.cells.get_mut(self.depth)? = Cells::DEFAULT;
                    return Some(Node {
                        fdt: self.fdt,
                        name: core::str::from_utf8(name).unwrap_or(""),
                        props: next,
                        depth: self.depth - 1,
                        cells: parent,
                    });
                }
                Token::Prop { name_off, value } => {
                    let Some(name) = cstr(self.fdt.strings, name_off) else {
                        continue;
                    };
                    let v = be32(value, 0).filter(|_| value.len() == 4);
                    let own = self.cells.get_mut(self.depth)?;
                    match (name, v) {
                        ("#address-cells", Some(v)) => own.address = v,
                        ("#size-cells", Some(v)) => own.size = v,
                        _ => {}
                    }
                }
                Token::End => self.depth = self.depth.saturating_sub(1),
                Token::Nop => {}
                Token::Finish => return None,
            }
        }
    }
}

/// One node of a checked tree.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    fdt: Fdt<'a>,
    name: &'a str,
    /// The offset of the first token after the node's name: its properties, if any.
    props: usize,
    depth: usize,
    /// The cells the parent declares, which this node's `reg` is written in.
    cells: Cells,
}

/// One property of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Property<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

/// One `(address, size)` entry of a `reg` property.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    pub address: u64,
    pub size: u64,
}

impl<'a> Node<'a> {
    /// The node's name, with its unit address (`memory@40000000`); the root's is empty.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// How deep the node is: 0 for the root.
    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn properties(&self) -> Properties<'a> {
        Properties {
            fdt: self.fdt,
            off: self.props,
        }
    }

    pub fn property(&self, name: &str) -> Option<&'a [u8]> {
        self.properties().find(|p| p.name == name).map(|p| p.value)
    }

    /// A property holding one string: NUL-terminated, with no NUL inside.
    pub fn str_property(&self, name: &str) -> Option<&'a str> {
        let value = self.property(name)?.strip_suffix(&[0])?;
        if value.contains(&0) {
            return None;
        }
        core::str::from_utf8(value).ok()
    }

    /// The strings of `compatible`, most specific first. A value that is not NUL-terminated has
    /// none, and an entry that is not UTF-8 is skipped.
    pub fn compatible(&self) -> impl Iterator<Item = &'a str> {
        let value = self
            .property("compatible")
            .and_then(|v| v.strip_suffix(&[0]))
            .unwrap_or(&[]);
        value
            .split(|&b| b == 0)
            .filter(move |_| !value.is_empty())
            .filter_map(|s| core::str::from_utf8(s).ok())
    }

    /// The entries of `reg`, in the parent's cells. None when the parent's cells do not fit a
    /// `u64` (more than 2), name no address, or the value is not whole entries.
    pub fn reg(&self) -> impl Iterator<Item = Reg> + use<'a> {
        let Cells { address, size } = self.cells;
        let fits = (1..=2).contains(&address) && size <= 2;
        let entry = (address as usize + size as usize) * 4;
        let value = self
            .property("reg")
            .filter(|v| fits && v.len().is_multiple_of(entry))
            .unwrap_or(&[]);
        value.chunks_exact(entry.max(4)).map(move |e| {
            let (a, s) = e.split_at(address as usize * 4);
            Reg {
                address: cells(a),
                size: cells(s),
            }
        })
    }
}

/// A big-endian number of 0, 1 or 2 cells.
fn cells(b: &[u8]) -> u64 {
    let (words, _) = b.as_chunks::<4>();
    words
        .iter()
        .fold(0, |n, w| (n << 32) | u64::from(u32::from_be_bytes(*w)))
}

/// A walk over one node's properties.
pub struct Properties<'a> {
    fdt: Fdt<'a>,
    off: usize,
}

impl<'a> Iterator for Properties<'a> {
    type Item = Property<'a>;

    fn next(&mut self) -> Option<Property<'a>> {
        loop {
            let Ok((t, next)) = token(self.fdt.structs, self.off) else {
                return None;
            };
            match t {
                Token::Prop { name_off, value } => {
                    self.off = next;
                    let name = cstr(self.fdt.strings, name_off).unwrap_or("");
                    return Some(Property { name, value });
                }
                Token::Nop => self.off = next,
                _ => {
                    self.off = self.fdt.structs.len();
                    return None;
                }
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every structure block of up to 24 bytes and every offset: a token that reads moves
    /// the walk forward, and its value lies inside the block. Every walk of a tree is a run of
    /// these steps, so this is what makes each one end.
    #[kani::proof]
    #[kani::unwind(26)]
    fn a_token_moves_forward_inside_the_block() {
        let bytes: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 24);
        let off: usize = kani::any();
        let structs = &bytes[..len];
        if let Ok((t, next)) = token(structs, off) {
            assert!(next > off);
            // Only the padding after a name or a value may reach past the block.
            assert!(next <= len + 3);
            if let Token::Prop { value, .. } = t {
                assert!(value.len() <= len);
            }
        }
    }
}
