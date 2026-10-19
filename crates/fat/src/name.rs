// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! File names: UTF-16 long names, 8.3 short names and the conversion between them (FAT
//! specification §6–§7: valid characters, the basis-name algorithm with numeric tails, the
//! LFN checksum). Short-name bytes above 0x7F are read as code page 437, the OEM code page
//! of the PC; names are only ever created from ASCII, anything else becomes `_` plus a long
//! name.

use alloc::vec::Vec;
use core::ops::Deref;

use cardea_fallible::{OutOfMemory, TryVec};

/// Longest long name, in UTF-16 units.
pub(crate) const MAX_LONG: usize = 255;

/// NT reserved byte flags (offset 12) that Windows and Linux use for an all-lower-case base
/// or extension without a long name.
pub(crate) const NT_LOWER_BASE: u8 = 0x08;
pub(crate) const NT_LOWER_EXT: u8 = 0x10;

const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
                          └┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

fn cp437(b: u8) -> u16 {
    if b < 0x80 {
        return b as u16;
    }
    CP437_HIGH
        .chars()
        .nth((b - 0x80) as usize)
        .map_or(b'_' as u16, |c| c as u16)
}

/// Simple (one-to-one) Unicode upper-casing of one UTF-16 unit; units whose upper case is
/// not a single BMP character are left alone.
pub(crate) fn upcase(u: u16) -> u16 {
    if u < 0x80 {
        return (u as u8).to_ascii_uppercase() as u16;
    }
    let Some(c) = char::from_u32(u as u32) else {
        return u;
    };
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(x), None) if (x as u32) < 0x10000 => x as u16,
        _ => u,
    }
}

pub(crate) fn eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| upcase(x) == upcase(y))
}

/// Drop trailing spaces and dots, as Windows and edk2 do for every name they are given.
pub(crate) fn trim(name: &[u16]) -> &[u16] {
    let mut end = name.len();
    while end > 0 && (name[end - 1] == b' ' as u16 || name[end - 1] == b'.' as u16) {
        end -= 1;
    }
    &name[..end]
}

fn forbidden_in_long(u: u16) -> bool {
    u < 0x20 || u == 0x7F || b"\"*/:<>?\\|".iter().any(|&c| c as u16 == u)
}

/// Check a name given for a new entry; returns it trimmed.
pub(crate) fn validate(name: &[u16]) -> Option<&[u16]> {
    let t = trim(name);
    if t.is_empty() || t.len() > MAX_LONG || t.iter().any(|&u| forbidden_in_long(u)) {
        return None;
    }
    Some(t)
}

pub(crate) fn valid_short_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b"!#$%&'()-@^_`{}~".contains(&b)
}

/// The short entry for a name that is exactly an upper-case 8.3 name, which needs no long
/// name.
pub(crate) fn exact_short(name: &[u16]) -> Option<[u8; 11]> {
    let mut out = [b' '; 11];
    let dot = name.iter().position(|&u| u == b'.' as u16);
    let (base, ext) = match dot {
        Some(d) => (&name[..d], &name[d + 1..]),
        None => (name, &name[..0]),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 || (dot.is_some() && ext.is_empty()) {
        return None;
    }
    let (out_base, out_ext) = out.split_at_mut(8);
    for (slot, &u) in out_base
        .iter_mut()
        .zip(base)
        .chain(out_ext.iter_mut().zip(ext))
    {
        let b = u8::try_from(u).ok().filter(|&b| valid_short_char(b))?;
        *slot = b;
    }
    Some(out)
}

/// The basis short name for a long name (FAT specification §7.4), and whether it lost
/// information, in which case it needs a numeric tail.
pub(crate) fn basis(name: &[u16]) -> ([u8; 11], bool) {
    let is_dot = |u: u16| u == b'.' as u16;
    let mut lossy = name.contains(&(b' ' as u16));
    // The name without its spaces and leading dots.
    let chars = || name.iter().copied().filter(|&u| u != b' ' as u16);
    let lead = chars().take_while(|&u| is_dot(u)).count();
    if lead > 0 {
        lossy = true;
    }
    let body = || chars().skip(lead);
    let len = body().count();
    let (base_len, ext_start) = match body().enumerate().filter(|&(_, u)| is_dot(u)).last() {
        Some((d, _)) => (d, d + 1),
        None => (len, len),
    };
    let mut map = |u: u16| -> Option<u8> {
        if u == b'.' as u16 {
            lossy = true;
            return None;
        }
        let up = u8::try_from(upcase(u))
            .ok()
            .filter(|&b| valid_short_char(b));
        Some(up.unwrap_or_else(|| {
            lossy = true;
            b'_'
        }))
    };
    let mut out = [b' '; 11];
    let mut base = 0;
    for b in body().take(base_len).filter_map(&mut map) {
        if let Some(o) = out[..8].get_mut(base) {
            *o = b;
        }
        base += 1;
    }
    let mut ext = 0;
    for b in body().skip(ext_start).filter_map(&mut map) {
        if let Some(o) = out[8..].get_mut(ext) {
            *o = b;
        }
        ext += 1;
    }
    if base > 8 || ext > 3 || base == 0 {
        lossy = true;
    }
    if base == 0 {
        out[0] = b'_';
    }
    (out, lossy)
}

/// The basis with numeric tail `~n`.
pub(crate) fn with_tail(basis: &[u8; 11], n: u32) -> [u8; 11] {
    let mut digits = [0u8; 10];
    let mut len = 0;
    let mut v = n;
    loop {
        digits[len] = b'0' + (v % 10) as u8;
        len += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let tail_len = len + 1;
    let base_len = basis[..8].iter().position(|&b| b == b' ').unwrap_or(8);
    let keep = base_len.min(8 - tail_len);
    let mut out = *basis;
    out[keep] = b'~';
    for i in 0..len {
        out[keep + 1 + i] = digits[len - 1 - i];
    }
    for b in &mut out[keep + tail_len..8] {
        *b = b' ';
    }
    out
}

pub(crate) fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// A short name or volume label as UTF-16: at most twelve units, held without allocating.
pub(crate) struct Short {
    units: [u16; 12],
    len: usize,
}

impl Short {
    fn new() -> Self {
        Short {
            units: [0; 12],
            len: 0,
        }
    }

    fn push(&mut self, u: u16) {
        self.units[self.len] = u;
        self.len += 1;
    }
}

impl Deref for Short {
    type Target = [u16];
    fn deref(&self) -> &[u16] {
        &self.units[..self.len]
    }
}

/// The display form of a short name: `BASE.EXT`, with the NT lower-case flags applied.
pub(crate) fn short_display(raw: &[u8; 11], nt: u8) -> Short {
    let mut out = Short::new();
    let base_len = raw[..8]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |p| p + 1);
    let ext_len = raw[8..]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |p| p + 1);
    let conv = |i: usize, b: u8, lower: bool| -> u16 {
        // 0x05 in the first byte stands for 0xE5, which marks a free entry.
        let b = if i == 0 && b == 0x05 { 0xE5 } else { b };
        if lower {
            b.to_ascii_lowercase() as u16
        } else {
            cp437(b)
        }
    };
    for (i, &b) in raw[..base_len].iter().enumerate() {
        out.push(conv(i, b, nt & NT_LOWER_BASE != 0));
    }
    if ext_len > 0 {
        out.push(b'.' as u16);
        for &b in &raw[8..8 + ext_len] {
            out.push(conv(8, b, nt & NT_LOWER_EXT != 0));
        }
    }
    out
}

/// A volume label: eleven characters, not split into base and extension.
pub(crate) fn label_display(raw: &[u8; 11]) -> Short {
    let len = raw.iter().rposition(|&b| b != b' ').map_or(0, |p| p + 1);
    let mut out = Short::new();
    for &b in &raw[..len] {
        out.push(cp437(b));
    }
    out
}

/// The LFN directory entries for `name`, in on-disk order (highest ordinal first).
pub(crate) fn lfn_entries(name: &[u16], checksum: u8) -> Result<Vec<[u8; 32]>, OutOfMemory> {
    let n = name.len().div_ceil(13);
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| OutOfMemory)?;
    for ord in (1..=n).rev() {
        let mut e = [0u8; 32];
        e[0] = ord as u8 | if ord == n { 0x40 } else { 0 };
        e[11] = 0x0F;
        e[13] = checksum;
        let start = (ord - 1) * 13;
        const POS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (k, &p) in POS.iter().enumerate() {
            let i = start + k;
            let u = match i.cmp(&name.len()) {
                core::cmp::Ordering::Less => name[i],
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 0xFFFF,
            };
            e[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
        out.try_push(e)?;
    }
    Ok(out)
}

/// The 13 name units of one LFN entry.
pub(crate) fn lfn_units(e: &[u8; 32]) -> [u16; 13] {
    const POS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    core::array::from_fn(|k| u16::from_le_bytes([e[POS[k]], e[POS[k] + 1]]))
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;

    fn u(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn short(s: &[u8; 11]) -> &str {
        core::str::from_utf8(s).unwrap()
    }

    #[test]
    fn exact_short_names() {
        assert_eq!(
            exact_short(&u("BOOTAA64.EFI")).as_ref().map(short),
            Some("BOOTAA64EFI")
        );
        assert_eq!(
            exact_short(&u("EFI")).as_ref().map(short),
            Some("EFI        ")
        );
        assert_eq!(
            exact_short(&u("A.B")).as_ref().map(short),
            Some("A       B  ")
        );
        assert!(exact_short(&u("efi")).is_none());
        assert!(exact_short(&u("LONGNAME9.TXT")).is_none());
        assert!(exact_short(&u("A.B.C")).is_none());
        assert!(exact_short(&u("A B")).is_none());
        assert!(exact_short(&u("A+B")).is_none());
        assert!(exact_short(&u(".A")).is_none());
    }

    #[test]
    fn basis_names() {
        let b = |s: &str| {
            let (n, lossy) = basis(&u(s));
            (alloc::string::String::from(short(&n)), lossy)
        };
        assert_eq!(b("foo.txt"), ("FOO     TXT".into(), false));
        assert_eq!(b("grubaa64.efi"), ("GRUBAA64EFI".into(), false));
        assert_eq!(b("The quick fox.jpeg"), ("THEQUICKJPE".into(), true));
        assert_eq!(b(".bashrc"), ("BASHRC     ".into(), true));
        assert_eq!(b("a+b.c.d"), ("A_BC    D  ".into(), true));
        assert_eq!(b("café"), ("CAF_       ".into(), true));
    }

    #[test]
    fn numeric_tails() {
        let (b, _) = basis(&u("The quick fox.jpeg"));
        assert_eq!(short(&with_tail(&b, 1)), "THEQUI~1JPE");
        assert_eq!(short(&with_tail(&b, 12345)), "TH~12345JPE");
        let (b, _) = basis(&u("ab.c"));
        assert_eq!(short(&with_tail(&b, 3)), "AB~3    C  ");
    }

    #[test]
    fn checksum_matches_known_value() {
        // From the FAT specification's example short name.
        assert_eq!(lfn_checksum(b"THEQUI~1FOX"), 0x07);
    }

    #[test]
    fn display_and_case_flags() {
        assert_eq!(*short_display(b"README  TXT", 0), u("README.TXT"));
        assert_eq!(
            *short_display(b"README  TXT", NT_LOWER_BASE),
            u("readme.TXT")
        );
        assert_eq!(
            *short_display(b"README  TXT", NT_LOWER_BASE | NT_LOWER_EXT),
            u("readme.txt")
        );
        assert_eq!(*short_display(b"EFI        ", 0), u("EFI"));
        assert_eq!(*short_display(b"\x05BC        ", 0), [0x3C3, 0x42, 0x43]);
        assert_eq!(*short_display(b"\x80          ", 0), [0xC7]);
    }

    #[test]
    fn lfn_round_trip() {
        let name = u("A long file name.txt");
        let es = lfn_entries(&name, 0x42).unwrap();
        assert_eq!(es.len(), 2);
        assert_eq!(es[0][0], 0x42);
        assert_eq!(es[1][0], 0x01);
        let mut back: Vec<u16> = Vec::new();
        for e in es.iter().rev() {
            back.extend(lfn_units(e));
        }
        let end = back.iter().position(|&c| c == 0).unwrap();
        assert_eq!(&back[..end], &name[..]);
    }

    #[test]
    fn case_folding() {
        assert!(eq_ignore_case(&u("BootAA64.efi"), &u("BOOTAA64.EFI")));
        assert!(eq_ignore_case(&u("ÇA"), &u("ça")));
        assert!(!eq_ignore_case(&u("a"), &u("b")));
        assert_eq!(trim(&u("x. . ")), &u("x")[..]);
        assert!(validate(&u("a:b")).is_none());
        assert!(validate(&u(" . ")).is_none());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every basis and every tail up to the one `insert_entry` tries last: the tail
    /// stays inside the eight-character base, the extension is untouched, and the result is
    /// a short name of valid characters wherever the basis was.
    #[kani::proof]
    #[kani::unwind(12)]
    fn numeric_tails_stay_inside_the_base() {
        let basis: [u8; 11] = kani::any();
        let n: u32 = kani::any();
        kani::assume((1..=999_999).contains(&n));
        let out = with_tail(&basis, n);
        assert_eq!(out[8..], basis[8..]);
        // The tail's tilde is the last one in the base (the basis may hold its own).
        let tilde = out[..8].iter().rposition(|&b| b == b'~').unwrap();
        // Digits after the tilde, then spaces to the end of the base.
        let mut digits = 0;
        let mut after = false;
        for &b in &out[tilde + 1..8] {
            if after {
                assert_eq!(b, b' ');
            } else if b == b' ' {
                after = true;
            } else {
                assert!(b.is_ascii_digit());
                digits += 1;
            }
        }
        assert!((1..=6).contains(&digits));
    }
}
