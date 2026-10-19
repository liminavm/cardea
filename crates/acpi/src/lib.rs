// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The ACPI tables a VMM leaves in a window of memory (ACPI 6.5 §5.2.5, §5.2.8): the RSDP at
//! the window's start, the XSDT it names, and the firmware's additions to them.
//!
//! The VMM is trusted in intent and its bytes are parsed like any other: the RSDP and the XSDT
//! are validated once, inside the window, and everything the firmware does afterwards works on
//! the offsets that validation produced, never on a pointer read back from the tables.

#![no_std]

pub const RSDP_SIZE: usize = 36;
/// The ACPI 1.0 part of the RSDP, which its first checksum covers.
const RSDP_V1_SIZE: usize = 20;
pub const HEADER_SIZE: usize = 36;
pub const BGRT_SIZE: usize = 56;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The window is shorter than an RSDP.
    TooShort,
    BadRsdpSignature,
    /// An ACPI 1.0 RSDP, without an XSDT.
    BadRsdpRevision,
    BadRsdpChecksum,
    /// The XSDT the RSDP names is not inside the window.
    XsdtOutsideWindow,
    BadXsdtSignature,
    /// The XSDT's length is shorter than a header, not whole entries, or runs past the window.
    BadXsdtLength,
    BadXsdtChecksum,
}

/// Where the validated tables lie, as byte offsets into the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tables {
    pub xsdt: usize,
    pub xsdt_len: usize,
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b))
}

/// Set byte `at` so the whole of `table` sums to zero.
fn fix_checksum(table: &mut [u8], at: usize) {
    table[at] = 0;
    table[at] = 0u8.wrapping_sub(checksum(table));
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Validate the RSDP at the start of `window` (whose first byte is at address `base`) and the
/// XSDT it points at, which must lie inside the window too.
pub fn parse(window: &[u8], base: u64) -> Result<Tables, Error> {
    let rsdp = window.get(..RSDP_SIZE).ok_or(Error::TooShort)?;
    if &rsdp[0..8] != b"RSD PTR " {
        return Err(Error::BadRsdpSignature);
    }
    if rsdp[15] < 2 {
        return Err(Error::BadRsdpRevision);
    }
    if checksum(&rsdp[..RSDP_V1_SIZE]) != 0 || checksum(rsdp) != 0 {
        return Err(Error::BadRsdpChecksum);
    }
    let xsdt_addr = le64(rsdp, 24).ok_or(Error::TooShort)?;
    let off = xsdt_addr
        .checked_sub(base)
        .and_then(|o| usize::try_from(o).ok())
        .ok_or(Error::XsdtOutsideWindow)?;
    let header = off
        .checked_add(HEADER_SIZE)
        .and_then(|end| window.get(off..end))
        .ok_or(Error::XsdtOutsideWindow)?;
    if &header[0..4] != b"XSDT" {
        return Err(Error::BadXsdtSignature);
    }
    let len = le32(header, 4).ok_or(Error::TooShort)? as usize;
    if len < HEADER_SIZE || !(len - HEADER_SIZE).is_multiple_of(8) {
        return Err(Error::BadXsdtLength);
    }
    let xsdt = off
        .checked_add(len)
        .and_then(|end| window.get(off..end))
        .ok_or(Error::BadXsdtLength)?;
    if checksum(xsdt) != 0 {
        return Err(Error::BadXsdtChecksum);
    }
    Ok(Tables {
        xsdt: off,
        xsdt_len: len,
    })
}

/// Write into `out` a copy of the validated `xsdt` with `table` appended, checksummed.
/// Returns the new length; `out` must hold `xsdt.len() + 8` bytes.
pub fn xsdt_with(xsdt: &[u8], table: u64, out: &mut [u8]) -> Option<usize> {
    let len = xsdt.len().checked_add(8)?;
    let out = out.get_mut(..len)?;
    out[..xsdt.len()].copy_from_slice(xsdt);
    out[4..8].copy_from_slice(&u32::try_from(len).ok()?.to_le_bytes());
    out[xsdt.len()..].copy_from_slice(&table.to_le_bytes());
    fix_checksum(out, 9);
    Some(len)
}

/// Point the RSDP at `rsdp` (36 bytes) at a new XSDT, keeping both checksums right.
pub fn point_rsdp_at(rsdp: &mut [u8], xsdt: u64) -> Option<()> {
    let rsdp = rsdp.get_mut(..RSDP_SIZE)?;
    rsdp[24..32].copy_from_slice(&xsdt.to_le_bytes());
    // The ACPI 1.0 checksum covers the first 20 bytes, the extended one all 36.
    rsdp[8] = 0;
    rsdp[8] = 0u8.wrapping_sub(checksum(&rsdp[..RSDP_V1_SIZE]));
    fix_checksum(rsdp, 32);
    Some(())
}

/// The Boot Graphics Resource Table (ACPI 6.5 §5.2.23) for a BMP at `image` already drawn at
/// (`x`, `y`): version 1, status displayed, no rotation.
pub fn bgrt(image: u64, x: u32, y: u32) -> [u8; BGRT_SIZE] {
    let mut t = [0u8; BGRT_SIZE];
    t[0..4].copy_from_slice(b"BGRT");
    t[4..8].copy_from_slice(&(BGRT_SIZE as u32).to_le_bytes());
    t[8] = 1;
    t[10..16].copy_from_slice(b"CARDEA");
    t[16..24].copy_from_slice(b"CARDEA  ");
    t[24..28].copy_from_slice(&1u32.to_le_bytes());
    t[28..32].copy_from_slice(b"CRDA");
    t[32..36].copy_from_slice(&1u32.to_le_bytes());
    t[36..38].copy_from_slice(&1u16.to_le_bytes());
    t[38] = 1;
    t[39] = 0;
    t[40..48].copy_from_slice(&image.to_le_bytes());
    t[48..52].copy_from_slice(&x.to_le_bytes());
    t[52..56].copy_from_slice(&y.to_le_bytes());
    fix_checksum(&mut t, 9);
    t
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const BASE: u64 = 0x4_0000_0000;

    /// A window: the RSDP, padding, and an XSDT with `entries` at `xsdt_off`.
    fn window(xsdt_off: usize, entries: &[u64]) -> Vec<u8> {
        let xsdt_len = HEADER_SIZE + 8 * entries.len();
        let mut w = vec![0u8; xsdt_off + xsdt_len];
        w[0..8].copy_from_slice(b"RSD PTR ");
        w[9..15].copy_from_slice(b"CARDEA");
        w[15] = 2;
        w[20..24].copy_from_slice(&(RSDP_SIZE as u32).to_le_bytes());
        w[24..32].copy_from_slice(&(BASE + xsdt_off as u64).to_le_bytes());
        w[8] = 0u8.wrapping_sub(checksum(&w[..20]));
        w[32] = 0u8.wrapping_sub(checksum(&w[..36]));
        let x = &mut w[xsdt_off..];
        x[0..4].copy_from_slice(b"XSDT");
        x[4..8].copy_from_slice(&(xsdt_len as u32).to_le_bytes());
        x[8] = 1;
        for (i, e) in entries.iter().enumerate() {
            x[HEADER_SIZE + 8 * i..HEADER_SIZE + 8 * i + 8].copy_from_slice(&e.to_le_bytes());
        }
        fix_checksum(x, 9);
        w
    }

    #[test]
    fn a_sound_window_parses() {
        let w = window(64, &[0x1000, 0x2000]);
        assert_eq!(
            parse(&w, BASE),
            Ok(Tables {
                xsdt: 64,
                xsdt_len: HEADER_SIZE + 16
            })
        );
        // An XSDT right after the RSDP, with no entries, is fine too.
        let w = window(RSDP_SIZE, &[]);
        assert_eq!(parse(&w, BASE).unwrap().xsdt_len, HEADER_SIZE);
    }

    #[test]
    fn a_broken_rsdp_is_refused() {
        assert_eq!(parse(&[0; 35], BASE), Err(Error::TooShort));
        let mut w = window(64, &[]);
        w[0] = b'X';
        assert_eq!(parse(&w, BASE), Err(Error::BadRsdpSignature));
        let mut w = window(64, &[]);
        w[15] = 0;
        assert_eq!(parse(&w, BASE), Err(Error::BadRsdpRevision));
        let mut w = window(64, &[]);
        w[9] ^= 1;
        assert_eq!(parse(&w, BASE), Err(Error::BadRsdpChecksum));
        let mut w = window(64, &[]);
        w[33] ^= 1;
        assert_eq!(parse(&w, BASE), Err(Error::BadRsdpChecksum));
    }

    #[test]
    fn an_xsdt_outside_the_window_is_refused() {
        for addr in [0u64, BASE - 1, BASE + 65, BASE + 4096, u64::MAX] {
            let mut w = window(64, &[]);
            w[24..32].copy_from_slice(&addr.to_le_bytes());
            w[32] = 0;
            w[32] = 0u8.wrapping_sub(checksum(&w[..36]));
            assert_eq!(parse(&w, BASE), Err(Error::XsdtOutsideWindow), "{addr:#x}");
        }
    }

    #[test]
    fn an_xsdt_offset_near_the_end_of_memory_does_not_wrap() {
        // Found by the fuzzer: `off + HEADER_SIZE` wrapped for an address far from the base.
        let mut w = window(64, &[]);
        w[24..32].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
        w[32] = 0;
        w[32] = 0u8.wrapping_sub(checksum(&w[..36]));
        assert_eq!(parse(&w, 0), Err(Error::XsdtOutsideWindow));
        assert_eq!(parse(&w, 1), Err(Error::XsdtOutsideWindow));
    }

    #[test]
    fn a_broken_xsdt_is_refused() {
        let mut w = window(64, &[0x1000]);
        w[64] = b'R';
        assert_eq!(parse(&w, BASE), Err(Error::BadXsdtSignature));
        for len in [0u32, 4, 8, 28, 35, 37, 44 + 8, u32::MAX] {
            let mut w = window(64, &[0x1000]);
            w[68..72].copy_from_slice(&len.to_le_bytes());
            assert_eq!(parse(&w, BASE), Err(Error::BadXsdtLength), "{len}");
        }
        let mut w = window(64, &[0x1000]);
        w[64 + HEADER_SIZE] ^= 1;
        assert_eq!(parse(&w, BASE), Err(Error::BadXsdtChecksum));
    }

    #[test]
    fn appending_a_table_keeps_the_checksums() {
        let w = window(64, &[0x1000]);
        let t = parse(&w, BASE).unwrap();
        let xsdt = &w[t.xsdt..t.xsdt + t.xsdt_len];
        let mut out = vec![0u8; t.xsdt_len + 8];
        assert_eq!(xsdt_with(xsdt, 0x3000, &mut out), Some(t.xsdt_len + 8));
        assert_eq!(checksum(&out), 0);
        assert_eq!(le32(&out, 4), Some((t.xsdt_len + 8) as u32));
        assert_eq!(le64(&out, t.xsdt_len), Some(0x3000));
        assert_eq!(&out[HEADER_SIZE..HEADER_SIZE + 8], &0x1000u64.to_le_bytes());
        // Too small an output, refused.
        assert_eq!(xsdt_with(xsdt, 0x3000, &mut out[..t.xsdt_len + 7]), None);
        // Pointing the RSDP at the copy keeps it valid, in a window of its own.
        let mut rsdp = w[..RSDP_SIZE].to_vec();
        point_rsdp_at(&mut rsdp, 0x9000).unwrap();
        assert_eq!(checksum(&rsdp[..20]), 0);
        assert_eq!(checksum(&rsdp), 0);
        assert_eq!(le64(&rsdp, 24), Some(0x9000));
        assert_eq!(point_rsdp_at(&mut rsdp[..35], 0), None);
    }

    #[test]
    fn the_bgrt_is_a_checksummed_table() {
        let t = bgrt(0x1234_5678, 10, 20);
        assert_eq!(&t[0..4], b"BGRT");
        assert_eq!(le32(&t, 4), Some(56));
        assert_eq!(checksum(&t), 0);
        assert_eq!(le64(&t, 40), Some(0x1234_5678));
        assert_eq!(le32(&t, 48), Some(10));
        assert_eq!(le32(&t, 52), Some(20));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every window of up to 96 bytes and every base: a parse that succeeds names an
    /// XSDT that lies inside the window, at least a header long, with whole entries.
    #[kani::proof]
    #[kani::unwind(97)]
    fn a_parsed_xsdt_lies_inside_the_window() {
        let bytes: [u8; 96] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 96);
        let base: u64 = kani::any();
        if let Ok(t) = parse(&bytes[..len], base) {
            assert!(t.xsdt_len >= HEADER_SIZE);
            assert!((t.xsdt_len - HEADER_SIZE) % 8 == 0);
            assert!(t.xsdt.checked_add(t.xsdt_len).is_some_and(|end| end <= len));
        }
    }
}
