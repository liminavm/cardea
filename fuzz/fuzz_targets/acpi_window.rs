// SPDX-License-Identifier: MIT

//! A VMM's ACPI window, hostile: parsing returns, and what it accepts is an XSDT inside the
//! window that a table can be appended to with its checksums kept.

#![no_main]

use cardea_acpi::{HEADER_SIZE, Tables, parse, point_rsdp_at, xsdt_with};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&b, window)) = data.split_first() else {
        return;
    };
    let base = (b as u64) << 32;
    let Ok(Tables { xsdt, xsdt_len }) = parse(window, base) else {
        return;
    };
    assert!(xsdt_len >= HEADER_SIZE && (xsdt_len - HEADER_SIZE) % 8 == 0);
    let table = &window[xsdt..xsdt + xsdt_len];
    let mut out = vec![0u8; xsdt_len + 8];
    assert_eq!(xsdt_with(table, 0xfeed, &mut out), Some(xsdt_len + 8));
    assert_eq!(out.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
    let mut rsdp = window[..36].to_vec();
    point_rsdp_at(&mut rsdp, 0x1_0000).unwrap();
    assert_eq!(rsdp[..20].iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
    assert_eq!(rsdp.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
});
