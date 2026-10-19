// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "tests compare with the infallible forms"
)]

extern crate std;

use alloc::collections::VecDeque;
use alloc::vec;

use super::*;

#[test]
fn the_fallible_forms_do_what_the_infallible_ones_do() {
    let mut v = vec![1, 2, 3];
    v.try_push(4).unwrap();
    v.try_insert(0, 0).unwrap();
    v.try_extend_from_slice(&[5, 6]).unwrap();
    v.try_extend((7..10).filter(|x| x % 2 == 1)).unwrap();
    assert_eq!(v, [0, 1, 2, 3, 4, 5, 6, 7, 9]);
    v.try_resize(3, 0).unwrap();
    assert_eq!(v, [0, 1, 2]);
    v.try_resize(5, 8).unwrap();
    assert_eq!(v, [0, 1, 2, 8, 8]);
    assert_eq!(try_vec(7u8, 4).unwrap(), vec![7u8; 4]);
    assert_eq!(try_to_vec(&[1u16, 2]).unwrap(), [1u16, 2].to_vec());
    assert_eq!(try_collect("ab".encode_utf16()).unwrap(), [97u16, 98]);
    let mut q = VecDeque::new();
    try_push_back(&mut q, 1).unwrap();
    try_push_back(&mut q, 2).unwrap();
    assert_eq!(q, [1, 2]);
}

#[test]
fn a_reservation_that_cannot_be_met_is_an_error() {
    assert_eq!(try_vec(0u8, usize::MAX).err(), Some(OutOfMemory));
    assert_eq!(try_vec(0u64, usize::MAX / 4).err(), Some(OutOfMemory));
    let mut v = vec![0u8];
    assert_eq!(v.try_resize(usize::MAX, 0), Err(OutOfMemory));
    assert_eq!(v, [0]);
}

#[test]
fn a_format_lands_in_exactly_its_reservation() {
    let s = try_format!("\x1b[{};{}H", 12, 345).unwrap();
    assert_eq!(s, "\x1b[12;345H");
    assert_eq!(s.capacity(), s.len());
    assert_eq!(try_format!("").unwrap(), "");
}

#[test]
fn a_format_that_changes_between_passes_is_refused() {
    use core::cell::Cell;
    struct Growing(Cell<usize>);
    impl core::fmt::Display for Growing {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let n = self.0.get();
            self.0.set(n + 10);
            for _ in 0..n {
                f.write_str("x")?;
            }
            Ok(())
        }
    }
    assert_eq!(
        try_format!("{}", Growing(Cell::new(1))).err(),
        Some(OutOfMemory)
    );
}
