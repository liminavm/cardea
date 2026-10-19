// SPDX-License-Identifier: MIT

//! A `Boot####` option and the device paths the firmware has, all arbitrary: parsing an option
//! and working out the paths to try never panics, and every path it would launch is a
//! well-formed, ended device path.

#![no_main]

use arbitrary::Arbitrary;
use cardea_bootmgr::{BootOption, boot_next, boot_order, candidates};
use cardea_devpath::{END, nodes};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    option: Vec<u8>,
    block_devices: Vec<Vec<u8>>,
    file_systems: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    let _ = (boot_order(&input.option), boot_next(&input.option));
    let Ok(option) = BootOption::parse(1, &input.option) else {
        return;
    };
    for path in candidates(&option, &input.block_devices, &input.file_systems) {
        let bytes = path.as_bytes();
        assert!(bytes.ends_with(&END));
        assert!(nodes(bytes).all(|n| n.is_ok()));
    }
});
