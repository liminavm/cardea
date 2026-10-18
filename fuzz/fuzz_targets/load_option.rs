// SPDX-License-Identifier: MIT

//! An `EFI_LOAD_OPTION` as a `Boot####` variable holds it: parsing and walking its device path
//! never panic, and what parses re-encodes to the same bytes.

#![no_main]

use cardea_varstore::load_option::{self, LoadOption};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(lo) = LoadOption::parse(data) else {
        return;
    };
    let _ = (lo.is_active(), lo.is_hidden(), lo.category());
    for node in lo.device_path() {
        if let Ok(n) = node {
            let _ = (n.node_type, n.sub_type, n.data.len());
        }
    }
    let description: Vec<u16> = lo.description.iter().collect();
    let mut out = vec![0u8; data.len()];
    let n = load_option::encode(
        lo.attributes,
        &description,
        lo.file_path_list,
        lo.optional_data,
        &mut out,
    )
    .expect("what parsed encodes into the same room");
    assert_eq!(&out[..n], data);
});
