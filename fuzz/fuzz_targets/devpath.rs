// SPDX-License-Identifier: MIT

//! Device path bytes as a caller or the variable store hands them over: walking never reads past
//! them or panics, a path matches itself as a prefix, and appending always yields a well-formed
//! path that walks to the same nodes.

#![no_main]

use cardea_devpath::{
    DevicePath, END, HardDrive, file_path, file_path_text, nodes, prefix_len, valid_nodes,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut total = 0usize;
    for n in valid_nodes(data) {
        assert!(n.bytes().len() >= 4);
        total += n.bytes().len();
        let _ = HardDrive::parse(&n);
    }
    assert!(total <= data.len());
    assert!(nodes(data).filter(Result::is_err).count() <= 1);
    assert_eq!(prefix_len(data, data), Some(total));
    let _ = (file_path(data), file_path_text(data).to_string());

    let p = DevicePath::new().and_then(|p| p.append(data)).unwrap();
    let bytes = p.as_bytes();
    assert!(bytes.ends_with(&END));
    assert!(nodes(bytes).all(|n| n.is_ok()));
    assert!(valid_nodes(bytes).eq(valid_nodes(data)));
    assert_eq!(DevicePath::new().and_then(|p| p.append(bytes)).unwrap(), p);
});
