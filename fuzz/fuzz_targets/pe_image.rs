// SPDX-License-Identifier: MIT

//! A PE image from a hostile disk: parsing, loading at two addresses, the Authenticode digest,
//! the certificate table and the memory protections must all return, never panic.

#![no_main]

use cardea_pe::PeImage;
use libfuzzer_sys::fuzz_target;
use sha2::Sha256;

const MAX_IMAGE: u32 = 16 << 20;

fuzz_target!(|data: &[u8]| {
    let Ok(image) = PeImage::parse(data) else {
        return;
    };
    let _ = image.authenticode_digest::<Sha256>();
    for _ in image.certificates() {}
    if image.size_of_image() > MAX_IMAGE {
        return;
    }
    let size = image.size_of_image() as usize;
    let mut a = vec![0u8; size];
    let mut b = vec![0u8; size];
    let at_a = 0x4000_0000u64;
    let at_b = at_a + 0x10_0000;
    let (Ok(_), Ok(_)) = (image.load(&mut a, at_a), image.load(&mut b, at_b)) else {
        return;
    };
    if let Some(protections) = image.memory_protections() {
        for p in protections {
            let _ = (p.read_only(), p.no_execute());
        }
    }
});
