// SPDX-License-Identifier: MIT

//! A variable store as the VMM's file hands it over: arbitrary bytes, opened and driven through
//! every service, must never panic, and every walk must stay inside the store.

#![no_main]

use cardea_varstore::{Phase, Request, VarStore};
use libfuzzer_sys::fuzz_target;

const VENDOR: [u8; 16] = [1; 16];

fuzz_target!(|data: &[u8]| {
    let mut buf = data.to_vec();
    let Ok(mut s) = VarStore::open(&mut buf) else {
        // A refused buffer must be left exactly as it was.
        assert_eq!(buf, data);
        return;
    };
    let size = s.size();
    assert!(s.used_end() <= size);
    let name: Vec<u16> = "A".encode_utf16().collect();
    for phase in [Phase::BootServices, Phase::Runtime] {
        for v in s.variables(phase) {
            let _ = (v.attributes.bits(), v.data.len(), v.name.len());
        }
        let _ = s.get(&name, &VENDOR, phase);
        let _ = s.next_variable_name(&[], &VENDOR, phase);
        let _ = s.next_variable_name(&name, &VENDOR, phase);
        let _ = s.query_info(0x7, phase);
    }
    let steps: [(u32, &[u8]); 4] = [(0x7, b"zz"), (0x47, &[1; 40]), (0x3, b""), (0, b"")];
    for (attrs, bytes) in steps {
        if let Ok(r) = Request::decode(attrs) {
            let _ = s.set(&name, &VENDOR, r, bytes, Phase::BootServices);
            assert!(s.used_end() <= size);
        }
    }
    let _ = s.reclaim();
    assert!(s.used_end() <= size);
    // Whatever was done to it, the store reopens.
    let n = s.variables(Phase::BootServices).count();
    let again = VarStore::open(&mut buf).expect("a store stays openable");
    assert_eq!(again.variables(Phase::BootServices).count(), n);
});
