// SPDX-License-Identifier: MIT

//! A variable store as the VMM's file hands it over: arbitrary bytes, opened and driven through
//! every service, must never panic, and every walk must stay inside the store. As a window too:
//! the store found in half of it keeps the variables the whole held.

#![no_main]

use cardea_varstore::{Opened, Phase, Request, VarStore};
use libfuzzer_sys::fuzz_target;

const VENDOR: [u8; 16] = [1; 16];

/// Every variable of a store: name, attributes and data.
fn contents(s: &VarStore) -> Vec<(Vec<u16>, u32, Vec<u8>)> {
    s.variables(Phase::BootServices)
        .map(|v| (v.name.iter().collect(), v.attributes.bits(), v.data.to_vec()))
        .collect()
}

/// The same bytes as the window the firmware opens.
fn window(data: &[u8]) {
    let mut whole = data.to_vec();
    let before = VarStore::open(&mut whole).map(|s| contents(&s));
    let mut buf = data.to_vec();
    let Ok((mut s, opened)) = VarStore::open_or_format(&mut buf) else {
        assert_eq!(buf, data);
        return;
    };
    assert!(s.used_end() <= s.size());
    let after = contents(&s);
    if matches!(opened, Opened::Store | Opened::Unsplit) {
        assert_eq!(before.as_ref(), Ok(&after));
    }
    let name: Vec<u16> = "A".encode_utf16().collect();
    let write = Request::decode(0x7).unwrap();
    for n in [1usize, 40, 200] {
        let had = contents(&s);
        if s.set(&name, &VENDOR, write, &vec![n as u8; n], Phase::Runtime).is_err() {
            assert_eq!(contents(&s), had, "a refused write changes nothing");
        }
    }
    let _ = s.reclaim();
    let had = contents(&s);
    let (s, opened) = VarStore::open_or_format(&mut buf).expect("a store stays openable");
    assert!(matches!(opened, Opened::Store | Opened::Unsplit | Opened::Halved));
    assert_eq!(contents(&s), had);
}

fuzz_target!(|data: &[u8]| {
    window(data);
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
