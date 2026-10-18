// SPDX-License-Identifier: MIT

//! A sequence of variable-service calls over a store of arbitrary size, with corruption and
//! reopens in between: no call panics, every walk stays inside the store, and what `get`
//! answers is what edk2's `FindVariableEx` rule finds in the bytes.

#![no_main]

use arbitrary::Arbitrary;
use cardea_varstore::{
    AUTHENTICATED_VARIABLE_STORE_SIGNATURE, HeaderFormat, Phase, Request, Status, VarStore,
    Volatility,
};
use libfuzzer_sys::fuzz_target;

const VENDOR: [u8; 16] = [2; 16];
const NAMES: [&str; 4] = ["A", "Bb", "Ccc", "Dddd"];

#[derive(Arbitrary, Debug)]
enum Op {
    Set {
        name: u8,
        attrs: u32,
        data: Vec<u8>,
        runtime: bool,
    },
    Get {
        name: u8,
        runtime: bool,
    },
    Walk {
        runtime: bool,
    },
    QueryInfo {
        attrs: u32,
        runtime: bool,
    },
    Reclaim,
    Reopen,
    Corrupt {
        at: u16,
        byte: u8,
    },
}

#[derive(Arbitrary, Debug)]
struct Run {
    size: u16,
    ops: Vec<Op>,
}

fn units(name: u8) -> Vec<u16> {
    NAMES[usize::from(name) % NAMES.len()].encode_utf16().collect()
}

fn phase(runtime: bool) -> Phase {
    if runtime {
        Phase::Runtime
    } else {
        Phase::BootServices
    }
}

/// edk2's walk and lookup (`FindVariableEx`), written against the bytes: the first VAR_ADDED
/// copy, else the last copy in deleted transition.
fn edk2_lookup(store: &[u8], name: &[u16], g: &[u8; 16]) -> Option<Vec<u8>> {
    let auth = store[..16] == AUTHENTICATED_VARIABLE_STORE_SIGNATURE;
    let (hdr, ns) = if auth { (60, 36) } else { (32, 8) };
    let size = u32::from_le_bytes(store[16..20].try_into().unwrap()) as usize;
    let mut want: Vec<u8> = name.iter().flat_map(|c| c.to_le_bytes()).collect();
    want.extend_from_slice(&[0, 0]);
    let mut off = 28;
    let mut in_transition = None;
    while off + hdr <= size && store[off..off + 2] == [0xaa, 0x55] {
        let state = store[off + 2];
        let rd = |o: usize| u32::from_le_bytes(store[o..o + 4].try_into().unwrap());
        let (attrs, mut nsz, mut dsz) = (
            rd(off + 4),
            rd(off + ns) as usize,
            rd(off + ns + 4) as usize,
        );
        if state == 0xff
            || attrs == u32::MAX
            || nsz == u32::MAX as usize
            || dsz == u32::MAX as usize
        {
            nsz = 0;
            dsz = 0;
        }
        let name_at = off + hdr;
        let Some(data_at) = name_at.checked_add(nsz) else {
            break;
        };
        let Some(end) = data_at.checked_add(dsz) else {
            break;
        };
        if end > size {
            break;
        }
        // Cardea additionally requires a decodable attribute word; edk2 trusts the bits.
        let representable = attrs & !0x27 == 0 && attrs & 0x2 != 0;
        if (state == 0x3f || state == 0x3e)
            && representable
            && store[off + ns + 8..off + ns + 24] == g[..]
            && store[name_at..data_at] == want[..]
        {
            let data = store[data_at..end].to_vec();
            if state == 0x3f {
                return Some(data);
            }
            in_transition = Some(data);
        }
        off = (end + 3) & !3;
    }
    in_transition
}

fuzz_target!(|run: Run| {
    let len = 28 + usize::from(run.size) % 2048;
    let mut buf = vec![0u8; len];
    let Ok(mut s) = VarStore::format(&mut buf, HeaderFormat::Authenticated, Volatility::NonVolatile)
    else {
        return;
    };
    let size = s.size();
    for op in run.ops {
        match op {
            Op::Set {
                name,
                attrs,
                data,
                runtime,
            } => {
                if let Ok(r) = Request::decode(attrs) {
                    let r = s.set(&units(name), &VENDOR, r, &data, phase(runtime));
                    if let Err(e) = r {
                        let _ = e.efi_status();
                    }
                }
            }
            Op::Get { name, runtime } => {
                let name = units(name);
                let got = s.get(&name, &VENDOR, phase(runtime)).map(|v| v.data.to_vec());
                if !runtime {
                    let want = edk2_lookup(s.as_bytes(), &name, &VENDOR);
                    assert_eq!(got.ok(), want, "get disagrees with edk2's lookup");
                }
                let mut out = [0u8; 8];
                match s.get_into(&name, &VENDOR, phase(runtime), &mut out) {
                    Ok((_, n)) => assert!(n <= out.len()),
                    Err(Status::BufferTooSmall(n)) => assert!(n > out.len()),
                    Err(_) => {}
                }
            }
            Op::Walk { runtime } => {
                let ph = phase(runtime);
                let mut count = 0;
                let mut name: Vec<u16> = Vec::new();
                let mut guid = [0u8; 16];
                while let Ok(v) = s.next_variable_name(&name, &guid, ph) {
                    count += 1;
                    assert!(count <= size / 4, "the walk does not end");
                    name = v.name.iter().collect();
                    guid = v.guid;
                }
                assert_eq!(count, s.variables(ph).count());
            }
            Op::QueryInfo { attrs, runtime } => {
                if let Ok(i) = s.query_info(attrs, phase(runtime)) {
                    assert!(i.remaining_variable_storage_size <= i.maximum_variable_storage_size);
                    assert!(i.maximum_variable_size <= i.maximum_variable_storage_size);
                }
            }
            Op::Reclaim => {
                let _ = s.reclaim();
            }
            Op::Reopen => {
                let n = s.variables(Phase::BootServices).count();
                let Ok(again) = VarStore::open(&mut buf) else {
                    // Only corruption of the header can do this; stop here.
                    return;
                };
                s = again;
                assert_eq!(s.variables(Phase::BootServices).count(), n);
            }
            Op::Corrupt { at, byte } => {
                // Never the header: that is `varstore_open`'s business.
                let at = 28 + usize::from(at) % (len - 28);
                buf[at] = byte;
                let Ok(again) = VarStore::open(&mut buf) else {
                    return;
                };
                s = again;
            }
        }
        assert!(s.used_end() <= size);
    }
});
