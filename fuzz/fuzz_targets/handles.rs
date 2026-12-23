// SPDX-License-Identifier: MIT

//! Installs, uninstalls, opens and arbitrary handle values against a list model: the database
//! reports exactly the model's live handles in creation order, a handle once gone never names
//! anything again, and no value an image could pass panics it.

#![no_main]

use std::ffi::c_void;

use arbitrary::Arbitrary;
use cardea_handles::{Database, Handle, Key, OpenAttributes};
use libfuzzer_sys::fuzz_target;
use r_efi::efi::Guid;

#[derive(Arbitrary, Debug)]
enum Op {
    InstallNew {
        guid: u8,
    },
    InstallOn {
        handle: u8,
        guid: u8,
    },
    Uninstall {
        handle: u8,
        guid: u8,
    },
    InstallMany {
        handle: Option<u8>,
        guids: [u8; 3],
    },
    UninstallMany {
        handle: u8,
        guids: [u8; 3],
    },
    Open {
        handle: u8,
        guid: u8,
        agent: u8,
        exclusive: bool,
    },
    CloseOpensBy {
        agent: u8,
    },
    Probe {
        raw: usize,
    },
}

fn guid(n: u8) -> Guid {
    Guid::from_bytes(&[n % 4; 16])
}

fn iface(n: u8) -> *mut c_void {
    std::ptr::without_provenance_mut(usize::from(n % 4 + 1) * 16)
}

fuzz_target!(|ops: Vec<Op>| {
    let mut db = Database::new();
    // Live handles, oldest first, with their protocols; and every handle that is gone.
    let mut live: Vec<(Handle, Vec<u8>)> = Vec::new();
    let mut gone: Vec<Handle> = Vec::new();
    let pick = |live: &Vec<(Handle, Vec<u8>)>, i: u8| -> Option<Handle> {
        (!live.is_empty()).then(|| live[usize::from(i) % live.len()].0)
    };
    for op in ops {
        match op {
            Op::InstallNew { guid: g } => {
                let (h, _) = db.install(None, guid(g), iface(g)).unwrap();
                assert!(!gone.contains(&h) && live.iter().all(|l| l.0 != h));
                live.push((h, vec![g % 4]));
            }
            Op::InstallOn { handle, guid: g } => {
                let Some(h) = pick(&live, handle) else {
                    continue;
                };
                let entry = live.iter_mut().find(|l| l.0 == h).unwrap();
                let r = db.install(Some(h), guid(g), iface(g));
                assert_eq!(r.is_ok(), !entry.1.contains(&(g % 4)));
                if r.is_ok() {
                    entry.1.push(g % 4);
                }
            }
            Op::Uninstall { handle, guid: g } => {
                let Some(h) = pick(&live, handle) else {
                    continue;
                };
                if db.uninstall(h, &guid(g), iface(g)).is_ok() {
                    let at = live.iter().position(|l| l.0 == h).unwrap();
                    live[at].1.retain(|x| *x != g % 4);
                    if live[at].1.is_empty() {
                        live.remove(at);
                        gone.push(h);
                    }
                }
            }
            Op::InstallMany { handle, guids } => {
                let h = handle.and_then(|i| pick(&live, i));
                let pairs = guids.map(|g| (guid(g), iface(g)));
                let had = h.map_or(vec![], |h| {
                    live.iter().find(|l| l.0 == h).unwrap().1.clone()
                });
                let mut want = had.clone();
                want.extend(guids.map(|g| g % 4));
                let distinct = (1..want.len()).all(|n| !want[..n].contains(&want[n]));
                match db.install_many(h, &pairs) {
                    Ok((got, _)) => {
                        assert!(distinct);
                        let got = got.unwrap();
                        match live.iter_mut().find(|l| l.0 == got) {
                            Some(l) => l.1 = want,
                            None => live.push((got, want)),
                        }
                    }
                    Err(_) => assert!(!distinct),
                }
            }
            Op::UninstallMany { handle, guids } => {
                let Some(h) = pick(&live, handle) else {
                    continue;
                };
                let pairs = guids.map(|g| (guid(g), iface(g)));
                if db.uninstall_many(h, &pairs).is_ok() {
                    let at = live.iter().position(|l| l.0 == h).unwrap();
                    for g in guids {
                        assert!(live[at].1.contains(&(g % 4)));
                    }
                    live[at].1.retain(|x| guids.iter().all(|g| g % 4 != *x));
                    if live[at].1.is_empty() {
                        live.remove(at);
                        gone.push(h);
                    }
                }
            }
            Op::Open {
                handle,
                guid: g,
                agent,
                exclusive,
            } => {
                let Some(h) = pick(&live, handle) else {
                    continue;
                };
                let agent = pick(&live, agent).map_or(0, |a| a.raw());
                let how = if exclusive {
                    OpenAttributes::ByDriver
                } else {
                    OpenAttributes::GetProtocol
                };
                let _ = db.open(h, &guid(g), agent, h.raw(), how);
            }
            Op::CloseOpensBy { agent } => {
                if let Some(a) = pick(&live, agent) {
                    db.close_opens_by(a.raw());
                }
            }
            Op::Probe { raw } => {
                if let Some(h) = db.handle(raw) {
                    assert!(live.iter().any(|l| l.0 == h));
                }
                let _ = Handle::from_raw(raw).map(|h| db.protocols(h));
            }
        }
        let want: Vec<Handle> = live.iter().map(|l| l.0).collect();
        assert_eq!(db.handles().unwrap(), want);
        for (h, guids) in &live {
            let want: Vec<Guid> = guids.iter().map(|g| guid(*g)).collect();
            assert_eq!(db.protocols(*h).unwrap(), want);
        }
        for h in &gone {
            assert!(!db.is_handle(h.raw()));
        }
    }
});
