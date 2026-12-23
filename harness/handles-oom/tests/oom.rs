// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle database with allocation refused: an operation answers success or
//! `OutOfResources` and never aborts this binary, and one that was refused has changed nothing.

#[path = "../../refusing.rs"]
mod refusing;

use std::ffi::c_void;

use cardea_handles::{Database, Event, Events, Key};
use r_efi::efi::{self, Guid};
use refusing::refusing;

fn guid(n: u8) -> Guid {
    Guid::from_bytes(&[n; 16])
}

fn ptr(n: usize) -> *mut c_void {
    std::ptr::without_provenance_mut(n * 16)
}

fn event() -> Event {
    let mut events: Events<u8> = Events::new();
    events
        .create(efi::EVT_TIMER, efi::TPL_APPLICATION, None, ptr(0), None)
        .unwrap()
}

/// CloseEvent drops the event's registrations: it frees, so it needs no memory.
#[test]
fn an_event_with_registrations_closes_without_memory() {
    let e = event();
    let mut db = Database::new();
    let r = db.register_notify(guid(1), e).unwrap();
    db.register_notify(guid(2), e).unwrap();
    let ((), refused) = refusing(0, || db.forget_event(e));
    assert!(!refused, "closing an event asked for memory");
    db.install(None, guid(1), ptr(1)).unwrap();
    assert_eq!(db.next_notified(r.raw()), None);
}
