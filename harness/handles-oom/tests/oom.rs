// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle database with allocation refused: an operation answers success or
//! `OutOfResources` and never aborts this binary, and one that was refused has changed nothing.

#[path = "../../refusing.rs"]
mod refusing;

use std::cell::Cell;
use std::ffi::c_void;

use cardea_handles::db::{Error, MAX_PAIRS, Pairs};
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

/// Run `op` on a database `setup` makes, with allocation k and every later one refused, for
/// each k until none is: a refused operation answers `OutOfResources` and leaves the database as
/// `unchanged` wants it, and one that succeeds satisfies `done`.
fn all_or_nothing<T: std::fmt::Debug>(
    setup: impl Fn() -> Database,
    op: impl Fn(&mut Database) -> Result<T, Error>,
    unchanged: impl Fn(&mut Database),
    done: impl Fn(&mut Database, T),
) {
    for k in 0.. {
        let mut db = setup();
        let (r, refused) = refusing(k, || op(&mut db));
        match r {
            Ok(v) => done(&mut db, v),
            Err(e) => {
                assert_eq!(e, Error::OutOfResources, "allocation {k}");
                unchanged(&mut db);
            }
        }
        if !refused {
            return;
        }
    }
}

#[test]
fn several_protocols_install_together_or_not_at_all_without_memory() {
    let e = event();
    let pairs = [(guid(1), ptr(1)), (guid(2), ptr(2)), (guid(3), ptr(3))];
    let mut db = Database::new();
    let registrations = Cell::new([db.register_notify(guid(1), e).unwrap(); 2]);
    // On a new handle, with registrations for two of the three.
    all_or_nothing(
        || {
            let mut db = Database::new();
            registrations.set([1, 3].map(|g| db.register_notify(guid(g), e).unwrap()));
            db
        },
        |db| db.install_many(None, &pairs),
        |db| assert_eq!(db.handles().unwrap(), []),
        |db, (h, events)| {
            assert_eq!(
                db.protocols(h.unwrap()).unwrap(),
                [guid(1), guid(2), guid(3)]
            );
            assert_eq!(events, [e, e]);
            for r in registrations.get() {
                assert_eq!(
                    db.next_notified(r.raw()),
                    h,
                    "a registration missed the install"
                );
            }
        },
    );
    // On a handle that is there already.
    all_or_nothing(
        || {
            let mut db = Database::new();
            db.install(None, guid(9), ptr(9)).unwrap();
            db
        },
        |db| {
            let h = db.with_protocol(&guid(9)).next().map(|(h, _)| h);
            db.install_many(h, &pairs)
        },
        |db| {
            let (h, _) = db.with_protocol(&guid(9)).next().unwrap();
            assert_eq!(db.protocols(h).unwrap(), [guid(9)]);
        },
        |db, (h, _)| assert_eq!(db.protocols(h.unwrap()).unwrap().len(), 4),
    );
}

#[test]
fn several_protocols_uninstall_without_memory() {
    let mut db = Database::new();
    let pairs = [(guid(1), ptr(1)), (guid(2), ptr(2))];
    let (h, _) = db.install_many(None, &pairs).unwrap();
    let h = h.unwrap();
    let (r, refused) = refusing(0, || db.uninstall_many(h, &pairs));
    assert_eq!(r, Ok(()));
    assert!(!refused, "uninstalling asked for memory");
    assert!(!db.is_handle(h.raw()));
}

#[test]
fn a_pair_list_is_read_whole_without_memory() {
    let mut args = [ptr(0); 2 * MAX_PAIRS + 1];
    args[..4].copy_from_slice(&[ptr(1), ptr(1), ptr(2), ptr(2)]);
    let read = |p: *mut c_void| (!p.is_null()).then(|| guid((p.addr() / 16) as u8));
    let (r, _) = refusing(0, || Pairs::read(&args, read).map(|p| p.as_slice().len()));
    assert_eq!(r, Ok(2));
}
