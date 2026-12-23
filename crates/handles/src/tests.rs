// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Guid};

use super::db::Error as DbError;
use super::events::Error as EvError;
use super::*;

fn guid(n: u8) -> Guid {
    Guid::from_bytes(&[n; 16])
}

fn ptr(n: usize) -> *mut c_void {
    core::ptr::without_provenance_mut(n * 16)
}

/// Install `guid(g)` with interface `ptr(g)` on a new handle.
fn new_handle(db: &mut Database, g: u8) -> Handle {
    db.install(None, guid(g), ptr(g as usize)).unwrap().0
}

mod keys {
    use super::*;

    #[test]
    fn handles_are_reported_in_creation_order_even_when_slots_are_reused() {
        let mut db = Database::new();
        let a = new_handle(&mut db, 1);
        let b = new_handle(&mut db, 1);
        let c = new_handle(&mut db, 1);
        db.uninstall(a, &guid(1), ptr(1)).unwrap();
        // The new handle takes the freed first slot; it is still the newest.
        let d = new_handle(&mut db, 1);
        assert_eq!(db.handles().unwrap(), [b, c, d]);
        assert_eq!(db.handles_with(&guid(1)).unwrap(), [b, c, d]);
        db.install(Some(d), guid(2), ptr(9)).unwrap();
        db.install(Some(b), guid(2), ptr(8)).unwrap();
        assert_eq!(db.handles_with(&guid(2)).unwrap(), [b, d]);
        assert_eq!(db.first_interface(&guid(2)), Some(ptr(8)));
    }

    #[test]
    fn a_stale_handle_never_names_its_slots_next_value() {
        let mut db = Database::new();
        let a = new_handle(&mut db, 1);
        db.uninstall(a, &guid(1), ptr(1)).unwrap();
        let b = new_handle(&mut db, 1);
        assert_ne!(a, b);
        assert!(!db.is_handle(a.raw()));
        assert_eq!(db.interface(a, &guid(1)), None);
        assert_eq!(
            db.install(Some(a), guid(2), ptr(2)),
            Err(DbError::NoSuchHandle)
        );
        assert_eq!(
            db.uninstall(a, &guid(1), ptr(1)),
            Err(DbError::NoSuchHandle)
        );
    }

    #[test]
    fn a_slot_whose_generations_run_out_is_retired() {
        let mut s: Slots<Handle, u8> = Slots::new();
        let a = s.insert(1).unwrap();
        s.exhaust_generation(a);
        // The key a was given out under no longer matches; one made at the last generation...
        let last = Handle::from_raw(
            encode(
                Handle::TAG,
                Id {
                    slot: 0,
                    generation: MAX_GENERATION,
                },
            )
            .get(),
        )
        .unwrap();
        assert!(!s.contains(a));
        s.slots[0].value = Some(1);
        s.order = vec![last];
        assert_eq!(s.remove(last), Some(1));
        // ...is the slot's last: it is not reused.
        let b = s.insert(2).unwrap();
        assert_ne!(id(b).slot, 0);
        assert_eq!(s.get(last), None);
    }

    #[test]
    fn a_key_is_a_non_null_aligned_pointer_of_its_own_kind() {
        let mut db = Database::new();
        let mut ev: Events<u8> = Events::new();
        let h = new_handle(&mut db, 1);
        let e = ev
            .create(efi::EVT_TIMER, efi::TPL_APPLICATION, None, ptr(0), None)
            .unwrap();
        let r = db.register_notify(guid(1), e).unwrap();
        for raw in [h.raw(), e.raw(), r.raw()] {
            assert_ne!(raw, 0);
            assert_eq!(raw % 8, 0);
        }
        // Slot 0 of every table, yet none is another's key.
        assert_eq!(Event::from_raw(h.raw()), None);
        assert_eq!(Handle::from_raw(e.raw()), None);
        assert_eq!(Handle::from_raw(r.raw()), None);
        assert!(!db.is_handle(e.raw()));
        assert_eq!(ev.event(h.raw()), None);
        assert_eq!(db.next_notified(h.raw()), None);
        // Values no key is: null, misaligned, slot zero.
        for raw in [0, h.raw() + 1, h.raw() + 4, 1 << 3] {
            assert_eq!(Handle::from_raw(raw), None);
        }
    }
}

mod database {
    use super::*;

    #[test]
    fn install_refuses_a_duplicate_and_an_unknown_handle() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        assert_eq!(
            db.install(Some(h), guid(1), ptr(5)),
            Err(DbError::Duplicate)
        );
        assert_eq!(db.interface(h, &guid(1)), Some(ptr(1)));
        assert_eq!(db.protocols(h).unwrap(), [guid(1)]);
    }

    #[test]
    fn uninstalling_the_last_protocol_removes_the_handle() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        db.install(Some(h), guid(2), ptr(2)).unwrap();
        // Only with the interface it was installed with.
        assert_eq!(
            db.uninstall(h, &guid(1), ptr(7)),
            Err(DbError::NotInstalled)
        );
        db.uninstall(h, &guid(1), ptr(1)).unwrap();
        assert!(db.is_handle(h.raw()));
        db.uninstall(h, &guid(2), ptr(2)).unwrap();
        assert!(!db.is_handle(h.raw()));
        assert_eq!(db.handles().unwrap(), []);
    }

    #[test]
    fn several_protocols_install_together_or_not_at_all() {
        let mut db = Database::new();
        let pairs = [(guid(1), ptr(1)), (guid(2), ptr(2))];
        let (h, _) = db.install_many(None, &pairs).unwrap();
        let h = h.unwrap();
        assert_eq!(db.protocols(h).unwrap(), [guid(1), guid(2)]);
        // The last pair is a duplicate, of the handle's or of the list's own.
        for bad in [guid(1), guid(3)] {
            assert_eq!(
                db.install_many(Some(h), &[(guid(3), ptr(3)), (bad, ptr(4))]),
                Err(DbError::Duplicate)
            );
            assert_eq!(db.protocols(h).unwrap(), [guid(1), guid(2)]);
        }
        assert_eq!(
            db.install_many(None, &[(guid(5), ptr(5)), (guid(5), ptr(5))]),
            Err(DbError::Duplicate)
        );
        assert_eq!(db.handles().unwrap(), [h], "no handle was left behind");
        // An empty list installs nothing and names no new handle.
        assert_eq!(db.install_many(None, &[]), Ok((None, vec![])));
        assert_eq!(db.install_many(Some(h), &[]), Ok((Some(h), vec![])));
    }

    #[test]
    fn a_refused_uninstall_of_several_protocols_keeps_the_handle() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        assert_eq!(
            db.uninstall_many(h, &[(guid(1), ptr(1)), (guid(2), ptr(2))]),
            Err(DbError::NotInstalled)
        );
        assert_eq!(db.interface(h, &guid(1)), Some(ptr(1)));
        // One protocol named twice is not there the second time.
        assert_eq!(
            db.uninstall_many(h, &[(guid(1), ptr(1)), (guid(1), ptr(1))]),
            Err(DbError::NotInstalled)
        );
        assert_eq!(db.interface(h, &guid(1)), Some(ptr(1)));
        db.install(Some(h), guid(2), ptr(2)).unwrap();
        db.open(h, &guid(2), h.raw(), h.raw(), OpenAttributes::ByDriver)
            .unwrap();
        assert_eq!(
            db.uninstall_many(h, &[(guid(1), ptr(1)), (guid(2), ptr(2))]),
            Err(DbError::InUse)
        );
        assert_eq!(db.protocols(h).unwrap(), [guid(1), guid(2)]);
        assert_eq!(db.opens(h, &guid(2)).unwrap().len(), 1);
        db.close_opens_by(h.raw());
        db.uninstall_many(h, &[(guid(2), ptr(2)), (guid(1), ptr(1))])
            .unwrap();
        assert!(!db.is_handle(h.raw()));
        assert_eq!(db.uninstall_many(h, &[]), Ok(()));
    }

    #[test]
    fn a_pair_list_without_room_for_its_terminator_is_refused() {
        // A "GUID pointer" here is the GUID's number times 16; null ends the list.
        let read = |n: usize| {
            let mut args = [ptr(0); 2 * db::MAX_PAIRS + 1];
            for (i, a) in args.iter_mut().enumerate().take(2 * n) {
                *a = ptr(i / 2 + 1);
            }
            db::Pairs::read(&args, |p| {
                (!p.is_null()).then(|| guid((p.addr() / 16) as u8))
            })
            .map(|p| p.as_slice().to_vec())
        };
        assert_eq!(read(0), Ok(vec![]));
        assert_eq!(read(2), Ok(vec![(guid(1), ptr(1)), (guid(2), ptr(2))]));
        assert_eq!(read(db::MAX_PAIRS).unwrap().len(), db::MAX_PAIRS);
        assert_eq!(read(db::MAX_PAIRS + 1), Err(DbError::OutOfResources));
    }

    #[test]
    fn a_protocol_held_by_driver_is_not_removed_until_its_agent_is_gone() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        let agent = new_handle(&mut db, 9).raw();
        let how = OpenAttributes::ByDriver;
        assert_eq!(db.open(h, &guid(1), agent, h.raw(), how), Ok(ptr(1)));
        assert_eq!(db.uninstall(h, &guid(1), ptr(1)), Err(DbError::InUse));
        assert_eq!(
            db.reinstall(h, &guid(1), ptr(1), ptr(3)),
            Err(DbError::InUse)
        );
        db.close_opens_by(agent);
        db.uninstall(h, &guid(1), ptr(1)).unwrap();
    }

    #[test]
    fn exclusive_opens_keep_other_agents_out() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        let a = new_handle(&mut db, 9).raw();
        let b = new_handle(&mut db, 9).raw();
        db.open(h, &guid(1), a, h.raw(), OpenAttributes::ByDriver)
            .unwrap();
        assert_eq!(
            db.open(h, &guid(1), a, h.raw(), OpenAttributes::ByDriver),
            Err(DbError::AlreadyStarted)
        );
        assert_eq!(
            db.open(h, &guid(1), b, 0, OpenAttributes::Exclusive),
            Err(DbError::InUse)
        );
        // A non-exclusive open is still served.
        assert_eq!(
            db.open(h, &guid(1), b, 0, OpenAttributes::GetProtocol),
            Ok(ptr(1))
        );
    }

    #[test]
    fn an_open_names_handles_where_the_specification_requires_them() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        let a = new_handle(&mut db, 9).raw();
        let bogus = 0x1234_5678;
        assert_eq!(
            db.open(h, &guid(1), bogus, h.raw(), OpenAttributes::ByDriver),
            Err(DbError::BadAgent)
        );
        assert_eq!(
            db.open(h, &guid(1), a, bogus, OpenAttributes::ByChildController),
            Err(DbError::BadAgent)
        );
        assert_eq!(
            db.open(h, &guid(1), a, h.raw(), OpenAttributes::ByChildController),
            Err(DbError::BadAgent),
            "a child is not its own parent"
        );
        // GET_PROTOCOL records whatever agent it was given, and reports it back.
        db.open(h, &guid(1), bogus, 0, OpenAttributes::GetProtocol)
            .unwrap();
        assert_eq!(db.opens(h, &guid(1)).unwrap()[0].agent, bogus);
        assert_eq!(
            db.open(h, &guid(2), a, 0, OpenAttributes::GetProtocol),
            Err(DbError::Unsupported)
        );
    }

    #[test]
    fn opens_are_counted_and_test_protocol_records_none() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        let a = new_handle(&mut db, 9).raw();
        db.open(h, &guid(1), a, 0, OpenAttributes::TestProtocol)
            .unwrap();
        assert_eq!(db.opens(h, &guid(1)).unwrap(), []);
        for _ in 0..3 {
            db.open(h, &guid(1), a, 0, OpenAttributes::GetProtocol)
                .unwrap();
        }
        let opens = db.opens(h, &guid(1)).unwrap();
        assert_eq!(opens.len(), 1);
        assert_eq!(opens[0].count, 3);
        assert_eq!(opens[0].attributes, efi::OPEN_PROTOCOL_GET_PROTOCOL);
    }

    #[test]
    fn close_forgets_an_agents_opens_for_one_controller() {
        let mut db = Database::new();
        let h = new_handle(&mut db, 1);
        let a = new_handle(&mut db, 9).raw();
        let c = new_handle(&mut db, 9).raw();
        db.open(h, &guid(1), a, c, OpenAttributes::ByDriver)
            .unwrap();
        db.open(h, &guid(1), a, 0, OpenAttributes::GetProtocol)
            .unwrap();
        assert_eq!(db.close(h, &guid(1), 0x1000, c), Err(DbError::BadAgent));
        db.close(h, &guid(1), a, c).unwrap();
        assert_eq!(db.close(h, &guid(1), a, c), Err(DbError::NotOpen));
        assert_eq!(db.opens(h, &guid(1)).unwrap().len(), 1);
        assert_eq!(db.close(h, &guid(2), a, c), Err(DbError::NotInstalled));
    }

    #[test]
    fn a_registration_hands_out_each_new_handle_once_and_names_its_event() {
        let mut db = Database::new();
        let mut ev: Events<u8> = Events::new();
        let e = ev
            .create(efi::EVT_TIMER, efi::TPL_APPLICATION, None, ptr(0), None)
            .unwrap();
        let before = new_handle(&mut db, 1);
        let r = db.register_notify(guid(1), e).unwrap();
        let (a, events) = db.install(None, guid(1), ptr(1)).unwrap();
        assert_eq!(events, [e]);
        let (b, _) = db.install(None, guid(1), ptr(1)).unwrap();
        // Another protocol's install does not notify.
        assert_eq!(db.install(Some(a), guid(2), ptr(2)).unwrap().1, []);
        assert_eq!(db.next_notified(r.raw()), Some(a));
        assert_eq!(db.next_notified(r.raw()), Some(b));
        assert_eq!(db.next_notified(r.raw()), None);
        // A reinstall is announced again; a handle that is gone is not.
        assert_eq!(db.reinstall(before, &guid(1), ptr(1), ptr(4)).unwrap(), [e]);
        let (c, _) = db.install(None, guid(1), ptr(1)).unwrap();
        db.uninstall(c, &guid(1), ptr(1)).unwrap();
        assert_eq!(db.next_notified(r.raw()), Some(before));
        assert_eq!(db.next_notified(r.raw()), None);
        // Closing the event drops the registration.
        db.forget_event(e);
        db.install(None, guid(1), ptr(1)).unwrap();
        assert_eq!(db.next_notified(r.raw()), None);
    }
}

mod events {
    use super::*;

    const SIGNAL: u32 = efi::EVT_NOTIFY_SIGNAL;

    fn signal_event(ev: &mut Events<u8>, tpl: efi::Tpl, n: u8) -> Event {
        ev.create(SIGNAL, tpl, Some(n), ptr(n as usize), None)
            .unwrap()
    }

    /// Run every notification the TPL lets run, as the firmware does; their numbers in order.
    fn dispatch(ev: &mut Events<u8>) -> Vec<u8> {
        let mut ran = Vec::new();
        while let Some(d) = ev.next_dispatch() {
            assert_eq!(d.context, ptr(d.notify as usize));
            ran.push(d.notify);
            ev.end_dispatch(d.saved);
        }
        ran
    }

    #[test]
    fn create_refuses_what_the_specification_does_not_allow() {
        let mut ev: Events<u8> = Events::new();
        let none = ptr(0);
        assert_eq!(
            ev.create(0x1234, efi::TPL_CALLBACK, Some(1), none, None),
            Err(EvError::Invalid)
        );
        // A notification needs a function and a TPL between APPLICATION and HIGH_LEVEL.
        assert_eq!(
            ev.create(SIGNAL, efi::TPL_CALLBACK, None, none, None),
            Err(EvError::Invalid)
        );
        for tpl in [efi::TPL_APPLICATION, efi::TPL_HIGH_LEVEL] {
            assert_eq!(
                ev.create(SIGNAL, tpl, Some(1), none, None),
                Err(EvError::Invalid)
            );
        }
        assert!(
            ev.create(efi::EVT_TIMER | efi::EVT_RUNTIME, 0, None, none, None)
                .is_ok()
        );
    }

    #[test]
    fn notifications_run_highest_tpl_first_then_in_signal_order() {
        let mut ev: Events<u8> = Events::new();
        let old = ev.raise_tpl(efi::TPL_HIGH_LEVEL);
        let a = signal_event(&mut ev, efi::TPL_CALLBACK, 1);
        let b = signal_event(&mut ev, efi::TPL_NOTIFY, 2);
        let c = signal_event(&mut ev, efi::TPL_CALLBACK, 3);
        for e in [c, a, b] {
            ev.signal(e).unwrap();
        }
        assert_eq!(dispatch(&mut ev), [], "nothing runs above its TPL");
        ev.restore_tpl(old);
        assert_eq!(dispatch(&mut ev), [2, 3, 1]);
        assert_eq!(ev.tpl(), efi::TPL_APPLICATION);
    }

    #[test]
    fn a_notification_runs_at_its_own_tpl_and_the_tpl_comes_back() {
        let mut ev: Events<u8> = Events::new();
        let e = signal_event(&mut ev, efi::TPL_NOTIFY, 1);
        ev.signal(e).unwrap();
        let d = ev.next_dispatch().unwrap();
        assert_eq!(ev.tpl(), efi::TPL_NOTIFY);
        // Signalled again from inside its own notification: queued, not re-entered.
        ev.signal(e).unwrap();
        assert_eq!(ev.next_dispatch(), None);
        ev.end_dispatch(d.saved);
        assert_eq!(ev.tpl(), efi::TPL_APPLICATION);
        assert_eq!(dispatch(&mut ev), [1]);
    }

    #[test]
    fn a_group_is_signalled_together_and_once() {
        let mut ev: Events<u8> = Events::new();
        let g = guid(7);
        let a = ev
            .create(SIGNAL, efi::TPL_CALLBACK, Some(1), ptr(1), Some(g))
            .unwrap();
        ev.create(SIGNAL, efi::TPL_CALLBACK, Some(2), ptr(2), Some(g))
            .unwrap();
        signal_event(&mut ev, efi::TPL_CALLBACK, 3);
        // ExitBootServices events join their group by type.
        ev.create(
            efi::EVT_SIGNAL_EXIT_BOOT_SERVICES,
            efi::TPL_CALLBACK,
            Some(4),
            ptr(4),
            None,
        )
        .unwrap();
        ev.signal(a).unwrap();
        ev.signal_group(&g);
        assert_eq!(dispatch(&mut ev), [1, 2]);
        ev.signal_group(&efi::EVENT_GROUP_EXIT_BOOT_SERVICES);
        assert_eq!(dispatch(&mut ev), [4]);
    }

    #[test]
    fn a_closed_event_is_gone() {
        let mut ev: Events<u8> = Events::new();
        let e = signal_event(&mut ev, efi::TPL_CALLBACK, 1);
        ev.close(e).unwrap();
        assert_eq!(ev.close(e), Err(EvError::NoSuchEvent));
        assert_eq!(ev.signal(e), Err(EvError::NoSuchEvent));
        assert_eq!(ev.event(e.raw()), None);
        let f = signal_event(&mut ev, efi::TPL_CALLBACK, 2);
        assert_ne!(e, f);
    }

    #[test]
    fn a_periodic_timer_skips_the_periods_it_missed() {
        let mut ev: Events<u8> = Events::new();
        let t = ev
            .create(
                efi::EVT_TIMER | SIGNAL,
                efi::TPL_CALLBACK,
                Some(1),
                ptr(1),
                None,
            )
            .unwrap();
        ev.set_timer(t, efi::TIMER_PERIODIC, 10, 100).unwrap();
        assert!(!ev.poll(109));
        assert!(ev.poll(110));
        assert_eq!(dispatch(&mut ev), [1]);
        // Thirty-five ticks late: one notification, and the next deadline on the grid.
        assert!(ev.poll(155));
        assert_eq!(dispatch(&mut ev), [1]);
        assert!(!ev.poll(159));
        assert!(ev.poll(160));
    }

    #[test]
    fn a_relative_timer_fires_once_and_a_cancelled_one_never() {
        let mut ev: Events<u8> = Events::new();
        let t = ev.create(efi::EVT_TIMER, 0, None, ptr(0), None).unwrap();
        ev.set_timer(t, efi::TIMER_RELATIVE, 5, 0).unwrap();
        assert!(ev.poll(5));
        assert!(!ev.poll(50));
        ev.set_timer(t, efi::TIMER_RELATIVE, 5, 50).unwrap();
        ev.set_timer(t, efi::TIMER_CANCEL, 0, 50).unwrap();
        assert!(!ev.poll(1000));
        let plain = ev.create(
            efi::EVT_NOTIFY_WAIT,
            efi::TPL_CALLBACK,
            Some(1),
            ptr(1),
            None,
        );
        assert_eq!(
            ev.set_timer(plain.unwrap(), efi::TIMER_RELATIVE, 1, 0),
            Err(EvError::Invalid)
        );
        assert_eq!(ev.set_timer(t, 7, 1, 0), Err(EvError::Invalid));
    }

    #[test]
    fn an_unfired_timer_is_not_ready() {
        let mut ev: Events<u8> = Events::new();
        let t = ev.create(efi::EVT_TIMER, 0, None, ptr(0), None).unwrap();
        ev.set_timer(t, efi::TIMER_RELATIVE, 10, 0).unwrap();
        assert!(!ev.poll(5));
        assert_eq!(ev.check(t), Err(EvError::NotReady));
        assert!(ev.poll(10));
        assert_eq!(ev.check(t), Ok(Check::Signaled));
        assert_eq!(
            ev.check(t),
            Err(EvError::NotReady),
            "the signal is consumed"
        );
    }

    #[test]
    fn a_wait_notification_runs_only_below_its_tpl() {
        let mut ev: Events<u8> = Events::new();
        let w = ev
            .create(efi::EVT_NOTIFY_WAIT, efi::TPL_NOTIFY, Some(1), ptr(1), None)
            .unwrap();
        assert_eq!(
            ev.check(w),
            Ok(Check::Call {
                notify: 1,
                context: ptr(1),
                tpl: efi::TPL_NOTIFY
            })
        );
        // The notification did not signal it.
        assert!(!ev.take_signal(w));
        // At its own TPL it is not called, and the event is not ready.
        let old = ev.raise_tpl(efi::TPL_NOTIFY);
        assert_eq!(ev.check(w), Err(EvError::NotReady));
        ev.restore_tpl(old);
        // A notification that signals it: the signal is taken once.
        ev.signal(w).unwrap();
        assert!(ev.take_signal(w));
        assert!(!ev.take_signal(w));
    }

    #[test]
    fn a_signal_event_cannot_be_waited_on() {
        let mut ev: Events<u8> = Events::new();
        let e = signal_event(&mut ev, efi::TPL_CALLBACK, 1);
        assert_eq!(ev.check(e), Err(EvError::NotWaitable));
    }

    #[test]
    fn delays_become_ticks_and_saturate() {
        assert_eq!(crate::events::ticks(10_000_000, 24_000_000), 24_000_000);
        assert_eq!(crate::events::ticks(1, 24_000_000), 2);
        assert_eq!(crate::events::ticks(u64::MAX, u64::MAX), u64::MAX);
    }
}
