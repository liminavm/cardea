// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Events, timers and task priority levels (UEFI 2.10 §7.1): `cardea-handles`'s state machine,
//! driven by the generic counter, and the image's notification functions it asks for.
//!
//! The firmware takes no interrupts: timers are polled against the generic counter whenever the
//! firmware has control (every event and TPL service, Stall, and the console's input checks).
//! Boot loaders spend their waiting time in WaitForEvent or CheckEvent, so a timer fires within a
//! poll of its deadline.

use core::ffi::c_void;

pub use cardea_handles::events::Error;
use cardea_handles::{Check, Events, Key};
use r_efi::efi::{self, Event, Guid, Tpl};

use crate::arch;
use crate::sync::Global;

pub static EVENTS: Global<Events<efi::EventNotify>> = Global::new(Events::new());

fn key(e: Event) -> Option<cardea_handles::Event> {
    cardea_handles::Event::from_raw(e.addr())
}

/// The `EFI_EVENT` an image is given for a key: a value, never dereferenced.
pub fn event(k: cardea_handles::Event) -> Event {
    core::ptr::without_provenance_mut(k.raw())
}

pub fn create(
    kind: u32,
    tpl: Tpl,
    notify: Option<efi::EventNotify>,
    context: *mut c_void,
    group: Option<Guid>,
) -> Result<Event, Error> {
    EVENTS
        .with(|e| e.create(kind, tpl, notify, context, group))
        .map(event)
}

pub fn close(id: Event) -> Result<(), Error> {
    let k = key(id).ok_or(Error::NoSuchEvent)?;
    EVENTS.with(|e| e.close(k))?;
    super::handles::DB.with(|db| db.forget_event(k));
    Ok(())
}

pub fn exists(id: Event) -> bool {
    EVENTS.with(|e| e.event(id.addr()).is_some())
}

/// The key of an event that exists.
pub fn existing(id: Event) -> Option<cardea_handles::Event> {
    EVENTS.with(|e| e.event(id.addr()))
}

/// Signal one of the firmware's own events (one it created, so it exists).
pub fn signal(id: Event) {
    let _ = signal_event(id);
}

/// Signal an event, or every event in its group. Notification functions run now if the TPL
/// allows, otherwise when it is lowered.
pub fn signal_event(id: Event) -> Result<(), Error> {
    let k = key(id).ok_or(Error::NoSuchEvent)?;
    EVENTS.with(|e| e.signal(k))?;
    dispatch();
    Ok(())
}

/// Signal every event of a group (the firmware's own signalling of ReadyToBoot,
/// ExitBootServices, ...).
pub fn signal_group(group: &Guid) {
    EVENTS.with(|e| e.signal_group(group));
    dispatch();
}

/// Fire expired timers.
pub fn poll() {
    let now = arch::counter();
    if EVENTS.with(|e| e.poll(now)) {
        dispatch();
    }
}

/// Run queued notification functions whose TPL is above the current one, highest first, each at
/// its own TPL.
pub fn dispatch() {
    while let Some(d) = EVENTS.with(|e| e.next_dispatch()) {
        // SAFETY: the image's own notification function, called as it asked.
        unsafe { (d.notify)(event(d.event), d.context) };
        EVENTS.with(|e| e.end_dispatch(d.saved));
    }
}

pub fn raise_tpl(new: Tpl) -> Tpl {
    EVENTS.with(|e| e.raise_tpl(new))
}

pub fn restore_tpl(old: Tpl) {
    EVENTS.with(|e| e.restore_tpl(old));
    poll();
    dispatch();
}

pub fn current_tpl() -> Tpl {
    EVENTS.with(|e| e.tpl())
}

pub fn set_timer(id: Event, kind: efi::TimerDelay, delay_100ns: u64) -> Result<(), Error> {
    let k = key(id).ok_or(Error::NoSuchEvent)?;
    let ticks = cardea_handles::events::ticks(delay_100ns, arch::counter_frequency());
    let now = arch::counter();
    EVENTS.with(|e| e.set_timer(k, kind, ticks, now))
}

/// CheckEvent: a signalled wait event is consumed; an unsignalled one runs its notification
/// function (which may signal it) once, if the current TPL lets a function of its TPL run.
pub fn check(id: Event) -> Result<(), Error> {
    poll();
    let k = key(id).ok_or(Error::NoSuchEvent)?;
    match EVENTS.with(|e| e.check(k))? {
        Check::Signaled => Ok(()),
        Check::Call {
            notify,
            context,
            tpl,
        } => {
            let saved = raise_tpl(tpl);
            // SAFETY: the image's own notification function, called as it asked.
            unsafe { notify(id, context) };
            restore_tpl(saved);
            if EVENTS.with(|e| e.take_signal(k)) {
                Ok(())
            } else {
                Err(Error::NotReady)
            }
        }
    }
}

/// WaitForEvent: the index of the first event that is signalled, or the index of the one that
/// could not be waited on and why.
pub fn wait(events: &[Event]) -> Result<usize, (usize, Error)> {
    if current_tpl() != efi::TPL_APPLICATION {
        return Err((0, Error::WrongTpl));
    }
    loop {
        for (i, &id) in events.iter().enumerate() {
            match check(id) {
                Ok(()) => return Ok(i),
                Err(Error::NotReady) => {}
                Err(e) => return Err((i, e)),
            }
        }
        arch::idle(1000);
    }
}
