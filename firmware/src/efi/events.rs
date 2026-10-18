// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Events, timers and task priority levels (UEFI 2.10 §7.1).
//!
//! The firmware takes no interrupts: timers are polled against the generic counter whenever the
//! firmware has control (every event and TPL service, Stall, and the console's input checks).
//! Boot loaders spend their waiting time in WaitForEvent or CheckEvent, so a timer fires within a
//! poll of its deadline.

use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Event, Guid, Tpl};

use crate::arch;
use crate::sync::Global;

/// What the event services refuse, in the words of UEFI 2.10 §7.1; the boot-services table
/// turns each into its status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an event the firmware knows (closed, or never created).
    NoSuchEvent,
    /// A type, TPL, timer kind or notification function the specification does not allow.
    Invalid,
    /// A signal-type event where a wait-type one is needed (CheckEvent, WaitForEvent).
    NotWaitable,
    /// WaitForEvent from above TPL_APPLICATION.
    WrongTpl,
    /// The event is not signalled (CheckEvent).
    NotReady,
    OutOfResources,
}

pub struct EventData {
    pub id: Event,
    pub kind: u32,
    pub tpl: Tpl,
    pub notify: Option<efi::EventNotify>,
    pub context: *mut c_void,
    pub group: Option<Guid>,
    pub signaled: bool,
    /// Queued for its notification function (a signal event signalled while the TPL was too
    /// high to run it).
    pub queued: bool,
    /// When it was queued: notifications of one TPL run in signal order, as edk2's queues do.
    pub queued_at: u64,
    /// Counter deadline and, for periodic timers, the period in counter ticks.
    pub timer: Option<(u64, u64)>,
}

pub struct Events {
    pub list: Vec<EventData>,
    pub tpl: Tpl,
    /// The last event value given out; see `new_id`.
    last: usize,
    /// Orders queued notifications of one TPL.
    seq: u64,
}

pub static EVENTS: Global<Events> = Global::new(Events {
    list: Vec::new(),
    tpl: efi::TPL_APPLICATION,
    last: 0,
    seq: 0,
});

impl Events {
    /// An event is a value that was never an event before and is never reused, so a closed one
    /// an image kept fails on its own: a counter, not an address.
    fn new_id(&mut self) -> Event {
        self.last += 8;
        self.last as Event
    }
}

/// The type combinations CreateEvent accepts (edk2's `mEventTable`); EVT_RUNTIME is a
/// modifier on any of them.
const TYPES: [u32; 8] = [
    efi::EVT_TIMER | efi::EVT_NOTIFY_SIGNAL,
    efi::EVT_TIMER,
    efi::EVT_NOTIFY_WAIT,
    efi::EVT_NOTIFY_SIGNAL,
    efi::EVT_SIGNAL_EXIT_BOOT_SERVICES,
    efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
    0,
    efi::EVT_TIMER | efi::EVT_NOTIFY_WAIT,
];

pub fn create(
    kind: u32,
    tpl: Tpl,
    notify: Option<efi::EventNotify>,
    context: *mut c_void,
    group: Option<Guid>,
) -> Result<Event, Error> {
    if !TYPES.contains(&(kind & !efi::EVT_RUNTIME)) {
        return Err(Error::Invalid);
    }
    // A notification needs a function and a TPL strictly between TPL_APPLICATION and
    // TPL_HIGH_LEVEL (edk2's `CoreCreateEventEx`): one at TPL_APPLICATION could never run,
    // since nothing is ever below it to restore to.
    if kind & (efi::EVT_NOTIFY_WAIT | efi::EVT_NOTIFY_SIGNAL) != 0
        && (notify.is_none() || tpl <= efi::TPL_APPLICATION || tpl >= efi::TPL_HIGH_LEVEL)
    {
        return Err(Error::Invalid);
    }
    // The two legacy group types are spelled as event types.
    let group = group.or(match kind {
        efi::EVT_SIGNAL_EXIT_BOOT_SERVICES => Some(efi::EVENT_GROUP_EXIT_BOOT_SERVICES),
        efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE => Some(efi::EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE),
        _ => None,
    });
    EVENTS.with(|e| {
        e.list.try_reserve(1).map_err(|_| Error::OutOfResources)?;
        let id = e.new_id();
        e.list.push(EventData {
            id,
            kind,
            tpl,
            notify,
            context,
            group,
            signaled: false,
            queued_at: 0,
            queued: false,
            timer: None,
        });
        Ok(id)
    })
}

pub fn close(id: Event) -> Result<(), Error> {
    EVENTS.with(|e| match e.list.iter().position(|x| x.id == id) {
        Some(i) => {
            e.list.remove(i);
            Ok(())
        }
        None => Err(Error::NoSuchEvent),
    })
}

pub fn exists(id: Event) -> bool {
    EVENTS.with(|e| e.list.iter().any(|x| x.id == id))
}

/// Signal one of the firmware's own events (one it created, so it exists).
pub fn signal(id: Event) {
    let _ = signal_event(id);
}

/// Signal an event, or every event in its group. Notification functions run now if the TPL
/// allows, otherwise when it is lowered.
pub fn signal_event(id: Event) -> Result<(), Error> {
    let ok = EVENTS.with(|e| {
        let Some(group) = e.list.iter().find(|x| x.id == id).map(|x| x.group) else {
            return false;
        };
        let mut seq = e.seq;
        for x in e.list.iter_mut() {
            if x.id == id || (group.is_some() && x.group == group) {
                mark_signaled(x, &mut seq);
            }
        }
        e.seq = seq;
        true
    });
    if !ok {
        return Err(Error::NoSuchEvent);
    }
    dispatch();
    Ok(())
}

/// Signal every event of a group (the firmware's own signalling of ReadyToBoot,
/// ExitBootServices, ...).
pub fn signal_group(group: &Guid) {
    EVENTS.with(|e| {
        let mut seq = e.seq;
        for x in e
            .list
            .iter_mut()
            .filter(|x| x.group.as_ref() == Some(group))
        {
            mark_signaled(x, &mut seq);
        }
        e.seq = seq;
    });
    dispatch();
}

fn mark_signaled(x: &mut EventData, seq: &mut u64) {
    if x.signaled {
        return;
    }
    x.signaled = true;
    if x.kind & efi::EVT_NOTIFY_SIGNAL != 0 {
        x.queued = true;
        x.queued_at = *seq;
        *seq += 1;
    }
}

/// Fire expired timers.
pub fn poll() {
    let now = arch::counter();
    let fired = EVENTS.with(|e| {
        let mut any = false;
        let mut seq = e.seq;
        for x in e.list.iter_mut() {
            if let Some((deadline, period)) = x.timer
                && now >= deadline
            {
                // A periodic timer skips the periods it missed rather than firing a burst.
                x.timer = ((now - deadline).checked_div(period)).map(|missed| {
                    (
                        deadline.saturating_add(missed.saturating_add(1).saturating_mul(period)),
                        period,
                    )
                });
                mark_signaled(x, &mut seq);
                any = true;
            }
        }
        e.seq = seq;
        any
    });
    if fired {
        dispatch();
    }
}

/// Run queued notification functions whose TPL is above the current one, highest first, each at
/// its own TPL.
pub fn dispatch() {
    loop {
        let next = EVENTS.with(|e| {
            let cur = e.tpl;
            let i = e
                .list
                .iter()
                .enumerate()
                .filter(|(_, x)| x.queued && x.tpl > cur)
                .max_by(|(_, a), (_, b)| a.tpl.cmp(&b.tpl).then(b.queued_at.cmp(&a.queued_at)))
                .map(|(i, _)| i)?;
            let x = &mut e.list[i];
            x.queued = false;
            // A signal event's notification consumes the signal.
            x.signaled = false;
            let saved = e.tpl;
            e.tpl = x.tpl;
            Some((x.id, x.notify, x.context, saved))
        });
        let Some((id, notify, ctx, saved)) = next else {
            break;
        };
        if let Some(f) = notify {
            // SAFETY: the image's own notification function, called as it asked.
            unsafe { f(id, ctx) };
        }
        EVENTS.with(|e| e.tpl = saved);
    }
}

pub fn raise_tpl(new: Tpl) -> Tpl {
    EVENTS.with(|e| {
        let old = e.tpl;
        if new > old {
            e.tpl = new;
        }
        old
    })
}

pub fn restore_tpl(old: Tpl) {
    EVENTS.with(|e| e.tpl = old);
    poll();
    dispatch();
}

pub fn current_tpl() -> Tpl {
    EVENTS.with(|e| e.tpl)
}

pub fn set_timer(id: Event, kind: efi::TimerDelay, delay_100ns: u64) -> Result<(), Error> {
    let f = arch::counter_frequency() as u128;
    // A delay past the counter's range is as good as forever: the deadline saturates.
    let ticks = u64::try_from(delay_100ns as u128 * f / 10_000_000).unwrap_or(u64::MAX);
    let now = arch::counter();
    EVENTS.with(|e| {
        let Some(x) = e.list.iter_mut().find(|x| x.id == id) else {
            return Err(Error::NoSuchEvent);
        };
        if x.kind & efi::EVT_TIMER == 0 {
            return Err(Error::Invalid);
        }
        x.timer = match kind {
            efi::TIMER_CANCEL => None,
            efi::TIMER_RELATIVE => Some((now.saturating_add(ticks), 0)),
            // A zero period means "every tick"; poll as often as possible.
            efi::TIMER_PERIODIC => Some((now.saturating_add(ticks.max(1)), ticks.max(1))),
            _ => return Err(Error::Invalid),
        };
        Ok(())
    })
}

/// CheckEvent: a signalled wait event is consumed; an unsignalled one runs its notification
/// function (which may signal it) once, if the current TPL lets a function of its TPL run.
pub fn check(id: Event) -> Result<(), Error> {
    poll();
    let state = EVENTS.with(|e| {
        let cur = e.tpl;
        let x = e
            .list
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or(Error::NoSuchEvent)?;
        if x.kind & efi::EVT_NOTIFY_SIGNAL != 0 {
            return Err(Error::NotWaitable);
        }
        if x.signaled {
            x.signaled = false;
            return Ok(None);
        }
        // edk2's `CoreCheckEvent` queues the notification and dispatches what the TPL allows:
        // a wait notify is never run from at or above its own TPL.
        let call = (x.kind & efi::EVT_NOTIFY_WAIT != 0 && x.tpl > cur)
            .then_some((x.notify, x.context, x.tpl))
            .and_then(|(n, c, t)| n.map(|n| (n, c, t)));
        Ok(call)
    });
    match state? {
        None => Ok(()),
        Some((notify, ctx, tpl)) => {
            let saved = raise_tpl(tpl);
            // SAFETY: the image's own notification function, called as it asked.
            unsafe { notify(id, ctx) };
            restore_tpl(saved);
            let fired = EVENTS.with(|e| {
                e.list
                    .iter_mut()
                    .find(|x| x.id == id)
                    .filter(|x| x.signaled)
                    .map(|x| x.signaled = false)
                    .is_some()
            });
            if fired { Ok(()) } else { Err(Error::NotReady) }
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
