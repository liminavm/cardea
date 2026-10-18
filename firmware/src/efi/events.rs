// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Events, timers and task priority levels (UEFI 2.10 §7.1).
//!
//! The firmware takes no interrupts: timers are polled against the generic counter whenever the
//! firmware has control (every event and TPL service, Stall, and the console's input checks).
//! Boot loaders spend their waiting time in WaitForEvent or CheckEvent, so a timer fires within a
//! poll of its deadline.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Event, Guid, Status, Tpl};

use crate::arch;
use crate::sync::Global;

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
}

pub static EVENTS: Global<Events> = Global::new(Events {
    list: Vec::new(),
    tpl: efi::TPL_APPLICATION,
});

fn new_id() -> Event {
    Box::into_raw(Box::new(0u64)) as Event
}

pub fn create(
    kind: u32,
    tpl: Tpl,
    notify: Option<efi::EventNotify>,
    context: *mut c_void,
    group: Option<Guid>,
) -> Result<Event, Status> {
    const KNOWN: u32 = efi::EVT_TIMER
        | efi::EVT_RUNTIME
        | efi::EVT_NOTIFY_WAIT
        | efi::EVT_NOTIFY_SIGNAL
        | efi::EVT_SIGNAL_EXIT_BOOT_SERVICES
        | efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE;
    if kind & !KNOWN != 0 {
        return Err(Status::INVALID_PARAMETER);
    }
    let wait = kind & efi::EVT_NOTIFY_WAIT != 0;
    let signal = kind & efi::EVT_NOTIFY_SIGNAL != 0;
    if wait && signal {
        return Err(Status::INVALID_PARAMETER);
    }
    if (wait || signal)
        && (notify.is_none()
            || !matches!(
                tpl,
                efi::TPL_APPLICATION | efi::TPL_CALLBACK | efi::TPL_NOTIFY
            ))
    {
        return Err(Status::INVALID_PARAMETER);
    }
    // The two legacy group types are spelled as event types.
    let group = group.or(match kind {
        efi::EVT_SIGNAL_EXIT_BOOT_SERVICES => Some(efi::EVENT_GROUP_EXIT_BOOT_SERVICES),
        efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE => Some(efi::EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE),
        _ => None,
    });
    let id = new_id();
    EVENTS.with(|e| {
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
        })
    });
    Ok(id)
}

pub fn close(id: Event) -> Status {
    EVENTS.with(|e| match e.list.iter().position(|x| x.id == id) {
        Some(i) => {
            e.list.remove(i);
            Status::SUCCESS
        }
        None => Status::INVALID_PARAMETER,
    })
}

pub fn exists(id: Event) -> bool {
    EVENTS.with(|e| e.list.iter().any(|x| x.id == id))
}

/// Signal an event, or every event in its group. Notification functions run now if the TPL
/// allows, otherwise when it is lowered.
pub fn signal(id: Event) -> Status {
    let ok = EVENTS.with(|e| {
        let Some(group) = e.list.iter().find(|x| x.id == id).map(|x| x.group) else {
            return false;
        };
        for x in e.list.iter_mut() {
            if x.id == id || (group.is_some() && x.group == group) {
                mark_signaled(x);
            }
        }
        true
    });
    if !ok {
        return Status::INVALID_PARAMETER;
    }
    dispatch();
    Status::SUCCESS
}

/// Signal every event of a group (the firmware's own signalling of ReadyToBoot,
/// ExitBootServices, ...).
pub fn signal_group(group: &Guid) {
    EVENTS.with(|e| {
        for x in e
            .list
            .iter_mut()
            .filter(|x| x.group.as_ref() == Some(group))
        {
            mark_signaled(x);
        }
    });
    dispatch();
}

static QUEUE_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn mark_signaled(x: &mut EventData) {
    if x.signaled {
        return;
    }
    x.signaled = true;
    if x.kind & efi::EVT_NOTIFY_SIGNAL != 0 {
        x.queued = true;
        x.queued_at = QUEUE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Fire expired timers.
pub fn poll() {
    let now = arch::counter();
    let fired = EVENTS.with(|e| {
        let mut any = false;
        for x in e.list.iter_mut() {
            if let Some((deadline, period)) = x.timer
                && now >= deadline
            {
                // A periodic timer skips the periods it missed rather than firing a burst.
                x.timer = ((now - deadline).checked_div(period))
                    .map(|missed| (deadline + (missed + 1) * period, period));
                mark_signaled(x);
                any = true;
            }
        }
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

pub fn set_timer(id: Event, kind: efi::TimerDelay, delay_100ns: u64) -> Status {
    let f = arch::counter_frequency() as u128;
    let ticks = (delay_100ns as u128 * f / 10_000_000) as u64;
    let now = arch::counter();
    EVENTS.with(|e| {
        let Some(x) = e.list.iter_mut().find(|x| x.id == id) else {
            return Status::INVALID_PARAMETER;
        };
        if x.kind & efi::EVT_TIMER == 0 {
            return Status::INVALID_PARAMETER;
        }
        x.timer = match kind {
            efi::TIMER_CANCEL => None,
            efi::TIMER_RELATIVE => Some((now + ticks, 0)),
            // A zero period means "every tick"; poll as often as possible.
            efi::TIMER_PERIODIC => Some((now + ticks.max(1), ticks.max(1))),
            _ => return Status::INVALID_PARAMETER,
        };
        Status::SUCCESS
    })
}

/// CheckEvent: a signalled wait event is consumed; an unsignalled one runs its notification
/// function (which may signal it) once.
pub fn check(id: Event) -> Status {
    poll();
    let state = EVENTS.with(|e| {
        let x = e.list.iter_mut().find(|x| x.id == id)?;
        if x.kind & efi::EVT_NOTIFY_SIGNAL != 0 {
            return Some(Err(()));
        }
        if x.signaled {
            x.signaled = false;
            return Some(Ok(None));
        }
        let call = (x.kind & efi::EVT_NOTIFY_WAIT != 0)
            .then_some((x.notify, x.context, x.tpl))
            .and_then(|(n, c, t)| n.map(|n| (n, c, t)));
        Some(Ok(call))
    });
    match state {
        None | Some(Err(())) => Status::INVALID_PARAMETER,
        Some(Ok(None)) => Status::SUCCESS,
        Some(Ok(Some((notify, ctx, tpl)))) => {
            let saved = raise_tpl(tpl);
            unsafe { notify(id, ctx) };
            EVENTS.with(|e| e.tpl = saved);
            let fired = EVENTS.with(|e| {
                e.list
                    .iter_mut()
                    .find(|x| x.id == id)
                    .filter(|x| x.signaled)
                    .map(|x| x.signaled = false)
                    .is_some()
            });
            if fired {
                Status::SUCCESS
            } else {
                Status::NOT_READY
            }
        }
    }
}

pub fn wait(events: &[Event]) -> Result<usize, Status> {
    if current_tpl() != efi::TPL_APPLICATION {
        return Err(Status::UNSUPPORTED);
    }
    loop {
        for (i, &id) in events.iter().enumerate() {
            match check(id) {
                Status::SUCCESS => return Ok(i),
                Status::NOT_READY => {}
                s => return Err(s),
            }
        }
        arch::idle(1000);
    }
}
