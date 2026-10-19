// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Events, timers and task priority levels (UEFI 2.10 §7.1).
//!
//! The firmware takes no interrupts: it polls timers against the generic counter whenever it has
//! control, passing the counter in. Notification functions are the image's to run: the state
//! machine says which to call and at what TPL ([`Dispatch`], [`Check`]), and the firmware calls
//! it and reports back.

use core::ffi::c_void;

use r_efi::efi::{self, Guid, Status, Tpl};

use crate::{Event, OutOfResources, Slots};

/// What the event services refuse; [`Status`] says how each reaches the caller.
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

impl From<OutOfResources> for Error {
    fn from(_: OutOfResources) -> Self {
        Error::OutOfResources
    }
}

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        match e {
            Error::NoSuchEvent | Error::Invalid | Error::NotWaitable => Status::INVALID_PARAMETER,
            Error::WrongTpl => Status::UNSUPPORTED,
            Error::NotReady => Status::NOT_READY,
            Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

struct EventData<N> {
    kind: u32,
    tpl: Tpl,
    notify: Option<N>,
    context: *mut c_void,
    group: Option<Guid>,
    signaled: bool,
    /// Queued for its notification function (a signal event signalled while the TPL was too
    /// high to run it).
    queued: bool,
    /// When it was queued: notifications of one TPL run in signal order, as edk2's queues do.
    queued_at: u64,
    /// Counter deadline and, for periodic timers, the period in counter ticks.
    timer: Option<(u64, u64)>,
}

/// A notification function to run now: call it at `event`'s TPL, which [`Events::next_dispatch`]
/// has already raised to, then hand `saved` to [`Events::end_dispatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dispatch<N> {
    pub event: Event,
    pub notify: N,
    pub context: *mut c_void,
    pub saved: Tpl,
}

/// What CheckEvent found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check<N> {
    /// The event was signalled; the signal is consumed.
    Signaled,
    /// Not signalled: run the wait notification at `tpl` (which may signal it), then ask
    /// [`Events::take_signal`].
    Call {
        notify: N,
        context: *mut c_void,
        tpl: Tpl,
    },
}

/// Every event, the current TPL, and the order of queued notifications. `N` is the
/// notification function's type.
pub struct Events<N> {
    list: Slots<Event, EventData<N>>,
    tpl: Tpl,
    seq: u64,
}

impl<N: Copy> Default for Events<N> {
    fn default() -> Self {
        Self::new()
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

/// A delay in 100 ns units as counter ticks at `frequency` Hz. A delay past the counter's range
/// is as good as forever: it saturates.
pub fn ticks(delay_100ns: u64, frequency: u64) -> u64 {
    u64::try_from(u128::from(delay_100ns) * u128::from(frequency) / 10_000_000).unwrap_or(u64::MAX)
}

fn mark_signaled<N>(x: &mut EventData<N>, seq: &mut u64) {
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

impl<N: Copy> Events<N> {
    pub const fn new() -> Self {
        Self {
            list: Slots::new(),
            tpl: efi::TPL_APPLICATION,
            seq: 0,
        }
    }

    /// The event `raw` is, if it is one.
    pub fn event(&self, raw: usize) -> Option<Event> {
        crate::Key::from_raw(raw).filter(|&e| self.list.contains(e))
    }

    pub fn create(
        &mut self,
        kind: u32,
        tpl: Tpl,
        notify: Option<N>,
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
        Ok(self.list.insert(EventData {
            kind,
            tpl,
            notify,
            context,
            group,
            signaled: false,
            queued: false,
            queued_at: 0,
            timer: None,
        })?)
    }

    pub fn close(&mut self, id: Event) -> Result<(), Error> {
        self.list.remove(id).map(|_| ()).ok_or(Error::NoSuchEvent)
    }

    /// Signal an event, or every event in its group. Then [`next_dispatch`](Self::next_dispatch)
    /// says what to run.
    pub fn signal(&mut self, id: Event) -> Result<(), Error> {
        let group = self.list.get(id).ok_or(Error::NoSuchEvent)?.group;
        let mut seq = self.seq;
        self.list.for_each_mut(|k, x| {
            if k == id || (group.is_some() && x.group == group) {
                mark_signaled(x, &mut seq);
            }
        });
        self.seq = seq;
        Ok(())
    }

    /// Signal every event of a group (the firmware's own signalling of ReadyToBoot,
    /// ExitBootServices, ...).
    pub fn signal_group(&mut self, group: &Guid) {
        let mut seq = self.seq;
        self.list.for_each_mut(|_, x| {
            if x.group.as_ref() == Some(group) {
                mark_signaled(x, &mut seq);
            }
        });
        self.seq = seq;
    }

    /// Fire the timers due at counter value `now`. Whether any fired.
    pub fn poll(&mut self, now: u64) -> bool {
        let mut any = false;
        let mut seq = self.seq;
        self.list.for_each_mut(|_, x| {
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
        });
        self.seq = seq;
        any
    }

    /// The next queued notification whose TPL is above the current one, highest TPL first and
    /// oldest first within one; the TPL is raised to its own.
    pub fn next_dispatch(&mut self) -> Option<Dispatch<N>> {
        let cur = self.tpl;
        let (id, _) = self
            .list
            .iter()
            .filter(|(_, x)| x.queued && x.tpl > cur)
            .max_by(|(_, a), (_, b)| a.tpl.cmp(&b.tpl).then(b.queued_at.cmp(&a.queued_at)))?;
        let x = self.list.get_mut(id).expect("the event was just found");
        x.queued = false;
        // A signal event's notification consumes the signal.
        x.signaled = false;
        let saved = self.tpl;
        self.tpl = x.tpl;
        Some(Dispatch {
            event: id,
            notify: x
                .notify
                .expect("a signal event has a notification function"),
            context: x.context,
            saved,
        })
    }

    /// A dispatched notification returned: back to the TPL it was dispatched from.
    pub fn end_dispatch(&mut self, saved: Tpl) {
        self.tpl = saved;
    }

    pub fn raise_tpl(&mut self, new: Tpl) -> Tpl {
        let old = self.tpl;
        if new > old {
            self.tpl = new;
        }
        old
    }

    /// Lower the TPL; then poll and dispatch what it lets run.
    pub fn restore_tpl(&mut self, old: Tpl) {
        self.tpl = old;
    }

    pub fn tpl(&self) -> Tpl {
        self.tpl
    }

    /// SetTimer, with the delay already in counter ticks and the counter at `now`.
    pub fn set_timer(
        &mut self,
        id: Event,
        kind: efi::TimerDelay,
        ticks: u64,
        now: u64,
    ) -> Result<(), Error> {
        let x = self.list.get_mut(id).ok_or(Error::NoSuchEvent)?;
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
    }

    /// CheckEvent, after a poll: a signalled wait event is consumed; an unsignalled one with a
    /// wait notification the current TPL lets run asks for it to be called; any other is not
    /// ready.
    pub fn check(&mut self, id: Event) -> Result<Check<N>, Error> {
        let cur = self.tpl;
        let x = self.list.get_mut(id).ok_or(Error::NoSuchEvent)?;
        if x.kind & efi::EVT_NOTIFY_SIGNAL != 0 {
            return Err(Error::NotWaitable);
        }
        if x.signaled {
            x.signaled = false;
            return Ok(Check::Signaled);
        }
        // edk2's `CoreCheckEvent` queues the notification and dispatches what the TPL allows:
        // a wait notify is never run from at or above its own TPL.
        if x.kind & efi::EVT_NOTIFY_WAIT != 0
            && x.tpl > cur
            && let Some(notify) = x.notify
        {
            return Ok(Check::Call {
                notify,
                context: x.context,
                tpl: x.tpl,
            });
        }
        Err(Error::NotReady)
    }

    /// After a wait notification ran: whether it signalled its event, consuming the signal.
    pub fn take_signal(&mut self, id: Event) -> bool {
        match self.list.get_mut(id) {
            Some(x) if x.signaled => {
                x.signaled = false;
                true
            }
            _ => false,
        }
    }
}
