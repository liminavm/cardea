// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3).
//!
//! Handles are reported in creation order (LocateHandle, LocateProtocol): boot loaders
//! enumerate disks that way, so it must be stable.

#![expect(
    clippy::disallowed_methods,
    reason = "allocates infallibly: still to be made fallible or marked boot-time"
)]
use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Guid, Status};

use crate::{Event, Handle, Key, OutOfResources, Registration, Slots, push};

/// What the database refuses; [`Status`] says how each reaches the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a handle the database knows.
    NoSuchHandle,
    /// The handle already has the protocol (InstallProtocolInterface).
    Duplicate,
    /// The handle does not have the protocol, or not with that interface.
    NotInstalled,
    /// OpenProtocol of a protocol the handle does not have.
    Unsupported,
    /// The protocol is held open BY_DRIVER or EXCLUSIVE by another agent, or removing it
    /// would pull it from under one.
    InUse,
    /// The agent already holds it BY_DRIVER or EXCLUSIVE.
    AlreadyStarted,
    /// An agent or controller that must be a handle is not, or a child that is its own parent.
    BadAgent,
    /// CloseProtocol of an open that was never made.
    NotOpen,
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
            Error::NoSuchHandle | Error::Duplicate | Error::BadAgent => Status::INVALID_PARAMETER,
            Error::NotInstalled | Error::NotOpen => Status::NOT_FOUND,
            Error::Unsupported => Status::UNSUPPORTED,
            Error::InUse => Status::ACCESS_DENIED,
            Error::AlreadyStarted => Status::ALREADY_STARTED,
            Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

/// The ways a protocol may be opened (UEFI 2.10 §7.3.9), one of the combinations the
/// specification lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenAttributes {
    ByHandleProtocol,
    GetProtocol,
    TestProtocol,
    ByChildController,
    ByDriver,
    ByDriverExclusive,
    Exclusive,
}

impl OpenAttributes {
    /// The combination `attributes` is; any other value is refused.
    pub fn parse(attributes: u32) -> Option<Self> {
        Some(match attributes {
            efi::OPEN_PROTOCOL_BY_HANDLE_PROTOCOL => Self::ByHandleProtocol,
            efi::OPEN_PROTOCOL_GET_PROTOCOL => Self::GetProtocol,
            efi::OPEN_PROTOCOL_TEST_PROTOCOL => Self::TestProtocol,
            efi::OPEN_PROTOCOL_BY_CHILD_CONTROLLER => Self::ByChildController,
            efi::OPEN_PROTOCOL_BY_DRIVER => Self::ByDriver,
            a if a == efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE => {
                Self::ByDriverExclusive
            }
            efi::OPEN_PROTOCOL_EXCLUSIVE => Self::Exclusive,
            _ => return None,
        })
    }

    pub fn bits(self) -> u32 {
        match self {
            Self::ByHandleProtocol => efi::OPEN_PROTOCOL_BY_HANDLE_PROTOCOL,
            Self::GetProtocol => efi::OPEN_PROTOCOL_GET_PROTOCOL,
            Self::TestProtocol => efi::OPEN_PROTOCOL_TEST_PROTOCOL,
            Self::ByChildController => efi::OPEN_PROTOCOL_BY_CHILD_CONTROLLER,
            Self::ByDriver => efi::OPEN_PROTOCOL_BY_DRIVER,
            Self::ByDriverExclusive => efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE,
            Self::Exclusive => efi::OPEN_PROTOCOL_EXCLUSIVE,
        }
    }

    /// Whether the open names an agent that must be a handle.
    fn needs_agent(self) -> bool {
        matches!(
            self,
            Self::ByChildController | Self::ByDriver | Self::ByDriverExclusive | Self::Exclusive
        )
    }

    /// Whether the open names a controller that must be a handle.
    fn needs_controller(self) -> bool {
        matches!(
            self,
            Self::ByChildController | Self::ByDriver | Self::ByDriverExclusive
        )
    }

    /// Whether the open keeps others out (BY_DRIVER or EXCLUSIVE).
    fn exclusive(self) -> bool {
        matches!(
            self,
            Self::ByDriver | Self::ByDriverExclusive | Self::Exclusive
        )
    }
}

/// One open of a protocol. The agent and controller are the caller's values as given: only
/// some kinds of open require them to be handles (§7.3.9), and OpenProtocolInformation reports
/// them back unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    pub agent: usize,
    pub controller: usize,
    pub attributes: u32,
    pub count: u32,
}

const HOLDS: u32 = efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE;

struct Interface {
    guid: Guid,
    ptr: *mut c_void,
    opens: Vec<Open>,
}

impl Interface {
    /// Whether an agent holds the protocol in a way that blocks its removal.
    fn held(&self) -> bool {
        self.opens.iter().any(|o| o.attributes & HOLDS != 0)
    }
}

struct Notify {
    guid: Guid,
    event: Event,
    /// Handles that gained the protocol and were not yet returned by
    /// LocateHandle(ByRegisterNotify).
    pending: Vec<Handle>,
}

pub struct Database {
    handles: Slots<Handle, Vec<Interface>>,
    notifies: Slots<Registration, Notify>,
}

impl Default for Database {
    fn default() -> Self {
        Self::new()
    }
}

impl Database {
    pub const fn new() -> Self {
        Self {
            handles: Slots::new(),
            notifies: Slots::new(),
        }
    }

    /// The handle `raw` is, if it is one.
    pub fn handle(&self, raw: usize) -> Option<Handle> {
        Handle::from_raw(raw).filter(|&h| self.handles.contains(h))
    }

    /// Whether `raw` is a handle the database knows.
    pub fn is_handle(&self, raw: usize) -> bool {
        self.handle(raw).is_some()
    }

    /// Whether `h` is the handle of a loaded image: the only kind that may act as an agent.
    pub fn is_image(&self, h: Handle) -> bool {
        self.interface(h, &r_efi::protocols::loaded_image::PROTOCOL_GUID)
            .is_some()
    }

    fn protocol(&self, h: Handle, guid: &Guid) -> Result<&Interface, Error> {
        let protocols = self.handles.get(h).ok_or(Error::NoSuchHandle)?;
        protocols
            .iter()
            .find(|i| i.guid == *guid)
            .ok_or(Error::NotInstalled)
    }

    fn protocol_mut(&mut self, h: Handle, guid: &Guid) -> Result<&mut Interface, Error> {
        let protocols = self.handles.get_mut(h).ok_or(Error::NoSuchHandle)?;
        protocols
            .iter_mut()
            .find(|i| i.guid == *guid)
            .ok_or(Error::NotInstalled)
    }

    pub fn interface(&self, h: Handle, guid: &Guid) -> Option<*mut c_void> {
        self.protocol(h, guid).ok().map(|i| i.ptr)
    }

    /// The interface of the oldest handle with the protocol (LocateProtocol).
    pub fn first_interface(&self, guid: &Guid) -> Option<*mut c_void> {
        self.handles
            .iter()
            .find_map(|(_, ps)| ps.iter().find(|i| i.guid == *guid).map(|i| i.ptr))
    }

    /// Every handle, oldest first.
    pub fn handles(&self) -> Result<Vec<Handle>, Error> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.handles.len())
            .map_err(|_| Error::OutOfResources)?;
        out.extend(self.handles.keys());
        Ok(out)
    }

    /// Every handle with the protocol, oldest first.
    pub fn handles_with(&self, guid: &Guid) -> Result<Vec<Handle>, Error> {
        let mut out = Vec::new();
        for (h, ps) in self.handles.iter() {
            if ps.iter().any(|i| i.guid == *guid) {
                push(&mut out, h)?;
            }
        }
        Ok(out)
    }

    /// The protocols on `h`, in the order they were installed.
    pub fn protocols(&self, h: Handle) -> Result<Vec<Guid>, Error> {
        let ps = self.handles.get(h).ok_or(Error::NoSuchHandle)?;
        let mut out = Vec::new();
        out.try_reserve_exact(ps.len())
            .map_err(|_| Error::OutOfResources)?;
        out.extend(ps.iter().map(|i| i.guid));
        Ok(out)
    }

    /// Install `guid` on `handle`, or on a new handle when there is none. The handle, and the
    /// events of protocol-notify registrations to signal, which the caller signals after
    /// releasing the database.
    pub fn install(
        &mut self,
        handle: Option<Handle>,
        guid: Guid,
        ptr: *mut c_void,
    ) -> Result<(Handle, Vec<Event>), Error> {
        let h = match handle {
            Some(h) => {
                let ps = self.handles.get(h).ok_or(Error::NoSuchHandle)?;
                if ps.iter().any(|i| i.guid == guid) {
                    return Err(Error::Duplicate);
                }
                h
            }
            None => self.handles.insert(Vec::new())?,
        };
        let ps = self
            .handles
            .get_mut(h)
            .expect("the handle was just found or made");
        let pushed = push(
            ps,
            Interface {
                guid,
                ptr,
                opens: Vec::new(),
            },
        );
        if let Err(e) = pushed {
            // A handle made for this install does not outlive its failure.
            if handle.is_none() {
                self.handles.remove(h);
            }
            return Err(e.into());
        }
        Ok((h, self.notify(h, &guid)))
    }

    /// Queue `h` on every registration for `guid`: their events to signal.
    fn notify(&mut self, h: Handle, guid: &Guid) -> Vec<Event> {
        let mut events = Vec::new();
        self.notifies.for_each_mut(|_, n| {
            // A registration the heap cannot serve misses this handle; the install stands.
            if n.guid == *guid && push(&mut n.pending, h).is_ok() {
                let _ = push(&mut events, n.event);
            }
        });
        events
    }

    /// Remove `guid`'s interface `ptr` from `h`; a handle with no protocols left is gone.
    pub fn uninstall(&mut self, h: Handle, guid: &Guid, ptr: *mut c_void) -> Result<(), Error> {
        let ps = self.handles.get_mut(h).ok_or(Error::NoSuchHandle)?;
        let i = ps
            .iter()
            .position(|i| i.guid == *guid && i.ptr == ptr)
            .ok_or(Error::NotInstalled)?;
        // A protocol opened BY_DRIVER/EXCLUSIVE cannot be removed without the driver letting go;
        // the firmware's own drivers never open that way, so any such open is an image's.
        if ps[i].held() {
            return Err(Error::InUse);
        }
        ps.remove(i);
        if ps.is_empty() {
            self.handles.remove(h);
            self.notifies
                .for_each_mut(|_, n| n.pending.retain(|p| *p != h));
        }
        Ok(())
    }

    /// Replace `guid`'s interface `old` on `h` with `new`: the events of protocol-notify
    /// registrations to signal.
    pub fn reinstall(
        &mut self,
        h: Handle,
        guid: &Guid,
        old: *mut c_void,
        new: *mut c_void,
    ) -> Result<Vec<Event>, Error> {
        let ps = self.handles.get_mut(h).ok_or(Error::NoSuchHandle)?;
        let i = ps
            .iter_mut()
            .find(|i| i.guid == *guid && i.ptr == old)
            .ok_or(Error::NotInstalled)?;
        // The agent holding it BY_DRIVER/EXCLUSIVE would keep using the old interface.
        if i.held() {
            return Err(Error::InUse);
        }
        i.ptr = new;
        Ok(self.notify(h, guid))
    }

    /// OpenProtocol: the interface, recording the open unless it only tests for the protocol.
    pub fn open(
        &mut self,
        h: Handle,
        guid: &Guid,
        agent: usize,
        controller: usize,
        how: OpenAttributes,
    ) -> Result<*mut c_void, Error> {
        // The agent and controller an open names must be handles (edk2's CoreValidateHandle
        // on each; §7.3.9 asks for a valid EFI_HANDLE, not an image), and a child controller
        // is never its own parent.
        if (how.needs_agent() && !self.is_handle(agent))
            || (how.needs_controller() && !self.is_handle(controller))
            || (how == OpenAttributes::ByChildController && controller == h.raw())
        {
            return Err(Error::BadAgent);
        }
        let i = self.protocol_mut(h, guid).map_err(|e| match e {
            Error::NotInstalled => Error::Unsupported,
            e => e,
        })?;
        if how.exclusive()
            && let Some(o) = i.opens.iter().find(|o| o.attributes & HOLDS != 0)
        {
            return Err(if o.agent == agent {
                Error::AlreadyStarted
            } else {
                Error::InUse
            });
        }
        if how != OpenAttributes::TestProtocol {
            let attributes = how.bits();
            match i.opens.iter_mut().find(|o| {
                o.agent == agent && o.controller == controller && o.attributes == attributes
            }) {
                Some(o) => o.count = o.count.saturating_add(1),
                None => push(
                    &mut i.opens,
                    Open {
                        agent,
                        controller,
                        attributes,
                        count: 1,
                    },
                )?,
            }
        }
        Ok(i.ptr)
    }

    /// CloseProtocol: forget every open of `guid` on `h` by `agent` for `controller`.
    pub fn close(
        &mut self,
        h: Handle,
        guid: &Guid,
        agent: usize,
        controller: usize,
    ) -> Result<(), Error> {
        if !self.is_handle(agent) || !(controller == 0 || self.is_handle(controller)) {
            return Err(Error::BadAgent);
        }
        let i = self.protocol_mut(h, guid)?;
        let before = i.opens.len();
        i.opens
            .retain(|o| !(o.agent == agent && o.controller == controller));
        if i.opens.len() == before {
            return Err(Error::NotOpen);
        }
        Ok(())
    }

    /// OpenProtocolInformation: the opens of `guid` on `h`.
    pub fn opens(&self, h: Handle, guid: &Guid) -> Result<Vec<Open>, Error> {
        let i = self.protocol(h, guid)?;
        let mut out = Vec::new();
        out.try_reserve_exact(i.opens.len())
            .map_err(|_| Error::OutOfResources)?;
        out.extend_from_slice(&i.opens);
        Ok(out)
    }

    /// Forget every protocol open held by `agent`: an image that is gone holds nothing, so what
    /// it opened BY_DRIVER no longer blocks uninstalling (edk2's `CoreUnloadAndCloseImage` does
    /// the same walk).
    pub fn close_opens_by(&mut self, agent: usize) {
        self.handles.for_each_mut(|_, ps| {
            for i in ps.iter_mut() {
                i.opens.retain(|o| o.agent != agent);
            }
        });
    }

    /// RegisterProtocolNotify: from now on, every handle that gains `guid` is queued for
    /// LocateHandle(ByRegisterNotify) and `event` is signalled.
    pub fn register_notify(&mut self, guid: Guid, event: Event) -> Result<Registration, Error> {
        Ok(self.notifies.insert(Notify {
            guid,
            event,
            pending: Vec::new(),
        })?)
    }

    /// The next handle queued for registration `raw`, oldest first; each is returned once.
    pub fn next_notified(&mut self, raw: usize) -> Option<Handle> {
        let n = self.notifies.get_mut(Registration::from_raw(raw)?)?;
        (!n.pending.is_empty()).then(|| n.pending.remove(0))
    }

    /// Drop the registrations of a closed event.
    pub fn forget_event(&mut self, event: Event) {
        self.notifies.retain(|n| n.event != event);
    }
}
