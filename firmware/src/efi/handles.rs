// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3).
//!
//! Handles are kept in creation order, which is the order LocateHandle reports them in: boot
//! loaders enumerate disks that way, so it must be stable.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Guid, Handle};

use crate::sync::Global;

/// What the database refuses, in the words of UEFI 2.10 §7.3; the boot-services table turns
/// each into its status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a handle the database knows.
    NoSuchHandle,
    /// The handle already has the protocol (InstallProtocolInterface).
    Duplicate,
    /// The handle does not have the protocol, or not with that interface.
    NotInstalled,
    /// The protocol is held open BY_DRIVER or EXCLUSIVE by an image that has not let go.
    InUse,
    OutOfResources,
}

#[derive(Clone, Copy)]
pub struct Open {
    pub agent: Handle,
    pub controller: Handle,
    pub attributes: u32,
    pub count: u32,
}

pub struct Interface {
    pub guid: Guid,
    pub ptr: *mut c_void,
    pub opens: Vec<Open>,
}

impl Interface {
    /// Whether an image holds the protocol in a way that blocks its removal.
    pub fn held(&self) -> bool {
        self.opens.iter().any(|o| {
            o.attributes & (efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE) != 0
        })
    }
}

pub struct HandleEntry {
    pub handle: Handle,
    pub protocols: Vec<Interface>,
}

pub struct Notify {
    pub guid: Guid,
    pub event: efi::Event,
    /// The registration token handed out by RegisterProtocolNotify.
    pub key: *mut c_void,
    /// Handles that gained the protocol and were not yet returned by LocateHandle(ByRegisterNotify).
    pub pending: Vec<Handle>,
}

#[derive(Default)]
pub struct Database {
    pub handles: Vec<HandleEntry>,
    pub notifies: Vec<Notify>,
    /// The last handle value given out; see `new_handle`.
    last: usize,
}

pub static DB: Global<Database> = Global::new(Database {
    handles: Vec::new(),
    notifies: Vec::new(),
    last: 0,
});

/// Grow a vector by one, answering `OutOfResources` rather than aborting when the heap is
/// exhausted (an image can drain it with AllocatePages, legitimately).
pub fn push<T>(v: &mut Vec<T>, x: T) -> Result<(), Error> {
    v.try_reserve(1).map_err(|_| Error::OutOfResources)?;
    v.push(x);
    Ok(())
}

impl Database {
    /// A handle is a value that was never a handle before and is never reused, so a stale one
    /// an image kept fails on its own: a counter stepping by the alignment of a pointer,
    /// starting above null. It is not an address and nothing dereferences it.
    fn new_handle(&mut self) -> Handle {
        self.last += 8;
        self.last as Handle
    }

    /// A RegisterProtocolNotify token: the same counter, so it is never a handle either.
    pub fn new_key(&mut self) -> *mut c_void {
        self.new_handle()
    }

    pub fn find(&self, h: Handle) -> Option<&HandleEntry> {
        self.handles.iter().find(|e| e.handle == h)
    }

    pub fn find_mut(&mut self, h: Handle) -> Option<&mut HandleEntry> {
        self.handles.iter_mut().find(|e| e.handle == h)
    }

    pub fn interface(&self, h: Handle, guid: &Guid) -> Option<*mut c_void> {
        self.find(h)?
            .protocols
            .iter()
            .find(|i| i.guid == *guid)
            .map(|i| i.ptr)
    }

    pub fn handles_with(&self, guid: &Guid) -> Result<Vec<Handle>, Error> {
        let mut out = Vec::new();
        for e in &self.handles {
            if e.protocols.iter().any(|i| i.guid == *guid) {
                push(&mut out, e.handle)?;
            }
        }
        Ok(out)
    }

    pub fn is_handle(&self, h: Handle) -> bool {
        !h.is_null() && self.find(h).is_some()
    }

    /// Whether `h` is the handle of a loaded image: the only kind that may act as an agent.
    pub fn is_image(&self, h: Handle) -> bool {
        self.interface(h, &r_efi::protocols::loaded_image::PROTOCOL_GUID)
            .is_some()
    }
}

/// Install `guid` on `*handle` (a new handle when null). Returns the events of protocol-notify
/// registrations to signal, which the caller signals after releasing the database.
pub fn install(
    handle: &mut Handle,
    guid: Guid,
    ptr: *mut c_void,
) -> Result<Vec<efi::Event>, Error> {
    DB.with(|db| {
        let fresh = handle.is_null();
        if fresh {
            db.handles
                .try_reserve(1)
                .map_err(|_| Error::OutOfResources)?;
            let h = db.new_handle();
            db.handles.push(HandleEntry {
                handle: h,
                protocols: Vec::new(),
            });
            *handle = h;
        }
        let h = *handle;
        let entry = db.find_mut(h).ok_or(Error::NoSuchHandle)?;
        if entry.protocols.iter().any(|i| i.guid == guid) {
            return Err(Error::Duplicate);
        }
        let r = push(
            &mut entry.protocols,
            Interface {
                guid,
                ptr,
                opens: Vec::new(),
            },
        );
        if let Err(e) = r {
            if fresh {
                db.handles.pop();
                *handle = core::ptr::null_mut();
            }
            return Err(e);
        }
        let mut events = Vec::new();
        for n in db.notifies.iter_mut().filter(|n| n.guid == guid) {
            // A registration the heap cannot serve misses this handle; the install stands.
            if push(&mut n.pending, h).is_ok() {
                let _ = push(&mut events, n.event);
            }
        }
        Ok(events)
    })
}

pub fn uninstall(h: Handle, guid: &Guid, ptr: *mut c_void) -> Result<(), Error> {
    DB.with(|db| {
        let entry = db.find_mut(h).ok_or(Error::NoSuchHandle)?;
        let i = entry
            .protocols
            .iter()
            .position(|i| i.guid == *guid && i.ptr == ptr)
            .ok_or(Error::NotInstalled)?;
        // A protocol opened BY_DRIVER/EXCLUSIVE cannot be removed without the driver letting go;
        // the firmware's own drivers never open that way, so any such open is an image's.
        if entry.protocols[i].held() {
            return Err(Error::InUse);
        }
        entry.protocols.remove(i);
        if entry.protocols.is_empty() {
            let pos = db.handles.iter().position(|e| e.handle == h).unwrap_or(0);
            let gone = db.handles.remove(pos);
            for n in db.notifies.iter_mut() {
                n.pending.retain(|p| *p != gone.handle);
            }
            // The handle value is never reused: an image may still compare against it.
        }
        Ok(())
    })
}

pub fn reinstall(
    h: Handle,
    guid: &Guid,
    old: *mut c_void,
    new: *mut c_void,
) -> Result<Vec<efi::Event>, Error> {
    DB.with(|db| {
        let entry = db.find_mut(h).ok_or(Error::NoSuchHandle)?;
        let i = entry
            .protocols
            .iter_mut()
            .find(|i| i.guid == *guid && i.ptr == old)
            .ok_or(Error::NotInstalled)?;
        // The consumer holding it BY_DRIVER/EXCLUSIVE would keep using the old interface.
        if i.held() {
            return Err(Error::InUse);
        }
        i.ptr = new;
        let mut events = Vec::new();
        for n in db.notifies.iter_mut().filter(|n| n.guid == *guid) {
            if push(&mut n.pending, h).is_ok() {
                let _ = push(&mut events, n.event);
            }
        }
        Ok(events)
    })
}

/// Forget every protocol open held by `agent`: an image that is gone holds nothing, so what it
/// opened BY_DRIVER no longer blocks uninstalling (edk2's `CoreUnloadAndCloseImage` does the
/// same walk).
pub fn close_opens_by(agent: Handle) {
    DB.with(|db| {
        for e in db.handles.iter_mut() {
            for i in e.protocols.iter_mut() {
                i.opens.retain(|o| o.agent != agent);
            }
        }
    });
}

pub fn interface(h: Handle, guid: &Guid) -> Option<*mut c_void> {
    DB.with(|db| db.interface(h, guid))
}

/// Every handle with the protocol; an exhausted heap reads as none.
pub fn handles_with(guid: &Guid) -> Vec<Handle> {
    DB.with(|db| db.handles_with(guid).unwrap_or_default())
}

/// Convenience for the firmware's own drivers: install several protocols on one handle.
pub fn install_many(handle: &mut Handle, protocols: &[(Guid, *mut c_void)]) -> Result<(), Error> {
    for &(guid, ptr) in protocols {
        let events = install(handle, guid, ptr)?;
        for e in events {
            crate::efi::events::signal(e);
        }
    }
    Ok(())
}
