// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3).
//!
//! Handles are kept in creation order, which is the order LocateHandle reports them in: boot
//! loaders enumerate disks that way, so it must be stable.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{self, Guid, Handle, Status};

use crate::sync::Global;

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
}

pub static DB: Global<Database> = Global::new(Database {
    handles: Vec::new(),
    notifies: Vec::new(),
});

/// A handle is the address of a small allocation that lives as long as the handle: unique,
/// non-null and never reused while valid.
fn new_handle() -> Handle {
    Box::into_raw(Box::new(0u64)) as Handle
}

impl Database {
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

    pub fn handles_with(&self, guid: &Guid) -> Vec<Handle> {
        self.handles
            .iter()
            .filter(|e| e.protocols.iter().any(|i| i.guid == *guid))
            .map(|e| e.handle)
            .collect()
    }

    pub fn is_handle(&self, h: Handle) -> bool {
        !h.is_null() && self.find(h).is_some()
    }
}

/// Install `guid` on `*handle` (a new handle when null). Returns the events of protocol-notify
/// registrations to signal, which the caller signals after releasing the database.
pub fn install(
    handle: &mut Handle,
    guid: Guid,
    ptr: *mut c_void,
) -> Result<Vec<efi::Event>, Status> {
    DB.with(|db| {
        if handle.is_null() {
            let h = new_handle();
            db.handles.push(HandleEntry {
                handle: h,
                protocols: Vec::new(),
            });
            *handle = h;
        }
        let h = *handle;
        let entry = db.find_mut(h).ok_or(Status::INVALID_PARAMETER)?;
        if entry.protocols.iter().any(|i| i.guid == guid) {
            return Err(Status::INVALID_PARAMETER);
        }
        entry.protocols.push(Interface {
            guid,
            ptr,
            opens: Vec::new(),
        });
        let mut events = Vec::new();
        for n in db.notifies.iter_mut().filter(|n| n.guid == guid) {
            n.pending.push(h);
            events.push(n.event);
        }
        Ok(events)
    })
}

pub fn uninstall(h: Handle, guid: &Guid, ptr: *mut c_void) -> Result<(), Status> {
    DB.with(|db| {
        let entry = db.find_mut(h).ok_or(Status::INVALID_PARAMETER)?;
        let i = entry
            .protocols
            .iter()
            .position(|i| i.guid == *guid && i.ptr == ptr)
            .ok_or(Status::NOT_FOUND)?;
        // A protocol opened BY_DRIVER/EXCLUSIVE cannot be removed without the driver letting go;
        // the firmware's own drivers never open that way, so any such open is an image's.
        if entry.protocols[i].opens.iter().any(|o| {
            o.attributes & (efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE) != 0
        }) {
            return Err(Status::ACCESS_DENIED);
        }
        entry.protocols.remove(i);
        if entry.protocols.is_empty() {
            let pos = db.handles.iter().position(|e| e.handle == h).unwrap_or(0);
            let gone = db.handles.remove(pos);
            for n in db.notifies.iter_mut() {
                n.pending.retain(|p| *p != gone.handle);
            }
            // The handle token is deliberately leaked: an image may still compare against it.
        }
        Ok(())
    })
}

pub fn reinstall(
    h: Handle,
    guid: &Guid,
    old: *mut c_void,
    new: *mut c_void,
) -> Result<Vec<efi::Event>, Status> {
    DB.with(|db| {
        let entry = db.find_mut(h).ok_or(Status::INVALID_PARAMETER)?;
        let i = entry
            .protocols
            .iter_mut()
            .find(|i| i.guid == *guid && i.ptr == old)
            .ok_or(Status::NOT_FOUND)?;
        i.ptr = new;
        let mut events = Vec::new();
        for n in db.notifies.iter_mut().filter(|n| n.guid == *guid) {
            n.pending.push(h);
            events.push(n.event);
        }
        Ok(events)
    })
}

pub fn interface(h: Handle, guid: &Guid) -> Option<*mut c_void> {
    DB.with(|db| db.interface(h, guid))
}

pub fn handles_with(guid: &Guid) -> Vec<Handle> {
    DB.with(|db| db.handles_with(guid))
}

/// Convenience for the firmware's own drivers: install several protocols on one handle.
pub fn install_many(handle: &mut Handle, protocols: &[(Guid, *mut c_void)]) -> Result<(), Status> {
    for &(guid, ptr) in protocols {
        let events = install(handle, guid, ptr)?;
        for e in events {
            crate::efi::events::signal(e);
        }
    }
    Ok(())
}
