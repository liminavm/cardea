// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3): `cardea-handles`'s, and the translation
//! between its keys and the `EFI_HANDLE`s images hold.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ffi::c_void;

pub use cardea_handles::db::Error;
pub use cardea_handles::{Database, Key, OpenAttributes};
use r_efi::efi::{self, Guid, Handle};

use crate::efi::events;
use crate::sync::Global;

pub static DB: Global<Database> = Global::new(Database::new());

/// The key `h` is, if it is shaped as a handle; whether it names one is the database's to say.
pub fn key(h: Handle) -> Option<cardea_handles::Handle> {
    cardea_handles::Handle::from_raw(h.addr())
}

/// The `EFI_HANDLE` an image is given for a key: a value, never dereferenced.
pub fn handle(k: cardea_handles::Handle) -> Handle {
    core::ptr::without_provenance_mut(k.raw())
}

/// Grow a vector by one, answering `OutOfResources` rather than aborting when the heap is
/// exhausted.
pub fn push<T>(v: &mut Vec<T>, x: T) -> Result<(), Error> {
    cardea_handles::push(v, x).map_err(Error::from)
}

pub fn is_handle(h: Handle) -> bool {
    DB.with(|db| db.is_handle(h.addr()))
}

/// Install `guid` on `*handle` (a new handle when null). Returns the events of protocol-notify
/// registrations to signal, which the caller signals after releasing the database.
pub fn install(
    handle: &mut Handle,
    guid: Guid,
    ptr: *mut c_void,
) -> Result<Vec<efi::Event>, Error> {
    let existing = if handle.is_null() {
        None
    } else {
        Some(key(*handle).ok_or(Error::NoSuchHandle)?)
    };
    let (h, evs) = DB.with(|db| db.install(existing, guid, ptr))?;
    *handle = self::handle(h);
    Ok(evs.into_iter().map(events::event).collect())
}

pub fn uninstall(h: Handle, guid: &Guid, ptr: *mut c_void) -> Result<(), Error> {
    let h = key(h).ok_or(Error::NoSuchHandle)?;
    DB.with(|db| db.uninstall(h, guid, ptr))
}

pub fn reinstall(
    h: Handle,
    guid: &Guid,
    old: *mut c_void,
    new: *mut c_void,
) -> Result<Vec<efi::Event>, Error> {
    let h = key(h).ok_or(Error::NoSuchHandle)?;
    let evs = DB.with(|db| db.reinstall(h, guid, old, new))?;
    Ok(evs.into_iter().map(events::event).collect())
}

/// Forget every protocol open held by `agent`, an image that is gone.
pub fn close_opens_by(agent: Handle) {
    DB.with(|db| db.close_opens_by(agent.addr()));
}

pub fn interface(h: Handle, guid: &Guid) -> Option<*mut c_void> {
    let h = key(h)?;
    DB.with(|db| db.interface(h, guid))
}

/// Every handle with the protocol, oldest first; an exhausted heap reads as none.
pub fn handles_with(guid: &Guid) -> Vec<Handle> {
    DB.with(|db| db.handles_with(guid))
        .map(|v| v.into_iter().map(handle).collect())
        .unwrap_or_default()
}

/// Convenience for the firmware's own drivers: install several protocols on one handle.
pub fn install_many(handle: &mut Handle, protocols: &[(Guid, *mut c_void)]) -> Result<(), Error> {
    for &(guid, ptr) in protocols {
        let evs = install(handle, guid, ptr)?;
        for e in evs {
            events::signal(e);
        }
    }
    Ok(())
}
