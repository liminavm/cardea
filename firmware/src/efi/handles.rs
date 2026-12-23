// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3): `cardea-handles`'s, and the translation
//! between its keys and the `EFI_HANDLE`s images hold.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

pub use cardea_handles::db::{Error, MAX_PAIRS, Pair, Pairs};
pub use cardea_handles::{Database, Key, OpenAttributes};
use r_efi::efi::{Guid, Handle};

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

pub fn is_handle(h: Handle) -> bool {
    DB.with(|db| db.is_handle(h.addr()))
}

/// Install `pairs` on `*handle` (a new handle when null), all or none. Returns the events of
/// protocol-notify registrations to signal, which the caller signals after releasing the database.
pub fn install(handle: &mut Handle, pairs: &[Pair]) -> Result<Vec<cardea_handles::Event>, Error> {
    let existing = if handle.is_null() {
        None
    } else {
        Some(key(*handle).ok_or(Error::NoSuchHandle)?)
    };
    let (h, evs) = DB.with(|db| db.install_many(existing, pairs))?;
    *handle = h.map_or(null_mut(), self::handle);
    Ok(evs)
}

/// Remove `pairs` from `h`, all or none.
pub fn uninstall(h: Handle, pairs: &[Pair]) -> Result<(), Error> {
    let h = key(h).ok_or(Error::NoSuchHandle)?;
    DB.with(|db| db.uninstall_many(h, pairs))
}

pub fn reinstall(
    h: Handle,
    guid: &Guid,
    old: *mut c_void,
    new: *mut c_void,
) -> Result<Vec<cardea_handles::Event>, Error> {
    let h = key(h).ok_or(Error::NoSuchHandle)?;
    DB.with(|db| db.reinstall(h, guid, old, new))
}

/// Forget every protocol open held by `agent`, an image that is gone.
pub fn close_opens_by(agent: Handle) {
    DB.with(|db| db.close_opens_by(agent.addr()));
}

pub fn interface(h: Handle, guid: &Guid) -> Option<*mut c_void> {
    let h = key(h)?;
    DB.with(|db| db.interface(h, guid))
}

/// [`install`] for the firmware's own drivers, signalling the events too.
pub fn install_many(handle: &mut Handle, pairs: &[Pair]) -> Result<(), Error> {
    for e in install(handle, pairs)? {
        events::signal(events::event(e));
    }
    Ok(())
}
