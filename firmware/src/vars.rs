// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! UEFI variables: the VMM-provided non-volatile store and a RAM store for volatile variables.
//!
//! The non-volatile store is libkrun's `libkrun,efi-variable-store` window, file-backed by the
//! VMM, in edk2's emulated-NV authenticated format, so a VM keeps its variables across a change
//! of firmware in either direction. The store takes half the window; the other half makes its
//! compaction crash-safe (`cardea-varstore`). A machine without the window gets a RAM store that lasts
//! for the boot.
//!
//! The runtime services run here too, after ExitBootServices: nothing on these paths may use
//! the heap, and both stores live in runtime-services memory. The services' arguments arrive
//! translated (`runtime.rs`); failures are the store's [`Error`], which `runtime.rs` answers as
//! a status.

#![forbid(unsafe_code)]

pub use cardea_varstore::Status as Error;
use cardea_varstore::{HeaderFormat, Opened, Phase, Stores, VarStore, VariableInfo, Volatility};
use r_efi::efi::{self, Guid};

use crate::machine::Machine;
use crate::sync::Global;
use crate::{mem, println, runtime};

const VOLATILE_SIZE: usize = 64 * 1024;
const RAM_NV_SIZE: usize = 256 * 1024;
/// The longest variable name the services take, in characters with its NUL.
pub const MAX_NAME: usize = 512;

static STORES: Global<Option<Stores<'static>>> = Global::new(None);

/// The VMM's store window, claimed when the memory map took it.
static WINDOW: Global<Option<mem::Window>> = Global::new(None);

pub fn give_window(w: mem::Window) {
    WINDOW.set(Some(w));
}

fn region(kind: u32, size: usize) -> Option<&'static mut [u8]> {
    let pages = mem::Pages::any(kind, mem::pages_for(size as u64)).ok()?;
    Some(&mut pages.into_static()[..size])
}

/// The VMM's store window, opened; formatted first when nothing ever wrote it. A window that
/// held a store and no longer parses is left exactly as it is — the OS wrote it, and wiping it
/// would turn one bad byte into a lost BootOrder — and this boot runs on RAM instead.
fn open_window(w: mem::Window) -> Option<VarStore<'static>> {
    match VarStore::open_or_format(w.into_static()) {
        Ok((store, opened)) => {
            match opened {
                Opened::Store => {}
                Opened::Formatted => println!("cardea: formatted the VMM's variable store"),
                Opened::Halved => {
                    println!("cardea: moved the VMM's variable store into half its window")
                }
                Opened::Recovered => {
                    println!("cardea: finished an interrupted compaction of the variable store")
                }
                Opened::Unsplit => println!(
                    "cardea: the VMM's variable store cannot be halved: compacting it is not crash-safe"
                ),
            }
            Some(store)
        }
        Err(e) => {
            println!(
                "cardea: the VMM's variable store {e}: left untouched; variables last for this boot"
            );
            None
        }
    }
}

pub fn init(m: &Machine) {
    let nv = match (WINDOW.with(Option::take), m.efi_vars) {
        (Some(w), _) => open_window(w),
        // `init_memory` named why the map did not take it.
        (None, Some(_)) => {
            println!("cardea: variables last for this boot");
            None
        }
        (None, None) => {
            println!("cardea: no variable store from the VMM; variables last for this boot");
            None
        }
    };
    let nv = match nv {
        Some(s) => s,
        None => {
            let ram = region(efi::RUNTIME_SERVICES_DATA, RAM_NV_SIZE).and_then(|b| {
                VarStore::format(b, HeaderFormat::Authenticated, Volatility::NonVolatile).ok()
            });
            let Some(s) = ram else {
                println!("cardea: no memory for a variable store");
                runtime::withdraw_variable_services();
                return;
            };
            s
        }
    };
    let Some(vbuf) = region(efi::RUNTIME_SERVICES_DATA, VOLATILE_SIZE) else {
        runtime::withdraw_variable_services();
        return;
    };
    let Ok(volatile) = VarStore::format(vbuf, HeaderFormat::Authenticated, Volatility::Volatile)
    else {
        runtime::withdraw_variable_services();
        return;
    };
    STORES.set(Some(Stores::new(nv, volatile)));
}

/// Volatile variables cannot change once the OS runs; the store knows from now on, even before
/// `runtime::at_runtime` does.
pub fn exit_boot_services() {
    STORES.with(|s| {
        if let Some(s) = s {
            s.exit_boot_services();
        }
    });
}

fn phase() -> Phase {
    if runtime::at_runtime() {
        Phase::Runtime
    } else {
        Phase::BootServices
    }
}

fn guid_bytes(g: &Guid) -> [u8; 16] {
    *g.as_bytes()
}

/// GetVariable (`Stores::get`).
pub fn get(name: &[u16], guid: &[u8; 16], out: Option<&mut [u8]>) -> Result<(u32, usize), Error> {
    let ph = phase();
    STORES.with(|s| s.as_ref().ok_or(Error::NotFound)?.get(name, guid, out, ph))
}

/// GetNextVariableName (`Stores::next_name`).
pub fn next_name(name: &mut [u16], guid: &[u8; 16]) -> Result<([u8; 16], usize), Error> {
    let ph = phase();
    STORES.with(|s| s.as_ref().ok_or(Error::NotFound)?.next_name(name, guid, ph))
}

/// SetVariable (`Stores::set`).
pub fn set(name: &[u16], guid: &[u8; 16], attrs: u32, data: &[u8]) -> Result<(), Error> {
    let ph = phase();
    STORES.with(|s| {
        s.as_mut()
            .ok_or(Error::NotFound)?
            .set(name, guid, attrs, data, ph)
    })
}

/// QueryVariableInfo, for the store `attrs` names.
pub fn query_info(attrs: u32) -> Result<VariableInfo, Error> {
    let ph = phase();
    STORES.with(|s| s.as_ref().ok_or(Error::Unsupported)?.query_info(attrs, ph))
}

fn units(name: &str, out: &mut [u16; 64]) -> Option<usize> {
    let mut n = 0;
    for c in name.encode_utf16() {
        *out.get_mut(n)? = c;
        n += 1;
    }
    Some(n)
}

/// A variable's data, for the firmware itself (boot services only).
pub fn read(name: &str, guid: &Guid) -> Option<alloc::vec::Vec<u8>> {
    let mut buf = [0u16; 64];
    let n = units(name, &mut buf)?;
    read16(&buf[..n], guid)
}

/// [`read`] for a name in UTF-16, without its NUL.
#[expect(
    clippy::disallowed_methods,
    reason = "boot-time: read by the measurements, the boot manager and the monotonic counter, \
              never inside an image's call; a variable must not read as absent for want of memory"
)]
pub fn read16(name: &[u16], guid: &Guid) -> Option<alloc::vec::Vec<u8>> {
    let g = guid_bytes(guid);
    STORES.with(|s| {
        let v = s.as_ref()?.variable(name, &g, Phase::BootServices).ok()?;
        Some(v.data.to_vec())
    })
}

/// A variable written by the firmware itself (`Stores::set_own`).
pub fn write(name: &str, guid: &Guid, attrs: u32, data: &[u8]) -> Result<(), Error> {
    let mut buf = [0u16; 64];
    let Some(n) = units(name, &mut buf) else {
        return Err(Error::InvalidParameter);
    };
    let ph = phase();
    STORES.with(|s| {
        s.as_mut()
            .ok_or(Error::NotFound)?
            .set_own(&buf[..n], &guid_bytes(guid), attrs, data, ph)
    })
}

pub fn delete(name: &str, guid: &Guid) {
    let _ = write(name, guid, 0, &[]);
}
