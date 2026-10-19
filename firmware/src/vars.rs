// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! UEFI variables: the VMM-provided non-volatile store and a RAM store for volatile variables.
//!
//! The non-volatile store is libkrun's `libkrun,efi-variable-store` window, file-backed by the
//! VMM, in edk2's emulated-NV authenticated format, so a VM keeps its variables across a change
//! of firmware in either direction. A machine without the window gets a RAM store that lasts
//! for the boot.
//!
//! The runtime services run here too, after ExitBootServices: nothing on these paths may use
//! the heap, and both stores live in runtime-services memory. The services' arguments arrive
//! translated (`runtime.rs`); failures are the store's [`Error`], which `runtime.rs` answers as
//! a status.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the stores are mapped from addresses; owning them is the Global step"
)]

pub use cardea_varstore::Status as Error;
use cardea_varstore::{HeaderFormat, Phase, Request, VarStore, VariableInfo, Volatility};
use r_efi::efi::{self, Guid};

use crate::machine::Machine;
use crate::sync::Global;
use crate::{mem, println, runtime};

const VOLATILE_SIZE: usize = 64 * 1024;
const RAM_NV_SIZE: usize = 256 * 1024;
/// The longest variable name the services take, in characters with its NUL.
pub const MAX_NAME: usize = 512;

struct Stores {
    nv: VarStore<'static>,
    volatile: VarStore<'static>,
}

static STORES: Global<Option<Stores>> = Global::new(None);

fn region(kind: u32, size: usize) -> Option<&'static mut [u8]> {
    let base = mem::allocate_pages(
        efi::ALLOCATE_ANY_PAGES,
        kind,
        mem::pages_for(size as u64),
        0,
    )
    .ok()?;
    Some(unsafe { core::slice::from_raw_parts_mut(base as *mut u8, size) })
}

/// The VMM's store window, opened; formatted first when nothing ever wrote it. A window that
/// held a store and no longer parses is left exactly as it is — the OS wrote it, and wiping it
/// would turn one bad byte into a lost BootOrder — and this boot runs on RAM instead.
fn open_window(r: crate::machine::Range) -> Option<VarStore<'static>> {
    let buf = unsafe { core::slice::from_raw_parts_mut(r.base as *mut u8, r.size as usize) };
    match VarStore::open_or_format(buf) {
        Ok((store, formatted)) => {
            if formatted {
                println!("cardea: formatted the VMM's variable store");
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
    let nv = match m.efi_vars {
        Some(r) => open_window(r),
        None => {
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
    STORES.set(Some(Stores { nv, volatile }));
}

/// Volatile variables cannot change once the OS runs. The volatile store refuses runtime
/// writes by itself (it knows it is volatile); this marks it read-only as well, so the
/// ExitBootServices moment is visible in the store even before `runtime::at_runtime` is.
pub fn exit_boot_services() {
    STORES.with(|s| {
        if let Some(s) = s {
            s.volatile.set_read_only(true);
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

/// GetVariable: the variable's attributes and data length, with its data copied into `out` when
/// it fits. Whether it fit, and whether a missing buffer matters, is the caller's to answer: the
/// size and attributes come back first (UEFI 2.10 §8.2.1).
pub fn get(name: &[u16], guid: &[u8; 16], out: Option<&mut [u8]>) -> Result<(u32, usize), Error> {
    let ph = phase();
    STORES.with(|s| {
        let s = s.as_ref().ok_or(Error::NotFound)?;
        let v = s
            .volatile
            .get(name, guid, ph)
            .or_else(|_| s.nv.get(name, guid, ph))?;
        let len = v.data.len();
        if let Some(dst) = out.and_then(|o| o.get_mut(..len)) {
            dst.copy_from_slice(v.data);
        }
        Ok((v.attributes.bits(), len))
    })
}

/// GetNextVariableName: `name` holds the caller's previous name, NUL-terminated, and receives
/// the next one; the answer is that variable's GUID and its name's size with the NUL. A name
/// that does not fit is `BufferTooSmall` with the size it needs.
pub fn next_name(name: &mut [u16], guid: &[u8; 16]) -> Result<([u8; 16], usize), Error> {
    // The caller's previous name must be terminated within its buffer.
    let Some(n) = name.iter().position(|&c| c == 0) else {
        return Err(Error::InvalidParameter);
    };
    let ph = phase();
    STORES.with(|s| {
        let s = s.as_ref().ok_or(Error::NotFound)?;
        let prev = &name[..n];
        // Volatile variables first, then non-volatile ones.
        let v = if prev.is_empty() {
            s.volatile
                .next_variable_name(&[], guid, ph)
                .or_else(|_| s.nv.next_variable_name(&[], guid, ph))
        } else if s.volatile.get(prev, guid, ph).is_ok() {
            match s.volatile.next_variable_name(prev, guid, ph) {
                Err(Error::NotFound) => s.nv.next_variable_name(&[], guid, ph),
                r => r,
            }
        } else {
            s.nv.next_variable_name(prev, guid, ph)
        }?;
        v.name.copy_with_nul(name)?;
        Ok((v.guid, v.name.size_with_nul()))
    })
}

/// SetVariable.
pub fn set(name: &[u16], guid: &[u8; 16], attrs: u32, data: &[u8]) -> Result<(), Error> {
    write_units(name, guid, attrs, data)
}

fn write_units(n: &[u16], g: &[u8; 16], attrs: u32, bytes: &[u8]) -> Result<(), Error> {
    let request = Request::decode(attrs)?;
    let ph = phase();
    STORES.with(|s| {
        let s = s.as_mut().ok_or(Error::NotFound)?;
        let deleting = request.attributes.is_none() || (bytes.is_empty() && !request.append);
        // A variable lives in one store: a delete goes where it is, and a change of
        // volatility is refused, as the variable's attributes must match.
        let in_volatile = s.volatile.get(n, g, Phase::BootServices).is_ok();
        let in_nv = s.nv.get(n, g, Phase::BootServices).is_ok();
        if deleting {
            if in_volatile {
                s.volatile.set(n, g, request, bytes, ph)
            } else {
                s.nv.set(n, g, request, bytes, ph)
            }
        } else if request.attributes.is_some_and(|a| a.non_volatile) {
            if in_volatile {
                Err(Error::InvalidParameter)
            } else {
                s.nv.set(n, g, request, bytes, ph)
            }
        } else if in_nv {
            Err(Error::InvalidParameter)
        } else {
            s.volatile.set(n, g, request, bytes, ph)
        }
    })
}

/// QueryVariableInfo, for the store `attrs` names.
pub fn query_info(attrs: u32) -> Result<VariableInfo, Error> {
    let ph = phase();
    STORES.with(|s| {
        let s = s.as_ref().ok_or(Error::Unsupported)?;
        let store = if attrs & efi::VARIABLE_NON_VOLATILE != 0 {
            &s.nv
        } else {
            &s.volatile
        };
        store.query_info(attrs, ph)
    })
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
    let g = guid_bytes(guid);
    STORES.with(|s| {
        let s = s.as_ref()?;
        let v = s
            .volatile
            .get(&buf[..n], &g, Phase::BootServices)
            .or_else(|_| s.nv.get(&buf[..n], &g, Phase::BootServices))
            .ok()?;
        Some(v.data.to_vec())
    })
}

pub fn write(name: &str, guid: &Guid, attrs: u32, data: &[u8]) -> Result<(), Error> {
    let mut buf = [0u16; 64];
    let Some(n) = units(name, &mut buf) else {
        return Err(Error::InvalidParameter);
    };
    write_units(&buf[..n], &guid_bytes(guid), attrs, data)
}

pub fn delete(name: &str, guid: &Guid) {
    let _ = write(name, guid, 0, &[]);
}
