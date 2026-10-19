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
//! the heap, and both stores live in runtime-services memory.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use core::ffi::c_void;

use cardea_varstore::{HeaderFormat, Phase, Request, VarStore, Volatility};
use r_efi::efi::{self, Guid, Status};

use crate::machine::Machine;
use crate::sync::Global;
use crate::{mem, println, runtime};

const VOLATILE_SIZE: usize = 64 * 1024;
const RAM_NV_SIZE: usize = 256 * 1024;
const MAX_NAME: usize = 512;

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

fn status(e: cardea_varstore::Status) -> Status {
    Status::from_usize(e.efi_status())
}

fn guid_bytes(g: &Guid) -> [u8; 16] {
    *g.as_bytes()
}

/// A NUL-terminated name, without the NUL; None if it is unterminated within MAX_NAME.
unsafe fn name<'a>(p: *const u16) -> Option<&'a [u16]> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
        if n >= MAX_NAME {
            return None;
        }
    }
    Some(unsafe { core::slice::from_raw_parts(p, n) })
}

pub unsafe fn get(
    name_p: *mut u16,
    guid: *mut Guid,
    attrs: *mut u32,
    size: *mut usize,
    data: *mut c_void,
) -> Status {
    let Some(n) = (unsafe { name(name_p) }) else {
        return Status::INVALID_PARAMETER;
    };
    if guid.is_null() || size.is_null() || n.is_empty() {
        return Status::INVALID_PARAMETER;
    }
    let g = guid_bytes(unsafe { &*guid });
    let have = unsafe { *size };
    let ph = phase();
    let r = STORES.with(|s| {
        let s = s.as_ref()?;
        let v = s.volatile.get(n, &g, ph).or_else(|_| s.nv.get(n, &g, ph));
        Some(v.map(|v| {
            let len = v.data.len();
            if len <= have && !(len > 0 && data.is_null()) {
                unsafe { core::ptr::copy_nonoverlapping(v.data.as_ptr(), data as *mut u8, len) };
            }
            (v.attributes.bits(), len)
        }))
    });
    match r {
        None => Status::NOT_FOUND,
        Some(Err(e)) => status(e),
        Some(Ok((a, len))) => unsafe {
            *size = len;
            // The attributes come back with BUFFER_TOO_SMALL too (UEFI 2.10 §8.2.1).
            if !attrs.is_null() {
                *attrs = a;
            }
            if len > have {
                return Status::BUFFER_TOO_SMALL;
            }
            if len > 0 && data.is_null() {
                return Status::INVALID_PARAMETER;
            }
            Status::SUCCESS
        },
    }
}

pub unsafe fn next_name(size: *mut usize, name_p: *mut u16, guid: *mut Guid) -> Status {
    if size.is_null() || name_p.is_null() || guid.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let cap = unsafe { *size } / 2;
    // The caller's previous name must be terminated within its buffer.
    let Some(prev) = (0..cap)
        .position(|i| unsafe { *name_p.add(i) } == 0)
        .map(|n| unsafe { core::slice::from_raw_parts(name_p, n) })
    else {
        return Status::INVALID_PARAMETER;
    };
    let g = guid_bytes(unsafe { &*guid });
    let ph = phase();
    STORES.with(|s| {
        let Some(s) = s.as_ref() else {
            return Status::NOT_FOUND;
        };
        // Volatile variables first, then non-volatile ones.
        let next = if prev.is_empty() {
            s.volatile
                .next_variable_name(&[], &g, ph)
                .or_else(|_| s.nv.next_variable_name(&[], &g, ph))
        } else if s.volatile.get(prev, &g, ph).is_ok() {
            match s.volatile.next_variable_name(prev, &g, ph) {
                Err(cardea_varstore::Status::NotFound) => s.nv.next_variable_name(&[], &g, ph),
                r => r,
            }
        } else {
            s.nv.next_variable_name(prev, &g, ph)
        };
        let v = match next {
            Ok(v) => v,
            Err(e) => return status(e),
        };
        let out = unsafe { core::slice::from_raw_parts_mut(name_p, cap) };
        match v.name.copy_with_nul(out) {
            Ok(_) => {
                unsafe {
                    *(guid as *mut [u8; 16]) = v.guid;
                    *size = v.name.size_with_nul();
                }
                Status::SUCCESS
            }
            Err(e) => {
                if let cardea_varstore::Status::BufferTooSmall(n) = e {
                    unsafe { *size = n };
                }
                status(e)
            }
        }
    })
}

pub unsafe fn set(
    name_p: *mut u16,
    guid: *mut Guid,
    attrs: u32,
    size: usize,
    data: *mut c_void,
) -> Status {
    let Some(n) = (unsafe { name(name_p) }) else {
        return Status::INVALID_PARAMETER;
    };
    if guid.is_null() || n.is_empty() || (size > 0 && data.is_null()) {
        return Status::INVALID_PARAMETER;
    }
    let g = guid_bytes(unsafe { &*guid });
    let bytes = if size == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(data as *const u8, size) }
    };
    write_units(n, &g, attrs, bytes)
}

fn write_units(n: &[u16], g: &[u8; 16], attrs: u32, bytes: &[u8]) -> Status {
    let request = match Request::decode(attrs) {
        Ok(r) => r,
        Err(e) => return status(e),
    };
    let ph = phase();
    STORES.with(|s| {
        let Some(s) = s.as_mut() else {
            return Status::NOT_FOUND;
        };
        let deleting = request.attributes.is_none() || (bytes.is_empty() && !request.append);
        // A variable lives in one store: a delete goes where it is, and a change of
        // volatility is refused, as the variable's attributes must match.
        let in_volatile = s.volatile.get(n, g, Phase::BootServices).is_ok();
        let in_nv = s.nv.get(n, g, Phase::BootServices).is_ok();
        let r = if deleting {
            if in_volatile {
                s.volatile.set(n, g, request, bytes, ph)
            } else {
                s.nv.set(n, g, request, bytes, ph)
            }
        } else if request.attributes.is_some_and(|a| a.non_volatile) {
            if in_volatile {
                Err(cardea_varstore::Status::InvalidParameter)
            } else {
                s.nv.set(n, g, request, bytes, ph)
            }
        } else if in_nv {
            Err(cardea_varstore::Status::InvalidParameter)
        } else {
            s.volatile.set(n, g, request, bytes, ph)
        };
        match r {
            Ok(()) => Status::SUCCESS,
            Err(e) => status(e),
        }
    })
}

pub unsafe fn query_info(
    attrs: u32,
    max: *mut u64,
    remaining: *mut u64,
    max_var: *mut u64,
) -> Status {
    if max.is_null() || remaining.is_null() || max_var.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let ph = phase();
    STORES.with(|s| {
        let Some(s) = s.as_ref() else {
            return Status::UNSUPPORTED;
        };
        let store = if attrs & efi::VARIABLE_NON_VOLATILE != 0 {
            &s.nv
        } else {
            &s.volatile
        };
        match store.query_info(attrs, ph) {
            Ok(i) => {
                unsafe {
                    *max = i.maximum_variable_storage_size;
                    *remaining = i.remaining_variable_storage_size;
                    *max_var = i.maximum_variable_size;
                }
                Status::SUCCESS
            }
            Err(e) => status(e),
        }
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

pub fn write(name: &str, guid: &Guid, attrs: u32, data: &[u8]) -> Status {
    let mut buf = [0u16; 64];
    let Some(n) = units(name, &mut buf) else {
        return Status::INVALID_PARAMETER;
    };
    write_units(&buf[..n], &guid_bytes(guid), attrs, data)
}

pub fn delete(name: &str, guid: &Guid) {
    let _ = write(name, guid, 0, &[]);
}
