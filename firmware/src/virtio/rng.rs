// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-rng (virtio 1.2 §5.4) as EFI_RNG_PROTOCOL's raw algorithm: the kernel's EFI stub seeds
//! KASLR and the RNG from it.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{Handle, Status};
use r_efi::protocols::{device_path as dp, rng};

use super::{Buf, Queue, Transport};
use crate::efi::devpath::DevicePath;
use crate::efi::handles;
use crate::sync::Global;

#[repr(C)]
struct Rng {
    proto: rng::Protocol,
    path: DevicePath,
}

static QUEUE: Global<Option<Queue>> = Global::new(None);

unsafe extern "efiapi" fn get_info(
    _this: *mut rng::Protocol,
    size: *mut usize,
    list: *mut rng::Algorithm,
) -> Status {
    if size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let need = core::mem::size_of::<rng::Algorithm>();
    // SAFETY: non-null; the caller's word for the rest.
    let have = unsafe { *size };
    unsafe { *size = need };
    if have < need {
        return Status::BUFFER_TOO_SMALL;
    }
    if list.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: non-null and at least `need` bytes, by the check above.
    unsafe { list.write_unaligned(rng::ALGORITHM_RAW) };
    Status::SUCCESS
}

/// Fill `out` from the device.
pub fn fill(out: &mut [u8]) -> bool {
    QUEUE.with(|q| {
        let Some(q) = q else {
            return false;
        };
        let len = out.len();
        let mut done = 0;
        while done < len {
            let chunk = &mut out[done..(done + 4096).min(len)];
            let chunk_len = chunk.len();
            match q.request(&[Buf::device_writes(chunk)]) {
                Ok(n) if n > 0 => done += (n as usize).min(chunk_len),
                _ => return false,
            }
        }
        true
    })
}

unsafe extern "efiapi" fn get_rng(
    _this: *mut rng::Protocol,
    algo: *mut rng::Algorithm,
    len: usize,
    buf: *mut u8,
) -> Status {
    if buf.is_null() || len == 0 {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: non-null; the caller's word that it points at an algorithm GUID.
    if !algo.is_null() && unsafe { algo.read_unaligned() } != rng::ALGORITHM_RAW {
        return Status::UNSUPPORTED;
    }
    // SAFETY: non-null; the caller's word for `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    if fill(out) {
        Status::SUCCESS
    } else {
        Status::DEVICE_ERROR
    }
}

pub fn add(t: Transport) {
    if QUEUE.with(|q| q.is_some()) || t.negotiate(0).is_none() {
        return;
    }
    let Some(queue) = t.queue(0, 1, 4) else {
        t.reset();
        return;
    };
    t.driver_ok();
    QUEUE.set(Some(queue));
    let r = Box::into_raw(Box::new(Rng {
        proto: rng::Protocol { get_info, get_rng },
        path: DevicePath::virtio_mmio(t.base),
    }));
    let mut h: Handle = null_mut();
    // SAFETY: `r` is a leaked Box the handle database keeps for the rest of the boot.
    unsafe {
        let _ = handles::install_many(
            &mut h,
            &[
                (dp::PROTOCOL_GUID, (*r).path.as_ptr() as *mut c_void),
                (rng::PROTOCOL_GUID, r as *mut c_void),
            ],
        );
    }
}

pub fn shutdown() {
    QUEUE.with(|q| {
        if let Some(q) = q.take() {
            q.shutdown();
        }
    });
}
