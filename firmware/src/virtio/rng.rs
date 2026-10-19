// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! virtio-rng (virtio 1.2 §5.4) as EFI_RNG_PROTOCOL's raw algorithm: the kernel's EFI stub seeds
//! KASLR and the RNG from it.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{Handle, Status};
use r_efi::protocols::{device_path as dp, rng};

use super::{Buf, Queue, Transport};
use crate::abi::{self, InOut, status};
use crate::efi::devpath::{self, DevicePath};
use crate::efi::handles;
use crate::sync::Global;

#[repr(C)]
struct Rng {
    proto: rng::Protocol,
    path: DevicePath,
}

static QUEUE: Global<Option<Queue>> = Global::new(None);

/// Why the device could not fill a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// There is no virtio-rng device.
    NoDevice,
    /// The device failed a request or returned no bytes.
    Device,
}

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        match e {
            Error::NoDevice | Error::Device => Status::DEVICE_ERROR,
        }
    }
}

unsafe extern "efiapi" fn get_info(
    _this: *mut rng::Protocol,
    size: *mut usize,
    list: *mut rng::Algorithm,
) -> Status {
    // SAFETY: the caller's in/out size (abi contract).
    let Some(mut size) = (unsafe { InOut::new(size) }) else {
        return Status::INVALID_PARAMETER;
    };
    let need = core::mem::size_of::<rng::Algorithm>();
    let have = size.get();
    size.set(need);
    if have < need {
        return Status::BUFFER_TOO_SMALL;
    }
    // SAFETY: the caller's list, which it said holds `have >= need` bytes (abi contract); bytes
    // need no alignment, so a list at any address is written as before.
    let Some(list) = (unsafe { abi::slice_mut(list as *mut u8, need) }) else {
        return Status::INVALID_PARAMETER;
    };
    list.copy_from_slice(rng::ALGORITHM_RAW.as_bytes());
    Status::SUCCESS
}

/// Fill `out` from the device.
pub fn fill(out: &mut [u8]) -> Result<(), Error> {
    QUEUE.with(|q| {
        let Some(q) = q else {
            return Err(Error::NoDevice);
        };
        let len = out.len();
        let mut done = 0;
        while done < len {
            let chunk = &mut out[done..(done + 4096).min(len)];
            let chunk_len = chunk.len();
            match q.request(&[Buf::device_writes(chunk)]) {
                Ok(n) if n > 0 => done += (n as usize).min(chunk_len),
                _ => return Err(Error::Device),
            }
        }
        Ok(())
    })
}

unsafe extern "efiapi" fn get_rng(
    _this: *mut rng::Protocol,
    algo: *mut rng::Algorithm,
    len: usize,
    buf: *mut u8,
) -> Status {
    // SAFETY: the caller's `len`-byte buffer (abi contract).
    let (Some(out), true) = (unsafe { abi::slice_mut(buf, len) }, len != 0) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's optional algorithm GUID (abi contract).
    if unsafe { abi::read(algo) }.is_some_and(|a| a != rng::ALGORITHM_RAW) {
        return Status::UNSUPPORTED;
    }
    status(fill(out))
}

#[expect(
    clippy::disallowed_methods,
    reason = "boot-time: devices are added before any image runs"
)]
pub fn add(t: Transport) {
    if QUEUE.with(|q| q.is_some()) || t.negotiate(0).is_none() {
        return;
    }
    let Ok(path) = DevicePath::virtio_mmio(t.base) else {
        t.reset();
        return;
    };
    let Some(queue) = t.queue(0, 1, 4) else {
        t.reset();
        return;
    };
    t.driver_ok();
    QUEUE.set(Some(queue));
    let r = Box::into_raw(Box::new(Rng {
        proto: rng::Protocol { get_info, get_rng },
        path,
    }));
    let mut h: Handle = null_mut();
    // SAFETY: `r` is a leaked Box the handle database keeps for the rest of the boot.
    unsafe {
        let _ = handles::install_many(
            &mut h,
            &[
                (
                    dp::PROTOCOL_GUID,
                    devpath::as_interface(&(*r).path) as *mut c_void,
                ),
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
