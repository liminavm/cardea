// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Finding the machine's devices and binding the firmware's drivers to them.

#![forbid(unsafe_code)]

use core::ptr::null_mut;

use r_efi::efi;

use crate::efi::events;
use crate::virtio::{self, Transport};
use crate::{block, machine, println};

pub fn connect(m: &machine::Machine) {
    for r in m.virtio() {
        let Some((t, id)) = Transport::probe(r.base) else {
            continue;
        };
        match id {
            virtio::ID_BLOCK => match virtio::blk::VirtioBlk::new(t) {
                Some(b) => {
                    crate::debug!("cardea: virtio-blk at {:#x}: {} sectors", r.base, b.sectors);
                    match block::add_virtio(b) {
                        Some(d) => crate::partitions::connect(d),
                        None => {
                            println!("cardea: virtio-blk at {:#x} has no usable capacity", r.base)
                        }
                    }
                }
                None => println!("cardea: virtio-blk at {:#x} did not initialise", r.base),
            },
            virtio::ID_GPU => {
                virtio::gpu::add(t);
                crate::gfxcon::attach();
            }
            virtio::ID_INPUT => virtio::input::add(t),
            virtio::ID_RNG => virtio::rng::add(t),
            _ => {}
        }
    }
    events::create(
        efi::EVT_NOTIFY_SIGNAL,
        efi::TPL_NOTIFY,
        Some(exit_boot_services),
        null_mut(),
        Some(efi::EVENT_GROUP_EXIT_BOOT_SERVICES),
    )
    .expect("an ExitBootServices event");
}

/// Hand the devices to the OS in their reset state, as its drivers expect.
extern "efiapi" fn exit_boot_services(_e: efi::Event, _ctx: *mut core::ffi::c_void) {
    block::shutdown();
    virtio::gpu::shutdown();
    virtio::input::shutdown();
    virtio::rng::shutdown();
}
