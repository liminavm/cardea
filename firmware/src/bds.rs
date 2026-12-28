// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot manager: `cardea-bootmgr`'s policy over the firmware's variables, devices, file
//! systems and image services.

#![expect(
    clippy::disallowed_methods,
    reason = "the boot manager runs between images, never inside an image's call: without \
              memory here the boot cannot go on"
)]
use alloc::vec::Vec;
use core::fmt;
use core::ptr::null_mut;

use cardea_bootmgr::{self as bootmgr, Platform};
use r_efi::efi::{self, Status};
use r_efi::protocols::{device_path as dp, simple_file_system as sfs};

use crate::efi::devpath::DevicePath;
use crate::efi::{events, handles, image};
use crate::{block, console, println, tcg, vars};

/// The boot manager's view of the firmware.
struct Firmware;

impl Platform for Firmware {
    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        vars::read(name, &efi::GLOBAL_VARIABLE)
    }

    fn write(&mut self, name: &str, attributes: u32, data: &[u8]) -> bool {
        vars::write(name, &efi::GLOBAL_VARIABLE, attributes, data).is_ok()
    }

    fn delete(&mut self, name: &str) {
        vars::delete(name, &efi::GLOBAL_VARIABLE)
    }

    fn block_devices(&mut self) -> Vec<Vec<u8>> {
        block::DEVICES.with(|d| {
            d.keys()
                .map(|k| d.payload(k).path.as_bytes().to_vec())
                .collect()
        })
    }

    fn file_systems(&mut self) -> Vec<Vec<u8>> {
        handles::DB.with(|db| {
            db.with_protocol(&sfs::PROTOCOL_GUID)
                .filter_map(|(h, _)| db.interface(h, &dp::PROTOCOL_GUID))
                .map(|p| {
                    // SAFETY: an installed device path interface, which its installer keeps valid
                    // until it uninstalls it (UEFI 2.10 §7.3.2); it is copied before anything
                    // runs.
                    unsafe { crate::abi::device_path(p as *const dp::Protocol) }.to_vec()
                })
                .collect()
        })
    }

    fn read_only_file_systems(&mut self) -> Vec<Vec<u8>> {
        let read_only: Vec<_> = block::DEVICES.with(|d| {
            d.keys()
                .filter(|k| d.media(*k).read_only)
                .map(|k| d.payload(k).handle)
                .collect()
        });
        handles::DB.with(|db| {
            db.with_protocol(&sfs::PROTOCOL_GUID)
                .filter(|(h, _)| read_only.contains(&handles::handle(*h)))
                .filter_map(|(h, _)| db.interface(h, &dp::PROTOCOL_GUID))
                .map(|p| {
                    // SAFETY: as in `file_systems`: an installed device path interface, kept
                    // valid by its installer until uninstalled, and copied before anything runs.
                    unsafe { crate::abi::device_path(p as *const dp::Protocol) }.to_vec()
                })
                .collect()
        })
    }

    fn launch(&mut self, path: &DevicePath, options: &[u8], description: &str) -> bool {
        launch(path, options, description) == Status::SUCCESS
    }

    fn note(&mut self, what: fmt::Arguments) {
        println!("{what}");
    }
}

/// Load and start one image. Returns only if the image could not be loaded or returned.
fn launch(path: &DevicePath, options: &[u8], description: &str) -> Status {
    // ReadyToBoot comes before the image is loaded (edk2's EfiBootManagerBoot): its
    // measurements precede the image's in PCR 4, and the GPT's in PCR 5.
    tcg::ready_to_boot();
    crate::memattr::install_table();
    events::signal_group(&efi::EVENT_GROUP_READY_TO_BOOT);
    events::signal_group(&efi::EVENT_GROUP_AFTER_READY_TO_BOOT);
    let handle = match image::load_from_path(image::firmware_handle(), path.as_bytes()) {
        Ok(h) => h,
        Err(s) => {
            crate::debug!("cardea: {description}: LoadImage {:#x}", s.as_usize());
            return s;
        }
    };
    if !options.is_empty() {
        let _ = image::set_load_options(handle, options);
    }
    println!("cardea: booting {description}");
    // SAFETY: the handle LoadImage just returned, and no exit-data out-parameters, which
    // StartImage takes as optional.
    let s = unsafe { image::start_image(handle, null_mut(), null_mut()) };
    println!("cardea: {description} returned {:#x}", s.as_usize());
    s
}

pub fn boot() -> ! {
    let mut fw = Firmware;
    bootmgr::publish_globals(&mut fw);
    // Measured once the variables exist, so PCR 7 describes what the OS reads back.
    tcg::secure_boot_policy();
    loop {
        bootmgr::run(&mut fw, crate::machine().boot_disc);
        console::reveal("no bootable device");
        console::print("\r\nCardea: no bootable device found. Press any key to try again.\r\n");
        console::wait_key();
    }
}
