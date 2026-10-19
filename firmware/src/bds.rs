// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot manager: `cardea-bootmgr`'s policy over the firmware's variables, devices, file
//! systems and image services.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the boot manager reaches devices, a loaded image's protocol and the console \
              through raw pointers until it calls owners instead"
)]

use alloc::vec::Vec;
use core::fmt;
use core::ptr::null_mut;

use cardea_bootmgr::{self as bootmgr, Platform};
use r_efi::efi::{self, Status};
use r_efi::protocols::device_path as dp;

use crate::efi::devpath::DevicePath;
use crate::efi::{events, handles, image};
use crate::{block, console, fs, println, tcg, vars};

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
        block::DEVICES.with(|v| {
            v.iter()
                .map(|&d| {
                    // SAFETY: every pointer in DEVICES is a leaked Box that lives for the boot.
                    let d = unsafe { &*d };
                    d.path.as_bytes().to_vec()
                })
                .collect()
        })
    }

    fn file_systems(&mut self) -> Vec<Vec<u8>> {
        fs::file_systems()
            .into_iter()
            .filter_map(|h| handles::interface(h, &dp::PROTOCOL_GUID))
            .map(|p| {
                // SAFETY: an installed device path interface, which its installer keeps valid
                // until it uninstalls it (UEFI 2.10 §7.3.2); it is copied before anything runs.
                unsafe { crate::abi::device_path(p as *const dp::Protocol) }.to_vec()
            })
            .collect()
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
    events::signal_group(&efi::EVENT_GROUP_READY_TO_BOOT);
    events::signal_group(&efi::EVENT_GROUP_AFTER_READY_TO_BOOT);
    let handle = match image::load_from_path(image::firmware_handle(), path.as_bytes()) {
        Ok(h) => h,
        Err(s) => {
            crate::debug!("cardea: {description}: LoadImage {:#x}", s.as_usize());
            return s;
        }
    };
    if !options.is_empty()
        && let Some(li) = handles::interface(handle, &r_efi::protocols::loaded_image::PROTOCOL_GUID)
    {
        let li = li as *mut r_efi::protocols::loaded_image::Protocol;
        let opts = options.to_vec().leak();
        unsafe {
            (*li).load_options = opts.as_mut_ptr() as *mut core::ffi::c_void;
            (*li).load_options_size = opts.len() as u32;
        }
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
        bootmgr::run(&mut fw);
        console::print("\r\nCardea: no bootable device found. Press any key to try again.\r\n");
        wait_key();
    }
}

fn wait_key() {
    let st = unsafe { &*crate::efi::tables::system_table() };
    let mut i = 0usize;
    let mut ev = unsafe { (*st.con_in).wait_for_key };
    unsafe { (bs_table().wait_for_event)(1, &mut ev, &mut i) };
    let mut k = r_efi::protocols::simple_text_input::InputKey {
        scan_code: 0,
        unicode_char: 0,
    };
    unsafe { ((*st.con_in).read_key_stroke)(st.con_in, &mut k) };
}

fn bs_table() -> &'static efi::BootServices {
    unsafe { &*(*crate::efi::tables::system_table()).boot_services }
}
