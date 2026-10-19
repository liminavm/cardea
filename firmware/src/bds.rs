// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot manager (UEFI 2.10 §3): BootNext, then BootOrder, then the removable-media default
//! path `\EFI\BOOT\BOOTAA64.EFI` on every file system.
//!
//! Boot options written by an edk2 firmware keep working: the firmware gives its devices edk2's
//! device paths, and short-form paths (starting at a hard-drive or file node) are expanded the
//! way edk2's BmExpandMediaDevicePath / BmExpandPartitionDevicePath do.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the boot manager reaches devices, a loaded image's protocol and the console \
              through raw pointers until it calls owners instead"
)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::null_mut;

use r_efi::efi::{self, Status};
use r_efi::protocols::device_path as dp;

use crate::efi::devpath::{self, DevicePath};
use crate::efi::{events, handles, image};
use crate::{block, console, fs, println, tcg, vars};

const DEFAULT_LOADER: &str = "\\EFI\\BOOT\\BOOTAA64.EFI";

pub struct LoadOption {
    pub attributes: u32,
    pub description: String,
    pub path: Vec<u8>,
    pub optional: Vec<u8>,
}

/// EFI_LOAD_OPTION: attributes, FilePathListLength, Description (UCS-2, NUL-terminated),
/// FilePathList, OptionalData.
pub fn parse_load_option(b: &[u8]) -> Option<LoadOption> {
    let attributes = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    let path_len = u16::from_le_bytes(b.get(4..6)?.try_into().ok()?) as usize;
    let mut off = 6;
    let mut desc = Vec::new();
    loop {
        let c = u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?);
        off += 2;
        if c == 0 {
            break;
        }
        desc.push(c);
    }
    let path = b.get(off..off + path_len)?.to_vec();
    let optional = b.get(off + path_len..)?.to_vec();
    Some(LoadOption {
        attributes,
        description: String::from_utf16_lossy(&desc),
        path,
        optional,
    })
}

fn boot_var_name(n: u16) -> String {
    alloc::format!("Boot{n:04X}")
}

/// Every full device path a boot option's path may stand for.
fn expand(path: &[u8]) -> Vec<Vec<u8>> {
    let Some(first) = devpath::nodes(path).next() else {
        return Vec::new();
    };
    if first.ty == devpath::TYPE_MEDIA && first.sub == devpath::MEDIA_HARDDRIVE {
        // Short form: find the partition whose node matches, as edk2's
        // BmMatchPartitionDevicePathNode does: number, MBR type, signature type and signature.
        let Some(want) = hard_drive_identity(&first) else {
            return Vec::new();
        };
        let rest = &path[first.bytes.len()..];
        return block::DEVICES.with(|v| {
            v.iter()
                .filter_map(|&d| {
                    // SAFETY: every pointer in DEVICES is a leaked Box that lives for the boot.
                    let d = unsafe { &*d };
                    let last = devpath::nodes(&d.path.0).last()?;
                    (hard_drive_identity(&last)? == want)
                        .then(|| DevicePath(d.path.0.clone()).append(rest).0)
                })
                .collect()
        });
    }
    if first.ty == devpath::TYPE_MEDIA && first.sub == devpath::MEDIA_FILEPATH {
        // Short form: the file on every file system.
        return fs::file_systems()
            .into_iter()
            .filter_map(|h| handles::interface(h, &dp::PROTOCOL_GUID))
            .map(|p| {
                // SAFETY: an installed device path interface, which its installer keeps valid
                // until it uninstalls it (UEFI 2.10 §7.3.2); it is copied before anything runs.
                DevicePath(unsafe { crate::abi::device_path(p as *const dp::Protocol) }.to_vec())
                    .append(path)
                    .0
            })
            .collect();
    }
    alloc::vec![path.to_vec()]
}

/// What identifies a partition in a hard-drive node: (number, MBR type, signature type,
/// signature).
fn hard_drive_identity(n: &devpath::Node) -> Option<(u32, u8, u8, [u8; 16])> {
    let (number, sig, sig_type) = devpath::hard_drive_signature(n)?;
    let mbr_type = *n.data().get(36)?;
    Some((number, mbr_type, sig_type, sig))
}

/// A path that names a device but no file means "boot that device": its file systems' default
/// loaders.
fn device_defaults(path: &[u8]) -> Vec<Vec<u8>> {
    fs::file_systems()
        .into_iter()
        .filter_map(|h| {
            let p = handles::interface(h, &dp::PROTOCOL_GUID)?;
            // SAFETY: an installed device path interface, which its installer keeps valid until
            // it uninstalls it (UEFI 2.10 §7.3.2); it is read before anything runs.
            let fsp = unsafe { crate::abi::device_path(p as *const dp::Protocol) };
            devpath::prefix_len(path, fsp)?;
            Some(
                DevicePath(fsp.to_vec())
                    .file(&DEFAULT_LOADER.encode_utf16().collect::<Vec<_>>())
                    .0,
            )
        })
        .collect()
}

fn names_a_file(path: &[u8]) -> bool {
    devpath::nodes(path).any(|n| n.ty == devpath::TYPE_MEDIA && n.sub == devpath::MEDIA_FILEPATH)
}

/// Load and start one image. Returns only if the image could not be loaded or returned.
fn launch(path: &[u8], options: &[u8], description: &str) -> Status {
    // ReadyToBoot comes before the image is loaded (edk2's EfiBootManagerBoot): its
    // measurements precede the image's in PCR 4, and the GPT's in PCR 5.
    tcg::ready_to_boot();
    events::signal_group(&efi::EVENT_GROUP_READY_TO_BOOT);
    events::signal_group(&efi::EVENT_GROUP_AFTER_READY_TO_BOOT);
    // A boot option's path is the OS's bytes: rebuilt node by node and ended, it is the path
    // an image is loaded from and measured with, whatever the option held after its nodes.
    let path = DevicePath::new().append(path).0;
    let handle = match image::load_from_path(image::firmware_handle(), &path) {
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

fn try_option(n: u16) -> bool {
    let name = boot_var_name(n);
    let Some(bytes) = vars::read(&name, &efi::GLOBAL_VARIABLE) else {
        return false;
    };
    let Some(opt) = parse_load_option(&bytes) else {
        return false;
    };
    if opt.attributes & efi::LOAD_OPTION_ACTIVE == 0
        || opt.attributes & efi::LOAD_OPTION_CATEGORY != efi::LOAD_OPTION_CATEGORY_BOOT
    {
        return false;
    }
    let _ = vars::write(
        "BootCurrent",
        &efi::GLOBAL_VARIABLE,
        VOLATILE_BS_RT,
        &n.to_le_bytes(),
    );
    for full in expand(&opt.path) {
        let candidates = if names_a_file(&full) {
            alloc::vec![full]
        } else {
            device_defaults(&full)
        };
        for p in candidates {
            if launch(&p, &opt.optional, &opt.description) == Status::SUCCESS {
                return true;
            }
        }
    }
    false
}

const VOLATILE_BS_RT: u32 = efi::VARIABLE_BOOTSERVICE_ACCESS | efi::VARIABLE_RUNTIME_ACCESS;

/// Publish the firmware's global variables the OS and boot loaders read.
fn publish_globals() {
    let langs = b"en-US\0";
    let nv = VOLATILE_BS_RT | efi::VARIABLE_NON_VOLATILE;
    let _ = vars::write(
        "PlatformLangCodes",
        &efi::GLOBAL_VARIABLE,
        VOLATILE_BS_RT,
        langs,
    );
    if vars::read("PlatformLang", &efi::GLOBAL_VARIABLE).is_none() {
        let _ = vars::write("PlatformLang", &efi::GLOBAL_VARIABLE, nv, langs);
    }
    if vars::read("Timeout", &efi::GLOBAL_VARIABLE).is_none() {
        let _ = vars::write("Timeout", &efi::GLOBAL_VARIABLE, nv, &0u16.to_le_bytes());
    }
    let _ = vars::write("SecureBoot", &efi::GLOBAL_VARIABLE, VOLATILE_BS_RT, &[0]);
    let _ = vars::write("SetupMode", &efi::GLOBAL_VARIABLE, VOLATILE_BS_RT, &[1]);
    let _ = vars::write("AuditMode", &efi::GLOBAL_VARIABLE, VOLATILE_BS_RT, &[0]);
    let _ = vars::write("DeployedMode", &efi::GLOBAL_VARIABLE, VOLATILE_BS_RT, &[0]);
    let _ = vars::write(
        "OsIndicationsSupported",
        &efi::GLOBAL_VARIABLE,
        VOLATILE_BS_RT,
        &0u64.to_le_bytes(),
    );
}

pub fn boot() -> ! {
    publish_globals();
    // Measured once the variables exist, so PCR 7 describes what the OS reads back.
    tcg::secure_boot_policy();
    loop {
        if let Some(next) = vars::read("BootNext", &efi::GLOBAL_VARIABLE) {
            vars::delete("BootNext", &efi::GLOBAL_VARIABLE);
            if let Ok(n) = <[u8; 2]>::try_from(next.as_slice()) {
                try_option(u16::from_le_bytes(n));
            }
        }
        let order: Vec<u16> = vars::read("BootOrder", &efi::GLOBAL_VARIABLE)
            .map(|b| {
                b.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect()
            })
            .unwrap_or_default();
        for n in order {
            try_option(n);
        }
        for h in fs::file_systems() {
            let Some(p) = handles::interface(h, &dp::PROTOCOL_GUID) else {
                continue;
            };
            // SAFETY: an installed device path interface, which its installer keeps valid until
            // it uninstalls it (UEFI 2.10 §7.3.2); it is copied before anything runs.
            let path =
                DevicePath(unsafe { crate::abi::device_path(p as *const dp::Protocol) }.to_vec())
                    .file(&DEFAULT_LOADER.encode_utf16().collect::<Vec<_>>());
            if launch(&path.0, &[], "the default loader") == Status::SUCCESS {
                break;
            }
        }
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
