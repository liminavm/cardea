// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot manager's policy (UEFI 2.10 §3): which option boots, from which paths, in what
//! order. BootNext first, then BootOrder, then the removable-media default path
//! `\EFI\BOOT\BOOTAA64.EFI` on every file system. A platform that asks for the disc this boot
//! has the default path on read-only media tried before the three.
//!
//! Options written by an edk2 firmware keep working: short-form paths (starting at a hard-drive
//! or file node) are expanded as edk2's BmExpandPartitionDevicePath and BmExpandMediaDevicePath
//! do, against the device paths the firmware gives its devices (edk2's own).
//!
//! The variables are the OS's to write, so every option is parsed as hostile bytes; the firmware
//! is reached only through [`Platform`].

#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "the boot manager runs between images, never inside an image's call: without \
              memory here the boot cannot go on"
)]
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use cardea_fallible::OutOfMemory;

use cardea_devpath::{
    self as devpath, DevicePath, HardDrive, MEDIA_FILEPATH, MEDIA_HARDDRIVE, TYPE_MEDIA,
};
use cardea_varstore::load_option::{LOAD_OPTION_CATEGORY_BOOT, LoadOption};

#[cfg(test)]
mod tests;

/// The removable-media default loader (UEFI 2.10 §3.5.1.1), for AArch64.
pub const DEFAULT_LOADER: &str = "\\EFI\\BOOT\\BOOTAA64.EFI";

/// Variable attributes (UEFI 2.10 §8.2).
pub const NON_VOLATILE: u32 = 0x1;
pub const BOOTSERVICE_ACCESS: u32 = 0x2;
pub const RUNTIME_ACCESS: u32 = 0x4;
/// A variable the OS reads and the firmware sets again every boot.
pub const VOLATILE_BS_RT: u32 = BOOTSERVICE_ACCESS | RUNTIME_ACCESS;
/// A setting the OS may change and the firmware keeps.
pub const NV_BS_RT: u32 = NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS;

/// What the boot manager needs from the firmware. Variables are `EFI_GLOBAL_VARIABLE`'s.
pub trait Platform {
    fn read(&mut self, name: &str) -> Option<Vec<u8>>;
    /// Whether the write took: a variable that did not is only noted, never fatal.
    fn write(&mut self, name: &str, attributes: u32, data: &[u8]) -> bool;
    fn delete(&mut self, name: &str);
    /// The device path of every block device, whole disks and partitions.
    fn block_devices(&mut self) -> Vec<Vec<u8>>;
    /// The device path of every file system.
    fn file_systems(&mut self) -> Vec<Vec<u8>>;
    /// The device path of every file system on media that cannot be written: a disc in a drive.
    fn read_only_file_systems(&mut self) -> Vec<Vec<u8>>;
    /// Load and start the image at `path` with `options`. Whether it started and returned
    /// success; returns only if it did not take over the machine.
    fn launch(&mut self, path: &DevicePath, options: &[u8], description: &str) -> bool;
    /// A diagnostic for the serial line.
    fn note(&mut self, what: fmt::Arguments);
}

/// One `Boot####` option the boot manager will try, from bytes the OS wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootOption {
    pub number: u16,
    pub description: String,
    pub path: Vec<u8>,
    pub optional_data: Vec<u8>,
}

/// Why an option is not tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The variable is not there.
    Missing,
    /// It is not an `EFI_LOAD_OPTION`.
    Malformed,
    /// It is not marked active.
    Inactive,
    /// It is an application or another category, not a boot option.
    NotBoot,
}

impl BootOption {
    /// The option in `Boot####`'s bytes, if the boot manager tries it: well-formed, active and
    /// of the boot category.
    pub fn parse(number: u16, bytes: &[u8]) -> Result<BootOption, Skip> {
        let lo = LoadOption::parse(bytes).map_err(|_| Skip::Malformed)?;
        if !lo.is_active() {
            return Err(Skip::Inactive);
        }
        if lo.category() != LOAD_OPTION_CATEGORY_BOOT {
            return Err(Skip::NotBoot);
        }
        Ok(BootOption {
            number,
            description: char::decode_utf16(lo.description.iter())
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
            path: lo.file_path_list.to_vec(),
            optional_data: lo.optional_data.to_vec(),
        })
    }
}

/// `Boot####`.
/// Load options with `extra` appended to the command line they carry: UCS-2 text with a space
/// before `extra`, NUL-terminated, as a Linux kernel's EFI stub reads them. Options that are not
/// whole UCS-2 units come back as they were.
pub fn append_to_options(options: &[u8], extra: &str) -> Result<Vec<u8>, OutOfMemory> {
    if !options.len().is_multiple_of(2) {
        return cardea_fallible::try_to_vec(options);
    }
    let units: &[u8] = {
        let mut end = options.len();
        while end >= 2 && options[end - 2..end] == [0, 0] {
            end -= 2;
        }
        &options[..end]
    };
    let separator = (!units.is_empty()).then_some(u16::from(b' '));
    let text = separator
        .into_iter()
        .chain(extra.encode_utf16())
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes);
    cardea_fallible::try_collect(units.iter().copied().chain(text))
}

pub fn option_name(number: u16) -> String {
    alloc::format!("Boot{number:04X}")
}

/// BootOrder's option numbers; a trailing odd byte is ignored, as edk2 ignores it.
pub fn boot_order(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// BootNext's option number, if it holds exactly one.
pub fn boot_next(bytes: &[u8]) -> Option<u16> {
    <[u8; 2]>::try_from(bytes).ok().map(u16::from_le_bytes)
}

/// Every full device path an option's path stands for, in the order to try them.
///
/// A path starting at a hard-drive node names the partition with that identity
/// ([`HardDrive::identity`]) on any disk; one starting at a file node names that file on every
/// file system; any other path is itself. Every result is a well-formed path: an option's bytes
/// after its last good node are dropped and the path is ended.
pub fn expand(path: &[u8], block_devices: &[Vec<u8>], file_systems: &[Vec<u8>]) -> Vec<DevicePath> {
    let Some(first) = devpath::valid_nodes(path).next() else {
        return Vec::new();
    };
    if first.is(TYPE_MEDIA, MEDIA_HARDDRIVE) {
        let Some(want) = HardDrive::parse(&first).map(|h| h.identity()) else {
            return Vec::new();
        };
        let rest = &path[first.bytes().len()..];
        return block_devices
            .iter()
            .filter(|d| {
                devpath::valid_nodes(d)
                    .last()
                    .and_then(|n| HardDrive::parse(&n))
                    .is_some_and(|h| h.identity() == want)
            })
            .filter_map(|d| {
                DevicePath::new()
                    .and_then(|p| p.append(d)?.append(rest))
                    .ok()
            })
            .collect();
    }
    if first.is(TYPE_MEDIA, MEDIA_FILEPATH) {
        return file_systems
            .iter()
            .filter_map(|fs| {
                DevicePath::new()
                    .and_then(|p| p.append(fs)?.append(path))
                    .ok()
            })
            .collect();
    }
    DevicePath::new()
        .and_then(|p| p.append(path))
        .into_iter()
        .collect()
}

/// The default loader on every file system `device` leads to: what a path that names a device
/// and no file means.
pub fn device_defaults(device: &[u8], file_systems: &[Vec<u8>]) -> Vec<DevicePath> {
    file_systems
        .iter()
        .filter(|fs| devpath::prefix_len(device, fs).is_some())
        .filter_map(|fs| default_loader_on(fs))
        .collect()
}

/// The default loader's path on the file system at `fs`.
pub fn default_loader_on(fs: &[u8]) -> Option<DevicePath> {
    let name: Vec<u16> = DEFAULT_LOADER.encode_utf16().collect();
    DevicePath::new()
        .and_then(|p| p.append(fs)?.file(&name))
        .ok()
}

/// The paths to try for an option, in order: each expansion, or the default loaders of the
/// file systems an expansion that names no file leads to.
pub fn candidates(
    option: &BootOption,
    block_devices: &[Vec<u8>],
    file_systems: &[Vec<u8>],
) -> Vec<DevicePath> {
    let mut out = Vec::new();
    for full in expand(&option.path, block_devices, file_systems) {
        if devpath::names_a_file(full.as_bytes()) {
            out.push(full);
        } else {
            out.extend(device_defaults(full.as_bytes(), file_systems));
        }
    }
    out
}

/// Try option `number`: its paths in order until one boots. Whether one did.
pub fn try_option(p: &mut impl Platform, number: u16) -> bool {
    let name = option_name(number);
    let option = match p
        .read(&name)
        .ok_or(Skip::Missing)
        .and_then(|b| BootOption::parse(number, &b))
    {
        Ok(o) => o,
        Err(Skip::Missing) => return false,
        Err(why) => {
            p.note(format_args!("cardea: {name} is not tried: {why:?}"));
            return false;
        }
    };
    if !p.write("BootCurrent", VOLATILE_BS_RT, &number.to_le_bytes()) {
        p.note(format_args!("cardea: BootCurrent could not be set"));
    }
    let (blocks, fss) = (p.block_devices(), p.file_systems());
    for path in candidates(&option, &blocks, &fss) {
        if p.launch(&path, &option.optional_data, &option.description) {
            return true;
        }
    }
    false
}

/// One pass: BootNext (removed before it is tried, so a failing one is not tried again), then
/// every BootOrder option, then the default loader on each file system until one succeeds.
///
/// With `disc_first`, the platform's request for this boot, the default loader of each file
/// system on read-only media is tried before all of that, and the variables are left for the
/// boot that follows: an installed system's options otherwise always win over a disc, which
/// only the last step reaches.
///
/// An option whose image returns, even with success, does not end the pass: with no boot
/// manager menu to fall back to, the next option is tried, as edk2's BootBootOptions does
/// without one (UEFI 2.10 §3.1.2 has the menu take over only where there is one).
pub fn run(p: &mut impl Platform, disc_first: bool) {
    if disc_first {
        for fs in p.read_only_file_systems() {
            if let Some(path) = default_loader_on(&fs)
                && p.launch(&path, &[], "the disc's loader")
            {
                break;
            }
        }
    }
    if let Some(next) = p.read("BootNext") {
        p.delete("BootNext");
        if let Some(n) = boot_next(&next) {
            try_option(p, n);
        }
    }
    let order = p
        .read("BootOrder")
        .map(|b| boot_order(&b))
        .unwrap_or_default();
    for n in order {
        try_option(p, n);
    }
    for fs in p.file_systems() {
        if let Some(path) = default_loader_on(&fs)
            && p.launch(&path, &[], "the default loader")
        {
            break;
        }
    }
}

/// The global variables the firmware publishes for the OS and loaders: (name, attributes,
/// value, whether an existing value is kept). Secure Boot is off and the platform is in setup
/// mode until Cardea enrols keys.
pub const GLOBALS: &[(&str, u32, &[u8], bool)] = &[
    ("PlatformLangCodes", VOLATILE_BS_RT, b"en-US\0", false),
    ("PlatformLang", NV_BS_RT, b"en-US\0", true),
    ("Timeout", NV_BS_RT, &[0, 0], true),
    ("SecureBoot", VOLATILE_BS_RT, &[0], false),
    ("SetupMode", VOLATILE_BS_RT, &[1], false),
    ("AuditMode", VOLATILE_BS_RT, &[0], false),
    ("DeployedMode", VOLATILE_BS_RT, &[0], false),
    ("OsIndicationsSupported", VOLATILE_BS_RT, &[0; 8], false),
];

/// Publish [`GLOBALS`], noting each that could not be written.
pub fn publish_globals(p: &mut impl Platform) {
    for &(name, attributes, value, keep) in GLOBALS {
        if keep && p.read(name).is_some() {
            continue;
        }
        if !p.write(name, attributes, value) {
            p.note(format_args!("cardea: {name} could not be published"));
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// BootNext names an option only when it holds exactly two bytes.
    #[kani::proof]
    fn boot_next_is_two_bytes() {
        let b: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 4);
        match boot_next(&b[..len]) {
            Some(n) => assert!(len == 2 && n == u16::from_le_bytes([b[0], b[1]])),
            None => assert!(len != 2),
        }
    }
}
