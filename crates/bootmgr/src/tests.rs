// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
extern crate std;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use std::format;

use cardea_varstore::load_option::{self, LOAD_OPTION_ACTIVE, LOAD_OPTION_CATEGORY_APP};

use super::*;

/// A firmware with variables, devices and file systems, which records what the boot manager
/// asks of it. Launching a path in `boots` succeeds.
#[derive(Default)]
struct Fake {
    vars: BTreeMap<String, (u32, Vec<u8>)>,
    blocks: Vec<Vec<u8>>,
    fss: Vec<Vec<u8>>,
    discs: Vec<Vec<u8>>,
    boots: Vec<Vec<u8>>,
    unwritable: Vec<&'static str>,
    launched: Vec<(Vec<u8>, Vec<u8>, String)>,
    log: Vec<String>,
}

impl Platform for Fake {
    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        self.log.push(format!("read {name}"));
        self.vars.get(name).map(|v| v.1.clone())
    }

    fn write(&mut self, name: &str, attributes: u32, data: &[u8]) -> bool {
        self.log.push(format!("write {name}"));
        if self.unwritable.contains(&name) {
            return false;
        }
        self.vars
            .insert(name.to_string(), (attributes, data.to_vec()));
        true
    }

    fn delete(&mut self, name: &str) {
        self.log.push(format!("delete {name}"));
        self.vars.remove(name);
    }

    fn block_devices(&mut self) -> Vec<Vec<u8>> {
        self.blocks.clone()
    }

    fn file_systems(&mut self) -> Vec<Vec<u8>> {
        self.fss.clone()
    }

    fn read_only_file_systems(&mut self) -> Vec<Vec<u8>> {
        self.discs.clone()
    }

    fn launch(&mut self, path: &DevicePath, options: &[u8], description: &str) -> bool {
        self.log.push(format!("launch {description}"));
        self.launched.push((
            path.as_bytes().to_vec(),
            options.to_vec(),
            description.to_string(),
        ));
        self.boots.iter().any(|b| b == path.as_bytes())
    }

    fn note(&mut self, what: fmt::Arguments) {
        self.log.push(format!("note {what}"));
    }
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn disk(base: u64) -> DevicePath {
    DevicePath::virtio_mmio(base).unwrap()
}

fn partition(base: u64, number: u32, guid: u8) -> DevicePath {
    disk(base)
        .hard_drive(&HardDrive {
            number,
            start: 2048,
            size: 4096,
            signature: [guid; 16],
            mbr_type: 2,
            signature_type: 2,
        })
        .unwrap()
}

fn option(attributes: u32, description: &str, path: &[u8], optional: &[u8]) -> Vec<u8> {
    load_option::build(attributes, &utf16(description), path, optional).unwrap()
}

fn boot_order(numbers: &[u16]) -> Vec<u8> {
    numbers.iter().flat_map(|n| n.to_le_bytes()).collect()
}

fn names(launched: &[(Vec<u8>, Vec<u8>, String)]) -> Vec<&str> {
    launched.iter().map(|l| l.2.as_str()).collect()
}

#[test]
fn boot_next_goes_first_and_is_removed_before_it_runs() {
    let shim = partition(0xa00_0000, 1, 7)
        .file(&utf16("\\EFI\\fedora\\shimaa64.efi"))
        .unwrap();
    let mut f = Fake::default();
    f.vars
        .insert("BootNext".into(), (NV_BS_RT, boot_order(&[2])));
    f.vars
        .insert("BootOrder".into(), (NV_BS_RT, boot_order(&[1])));
    for (n, d) in [(1, "Fedora"), (2, "Once")] {
        let o = option(LOAD_OPTION_ACTIVE, d, shim.as_bytes(), b"");
        f.vars.insert(option_name(n), (NV_BS_RT, o));
    }
    run(&mut f, false);
    assert_eq!(names(&f.launched), ["Once", "Fedora"]);
    let deleted = f.log.iter().position(|l| l == "delete BootNext").unwrap();
    let ran = f.log.iter().position(|l| l == "launch Once").unwrap();
    assert!(deleted < ran, "BootNext is gone before its option runs");
    assert!(!f.vars.contains_key("BootNext"));
}

#[test]
fn every_option_in_boot_order_is_tried_and_boot_current_names_it() {
    let path = partition(0xa00_0000, 1, 7).file(&utf16("\\a.efi")).unwrap();
    let mut f = Fake::default();
    f.vars
        .insert("BootOrder".into(), (NV_BS_RT, boot_order(&[3, 1, 2])));
    for (n, d) in [(1, "one"), (2, "two"), (3, "three")] {
        let o = option(LOAD_OPTION_ACTIVE, d, path.as_bytes(), &[n as u8]);
        f.vars.insert(option_name(n), (NV_BS_RT, o));
    }
    // An image that returns success does not end the pass: there is no menu to go to.
    f.boots.push(path.as_bytes().to_vec());
    run(&mut f, false);
    assert_eq!(names(&f.launched), ["three", "one", "two"]);
    assert_eq!(
        f.launched[1].1,
        [1],
        "an option's optional data is its load options"
    );
    assert_eq!(f.vars["BootCurrent"], (VOLATILE_BS_RT, vec![2, 0]));
}

#[test]
fn options_the_boot_manager_must_not_run_are_skipped() {
    let path = partition(0xa00_0000, 1, 7).file(&utf16("\\a.efi")).unwrap();
    let mut f = Fake::default();
    f.vars
        .insert("BootOrder".into(), (NV_BS_RT, boot_order(&[1, 2, 3, 4])));
    f.vars.insert(
        option_name(1),
        (NV_BS_RT, option(0, "inactive", path.as_bytes(), b"")),
    );
    let app = option(
        LOAD_OPTION_ACTIVE | LOAD_OPTION_CATEGORY_APP,
        "app",
        path.as_bytes(),
        b"",
    );
    f.vars.insert(option_name(2), (NV_BS_RT, app));
    f.vars
        .insert(option_name(3), (NV_BS_RT, vec![1, 0, 0, 0, 9]));
    // Option 4 does not exist.
    run(&mut f, false);
    assert!(f.launched.is_empty());
    assert!(
        f.log
            .contains(&"note cardea: Boot0001 is not tried: Inactive".to_string())
    );
    assert!(
        f.log
            .contains(&"note cardea: Boot0002 is not tried: NotBoot".to_string())
    );
    assert!(
        f.log
            .contains(&"note cardea: Boot0003 is not tried: Malformed".to_string())
    );
    assert!(!f.vars.contains_key("BootCurrent"));
}

#[test]
fn a_short_hard_drive_path_finds_its_partition_on_any_disk() {
    let blocks = vec![
        disk(0xa00_0000).into_bytes(),
        partition(0xa00_0000, 1, 1).into_bytes(),
        partition(0xa00_0200, 1, 7).into_bytes(),
    ];
    // What edk2 writes: the partition's node and the file, no device before them.
    let moved = HardDrive {
        number: 1,
        start: 1,
        size: 1,
        signature: [7; 16],
        mbr_type: 2,
        signature_type: 2,
    };
    let short = DevicePath::new()
        .unwrap()
        .hard_drive(&moved)
        .unwrap()
        .file(&utf16("\\EFI\\fedora\\shimaa64.efi"))
        .unwrap();
    let o = BootOption::parse(
        1,
        &option(LOAD_OPTION_ACTIVE, "Fedora", short.as_bytes(), b""),
    )
    .unwrap();
    let c = candidates(&o, &blocks, &[]);
    assert_eq!(
        c,
        [partition(0xa00_0200, 1, 7)
            .file(&utf16("\\EFI\\fedora\\shimaa64.efi"))
            .unwrap()]
    );
}

#[test]
fn a_short_file_path_is_tried_on_every_file_system() {
    let fss = vec![
        partition(0xa00_0000, 1, 1).into_bytes(),
        partition(0xa00_0200, 1, 2).into_bytes(),
    ];
    let short = DevicePath::new()
        .unwrap()
        .file(&utf16("\\EFI\\x.efi"))
        .unwrap();
    let o = BootOption::parse(1, &option(LOAD_OPTION_ACTIVE, "x", short.as_bytes(), b"")).unwrap();
    let c = candidates(&o, &[], &fss);
    assert_eq!(c.len(), 2);
    for (path, fs) in c.iter().zip(&fss) {
        // The file system's path, then the file.
        assert_eq!(devpath::prefix_len(fs, path.as_bytes()), Some(fs.len() - 4));
        let file = &path.as_bytes()[fs.len() - 4..];
        assert_eq!(
            devpath::file_path(file).unwrap(),
            Some(utf16("\\EFI\\x.efi"))
        );
    }
}

#[test]
fn a_path_that_names_a_device_boots_its_default_loaders() {
    let fss = vec![
        partition(0xa00_0000, 1, 1).into_bytes(),
        partition(0xa00_0000, 2, 2).into_bytes(),
        partition(0xa00_0200, 1, 3).into_bytes(),
    ];
    let o = BootOption::parse(
        1,
        &option(LOAD_OPTION_ACTIVE, "disk", disk(0xa00_0000).as_bytes(), b""),
    )
    .unwrap();
    let c = candidates(&o, &[], &fss);
    assert_eq!(
        c,
        [
            default_loader_on(&fss[0]).unwrap(),
            default_loader_on(&fss[1]).unwrap()
        ]
    );
}

#[test]
fn an_option_path_the_os_left_unended_is_ended_before_it_is_launched() {
    // The OS's bytes: a device node and no end node, then optional data.
    let mut unended = disk(0xa00_0000)
        .file(&utf16("\\x.efi"))
        .unwrap()
        .into_bytes();
    unended.truncate(unended.len() - 4);
    let o = BootOption::parse(1, &option(LOAD_OPTION_ACTIVE, "x", &unended, b"tail")).unwrap();
    let c = candidates(&o, &[], &[]);
    assert_eq!(c, [disk(0xa00_0000).file(&utf16("\\x.efi")).unwrap()]);
    assert!(c[0].as_bytes().ends_with(&devpath::END));
}

#[test]
fn without_options_each_file_systems_default_loader_runs_until_one_boots() {
    let mut f = Fake {
        fss: vec![
            partition(0xa00_0000, 1, 1).into_bytes(),
            partition(0xa00_0200, 1, 2).into_bytes(),
            partition(0xa00_0400, 1, 3).into_bytes(),
        ],
        ..Fake::default()
    };
    f.boots
        .push(default_loader_on(&f.fss[1]).unwrap().into_bytes());
    run(&mut f, false);
    assert_eq!(f.launched.len(), 2);
    assert_eq!(
        f.launched[1].0,
        default_loader_on(&f.fss[1]).unwrap().into_bytes()
    );
}

/// An installed system with a disc in the drive, and a one-time option set.
fn installed_with_a_disc() -> Fake {
    let shim = partition(0xa00_0000, 1, 7)
        .file(&utf16("\\EFI\\fedora\\shimaa64.efi"))
        .unwrap();
    let disc = partition(0xa00_0400, 2, 9).into_bytes();
    let mut f = Fake {
        fss: vec![partition(0xa00_0000, 1, 7).into_bytes(), disc.clone()],
        discs: vec![disc],
        ..Fake::default()
    };
    f.vars
        .insert("BootNext".into(), (NV_BS_RT, boot_order(&[1])));
    f.vars
        .insert("BootOrder".into(), (NV_BS_RT, boot_order(&[1])));
    let o = option(LOAD_OPTION_ACTIVE, "Fedora", shim.as_bytes(), b"");
    f.vars.insert(option_name(1), (NV_BS_RT, o));
    f
}

#[test]
fn a_disc_asked_for_is_tried_before_every_option_and_they_are_kept() {
    let mut f = installed_with_a_disc();
    run(&mut f, true);
    assert_eq!(
        f.launched[0].0,
        default_loader_on(&f.discs[0]).unwrap().into_bytes()
    );
    assert_eq!(f.launched[0].2, "the disc's loader");
    let disc = f
        .log
        .iter()
        .position(|l| l == "launch the disc's loader")
        .unwrap();
    let next = f.log.iter().position(|l| l == "delete BootNext").unwrap();
    assert!(
        disc < next,
        "the one-time option is untouched while the disc runs"
    );
    // A disc that did not take the machine over leaves the boot as it would have been.
    assert_eq!(names(&f.launched)[1..3], ["Fedora", "Fedora"]);
}

#[test]
fn a_disc_nobody_asked_for_waits_its_turn() {
    let mut f = installed_with_a_disc();
    run(&mut f, false);
    assert_eq!(names(&f.launched)[..2], ["Fedora", "Fedora"]);
    assert!(!names(&f.launched).contains(&"the disc's loader"));
}

#[test]
fn boot_order_and_boot_next_read_whole_numbers() {
    assert_eq!(super::boot_order(&[1, 0, 2, 0, 9]), [1, 2]);
    assert_eq!(super::boot_order(&[]), [] as [u16; 0]);
    assert_eq!(boot_next(&[3, 0]), Some(3));
    assert_eq!(boot_next(&[3]), None);
    assert_eq!(boot_next(&[3, 0, 0]), None);
}

#[test]
fn globals_are_published_and_settings_kept() {
    let mut f = Fake::default();
    f.vars.insert("Timeout".into(), (NV_BS_RT, vec![5, 0]));
    f.unwritable.push("AuditMode");
    publish_globals(&mut f);
    assert_eq!(f.vars["Timeout"].1, [5, 0], "the OS's setting is kept");
    assert_eq!(f.vars["PlatformLang"], (NV_BS_RT, b"en-US\0".to_vec()));
    assert_eq!(f.vars["SecureBoot"], (VOLATILE_BS_RT, vec![0]));
    assert_eq!(f.vars["OsIndicationsSupported"].1, [0; 8]);
    assert!(
        f.log
            .contains(&"note cardea: AuditMode could not be published".to_string())
    );
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[test]
fn appended_options_keep_the_command_line_and_add_a_space() {
    let got = append_to_options(&ucs2("root=/dev/vda3 quiet"), "console=ttyAMA0").unwrap();
    assert_eq!(got, ucs2("root=/dev/vda3 quiet console=ttyAMA0"));
}

#[test]
fn options_without_a_terminator_or_with_none_at_all_still_append() {
    let mut bare = ucs2("ro");
    bare.truncate(bare.len() - 2);
    assert_eq!(append_to_options(&bare, "x=1").unwrap(), ucs2("ro x=1"));
    assert_eq!(append_to_options(&[], "x=1").unwrap(), ucs2("x=1"));
}

#[test]
fn options_that_are_not_ucs2_text_are_left_alone() {
    assert_eq!(append_to_options(&[1, 2, 3], "x=1").unwrap(), vec![1, 2, 3]);
}
