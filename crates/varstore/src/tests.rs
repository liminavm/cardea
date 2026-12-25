// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
use std::eprintln;
use std::format;
use std::path::PathBuf;
use std::string::String;
use std::vec;
use std::vec::Vec;

use crate::load_option::{self, LoadOption};
use crate::*;

const NV_BS_RT: u32 =
    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
const NV_BS: u32 = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;
const BS_RT: u32 = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
const VENDOR: Guid = guid(0x12345678, 0x9abc, 0xdef0, [1, 2, 3, 4, 5, 6, 7, 8]);
const BOOT: Phase = Phase::BootServices;
const RT: Phase = Phase::Runtime;

fn u(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `SetVariable` as the ABI sees it: the caller's attribute word decoded, then the store.
fn set(
    s: &mut VarStore,
    name: &[u16],
    g: &Guid,
    attrs: u32,
    data: &[u8],
    phase: Phase,
) -> Result<(), Status> {
    s.set(name, g, Request::decode(attrs)?, data, phase)
}

fn guid_string(g: &Guid) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

fn names(store: &VarStore, phase: Phase) -> Vec<String> {
    store
        .variables(phase)
        .map(|v| format!("{}", v.name))
        .collect()
}

fn get_data(store: &VarStore, name: &str, g: &Guid) -> Option<Vec<u8>> {
    store.get(&u(name), g, BOOT).ok().map(|v| v.data.to_vec())
}

/// edk2's walk and lookup, written independently of the implementation: the first VAR_ADDED
/// copy, else the last in-transition one (`FindVariableEx`).
fn edk2_lookup(store: &[u8], name: &str, g: &Guid) -> Option<Vec<u8>> {
    let auth = store[..16] == AUTHENTICATED_VARIABLE_STORE_SIGNATURE;
    let (hdr, ns) = if auth { (60, 36) } else { (32, 8) };
    let size = u32::from_le_bytes(store[16..20].try_into().unwrap()) as usize;
    let mut want: Vec<u8> = u(name).iter().flat_map(|c| c.to_le_bytes()).collect();
    want.extend_from_slice(&[0, 0]);
    let mut off = 28;
    let mut in_transition = None;
    while off + hdr <= size && store[off..off + 2] == [0xaa, 0x55] {
        let state = store[off + 2];
        let rd = |o: usize| u32::from_le_bytes(store[o..o + 4].try_into().unwrap());
        let (attrs, mut nsz, mut dsz) = (
            rd(off + 4),
            rd(off + ns) as usize,
            rd(off + ns + 4) as usize,
        );
        if state == 0xff
            || attrs == u32::MAX
            || nsz == u32::MAX as usize
            || dsz == u32::MAX as usize
        {
            nsz = 0;
            dsz = 0;
        }
        let name_at = off + hdr;
        let data_at = name_at + nsz;
        if (state == 0x3f || state == 0x3e)
            && store[off + ns + 8..off + ns + 24] == g[..]
            && store[name_at..data_at] == want[..]
        {
            let data = store[data_at..data_at + dsz].to_vec();
            if state == 0x3f {
                return Some(data);
            }
            in_transition = Some(data);
        }
        off = (data_at + dsz + 3) & !3;
    }
    in_transition
}

// ---------------------------------------------------------------------------------------------
// Synthetic stores

#[test]
fn format_and_open() {
    let mut buf = vec![0u8; 4096];
    let store = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    assert_eq!(store.size(), 4096);
    assert_eq!(store.used_end(), 28);
    assert_eq!(&buf[..16], &AUTHENTICATED_VARIABLE_STORE_SIGNATURE);
    assert_eq!(&buf[16..28], &[0, 0x10, 0, 0, 0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    assert!(buf[28..].iter().all(|&b| b == 0xff));
    let store = VarStore::open(&mut buf).unwrap();
    assert_eq!(store.header_format(), HeaderFormat::Authenticated);
    assert_eq!(store.variables(BOOT).count(), 0);

    let mut erased = vec![0xffu8; 4096];
    assert_eq!(VarStore::open(&mut erased).err(), Some(OpenError::Erased));
    let (_, opened) = VarStore::open_or_format(&mut erased).unwrap();
    assert_eq!(opened, Opened::Formatted);
    let (_, opened) = VarStore::open_or_format(&mut erased).unwrap();
    assert_eq!(opened, Opened::Store);

    let mut junk = vec![0x11u8; 4096];
    assert_eq!(
        VarStore::open(&mut junk).err(),
        Some(OpenError::BadSignature)
    );
    let mut bad = buf.clone();
    bad[21] = 0xff;
    assert_eq!(VarStore::open(&mut bad).err(), Some(OpenError::NotHealthy));
    let mut bad = buf.clone();
    bad[16..20].copy_from_slice(&8192u32.to_le_bytes());
    assert_eq!(VarStore::open(&mut bad).err(), Some(OpenError::BadSize));
    let mut tiny = vec![0u8; 20];
    assert_eq!(
        VarStore::open(&mut tiny).err(),
        Some(OpenError::BufferTooSmall)
    );
}

#[test]
fn set_get_replace_append_delete() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("Alpha"), &VENDOR, NV_BS_RT, b"one", BOOT).unwrap();
    let v = s.get(&u("Alpha"), &VENDOR, BOOT).unwrap();
    assert_eq!(v.data, b"one");
    assert_eq!(v.attributes.bits(), NV_BS_RT);
    assert_eq!(v.state, VAR_ADDED);
    assert_eq!(
        (v.monotonic_count, v.timestamp, v.pub_key_index),
        (0, [0; 16], 0)
    );
    assert_eq!(v.offset, 28);
    // Record layout: 60-byte header, name with NUL, data, next record 4-aligned.
    assert_eq!(s.used_end(), (28 + 60 + 12 + 3 + 3) & !3);

    set(&mut s, &u("Alpha"), &VENDOR, NV_BS_RT, b"two!", BOOT).unwrap();
    assert_eq!(get_data(&s, "Alpha", &VENDOR).unwrap(), b"two!");
    assert_eq!(names(&s, BOOT), ["Alpha"]);
    // The old record is now VAR_ADDED & IN_DELETED_TRANSITION & DELETED.
    assert_eq!(s.as_bytes()[28 + 2], 0x3c);

    set(
        &mut s,
        &u("Alpha"),
        &VENDOR,
        NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
        b"+3",
        BOOT,
    )
    .unwrap();
    let v = s.get(&u("Alpha"), &VENDOR, BOOT).unwrap();
    assert_eq!(v.data, b"two!+3");
    assert_eq!(
        v.attributes.bits(),
        NV_BS_RT,
        "APPEND_WRITE is never stored"
    );

    // Same data again: nothing written.
    let end = s.used_end();
    set(&mut s, &u("Alpha"), &VENDOR, NV_BS_RT, b"two!+3", BOOT).unwrap();
    assert_eq!(s.used_end(), end);
    // Append of nothing: nothing written.
    set(
        &mut s,
        &u("Alpha"),
        &VENDOR,
        NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
        b"",
        BOOT,
    )
    .unwrap();
    assert_eq!(s.used_end(), end);

    // Append creates.
    set(
        &mut s,
        &u("Beta"),
        &VENDOR,
        BS_RT | EFI_VARIABLE_APPEND_WRITE,
        b"b",
        BOOT,
    )
    .unwrap();
    assert_eq!(get_data(&s, "Beta", &VENDOR).unwrap(), b"b");
    assert_eq!(names(&s, BOOT), ["Alpha", "Beta"]);

    // Delete: empty data, or attributes 0.
    set(&mut s, &u("Alpha"), &VENDOR, NV_BS_RT, b"", BOOT).unwrap();
    assert_eq!(
        s.get(&u("Alpha"), &VENDOR, BOOT).err(),
        Some(Status::NotFound)
    );
    set(&mut s, &u("Beta"), &VENDOR, 0, b"ignored", BOOT).unwrap();
    assert_eq!(names(&s, BOOT), Vec::<String>::new());
    assert_eq!(
        set(&mut s, &u("Beta"), &VENDOR, 0, b"", BOOT),
        Err(Status::NotFound)
    );
    assert_eq!(
        set(&mut s, &u("Gamma"), &VENDOR, NV_BS, b"", BOOT),
        Err(Status::NotFound)
    );
    // A direct delete clears only the DELETED bit, as edk2 does (0x3d in its stores).
    let deleted_beta = s
        .as_bytes()
        .windows(10)
        .position(|w| w == [b'B', 0, b'e', 0, b't', 0, b'a', 0, 0, 0])
        .unwrap()
        - 60;
    assert_eq!(s.as_bytes()[deleted_beta + 2], 0x3d);
}

#[test]
fn names_compare_whole() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(
        &mut s,
        &u("Boot0001"),
        &EFI_GLOBAL_VARIABLE,
        NV_BS_RT,
        b"x",
        BOOT,
    )
    .unwrap();
    assert!(s.get(&u("Boot000"), &EFI_GLOBAL_VARIABLE, BOOT).is_err());
    assert!(s.get(&u("Boot00010"), &EFI_GLOBAL_VARIABLE, BOOT).is_err());
    assert!(s.get(&u("Boot0001"), &VENDOR, BOOT).is_err());
    assert!(s.get(&u(""), &EFI_GLOBAL_VARIABLE, BOOT).is_err());
}

#[test]
fn next_variable_name_semantics() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"1", BOOT).unwrap();
    set(&mut s, &u("B"), &VENDOR, NV_BS, b"2", BOOT).unwrap();
    set(&mut s, &u("C"), &EFI_GLOBAL_VARIABLE, BS_RT, b"3", BOOT).unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"1'", BOOT).unwrap(); // moves A to the end

    let mut seen = Vec::new();
    let mut name: Vec<u16> = Vec::new();
    let mut g = [0u8; 16];
    loop {
        match s.next_variable_name(&name, &g, BOOT) {
            Ok(v) => {
                let mut out = vec![0u16; 16];
                let n = v.name.copy_with_nul(&mut out).unwrap();
                assert_eq!(out[n - 1], 0);
                name = out[..n - 1].to_vec();
                g = v.guid;
                seen.push(String::from_utf16(&name).unwrap());
            }
            Err(Status::NotFound) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(seen, ["B", "C", "A"]);
    assert_eq!(
        s.next_variable_name(&u("Nope"), &VENDOR, BOOT).err(),
        Some(Status::InvalidParameter)
    );
    assert_eq!(
        s.next_variable_name(&u("A"), &EFI_GLOBAL_VARIABLE, BOOT)
            .err(),
        Some(Status::InvalidParameter)
    );
    let v = s.next_variable_name(&[], &[0; 16], BOOT).unwrap();
    let mut tiny = [0u16; 1];
    assert_eq!(
        v.name.copy_with_nul(&mut tiny),
        Err(Status::BufferTooSmall(4))
    );

    // At runtime B (no RUNTIME_ACCESS) is invisible, and asking for what follows it is an
    // error.
    assert_eq!(names(&s, RT), ["C", "A"]);
    assert_eq!(
        s.next_variable_name(&u("B"), &VENDOR, RT).err(),
        Some(Status::InvalidParameter)
    );
    assert_eq!(s.get(&u("B"), &VENDOR, RT).err(), Some(Status::NotFound));
}

#[test]
fn attribute_rules() {
    // `VariableServiceSetVariable`'s refusals, in its order (UEFI 2.10 §8.2.3; edk2
    // MdeModulePkg/Universal/Variable/RuntimeDxe/Variable.c): a reserved bit, runtime without
    // boot-service access, NON_VOLATILE alone, a hardware error record, and the sizes.
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    let n = u("X");
    let inv = Err(Status::InvalidParameter);
    assert_eq!(
        set(&mut s, &n, &VENDOR, EFI_VARIABLE_RUNTIME_ACCESS, b"1", BOOT),
        inv
    );
    assert_eq!(
        set(&mut s, &n, &VENDOR, EFI_VARIABLE_NON_VOLATILE, b"1", BOOT),
        inv
    );
    assert_eq!(set(&mut s, &n, &VENDOR, NV_BS | 0x100, b"1", BOOT), inv);
    assert_eq!(set(&mut s, &n, &VENDOR, NV_BS | 0x80, b"1", BOOT), inv);
    assert_eq!(
        set(
            &mut s,
            &n,
            &VENDOR,
            NV_BS_RT | EFI_VARIABLE_HARDWARE_ERROR_RECORD,
            b"1",
            BOOT
        ),
        inv
    );
    // The deprecated counter-based bit turns the two combination refusals into UNSUPPORTED.
    assert_eq!(
        Request::decode(EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS),
        Err(Status::Unsupported)
    );
    assert_eq!(
        Request::decode(EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS),
        Err(Status::Unsupported)
    );
    // An authenticated write: UNSUPPORTED, the documented deviation (edk2 would verify the
    // payload and answer SECURITY_VIOLATION for a bad one).
    for auth in [
        EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS,
        EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS,
    ] {
        assert_eq!(
            set(&mut s, &n, &VENDOR, NV_BS_RT | auth, b"1", BOOT),
            Err(Status::Unsupported)
        );
    }
    // And through the typed path, whatever built the request.
    let forged = Request::write(Attributes {
        time_authenticated: true,
        ..Attributes::NV_BS_RT
    });
    assert_eq!(
        s.set(&n, &VENDOR, forged, b"1", BOOT),
        Err(Status::Unsupported)
    );
    assert_eq!(set(&mut s, &[], &VENDOR, NV_BS, b"1", BOOT), inv);
    assert_eq!(
        set(&mut s, &[0x41, 0, 0x42], &VENDOR, NV_BS, b"1", BOOT),
        inv
    );

    // What the word decodes to.
    assert_eq!(
        Request::decode(NV_BS_RT | EFI_VARIABLE_APPEND_WRITE),
        Ok(Request::append(Attributes::NV_BS_RT))
    );
    assert_eq!(Request::decode(0), Ok(Request::DELETE));
    assert_eq!(
        Request::decode(EFI_VARIABLE_APPEND_WRITE),
        Ok(Request {
            attributes: None,
            append: true
        })
    );
    for a in [
        Attributes::BS,
        Attributes::BS_RT,
        Attributes::NV_BS,
        Attributes::NV_BS_RT,
    ] {
        assert_eq!(Attributes::from_stored(a.bits()), Some(a));
        assert_eq!(Request::decode(a.bits()), Ok(Request::write(a)));
    }
    assert_eq!(Attributes::from_stored(EFI_VARIABLE_RUNTIME_ACCESS), None);
    assert_eq!(
        Attributes::from_stored(NV_BS_RT | EFI_VARIABLE_HARDWARE_ERROR_RECORD),
        None
    );
    assert_eq!(Attributes::from_stored(NV_BS_RT | 0x100), None);
    assert_eq!(
        Attributes::from_stored(NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS)
            .map(|a| a.time_authenticated),
        Some(true)
    );

    // "If a preexisting variable is rewritten with different attributes, SetVariable() shall
    // not modify the variable and shall return EFI_INVALID_PARAMETER" — append aside.
    set(&mut s, &n, &VENDOR, NV_BS, b"1", BOOT).unwrap();
    assert_eq!(set(&mut s, &n, &VENDOR, NV_BS_RT, b"2", BOOT), inv);
    assert_eq!(set(&mut s, &n, &VENDOR, BS_RT, b"2", BOOT), inv);
    set(
        &mut s,
        &n,
        &VENDOR,
        NV_BS | EFI_VARIABLE_APPEND_WRITE,
        b"2",
        BOOT,
    )
    .unwrap();
    assert_eq!(get_data(&s, "X", &VENDOR).unwrap(), b"12");

    // Size limit: header + name + data within PcdMaxVariableSize.
    let max_data = 0x2000 - 60 - 4;
    let big = vec![7u8; max_data];
    set(&mut s, &u("Y"), &VENDOR, NV_BS, &big, BOOT).unwrap_err(); // store too small
    let mut buf2 = vec![0u8; 0x8000];
    let mut s2 = VarStore::format(
        &mut buf2,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s2, &u("Y"), &VENDOR, NV_BS, &big, BOOT).unwrap();
    assert_eq!(
        set(
            &mut s2,
            &u("Z"),
            &VENDOR,
            NV_BS,
            &vec![7u8; max_data + 1],
            BOOT
        ),
        inv
    );
    assert_eq!(
        set(
            &mut s2,
            &u("Y"),
            &VENDOR,
            NV_BS | EFI_VARIABLE_APPEND_WRITE,
            b"!",
            BOOT
        ),
        inv
    );
}

#[test]
fn authenticated_variables_are_protected() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("db"), &VENDOR, NV_BS_RT, b"certs", BOOT).unwrap();
    // Pretend edk2 wrote it as a time-based authenticated variable.
    let at = s.get(&u("db"), &VENDOR, BOOT).unwrap().offset;
    let attrs = NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
    buf[at + 4..at + 8].copy_from_slice(&attrs.to_le_bytes());
    let mut s = VarStore::open(&mut buf).unwrap();
    let v = s.get(&u("db"), &VENDOR, BOOT).unwrap();
    assert_eq!(v.attributes.bits(), attrs);
    assert!(v.attributes.time_authenticated);
    // A delete without authentication: `ProcessVariable` (edk2 SecurityPkg/Library/
    // AuthVariableLib/AuthService.c) — "if the variable is already write-protected, it always
    // needs authentication before update" — EFI_WRITE_PROTECTED.
    assert_eq!(
        set(&mut s, &u("db"), &VENDOR, 0, b"", BOOT),
        Err(Status::WriteProtected)
    );
    // A rewrite with the plain attributes differs from the stored ones, which
    // `VariableServiceSetVariable` refuses first: EFI_INVALID_PARAMETER (UEFI 2.10 §8.2.3).
    assert_eq!(
        set(&mut s, &u("db"), &VENDOR, NV_BS_RT, b"", BOOT),
        Err(Status::InvalidParameter)
    );
    assert_eq!(
        set(&mut s, &u("db"), &VENDOR, NV_BS_RT, b"new", BOOT),
        Err(Status::InvalidParameter)
    );
    // Reclaim keeps it: it is a live variable, only not ours to change.
    s.reclaim().unwrap();
    assert_eq!(get_data(&s, "db", &VENDOR).unwrap(), b"certs");
}

#[test]
fn records_with_impossible_attributes_are_not_variables() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"a", BOOT).unwrap();
    set(&mut s, &u("B"), &VENDOR, NV_BS_RT, b"b", BOOT).unwrap();
    let at = s.get(&u("A"), &VENDOR, BOOT).unwrap().offset;
    let used = s.used_end();
    for word in [
        EFI_VARIABLE_RUNTIME_ACCESS,
        NV_BS_RT | EFI_VARIABLE_HARDWARE_ERROR_RECORD,
        NV_BS_RT | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS,
        NV_BS_RT | 0x100,
        0,
    ] {
        let mut buf = buf.clone();
        buf[at + 4..at + 8].copy_from_slice(&word.to_le_bytes());
        let mut s = VarStore::open(&mut buf).unwrap();
        assert_eq!(s.get(&u("A"), &VENDOR, BOOT).err(), Some(Status::NotFound));
        assert_eq!(names(&s, BOOT), ["B"], "{word:#x}");
        assert_eq!(
            s.query_info(NV_BS_RT, BOOT)
                .unwrap()
                .remaining_variable_storage_size as usize,
            4096 - 28 - (used - 28) / 2,
            "{word:#x}"
        );
        // It is not a copy of "A" either: a fresh "A" is a create, not an update.
        set(&mut s, &u("A"), &VENDOR, NV_BS, b"a2", BOOT).unwrap();
        assert_eq!(get_data(&s, "A", &VENDOR).unwrap(), b"a2");
        // And reclaim drops it.
        s.reclaim().unwrap();
        assert_eq!(s.records().count(), 2);
        assert_eq!(names(&s, BOOT), ["B", "A"]);
    }
}

#[test]
fn two_added_copies_walk_once() {
    // Flash cannot set a state bit back, so edk2 never leaves two VAR_ADDED copies of one
    // variable; a hostile store can. `FindVariableEx` names the first one the variable, so the
    // first is the live copy and GetNextVariableName must pass the other without looping on
    // it (found by the varstore_ops fuzz target).
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"old", BOOT).unwrap();
    let old = s.get(&u("A"), &VENDOR, BOOT).unwrap().offset;
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"new", BOOT).unwrap();
    set(&mut s, &u("Z"), &VENDOR, NV_BS_RT, b"z", BOOT).unwrap();
    buf[old + 2] = VAR_ADDED;
    let mut s = VarStore::open(&mut buf).unwrap();
    assert_eq!(get_data(&s, "A", &VENDOR).unwrap(), b"old");
    assert_eq!(names(&s, BOOT), ["A", "Z"]);
    let mut seen = Vec::new();
    let mut name: Vec<u16> = Vec::new();
    let mut g = [0u8; 16];
    while let Ok(v) = s.next_variable_name(&name, &g, BOOT) {
        seen.push(format!("{}", v.name));
        assert!(seen.len() <= 3, "the walk does not end: {seen:?}");
        name = v.name.iter().collect();
        g = v.guid;
    }
    assert_eq!(seen, ["A", "Z"]);
    assert_eq!(
        s.query_info(NV_BS_RT, BOOT)
            .unwrap()
            .remaining_variable_storage_size,
        4096 - 28 - 2 * 68
    );
    // Reclaim settles on that same copy.
    s.reclaim().unwrap();
    assert_eq!(get_data(&s, "A", &VENDOR).unwrap(), b"old");
    assert_eq!(s.records().count(), 2);
}

#[test]
fn malformed_names_are_not_variables() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("Ab"), &VENDOR, NV_BS_RT, b"a", BOOT).unwrap();
    set(&mut s, &u("B"), &VENDOR, NV_BS_RT, b"b", BOOT).unwrap();
    let at = s.get(&u("Ab"), &VENDOR, BOOT).unwrap().offset;
    // (NameSize, name bytes): odd, no NUL, a NUL in the middle. (The sizes keep the record's
    // length, so the chain behind it stays intact; a size that breaks the chain hides what
    // follows in edk2 too.)
    let cases: [(u32, &[u8]); 3] = [(5, b"A\0b\0\0\0"), (6, b"A\0b\0c\0"), (6, b"A\0\0\0b\0")];
    for (size, name) in cases {
        let mut buf = buf.clone();
        buf[at + 36..at + 40].copy_from_slice(&size.to_le_bytes());
        buf[at + 60..at + 66].copy_from_slice(name);
        let s = VarStore::open(&mut buf).unwrap();
        assert_eq!(s.get(&u("Ab"), &VENDOR, BOOT).err(), Some(Status::NotFound));
        assert_eq!(s.get(&u("A"), &VENDOR, BOOT).err(), Some(Status::NotFound));
        assert_eq!(names(&s, BOOT), ["B"], "{size} {name:?}");
        // The walk still finds B behind it.
        let v = s.next_variable_name(&[], &[0; 16], BOOT).unwrap();
        assert_eq!(format!("{}", v.name), "B");
    }
}

#[test]
fn runtime_rules() {
    let mut buf = vec![0u8; 4096];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("BootOnly"), &VENDOR, NV_BS, b"1", BOOT).unwrap();
    set(&mut s, &u("Volatile"), &VENDOR, BS_RT, b"1", BOOT).unwrap();
    set(&mut s, &u("Shared"), &VENDOR, NV_BS_RT, b"1", BOOT).unwrap();

    // "(CurrPtr->Attributes & EFI_VARIABLE_RUNTIME_ACCESS) == 0 && AtRuntime ()" in
    // `VariableServiceSetVariable`: EFI_WRITE_PROTECTED.
    assert_eq!(
        set(&mut s, &u("BootOnly"), &VENDOR, NV_BS, b"2", RT),
        Err(Status::WriteProtected)
    );
    // A record without NON_VOLATILE in a non-volatile store, at runtime: `UpdateVariable`'s
    // "Only variable that have NV attributes can be updated/deleted in Runtime",
    // EFI_INVALID_PARAMETER.
    assert_eq!(
        set(&mut s, &u("Volatile"), &VENDOR, BS_RT, b"2", RT),
        Err(Status::InvalidParameter)
    );
    // A create at runtime needs both bits (`UpdateVariable`): EFI_INVALID_PARAMETER.
    assert_eq!(
        set(&mut s, &u("New"), &VENDOR, BS_RT, b"2", RT),
        Err(Status::InvalidParameter)
    );
    assert_eq!(
        set(&mut s, &u("New"), &VENDOR, NV_BS, b"2", RT),
        Err(Status::InvalidParameter)
    );
    set(&mut s, &u("Shared"), &VENDOR, NV_BS_RT, b"2", RT).unwrap();
    set(&mut s, &u("New"), &VENDOR, NV_BS_RT, b"2", RT).unwrap();
    set(&mut s, &u("New"), &VENDOR, NV_BS_RT, b"", RT).unwrap();

    s.set_read_only(true);
    assert_eq!(
        set(&mut s, &u("Shared"), &VENDOR, NV_BS_RT, b"3", RT),
        Err(Status::WriteProtected)
    );
    assert_eq!(s.reclaim(), Err(Status::WriteProtected));
    assert_eq!(get_data(&s, "Shared", &VENDOR).unwrap(), b"2");
}

#[test]
fn a_volatile_store_is_read_only_at_runtime() {
    // UEFI 2.10 §8.2.3: "variables that have runtime access but that are not nonvolatile are
    // read-only data variables once ExitBootServices() is performed"; `UpdateVariable`'s
    // "if (Variable->Volatile)" at runtime answers EFI_WRITE_PROTECTED.
    let mut buf = vec![0u8; 4096];
    let mut s =
        VarStore::format(&mut buf, HeaderFormat::Authenticated, Volatility::Volatile).unwrap();
    assert_eq!(s.volatility(), Volatility::Volatile);
    set(&mut s, &u("V"), &VENDOR, BS_RT, b"1", BOOT).unwrap();
    set(
        &mut s,
        &u("B"),
        &VENDOR,
        EFI_VARIABLE_BOOTSERVICE_ACCESS,
        b"1",
        BOOT,
    )
    .unwrap();
    for (name, attrs, data) in [
        ("V", BS_RT, &b"2"[..]),
        ("V", BS_RT, b""),
        ("V", 0, b""),
        ("V", BS_RT | EFI_VARIABLE_APPEND_WRITE, b"+"),
        ("New", NV_BS_RT, b"x"),
        ("Nope", 0, b""),
    ] {
        assert_eq!(
            set(&mut s, &u(name), &VENDOR, attrs, data, RT),
            Err(Status::WriteProtected),
            "{name} {attrs:#x}"
        );
    }
    assert_eq!(get_data(&s, "V", &VENDOR).unwrap(), b"1");
    assert_eq!(names(&s, RT), ["V"]);
    // Before ExitBootServices it is an ordinary store.
    set(&mut s, &u("V"), &VENDOR, BS_RT, b"2", BOOT).unwrap();
    assert!(VarStore::open(&mut buf).unwrap().volatility() == Volatility::NonVolatile);
}

#[test]
fn query_info() {
    let mut buf = vec![0u8; 0x1000];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    let info = s.query_info(NV_BS_RT, BOOT).unwrap();
    assert_eq!(info.maximum_variable_storage_size, 0x1000 - 28);
    assert_eq!(info.remaining_variable_storage_size, 0x1000 - 28);
    assert_eq!(info.maximum_variable_size, 0x1000 - 28 - 60);

    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, &[1; 100], BOOT).unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS_RT, &[2; 100], BOOT).unwrap();
    let info = s.query_info(NV_BS_RT, RT).unwrap();
    // Only the live copy counts: 60 + 4 + 100 = 164, already 4-aligned.
    assert_eq!(info.remaining_variable_storage_size, 0x1000 - 28 - 164);

    let mut big = vec![0u8; 0x40000];
    let s = VarStore::format(
        &mut big,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    assert_eq!(
        s.query_info(NV_BS_RT, BOOT).unwrap().maximum_variable_size,
        0x2000 - 60
    );
    assert_eq!(
        s.query_info(BS_RT, BOOT).unwrap().maximum_variable_size,
        0x2000 - 60
    );

    assert_eq!(s.query_info(0, BOOT), Err(Status::InvalidParameter));
    assert_eq!(
        s.query_info(EFI_VARIABLE_NON_VOLATILE, BOOT),
        Err(Status::InvalidParameter)
    );
    assert_eq!(
        s.query_info(EFI_VARIABLE_RUNTIME_ACCESS, BOOT),
        Err(Status::InvalidParameter)
    );
    assert_eq!(s.query_info(NV_BS, RT), Err(Status::InvalidParameter));
    assert_eq!(
        s.query_info(NV_BS_RT | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS, BOOT),
        Err(Status::Unsupported)
    );
    // edk2 answers for the volatile store when only APPEND_WRITE is given.
    assert!(s.query_info(EFI_VARIABLE_APPEND_WRITE, BOOT).is_ok());
    assert_eq!(s.query_info(0x100, BOOT), Err(Status::Unsupported));
}

#[test]
fn reclaim_when_full() {
    let mut buf = vec![0u8; 0x1000];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("Keep"), &VENDOR, NV_BS_RT, b"keep me", BOOT).unwrap();
    // Rewriting one variable over and over fills the store with dead copies; every write must
    // still succeed by reclaiming.
    for i in 0..200u32 {
        let data = vec![i as u8; 50 + (i as usize % 7)];
        set(&mut s, &u("Churn"), &VENDOR, NV_BS_RT, &data, BOOT).unwrap();
        assert_eq!(get_data(&s, "Churn", &VENDOR).unwrap(), data);
        assert_eq!(get_data(&s, "Keep", &VENDOR).unwrap(), b"keep me");
    }
    let mut names_now = names(&s, BOOT);
    names_now.sort();
    assert_eq!(names_now, ["Churn", "Keep"]);
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(get_data(&s, "Keep", &VENDOR).unwrap(), b"keep me");
    assert_eq!(
        get_data(&s, "Churn", &VENDOR).unwrap(),
        vec![199u8; 50 + 199 % 7]
    );
    assert_eq!(
        edk2_lookup(&buf, "Churn", &VENDOR).unwrap(),
        vec![199u8; 50 + 199 % 7]
    );
}

#[test]
fn reuse_old_space_when_only_that_fits() {
    // Room for exactly one copy of a large variable, not two.
    let mut buf = vec![0u8; 28 + 1100];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("Small"), &VENDOR, NV_BS, b"s", BOOT).unwrap();
    set(&mut s, &u("Big"), &VENDOR, NV_BS, &[1; 600], BOOT).unwrap();
    set(&mut s, &u("Big"), &VENDOR, NV_BS, &[2; 700], BOOT).unwrap();
    assert_eq!(get_data(&s, "Big", &VENDOR).unwrap(), vec![2; 700]);
    set(
        &mut s,
        &u("Big"),
        &VENDOR,
        NV_BS | EFI_VARIABLE_APPEND_WRITE,
        &[3; 100],
        BOOT,
    )
    .unwrap();
    let mut want = vec![2; 700];
    want.extend_from_slice(&[3; 100]);
    assert_eq!(get_data(&s, "Big", &VENDOR).unwrap(), want);
    set(&mut s, &u("Big"), &VENDOR, NV_BS, &[4; 10], BOOT).unwrap();
    assert_eq!(get_data(&s, "Big", &VENDOR).unwrap(), vec![4; 10]);
    assert_eq!(get_data(&s, "Small", &VENDOR).unwrap(), b"s");
    assert_eq!(
        set(&mut s, &u("Huge"), &VENDOR, NV_BS, &[5; 1100], BOOT),
        Err(Status::OutOfResources)
    );
    assert_eq!(get_data(&s, "Big", &VENDOR).unwrap(), vec![4; 10]);
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(names(&s, BOOT), ["Small", "Big"]);
}

#[test]
fn out_of_resources_leaves_store_intact() {
    let mut buf = vec![0u8; 0x400];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    set(&mut s, &u("A"), &VENDOR, NV_BS, &[1; 500], BOOT).unwrap();
    assert_eq!(
        set(&mut s, &u("B"), &VENDOR, NV_BS, &[2; 500], BOOT),
        Err(Status::OutOfResources)
    );
    assert_eq!(get_data(&s, "A", &VENDOR).unwrap(), vec![1; 500]);
}

#[test]
fn plain_header_store() {
    let mut buf = vec![0u8; 0x1000];
    let mut s = VarStore::format(&mut buf, HeaderFormat::Plain, Volatility::NonVolatile).unwrap();
    set(&mut s, &u("P"), &VENDOR, NV_BS_RT, b"plain", BOOT).unwrap();
    set(&mut s, &u("P"), &VENDOR, NV_BS_RT, b"plain2", BOOT).unwrap();
    // Two 32-byte headers, "P\0" and 5 or 6 data bytes, each record 4-aligned.
    assert_eq!(s.used_end(), 28 + 44 + 44);
    assert_eq!(&buf[..16], &VARIABLE_STORE_SIGNATURE);
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(s.header_format(), HeaderFormat::Plain);
    let v = s.get(&u("P"), &VENDOR, BOOT).unwrap();
    assert_eq!(v.data, b"plain2");
    assert_eq!(v.monotonic_count, 0);
    assert_eq!(edk2_lookup(&buf, "P", &VENDOR).unwrap(), b"plain2");
}

/// Builds a store image holding the given (state, data) records of variable "V", in order.
fn store_with_states(records: &[(u8, &[u8])]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    let mut s = VarStore::format(
        &mut buf,
        HeaderFormat::Authenticated,
        Volatility::NonVolatile,
    )
    .unwrap();
    for (i, (_, data)) in records.iter().enumerate() {
        // Write each as a distinct name first, then rename by patching, to place raw records.
        set(&mut s, &u(&format!("V{i}")), &VENDOR, NV_BS_RT, data, BOOT).unwrap();
    }
    let mut off = 28;
    for (state, data) in records {
        buf[off + 2] = *state;
        // "Vi" -> "V" + NUL padding is not size-compatible; overwrite the digit with a second
        // letter shared by all records instead.
        buf[off + 60 + 2] = b'x';
        off = (off + 60 + 6 + data.len() + 3) & !3;
    }
    buf
}

/// Records of one variable as (state, data), and the value a reader must see.
type Case<'a> = (&'a [(u8, &'a [u8])], Option<&'a [u8]>);

#[test]
fn recovery_rules_for_each_edk2_intermediate_state() {
    let old: &[u8] = b"old";
    let new: &[u8] = b"new!";
    let cases: &[Case] = &[
        // Old marked in transition, new not written yet.
        (&[(0x3e, old)], Some(old)),
        // New header valid, data incomplete.
        (&[(0x3e, old), (0x7f, new)], Some(old)),
        // New added, old not yet deleted.
        (&[(0x3e, old), (0x3f, new)], Some(new)),
        // Done.
        (&[(0x3c, old), (0x3f, new)], Some(new)),
        // A delete interrupted after the in-transition copy was deleted.
        (&[(0x3c, old), (0x3d, new)], None),
    ];
    for (records, want) in cases {
        let mut buf = store_with_states(records);
        assert_eq!(
            edk2_lookup(&buf, "Vx", &VENDOR).as_deref(),
            *want,
            "{records:?}"
        );
        let mut s = VarStore::open(&mut buf).unwrap();
        assert_eq!(get_data(&s, "Vx", &VENDOR).as_deref(), *want, "{records:?}");
        let listed = names(&s, BOOT);
        assert_eq!(listed.len(), usize::from(want.is_some()), "{records:?}");
        // Reclaim keeps exactly the live copy, as VAR_ADDED.
        s.reclaim().unwrap();
        assert_eq!(get_data(&s, "Vx", &VENDOR).as_deref(), *want, "{records:?}");
        if want.is_some() {
            assert_eq!(s.as_bytes()[28 + 2], VAR_ADDED);
        }
        assert_eq!(s.records().count(), usize::from(want.is_some()));
        // And the store keeps working.
        set(&mut s, &u("Vx"), &VENDOR, NV_BS_RT, b"after", BOOT).unwrap();
        assert_eq!(get_data(&s, "Vx", &VENDOR).unwrap(), b"after");
    }
}

/// Runs `op` with power lost after every possible number of store writes and checks the
/// store reopens to either the state before or the state after.
fn crash_sweep(
    setup: impl Fn(&mut VarStore),
    op: impl Fn(&mut VarStore) -> Result<(), Status>,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    min_writes: usize,
) {
    let mut base = vec![0u8; 0x1000];
    {
        let mut s = VarStore::format(
            &mut base,
            HeaderFormat::Authenticated,
            Volatility::NonVolatile,
        )
        .unwrap();
        setup(&mut s);
    }
    for budget in 0.. {
        let mut buf = base.clone();
        let completed;
        {
            let mut s = VarStore::open(&mut buf).unwrap();
            s.write_budget = Some(budget);
            op(&mut s).unwrap();
            completed = s.write_budget != Some(0);
        }
        // Reboot.
        let mut s = VarStore::open(&mut buf).unwrap();
        let got = get_data(&s, "Target", &VENDOR);
        assert!(
            got.as_deref() == before || got.as_deref() == after,
            "budget {budget}: {got:?}"
        );
        assert_eq!(
            edk2_lookup(&buf_of(&s), "Target", &VENDOR),
            got,
            "budget {budget}"
        );
        assert_eq!(get_data(&s, "Other", &VENDOR).unwrap(), b"bystander");
        let listed = names(&s, BOOT).iter().filter(|n| *n == "Target").count();
        assert_eq!(listed, usize::from(got.is_some()), "budget {budget}");
        // The recovered store accepts further updates.
        set(&mut s, &u("Target"), &VENDOR, NV_BS_RT, b"later", BOOT).unwrap();
        assert_eq!(get_data(&s, "Target", &VENDOR).unwrap(), b"later");
        if completed {
            assert_eq!(got.as_deref(), after);
            // Power was lost at several points before the operation could finish.
            assert!(budget >= min_writes, "only {budget} writes");
            break;
        }
    }
}

fn buf_of(s: &VarStore) -> Vec<u8> {
    s.as_bytes().to_vec()
}

#[test]
fn crash_during_create() {
    crash_sweep(
        |s| set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap(),
        |s| set(s, &u("Target"), &VENDOR, NV_BS_RT, b"fresh", BOOT),
        None,
        Some(b"fresh"),
        6,
    );
}

#[test]
fn crash_during_replace() {
    crash_sweep(
        |s| {
            set(s, &u("Target"), &VENDOR, NV_BS_RT, b"old value", BOOT).unwrap();
            set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
        },
        |s| set(s, &u("Target"), &VENDOR, NV_BS_RT, b"new", BOOT),
        Some(b"old value"),
        Some(b"new"),
        6,
    );
}

#[test]
fn crash_during_replace_of_recovered_copy() {
    // The old value only exists as an in-transition copy (an earlier interrupted update).
    crash_sweep(
        |s| {
            set(s, &u("Target"), &VENDOR, NV_BS_RT, b"old value", BOOT).unwrap();
            set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
            let at = s.get(&u("Target"), &VENDOR, BOOT).unwrap().offset;
            s.clear_state(at, VAR_IN_DELETED_TRANSITION);
        },
        |s| set(s, &u("Target"), &VENDOR, NV_BS_RT, b"new", BOOT),
        Some(b"old value"),
        Some(b"new"),
        6,
    );
}

#[test]
fn crash_during_append() {
    crash_sweep(
        |s| {
            set(s, &u("Target"), &VENDOR, NV_BS_RT, b"abc", BOOT).unwrap();
            set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
        },
        |s| {
            set(
                s,
                &u("Target"),
                &VENDOR,
                NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
                b"def",
                BOOT,
            )
        },
        Some(b"abc"),
        Some(b"abcdef"),
        6,
    );
}

#[test]
fn crash_during_delete() {
    crash_sweep(
        |s| {
            set(s, &u("Target"), &VENDOR, NV_BS_RT, b"doomed", BOOT).unwrap();
            set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
        },
        |s| set(s, &u("Target"), &VENDOR, NV_BS_RT, b"", BOOT),
        Some(b"doomed"),
        None,
        1,
    );
}

#[test]
fn crash_after_a_crash() {
    // A partially written record at the end must not confuse the next append.
    let mut buf = vec![0u8; 0x1000];
    {
        let mut s = VarStore::format(
            &mut buf,
            HeaderFormat::Authenticated,
            Volatility::NonVolatile,
        )
        .unwrap();
        set(&mut s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
        s.write_budget = Some(4);
        set(&mut s, &u("Target"), &VENDOR, NV_BS_RT, &[9; 300], BOOT).unwrap();
    }
    let mut s = VarStore::open(&mut buf).unwrap();
    assert!(get_data(&s, "Target", &VENDOR).is_none());
    set(&mut s, &u("Short"), &VENDOR, NV_BS_RT, b"s", BOOT).unwrap();
    set(&mut s, &u("Target"), &VENDOR, NV_BS_RT, b"t", BOOT).unwrap();
    assert_eq!(names(&s, BOOT), ["Other", "Short", "Target"]);
    assert_eq!(edk2_lookup(&buf, "Target", &VENDOR).unwrap(), b"t");
}

fn rng(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn hostile_store_never_panics() {
    let mut base = vec![0u8; 0x800];
    {
        let mut s = VarStore::format(
            &mut base,
            HeaderFormat::Authenticated,
            Volatility::NonVolatile,
        )
        .unwrap();
        set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"aaaa", BOOT).unwrap();
        set(&mut s, &u("Bb"), &VENDOR, NV_BS, b"bbbbbbbb", BOOT).unwrap();
        set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"a2", BOOT).unwrap();
    }
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..5000 {
        let mut buf = base.clone();
        for _ in 0..1 + rng(&mut state) % 6 {
            let pos = 16 + rng(&mut state) as usize % 300;
            buf[pos] = match rng(&mut state) % 4 {
                0 => 0xff,
                1 => 0,
                _ => rng(&mut state) as u8,
            };
        }
        let Ok(mut s) = VarStore::open(&mut buf) else {
            continue;
        };
        let _ = names(&s, BOOT);
        let _ = s.next_variable_name(&u("A"), &VENDOR, RT);
        let _ = s.query_info(NV_BS_RT, BOOT);
        let _ = set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"zz", BOOT);
        let _ = set(
            &mut s,
            &u("C"),
            &VENDOR,
            NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
            &[1; 40],
            BOOT,
        );
        let _ = set(&mut s, &u("Bb"), &VENDOR, 0, b"", BOOT);
        let _ = s.reclaim();
        let _ = names(&s, RT);
    }
}

/// A formatted store holding one variable whose record ends at byte 93 (header 60, "A\0" 4,
/// one data byte), with the header's `Size` overwritten to `size`.
fn store_with_size(size: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    {
        let mut s = VarStore::format(
            &mut buf,
            HeaderFormat::Authenticated,
            Volatility::NonVolatile,
        )
        .unwrap();
        set(&mut s, &u("A"), &VENDOR, NV_BS_RT, b"x", BOOT).unwrap();
        assert_eq!(s.used_end(), 96);
    }
    buf[16..20].copy_from_slice(&size.to_le_bytes());
    buf
}

#[test]
fn unaligned_size_is_refused() {
    // Records are placed on 4-byte boundaries (`HEADER_ALIGN`), so a store whose `Size` is not
    // a multiple of 4 can hold a record whose aligned end lies past the store: here the record
    // ends at 93 and the next one would start at 96. Walking it would run past `Size`.
    for size in [93u32, 94, 95] {
        let mut buf = store_with_size(size);
        assert_eq!(
            VarStore::open(&mut buf).err(),
            Some(OpenError::BadSize),
            "size {size}"
        );
    }
    let mut buf = store_with_size(96);
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(s.get(&u("A"), &VENDOR, BOOT).unwrap().data, b"x");
}

#[test]
fn format_rounds_an_unaligned_buffer_down() {
    let mut buf = vec![0u8; 0x1003];
    {
        let mut s = VarStore::format(
            &mut buf,
            HeaderFormat::Authenticated,
            Volatility::NonVolatile,
        )
        .unwrap();
        assert_eq!(s.size(), 0x1000);
        set(
            &mut s,
            &u("A"),
            &VENDOR,
            NV_BS_RT,
            &[1; 0x1000 - 28 - 64],
            BOOT,
        )
        .unwrap();
        assert_eq!(s.used_end(), 0x1000);
    }
    assert_eq!(&buf[16..20], &0x1000u32.to_le_bytes());
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(s.size(), 0x1000);
    assert_eq!(
        s.get(&u("A"), &VENDOR, BOOT).unwrap().data.len(),
        0x1000 - 92
    );
}

#[test]
fn open_or_format_reformats_only_a_blank_or_erased_store() {
    let mut erased = vec![0xffu8; 4096];
    let (_, opened) = VarStore::open_or_format(&mut erased).unwrap();
    assert_eq!(opened, Opened::Formatted);
    let mut blank = vec![0u8; 4096];
    let (_, opened) = VarStore::open_or_format(&mut blank).unwrap();
    assert_eq!(opened, Opened::Formatted);
    assert_eq!(&blank[..16], &AUTHENTICATED_VARIABLE_STORE_SIGNATURE);

    // Anything that was once a store, or is not recognisably empty, is refused and left as
    // it is: the firmware runs without it rather than destroying what the OS wrote.
    let good = store_with_size(96);
    // (offset, byte) patches and the refusal each earns.
    let cases = [
        (21, 0xff, OpenError::NotHealthy),
        (20, 0, OpenError::NotHealthy),
        (16, 95, OpenError::BadSize),
        (3, good[3] ^ 1, OpenError::BadSignature),
    ];
    for (at, byte, want) in cases {
        let mut buf = good.clone();
        buf[at] = byte;
        let before = buf.clone();
        assert_eq!(VarStore::open_or_format(&mut buf).err(), Some(want));
        assert_eq!(buf, before, "{want:?}");
        assert_eq!(VarStore::open(&mut buf).err(), Some(want));
    }
    let mut junk = vec![0x11u8; 4096];
    assert_eq!(
        VarStore::open_or_format(&mut junk).err(),
        Some(OpenError::BadSignature)
    );
    // Half of it is no store: refused, and not touched on the way.
    let mut small = vec![0xffu8; 100];
    small[99] = 1;
    let before = small.clone();
    assert_eq!(
        VarStore::open_or_format(&mut small).err(),
        Some(OpenError::BufferTooSmall)
    );
    assert_eq!(small, before);
    let mut tiny = vec![0xffu8; 20];
    assert_eq!(
        VarStore::open_or_format(&mut tiny).err(),
        Some(OpenError::BufferTooSmall)
    );
    assert_eq!(
        VarStore::open(&mut blank[..0]).err(),
        Some(OpenError::BufferTooSmall)
    );
    assert_eq!(
        VarStore::open(&mut vec![0u8; 4096]).err(),
        Some(OpenError::Blank)
    );
}

/// The store in half its window: compaction through the other half, and what a crash leaves.
mod halves {
    use super::*;

    const WINDOW: usize = 0x1000;
    const HALF: usize = WINDOW / 2;

    fn open(window: &mut [u8]) -> (VarStore<'_>, Opened) {
        VarStore::open_or_format(window).unwrap()
    }

    fn contents(s: &VarStore) -> Vec<(String, u32, Vec<u8>)> {
        let mut v: Vec<_> = s
            .variables(BOOT)
            .map(|v| (format!("{}", v.name), v.attributes.bits(), v.data.to_vec()))
            .collect();
        v.sort();
        v
    }

    /// A window whose store has no room at its end for another copy of Target, dead records among
    /// the live ones, and one live record that is only an in-transition copy.
    fn full() -> Vec<u8> {
        let mut w = vec![0u8; WINDOW];
        let (mut s, opened) = open(&mut w);
        assert_eq!(opened, Opened::Formatted);
        set(&mut s, &u("Dead"), &VENDOR, NV_BS_RT, &[7; 90], BOOT).unwrap();
        set(&mut s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
        set(&mut s, &u("Dead"), &VENDOR, NV_BS_RT, b"", BOOT).unwrap();
        set(&mut s, &u("Moved"), &VENDOR, NV_BS, &[3; 201], BOOT).unwrap();
        let at = s.get(&u("Moved"), &VENDOR, BOOT).unwrap().offset;
        s.clear_state(at, VAR_IN_DELETED_TRANSITION);
        let mut fill = 0u8;
        while s.used_end() + 400 < s.size() {
            fill += 1;
            set(&mut s, &u("Target"), &VENDOR, NV_BS_RT, &[fill; 130], BOOT).unwrap();
        }
        set(&mut s, &u("Target"), &VENDOR, NV_BS_RT, b"old", BOOT).unwrap();
        assert!(s.used_end() + 60 + 14 + 400 > s.size(), "not full");
        w
    }

    /// Cut `op` on [`full`] short after every number of store writes, and the next open after every
    /// number of its own: whatever is left holds all of the old state or all of the new one.
    fn sweep(op: impl Fn(&mut VarStore) -> Result<(), Status>) {
        let mut before_window = full();
        let before = contents(&open(&mut before_window).0);
        let mut after_window = full();
        let after = {
            let (mut s, _) = open(&mut after_window);
            op(&mut s).unwrap();
            contents(&s)
        };
        let (mut kept, mut recovered) = (0, 0);
        for budget in 0.. {
            let mut w = full();
            let completed = {
                let (mut s, _) = open(&mut w);
                s.write_budget = Some(budget);
                let _ = op(&mut s);
                s.write_budget != Some(0)
            };
            // Power lost again while the next open puts the store right.
            for again in [0, 1, 2, 5, 11, 23] {
                let mut w = w.clone();
                {
                    let (first, second) = w.split_at_mut(HALF);
                    let mut s = VarStore::open(first).unwrap();
                    s.spare = Some(second);
                    s.write_budget = Some(again);
                    s.recover();
                }
                assert!([&before, &after].contains(&&contents(&open(&mut w).0)));
            }
            let (mut s, opened) = open(&mut w);
            let got = contents(&s);
            assert!(got == before || got == after, "budget {budget}: {got:?}");
            match opened {
                Opened::Store => kept += 1,
                Opened::Recovered => {
                    recovered += 1;
                    assert_eq!(
                        got, after,
                        "budget {budget}: a sealed copy is the new state"
                    );
                }
                other => panic!("budget {budget}: {other:?}"),
            }
            // The store goes on working, and nothing is left to recover.
            set(&mut s, &u("Later"), &VENDOR, NV_BS_RT, b"later", BOOT).unwrap();
            let with_later = contents(&s);
            let (s, opened) = open(&mut w);
            assert_eq!((contents(&s), opened), (with_later, Opened::Store));
            if completed {
                assert_eq!(got, after);
                break;
            }
        }
        assert!(
            kept > 5 && recovered > 5,
            "{kept} kept, {recovered} recovered"
        );
    }

    #[test]
    fn a_write_that_needs_room_is_all_or_nothing() {
        sweep(|s| set(s, &u("Target"), &VENDOR, NV_BS_RT, &[9; 400], BOOT));
    }

    #[test]
    fn an_append_that_needs_room_is_all_or_nothing() {
        sweep(|s| {
            set(
                s,
                &u("Target"),
                &VENDOR,
                NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
                &[9; 401],
                BOOT,
            )
        });
    }

    #[test]
    fn a_reclaim_loses_nothing() {
        sweep(|s| s.reclaim());
    }

    #[test]
    fn a_full_store_takes_a_new_value_in_the_old_ones_place() {
        let mut w = vec![0u8; WINDOW];
        let (mut s, _) = open(&mut w);
        let room = s.size() - 28 - 60 - 4;
        set(&mut s, &u("B"), &VENDOR, NV_BS, &vec![1; room], BOOT).unwrap();
        set(&mut s, &u("B"), &VENDOR, NV_BS, &vec![2; room], BOOT).unwrap();
        let before = contents(&s);
        assert_eq!(before, [("B".into(), NV_BS, vec![2; room])]);
        for (n, len) in [("C", 0), ("B", room + 1)] {
            assert_eq!(
                set(&mut s, &u(n), &VENDOR, NV_BS, &vec![3; len.max(1)], BOOT),
                Err(Status::OutOfResources)
            );
            assert_eq!(contents(&s), before, "a refusal changes nothing");
        }
    }

    #[test]
    fn a_broken_seal_is_not_followed() {
        // Cut short right after the seal, so the second half holds a good copy.
        let sealed_window = (0..)
            .find_map(|budget| {
                let mut w = full();
                let (mut s, _) = open(&mut w);
                s.write_budget = Some(budget);
                s.reclaim().unwrap();
                (w[HALF + COPY_STATE] == SEALED).then_some(w)
            })
            .unwrap();
        let mut good = sealed_window.clone();
        let (s, opened) = open(&mut good);
        assert_eq!(opened, Opened::Recovered);
        let want = contents(&s);
        // The signature, the end, the checksum, the state, a record.
        for at in [0, 15, 16, 18, 20, 23, COPY_STATE, 28, 60, 100] {
            let mut w = sealed_window.clone();
            w[HALF + at] ^= 0x10;
            let (s, opened) = open(&mut w);
            assert_eq!(opened, Opened::Store, "byte {at}");
            assert_eq!(contents(&s), want);
        }
    }

    /// A store over the whole window, as edk2 and Cardea before the halves left it.
    fn whole(fill: impl Fn(&mut VarStore)) -> Vec<u8> {
        let mut w = vec![0u8; WINDOW];
        let mut s =
            VarStore::format(&mut w, HeaderFormat::Authenticated, Volatility::NonVolatile).unwrap();
        fill(&mut s);
        w
    }

    #[test]
    fn a_store_over_the_whole_window_moves_into_half_of_it() {
        // Within the first half already, and past it with dead records to drop.
        for churn in [1, 30] {
            let mut w = whole(|s| {
                set(s, &u("Other"), &VENDOR, NV_BS_RT, b"bystander", BOOT).unwrap();
                for i in 0..churn {
                    set(s, &u("Target"), &VENDOR, NV_BS_RT, &[i; 40], BOOT).unwrap();
                }
            });
            let before = contents(&VarStore::open(&mut w).unwrap());
            let (s, opened) = open(&mut w);
            assert_eq!((s.size(), opened), (HALF, Opened::Halved));
            assert_eq!(contents(&s), before);
            // Firmware that knows nothing of the halves finds the same store.
            assert_eq!(contents(&VarStore::open(&mut w).unwrap()), before);
            assert_eq!(open(&mut w).1, Opened::Store);
        }
    }

    #[test]
    fn a_store_that_does_not_fit_in_half_the_window_is_left_whole() {
        let mut w = whole(|s| {
            for n in ["A", "B", "C"] {
                set(s, &u(n), &VENDOR, NV_BS_RT, &[1; 900], BOOT).unwrap();
            }
        });
        let before = w.clone();
        let (s, opened) = open(&mut w);
        assert_eq!((s.size(), opened), (WINDOW, Opened::Unsplit));
        assert_eq!(s.variables(BOOT).count(), 3);
        assert_eq!(w, before);
    }

    #[test]
    fn data_an_earlier_firmware_stored_is_no_sealed_copy() {
        // A variable whose data holds a good seal exactly where the second half will start.
        let mut copy = whole(|s| set(s, &u("PK"), &VENDOR, NV_BS_RT, b"forged", BOOT).unwrap());
        let end = VarStore::open(&mut copy).unwrap().used_end();
        copy[..16].copy_from_slice(&COPY_SIGNATURE);
        copy[16..20].copy_from_slice(&(end as u32).to_le_bytes());
        let sum = crc32(&copy[28..end]);
        copy[20..24].copy_from_slice(&sum.to_le_bytes());
        copy[COPY_STATE] = SEALED;
        let at = 28 + 60 + 4;
        let mut data = vec![0u8; HALF - at];
        data.extend_from_slice(&copy[..end]);
        // Deleted since, and from a write cut short before its record existed: the second leaves
        // the data past the end of a store that is within the first half.
        let deleted = whole(|s| {
            set(s, &u("V"), &VENDOR, NV_BS_RT, &data, BOOT).unwrap();
            set(s, &u("V"), &VENDOR, NV_BS_RT, b"", BOOT).unwrap();
        });
        let cut = (0..)
            .map(|budget| {
                whole(|s| {
                    s.write_budget = Some(budget);
                    set(s, &u("V"), &VENDOR, NV_BS_RT, &data, BOOT).unwrap();
                })
            })
            .find(|w| sealed(&w[HALF..], HALF).is_some())
            .unwrap();
        for mut w in [deleted, cut] {
            assert!(
                sealed(&w[HALF..], HALF).is_some(),
                "the forgery is in place"
            );
            let (s, opened) = open(&mut w);
            assert_eq!(opened, Opened::Halved);
            assert_eq!(s.variables(BOOT).count(), 0);
            assert_eq!(open(&mut w).1, Opened::Store);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Load options

#[test]
fn load_option_round_trip() {
    let path = [
        0x04, 0x04, 0x0c, 0x00, b'\\', 0, b'x', 0, 0, 0, 0, 0, // file path node (len 12)
        0x7f, 0xff, 0x04, 0x00, // end
    ];
    let opt =
        load_option::build(load_option::LOAD_OPTION_ACTIVE, &u("Fedora"), &path, b"opt").unwrap();
    let mut out = vec![0u8; 8];
    assert_eq!(
        load_option::encode(1, &u("Fedora"), &path, b"opt", &mut out),
        Err(load_option::EncodeError::BufferTooSmall(opt.len()))
    );
    let lo = LoadOption::parse(&opt).unwrap();
    assert!(lo.is_active());
    assert!(!lo.is_hidden());
    assert_eq!(lo.category(), load_option::LOAD_OPTION_CATEGORY_BOOT);
    assert_eq!(format!("{}", lo.description), "Fedora");
    assert_eq!(lo.file_path_list, &path);
    assert_eq!(lo.optional_data, b"opt");
    let nodes: Vec<_> = lo.device_path().map(Result::unwrap).collect();
    assert_eq!(nodes.len(), 1);
    assert_eq!((nodes[0].kind, nodes[0].sub), (4, 4));

    assert_eq!(
        LoadOption::parse(&opt[..5]),
        Err(load_option::LoadOptionError::Truncated)
    );
    assert_eq!(
        LoadOption::parse(&opt[..10]),
        Err(load_option::LoadOptionError::UnterminatedDescription)
    );
    assert_eq!(
        LoadOption::parse(&opt[..20 + 8]),
        Err(load_option::LoadOptionError::FilePathTooLong)
    );
    assert!(load_option::build(0, &[0x41, 0], &path, b"").is_none());
    assert_eq!(
        load_option::encode(0, &[0x41, 0], &path, b"", &mut out),
        Err(load_option::EncodeError::NulInDescription)
    );
    let mut cut = opt.clone();
    cut[4..6].copy_from_slice(&3u16.to_le_bytes()); // a path list shorter than a node header
    let lo = LoadOption::parse(&cut).unwrap();
    assert_eq!(
        lo.device_path().next(),
        Some(Err(cardea_devpath::Error::Truncated))
    );
    let mut bad = opt.clone();
    bad[20 + 2..20 + 4].copy_from_slice(&2u16.to_le_bytes()); // node length below its header
    let lo = LoadOption::parse(&bad).unwrap();
    assert_eq!(
        lo.device_path().next(),
        Some(Err(cardea_devpath::Error::BadNodeLength))
    );
    for len in 0..opt.len() {
        let _ = LoadOption::parse(&opt[..len]).map(|o| o.device_path().count());
    }
}

// ---------------------------------------------------------------------------------------------
// The Fedora 44 store fixture, found through $CARDEA_FIXTURES/f44-efi.vars.

/// The fixture, or a loud failure: these tests are `#[ignore]`d, so whoever runs them asked
/// for the fixture and must not get a vacuous pass.
fn fixture() -> Vec<u8> {
    let dir = std::env::var_os("CARDEA_FIXTURES")
        .expect("CARDEA_FIXTURES must name the directory holding f44-efi.vars");
    let path: PathBuf = [dir.into(), PathBuf::from("f44-efi.vars")].iter().collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn boot_order(s: &VarStore) -> Vec<u16> {
    s.get(&u("BootOrder"), &EFI_GLOBAL_VARIABLE, BOOT)
        .unwrap()
        .data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

#[ignore = "needs CARDEA_FIXTURES=<dir> holding pe/*.efi and f44-efi.vars; run with `cargo test -- --ignored`"]
#[test]
fn fixture_lists_variables() {
    let mut buf = fixture();
    let s = VarStore::open(&mut buf).unwrap();
    assert_eq!(s.header_format(), HeaderFormat::Authenticated);
    assert_eq!(s.size(), 0x40000);
    eprintln!("{:<32} {:<36} {:>5} {:>5}", "name", "guid", "attr", "size");
    let mut count = 0;
    for v in s.variables(BOOT) {
        eprintln!(
            "{:<32} {} {:#05x} {:>5}",
            format!("{}", v.name),
            guid_string(&v.guid),
            v.attributes.bits(),
            v.data.len()
        );
        // Each live variable is what an independent edk2-rule lookup finds.
        assert_eq!(
            edk2_lookup(&buf_of(&s), &format!("{}", v.name), &v.guid).as_deref(),
            Some(v.data)
        );
        count += 1;
    }
    eprintln!("{count} live variables; {} records", s.records().count());
    assert!(count > 10);

    let order = boot_order(&s);
    eprintln!("BootOrder: {order:04x?}");
    assert!(!order.is_empty());
    for n in &order {
        let name = format!("Boot{n:04X}");
        let v = s.get(&u(&name), &EFI_GLOBAL_VARIABLE, BOOT).unwrap();
        let lo = LoadOption::parse(v.data).unwrap();
        let nodes: Vec<_> = lo.device_path().collect();
        eprintln!(
            "{name}: attrs {:#x} \"{}\" {} path bytes, {} nodes (first type {:#x}/{:#x}), {} optional bytes",
            lo.attributes,
            lo.description,
            lo.file_path_list.len(),
            nodes.len(),
            nodes[0].unwrap().kind,
            nodes[0].unwrap().sub,
            lo.optional_data.len()
        );
        assert!(nodes.iter().all(Result::is_ok));
        assert_eq!(v.attributes.bits(), NV_BS_RT);
    }
    let fedora = order.iter().any(|n| {
        let v = s
            .get(&u(&format!("Boot{n:04X}")), &EFI_GLOBAL_VARIABLE, BOOT)
            .unwrap();
        format!("{}", LoadOption::parse(v.data).unwrap().description) == "Fedora"
    });
    assert!(fedora, "the Fedora boot entry is in BootOrder");

    // Every record dead or alive is accounted for by edk2's states.
    for r in s.records() {
        assert!(
            [0x3f, 0x3e, 0x3d, 0x3c].contains(&r.state),
            "state {:#x} at {:#x}",
            r.state,
            r.offset
        );
    }
}

#[ignore = "needs CARDEA_FIXTURES=<dir> holding pe/*.efi and f44-efi.vars; run with `cargo test -- --ignored`"]
#[test]
fn fixture_survives_updates() {
    let mut buf = fixture();
    let original = buf.clone();
    let before: Vec<(String, Guid, Vec<u8>)> = {
        let s = VarStore::open(&mut buf).unwrap();
        s.variables(BOOT)
            .map(|v| (format!("{}", v.name), v.guid, v.data.to_vec()))
            .collect()
    };
    let mut s = VarStore::open(&mut buf).unwrap();

    // Replace BootOrder, append to it, add and delete a Boot entry.
    let order = boot_order(&s);
    let mut reversed: Vec<u8> = order.iter().rev().flat_map(|n| n.to_le_bytes()).collect();
    set(
        &mut s,
        &u("BootOrder"),
        &EFI_GLOBAL_VARIABLE,
        NV_BS_RT,
        &reversed,
        BOOT,
    )
    .unwrap();
    set(
        &mut s,
        &u("BootOrder"),
        &EFI_GLOBAL_VARIABLE,
        NV_BS_RT | EFI_VARIABLE_APPEND_WRITE,
        &0x0042u16.to_le_bytes(),
        BOOT,
    )
    .unwrap();
    reversed.extend_from_slice(&0x0042u16.to_le_bytes());
    let path = [0x7f, 0xff, 0x04, 0x00];
    let opt = load_option::build(1, &u("Cardea test"), &path, &[]).unwrap();
    set(
        &mut s,
        &u("Boot0042"),
        &EFI_GLOBAL_VARIABLE,
        NV_BS_RT,
        &opt,
        BOOT,
    )
    .unwrap();
    set(
        &mut s,
        &u("Timeout"),
        &EFI_GLOBAL_VARIABLE,
        NV_BS_RT,
        b"",
        BOOT,
    )
    .unwrap();

    // Fill the store with churn to force several reclaims.
    let mut reclaims = 0;
    let mut last_end = s.used_end();
    for i in 0..2000u32 {
        let data = vec![(i % 251) as u8; 1000 + (i as usize * 37) % 3000];
        set(
            &mut s,
            &u(&format!("Churn{}", i % 5)),
            &VENDOR,
            NV_BS_RT,
            &data,
            BOOT,
        )
        .unwrap();
        let end = s.used_end();
        if end < last_end {
            reclaims += 1;
        }
        last_end = end;
    }
    eprintln!("{reclaims} reclaims");
    assert!(reclaims >= 3);
    for i in 0..5 {
        set(
            &mut s,
            &u(&format!("Churn{i}")),
            &VENDOR,
            NV_BS_RT,
            b"",
            BOOT,
        )
        .unwrap();
    }

    // Reopen: everything that was there is still there, except what we changed.
    let mut s = VarStore::open(&mut buf).unwrap();
    for (name, g, data) in &before {
        let got = s.get(&u(name), g, BOOT).map(|v| v.data.to_vec());
        match name.as_str() {
            "BootOrder" => assert_eq!(got.unwrap(), reversed),
            "Timeout" => assert_eq!(got, Err(Status::NotFound)),
            _ => assert_eq!(&got.unwrap(), data, "{name}"),
        }
        if name != "Timeout" {
            assert!(edk2_lookup(&buf_of(&s), name, g).is_some(), "{name}");
        }
    }
    let lo_data = s
        .get(&u("Boot0042"), &EFI_GLOBAL_VARIABLE, BOOT)
        .unwrap()
        .data
        .to_vec();
    assert_eq!(
        format!("{}", LoadOption::parse(&lo_data).unwrap().description),
        "Cardea test"
    );
    assert_eq!(s.variables(BOOT).count(), before.len());

    // An explicit reclaim compacts to just the live records.
    s.reclaim().unwrap();
    assert_eq!(s.records().count(), before.len());
    let info = s.query_info(NV_BS_RT, BOOT).unwrap();
    assert_eq!(
        info.remaining_variable_storage_size as usize,
        0x40000 - 28 - (s.used_end() - 28)
    );
    eprintln!("after reclaim: {:#x} bytes used, {info:?}", s.used_end());
    assert!(buf[..] != original[..]);
}

mod two_stores {
    use super::*;

    /// A non-volatile and a volatile store over fresh buffers.
    fn stores<'a>(nv: &'a mut [u8], volatile: &'a mut [u8]) -> Stores<'a> {
        Stores::new(
            VarStore::format(nv, HeaderFormat::Authenticated, Volatility::NonVolatile).unwrap(),
            VarStore::format(volatile, HeaderFormat::Authenticated, Volatility::Volatile).unwrap(),
        )
    }

    /// Every (name, store) GetNextVariableName visits, in order, from a 64-unit buffer.
    fn names(s: &Stores) -> Vec<String> {
        let mut buf = [0u16; 64];
        let mut out = Vec::new();
        loop {
            match s.next_name(&mut buf, &VENDOR, BOOT) {
                Ok((g, size)) => {
                    assert_eq!(g, VENDOR);
                    let n = buf.iter().position(|&c| c == 0).unwrap();
                    assert_eq!(size, (n + 1) * 2);
                    out.push(String::from_utf16(&buf[..n]).unwrap());
                }
                Err(Status::NotFound) => return out,
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    #[test]
    fn a_variable_is_found_in_whichever_store_holds_it() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        s.set(&u("Kept"), &VENDOR, NV_BS_RT, b"nv", BOOT).unwrap();
        s.set(&u("Now"), &VENDOR, BS_RT, b"ram", BOOT).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(
            s.get(&u("Kept"), &VENDOR, Some(&mut out), BOOT),
            Ok((NV_BS_RT, 2))
        );
        assert_eq!(&out[..2], b"nv");
        assert_eq!(s.get(&u("Now"), &VENDOR, None, BOOT), Ok((BS_RT, 3)));
        assert!(s.volatile.get(&u("Now"), &VENDOR, BOOT).is_ok());
        assert!(s.nv.get(&u("Now"), &VENDOR, BOOT).is_err());
        // Data that does not fit is not copied; the size comes back for the caller to answer.
        let mut short = [0u8; 1];
        assert_eq!(
            s.get(&u("Now"), &VENDOR, Some(&mut short), BOOT),
            Ok((BS_RT, 3))
        );
        assert_eq!(short, [0]);
    }

    #[test]
    fn enumeration_walks_the_volatile_store_then_the_non_volatile_one() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        for n in ["N1", "N2"] {
            s.set(&u(n), &VENDOR, NV_BS_RT, b"x", BOOT).unwrap();
        }
        for n in ["V1", "V2"] {
            s.set(&u(n), &VENDOR, BS_RT, b"x", BOOT).unwrap();
        }
        assert_eq!(names(&s), ["V1", "V2", "N1", "N2"]);
        // Either store alone.
        s.set(&u("V1"), &VENDOR, 0, b"", BOOT).unwrap();
        s.set(&u("V2"), &VENDOR, 0, b"", BOOT).unwrap();
        assert_eq!(names(&s), ["N1", "N2"]);
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        s.set(&u("V1"), &VENDOR, BS_RT, b"x", BOOT).unwrap();
        assert_eq!(names(&s), ["V1"]);
    }

    #[test]
    fn enumeration_refuses_an_unterminated_name_and_a_buffer_too_small() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        s.set(&u("LongerName"), &VENDOR, NV_BS_RT, b"x", BOOT)
            .unwrap();
        let mut full = [1u16; 4];
        assert_eq!(
            s.next_name(&mut full, &VENDOR, BOOT),
            Err(Status::InvalidParameter)
        );
        let mut small = [0u16; 4];
        assert!(matches!(
            s.next_name(&mut small, &VENDOR, BOOT),
            Err(Status::BufferTooSmall(22))
        ));
    }

    #[test]
    fn a_variable_does_not_change_store() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        s.set(&u("Kept"), &VENDOR, NV_BS_RT, b"nv", BOOT).unwrap();
        s.set(&u("Now"), &VENDOR, BS_RT, b"ram", BOOT).unwrap();
        assert_eq!(
            s.set(&u("Kept"), &VENDOR, BS_RT, b"x", BOOT),
            Err(Status::InvalidParameter)
        );
        assert_eq!(
            s.set(&u("Now"), &VENDOR, NV_BS_RT, b"x", BOOT),
            Err(Status::InvalidParameter)
        );
        // Deleting finds the store it is in.
        s.set(&u("Now"), &VENDOR, 0, b"", BOOT).unwrap();
        assert!(s.volatile.get(&u("Now"), &VENDOR, BOOT).is_err());
        s.set(&u("Kept"), &VENDOR, NV_BS_RT, b"", BOOT).unwrap();
        assert!(s.nv.get(&u("Kept"), &VENDOR, BOOT).is_err());
        // Once gone, the name is free for either store.
        s.set(&u("Kept"), &VENDOR, BS_RT, b"ram", BOOT).unwrap();
        assert!(s.volatile.get(&u("Kept"), &VENDOR, BOOT).is_ok());
    }

    #[test]
    fn after_exit_boot_services_only_the_non_volatile_store_changes() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        s.set(&u("Now"), &VENDOR, BS_RT, b"ram", BOOT).unwrap();
        s.exit_boot_services();
        assert!(s.volatile.is_read_only());
        assert!(s.set(&u("Now"), &VENDOR, BS_RT, b"new", RT).is_err());
        assert!(s.set(&u("Other"), &VENDOR, BS_RT, b"new", RT).is_err());
        s.set(&u("Kept"), &VENDOR, NV_BS_RT, b"nv", RT).unwrap();
        assert_eq!(s.get(&u("Kept"), &VENDOR, None, RT), Ok((NV_BS_RT, 2)));
    }

    #[test]
    fn query_info_answers_for_the_store_its_attributes_name() {
        let (mut a, mut b) = (vec![0u8; 32768], vec![0u8; 8192]);
        let s = stores(&mut a, &mut b);
        let nv = s.query_info(NV_BS_RT, BOOT).unwrap();
        let ram = s.query_info(BS_RT, BOOT).unwrap();
        assert!(nv.maximum_variable_storage_size > ram.maximum_variable_storage_size);
    }

    /// The variables only the firmware writes (edk2's VarCheckUefiLib, plus the two modes of UEFI
    /// 2.10 §32.3 it has no entry for).
    const FIRMWARES: [&str; 11] = [
        "SecureBoot",
        "SetupMode",
        "AuditMode",
        "DeployedMode",
        "SignatureSupport",
        "VendorKeys",
        "PKDefault",
        "KEKDefault",
        "dbDefault",
        "dbxDefault",
        "dbtDefault",
    ];

    #[test]
    fn a_caller_cannot_write_or_delete_what_the_firmware_says() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        for n in FIRMWARES {
            let n = u(n);
            for phase in [BOOT, RT] {
                for (attrs, data) in [
                    (0, &b""[..]),
                    (BS_RT, b""),
                    (BS_RT, b"\x01"),
                    (NV_BS_RT, b"\x01"),
                ] {
                    assert_eq!(
                        s.set(&n, &EFI_GLOBAL_VARIABLE, attrs, data, phase),
                        Err(Status::WriteProtected)
                    );
                }
            }
            // The firmware's own writes do not pass the policy.
            s.set_own(&n, &EFI_GLOBAL_VARIABLE, BS_RT, b"\x00", BOOT)
                .unwrap();
            assert_eq!(
                s.set(&n, &EFI_GLOBAL_VARIABLE, 0, b"", BOOT),
                Err(Status::WriteProtected)
            );
            assert_eq!(
                s.get(&n, &EFI_GLOBAL_VARIABLE, None, RT),
                Ok((BS_RT, 1)),
                "still what the firmware wrote"
            );
            // The same name under another vendor is anyone's.
            s.set(&n, &VENDOR, NV_BS_RT, b"\x01", BOOT).unwrap();
        }
        // The rest of what the firmware publishes is the caller's to change.
        for n in ["PlatformLang", "Timeout", "OsIndications"] {
            s.set(&u(n), &EFI_GLOBAL_VARIABLE, NV_BS_RT, b"\x01\x00", BOOT)
                .unwrap();
        }
    }

    #[test]
    fn a_key_variable_without_its_signature_is_refused() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut s = stores(&mut a, &mut b);
        for (n, g) in [
            ("PK", EFI_GLOBAL_VARIABLE),
            ("KEK", EFI_GLOBAL_VARIABLE),
            ("db", EFI_IMAGE_SECURITY_DATABASE),
            ("dbx", EFI_IMAGE_SECURITY_DATABASE),
            ("dbt", EFI_IMAGE_SECURITY_DATABASE),
        ] {
            let n = u(n);
            for (attrs, data) in [
                (NV_BS_RT, &b"key"[..]),
                (BS_RT, b"key"),
                (NV_BS_RT | EFI_VARIABLE_APPEND_WRITE, b"key"),
                (NV_BS_RT | EFI_VARIABLE_APPEND_WRITE, b""),
            ] {
                for phase in [BOOT, RT] {
                    assert_eq!(
                        s.set(&n, &g, attrs, data, phase),
                        Err(Status::InvalidParameter)
                    );
                }
            }
            // With the attribute it is an authenticated write, which nothing here can check.
            assert_eq!(
                s.set(
                    &n,
                    &g,
                    NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS,
                    b"key",
                    BOOT
                ),
                Err(Status::Unsupported)
            );
            // One an earlier firmware let in can still be deleted.
            s.set_own(&n, &g, NV_BS_RT, b"key", BOOT).unwrap();
            s.set(&n, &g, NV_BS_RT, b"", RT).unwrap();
            assert_eq!(s.get(&n, &g, None, BOOT), Err(Status::NotFound));
        }
    }

    #[test]
    fn a_stored_record_does_not_speak_for_the_firmware() {
        let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
        let mut nv =
            VarStore::format(&mut a, HeaderFormat::Authenticated, Volatility::NonVolatile).unwrap();
        let write = Request::write(Attributes::NV_BS_RT);
        for n in FIRMWARES {
            nv.set(&u(n), &EFI_GLOBAL_VARIABLE, write, b"\x01", BOOT)
                .unwrap();
        }
        nv.set(
            &u("BootOrder"),
            &EFI_GLOBAL_VARIABLE,
            write,
            b"\x01\x00",
            BOOT,
        )
        .unwrap();
        // One written through a signature check speaks for the firmware no more than the rest.
        let r = nv
            .find(&u("SecureBoot"), &EFI_GLOBAL_VARIABLE, BOOT, true)
            .unwrap();
        nv.buf[r.offset + 4] |= EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS as u8;
        let volatile =
            VarStore::format(&mut b, HeaderFormat::Authenticated, Volatility::Volatile).unwrap();
        let mut s = Stores::new(nv, volatile);
        for n in FIRMWARES {
            assert_eq!(
                s.get(&u(n), &EFI_GLOBAL_VARIABLE, None, BOOT),
                Err(Status::NotFound),
                "{n}"
            );
        }
        assert!(
            s.get(&u("BootOrder"), &EFI_GLOBAL_VARIABLE, None, BOOT)
                .is_ok()
        );
        // So the firmware can publish its own.
        s.set_own(&u("SecureBoot"), &EFI_GLOBAL_VARIABLE, BS_RT, b"\x00", BOOT)
            .unwrap();
        let mut out = [0xffu8];
        assert_eq!(
            s.get(&u("SecureBoot"), &EFI_GLOBAL_VARIABLE, Some(&mut out), RT),
            Ok((BS_RT, 1))
        );
        assert_eq!(out, [0]);
    }
}
