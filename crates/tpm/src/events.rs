// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Event types and the event data structures a firmware logs, byte for byte as edk2 builds
//! them (`MdePkg/Include/IndustryStandard/UefiTcgPlatform.h`, packed little-endian; the
//! builders cite the edk2 function whose output they reproduce). `UINTN` is 8 bytes: this is a
//! 64-bit firmware.

use alloc::vec::Vec;

use cardea_fallible::{OutOfMemory, TryVec};

pub const EV_PREBOOT_CERT: u32 = 0x0000_0000;
pub const EV_POST_CODE: u32 = 0x0000_0001;
pub const EV_NO_ACTION: u32 = 0x0000_0003;
pub const EV_SEPARATOR: u32 = 0x0000_0004;
pub const EV_ACTION: u32 = 0x0000_0005;
pub const EV_EVENT_TAG: u32 = 0x0000_0006;
pub const EV_S_CRTM_CONTENTS: u32 = 0x0000_0007;
pub const EV_S_CRTM_VERSION: u32 = 0x0000_0008;
pub const EV_CPU_MICROCODE: u32 = 0x0000_0009;
pub const EV_PLATFORM_CONFIG_FLAGS: u32 = 0x0000_000A;
pub const EV_TABLE_OF_DEVICES: u32 = 0x0000_000B;
pub const EV_COMPACT_HASH: u32 = 0x0000_000C;
/// `EV_IPL`: GRUB and shim log their measurements of commands, kernels and files with it.
pub const EV_IPL: u32 = 0x0000_000D;
pub const EV_IPL_PARTITION_DATA: u32 = 0x0000_000E;
pub const EV_NONHOST_CODE: u32 = 0x0000_000F;
pub const EV_NONHOST_CONFIG: u32 = 0x0000_0010;
pub const EV_NONHOST_INFO: u32 = 0x0000_0011;
pub const EV_OMIT_BOOT_DEVICE_EVENTS: u32 = 0x0000_0012;
pub const EV_EFI_EVENT_BASE: u32 = 0x8000_0000;
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
pub const EV_EFI_BOOT_SERVICES_DRIVER: u32 = 0x8000_0004;
pub const EV_EFI_RUNTIME_SERVICES_DRIVER: u32 = 0x8000_0005;
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
pub const EV_EFI_ACTION: u32 = 0x8000_0007;
pub const EV_EFI_PLATFORM_FIRMWARE_BLOB: u32 = 0x8000_0008;
pub const EV_EFI_HANDOFF_TABLES: u32 = 0x8000_0009;
pub const EV_EFI_PLATFORM_FIRMWARE_BLOB2: u32 = 0x8000_000A;
pub const EV_EFI_HANDOFF_TABLES2: u32 = 0x8000_000B;
pub const EV_EFI_VARIABLE_BOOT2: u32 = 0x8000_000C;
pub const EV_EFI_HCRTM_EVENT: u32 = 0x8000_0010;
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;
pub const EV_EFI_SPDM_FIRMWARE_BLOB: u32 = 0x8000_00E1;
pub const EV_EFI_SPDM_FIRMWARE_CONFIG: u32 = 0x8000_00E2;

/// `EV_EFI_ACTION` strings (`UefiTcgPlatform.h`), logged without a NUL.
pub mod action {
    /// PCR 4, at ReadyToBoot, before the first boot option runs.
    pub const CALLING_EFI_APPLICATION: &str = "Calling EFI Application from Boot Option";
    /// PCR 4, at each later ReadyToBoot (a boot option returned).
    pub const RETURNING_FROM_EFI_APPLICATION: &str =
        "Returning from EFI Application from Boot Option";
    /// PCR 5, when ExitBootServices is called.
    pub const EXIT_BOOT_SERVICES_INVOCATION: &str = "Exit Boot Services Invocation";
    /// PCR 5, when ExitBootServices fails.
    pub const EXIT_BOOT_SERVICES_FAILED: &str = "Exit Boot Services Returned with Failure";
    /// PCR 5, when ExitBootServices succeeds.
    pub const EXIT_BOOT_SERVICES_SUCCEEDED: &str = "Exit Boot Services Returned with Success";
    /// PCR 7, before the Secure Boot policy, when a firmware debugger is enabled.
    pub const FIRMWARE_DEBUGGER: &str = "UEFI Debug Mode";
}

/// An `EFI_GUID` in its in-memory (and logged) byte order: the first three fields
/// little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// The GUID `{a, b, c, {d...}}` as edk2 writes it.
    pub const fn new(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
        let a = a.to_le_bytes();
        let b = b.to_le_bytes();
        let c = c.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5],
            d[6], d[7],
        ])
    }

    /// The all-zero GUID, which marks an unused GPT entry.
    pub const ZERO: Guid = Guid([0; 16]);
}

/// `EFI_GLOBAL_VARIABLE`: SecureBoot, PK, KEK, BootOrder, Boot####.
pub const EFI_GLOBAL_VARIABLE: Guid = Guid::new(
    0x8BE4DF61,
    0x93CA,
    0x11D2,
    [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
);
/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: db, dbx, dbt.
pub const EFI_IMAGE_SECURITY_DATABASE: Guid = Guid::new(
    0xD719B2CB,
    0x3D3A,
    0x4596,
    [0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F],
);
/// `EFI_TCG2_FINAL_EVENTS_TABLE_GUID`, for the configuration table.
pub const EFI_TCG2_FINAL_EVENTS_TABLE: Guid = Guid::new(
    0x1E2ED096,
    0x30E2,
    0x4254,
    [0xBD, 0x89, 0x86, 0x3B, 0xBE, 0xF8, 0x23, 0x25],
);
/// `EFI_TCG2_PROTOCOL_GUID`.
pub const EFI_TCG2_PROTOCOL: Guid = Guid::new(
    0x607F766C,
    0x7455,
    0x42BE,
    [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
);

/// An ASCII string as UTF-16, without a NUL, for variable names in constants.
pub const fn utf16<const N: usize>(s: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

/// Variable names (no NUL), as Tcg2Dxe measures them.
pub mod var {
    use super::utf16;

    pub const SECURE_BOOT: [u16; 10] = utf16(b"SecureBoot");
    pub const PK: [u16; 2] = utf16(b"PK");
    pub const KEK: [u16; 3] = utf16(b"KEK");
    pub const DB: [u16; 2] = utf16(b"db");
    pub const DBX: [u16; 3] = utf16(b"dbx");
    pub const DBT: [u16; 3] = utf16(b"dbt");
    pub const BOOT_ORDER: [u16; 9] = utf16(b"BootOrder");
}

/// `Boot####` for option `n`, as edk2 names it (`UnicodeSPrint` `"Boot%04x"`, whose `%x`
/// prints upper-case digits: `MdePkg/Include/Library/PrintLib.h`).
pub fn boot_option_name(n: u16) -> [u16; 8] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut name = utf16(b"Boot0000");
    for i in 0..4 {
        name[4 + i] = u16::from(HEX[usize::from((n >> (12 - 4 * i)) & 0xF)]);
    }
    name
}

/// An empty buffer with room for `len` bytes, so that the event is built whole or not at all.
fn buffer(len: usize) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| OutOfMemory)?;
    Ok(v)
}

/// `EV_SEPARATOR` data: a `u32` 0, or 1 for the error separator edk2 measures into PCRs 0-7
/// when a resume from S3 had to fall back to `TPM2_Startup(CLEAR)`.
pub const fn separator(error: bool) -> [u8; 4] {
    if error { [1, 0, 0, 0] } else { [0; 4] }
}

/// `EV_S_CRTM_VERSION` data: the firmware version string as UTF-16LE with its NUL
/// (Tcg2Pei's `MeasureCRTMVersion` logs `StrSize (PcdFirmwareVersionString)`). An empty
/// version is the two bytes of a NUL. A version that already ends in NUL is not given a second.
pub fn crtm_version(version: &[u16]) -> Result<Vec<u8>, OutOfMemory> {
    let body = version.strip_suffix(&[0]).unwrap_or(version);
    let mut v = buffer(body.len().saturating_mul(2).saturating_add(2))?;
    for c in body {
        v.try_extend_from_slice(&c.to_le_bytes())?;
    }
    v.try_extend_from_slice(&[0, 0])?;
    Ok(v)
}

/// `UEFI_PLATFORM_FIRMWARE_BLOB`, for `EV_EFI_PLATFORM_FIRMWARE_BLOB` (Tcg2Pei's
/// `MeasureFvImage` when `PcdTcgPfpMeasurementRevision` < 105).
pub fn platform_firmware_blob(base: u64, length: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&base.to_le_bytes());
    b[8..].copy_from_slice(&length.to_le_bytes());
    b
}

/// `UEFI_PLATFORM_FIRMWARE_BLOB2`, for `EV_EFI_PLATFORM_FIRMWARE_BLOB2`: a one-byte
/// description size, the description, base, length. edk2 describes a firmware volume as
/// `"Fv(<FvName GUID>)"` with its NUL in a 41-byte field. `None` for a description over 255
/// bytes.
pub fn platform_firmware_blob2(
    description: &[u8],
    base: u64,
    length: u64,
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    let Ok(n) = u8::try_from(description.len()) else {
        return Ok(None);
    };
    let mut v = buffer(1 + description.len() + 16)?;
    v.try_push(n)?;
    v.try_extend_from_slice(description)?;
    v.try_extend_from_slice(&base.to_le_bytes())?;
    v.try_extend_from_slice(&length.to_le_bytes())?;
    Ok(Some(v))
}

/// `UEFI_VARIABLE_DATA` (Tcg2Dxe's `MeasureVariable`): vendor GUID, `u64` name length in
/// characters, `u64` data length, the name in UTF-16LE without a NUL, the data.
///
/// - `EV_EFI_VARIABLE_DRIVER_CONFIG` (PCR 7: SecureBoot, PK, KEK, db, dbx, dbt): the digest is
///   of this whole structure; a variable that does not exist is measured with empty data.
/// - `EV_EFI_VARIABLE_BOOT` (PCR 1: BootOrder, Boot####): the digest is of the variable's data
///   only, and a variable that does not exist is not measured.
/// - `EV_EFI_VARIABLE_AUTHORITY` (PCR 7): the data is the `EFI_SIGNATURE_DATA` that
///   authorized an image, named after the database it came from (`db`), digest of the whole
///   structure (edk2's `DxeImageVerificationLib`, `MeasureVariable` with the certificate).
pub fn uefi_variable_data(
    vendor: &Guid,
    name: &[u16],
    data: &[u8],
) -> Result<Vec<u8>, OutOfMemory> {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let mut v = buffer(
        name.len()
            .saturating_mul(2)
            .saturating_add(data.len())
            .saturating_add(32),
    )?;
    v.try_extend_from_slice(&vendor.0)?;
    v.try_extend_from_slice(&(name.len() as u64).to_le_bytes())?;
    v.try_extend_from_slice(&(data.len() as u64).to_le_bytes())?;
    for c in name {
        v.try_extend_from_slice(&c.to_le_bytes())?;
    }
    v.try_extend_from_slice(data)?;
    Ok(v)
}

/// `UEFI_IMAGE_LOAD_EVENT`, for `EV_EFI_BOOT_SERVICES_APPLICATION` (PCR 4),
/// `EV_EFI_BOOT_SERVICES_DRIVER` and `EV_EFI_RUNTIME_SERVICES_DRIVER` (PCR 2):
/// `ImageLocationInMemory`, `ImageLengthInMemory`, `ImageLinkTimeAddress`,
/// `LengthOfDevicePath` (all 8 bytes), the device path.
///
/// What edk2's `DxeTpm2MeasureBootLib` passes: the location and length are the image *file*
/// buffer handed to LoadImage and its size, the link-time address is the PE header's
/// `ImageBase`, and the device path is the whole path of the file (device nodes, then the
/// file path node, then the end node), its size counting the end node. The digest is the
/// image's PE/COFF Authenticode hash, not a hash of this structure.
pub fn image_load_event(
    location: u64,
    length: u64,
    link_time_address: u64,
    device_path: &[u8],
) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = buffer(device_path.len().saturating_add(32))?;
    v.try_extend_from_slice(&location.to_le_bytes())?;
    v.try_extend_from_slice(&length.to_le_bytes())?;
    v.try_extend_from_slice(&link_time_address.to_le_bytes())?;
    v.try_extend_from_slice(&(device_path.len() as u64).to_le_bytes())?;
    v.try_extend_from_slice(device_path)?;
    Ok(v)
}

/// The size of `EFI_PARTITION_TABLE_HEADER` (packed), which is what a GPT event copies.
pub const GPT_HEADER_SIZE: usize = 92;

/// Why a GPT event could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptError {
    /// The header is shorter than `EFI_PARTITION_TABLE_HEADER`.
    ShortHeader,
    /// `SizeOfPartitionEntry` is smaller than a GUID (edk2 refuses 0).
    BadEntrySize,
    /// The entry array is shorter than `NumberOfPartitionEntries * SizeOfPartitionEntry`.
    ShortEntries,
    /// The event could not be allocated.
    OutOfMemory,
}

impl From<OutOfMemory> for GptError {
    fn from(_: OutOfMemory) -> GptError {
        GptError::OutOfMemory
    }
}

/// `UEFI_GPT_DATA`, for `EV_EFI_GPT_EVENT` (PCR 5; edk2's `Tcg2MeasureGptTable`): the first
/// 92 bytes of the primary GPT header (LBA 1), a `u64` count of used entries, then each used
/// entry (one whose type GUID is not zero) as `SizeOfPartitionEntry` raw bytes, in table
/// order. `entries` is the partition entry array as read from `PartitionEntryLBA`; it may
/// be longer than the table. The digest is of the whole structure.
pub fn gpt_event(header: &[u8], entries: &[u8]) -> Result<Vec<u8>, GptError> {
    let header = header.get(..GPT_HEADER_SIZE).ok_or(GptError::ShortHeader)?;
    let count = u32::from_le_bytes([header[80], header[81], header[82], header[83]]) as usize;
    let size = u32::from_le_bytes([header[84], header[85], header[86], header[87]]) as usize;
    if size < 16 {
        return Err(GptError::BadEntrySize);
    }
    let total = count.checked_mul(size).ok_or(GptError::ShortEntries)?;
    let table = entries.get(..total).ok_or(GptError::ShortEntries)?;
    let used = || table.chunks_exact(size).filter(|e| e[..16] != Guid::ZERO.0);
    let n = used().count();
    // n * size is at most `total`, which fits.
    let mut v = buffer(GPT_HEADER_SIZE + 8 + n * size)?;
    v.try_extend_from_slice(header)?;
    v.try_extend_from_slice(&(n as u64).to_le_bytes())?;
    for e in used() {
        v.try_extend_from_slice(e)?;
    }
    Ok(v)
}

/// `UEFI_HANDOFF_TABLE_POINTERS`, for `EV_EFI_HANDOFF_TABLES` (PCR 1): a `u64` count, then
/// each table as an `EFI_CONFIGURATION_TABLE` (GUID, 8-byte pointer). edk2 logs one only on a
/// server-class platform (the MP services' CPU locations) and when SMBIOS is measured; the
/// digest is of the tables' contents, not of this structure.
pub fn handoff_tables(tables: &[(Guid, u64)]) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = buffer(handoff_tables_size(tables))?;
    write_handoff_tables(&mut v, tables)?;
    Ok(v)
}

fn handoff_tables_size(tables: &[(Guid, u64)]) -> usize {
    tables.len().saturating_mul(24).saturating_add(8)
}

fn write_handoff_tables(v: &mut Vec<u8>, tables: &[(Guid, u64)]) -> Result<(), OutOfMemory> {
    v.try_extend_from_slice(&(tables.len() as u64).to_le_bytes())?;
    for (g, p) in tables {
        v.try_extend_from_slice(&g.0)?;
        v.try_extend_from_slice(&p.to_le_bytes())?;
    }
    Ok(())
}

/// `UEFI_HANDOFF_TABLE_POINTERS2`, for `EV_EFI_HANDOFF_TABLES2`: a one-byte description size,
/// the description, then [`handoff_tables`]. `None` for a description over 255 bytes.
pub fn handoff_tables2(
    description: &[u8],
    tables: &[(Guid, u64)],
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    let Ok(n) = u8::try_from(description.len()) else {
        return Ok(None);
    };
    let mut v = buffer(handoff_tables_size(tables).saturating_add(1 + description.len()))?;
    v.try_push(n)?;
    v.try_extend_from_slice(description)?;
    write_handoff_tables(&mut v, tables)?;
    Ok(Some(v))
}

/// The `EV_NO_ACTION` StartupLocality event's data (PFP §10.4.5.3), logged right after the
/// Spec ID event when `TPM2_Startup` came from a locality other than 0. Cardea starts the TPM
/// from locality 0 and does not log it.
pub fn startup_locality(locality: u8) -> [u8; 17] {
    let mut b = [0u8; 17];
    b[..16].copy_from_slice(&crate::eventlog::STARTUP_LOCALITY_SIGNATURE);
    b[16] = locality;
    b
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;

    #[test]
    fn guids_have_the_efi_byte_order() {
        assert_eq!(
            EFI_GLOBAL_VARIABLE.0,
            [
                0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03,
                0x2B, 0x8C
            ]
        );
    }

    #[test]
    fn boot_option_names_are_upper_case_hex() {
        assert_eq!(boot_option_name(0x0001), utf16(b"Boot0001"));
        assert_eq!(boot_option_name(0xBEEF), utf16(b"BootBEEF"));
    }

    #[test]
    fn variable_data_matches_tcg2dxe() {
        // SecureBoot absent: GUID, name length 10, data length 0, "SecureBoot", no data.
        let v = uefi_variable_data(&EFI_GLOBAL_VARIABLE, &var::SECURE_BOOT, &[]).unwrap();
        assert_eq!(v.len(), 16 + 8 + 8 + 20);
        assert_eq!(v[16..24], 10u64.to_le_bytes());
        assert_eq!(v[24..32], 0u64.to_le_bytes());
        assert_eq!(v[32..34], [b'S', 0]);
        // A trailing NUL in the name is not part of it.
        let mut with_nul = var::DB.to_vec();
        with_nul.push(0);
        let v2 = uefi_variable_data(&EFI_IMAGE_SECURITY_DATABASE, &with_nul, &[1, 2]).unwrap();
        assert_eq!(v2.len(), 16 + 8 + 8 + 4 + 2);
        assert_eq!(v2[16..24], 2u64.to_le_bytes());
        assert_eq!(v2[36..], [1, 2]);
    }

    #[test]
    fn crtm_version_carries_its_nul() {
        assert_eq!(crtm_version(&[]).unwrap(), [0, 0]);
        assert_eq!(
            crtm_version(&utf16(b"1.0")).unwrap(),
            [b'1', 0, b'.', 0, b'0', 0, 0, 0]
        );
        assert_eq!(crtm_version(&[b'1' as u16, 0]).unwrap(), [b'1', 0, 0, 0]);
    }

    #[test]
    fn image_load_event_layout() {
        let dp = [0x7F, 0xFF, 4, 0];
        let v = image_load_event(0x1000, 0x2000, 0x1_0000_0000, &dp).unwrap();
        assert_eq!(v.len(), 36);
        assert_eq!(v[..8], 0x1000u64.to_le_bytes());
        assert_eq!(v[8..16], 0x2000u64.to_le_bytes());
        assert_eq!(v[16..24], 0x1_0000_0000u64.to_le_bytes());
        assert_eq!(v[24..32], 4u64.to_le_bytes());
        assert_eq!(v[32..], dp);
    }

    #[test]
    fn gpt_event_keeps_only_used_entries() {
        let mut header = [0u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[80..84].copy_from_slice(&4u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        let mut entries = [0u8; 4 * 128];
        entries[128] = 0xAA; // entry 1 used
        entries[3 * 128 + 15] = 0xBB; // entry 3 used
        let v = gpt_event(&header, &entries).unwrap();
        assert_eq!(v.len(), 92 + 8 + 2 * 128);
        assert_eq!(v[..92], header[..92]);
        assert_eq!(v[92..100], 2u64.to_le_bytes());
        assert_eq!(v[100], 0xAA);
        assert_eq!(v[228 + 15], 0xBB);
        assert_eq!(
            gpt_event(&header[..91], &entries),
            Err(GptError::ShortHeader)
        );
        assert_eq!(
            gpt_event(&header, &entries[..511]),
            Err(GptError::ShortEntries)
        );
        header[84..88].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(gpt_event(&header, &entries), Err(GptError::BadEntrySize));
        header[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        header[84..88].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(gpt_event(&header, &entries).is_err());
    }

    /// An event too large to allocate is an error, both when its size cannot be a layout and
    /// when the allocator returns null, as the firmware's does once memory is exhausted.
    #[test]
    fn an_allocation_failure_is_an_error() {
        assert_eq!(buffer(usize::MAX), Err(OutOfMemory));
        assert_eq!(buffer(isize::MAX as usize), Err(OutOfMemory));
        assert_eq!(buffer(16).unwrap().capacity(), 16);
    }

    #[test]
    fn firmware_blobs_and_handoff_tables() {
        let b = platform_firmware_blob(0x1000, 0x20_0000);
        assert_eq!(b[..8], 0x1000u64.to_le_bytes());
        assert_eq!(b[8..], 0x20_0000u64.to_le_bytes());
        let b2 = platform_firmware_blob2(b"Fv(x)\0", 1, 2).unwrap().unwrap();
        assert_eq!(b2[0], 6);
        assert_eq!(b2.len(), 1 + 6 + 16);
        assert!(platform_firmware_blob2(&[0; 256], 0, 0).unwrap().is_none());
        let h = handoff_tables(&[(EFI_GLOBAL_VARIABLE, 0x1234)]).unwrap();
        assert_eq!(h.len(), 8 + 24);
        assert_eq!(h[..8], 1u64.to_le_bytes());
        assert_eq!(h[24..], 0x1234u64.to_le_bytes());
        assert_eq!(
            handoff_tables2(b"SMBIOS", &[]).unwrap().unwrap()[..7],
            *b"\x06SMBIOS"
        );
    }
}
