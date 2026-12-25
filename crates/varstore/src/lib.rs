// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The UEFI variable store, bit-compatible with edk2's variable driver in emulated-NV mode.
//!
//! A store is one contiguous region: a `VARIABLE_STORE_HEADER` followed by variable records,
//! each an `AUTHENTICATED_VARIABLE_HEADER` (or, in stores signed with `gEfiVariableGuid`, the
//! plain `VARIABLE_HEADER`), the NUL-terminated UTF-16 name and the data. Records start on
//! 4-byte boundaries (`HEADER_ALIGNMENT`); names and data are unpadded (`GET_PAD_SIZE` is 0 on
//! every architecture); unused space is erased to 0xFF. Formats and state machine:
//! `MdeModulePkg/Include/Guid/VariableFormat.h`; semantics:
//! `MdeModulePkg/Universal/Variable/RuntimeDxe/Variable.c` (`UpdateVariable`, `Reclaim`,
//! `VariableServiceSetVariable`, `VariableServiceQueryVariableInfoInternal`) and
//! `VariableParsing.c` (`FindVariableEx`, `VariableServiceGetNextVariableInternal`).
//!
//! A record's `State` byte only ever loses bits while it lives in the store:
//! `VAR_HEADER_VALID_ONLY` (0x7F) → `VAR_ADDED` (0x3F) → `& VAR_IN_DELETED_TRANSITION` (0x3E) →
//! `& VAR_DELETED` (0x3C or 0x3D). A record is live when its state is exactly `VAR_ADDED`, or
//! when it is `VAR_ADDED & VAR_IN_DELETED_TRANSITION` and no `VAR_ADDED` copy of the same
//! name and GUID exists — the copy an interrupted update left behind.
//!
//! Every operation works in place on the caller's buffer and never allocates, so the same code
//! serves the runtime services after ExitBootServices. The firmware keeps volatile variables in
//! a second, RAM-backed store of the same type ([`VarStore::format`] an empty buffer).
//!
//! A store that outlives the boot lives in the first half of its window
//! ([`VarStore::open_or_format`]), and its `Size` says so. An update appends a record and is
//! crash-safe by the state machine above. Making room is not an append: live records move over
//! dead ones, and a crash in the middle would break the chain they form. So the compacted store is
//! built in the second half first, sealed with its checksum, and only then copied over the first.
//! A crash before the seal leaves the old store, and one after it leaves a copy that the next open
//! puts in place. The second half means nothing at any other time, and firmware that knows nothing
//! of it finds a complete store in the first.

#![no_std]

#[cfg(any(test, feature = "alloc"))]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod load_option;
mod policy;
mod stores;

pub use stores::Stores;

use cardea_crc32::crc32;

use core::sync::atomic::{Ordering, fence};

/// A GUID in its EFI in-memory byte order (as stored in variable headers).
pub type Guid = [u8; 16];

/// Builds a [`Guid`] from its textual fields, e.g. `8be4df61-93ca-11d2-aa0d-00e098032b8c` is
/// `guid(0x8be4df61, 0x93ca, 0x11d2, [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c])`.
pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// `EFI_GLOBAL_VARIABLE`: BootOrder, Boot####, Timeout, PlatformLang, ...
pub const EFI_GLOBAL_VARIABLE: Guid = guid(
    0x8be4df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: db, dbx, dbt.
pub const EFI_IMAGE_SECURITY_DATABASE: Guid = guid(
    0xd719b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);
/// `gEfiAuthenticatedVariableGuid`, the signature of a store of authenticated headers.
pub const AUTHENTICATED_VARIABLE_STORE_SIGNATURE: Guid = guid(
    0xaaf32c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);
/// `gEfiVariableGuid`, the signature of a store of plain headers.
pub const VARIABLE_STORE_SIGNATURE: Guid = guid(
    0xddcf3616,
    0x3275,
    0x4164,
    [0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe, 0x7d],
);

pub const EFI_VARIABLE_NON_VOLATILE: u32 = 0x01;
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x02;
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x04;
pub const EFI_VARIABLE_HARDWARE_ERROR_RECORD: u32 = 0x08;
/// Deprecated by UEFI; never accepted for writes.
pub const EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS: u32 = 0x10;
pub const EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 0x20;
pub const EFI_VARIABLE_APPEND_WRITE: u32 = 0x40;
/// `EFI_VARIABLE_ATTRIBUTES_MASK` as edk2 defines it (MdePkg `UefiMultiPhase.h`).
const ATTRIBUTES_MASK: u32 = EFI_VARIABLE_NON_VOLATILE
    | EFI_VARIABLE_BOOTSERVICE_ACCESS
    | EFI_VARIABLE_RUNTIME_ACCESS
    | EFI_VARIABLE_HARDWARE_ERROR_RECORD
    | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
    | EFI_VARIABLE_APPEND_WRITE;
const AUTH_ATTRIBUTES: u32 =
    EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
const ACCESS_ATTRIBUTES: u32 = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

/// The attribute combinations a stored variable can have (UEFI 2.10 §8.2.3). Boot-service
/// access is implied: runtime access without it is refused by `SetVariable`, so no record has
/// it. A hardware error record (no storage for them here, as `PcdHwErrStorageSize` is 0 on
/// edk2's virt platforms) or the deprecated counter-based authenticated write are not
/// representable: a record carrying those bits is not a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes {
    /// `EFI_VARIABLE_NON_VOLATILE`.
    pub non_volatile: bool,
    /// `EFI_VARIABLE_RUNTIME_ACCESS`.
    pub runtime: bool,
    /// `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`: the variable was written through a
    /// signature check (by edk2: this store only reads such variables, see [`Request::decode`]).
    pub time_authenticated: bool,
}

impl Attributes {
    /// `EFI_VARIABLE_BOOTSERVICE_ACCESS` alone.
    pub const BS: Attributes = Attributes::new(false, false);
    /// `EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS`.
    pub const BS_RT: Attributes = Attributes::new(false, true);
    /// `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS`.
    pub const NV_BS: Attributes = Attributes::new(true, false);
    /// `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS`.
    pub const NV_BS_RT: Attributes = Attributes::new(true, true);

    const fn new(non_volatile: bool, runtime: bool) -> Attributes {
        Attributes {
            non_volatile,
            runtime,
            time_authenticated: false,
        }
    }

    /// The attribute word as a record stores it and as `GetVariable` reports it.
    pub const fn bits(self) -> u32 {
        let mut bits = EFI_VARIABLE_BOOTSERVICE_ACCESS;
        if self.non_volatile {
            bits |= EFI_VARIABLE_NON_VOLATILE;
        }
        if self.runtime {
            bits |= EFI_VARIABLE_RUNTIME_ACCESS;
        }
        if self.time_authenticated {
            bits |= EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
        }
        bits
    }

    /// The combination a stored record's attribute word names, or `None` when no variable can
    /// have it: such a record is not live.
    pub const fn from_stored(bits: u32) -> Option<Attributes> {
        const REPRESENTABLE: u32 = EFI_VARIABLE_NON_VOLATILE
            | EFI_VARIABLE_BOOTSERVICE_ACCESS
            | EFI_VARIABLE_RUNTIME_ACCESS
            | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
        if bits & !REPRESENTABLE != 0 || bits & EFI_VARIABLE_BOOTSERVICE_ACCESS == 0 {
            return None;
        }
        Some(Attributes {
            non_volatile: bits & EFI_VARIABLE_NON_VOLATILE != 0,
            runtime: bits & EFI_VARIABLE_RUNTIME_ACCESS != 0,
            time_authenticated: bits & EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS != 0,
        })
    }
}

/// What a `SetVariable` call asks for: decoded once from the caller's attribute word by
/// [`decode`](Request::decode), in the order `VariableServiceSetVariable` refuses combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// `None` when the word names no access at all, which deletes the variable (UEFI 2.10
    /// §8.2.3: "if no access attributes are specified, the variable is deleted").
    pub attributes: Option<Attributes>,
    /// `EFI_VARIABLE_APPEND_WRITE`.
    pub append: bool,
}

impl Request {
    /// A delete: no access attributes.
    pub const DELETE: Request = Request {
        attributes: None,
        append: false,
    };

    /// A write with `attributes` that replaces any existing data.
    pub const fn write(attributes: Attributes) -> Request {
        Request {
            attributes: Some(attributes),
            append: false,
        }
    }

    /// A write with `attributes` that appends to any existing data.
    pub const fn append(attributes: Attributes) -> Request {
        Request {
            attributes: Some(attributes),
            append: true,
        }
    }

    /// The caller's attribute word, checked as `VariableServiceSetVariable` checks it
    /// (`MdeModulePkg/Universal/Variable/RuntimeDxe/Variable.c`), first refusal wins:
    ///
    /// 1. a bit outside `EFI_VARIABLE_ATTRIBUTES_MASK` (plus the deprecated
    ///    `EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS`) — `InvalidParameter`;
    /// 2. runtime access without boot-service access — `InvalidParameter`, or `Unsupported`
    ///    when the deprecated bit is set too;
    /// 3. `EFI_VARIABLE_NON_VOLATILE` alone — the same pair;
    /// 4. either authenticated-write bit — `Unsupported`. **Deviation:** edk2 goes on to
    ///    verify the `EFI_VARIABLE_AUTHENTICATION_2` payload (`EFI_SECURITY_VIOLATION` when it
    ///    is malformed or unsigned) and would accept a valid one. Nothing here verifies a
    ///    signature, so an authenticated write is declined up front as unsupported;
    /// 5. `EFI_VARIABLE_HARDWARE_ERROR_RECORD` — `InvalidParameter` (no storage for them).
    pub fn decode(attributes: u32) -> Result<Request, Status> {
        if attributes & !(ATTRIBUTES_MASK | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS) != 0 {
            return Err(Status::InvalidParameter);
        }
        let deprecated = attributes & EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS != 0;
        if attributes & ACCESS_ATTRIBUTES == EFI_VARIABLE_RUNTIME_ACCESS
            || attributes & ATTRIBUTES_MASK == EFI_VARIABLE_NON_VOLATILE
        {
            return Err(if deprecated {
                Status::Unsupported
            } else {
                Status::InvalidParameter
            });
        }
        if attributes & AUTH_ATTRIBUTES != 0 {
            return Err(Status::Unsupported);
        }
        if attributes & EFI_VARIABLE_HARDWARE_ERROR_RECORD != 0 {
            return Err(Status::InvalidParameter);
        }
        let access = attributes & ACCESS_ATTRIBUTES != 0;
        Ok(Request {
            attributes: access.then(|| {
                Attributes::new(
                    attributes & EFI_VARIABLE_NON_VOLATILE != 0,
                    attributes & EFI_VARIABLE_RUNTIME_ACCESS != 0,
                )
            }),
            append: attributes & EFI_VARIABLE_APPEND_WRITE != 0,
        })
    }
}

/// Whether a store survives the boot. A volatile store is read-only once the OS runs (UEFI 2.10
/// §8.2.3: "variables that have runtime access but that are not nonvolatile are read-only
/// data variables once ExitBootServices() is performed").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volatility {
    Volatile,
    NonVolatile,
}

pub const VAR_HEADER_VALID_ONLY: u8 = 0x7F;
pub const VAR_ADDED: u8 = 0x3F;
pub const VAR_IN_DELETED_TRANSITION: u8 = 0xFE;
pub const VAR_DELETED: u8 = 0xFD;
const VAR_ADDED_IN_TRANSITION: u8 = VAR_ADDED & VAR_IN_DELETED_TRANSITION;

const VARIABLE_DATA: u16 = 0x55AA;
const VARIABLE_STORE_FORMATTED: u8 = 0x5A;
const VARIABLE_STORE_HEALTHY: u8 = 0xFE;
/// `sizeof (VARIABLE_STORE_HEADER)`.
pub const STORE_HEADER_SIZE: usize = 28;
const HEADER_ALIGNMENT: usize = 4;
const ERASED: u8 = 0xFF;

const fn header_align(v: usize) -> usize {
    (v + HEADER_ALIGNMENT - 1) & !(HEADER_ALIGNMENT - 1)
}

/// First record offset (`GetStartPointer`).
const FIRST_RECORD: usize = header_align(STORE_HEADER_SIZE);

/// The seal on a compacted copy in the second half of the window: this signature, the copy's end
/// as an offset in the store (`u32`), the CRC-32 of its records (`u32`), and [`SEALED`], written
/// last. It takes the place of the store header, which no compaction changes, so a record sits at
/// the same offset in both halves.
const COPY_SIGNATURE: Guid = guid(
    0x5e0f2c1d,
    0x7a43,
    0x4c9b,
    [0x9d, 0x26, 0x31, 0xe8, 0xb4, 0x0a, 0x57, 0xc3],
);
const COPY_STATE: usize = 24;
const SEALED: u8 = 0x5A;
/// How much of a copy one store write moves.
const COPY_CHUNK: usize = 64;

/// The end and checksum a sealed copy claims, if `half` holds one for a store of `size` bytes.
fn sealed(half: &[u8], size: usize) -> Option<(usize, u32)> {
    let seal = half.get(..FIRST_RECORD)?;
    if seal[..16] != COPY_SIGNATURE || seal[COPY_STATE] != SEALED {
        return None;
    }
    let end = rd32(seal, 16) as usize;
    ((FIRST_RECORD..=size.min(half.len())).contains(&end) && end.is_multiple_of(HEADER_ALIGNMENT))
        .then(|| (end, rd32(seal, 20)))
}

/// Which variable header the store uses, chosen by its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFormat {
    /// `AUTHENTICATED_VARIABLE_HEADER`, 60 bytes (signature `gEfiAuthenticatedVariableGuid`).
    Authenticated,
    /// `VARIABLE_HEADER`, 32 bytes (signature `gEfiVariableGuid`).
    Plain,
}

impl HeaderFormat {
    /// Size of one variable header.
    pub const fn header_size(self) -> usize {
        match self {
            HeaderFormat::Authenticated => 60,
            HeaderFormat::Plain => 32,
        }
    }

    const fn name_size_offset(self) -> usize {
        match self {
            HeaderFormat::Authenticated => 36,
            HeaderFormat::Plain => 8,
        }
    }

    const fn data_size_offset(self) -> usize {
        self.name_size_offset() + 4
    }

    const fn guid_offset(self) -> usize {
        self.name_size_offset() + 8
    }

    const fn signature(self) -> Guid {
        match self {
            HeaderFormat::Authenticated => AUTHENTICATED_VARIABLE_STORE_SIGNATURE,
            HeaderFormat::Plain => VARIABLE_STORE_SIGNATURE,
        }
    }
}

/// Failures of the variable services; each maps to an `EFI_STATUS` (see
/// [`efi_status`](Status::efi_status)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NotFound,
    /// The caller's buffer is too small; the value is the size needed, in bytes.
    BufferTooSmall(usize),
    InvalidParameter,
    OutOfResources,
    WriteProtected,
    SecurityViolation,
    Unsupported,
}

const EFI_ERROR_BIT: usize = 1 << (usize::BITS - 1);

impl Status {
    /// The `EFI_STATUS` value (high bit set, as for every UEFI error).
    pub const fn efi_status(self) -> usize {
        EFI_ERROR_BIT
            | match self {
                Status::InvalidParameter => 2,
                Status::Unsupported => 3,
                Status::BufferTooSmall(_) => 5,
                Status::WriteProtected => 8,
                Status::OutOfResources => 9,
                Status::NotFound => 14,
                Status::SecurityViolation => 26,
            }
    }
}

/// Why [`VarStore::open`] refused a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The buffer cannot hold a store header (or its size does not fit a `u32`).
    BufferTooSmall,
    /// Every header byte is 0xFF: the region was never formatted (edk2's `EfiRaw`).
    Erased,
    /// Every header byte is 0: a store file the VMM created and nothing wrote yet.
    Blank,
    /// The signature is neither variable-store GUID.
    BadSignature,
    /// `Format` is not `VARIABLE_STORE_FORMATTED` or `State` is not `VARIABLE_STORE_HEALTHY`.
    NotHealthy,
    /// `Size` is smaller than the header, larger than the buffer, or not a multiple of the
    /// record alignment (a record could then end inside the store with its successor's offset
    /// past it).
    BadSize,
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            OpenError::BufferTooSmall => "is too small for a store header",
            OpenError::Erased => "is erased",
            OpenError::Blank => "is blank",
            OpenError::BadSignature => "has no variable-store signature",
            OpenError::NotHealthy => "is not marked formatted and healthy",
            OpenError::BadSize => "has a Size outside the window or not a multiple of 4",
        })
    }
}

/// What [`VarStore::open_or_format`] found in its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    /// A store, in the first half.
    Store,
    /// Nothing had written the window: it holds an empty store now.
    Formatted,
    /// A store over the whole window, as edk2 lays it out; it is in the first half now.
    Halved,
    /// A compaction had been cut short; it is finished now.
    Recovered,
    /// A store that keeps the size it had, and so has no second half to compact through: its live
    /// variables do not fit in half the window, or it was smaller than that to begin with.
    Unsplit,
}

/// Whether the caller runs before or after ExitBootServices. At runtime, variables without
/// `EFI_VARIABLE_RUNTIME_ACCESS` are invisible and the UEFI runtime restrictions on writes
/// apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    BootServices,
    Runtime,
}

/// Per-variable size limits; each covers header, name and data, as edk2's PCDs do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `PcdMaxVariableSize`, for non-volatile variables.
    pub max_variable_size: usize,
    /// `PcdMaxAuthVariableSize`, for authenticated variables.
    pub max_auth_variable_size: usize,
    /// `PcdMaxVolatileVariableSize` (edk2 falls back to `PcdMaxVariableSize` when it is 0).
    pub max_volatile_variable_size: usize,
}

impl Default for Limits {
    /// The values `ArmVirtPkg` (ArmVirtQemu, ArmVirtKrun) builds edk2 with.
    fn default() -> Self {
        Limits {
            max_variable_size: 0x2000,
            max_auth_variable_size: 0x2800,
            max_volatile_variable_size: 0x2000,
        }
    }
}

/// Result of [`VarStore::query_info`], `QueryVariableInfo`'s three outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VariableInfo {
    pub maximum_variable_storage_size: u64,
    pub remaining_variable_storage_size: u64,
    pub maximum_variable_size: u64,
}

/// A variable name as stored: UTF-16LE code units, without the terminating NUL.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name<'a>(&'a [u8]);

impl<'a> Name<'a> {
    /// Number of UTF-16 code units, excluding the NUL.
    pub fn len(&self) -> usize {
        self.0.len() / 2
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Bytes `GetNextVariableName` needs for this name: the code units plus the NUL.
    pub fn size_with_nul(&self) -> usize {
        self.0.len() + 2
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + 'a {
        self.0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
    }

    /// The raw UTF-16LE bytes, without the NUL.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Whether this is `name` (code units without NUL).
    pub fn eq_units(&self, name: &[u16]) -> bool {
        self.len() == name.len() && self.iter().zip(name).all(|(a, &b)| a == b)
    }

    /// Copies the name and its NUL into `out` (the `GetNextVariableName` output); fails with
    /// `BufferTooSmall(bytes)` when `out` cannot hold both.
    pub fn copy_with_nul(&self, out: &mut [u16]) -> Result<usize, Status> {
        let units = self.len() + 1;
        if out.len() < units {
            return Err(Status::BufferTooSmall(units * 2));
        }
        for (o, u) in out.iter_mut().zip(self.iter().chain(core::iter::once(0))) {
            *o = u;
        }
        Ok(units)
    }
}

impl core::fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"")?;
        for c in core::char::decode_utf16(self.iter()) {
            match c {
                Ok(c) => write!(f, "{}", c.escape_debug())?,
                Err(e) => write!(f, "\\u{{{:04x}}}", e.unpaired_surrogate())?,
            }
        }
        f.write_str("\"")
    }
}

impl core::fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for c in core::char::decode_utf16(self.iter()) {
            write!(f, "{}", c.unwrap_or(core::char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

/// A variable found in the store, borrowing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Variable<'a> {
    pub name: Name<'a>,
    pub guid: Guid,
    /// As `GetVariable` reports them (never `EFI_VARIABLE_APPEND_WRITE`).
    pub attributes: Attributes,
    pub data: &'a [u8],
    /// The authenticated-header fields; zero in a plain-header store.
    pub monotonic_count: u64,
    pub timestamp: [u8; 16],
    pub pub_key_index: u32,
    /// The record's state byte.
    pub state: u8,
    /// Offset of the record in the store.
    pub offset: usize,
}

/// One parsed record header.
#[derive(Debug, Clone, Copy)]
struct Record {
    offset: usize,
    state: u8,
    /// `None` when the stored word is no combination a variable can have.
    attributes: Option<Attributes>,
    name: usize,
    name_size: usize,
    data: usize,
    data_size: usize,
    /// Offset of the following record (`GetNextVariablePtr`).
    next: usize,
}

impl Record {
    /// Whether the record can be a variable's copy: a decodable attribute word in a state that
    /// is neither fresh nor deleted. A copy in deleted transition is live only without a
    /// `VAR_ADDED` twin ([`VarStore::is_live`]).
    fn is_candidate(&self) -> bool {
        self.attributes.is_some() && matches!(self.state, VAR_ADDED | VAR_ADDED_IN_TRANSITION)
    }

    fn is_added(&self) -> bool {
        self.attributes.is_some() && self.state == VAR_ADDED
    }
}

/// The UEFI variable store over a caller-provided region.
pub struct VarStore<'a> {
    buf: &'a mut [u8],
    /// The window's second half, where a compaction is built (see the module docs). A store
    /// without one compacts in place.
    spare: Option<&'a mut [u8]>,
    format: HeaderFormat,
    volatility: Volatility,
    /// The store's `Size`: records live in `[FIRST_RECORD, end)`.
    end: usize,
    read_only: bool,
    limits: Limits,
    /// Simulated power loss: the number of store writes still allowed to land.
    #[cfg(test)]
    write_budget: Option<usize>,
}

/// A record to be written: what a compaction leaves the old copies out for.
struct New<'d> {
    name: &'d [u16],
    guid: &'d Guid,
    attributes: Attributes,
    /// The record whose data comes first (an append).
    prefix: Option<Record>,
    data: &'d [u8],
}

fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn rd64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// Validates a name given without its NUL; returns its stored `NameSize`.
fn name_size(name: &[u16]) -> Result<usize, Status> {
    if name.is_empty() || name.contains(&0) {
        return Err(Status::InvalidParameter);
    }
    name.len()
        .checked_add(1)
        .and_then(|n| n.checked_mul(2))
        .ok_or(Status::InvalidParameter)
}

impl<'a> VarStore<'a> {
    /// Whether a store of `size` bytes has room for its header and a record, and a `Size` for it.
    fn fits(size: usize, format: HeaderFormat) -> bool {
        size >= FIRST_RECORD + format.header_size() && u32::try_from(size).is_ok()
    }

    /// Writes an empty store over `buf`: the header for `format`, the rest erased to 0xFF. The
    /// store's `Size` is the buffer's length rounded down to the record alignment; any bytes
    /// past it are erased and never used.
    pub fn format(
        buf: &'a mut [u8],
        format: HeaderFormat,
        volatility: Volatility,
    ) -> Result<Self, OpenError> {
        let end = buf.len() & !(HEADER_ALIGNMENT - 1);
        if !Self::fits(end, format) {
            return Err(OpenError::BufferTooSmall);
        }
        let size = end as u32;
        buf.fill(ERASED);
        buf[..16].copy_from_slice(&format.signature());
        buf[16..20].copy_from_slice(&size.to_le_bytes());
        buf[20] = VARIABLE_STORE_FORMATTED;
        buf[21] = VARIABLE_STORE_HEALTHY;
        buf[22..28].fill(0);
        Ok(Self::new(buf, format, volatility, end))
    }

    /// Validates the store header in `buf` (`GetVariableStoreStatus`). A store that was there
    /// to open is non-volatile: it outlived whatever wrote it.
    pub fn open(buf: &'a mut [u8]) -> Result<Self, OpenError> {
        let (format, size) = Self::check_header(buf)?;
        Ok(Self::new(buf, format, Volatility::NonVolatile, size))
    }

    fn check_header(buf: &[u8]) -> Result<(HeaderFormat, usize), OpenError> {
        if buf.len() < STORE_HEADER_SIZE {
            return Err(OpenError::BufferTooSmall);
        }
        let signature: &[u8] = &buf[..16];
        let format = if signature == AUTHENTICATED_VARIABLE_STORE_SIGNATURE {
            HeaderFormat::Authenticated
        } else if signature == VARIABLE_STORE_SIGNATURE {
            HeaderFormat::Plain
        } else if buf[..22].iter().all(|&b| b == ERASED) {
            return Err(OpenError::Erased);
        } else if buf[..STORE_HEADER_SIZE].iter().all(|&b| b == 0) {
            return Err(OpenError::Blank);
        } else {
            return Err(OpenError::BadSignature);
        };
        if buf[20] != VARIABLE_STORE_FORMATTED || buf[21] != VARIABLE_STORE_HEALTHY {
            return Err(OpenError::NotHealthy);
        }
        let size = rd32(buf, 16) as usize;
        // Records sit on `HEADER_ALIGNMENT` boundaries, so a `Size` off that grid lets a record
        // end inside the store while its successor's offset lies past it; every walk would then
        // step outside. `record` relies on `Size` being aligned.
        if size < FIRST_RECORD || size > buf.len() || !size.is_multiple_of(HEADER_ALIGNMENT) {
            return Err(OpenError::BadSize);
        }
        Ok((format, size))
    }

    /// The store that outlives the boot, in the first half of `window`: opened, or formatted as an
    /// authenticated store when the window is [`Erased`](OpenError::Erased) or
    /// [`Blank`](OpenError::Blank), a region nothing has written yet. Any other refusal is returned
    /// with `window` untouched, so a damaged store is never wiped.
    ///
    /// A store over the whole window moves into the first half when its live variables fit there.
    /// That takes one compaction in place when its records reach past the half, the last one that
    /// a crash could cut short.
    pub fn open_or_format(window: &'a mut [u8]) -> Result<(Self, Opened), OpenError> {
        let half = (window.len() / 2) & !(HEADER_ALIGNMENT - 1);
        let (format, size) = match Self::check_header(window) {
            Ok(h) => h,
            Err(OpenError::Erased | OpenError::Blank) => {
                let (first, second) = window.split_at_mut(half);
                if !Self::fits(first.len(), HeaderFormat::Authenticated) {
                    return Err(OpenError::BufferTooSmall);
                }
                second.fill(ERASED);
                let mut s =
                    Self::format(first, HeaderFormat::Authenticated, Volatility::NonVolatile)?;
                s.spare = Some(second);
                return Ok((s, Opened::Formatted));
            }
            Err(e) => return Err(e),
        };
        let mut opened = Opened::Store;
        if size > half {
            let mut whole = VarStore::new(&mut *window, format, Volatility::NonVolatile, size);
            if !whole.move_below(half) {
                let s = Self::new(window, format, Volatility::NonVolatile, size);
                return Ok((s, Opened::Unsplit));
            }
            opened = Opened::Halved;
        } else if size < half {
            // Not a layout anything here writes: a store of its own size, left at it.
            let s = Self::new(window, format, Volatility::NonVolatile, size);
            return Ok((s, Opened::Unsplit));
        }
        let (first, second) = window.split_at_mut(half);
        let mut s = Self::new(first, format, Volatility::NonVolatile, half);
        s.spare = Some(second);
        if s.recover() {
            opened = Opened::Recovered;
        }
        Ok((s, opened))
    }

    /// Bring a store over the whole window below `half` and end it there; false, with nothing
    /// changed, when its live variables do not fit.
    fn move_below(&mut self, half: usize) -> bool {
        let live: usize = self
            .records()
            .filter(|r| self.is_the_copy(r))
            .map(|r| r.next - r.offset)
            .sum();
        if FIRST_RECORD + live > half || !Self::fits(half, self.format) {
            return false;
        }
        if self.used_end() > half {
            self.reclaim_in_place();
        }
        // What is past the half is no longer the store's, and until now a variable's data could
        // sit there: it must not read as a sealed copy once `Size` makes it the second half.
        self.erase(half, half + FIRST_RECORD);
        self.poke(16, &(half as u32).to_le_bytes());
        true
    }

    /// Finish a compaction a crash cut short after its copy was sealed. Whether there was one.
    fn recover(&mut self) -> bool {
        let Some(half) = &self.spare else {
            return false;
        };
        let Some((end, sum)) = sealed(half, self.end) else {
            return false;
        };
        if crc32(&half[FIRST_RECORD..end]) != sum {
            return false;
        }
        self.settle(end);
        true
    }

    fn new(buf: &'a mut [u8], format: HeaderFormat, volatility: Volatility, end: usize) -> Self {
        VarStore {
            buf,
            spare: None,
            format,
            volatility,
            end,
            read_only: false,
            limits: Limits::default(),
            #[cfg(test)]
            write_budget: None,
        }
    }

    #[cfg(test)]
    pub fn header_format(&self) -> HeaderFormat {
        self.format
    }

    pub fn volatility(&self) -> Volatility {
        self.volatility
    }

    /// The store's `Size` field: bytes of the region it occupies.
    pub fn size(&self) -> usize {
        self.end
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// While read-only, [`set`](Self::set) and [`reclaim`](Self::reclaim) refuse with
    /// `WriteProtected` and leave the store untouched.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The raw store bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.end]
    }

    // -----------------------------------------------------------------------------------------
    // Record parsing

    /// The record at `offset`, or `None` where the list ends: no `VARIABLE_DATA` start marker
    /// (`IsValidVariableHeader`), or a record that does not fit in the store.
    fn record(&self, offset: usize) -> Option<Record> {
        let hdr = self.format.header_size();
        if offset.checked_add(hdr)? > self.end || rd16(self.buf, offset) != VARIABLE_DATA {
            return None;
        }
        let state = self.buf[offset + 2];
        let word = rd32(self.buf, offset + 4);
        let mut name_size = rd32(self.buf, offset + self.format.name_size_offset());
        let mut data_size = rd32(self.buf, offset + self.format.data_size_offset());
        // `NameSizeOfVariable` / `DataSizeOfVariable`: a header still partly erased has no
        // name or data, so walking steps over just the header.
        if state == ERASED || word == u32::MAX || name_size == u32::MAX || data_size == u32::MAX {
            name_size = 0;
            data_size = 0;
        }
        let attributes = Attributes::from_stored(word);
        let name = offset + hdr;
        let data = name.checked_add(name_size as usize)?;
        let data_end = data.checked_add(data_size as usize)?;
        if data_end > self.end {
            return None;
        }
        Some(Record {
            offset,
            state,
            attributes,
            name,
            name_size: name_size as usize,
            data,
            data_size: data_size as usize,
            next: header_align(data_end),
        })
    }

    fn records(&self) -> Records<'_, 'a> {
        Records {
            store: self,
            offset: FIRST_RECORD,
        }
    }

    /// Offset just past the last record: where the next one is appended.
    pub fn used_end(&self) -> usize {
        let mut it = self.records();
        while it.next().is_some() {}
        it.offset
    }

    fn guid_of(&self, r: &Record) -> &[u8] {
        let g = r.offset + self.format.guid_offset();
        &self.buf[g..g + 16]
    }

    /// The stored name bytes without the NUL, if the record holds a well-formed name.
    fn name_of(&self, r: &Record) -> Option<&[u8]> {
        if r.name_size < 2 || !r.name_size.is_multiple_of(2) {
            return None;
        }
        let units = &self.buf[r.name..r.name + r.name_size];
        let (body, nul) = units.split_at(r.name_size - 2);
        (nul == [0, 0]).then_some(body)
    }

    fn matches_units(&self, r: &Record, name: &[u16], guid: &Guid) -> bool {
        r.name_size == (name.len() + 1) * 2
            && self.guid_of(r) == guid
            && self.name_of(r).is_some_and(|n| Name(n).eq_units(name))
    }

    fn same_variable(&self, a: &Record, b: &Record) -> bool {
        a.name_size == b.name_size
            && self.guid_of(a) == self.guid_of(b)
            && self.buf[a.name..a.name + a.name_size] == self.buf[b.name..b.name + b.name_size]
    }

    fn has_added_twin(&self, r: &Record) -> bool {
        self.records()
            .any(|o| o.offset != r.offset && o.is_added() && self.same_variable(&o, r))
    }

    /// A `VAR_ADDED` copy of `r`'s variable before `r` in the store.
    fn has_earlier_added_twin(&self, r: &Record) -> bool {
        self.records()
            .take_while(|o| o.offset < r.offset)
            .any(|o| o.is_added() && self.same_variable(&o, r))
    }

    /// Whether the record is the live copy of its variable (see the module docs): what
    /// `FindVariableEx` returns for its name — the first `VAR_ADDED` copy, else the last one
    /// in deleted transition. Flash never sets a state bit back, so edk2 leaves at most one
    /// `VAR_ADDED` copy; a hostile store can hold two, and naming both live would make the
    /// GetNextVariableName walk (which resumes from the copy `find` returns) loop forever.
    fn is_live(&self, r: &Record) -> bool {
        r.is_candidate()
            && if r.state == VAR_ADDED {
                !self.has_earlier_added_twin(r)
            } else {
                !self.has_added_twin(r)
            }
    }

    /// Whether the record is the one copy of its variable a compaction keeps: the live one, and
    /// of several in deleted transition the last, which is the one `find` returns.
    fn is_the_copy(&self, r: &Record) -> bool {
        self.is_live(r)
            && (r.state == VAR_ADDED
                || !Records {
                    store: self,
                    offset: r.next,
                }
                .any(|o| {
                    o.is_candidate()
                        && o.state == VAR_ADDED_IN_TRANSITION
                        && self.same_variable(&o, r)
                }))
    }

    fn visible(r: &Record, phase: Phase) -> bool {
        phase == Phase::BootServices || r.attributes.is_some_and(|a| a.runtime)
    }

    /// `FindVariableEx`: the first `VAR_ADDED` copy, else the last copy in deleted
    /// transition. Runtime hides non-runtime variables unless `ignore_runtime_check`.
    fn find(
        &self,
        name: &[u16],
        guid: &Guid,
        phase: Phase,
        ignore_runtime_check: bool,
    ) -> Option<Record> {
        let mut in_transition = None;
        for r in self.records() {
            if !r.is_candidate() {
                continue;
            }
            if !ignore_runtime_check && !Self::visible(&r, phase) {
                continue;
            }
            if !self.matches_units(&r, name, guid) {
                continue;
            }
            if r.state == VAR_ADDED {
                return Some(r);
            }
            in_transition = Some(r);
        }
        in_transition
    }

    fn variable(&self, r: &Record) -> Option<Variable<'_>> {
        let attributes = r.attributes?;
        let name = self.name_of(r)?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(self.guid_of(r));
        let (monotonic_count, timestamp, pub_key_index) = match self.format {
            HeaderFormat::Authenticated => {
                let mut ts = [0u8; 16];
                ts.copy_from_slice(&self.buf[r.offset + 16..r.offset + 32]);
                (
                    rd64(self.buf, r.offset + 8),
                    ts,
                    rd32(self.buf, r.offset + 32),
                )
            }
            HeaderFormat::Plain => (0, [0; 16], 0),
        };
        Some(Variable {
            name: Name(name),
            guid,
            attributes,
            data: &self.buf[r.data..r.data + r.data_size],
            monotonic_count,
            timestamp,
            pub_key_index,
            state: r.state,
            offset: r.offset,
        })
    }

    // -----------------------------------------------------------------------------------------
    // Reads

    /// `GetVariable`: the variable `name` (without NUL) under `guid`.
    pub fn get(&self, name: &[u16], guid: &Guid, phase: Phase) -> Result<Variable<'_>, Status> {
        if name.is_empty() {
            return Err(Status::NotFound);
        }
        let r = self
            .find(name, guid, phase, false)
            .ok_or(Status::NotFound)?;
        self.variable(&r).ok_or(Status::NotFound)
    }

    /// `GetNextVariableName`: the live variable after `name`/`guid` in store order, or the first
    /// one when `name` is empty. `NotFound` past the last; `InvalidParameter` when `name`/`guid`
    /// is not a variable visible to `phase`.
    pub fn next_variable_name(
        &self,
        name: &[u16],
        guid: &Guid,
        phase: Phase,
    ) -> Result<Variable<'_>, Status> {
        let start = if name.is_empty() {
            FIRST_RECORD
        } else {
            self.find(name, guid, phase, false)
                .ok_or(Status::InvalidParameter)?
                .next
        };
        self.first_live_from(start, phase)
            .map(|(v, _)| v)
            .ok_or(Status::NotFound)
    }

    fn first_live_from(&self, start: usize, phase: Phase) -> Option<(Variable<'_>, usize)> {
        let mut it = Records {
            store: self,
            offset: start,
        };
        it.find_map(|r| {
            if !Self::visible(&r, phase) || !self.is_live(&r) {
                return None;
            }
            self.variable(&r).map(|v| (v, r.next))
        })
    }

    /// All live variables visible to `phase`, in store order (the `GetNextVariableName`
    /// sequence).
    pub fn variables(&self, phase: Phase) -> Variables<'_, 'a> {
        Variables {
            store: self,
            offset: FIRST_RECORD,
            phase,
        }
    }

    /// `QueryVariableInfo` for variables with `attributes`, the caller's word: nothing is
    /// stored, and `VariableServiceQueryVariableInfo` refuses combinations in its own order
    /// (`attributes == 0`, the deprecated authenticated-write bit, no attribute at all, only
    /// `EFI_VARIABLE_NON_VOLATILE`, runtime without boot-service access, no runtime access at
    /// runtime, a hardware error record without `EFI_VARIABLE_NON_VOLATILE`, then the
    /// unsupported authenticated and hardware-error kinds).
    ///
    /// The maximum storage is the store minus its header, the remaining storage what live
    /// variables leave of it (deleted records are reclaimable at any time, runtime included),
    /// and the maximum variable size the applicable limit minus a header, clipped to what
    /// remains. Hardware error records and authenticated variables are not supported.
    pub fn query_info(&self, attributes: u32, phase: Phase) -> Result<VariableInfo, Status> {
        if attributes == 0 {
            return Err(Status::InvalidParameter);
        }
        if attributes & EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS != 0 {
            return Err(Status::Unsupported);
        }
        if attributes & ATTRIBUTES_MASK == 0 {
            return Err(Status::Unsupported);
        }
        if attributes & ATTRIBUTES_MASK == EFI_VARIABLE_NON_VOLATILE
            || attributes & ACCESS_ATTRIBUTES == EFI_VARIABLE_RUNTIME_ACCESS
            || (phase == Phase::Runtime && attributes & EFI_VARIABLE_RUNTIME_ACCESS == 0)
            || attributes & (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_HARDWARE_ERROR_RECORD)
                == EFI_VARIABLE_HARDWARE_ERROR_RECORD
        {
            return Err(Status::InvalidParameter);
        }
        if attributes & (AUTH_ATTRIBUTES | EFI_VARIABLE_HARDWARE_ERROR_RECORD) != 0 {
            return Err(Status::Unsupported);
        }

        let hdr = self.format.header_size() as u64;
        let max_storage = (self.end - STORE_HEADER_SIZE) as u64;
        let used: u64 = self
            .records()
            .filter(|r| self.is_live(r))
            .map(|r| (r.next - r.offset) as u64)
            .sum();
        let remaining = max_storage.saturating_sub(used);
        let limit = if attributes & EFI_VARIABLE_NON_VOLATILE != 0 {
            self.limits.max_variable_size
        } else {
            self.limits.max_volatile_variable_size
        } as u64;
        let max_variable = if remaining < hdr {
            0
        } else {
            limit.saturating_sub(hdr).min(remaining - hdr)
        };
        Ok(VariableInfo {
            maximum_variable_storage_size: max_storage,
            remaining_variable_storage_size: remaining,
            maximum_variable_size: max_variable,
        })
    }

    // -----------------------------------------------------------------------------------------
    // Writes

    /// Whether the next store write may land (always, outside tests).
    fn may_write(&mut self) -> bool {
        #[cfg(test)]
        if let Some(budget) = &mut self.write_budget {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
        }
        true
    }

    /// One ordered store write. The full barrier after it keeps the compiler and the CPU from
    /// merging or reordering the steps a crash-safe update depends on: the store is a window
    /// the VMM backs with a file, and a crash leaves whatever reached it.
    fn poke(&mut self, offset: usize, bytes: &[u8]) {
        if !self.may_write() {
            return;
        }
        self.buf[offset..offset + bytes.len()].copy_from_slice(bytes);
        fence(Ordering::SeqCst);
    }

    /// [`poke`](Self::poke), into the second half.
    fn poke_spare(&mut self, offset: usize, bytes: &[u8]) {
        if !self.may_write() {
            return;
        }
        if let Some(half) = &mut self.spare {
            half[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        fence(Ordering::SeqCst);
    }

    /// Copies `len` bytes of the store at `src` to `dst` in the second half.
    fn stage(&mut self, src: usize, dst: usize, len: usize) {
        for at in (0..len).step_by(COPY_CHUNK) {
            if !self.may_write() {
                return;
            }
            let n = COPY_CHUNK.min(len - at);
            if let Some(half) = &mut self.spare {
                half[dst + at..dst + at + n].copy_from_slice(&self.buf[src + at..src + at + n]);
            }
            fence(Ordering::SeqCst);
        }
    }

    /// Puts the sealed copy ending at `end` in place of the store's records, then breaks the seal.
    /// Cut short anywhere, it is done again from the start by the next open: the copy it reads
    /// is not touched until the store is complete.
    fn settle(&mut self, end: usize) {
        for at in (FIRST_RECORD..end).step_by(COPY_CHUNK) {
            if !self.may_write() {
                return;
            }
            let to = (at + COPY_CHUNK).min(end);
            if let Some(half) = &self.spare {
                self.buf[at..to].copy_from_slice(&half[at..to]);
            }
            fence(Ordering::SeqCst);
        }
        self.erase(end, self.end);
        self.poke_spare(COPY_STATE, &[ERASED]);
    }

    /// Compacts the store through its second half, writing `new` in the same step: the live
    /// records but `new`'s variable, in order, then `new`. The store holds either what it held or
    /// all of the result, whenever it is cut short. `OutOfResources`, with nothing changed, when
    /// the result does not fit.
    fn compact(&mut self, new: Option<&New<'_>>) -> Result<(), Status> {
        let hdr = self.format.header_size();
        let kept = |s: &Self, r: &Record| {
            s.is_the_copy(r) && !new.is_some_and(|n| s.matches_units(r, n.name, n.guid))
        };
        let live: usize = self
            .records()
            .filter(|r| kept(self, r))
            .map(|r| r.next - r.offset)
            .sum();
        let new_size = new.map_or(0, |n| {
            let prefix = n.prefix.map_or(0, |p| p.data_size);
            header_align(hdr + (n.name.len() + 1) * 2 + prefix + n.data.len())
        });
        if FIRST_RECORD + live + new_size > self.end {
            return Err(Status::OutOfResources);
        }

        // Whatever seal is there covers the bytes about to change.
        self.poke_spare(COPY_STATE, &[ERASED]);
        let mut to = FIRST_RECORD;
        let mut offset = FIRST_RECORD;
        while let Some(r) = self.record(offset) {
            offset = r.next;
            if !kept(self, &r) {
                continue;
            }
            self.stage(r.offset, to, r.next - r.offset);
            self.poke_spare(to + 2, &[VAR_ADDED]);
            to += r.next - r.offset;
        }
        if let Some(n) = new {
            let name_size = (n.name.len() + 1) * 2;
            let prefix_size = n.prefix.map_or(0, |p| p.data_size);
            let data_size = prefix_size + n.data.len();
            let mut h = self.header(n.attributes, name_size, data_size, n.guid);
            h[2] = VAR_ADDED;
            self.poke_spare(to, &h[..hdr]);
            let mut at = to + hdr;
            for u in n.name.iter().chain(core::iter::once(&0)) {
                self.poke_spare(at, &u.to_le_bytes());
                at += 2;
            }
            if let Some(p) = n.prefix {
                self.stage(p.data, at, p.data_size);
                at += p.data_size;
            }
            self.poke_spare(at, n.data);
            at += n.data.len();
            to += new_size;
            let pad = [ERASED; HEADER_ALIGNMENT];
            self.poke_spare(at, &pad[..to - at]);
        }

        let sum = self
            .spare
            .as_ref()
            .map_or(0, |h| crc32(&h[FIRST_RECORD..to]));
        let mut seal = [ERASED; COPY_STATE];
        seal[..16].copy_from_slice(&COPY_SIGNATURE);
        seal[16..20].copy_from_slice(&(to as u32).to_le_bytes());
        seal[20..24].copy_from_slice(&sum.to_le_bytes());
        self.poke_spare(0, &seal);
        self.poke_spare(COPY_STATE, &[SEALED]);
        self.settle(to);
        Ok(())
    }

    /// Copies `len` bytes within the store from `src` to a later, non-overlapping `dst`.
    fn poke_copy(&mut self, src: usize, dst: usize, len: usize) {
        if len == 0 || !self.may_write() {
            return;
        }
        let (lo, hi) = self.buf.split_at_mut(dst);
        hi[..len].copy_from_slice(&lo[src..src + len]);
        fence(Ordering::SeqCst);
    }

    /// Clears state bits the way flash would: `State &= mask`.
    fn clear_state(&mut self, record: usize, mask: u8) {
        let state = self.buf[record + 2] & mask;
        self.poke(record + 2, &[state]);
    }

    /// Builds the header bytes for a new record.
    fn header(
        &self,
        attributes: Attributes,
        name_size: usize,
        data_size: usize,
        guid: &Guid,
    ) -> [u8; 60] {
        let mut h = [0u8; 60];
        h[0..2].copy_from_slice(&VARIABLE_DATA.to_le_bytes());
        h[2] = VAR_HEADER_VALID_ONLY;
        h[3] = 0; // Reserved
        h[4..8].copy_from_slice(&attributes.bits().to_le_bytes());
        // Authenticated headers: MonotonicCount, TimeStamp and PubKeyIndex stay zero until
        // authenticated writes are supported (edk2's UpdateVariable passes 0, 0, NULL).
        let n = self.format.name_size_offset();
        h[n..n + 4].copy_from_slice(&(name_size as u32).to_le_bytes());
        h[n + 4..n + 8].copy_from_slice(&(data_size as u32).to_le_bytes());
        let g = self.format.guid_offset();
        h[g..g + 16].copy_from_slice(guid);
        h
    }

    /// `SetVariable`. Empty `data` (without append) or a request without access attributes
    /// deletes; an append adds to an existing variable's data or creates the variable.
    ///
    /// Refusals follow `VariableServiceSetVariable` and the libraries it calls, first one
    /// wins (`MdeModulePkg/Universal/Variable/RuntimeDxe/Variable.c`,
    /// `SecurityPkg/Library/AuthVariableLib/AuthService.c` `ProcessVariable`):
    ///
    /// - a read-only store, or a volatile store once the OS runs — `WriteProtected`;
    /// - a name that is empty or holds a NUL — `InvalidParameter`;
    /// - name and data over the size limit for the kind — `InvalidParameter`;
    /// - no existing variable: a delete — `NotFound`; a create at runtime without both
    ///   `EFI_VARIABLE_NON_VOLATILE` and `EFI_VARIABLE_RUNTIME_ACCESS` — `InvalidParameter`;
    /// - an existing variable without runtime access, at runtime — `WriteProtected`;
    /// - attributes that differ from the existing variable's (append aside) —
    ///   `InvalidParameter`;
    /// - an existing variable written through a signature check — `WriteProtected` ("if the
    ///   variable is already write-protected, it always needs authentication before update";
    ///   edk2 lets a physically present user delete one, which a VM cannot be);
    /// - an existing variable without `EFI_VARIABLE_NON_VOLATILE`, at runtime —
    ///   `InvalidParameter` (`UpdateVariable`; a volatile store refused the write earlier).
    ///
    /// An update is crash-safe in edk2's order: the old record is marked in deleted transition,
    /// the new one is written (data, then a `VAR_HEADER_VALID_ONLY` header, then `VAR_ADDED`),
    /// then the old copies are marked deleted. When the free space at the end is too small, the
    /// store is compacted with the new record in it, which is one crash-safe step when the store
    /// has a second half to do it in. Without one it is reclaimed in place, and if the record
    /// still does not fit the old copy's space is reused: neither is crash-safe (nor is edk2's
    /// emulated-NV reclaim), and only a volatile store or an [`Unsplit`](Opened::Unsplit) one gets
    /// there.
    pub fn set(
        &mut self,
        name: &[u16],
        guid: &Guid,
        request: Request,
        data: &[u8],
        phase: Phase,
    ) -> Result<(), Status> {
        if self.read_only || (phase == Phase::Runtime && self.volatility == Volatility::Volatile) {
            return Err(Status::WriteProtected);
        }
        if request.attributes.is_some_and(|a| a.time_authenticated) {
            // Nothing here verifies a signature (see `Request::decode`).
            return Err(Status::Unsupported);
        }
        let name_size = name_size(name)?;
        let hdr = self.format.header_size();
        let limit = if request.attributes.is_some_and(|a| a.non_volatile) {
            self.limits.max_variable_size
        } else {
            self.limits.max_volatile_variable_size
        };
        if name_size.saturating_add(data.len()) > limit.saturating_sub(hdr) {
            return Err(Status::InvalidParameter);
        }

        let append = request.append;
        let delete = (!append && data.is_empty()) || request.attributes.is_none();

        let Some(existing) = self.find(name, guid, phase, true) else {
            if append && data.is_empty() {
                return Ok(());
            }
            let Some(attributes) = request.attributes.filter(|_| !delete) else {
                return Err(Status::NotFound);
            };
            if phase == Phase::Runtime && !(attributes.runtime && attributes.non_volatile) {
                return Err(Status::InvalidParameter);
            }
            return self.write(name, guid, attributes, None, data);
        };
        let Some(stored) = existing.attributes else {
            // `find` only returns candidates, which decode.
            return Err(Status::NotFound);
        };

        if phase == Phase::Runtime && !stored.runtime {
            return Err(Status::WriteProtected);
        }
        if request.attributes.is_some_and(|a| a != stored) {
            return Err(Status::InvalidParameter);
        }
        if stored.time_authenticated {
            return Err(Status::WriteProtected);
        }
        if phase == Phase::Runtime && !stored.non_volatile {
            return Err(Status::InvalidParameter);
        }

        if delete {
            self.retire(&existing, None);
            return Ok(());
        }
        let old = &self.buf[existing.data..existing.data + existing.data_size];
        if append {
            if data.is_empty() {
                return Ok(());
            }
            if name_size + existing.data_size + data.len() > limit.saturating_sub(hdr) {
                return Err(Status::InvalidParameter);
            }
        } else if old == data {
            return Ok(());
        }
        let keep = append.then_some(existing);
        self.write(name, guid, stored, keep, data)
    }

    /// Deletes a variable whatever its attributes, on the firmware's own authority. Whether there
    /// was one.
    pub(crate) fn remove(&mut self, name: &[u16], guid: &Guid) -> bool {
        let Some(r) = self.find(name, guid, Phase::BootServices, true) else {
            return false;
        };
        self.retire(&r, None);
        true
    }

    /// Marks every copy of `r`'s variable other than `keep` deleted, `r` itself last so an
    /// interruption never exposes an older copy.
    fn retire(&mut self, r: &Record, keep: Option<usize>) {
        let mut offset = FIRST_RECORD;
        while let Some(o) = self.record(offset) {
            offset = o.next;
            if o.offset != r.offset
                && Some(o.offset) != keep
                && o.is_candidate()
                && self.same_variable(&o, r)
            {
                self.clear_state(o.offset, VAR_DELETED);
            }
        }
        self.clear_state(r.offset, VAR_DELETED);
    }

    /// Writes a new copy of a variable whose data is `prefix`'s data (for append) followed by
    /// `data`, replacing `existing` if there is one.
    fn write(
        &mut self,
        name: &[u16],
        guid: &Guid,
        attributes: Attributes,
        prefix: Option<Record>,
        data: &[u8],
    ) -> Result<(), Status> {
        let hdr = self.format.header_size();
        let name_size = (name.len() + 1) * 2;
        let prefix_size = prefix.map_or(0, |p| p.data_size);
        let data_size = prefix_size + data.len();
        let record_size = hdr + name_size + data_size;
        let aligned = header_align(record_size);

        let mut at = self.used_end();
        if at + aligned > self.end {
            if self.spare.is_some() {
                return self.compact(Some(&New {
                    name,
                    guid,
                    attributes,
                    prefix,
                    data,
                }));
            }
            self.reclaim_in_place();
            at = self.used_end();
        }
        if at + aligned <= self.end {
            // The crash-safe path: append, then retire the old copies.
            let existing = self.find(name, guid, Phase::BootServices, true);
            let prefix = prefix.and(existing);
            if let Some(e) = &existing {
                self.clear_state(e.offset, VAR_IN_DELETED_TRANSITION);
            }
            self.write_record(at, name, guid, attributes, prefix, data, data_size);
            if let Some(e) = existing {
                self.retire(&e, Some(at));
            }
            return Ok(());
        }

        // Full even after reclaim: reuse the old copy's space, moving it to the end first.
        let Some(e) = self.find(name, guid, Phase::BootServices, true) else {
            return Err(Status::OutOfResources);
        };
        let old_size = e.next - e.offset;
        let used = self.used_end();
        if used - old_size + aligned > self.end {
            return Err(Status::OutOfResources);
        }
        self.buf[e.offset..used].rotate_left(old_size);
        let at = used - old_size;
        // After the rotation the old record (and, for append, its data) sits at `at`, where
        // the new record's name and data go too: the prefix is already in place.
        let tail = if prefix.is_some() {
            let tail_at = at + hdr + name_size + prefix_size;
            self.poke(tail_at, data);
            at + record_size
        } else {
            let mut units = [0u8; 2];
            for (i, u) in name.iter().chain(core::iter::once(&0)).enumerate() {
                units.copy_from_slice(&u.to_le_bytes());
                self.poke(at + hdr + 2 * i, &units);
            }
            self.poke(at + hdr + name_size, data);
            at + record_size
        };
        let mut h = self.header(attributes, name_size, data_size, guid);
        h[2] = VAR_ADDED;
        self.poke(at, &h[..hdr]);
        if tail < used {
            self.erase(tail, used);
        }
        Ok(())
    }

    /// Writes a complete record at `at` in the crash-safe order.
    #[allow(clippy::too_many_arguments)]
    fn write_record(
        &mut self,
        at: usize,
        name: &[u16],
        guid: &Guid,
        attributes: Attributes,
        prefix: Option<Record>,
        data: &[u8],
        data_size: usize,
    ) {
        let hdr = self.format.header_size();
        let name_size = (name.len() + 1) * 2;
        let record_end = at + hdr + name_size + data_size;
        let next = header_align(record_end);
        // The record after this one must read as the end of the list whatever an earlier,
        // interrupted write left there.
        if next + 2 <= self.end {
            self.poke(next, &[ERASED, ERASED]);
        }
        if record_end < next {
            self.erase(record_end, next);
        }
        // Name and data first: until the start marker lands, the record does not exist.
        let mut units = [0u8; 2];
        for (i, u) in name.iter().chain(core::iter::once(&0)).enumerate() {
            units.copy_from_slice(&u.to_le_bytes());
            self.poke(at + hdr + 2 * i, &units);
        }
        let mut d = at + hdr + name_size;
        if let Some(p) = prefix {
            self.poke_copy(p.data, d, p.data_size);
            d += p.data_size;
        }
        self.poke(d, data);
        let h = self.header(attributes, name_size, data_size, guid);
        self.poke(at + 2, &h[2..hdr]);
        self.poke(at, &h[..2]);
        self.clear_state(at, VAR_ADDED);
    }

    fn erase(&mut self, from: usize, to: usize) {
        if !self.may_write() {
            return;
        }
        self.buf[from..to].fill(ERASED);
        fence(Ordering::SeqCst);
    }

    /// Garbage-collects the store: live records move towards the start, keeping their order, and
    /// the space after them is erased. It allocates nothing, so it may run at runtime.
    pub fn reclaim(&mut self) -> Result<(), Status> {
        if self.read_only {
            return Err(Status::WriteProtected);
        }
        if self.spare.is_some() {
            return self.compact(None);
        }
        self.reclaim_in_place();
        Ok(())
    }

    /// The compaction of a store with no second half; not crash-safe.
    fn reclaim_in_place(&mut self) {
        // Pass 1: settle every variable on exactly one VAR_ADDED copy — the one `find` returns.
        // A record whose attribute word is no combination a variable can have is nobody's copy
        // and is dropped with the dead ones.
        let mut offset = FIRST_RECORD;
        while let Some(r) = self.record(offset) {
            offset = r.next;
            if !r.is_candidate() {
                if r.state == VAR_ADDED || r.state == VAR_ADDED_IN_TRANSITION {
                    self.clear_state(r.offset, VAR_DELETED);
                }
                continue;
            }
            match r.state {
                VAR_ADDED => {
                    if self.has_earlier_added_twin(&r) {
                        self.clear_state(r.offset, VAR_DELETED);
                    }
                }
                VAR_ADDED_IN_TRANSITION => {
                    if !self.is_the_copy(&r) {
                        self.clear_state(r.offset, VAR_DELETED);
                    } else {
                        // Flash could not set the bit back; RAM can, and the copy is now the
                        // variable's only one.
                        self.poke(r.offset + 2, &[VAR_ADDED]);
                    }
                }
                _ => {}
            }
        }

        // Pass 2: slide VAR_ADDED records down. Writes only touch bytes below the record being
        // read, so the rest of the chain stays intact while it is walked.
        let mut to = FIRST_RECORD;
        let mut offset = FIRST_RECORD;
        while let Some(r) = self.record(offset) {
            offset = r.next;
            if !r.is_added() {
                continue;
            }
            let len = r.next - r.offset;
            if to != r.offset && self.may_write() {
                self.buf.copy_within(r.offset..r.next, to);
            }
            to += len;
        }
        let end = self.end;
        self.erase(to, end);
    }
}

struct Records<'s, 'a> {
    store: &'s VarStore<'a>,
    offset: usize,
}

impl Iterator for Records<'_, '_> {
    type Item = Record;

    fn next(&mut self) -> Option<Record> {
        let r = self.store.record(self.offset)?;
        self.offset = r.next;
        Some(r)
    }
}

/// Iterator returned by [`VarStore::variables`].
pub struct Variables<'s, 'a> {
    store: &'s VarStore<'a>,
    offset: usize,
    phase: Phase,
}

impl<'s> Iterator for Variables<'s, '_> {
    type Item = Variable<'s>;

    fn next(&mut self) -> Option<Variable<'s>> {
        let store: &'s VarStore<'_> = self.store;
        let (v, next) = store.first_live_from(self.offset, self.phase)?;
        self.offset = next;
        Some(v)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A header `open` accepts names a `Size` inside the buffer, on the record grid and past
    /// the store header, for every header and every buffer of up to 96 bytes.
    #[kani::proof]
    #[kani::unwind(33)]
    fn accepted_size_is_bounded_and_aligned() {
        let bytes: [u8; 96] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 96);
        if let Ok((_, size)) = VarStore::check_header(&bytes[..len]) {
            assert!(size <= len);
            assert!(size.is_multiple_of(HEADER_ALIGNMENT));
            assert!(size >= FIRST_RECORD);
        }
    }

    /// A seal is believed only for a copy whose records lie inside both halves, on the record
    /// grid, for every seal and every pair of sizes.
    #[kani::proof]
    #[kani::unwind(33)]
    fn a_sealed_copy_lies_inside_the_store() {
        let bytes: [u8; 64] = kani::any();
        let len: usize = kani::any();
        let size: usize = kani::any();
        kani::assume(len <= 64);
        if let Some((end, _)) = sealed(&bytes[..len], size) {
            assert!(end >= FIRST_RECORD && end <= len && end <= size);
            assert!(end.is_multiple_of(HEADER_ALIGNMENT));
        }
    }

    /// Every record `record` returns ends inside the store, and the offset it names for the
    /// next record lies after it and never past `Size`: a walk cannot step outside the store.
    #[kani::proof]
    #[kani::unwind(33)]
    fn records_end_inside_the_store() {
        let mut bytes: [u8; 128] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 128);
        let Ok((format, size)) = VarStore::check_header(&bytes[..len]) else {
            return;
        };
        let store = VarStore::new(&mut bytes[..len], format, Volatility::NonVolatile, size);
        let offset: usize = kani::any();
        kani::assume(offset.is_multiple_of(HEADER_ALIGNMENT) && offset <= size);
        if let Some(r) = store.record(offset) {
            assert!(r.data + r.data_size <= size);
            assert!(r.next > r.offset);
            assert!(r.next <= size);
        }
    }
}

#[cfg(test)]
mod tests;
