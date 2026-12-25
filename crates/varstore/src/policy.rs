// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! What a variable's name allows its writers. The OS reads the Secure Boot state from variables,
//! and the firmware measures them into PCR 7, so a caller must not be able to say it for the
//! firmware.
//!
//! edk2 holds the same rules in a table by name (`MdeModulePkg/Library/VarCheckUefiLib`), which
//! `VarCheckLibSetVariableCheck` applies before anything looks at the store.

use crate::{EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, EFI_VARIABLE_APPEND_WRITE};
use crate::{Guid, Status};

/// The global variables only the firmware writes: those edk2 marks read-only, and the two modes
/// of UEFI 2.10 §32.3 its table does not name. Cardea never changes mode, so no write to them
/// could mean anything.
pub(crate) const FIRMWARES: [&str; 11] = [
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

/// The variables holding keys: each written only through a signature check.
const KEYS: [(&str, Guid); 5] = [
    ("PK", EFI_GLOBAL_VARIABLE),
    ("KEK", EFI_GLOBAL_VARIABLE),
    ("db", EFI_IMAGE_SECURITY_DATABASE),
    ("dbx", EFI_IMAGE_SECURITY_DATABASE),
    ("dbt", EFI_IMAGE_SECURITY_DATABASE),
];

fn is(name: &[u16], what: &str) -> bool {
    name.iter().copied().eq(what.encode_utf16())
}

/// Whether a caller's SetVariable may go on to the store, in edk2's order: a variable the firmware
/// owns is `WriteProtected` whatever is asked, a delete included; a key variable takes a delete,
/// and is `InvalidParameter` for a write without the authenticated attribute. The word has been
/// through `Request::decode`, which refuses every authenticated write, so any write to a key
/// variable that gets here is one without.
pub(crate) fn check(name: &[u16], guid: &Guid, attributes: u32, len: usize) -> Result<(), Status> {
    if *guid == EFI_GLOBAL_VARIABLE && FIRMWARES.iter().any(|f| is(name, f)) {
        return Err(Status::WriteProtected);
    }
    let delete = attributes == 0 || (len == 0 && attributes & EFI_VARIABLE_APPEND_WRITE == 0);
    if !delete && KEYS.iter().any(|(k, g)| guid == g && is(name, k)) {
        return Err(Status::InvalidParameter);
    }
    Ok(())
}
