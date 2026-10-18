// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The system table and its configuration tables.
//!
//! The tables are statics: they live in the firmware image, which the memory map describes as
//! runtime-services memory, so the OS can still read them after ExitBootServices. The OS keeps
//! their addresses, so they are reached through `Global::as_ptr`.

use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{self, Guid};

use crate::sync::Global;

pub const MAX_CONFIG_TABLES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Removing a table that is not installed.
    NotInstalled,
    /// No slot left for another table.
    Full,
}

pub static CONFIG_TABLES: Global<[efi::ConfigurationTable; MAX_CONFIG_TABLES]> = Global::new(
    [efi::ConfigurationTable {
        vendor_guid: Guid::from_fields(0, 0, 0, 0, 0, &[0; 6]),
        vendor_table: null_mut(),
    }; MAX_CONFIG_TABLES],
);

/// "Cardea", NUL-terminated UTF-16: the system table's FirmwareVendor.
pub static VENDOR: [u16; 7] = [
    b'C' as u16,
    b'a' as u16,
    b'r' as u16,
    b'd' as u16,
    b'e' as u16,
    b'a' as u16,
    0,
];

pub static ST: Global<efi::SystemTable> = Global::new(efi::SystemTable {
    hdr: efi::TableHeader {
        signature: efi::SYSTEM_TABLE_SIGNATURE,
        revision: efi::SYSTEM_TABLE_REVISION_2_70,
        header_size: core::mem::size_of::<efi::SystemTable>() as u32,
        crc32: 0,
        reserved: 0,
    },
    firmware_vendor: null_mut(),
    firmware_revision: 0x0001_0000,
    console_in_handle: null_mut(),
    con_in: null_mut(),
    console_out_handle: null_mut(),
    con_out: null_mut(),
    standard_error_handle: null_mut(),
    std_err: null_mut(),
    runtime_services: null_mut(),
    boot_services: null_mut(),
    number_of_table_entries: 0,
    configuration_table: null_mut(),
});

/// The system table's address, for the OS and the images.
pub fn system_table() -> *mut efi::SystemTable {
    ST.as_ptr()
}

/// Recompute a UEFI table's header CRC32 over the `header_size` bytes the header announces (the
/// CRC field itself zeroed first). `hdr` names the table's header field.
pub fn stamp_crc<T>(table: &mut T, hdr: impl Fn(&mut T) -> &mut efi::TableHeader) {
    hdr(table).crc32 = 0;
    let size = (hdr(table).header_size as usize).min(core::mem::size_of::<T>());
    // SAFETY: a UEFI table is a `repr(C)` struct of plain integers and pointers, so its bytes
    // are initialised; `size` is bounded by the struct's own size.
    let bytes = unsafe { core::slice::from_raw_parts(table as *const T as *const u8, size) };
    let crc = crate::crc32(bytes);
    hdr(table).crc32 = crc;
}

pub fn refresh_system_table_crc() {
    ST.with(|st| stamp_crc(st, |st| &mut st.hdr));
}

/// InstallConfigurationTable for the firmware's own tables: the status is for callers that
/// only log it.
pub fn install_config_table(guid: Guid, table: *mut c_void) -> efi::Status {
    match install(guid, table) {
        Ok(()) => efi::Status::SUCCESS,
        Err(Error::NotInstalled) => efi::Status::NOT_FOUND,
        Err(Error::Full) => efi::Status::OUT_OF_RESOURCES,
    }
}

/// InstallConfigurationTable: add, replace, or (with a null table) remove the entry for `guid`.
pub fn install(guid: Guid, table: *mut c_void) -> Result<(), Error> {
    let r = ST.with(|st| {
        CONFIG_TABLES.with(|tables| {
            let n = st.number_of_table_entries;
            let pos = tables[..n].iter().position(|t| t.vendor_guid == guid);
            match (pos, table.is_null()) {
                (Some(i), false) => tables[i].vendor_table = table,
                (Some(i), true) => {
                    tables.copy_within(i + 1..n, i);
                    st.number_of_table_entries -= 1;
                }
                (None, true) => return Err(Error::NotInstalled),
                (None, false) => {
                    if n == MAX_CONFIG_TABLES {
                        return Err(Error::Full);
                    }
                    tables[n] = efi::ConfigurationTable {
                        vendor_guid: guid,
                        vendor_table: table,
                    };
                    st.number_of_table_entries += 1;
                }
            }
            st.configuration_table = CONFIG_TABLES.as_ptr() as *mut efi::ConfigurationTable;
            Ok(())
        })
    });
    r?;
    refresh_system_table_crc();
    crate::efi::events::signal_group(&guid);
    Ok(())
}

pub fn config_table(guid: &Guid) -> Option<*mut c_void> {
    let n = ST.with(|st| st.number_of_table_entries);
    CONFIG_TABLES.with(|tables| {
        tables[..n]
            .iter()
            .find(|t| t.vendor_guid == *guid)
            .map(|t| t.vendor_table)
    })
}
