// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The system table and its configuration tables.
//!
//! The tables are statics: they live in the firmware image, which the memory map describes as
//! runtime-services memory, so the OS can still read them after ExitBootServices.

use core::ffi::c_void;
use core::ptr::{addr_of, addr_of_mut, null_mut};

use r_efi::efi::{self, Guid, Status};

pub const MAX_CONFIG_TABLES: usize = 32;

pub static mut CONFIG_TABLES: [efi::ConfigurationTable; MAX_CONFIG_TABLES] =
    [efi::ConfigurationTable {
        vendor_guid: Guid::from_fields(0, 0, 0, 0, 0, &[0; 6]),
        vendor_table: null_mut(),
    }; MAX_CONFIG_TABLES];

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

pub static mut ST: efi::SystemTable = efi::SystemTable {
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
};

pub fn system_table() -> *mut efi::SystemTable {
    addr_of_mut!(ST)
}

/// Recompute a table header's CRC32 over `size` bytes (the header's own CRC zeroed first).
pub unsafe fn update_crc(hdr: *mut efi::TableHeader) {
    unsafe {
        (*hdr).crc32 = 0;
        let size = (*hdr).header_size as usize;
        let bytes = core::slice::from_raw_parts(hdr as *const u8, size);
        (*hdr).crc32 = crate::crc32(bytes);
    }
}

pub fn refresh_system_table_crc() {
    unsafe { update_crc(addr_of_mut!(ST.hdr)) };
}

/// InstallConfigurationTable: add, replace, or (with a null table) remove the entry for `guid`.
pub fn install_config_table(guid: Guid, table: *mut c_void) -> Status {
    // SAFETY: firmware state, single CPU; the array is only touched here and read by images.
    unsafe {
        let st = &mut *addr_of_mut!(ST);
        let tables = &mut *addr_of_mut!(CONFIG_TABLES);
        let n = st.number_of_table_entries;
        let pos = tables[..n].iter().position(|t| t.vendor_guid == guid);
        match (pos, table.is_null()) {
            (Some(i), false) => tables[i].vendor_table = table,
            (Some(i), true) => {
                tables.copy_within(i + 1..n, i);
                st.number_of_table_entries -= 1;
            }
            (None, true) => return Status::NOT_FOUND,
            (None, false) => {
                if n == MAX_CONFIG_TABLES {
                    return Status::OUT_OF_RESOURCES;
                }
                tables[n] = efi::ConfigurationTable {
                    vendor_guid: guid,
                    vendor_table: table,
                };
                st.number_of_table_entries += 1;
            }
        }
        st.configuration_table = addr_of_mut!(CONFIG_TABLES) as *mut efi::ConfigurationTable;
    }
    refresh_system_table_crc();
    crate::efi::events::signal_group(&guid);
    Status::SUCCESS
}

pub fn config_table(guid: &Guid) -> Option<*mut c_void> {
    unsafe {
        let st = &*addr_of!(ST);
        let tables = &*addr_of!(CONFIG_TABLES);
        tables[..st.number_of_table_entries]
            .iter()
            .find(|t| t.vendor_guid == *guid)
            .map(|t| t.vendor_table)
    }
}
