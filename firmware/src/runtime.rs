// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Runtime services (UEFI 2.10 §8).
//!
//! These run after ExitBootServices, called by the OS at the physical addresses the firmware
//! runs at: Cardea does not support SetVirtualAddressMap (the RT properties table says so, and
//! Linux then keeps a 1:1 mapping for runtime calls), so nothing here is relocated. Nothing here
//! may touch the heap, which is boot-services memory the OS has reclaimed.

use core::ptr::addr_of_mut;

use r_efi::efi::{self, Boolean, Guid, Status};

use crate::efi::tables;
use crate::{arch, vars};

static mut RTC: u64 = 0;
static mut PSCI_HVC: bool = false;
static mut AT_RUNTIME: bool = false;
static mut MONOTONIC_HIGH: u32 = 0;

const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;

pub fn at_runtime() -> bool {
    unsafe { AT_RUNTIME }
}

pub fn enter_runtime() {
    unsafe { AT_RUNTIME = true };
}

/// edk2's `gMtcVendorGuid`: the monotonic counter's non-volatile high word lives in its
/// variable `MTC`, so it keeps counting across a change of firmware.
const MTC_VENDOR: efi::Guid = efi::Guid::from_fields(
    0xeb704011,
    0x1402,
    0x11d3,
    0x8e,
    0x77,
    &[0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const MTC_ATTRS: u32 =
    efi::VARIABLE_NON_VOLATILE | efi::VARIABLE_BOOTSERVICE_ACCESS | efi::VARIABLE_RUNTIME_ACCESS;

fn save_monotonic_high(high: u32) -> Status {
    crate::vars::write("MTC", &MTC_VENDOR, MTC_ATTRS, &high.to_le_bytes())
}

/// The high word goes up by one on every boot (UEFI 2.10 §8.5.2).
pub fn load_monotonic_high() {
    let saved = crate::vars::read("MTC", &MTC_VENDOR)
        .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
        .map_or(0, u32::from_le_bytes);
    let high = saved.wrapping_add(1);
    unsafe { MONOTONIC_HIGH = high };
    let _ = save_monotonic_high(high);
}

pub fn monotonic_high() -> u64 {
    unsafe { MONOTONIC_HIGH as u64 }
}

/// PL031 data register: seconds since the epoch.
fn rtc_seconds() -> Option<u64> {
    let base = unsafe { RTC };
    (base != 0).then(|| unsafe { core::ptr::read_volatile(base as *const u32) } as u64)
}

const DAYS_BEFORE_MONTH: [u16; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

pub fn epoch_to_time(secs: u64) -> efi::Time {
    let mut days = secs / 86400;
    let rem = secs % 86400;
    let mut year = 1970u64;
    loop {
        let len = if is_leap(year) { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        year += 1;
    }
    let mut month = 0usize;
    while month < 11 {
        let next = DAYS_BEFORE_MONTH[month + 1] as u64 + (month + 1 >= 2 && is_leap(year)) as u64;
        if days < next {
            break;
        }
        month += 1;
    }
    let start = DAYS_BEFORE_MONTH[month] as u64 + (month >= 2 && is_leap(year)) as u64;
    efi::Time {
        year: year as u16,
        month: month as u8 + 1,
        day: (days - start) as u8 + 1,
        hour: (rem / 3600) as u8,
        minute: (rem % 3600 / 60) as u8,
        second: (rem % 60) as u8,
        pad1: 0,
        nanosecond: 0,
        timezone: efi::UNSPECIFIED_TIMEZONE,
        daylight: 0,
        pad2: 0,
    }
}

pub fn time_to_epoch(t: &efi::Time) -> Option<u64> {
    if t.year < 1970
        || !(1..=12).contains(&t.month)
        || t.day == 0
        || t.day > 31
        || t.hour > 23
        || t.minute > 59
        || t.second > 59
    {
        return None;
    }
    let y = t.year as u64;
    let mut days = 0u64;
    for yy in 1970..y {
        days += if is_leap(yy) { 366 } else { 365 };
    }
    let m = t.month as usize - 1;
    days += DAYS_BEFORE_MONTH[m] as u64 + (m >= 2 && is_leap(y)) as u64 + t.day as u64 - 1;
    Some(days * 86400 + t.hour as u64 * 3600 + t.minute as u64 * 60 + t.second as u64)
}

pub fn now() -> efi::Time {
    epoch_to_time(rtc_seconds().unwrap_or(0))
}

unsafe extern "efiapi" fn get_time(
    time: *mut efi::Time,
    caps: *mut efi::TimeCapabilities,
) -> Status {
    if time.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let Some(secs) = rtc_seconds() else {
        return Status::DEVICE_ERROR;
    };
    unsafe {
        *time = epoch_to_time(secs);
        if !caps.is_null() {
            *caps = efi::TimeCapabilities {
                resolution: 1,
                accuracy: 50_000_000,
                sets_to_zero: Boolean::FALSE,
            };
        }
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_time(time: *mut efi::Time) -> Status {
    if time.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let base = unsafe { RTC };
    if base == 0 {
        return Status::DEVICE_ERROR;
    }
    match time_to_epoch(unsafe { &*time }) {
        // PL031 load register.
        Some(s) => {
            unsafe { core::ptr::write_volatile((base + 8) as *mut u32, s as u32) };
            Status::SUCCESS
        }
        None => Status::INVALID_PARAMETER,
    }
}

unsafe extern "efiapi" fn get_wakeup_time(
    _e: *mut Boolean,
    _p: *mut Boolean,
    _t: *mut efi::Time,
) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn set_wakeup_time(_e: Boolean, _t: *mut efi::Time) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn set_virtual_address_map(
    _s: usize,
    _d: usize,
    _v: u32,
    _m: *mut efi::MemoryDescriptor,
) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn convert_pointer(_d: usize, _p: *mut *mut core::ffi::c_void) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn get_variable(
    name: *mut u16,
    guid: *mut Guid,
    attrs: *mut u32,
    size: *mut usize,
    data: *mut core::ffi::c_void,
) -> Status {
    unsafe { vars::get(name, guid, attrs, size, data) }
}

unsafe extern "efiapi" fn get_next_variable_name(
    size: *mut usize,
    name: *mut u16,
    guid: *mut Guid,
) -> Status {
    unsafe { vars::next_name(size, name, guid) }
}

unsafe extern "efiapi" fn set_variable(
    name: *mut u16,
    guid: *mut Guid,
    attrs: u32,
    size: usize,
    data: *mut core::ffi::c_void,
) -> Status {
    unsafe { vars::set(name, guid, attrs, size, data) }
}

unsafe extern "efiapi" fn query_variable_info(
    attrs: u32,
    max: *mut u64,
    remaining: *mut u64,
    max_var: *mut u64,
) -> Status {
    unsafe { vars::query_info(attrs, max, remaining, max_var) }
}

unsafe extern "efiapi" fn get_next_high_mono_count(high: *mut u32) -> Status {
    if high.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let next = unsafe { MONOTONIC_HIGH.wrapping_add(1) };
    let s = save_monotonic_high(next);
    if s != Status::SUCCESS {
        return s;
    }
    unsafe {
        MONOTONIC_HIGH = next;
        *high = next;
    }
    Status::SUCCESS
}

pub fn reset(kind: efi::ResetType) -> ! {
    let fid = if kind == efi::RESET_SHUTDOWN {
        PSCI_SYSTEM_OFF
    } else {
        PSCI_SYSTEM_RESET
    };
    arch::smccc(unsafe { PSCI_HVC }, fid, 0, 0, 0);
    loop {
        arch::wfe();
    }
}

unsafe extern "efiapi" fn reset_system(
    kind: efi::ResetType,
    _status: Status,
    _size: usize,
    _data: *mut core::ffi::c_void,
) {
    if !at_runtime() {
        crate::efi::events::signal_group(&efi::EVENT_GROUP_RESET_SYSTEM);
    }
    reset(kind)
}

unsafe extern "efiapi" fn update_capsule(
    _c: *mut *mut efi::CapsuleHeader,
    _n: usize,
    _s: efi::PhysicalAddress,
) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn query_capsule_capabilities(
    _c: *mut *mut efi::CapsuleHeader,
    _n: usize,
    _m: *mut u64,
    _r: *mut efi::ResetType,
) -> Status {
    Status::UNSUPPORTED
}

pub static mut RUNTIME_SERVICES: efi::RuntimeServices = efi::RuntimeServices {
    hdr: efi::TableHeader {
        signature: efi::RUNTIME_SERVICES_SIGNATURE,
        revision: efi::SYSTEM_TABLE_REVISION_2_70,
        header_size: core::mem::size_of::<efi::RuntimeServices>() as u32,
        crc32: 0,
        reserved: 0,
    },
    get_time,
    set_time,
    get_wakeup_time,
    set_wakeup_time,
    set_virtual_address_map,
    convert_pointer,
    get_variable,
    get_next_variable_name,
    set_variable,
    get_next_high_mono_count,
    reset_system,
    update_capsule,
    query_capsule_capabilities,
    query_variable_info,
};

/// The variable store could not be set up: tell the OS not to use the variable services.
pub fn withdraw_variable_services() {
    unsafe {
        RT_PROPERTIES.runtime_services_supported &= !(efi::RT_SUPPORTED_GET_VARIABLE
            | efi::RT_SUPPORTED_GET_NEXT_VARIABLE_NAME
            | efi::RT_SUPPORTED_SET_VARIABLE
            | efi::RT_SUPPORTED_QUERY_VARIABLE_INFO);
    }
}

/// What the runtime services support, for the OS (EFI_RT_PROPERTIES_TABLE).
pub static mut RT_PROPERTIES: efi::RtPropertiesTable = efi::RtPropertiesTable {
    version: efi::RT_PROPERTIES_TABLE_VERSION,
    length: core::mem::size_of::<efi::RtPropertiesTable>() as u16,
    runtime_services_supported: efi::RT_SUPPORTED_GET_TIME
        | efi::RT_SUPPORTED_SET_TIME
        | efi::RT_SUPPORTED_GET_VARIABLE
        | efi::RT_SUPPORTED_GET_NEXT_VARIABLE_NAME
        | efi::RT_SUPPORTED_SET_VARIABLE
        | efi::RT_SUPPORTED_GET_NEXT_HIGH_MONOTONIC_COUNT
        | efi::RT_SUPPORTED_RESET_SYSTEM
        | efi::RT_SUPPORTED_QUERY_VARIABLE_INFO,
};

pub fn init(rtc: Option<u64>, psci_hvc: bool) {
    unsafe {
        RTC = rtc.unwrap_or(0);
        PSCI_HVC = psci_hvc;
        if rtc.is_none() {
            RT_PROPERTIES.runtime_services_supported &=
                !(efi::RT_SUPPORTED_GET_TIME | efi::RT_SUPPORTED_SET_TIME);
        }
        tables::update_crc(addr_of_mut!(RUNTIME_SERVICES.hdr));
        (*tables::system_table()).runtime_services = addr_of_mut!(RUNTIME_SERVICES);
    }
    tables::install_config_table(
        efi::RT_PROPERTIES_TABLE_GUID,
        addr_of_mut!(RT_PROPERTIES) as *mut _,
    );
}
