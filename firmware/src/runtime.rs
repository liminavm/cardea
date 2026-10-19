// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Runtime services (UEFI 2.10 §8).
//!
//! These run after ExitBootServices, called by the OS at the physical addresses the firmware
//! runs at: Cardea does not support SetVirtualAddressMap (the RT properties table says so, and
//! Linux then keeps a 1:1 mapping for runtime calls), so nothing here is relocated. Nothing here
//! may touch the heap, which is boot-services memory the OS has reclaimed; the state lives in a
//! `Global` in the firmware's data, which the map describes as runtime-services memory.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use cardea_time::Time;
use r_efi::efi::{self, Boolean, Guid, Status};

use crate::efi::tables;
use crate::sync::Global;
use crate::{arch, vars};

/// Where the firmware is in its life. Boot services exist in the first phase only; the
/// variable services answer by it (UEFI 2.10 §8.2: a variable without RUNTIME_ACCESS is not
/// there after ExitBootServices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    BootServices,
    Runtime,
}

struct Runtime {
    phase: Phase,
    /// PL031 base, if the machine has one.
    rtc: Option<u64>,
    psci_hvc: bool,
    /// GetNextMonotonicCount: the low word counts calls, the high word boots and low-word
    /// wraps, and is kept in the `MTC` variable (§7.5.3, §8.5.2).
    monotonic_high: u32,
    monotonic_low: u32,
}

static RUNTIME: Global<Runtime> = Global::new(Runtime {
    phase: Phase::BootServices,
    rtc: None,
    psci_hvc: false,
    monotonic_high: 0,
    monotonic_low: 0,
});

pub fn phase() -> Phase {
    RUNTIME.with(|r| r.phase)
}

pub fn at_runtime() -> bool {
    phase() == Phase::Runtime
}

pub fn enter_runtime() {
    RUNTIME.with(|r| r.phase = Phase::Runtime);
}

const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;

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
    RUNTIME.with(|r| r.monotonic_high = high);
    let _ = save_monotonic_high(high);
}

/// GetNextMonotonicCount: the low word up by one, carrying into the saved high word when it
/// wraps (§7.5.3).
pub fn next_monotonic_count() -> u64 {
    let (high, low, wrapped) = RUNTIME.with(|r| {
        let (low, wrapped) = r.monotonic_low.overflowing_add(1);
        r.monotonic_low = low;
        if wrapped {
            r.monotonic_high = r.monotonic_high.wrapping_add(1);
        }
        (r.monotonic_high, low, wrapped)
    });
    if wrapped {
        let _ = save_monotonic_high(high);
    }
    ((high as u64) << 32) | low as u64
}

/// PL031 data register: seconds since the epoch.
fn rtc_seconds() -> Option<u64> {
    RUNTIME
        .with(|r| r.rtc)
        .map(|base| crate::mmio::read32(base) as u64)
}

fn to_efi(t: Time) -> efi::Time {
    efi::Time {
        year: t.year,
        month: t.month,
        day: t.day,
        hour: t.hour,
        minute: t.minute,
        second: t.second,
        pad1: 0,
        nanosecond: t.nanosecond,
        timezone: t.timezone,
        daylight: t.daylight,
        pad2: 0,
    }
}

fn from_efi(t: &efi::Time) -> Time {
    Time {
        year: t.year,
        month: t.month,
        day: t.day,
        hour: t.hour,
        minute: t.minute,
        second: t.second,
        nanosecond: t.nanosecond,
        timezone: t.timezone,
        daylight: t.daylight,
    }
}

/// The clock's time, or the epoch when there is no clock or it reads past the year 9999.
pub fn now() -> efi::Time {
    let secs = rtc_seconds().unwrap_or(0);
    to_efi(
        Time::from_epoch(secs).unwrap_or(Time::from_epoch(0).unwrap_or(Time {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: cardea_time::UNSPECIFIED_TIMEZONE,
            daylight: 0,
        })),
    )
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
    // A 32-bit count is always within the year 9999.
    let Some(t) = Time::from_epoch(secs) else {
        return Status::DEVICE_ERROR;
    };
    unsafe {
        *time = to_efi(t);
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
    let Some(base) = RUNTIME.with(|r| r.rtc) else {
        return Status::DEVICE_ERROR;
    };
    // A time the specification allows but a 32-bit seconds counter cannot hold (before 1970,
    // after 2106) is not a parameter error; it is one this clock cannot keep.
    match from_efi(unsafe { &*time }).to_epoch() {
        Ok(s) => match u32::try_from(s) {
            Ok(s) => {
                // PL031 load register.
                crate::mmio::write32(base + 8, s);
                Status::SUCCESS
            }
            Err(_) => Status::UNSUPPORTED,
        },
        Err(cardea_time::Error::InvalidField) => Status::INVALID_PARAMETER,
        Err(cardea_time::Error::Unrepresentable) => Status::UNSUPPORTED,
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
    let next = RUNTIME.with(|r| r.monotonic_high.wrapping_add(1));
    let s = save_monotonic_high(next);
    if s != Status::SUCCESS {
        return s;
    }
    RUNTIME.with(|r| r.monotonic_high = next);
    unsafe { *high = next };
    Status::SUCCESS
}

pub fn reset(kind: efi::ResetType) -> ! {
    let fid = if kind == efi::RESET_SHUTDOWN {
        PSCI_SYSTEM_OFF
    } else {
        PSCI_SYSTEM_RESET
    };
    arch::smccc(RUNTIME.with(|r| r.psci_hvc), fid, 0, 0, 0);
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

/// The runtime services table: the OS keeps its address.
pub static RUNTIME_SERVICES: Global<efi::RuntimeServices> = Global::new(efi::RuntimeServices {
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
});

/// The variable store could not be set up: tell the OS not to use the variable services.
pub fn withdraw_variable_services() {
    RT_PROPERTIES.with(|p| {
        p.runtime_services_supported &= !(efi::RT_SUPPORTED_GET_VARIABLE
            | efi::RT_SUPPORTED_GET_NEXT_VARIABLE_NAME
            | efi::RT_SUPPORTED_SET_VARIABLE
            | efi::RT_SUPPORTED_QUERY_VARIABLE_INFO);
    });
}

/// What the runtime services support, for the OS (EFI_RT_PROPERTIES_TABLE); the OS keeps its
/// address.
pub static RT_PROPERTIES: Global<efi::RtPropertiesTable> = Global::new(efi::RtPropertiesTable {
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
});

pub fn init(rtc: Option<u64>, psci_hvc: bool) {
    RUNTIME.with(|r| {
        r.rtc = rtc;
        r.psci_hvc = psci_hvc;
    });
    if rtc.is_none() {
        RT_PROPERTIES.with(|p| {
            p.runtime_services_supported &=
                !(efi::RT_SUPPORTED_GET_TIME | efi::RT_SUPPORTED_SET_TIME);
        });
    }
    RUNTIME_SERVICES.with(|rt| tables::stamp_crc(rt, |rt| &mut rt.hdr));
    tables::ST.with(|st| st.runtime_services = RUNTIME_SERVICES.as_ptr());
    tables::install_config_table(
        efi::RT_PROPERTIES_TABLE_GUID,
        RT_PROPERTIES.as_ptr() as *mut _,
    );
}
