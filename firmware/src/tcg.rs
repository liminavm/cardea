// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Measured boot: the TPM, its event log and EFI_TCG2_PROTOCOL (TCG EFI Protocol Specification,
//! revision 1.22).
//!
//! The firmware makes the measurements edk2's Tcg2Pei/Tcg2Dxe make on a boot without Secure
//! Boot, in the same order and with the same event data (cardea-tpm documents the sequence), so
//! a sealed secret's PCR policy does not care which firmware booted.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null_mut};

use cardea_tpm::events::{self as ev, Guid as TGuid};
use cardea_tpm::tis::{Delay, Mmio};
use cardea_tpm::{
    Banks, DigestList, EventLog, MultiHasher, PcrIndex, SpecIdParams, StartupType, Tis, Tpm,
};
use r_efi::efi::{self, Boolean, Guid, Handle, Status};

use crate::efi::{events, handles, tables};
use crate::sync::Global;
use crate::{arch, mem, mmio, println, vars};

pub const PROTOCOL_GUID: Guid = Guid::from_fields(
    0x607f766c,
    0x7455,
    0x42be,
    0x93,
    0x0b,
    &[0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);
pub const FINAL_EVENTS_TABLE_GUID: Guid = Guid::from_fields(
    0x1e2ed096,
    0x30e2,
    0x4254,
    0xbd,
    0x89,
    &[0x86, 0x3b, 0xbe, 0xf8, 0x23, 0x25],
);

const LOG_SIZE: usize = 64 * 1024;
const FINAL_LOG_SIZE: usize = 32 * 1024;
const FORMAT_TCG_2: u32 = 2;
const EXTEND_ONLY: u64 = 1;
const PE_COFF_IMAGE: u64 = 0x10;

struct Regs(u64);

impl Mmio for Regs {
    fn read8(&mut self, off: usize) -> u8 {
        mmio::read8(self.0 + off as u64)
    }
    fn write8(&mut self, off: usize, v: u8) {
        mmio::write8(self.0 + off as u64, v)
    }
    fn read32(&mut self, off: usize) -> u32 {
        mmio::read32(self.0 + off as u64)
    }
    fn write32(&mut self, off: usize, v: u32) {
        mmio::write32(self.0 + off as u64, v)
    }
}

struct Clock;

impl Delay for Clock {
    fn delay_us(&mut self, us: u32) {
        arch::delay_us(us as u64);
    }
}

struct Tcg {
    tpm: Tpm<Tis<Regs, Clock>>,
    log: EventLog<'static>,
    log_base: u64,
    active_bitmap: u32,
    supported_bitmap: u32,
    manufacturer: u32,
    max_command: u16,
    max_response: u16,
    boots: u32,
    gpt_measured: bool,
}

static TCG: Global<Option<Tcg>> = Global::new(None);

impl Tcg {
    /// HashLogExtendEvent with digests already known. A full log is VOLUME_FULL (the PCR was
    /// extended), a TPM failure DEVICE_ERROR, as edk2's Tcg2Dxe reports them.
    fn extend_log(&mut self, pcr: PcrIndex, kind: u32, digests: &DigestList, data: &[u8]) -> bool {
        self.try_extend_log(pcr, kind, digests, data) == Status::SUCCESS
    }

    fn try_extend_log(
        &mut self,
        pcr: PcrIndex,
        kind: u32,
        digests: &DigestList,
        data: &[u8],
    ) -> Status {
        let tpm = &mut self.tpm;
        let r = self
            .log
            .measure_digests(pcr, kind, digests, data, |p, d| tpm.pcr_extend(p, d));
        match r {
            Ok(_) => Status::SUCCESS,
            Err(e) => {
                println!("cardea: TPM measurement into PCR {pcr} failed: {e:?}");
                match e {
                    cardea_tpm::MeasureError::Log(cardea_tpm::LogError::Full) => {
                        Status::VOLUME_FULL
                    }
                    cardea_tpm::MeasureError::Log(cardea_tpm::LogError::MissingDigest) => {
                        Status::INVALID_PARAMETER
                    }
                    cardea_tpm::MeasureError::Log(_) => Status::INVALID_PARAMETER,
                    cardea_tpm::MeasureError::Extend(_) => Status::DEVICE_ERROR,
                }
            }
        }
    }

    fn measure(&mut self, pcr: PcrIndex, kind: u32, data: &[u8]) -> bool {
        let digests = DigestList::hash(self.log.banks(), data);
        self.extend_log(pcr, kind, &digests, data)
    }

    fn action(&mut self, pcr: PcrIndex, text: &str) {
        self.measure(pcr, ev::EV_EFI_ACTION, text.as_bytes());
    }

    fn variable(&mut self, pcr: PcrIndex, kind: u32, vendor: &TGuid, name: &[u16], data: &[u8]) {
        let event = ev::uefi_variable_data(vendor, name, data);
        // EV_EFI_VARIABLE_BOOT hashes the variable's contents; the others the whole event.
        let hashed: &[u8] = if kind == ev::EV_EFI_VARIABLE_BOOT {
            data
        } else {
            &event
        };
        let digests = DigestList::hash(self.log.banks(), hashed);
        self.extend_log(pcr, kind, &digests, &event);
    }
}

fn efi_guid(g: &TGuid) -> Guid {
    let b = g.0;
    Guid::from_fields(
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        &[b[10], b[11], b[12], b[13], b[14], b[15]],
    )
}

fn name_of(n: &[u16]) -> alloc::string::String {
    alloc::string::String::from_utf16_lossy(n)
}

/// Bring the TPM up and make the platform measurements. Leaves the firmware without
/// EFI_TCG2_PROTOCOL (an unmeasured boot) if anything fails.
pub fn init(base: u64, firmware: &[u8]) {
    let mut tpm = Tpm::new(Tis::new(Regs(base), Clock));
    if !tpm.transport().is_present() {
        println!("cardea: no TPM answers at {base:#x}");
        return;
    }
    if let Err(e) = tpm.transport().request_locality() {
        println!("cardea: TPM locality: {e:?}");
        return;
    }
    if let Err(e) = tpm.startup(StartupType::Clear) {
        println!("cardea: TPM2_Startup: {e:?}");
        return;
    }
    let _ = tpm.self_test(false);
    let Ok(banks) = tpm.pcr_banks() else {
        println!("cardea: the TPM did not report its PCR banks");
        return;
    };
    if banks.active.is_empty() {
        println!("cardea: the TPM has no PCR bank the firmware can extend");
        return;
    }
    let manufacturer = tpm.manufacturer_id().unwrap_or(0);
    let (max_command, max_response) = tpm.max_command_response_size().unwrap_or((4096, 4096));
    let Ok(log_base) = mem::allocate_pages(
        efi::ALLOCATE_ANY_PAGES,
        efi::BOOT_SERVICES_DATA,
        mem::pages_for(LOG_SIZE as u64),
        0,
    ) else {
        return;
    };
    let Ok(final_base) = mem::allocate_pages(
        efi::ALLOCATE_ANY_PAGES,
        efi::ACPI_MEMORY_NVS,
        mem::pages_for(FINAL_LOG_SIZE as u64),
        0,
    ) else {
        return;
    };
    let log_buf = unsafe { core::slice::from_raw_parts_mut(log_base as *mut u8, LOG_SIZE) };
    let final_buf =
        unsafe { core::slice::from_raw_parts_mut(final_base as *mut u8, FINAL_LOG_SIZE) };
    let Ok(log) = EventLog::new(
        log_buf,
        Some(final_buf),
        banks.active,
        SpecIdParams::default(),
    ) else {
        return;
    };
    let mut t = Tcg {
        tpm,
        log,
        log_base,
        active_bitmap: banks.active.bitmap(),
        supported_bitmap: banks.supported.bitmap(),
        manufacturer,
        max_command: max_command.min(u16::MAX as u32) as u16,
        max_response: max_response.min(u16::MAX as u32) as u16,
        boots: 0,
        gpt_measured: false,
    };
    // PEI: the firmware's version and its image.
    let version = ev::crtm_version(&[]);
    t.measure(PcrIndex::literal(0), ev::EV_S_CRTM_VERSION, &version);
    let blob = ev::platform_firmware_blob(firmware.as_ptr() as u64, firmware.len() as u64);
    let digests = DigestList::hash(t.log.banks(), firmware);
    t.extend_log(
        PcrIndex::literal(0),
        ev::EV_EFI_PLATFORM_FIRMWARE_BLOB,
        &digests,
        &blob,
    );
    // DXE: the Secure Boot policy, then the separator for PCR 7.
    for (vendor, name) in [
        (&ev::EFI_GLOBAL_VARIABLE, &ev::var::SECURE_BOOT[..]),
        (&ev::EFI_GLOBAL_VARIABLE, &ev::var::PK[..]),
        (&ev::EFI_GLOBAL_VARIABLE, &ev::var::KEK[..]),
        (&ev::EFI_IMAGE_SECURITY_DATABASE, &ev::var::DB[..]),
        (&ev::EFI_IMAGE_SECURITY_DATABASE, &ev::var::DBX[..]),
    ] {
        let data = vars::read(&name_of(name), &efi_guid(vendor)).unwrap_or_default();
        t.variable(
            PcrIndex::literal(7),
            ev::EV_EFI_VARIABLE_DRIVER_CONFIG,
            vendor,
            name,
            &data,
        );
    }
    if let Some(data) = vars::read("dbt", &efi_guid(&ev::EFI_IMAGE_SECURITY_DATABASE)) {
        t.variable(
            PcrIndex::literal(7),
            ev::EV_EFI_VARIABLE_DRIVER_CONFIG,
            &ev::EFI_IMAGE_SECURITY_DATABASE,
            &ev::var::DBT,
            &data,
        );
    }
    t.measure(
        PcrIndex::literal(7),
        ev::EV_SEPARATOR,
        &ev::separator(false),
    );
    TCG.set(Some(t));

    let mut h: Handle = null_mut();
    let _ = handles::install_many(
        &mut h,
        &[(PROTOCOL_GUID, addr_of_mut!(PROTOCOL) as *mut c_void)],
    );
    tables::install_config_table(FINAL_EVENTS_TABLE_GUID, final_base as *mut c_void);
    let _ = events::create(
        efi::EVT_NOTIFY_SIGNAL,
        efi::TPL_NOTIFY,
        Some(on_exit_boot_services),
        null_mut(),
        Some(efi::EVENT_GROUP_EXIT_BOOT_SERVICES),
    );
    crate::debug!("cardea: TPM up, PCR banks {:#x}", banks.active.bitmap());
}

fn with<R>(f: impl FnOnce(&mut Tcg) -> R) -> Option<R> {
    TCG.with(|t| t.as_mut().map(f))
}

/// Each time a boot option is about to start: at the first, the boot variables, the call and
/// the separators of PCRs 0-6; later, the return from the previous one and the next call.
pub fn ready_to_boot() {
    with(|t| {
        t.boots += 1;
        if t.boots > 1 {
            t.action(
                PcrIndex::literal(4),
                ev::action::RETURNING_FROM_EFI_APPLICATION,
            );
            t.action(PcrIndex::literal(4), ev::action::CALLING_EFI_APPLICATION);
            return;
        }
        let global = efi_guid(&ev::EFI_GLOBAL_VARIABLE);
        if let Some(order) = vars::read("BootOrder", &global) {
            t.variable(
                PcrIndex::literal(1),
                ev::EV_EFI_VARIABLE_BOOT,
                &ev::EFI_GLOBAL_VARIABLE,
                &ev::var::BOOT_ORDER,
                &order,
            );
            for n in order
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
            {
                let name = ev::boot_option_name(n);
                if let Some(data) = vars::read(&name_of(&name), &global) {
                    t.variable(
                        PcrIndex::literal(1),
                        ev::EV_EFI_VARIABLE_BOOT,
                        &ev::EFI_GLOBAL_VARIABLE,
                        &name,
                        &data,
                    );
                }
            }
        }
        t.action(PcrIndex::literal(4), ev::action::CALLING_EFI_APPLICATION);
        for pcr in 0..=6 {
            t.measure(
                PcrIndex::literal(pcr),
                ev::EV_SEPARATOR,
                &ev::separator(false),
            );
        }
    });
}

/// The GPT of the disk the first image comes from (PCR 5), once per boot. `header` is the
/// partition table header block and `entries` the entry array.
pub fn measure_gpt(header: &[u8], entries: &[u8]) {
    with(|t| {
        if t.gpt_measured {
            return;
        }
        t.gpt_measured = true;
        if let Ok(data) = ev::gpt_event(header, entries) {
            t.measure(PcrIndex::literal(5), ev::EV_EFI_GPT_EVENT, &data);
        }
    });
}

/// An image LoadImage is about to start: `file` as read, its full device path, and its PE
/// subsystem. The digest is the PE Authenticode hash.
pub fn measure_image(file: &[u8], path: &[u8], subsystem: u16) {
    with(|t| {
        let mut h = MultiHasher::new(t.log.banks());
        let Some(link_base) = crate::peload::authenticode(file, &mut |d| h.update(d)) else {
            return;
        };
        let digests = h.finalize();
        let (pcr, kind) = match subsystem {
            10 => (PcrIndex::literal(4), ev::EV_EFI_BOOT_SERVICES_APPLICATION),
            11 => (PcrIndex::literal(2), ev::EV_EFI_BOOT_SERVICES_DRIVER),
            12 => (PcrIndex::literal(2), ev::EV_EFI_RUNTIME_SERVICES_DRIVER),
            _ => return,
        };
        let data = ev::image_load_event(file.as_ptr() as u64, file.len() as u64, link_base, path);
        t.extend_log(pcr, kind, &digests, &data);
    });
}

extern "efiapi" fn on_exit_boot_services(_e: efi::Event, _c: *mut c_void) {
    with(|t| {
        t.action(
            PcrIndex::literal(5),
            ev::action::EXIT_BOOT_SERVICES_INVOCATION,
        );
        t.action(
            PcrIndex::literal(5),
            ev::action::EXIT_BOOT_SERVICES_SUCCEEDED,
        );
        t.tpm.transport().relinquish_locality();
    });
}

// EFI_TCG2_PROTOCOL.

#[repr(C)]
struct Protocol {
    get_capability: unsafe extern "efiapi" fn(*mut Protocol, *mut u8) -> Status,
    get_event_log:
        unsafe extern "efiapi" fn(*mut Protocol, u32, *mut u64, *mut u64, *mut Boolean) -> Status,
    hash_log_extend_event:
        unsafe extern "efiapi" fn(*mut Protocol, u64, u64, u64, *const u8) -> Status,
    submit_command:
        unsafe extern "efiapi" fn(*mut Protocol, u32, *const u8, u32, *mut u8) -> Status,
    get_active_pcr_banks: unsafe extern "efiapi" fn(*mut Protocol, *mut u32) -> Status,
    set_active_pcr_banks: unsafe extern "efiapi" fn(*mut Protocol, u32) -> Status,
    get_result_of_set_active_pcr_banks:
        unsafe extern "efiapi" fn(*mut Protocol, *mut u32, *mut u32) -> Status,
}

static mut PROTOCOL: Protocol = Protocol {
    get_capability,
    get_event_log,
    hash_log_extend_event,
    submit_command,
    get_active_pcr_banks,
    set_active_pcr_banks,
    get_result_of_set_active_pcr_banks,
};

/// EFI_TCG2_BOOT_SERVICE_CAPABILITY (packed): 1.1 is 30 bytes, 1.0 stops before
/// NumberOfPCRBanks at 22.
const CAP_SIZE: usize = 30;
const CAP_SIZE_1_0: usize = 22;

unsafe extern "efiapi" fn get_capability(_this: *mut Protocol, cap: *mut u8) -> Status {
    if cap.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let given = unsafe { *cap } as usize;
    let Some(c) = with(|t| {
        let mut c = [0u8; CAP_SIZE];
        c[0] = CAP_SIZE as u8;
        c[1..3].copy_from_slice(&[1, 1]);
        c[3..5].copy_from_slice(&[1, 1]);
        c[5..9].copy_from_slice(&t.supported_bitmap.to_le_bytes());
        c[9..13].copy_from_slice(&FORMAT_TCG_2.to_le_bytes());
        c[13] = 1;
        c[14..16].copy_from_slice(&t.max_command.to_le_bytes());
        c[16..18].copy_from_slice(&t.max_response.to_le_bytes());
        c[18..22].copy_from_slice(&t.manufacturer.to_le_bytes());
        c[22..26]
            .copy_from_slice(&(Banks::from_bitmap(t.supported_bitmap).len() as u32).to_le_bytes());
        c[26..30].copy_from_slice(&t.active_bitmap.to_le_bytes());
        c
    }) else {
        return Status::DEVICE_ERROR;
    };
    let n = if given >= CAP_SIZE {
        CAP_SIZE
    } else if given >= CAP_SIZE_1_0 {
        CAP_SIZE_1_0
    } else {
        unsafe { *cap = CAP_SIZE as u8 };
        return Status::BUFFER_TOO_SMALL;
    };
    unsafe {
        core::ptr::copy_nonoverlapping(c.as_ptr(), cap, n);
        *cap = n as u8;
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn get_event_log(
    _this: *mut Protocol,
    format: u32,
    location: *mut u64,
    last: *mut u64,
    truncated: *mut Boolean,
) -> Status {
    if format != FORMAT_TCG_2 {
        return Status::INVALID_PARAMETER;
    }
    let Some((base, last_off, trunc)) = with(|t| {
        t.log.mark_retrieved();
        (t.log_base, t.log.last_event_offset(), t.log.truncated())
    }) else {
        return Status::DEVICE_ERROR;
    };
    unsafe {
        if !location.is_null() {
            *location = base;
        }
        if !last.is_null() {
            *last = base + last_off as u64;
        }
        if !truncated.is_null() {
            *truncated = trunc.into();
        }
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn hash_log_extend_event(
    _this: *mut Protocol,
    flags: u64,
    data: u64,
    len: u64,
    event: *const u8,
) -> Status {
    if event.is_null() || (data == 0 && len != 0) {
        return Status::INVALID_PARAMETER;
    }
    let size = unsafe { core::ptr::read_unaligned(event as *const u32) } as usize;
    let header_size = unsafe { core::ptr::read_unaligned(event.add(4) as *const u32) } as usize;
    if header_size != 14 || size < 4 + header_size {
        return Status::INVALID_PARAMETER;
    }
    let pcr = unsafe { core::ptr::read_unaligned(event.add(10) as *const u32) };
    let kind = unsafe { core::ptr::read_unaligned(event.add(14) as *const u32) };
    let Some(pcr) = PcrIndex::new(pcr) else {
        return Status::INVALID_PARAMETER;
    };
    let event_data = unsafe { core::slice::from_raw_parts(event.add(18), size - 18) };
    let to_hash = unsafe { core::slice::from_raw_parts(data as *const u8, len as usize) };
    let ok = with(|t| {
        let digests = if flags & PE_COFF_IMAGE != 0 {
            let mut h = MultiHasher::new(t.log.banks());
            crate::peload::authenticode(to_hash, &mut |d| h.update(d))?;
            h.finalize()
        } else {
            DigestList::hash(t.log.banks(), to_hash)
        };
        if flags & EXTEND_ONLY != 0 {
            return Some(if t.tpm.pcr_extend(pcr, &digests).is_ok() {
                Status::SUCCESS
            } else {
                Status::DEVICE_ERROR
            });
        }
        Some(t.try_extend_log(pcr, kind, &digests, event_data))
    })
    .flatten();
    ok.unwrap_or(Status::UNSUPPORTED)
}

unsafe extern "efiapi" fn submit_command(
    _this: *mut Protocol,
    in_size: u32,
    input: *const u8,
    out_size: u32,
    output: *mut u8,
) -> Status {
    if input.is_null() || output.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if with(|t| in_size > t.max_command as u32).unwrap_or(true) {
        return Status::INVALID_PARAMETER;
    }
    let cmd = unsafe { core::slice::from_raw_parts(input, in_size as usize) };
    let rsp = unsafe { core::slice::from_raw_parts_mut(output, out_size as usize) };
    match with(|t| t.tpm.submit_command(cmd, rsp).is_ok()) {
        Some(true) => Status::SUCCESS,
        Some(false) => Status::DEVICE_ERROR,
        None => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn get_active_pcr_banks(_this: *mut Protocol, banks: *mut u32) -> Status {
    if banks.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match with(|t| t.active_bitmap) {
        Some(b) => {
            unsafe { *banks = b };
            Status::SUCCESS
        }
        None => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn set_active_pcr_banks(_this: *mut Protocol, _banks: u32) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn get_result_of_set_active_pcr_banks(
    _this: *mut Protocol,
    _present: *mut u32,
    _response: *mut u32,
) -> Status {
    Status::UNSUPPORTED
}

/// Collected for the debug dump: the log as written.
pub fn log_bytes() -> Option<Vec<u8>> {
    with(|t| t.log.as_bytes().to_vec())
}
