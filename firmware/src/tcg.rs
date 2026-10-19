// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Measured boot: the TPM, its event log and EFI_TCG2_PROTOCOL (TCG EFI Protocol Specification,
//! revision 1.22).
//!
//! Everything that decides what is measured, when, and what a service answers is
//! `cardea_tpm::tcg2::MeasuredBoot`, tested on the host against the sequence edk2's
//! Tcg2Pei/Tcg2Dxe make. This module is the boundary: the TIS registers, the buffers, the
//! variable store, the protocol's entry points (pointers in, slices and an `EFI_STATUS` out) and
//! the events that drive the phases.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null_mut};

use cardea_tpm::events::Guid as TGuid;
use cardea_tpm::tcg2::{self, Tcg2Error, Variables};
use cardea_tpm::tis::{Delay, Mmio};
use cardea_tpm::{MeasuredBoot, SpecIdParams, Tis, TisError, Tpm};
use r_efi::efi::{self, Boolean, Guid, Handle, Status};

use crate::abi::{self, InOut, Out};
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
/// edk2's `gEventExitBootServicesFailedGuid`: signalled when ExitBootServices refuses the
/// caller's map key, so that the failure is measured (PFP §8.2.4) as edk2 measures it.
pub const EVENT_GROUP_EXIT_BOOT_SERVICES_FAILED: Guid = Guid::from_fields(
    0x4f6c5507,
    0x232f,
    0x4787,
    0xb9,
    0x5e,
    &[0x72, 0xf8, 0x62, 0x49, 0x0c, 0xb1],
);

/// edk2's `PcdTcgLogAreaMinLen` and `PcdTcg2FinalLogAreaLen`.
const LOG_SIZE: usize = 64 * 1024;
const FINAL_LOG_SIZE: usize = 32 * 1024;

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

type Boot = MeasuredBoot<'static, Tis<Regs, Clock>>;

/// The measured boot while boot services last. `None` before the TPM is up, when it is not
/// there, and after ExitBootServices, when the TPM is the OS's: every service then answers
/// `EFI_DEVICE_ERROR`, as edk2 does once it has marked the TPM absent.
static TCG: Global<Option<Boot>> = Global::new(None);

fn with<R>(f: impl FnOnce(&mut Boot) -> R) -> Option<R> {
    TCG.with(|t| t.as_mut().map(f))
}

/// A refusal of the measured boot, as the firmware passes it on.
pub struct Error(Tcg2Error<TisError>);

/// The one place a refusal becomes an `EFI_STATUS`.
impl From<Error> for Status {
    fn from(Error(e): Error) -> Status {
        match e.status() {
            tcg2::Status::InvalidParameter => Status::INVALID_PARAMETER,
            tcg2::Status::DeviceError => Status::DEVICE_ERROR,
            tcg2::Status::VolumeFull => Status::VOLUME_FULL,
            tcg2::Status::Unsupported => Status::UNSUPPORTED,
            tcg2::Status::BufferTooSmall => Status::BUFFER_TOO_SMALL,
        }
    }
}

/// An optional out-parameter: None when the caller passed null, an error when it passed a
/// pointer no `T` can be written through.
///
/// # Safety
/// As [`Out::new`].
unsafe fn optional_out<'a, T>(p: *mut T) -> Result<Option<Out<'a, T>>, ()> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: the function's contract.
    unsafe { Out::new(p) }.map(Some).ok_or(())
}

/// The variable store, as the measurements read it.
struct FirmwareVars;

impl Variables for FirmwareVars {
    fn read(&mut self, vendor: &TGuid, name: &[u16]) -> Option<Vec<u8>> {
        let b = vendor.0;
        let guid = Guid::from_fields(
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            &[b[10], b[11], b[12], b[13], b[14], b[15]],
        );
        vars::read(&alloc::string::String::from_utf16_lossy(name), &guid)
    }
}

/// Bring the TPM up and make the platform's measurements (PCR 0). Leaves the firmware without
/// EFI_TCG2_PROTOCOL (an unmeasured boot) if the TPM cannot be brought up.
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
    // SAFETY: both ranges were just allocated for this purpose, are never freed (the OS reads
    // the final table from its configuration table after boot services end), and nothing else
    // holds a reference to them: the slices live as long as the firmware.
    let (log_buf, final_buf) = unsafe {
        (
            core::slice::from_raw_parts_mut(log_base as *mut u8, LOG_SIZE),
            core::slice::from_raw_parts_mut(final_base as *mut u8, FINAL_LOG_SIZE),
        )
    };
    let mut boot = match MeasuredBoot::start(tpm, log_buf, Some(final_buf), SpecIdParams::default())
    {
        Ok(b) => b,
        Err(e) => {
            println!("cardea: TPM bring-up failed: {e:?}");
            return;
        }
    };
    let unhashable = boot.unhashable_active_banks();
    if unhashable != 0 {
        // edk2 would reallocate the banks and reset; this firmware extends the banks it can.
        println!("cardea: TPM has active PCR banks the firmware cannot extend: {unhashable:#x}");
    }
    if let Err(e) = boot.measure_platform(&[], firmware, firmware.as_ptr() as u64) {
        println!("cardea: platform measurement failed: {e}");
    }
    TCG.set(Some(boot));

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
    let _ = events::create(
        efi::EVT_NOTIFY_SIGNAL,
        efi::TPL_NOTIFY,
        Some(on_exit_boot_services_failed),
        null_mut(),
        Some(EVENT_GROUP_EXIT_BOOT_SERVICES_FAILED),
    );
    crate::debug!(
        "cardea: TPM up, PCR banks {:#x}",
        with(|t| t.active_pcr_banks()).unwrap_or(0)
    );
}

/// The Secure Boot policy (PCR 7), once the variables the OS will read exist.
pub fn secure_boot_policy() {
    if let Some(Err(e)) = with(|t| t.secure_boot_policy(&mut FirmwareVars)) {
        println!("cardea: Secure Boot policy measurement failed: {e}");
    }
}

/// Before each boot option is loaded: the boot variables, the call and the separators of
/// PCRs 0-6 at the first; the return from the previous option and the next call later.
pub fn ready_to_boot() {
    if let Some(Err(e)) = with(|t| t.ready_to_boot(&mut FirmwareVars)) {
        println!("cardea: ReadyToBoot measurement failed: {e}");
    }
}

/// The GPT of the disk the first image comes from (PCR 5), once per boot. `header` is the
/// partition table header block and `entries` the entry array. A read before a boot option
/// runs is not that disk: the measurement waits for the next.
pub fn measure_gpt(header: &[u8], entries: &[u8]) {
    match with(|t| t.measure_gpt(header, entries)) {
        Some(Err(Tcg2Error::OutOfOrder(_))) | Some(Ok(())) | None => {}
        Some(Err(e)) => println!("cardea: GPT measurement failed: {e}"),
    }
}

/// An image LoadImage is about to load: `file` as read and its full device path. An image that
/// cannot be measured must not be loaded: the status LoadImage then fails with.
pub fn measure_image(file: &[u8], path: &[u8]) -> Result<(), Error> {
    match with(|t| t.measure_image(file, path)) {
        None | Some(Ok(())) => Ok(()),
        Some(Err(e)) => {
            println!("cardea: image not loaded, its measurement failed: {e}");
            Err(Error(e))
        }
    }
}

extern "efiapi" fn on_exit_boot_services(_e: efi::Event, _c: *mut c_void) {
    // Boot services are over: the state leaves the firmware for good, and every service from
    // here on finds no TPM.
    let Some(mut boot) = TCG.with(Option::take) else {
        return;
    };
    if let Err(e) = boot.exit_boot_services(true) {
        println!("cardea: ExitBootServices measurement failed: {e}");
    }
    boot.tpm().transport().relinquish_locality();
}

extern "efiapi" fn on_exit_boot_services_failed(_e: efi::Event, _c: *mut c_void) {
    if let Some(Err(e)) = with(|t| t.exit_boot_services(false)) {
        println!("cardea: ExitBootServices failure measurement failed: {e}");
    }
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

unsafe extern "efiapi" fn get_capability(this: *mut Protocol, cap: *mut u8) -> Status {
    // SAFETY: the caller's EFI_TCG2_BOOT_SERVICE_CAPABILITY, whose first byte is its size
    // (abi contract).
    let (false, Some(mut size)) = (this.is_null(), unsafe { InOut::new(cap) }) else {
        return Status::INVALID_PARAMETER;
    };
    match with(|t| t.capability().to_bytes(size.get())) {
        None => Status::DEVICE_ERROR,
        Some(Err(needed)) => {
            size.set(needed);
            Status::BUFFER_TOO_SMALL
        }
        Some(Ok((bytes, n))) => {
            // SAFETY: the caller's structure, which its size byte says holds at least `n` bytes
            // (abi contract).
            let Some(out) = (unsafe { abi::slice_mut(cap, n) }) else {
                return Status::INVALID_PARAMETER;
            };
            out.copy_from_slice(&bytes[..n]);
            Status::SUCCESS
        }
    }
}

unsafe extern "efiapi" fn get_event_log(
    this: *mut Protocol,
    format: u32,
    location: *mut u64,
    last: *mut u64,
    truncated: *mut Boolean,
) -> Status {
    // SAFETY: the caller's optional out-parameters (abi contract).
    let outs = unsafe {
        (
            optional_out(location),
            optional_out(last),
            optional_out(truncated),
        )
    };
    let (false, Ok(location), Ok(last), Ok(truncated)) = (this.is_null(), outs.0, outs.1, outs.2)
    else {
        return Status::INVALID_PARAMETER;
    };
    let r = with(|t| {
        t.event_log(format).map(|i| {
            (
                i.log.as_ptr() as u64,
                i.last_event_offset as u64,
                i.truncated,
            )
        })
    });
    let (base, last_off, trunc) = match r {
        None => return Status::DEVICE_ERROR,
        Some(Err(e)) => return Error(e).into(),
        Some(Ok(v)) => v,
    };
    if let Some(mut o) = location {
        o.set(base);
    }
    if let Some(mut o) = last {
        o.set(base + last_off);
    }
    if let Some(mut o) = truncated {
        o.set(trunc.into());
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn hash_log_extend_event(
    this: *mut Protocol,
    flags: u64,
    data: u64,
    len: u64,
    event: *const u8,
) -> Status {
    // SAFETY: the caller's EFI_TCG2_EVENT, which starts with its size (abi contract).
    let (false, Some(size)) = (this.is_null(), unsafe { abi::read(event as *const u32) }) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's event, `Size` bytes (abi contract). Its header is read whatever
    // `Size` says, as edk2 reads it, so the slice covers at least the header; the parser
    // reconciles `Size` with the rest.
    let Some(event) = (unsafe { abi::slice(event, (size as usize).max(tcg2::EVENT_HEADER_SIZE)) })
    else {
        return Status::INVALID_PARAMETER;
    };
    // A zero DataToHash is "no data", never a slice.
    let data = if data == 0 {
        None
    } else {
        // SAFETY: the caller's `len` bytes to hash (abi contract).
        match unsafe { abi::slice(data as *const u8, len as usize) } {
            Some(d) => Some(d),
            None => return Status::INVALID_PARAMETER,
        }
    };
    match with(|t| t.hash_log_extend_event(flags, data, event)) {
        None => Status::DEVICE_ERROR,
        Some(Err(e)) => {
            println!("cardea: HashLogExtendEvent failed: {e}");
            Error(e).into()
        }
        Some(Ok(())) => Status::SUCCESS,
    }
}

unsafe extern "efiapi" fn submit_command(
    this: *mut Protocol,
    in_size: u32,
    input: *const u8,
    out_size: u32,
    output: *mut u8,
) -> Status {
    if this.is_null() || input.is_null() || output.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let (in_size, out_size) = (in_size as usize, out_size as usize);
    // Nothing makes the two blocks disjoint: a caller may build its response over its command.
    // Overlapping blocks cannot be a shared and a mutable slice at once, so an overlapping
    // command is copied before the response is borrowed.
    let (a, b) = (input as usize, output as usize);
    let overlap = a < b.saturating_add(out_size) && b < a.saturating_add(in_size);
    let copy: Vec<u8>;
    let cmd = if overlap {
        // A command longer than the TPM takes is refused before it is copied, and nothing is
        // copied without a TPM, with the statuses the measured boot would answer.
        match with(|t| usize::from(t.capability().max_command)) {
            None => return Status::DEVICE_ERROR,
            Some(max) if in_size > max => return Status::INVALID_PARAMETER,
            Some(_) => {}
        }
        // SAFETY: the caller's `in_size`-byte command (abi contract), read here and released
        // before the response is borrowed.
        copy = match unsafe { abi::slice(input, in_size) } {
            Some(c) => c.to_vec(),
            None => return Status::INVALID_PARAMETER,
        };
        Some(&copy[..])
    } else {
        // SAFETY: the caller's `in_size`-byte command (abi contract), disjoint from the
        // response.
        unsafe { abi::slice(input, in_size) }
    };
    // SAFETY: the caller's `out_size`-byte response buffer (abi contract); `cmd` does not alias
    // it.
    let (Some(cmd), Some(rsp)) = (cmd, unsafe { abi::slice_mut(output, out_size) }) else {
        return Status::INVALID_PARAMETER;
    };
    match with(|t| t.submit_command(cmd, rsp)) {
        None => Status::DEVICE_ERROR,
        Some(Err(e)) => Error(e).into(),
        Some(Ok(_)) => Status::SUCCESS,
    }
}

unsafe extern "efiapi" fn get_active_pcr_banks(this: *mut Protocol, banks: *mut u32) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let (false, Some(mut banks)) = (this.is_null(), unsafe { Out::new(banks) }) else {
        return Status::INVALID_PARAMETER;
    };
    match with(|t| t.active_pcr_banks()) {
        Some(b) => {
            banks.set(b);
            Status::SUCCESS
        }
        None => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn set_active_pcr_banks(this: *mut Protocol, banks: u32) -> Status {
    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match with(|t| t.set_active_pcr_banks(banks)) {
        Some(e) => Error(e).into(),
        None => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn get_result_of_set_active_pcr_banks(
    this: *mut Protocol,
    present: *mut u32,
    response: *mut u32,
) -> Status {
    if this.is_null() || present.is_null() || response.is_null() {
        return Status::INVALID_PARAMETER;
    }
    Status::UNSUPPORTED
}

/// Collected for the debug dump: the log as written.
pub fn log_bytes() -> Option<Vec<u8>> {
    with(|t| t.log().as_bytes().to_vec())
}
