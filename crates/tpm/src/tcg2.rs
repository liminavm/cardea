// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The decisions behind `EFI_TCG2_PROTOCOL` and measured boot: what is measured, in which order,
//! into which PCR with which event type; what each protocol service checks and in which order
//! it refuses; and which status it answers. The firmware is the ABI around this: it turns
//! pointers into slices and a [`Tcg2Error`] into an `EFI_STATUS`, and nothing else.
//!
//! The order is edk2's (Tcg2Pei, Tcg2Dxe, DxeTpm2MeasureBootLib, `UefiBootManagerLib`), so that
//! a PCR policy sealed under edk2 holds under Cardea: see the crate documentation for the
//! sequence, and [`MeasuredBoot`] for the phases it goes through. A measurement asked for in
//! the wrong phase is refused as [`Tcg2Error::OutOfOrder`], never made in the wrong place.

use alloc::vec::Vec;

use cardea_fallible::OutOfMemory;
use cardea_pe::PeImage;

use crate::command::Tpm;
use crate::eventlog::{EventLog, LogError, MeasureError, SpecIdParams};
use crate::events::{self as ev, Guid};
use crate::hash::{Banks, DigestList, MultiHasher};
use crate::pcr::PcrIndex;
use crate::{TpmError, Transport, TransportError, TransportFailure};

/// `EFI_TCG2_EXTEND_ONLY`: extend the PCR, log nothing.
pub const EXTEND_ONLY: u64 = 1;
/// `PE_COFF_IMAGE`: the data is a PE image, measured by its Authenticode digest.
pub const PE_COFF_IMAGE: u64 = 0x10;
/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_2`, the one log format served.
pub const LOG_FORMAT_TCG_2: u32 = 2;

/// Size of `EFI_TCG2_EVENT` up to its data: `Size`, then `EFI_TCG2_EVENT_HEADER` (14 bytes,
/// packed). The event data starts here whatever `HeaderSize` says, as edk2 reads it.
pub const EVENT_HEADER_SIZE: usize = 18;

/// `sizeof (EFI_TCG2_BOOT_SERVICE_CAPABILITY)`, structure version 1.1, packed.
pub const CAPABILITY_SIZE: u8 = 30;
/// `sizeof (TREE_BOOT_SERVICE_CAPABILITY_1_0)`: up to and excluding `NumberOfPCRBanks`.
pub const CAPABILITY_SIZE_1_0: u8 = 22;

/// What a service answers when it refuses: the `EFI_STATUS` classes of the TCG EFI Protocol
/// Specification, named. The ABI maps each to its code once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    InvalidParameter,
    DeviceError,
    VolumeFull,
    Unsupported,
    BufferTooSmall,
    OutOfResources,
}

/// Why a measurement or a service failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tcg2Error<E> {
    /// The measurement was asked for in a phase it does not belong to: a firmware ordering bug
    /// (an application image before the first ReadyToBoot, ExitBootServices before a boot).
    /// Answered as a device error, so that a boot that would measure in the wrong order fails
    /// loudly instead.
    OutOfOrder(Phase),
    /// The caller's arguments fail the specification's checks.
    InvalidParameter,
    /// A PE image that does not parse, or a request the firmware does not implement.
    Unsupported,
    /// The response does not fit the caller's buffer, or the command was not taken whole.
    BufferTooSmall,
    /// The TPM refused, or did not answer: nothing was extended.
    Tpm(TpmError<E>),
    /// The PCR was extended, but the event could not be logged (the log, or the final events
    /// table, is full).
    LogFull,
    /// The log refused the event for a reason other than space: a firmware invariant failed.
    Log(LogError),
    /// Boot services have ended: the TPM belongs to the OS.
    Exited,
    /// An allocation failed (`EFI_OUT_OF_RESOURCES`): nothing was extended or logged.
    OutOfMemory,
}

impl<E> Tcg2Error<E> {
    /// The status the service answers with.
    pub const fn status(&self) -> Status {
        match self {
            Tcg2Error::InvalidParameter => Status::InvalidParameter,
            Tcg2Error::Unsupported => Status::Unsupported,
            Tcg2Error::BufferTooSmall => Status::BufferTooSmall,
            Tcg2Error::LogFull => Status::VolumeFull,
            Tcg2Error::OutOfMemory => Status::OutOfResources,
            Tcg2Error::OutOfOrder(_)
            | Tcg2Error::Tpm(_)
            | Tcg2Error::Log(_)
            | Tcg2Error::Exited => Status::DeviceError,
        }
    }
}

impl<E> From<MeasureError<TpmError<E>>> for Tcg2Error<E> {
    fn from(e: MeasureError<TpmError<E>>) -> Self {
        match e {
            MeasureError::Extend(e) => Tcg2Error::Tpm(e),
            MeasureError::Log(LogError::Full) => Tcg2Error::LogFull,
            MeasureError::Log(e) => Tcg2Error::Log(e),
        }
    }
}

impl<E> From<OutOfMemory> for Tcg2Error<E> {
    fn from(_: OutOfMemory) -> Self {
        Tcg2Error::OutOfMemory
    }
}

impl<E> From<TpmError<E>> for Tcg2Error<E> {
    fn from(e: TpmError<E>) -> Self {
        Tcg2Error::Tpm(e)
    }
}

impl<E: core::fmt::Debug> core::fmt::Display for Tcg2Error<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

/// Where a boot is in its measurements. Each phase admits the measurements edk2 makes there and
/// refuses the others, so the order cannot be got wrong by a call site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// After `TPM2_Startup` and the platform's own measurements (PCR 0): the Secure Boot policy
    /// is still to be measured. Driver images may be measured (PCR 2); applications may not.
    Platform,
    /// PCR 7 holds the Secure Boot policy and its separator; no boot option has been tried.
    PolicyMeasured,
    /// At least one boot option is running or has run: images, the GPT and protocol calls are
    /// in order, and so are further boot attempts.
    Booting,
    /// ExitBootServices succeeded: the TPM is the OS's.
    Exited,
}

/// The firmware's variable store, as the measurements read it.
pub trait Variables {
    /// The data of the variable `name` (UTF-16, no NUL) under `vendor`, if it exists.
    fn read(&mut self, vendor: &Guid, name: &[u16]) -> Option<Vec<u8>>;
}

/// What `GetCapability` reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    /// `HashAlgorithmBitmap`: the banks the TPM has that the firmware can hash.
    pub supported: Banks,
    /// `ActivePcrBanks`: the banks every measurement extends.
    pub active: Banks,
    /// `ManufacturerID`, `TPM_PT_MANUFACTURER`.
    pub manufacturer: u32,
    /// `MaxCommandSize`.
    pub max_command: u16,
    /// `MaxResponseSize`.
    pub max_response: u16,
}

impl Capability {
    /// The `EFI_TCG2_BOOT_SERVICE_CAPABILITY` for a caller whose structure is `given` bytes:
    /// the 1.1 structure when it fits, the 1.0 prefix (with the versions downgraded to 1.0,
    /// as edk2 does) when only that fits, and otherwise the size the caller needs.
    pub fn to_bytes(&self, given: u8) -> Result<([u8; CAPABILITY_SIZE as usize], usize), u8> {
        let mut c = [0u8; CAPABILITY_SIZE as usize];
        let n = if given >= CAPABILITY_SIZE {
            CAPABILITY_SIZE
        } else if given >= CAPABILITY_SIZE_1_0 {
            CAPABILITY_SIZE_1_0
        } else {
            return Err(CAPABILITY_SIZE);
        };
        let version = if n == CAPABILITY_SIZE { [1, 1] } else { [1, 0] };
        c[0] = n;
        c[1..3].copy_from_slice(&version); // StructureVersion
        c[3..5].copy_from_slice(&version); // ProtocolVersion
        c[5..9].copy_from_slice(&self.supported.bitmap().to_le_bytes());
        c[9..13].copy_from_slice(&LOG_FORMAT_TCG_2.to_le_bytes()); // SupportedEventLogs
        c[13] = 1; // TPMPresentFlag
        c[14..16].copy_from_slice(&self.max_command.to_le_bytes());
        c[16..18].copy_from_slice(&self.max_response.to_le_bytes());
        c[18..22].copy_from_slice(&self.manufacturer.to_le_bytes());
        c[22..26].copy_from_slice(&(self.supported.len() as u32).to_le_bytes());
        c[26..30].copy_from_slice(&self.active.bitmap().to_le_bytes());
        Ok((c, usize::from(n)))
    }
}

/// A caller's `EFI_TCG2_EVENT`, checked as `Tcg2HashLogExtendEvent` checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcg2Event<'a> {
    pub pcr: PcrIndex,
    pub event_type: u32,
    /// The event data: `Size - sizeof (UINT32) - HeaderSize` bytes at offset 18.
    pub data: &'a [u8],
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl<'a> Tcg2Event<'a> {
    /// Parses `bytes`, the caller's event: its first [`EVENT_HEADER_SIZE`] bytes are read
    /// whatever `Size` says, as edk2 reads them. `data_present` is whether the caller gave a
    /// `DataToHash` address. The checks fire in edk2's order: an event other than
    /// `EV_NO_ACTION` needs data; `Size` covers a size field and the header; the PCR exists;
    /// the data lies within `Size`.
    pub fn parse<E>(bytes: &'a [u8], data_present: bool) -> Result<Self, Tcg2Error<E>> {
        let size = le32(bytes, 0).ok_or(Tcg2Error::InvalidParameter)? as usize;
        let header_size = le32(bytes, 4).ok_or(Tcg2Error::InvalidParameter)? as usize;
        let pcr = le32(bytes, 10).ok_or(Tcg2Error::InvalidParameter)?;
        let event_type = le32(bytes, 14).ok_or(Tcg2Error::InvalidParameter)?;
        if event_type != ev::EV_NO_ACTION && !data_present {
            return Err(Tcg2Error::InvalidParameter);
        }
        let data_len = size
            .checked_sub(4)
            .and_then(|s| s.checked_sub(header_size))
            .ok_or(Tcg2Error::InvalidParameter)?;
        let pcr = PcrIndex::new(pcr).ok_or(Tcg2Error::InvalidParameter)?;
        // edk2 takes the data at the fixed offset and trusts the length; a HeaderSize below the
        // header's own size would make that run past `Size`, which is refused here instead.
        let end = EVENT_HEADER_SIZE
            .checked_add(data_len)
            .filter(|e| *e <= size.max(EVENT_HEADER_SIZE))
            .ok_or(Tcg2Error::InvalidParameter)?;
        let data = bytes
            .get(EVENT_HEADER_SIZE..end)
            .ok_or(Tcg2Error::InvalidParameter)?;
        Ok(Tcg2Event {
            pcr,
            event_type,
            data,
        })
    }
}

/// What `GetEventLog` answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventLogInfo<'a> {
    /// The log as written: `EventLogLocation` is its address.
    pub log: &'a [u8],
    /// `EventLogLastEntry` is the log's address plus this (0 while the Spec ID event is the
    /// only one, as in edk2).
    pub last_event_offset: usize,
    /// `EventLogTruncated`.
    pub truncated: bool,
}

/// Why the TPM could not be brought up for a measured boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError<E> {
    Tpm(TpmError<E>),
    /// The TPM has no active bank this crate can hash.
    NoBank,
    Log(LogError),
}

/// A measured boot: the TPM, its event log, and the phase the boot is in.
pub struct MeasuredBoot<'a, T: Transport> {
    tpm: Tpm<T>,
    log: EventLog<'a>,
    capability: Capability,
    /// The TPM's whole active bitmap, SM3 included; differs from `capability.active` when a
    /// bank is active that nothing here can extend.
    active_bitmap: u32,
    phase: Phase,
    attempts: u32,
    gpt_measured: bool,
}

impl<'a, T: Transport> MeasuredBoot<'a, T> {
    /// Brings the TPM up as Tcg2Pei does (`TPM2_Startup(CLEAR)`, a self test, the PCR banks)
    /// and opens the event log over `log` and `final_table`. Nothing is measured yet.
    pub fn start(
        mut tpm: Tpm<T>,
        log: &'a mut [u8],
        final_table: Option<&'a mut [u8]>,
        spec: SpecIdParams,
    ) -> Result<Self, StartError<T::Error>> {
        tpm.startup(crate::StartupType::Clear)
            .map_err(StartError::Tpm)?;
        // Tcg2Pei ignores the outcome: a TPM that fails its self test refuses later commands.
        let _ = tpm.self_test(false);
        let banks = tpm.pcr_banks().map_err(StartError::Tpm)?;
        if banks.active.is_empty() {
            return Err(StartError::NoBank);
        }
        let manufacturer = tpm.manufacturer_id().unwrap_or(0);
        // TCG2_DEFAULT_MAX_COMMAND_SIZE / _RESPONSE_SIZE when the TPM does not say.
        let (max_command, max_response) = tpm.max_command_response_size().unwrap_or((4096, 4096));
        let log = EventLog::new(log, final_table, banks.active, spec).map_err(StartError::Log)?;
        Ok(MeasuredBoot {
            tpm,
            log,
            capability: Capability {
                supported: banks.supported,
                active: banks.active,
                manufacturer,
                max_command: max_command.min(u32::from(u16::MAX)) as u16,
                max_response: max_response.min(u32::from(u16::MAX)) as u16,
            },
            active_bitmap: banks.active_bitmap,
            phase: Phase::Platform,
            attempts: 0,
            gpt_measured: false,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    pub fn tpm(&mut self) -> &mut Tpm<T> {
        &mut self.tpm
    }

    pub fn log(&self) -> &EventLog<'a> {
        &self.log
    }

    /// Active banks of the TPM that nothing here can hash (SM3), as an
    /// `EFI_TCG2_EVENT_ALGORITHM_BITMAP`: zero on every TPM this firmware is meant for. edk2
    /// would reallocate the banks and reset; this firmware measures the banks it can and
    /// reports the rest here.
    pub fn unhashable_active_banks(&self) -> u32 {
        self.active_bitmap & !self.capability.active.bitmap()
    }

    // The event data is built, and allocated, before `measure` or `measure_digests` is called;
    // between the extend and the log nothing allocates (the log is the firmware's fixed
    // buffer). An allocation failure therefore leaves both the PCR and the log as they were.
    fn measure(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        to_hash: &[u8],
        data: &[u8],
    ) -> Result<(), Tcg2Error<T::Error>> {
        let tpm = &mut self.tpm;
        self.log
            .measure(pcr, event_type, to_hash, data, |p, d| tpm.pcr_extend(p, d))?;
        Ok(())
    }

    fn measure_digests(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        digests: &DigestList,
        data: &[u8],
    ) -> Result<(), Tcg2Error<T::Error>> {
        let tpm = &mut self.tpm;
        self.log
            .measure_digests(pcr, event_type, digests, data, |p, d| tpm.pcr_extend(p, d))?;
        Ok(())
    }

    fn action(&mut self, pcr: PcrIndex, text: &str) -> Result<(), Tcg2Error<T::Error>> {
        self.measure(pcr, ev::EV_EFI_ACTION, text.as_bytes(), text.as_bytes())
    }

    fn separator(&mut self, pcr: PcrIndex) -> Result<(), Tcg2Error<T::Error>> {
        let sep = ev::separator(false);
        self.measure(pcr, ev::EV_SEPARATOR, &sep, &sep)
    }

    /// `MeasureVariable`: `EV_EFI_VARIABLE_BOOT` hashes the variable's data, the other event
    /// types hash the whole `UEFI_VARIABLE_DATA`.
    fn variable(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        vendor: &Guid,
        name: &[u16],
        data: &[u8],
    ) -> Result<(), Tcg2Error<T::Error>> {
        let event = ev::uefi_variable_data(vendor, name, data)?;
        let hashed: &[u8] = if event_type == ev::EV_EFI_VARIABLE_BOOT {
            data
        } else {
            &event
        };
        self.measure(pcr, event_type, hashed, &event)
    }

    fn expect(&self, phases: &[Phase]) -> Result<(), Tcg2Error<T::Error>> {
        if phases.contains(&self.phase) {
            Ok(())
        } else {
            Err(Tcg2Error::OutOfOrder(self.phase))
        }
    }

    /// Tcg2Pei's measurements into PCR 0: the firmware's version string
    /// (`EV_S_CRTM_VERSION`) and its image (`EV_EFI_PLATFORM_FIRMWARE_BLOB`, the bytes of
    /// `firmware`, which sits at `firmware_base` in the guest).
    pub fn measure_platform(
        &mut self,
        version: &[u16],
        firmware: &[u8],
        firmware_base: u64,
    ) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::Platform])?;
        let v = ev::crtm_version(version)?;
        self.measure(PcrIndex::literal(0), ev::EV_S_CRTM_VERSION, &v, &v)?;
        let blob = ev::platform_firmware_blob(firmware_base, firmware.len() as u64);
        self.measure(
            PcrIndex::literal(0),
            ev::EV_EFI_PLATFORM_FIRMWARE_BLOB,
            firmware,
            &blob,
        )
    }

    /// Tcg2Dxe's `MeasureSecureBootPolicy`, into PCR 7: `SecureBoot`, `PK`, `KEK`, `db` and
    /// `dbx` as the OS will read them (a variable that does not exist is measured with empty
    /// data), `dbt` if it exists, then the separator. Called once, after the variables the
    /// firmware itself publishes exist, so that the log describes what `GetVariable` answers.
    pub fn secure_boot_policy(
        &mut self,
        vars: &mut dyn Variables,
    ) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::Platform])?;
        let mut first_error = None;
        for (vendor, name) in [
            (&ev::EFI_GLOBAL_VARIABLE, &ev::var::SECURE_BOOT[..]),
            (&ev::EFI_GLOBAL_VARIABLE, &ev::var::PK[..]),
            (&ev::EFI_GLOBAL_VARIABLE, &ev::var::KEK[..]),
            (&ev::EFI_IMAGE_SECURITY_DATABASE, &ev::var::DB[..]),
            (&ev::EFI_IMAGE_SECURITY_DATABASE, &ev::var::DBX[..]),
        ] {
            let data = vars.read(vendor, name).unwrap_or_default();
            let r = self.variable(
                PcrIndex::literal(7),
                ev::EV_EFI_VARIABLE_DRIVER_CONFIG,
                vendor,
                name,
                &data,
            );
            first_error = first_error.or(r.err());
        }
        if let Some(data) = vars.read(&ev::EFI_IMAGE_SECURITY_DATABASE, &ev::var::DBT) {
            let r = self.variable(
                PcrIndex::literal(7),
                ev::EV_EFI_VARIABLE_DRIVER_CONFIG,
                &ev::EFI_IMAGE_SECURITY_DATABASE,
                &ev::var::DBT,
                &data,
            );
            first_error = first_error.or(r.err());
        }
        let r = self.separator(PcrIndex::literal(7));
        first_error = first_error.or(r.err());
        self.phase = Phase::PolicyMeasured;
        first_error.map_or(Ok(()), Err)
    }

    /// Tcg2Dxe's `OnReadyToBoot`, before each boot option is loaded (edk2 signals ReadyToBoot
    /// before `LoadImage`): on the first attempt `BootOrder` and each `Boot####` it lists
    /// (PCR 1), "Calling EFI Application from Boot Option" (PCR 4) and the separators of PCRs
    /// 0-6; on a later one the return from the previous option and the call of the next. Like
    /// edk2, a measurement that fails does not stop the others; the first failure is returned.
    pub fn ready_to_boot(&mut self, vars: &mut dyn Variables) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::PolicyMeasured, Phase::Booting])?;
        self.phase = Phase::Booting;
        self.attempts = self.attempts.saturating_add(1);
        let mut first_error = None;
        let mut note = |r: Result<(), Tcg2Error<T::Error>>| {
            if first_error.is_none() {
                first_error = r.err();
            }
        };
        if self.attempts > 1 {
            note(self.action(
                PcrIndex::literal(4),
                ev::action::RETURNING_FROM_EFI_APPLICATION,
            ));
            note(self.action(PcrIndex::literal(4), ev::action::CALLING_EFI_APPLICATION));
            return first_error.map_or(Ok(()), Err);
        }
        if let Some(order) = vars.read(&ev::EFI_GLOBAL_VARIABLE, &ev::var::BOOT_ORDER) {
            note(self.variable(
                PcrIndex::literal(1),
                ev::EV_EFI_VARIABLE_BOOT,
                &ev::EFI_GLOBAL_VARIABLE,
                &ev::var::BOOT_ORDER,
                &order,
            ));
            for n in order
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
            {
                let name = ev::boot_option_name(n);
                if let Some(data) = vars.read(&ev::EFI_GLOBAL_VARIABLE, &name) {
                    note(self.variable(
                        PcrIndex::literal(1),
                        ev::EV_EFI_VARIABLE_BOOT,
                        &ev::EFI_GLOBAL_VARIABLE,
                        &name,
                        &data,
                    ));
                }
            }
        }
        note(self.action(PcrIndex::literal(4), ev::action::CALLING_EFI_APPLICATION));
        for pcr in 0..=6 {
            note(self.separator(PcrIndex::literal(pcr)));
        }
        first_error.map_or(Ok(()), Err)
    }

    /// `Tcg2MeasureGptTable`, into PCR 5, once per boot, for the disk the first image is loaded
    /// from: `header` is its primary partition table header block and `entries` the entry
    /// array. Before a boot option runs there is no such disk yet: the call is refused and the
    /// measurement stays owed to the next.
    pub fn measure_gpt(
        &mut self,
        header: &[u8],
        entries: &[u8],
    ) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::Booting])?;
        if self.gpt_measured {
            return Ok(());
        }
        let data = ev::gpt_event(header, entries).map_err(|e| match e {
            ev::GptError::OutOfMemory => Tcg2Error::OutOfMemory,
            _ => Tcg2Error::Unsupported,
        })?;
        self.measure(PcrIndex::literal(5), ev::EV_EFI_GPT_EVENT, &data, &data)?;
        self.gpt_measured = true;
        Ok(())
    }

    /// `DxeTpm2MeasureBootHandler` for an image `LoadImage` is about to load: `file` as read,
    /// `path` its whole device path. Applications go to PCR 4, drivers to PCR 2, by the PE
    /// subsystem; the digest is the Authenticode hash. An image that cannot be measured must
    /// not be loaded: `Unsupported` for one that is not a PE image or whose Authenticode ranges
    /// do not make sense (edk2's `MeasurePeImageAndExtend`), a TPM error otherwise. A log with no
    /// room for the event is not one of these: the PCR was extended, and the log says it is
    /// truncated. An application before the first ReadyToBoot is out of order.
    pub fn measure_image(&mut self, file: &[u8], path: &[u8]) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::Platform, Phase::PolicyMeasured, Phase::Booting])?;
        let pe = PeImage::parse(file).map_err(|_| Tcg2Error::Unsupported)?;
        let (pcr, event_type) = match pe.subsystem() {
            cardea_pe::SUBSYSTEM_EFI_APPLICATION => {
                self.expect(&[Phase::Booting])?;
                (PcrIndex::literal(4), ev::EV_EFI_BOOT_SERVICES_APPLICATION)
            }
            cardea_pe::SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => {
                (PcrIndex::literal(2), ev::EV_EFI_BOOT_SERVICES_DRIVER)
            }
            cardea_pe::SUBSYSTEM_EFI_RUNTIME_DRIVER => {
                (PcrIndex::literal(2), ev::EV_EFI_RUNTIME_SERVICES_DRIVER)
            }
            _ => return Err(Tcg2Error::Unsupported),
        };
        let mut h = MultiHasher::new(self.log.banks());
        pe.authenticode_update(|d| h.update(d))
            .map_err(|_| Tcg2Error::Unsupported)?;
        let digests = h.finalize();
        let data = ev::image_load_event(
            file.as_ptr() as usize as u64,
            file.len() as u64,
            pe.image_base(),
            path,
        )?;
        match self.measure_digests(pcr, event_type, &digests, &data) {
            Err(Tcg2Error::LogFull) => Ok(()),
            r => r,
        }
    }

    /// `Tcg2HashLogExtendEvent`. `data` is `DataToHash` (`None` for a null address), `event`
    /// the caller's `EFI_TCG2_EVENT`, at least its first [`EVENT_HEADER_SIZE`] bytes.
    pub fn hash_log_extend_event(
        &mut self,
        flags: u64,
        data: Option<&[u8]>,
        event: &[u8],
    ) -> Result<(), Tcg2Error<T::Error>> {
        let e = Tcg2Event::parse(event, data.is_some())?;
        self.expect(&[Phase::Platform, Phase::PolicyMeasured, Phase::Booting])?;
        let extend_only = flags & EXTEND_ONLY != 0;
        if flags & PE_COFF_IMAGE != 0 {
            // `MeasurePeImageAndExtend`: the Authenticode digest is extended whatever the event
            // type, and logged unless the caller asked for the extend alone.
            let data = data.ok_or(Tcg2Error::Unsupported)?;
            let pe = PeImage::parse(data).map_err(|_| Tcg2Error::Unsupported)?;
            let mut h = MultiHasher::new(self.log.banks());
            pe.authenticode_update(|d| h.update(d))
                .map_err(|_| Tcg2Error::Unsupported)?;
            let digests = h.finalize();
            self.tpm.pcr_extend(e.pcr, &digests)?;
            if !extend_only {
                self.log
                    .log(e.pcr, e.event_type, &digests, e.data)
                    .map_err(log_error)?;
            }
            return Ok(());
        }
        // `TcgDxeHashLogExtendEvent`: EV_NO_ACTION is never extended, whatever the flags.
        if e.event_type == ev::EV_NO_ACTION {
            if !extend_only {
                self.log.log_no_action(e.pcr, e.data).map_err(log_error)?;
            }
            return Ok(());
        }
        let digests = DigestList::hash(self.log.banks(), data.unwrap_or(&[]));
        self.tpm.pcr_extend(e.pcr, &digests)?;
        if !extend_only {
            self.log
                .log(e.pcr, e.event_type, &digests, e.data)
                .map_err(log_error)?;
        }
        Ok(())
    }

    /// `Tcg2GetEventLog` for the TCG_2 format: from this call on, every event also goes to the
    /// final events table.
    pub fn event_log(&mut self, format: u32) -> Result<EventLogInfo<'_>, Tcg2Error<T::Error>> {
        if format != LOG_FORMAT_TCG_2 {
            return Err(Tcg2Error::InvalidParameter);
        }
        self.log.mark_retrieved();
        Ok(EventLogInfo {
            log: self.log.as_bytes(),
            last_event_offset: self.log.last_event_offset(),
            truncated: self.log.truncated(),
        })
    }

    /// The final events table as written so far, if the log has one.
    pub fn final_events(&self) -> Option<&[u8]> {
        self.log.final_events()
    }

    /// `Tcg2SubmitCommand`: `cmd` as the caller gave it, the response into `rsp`, whatever its
    /// response code. Neither may be empty or larger than the TPM's limits; a command that is
    /// not a frame (its size field is not its length) is refused before the TPM sees it; a
    /// response that does not fit `rsp` (or a command the TPM did not take whole) is
    /// `BufferTooSmall`.
    pub fn submit_command(
        &mut self,
        cmd: &[u8],
        rsp: &mut [u8],
    ) -> Result<usize, Tcg2Error<T::Error>> {
        if cmd.is_empty() || rsp.is_empty() {
            return Err(Tcg2Error::InvalidParameter);
        }
        if self.phase == Phase::Exited {
            return Err(Tcg2Error::Exited);
        }
        if cmd.len() > usize::from(self.capability.max_command) {
            return Err(Tcg2Error::InvalidParameter);
        }
        if rsp.len() > usize::from(self.capability.max_response) {
            return Err(Tcg2Error::InvalidParameter);
        }
        self.tpm.submit_command(cmd, rsp).map_err(|e| match &e {
            TpmError::Transport(t) => match t.failure() {
                TransportFailure::InvalidCommand => Tcg2Error::InvalidParameter,
                TransportFailure::ResponseTooLarge | TransportFailure::CommandNotAccepted => {
                    Tcg2Error::BufferTooSmall
                }
                TransportFailure::Device => Tcg2Error::Tpm(e),
            },
            _ => Tcg2Error::Tpm(e),
        })
    }

    /// `Tcg2GetActivePCRBanks`.
    pub fn active_pcr_banks(&self) -> u32 {
        self.capability.active.bitmap()
    }

    /// `Tcg2SetActivePCRBanks`: the bitmap is checked as edk2 checks it (not empty, within the
    /// supported banks); changing the allocation is not implemented.
    pub fn set_active_pcr_banks(&self, banks: u32) -> Tcg2Error<T::Error> {
        if banks == 0 || banks & !self.capability.supported.bitmap() != 0 {
            return Tcg2Error::InvalidParameter;
        }
        Tcg2Error::Unsupported
    }

    /// Tcg2Dxe's ExitBootServices handlers, into PCR 5: on success "Exit Boot Services
    /// Invocation" then "... Returned with Success", and the boot is over; on failure "...
    /// Returned with Failure" alone, and the OS may try again.
    pub fn exit_boot_services(&mut self, succeeded: bool) -> Result<(), Tcg2Error<T::Error>> {
        self.expect(&[Phase::Booting])?;
        if !succeeded {
            return self.action(PcrIndex::literal(5), ev::action::EXIT_BOOT_SERVICES_FAILED);
        }
        let first = self.action(
            PcrIndex::literal(5),
            ev::action::EXIT_BOOT_SERVICES_INVOCATION,
        );
        let second = self.action(
            PcrIndex::literal(5),
            ev::action::EXIT_BOOT_SERVICES_SUCCEEDED,
        );
        self.phase = Phase::Exited;
        first.and(second)
    }
}

fn log_error<E>(e: LogError) -> Tcg2Error<E> {
    match e {
        LogError::Full => Tcg2Error::LogFull,
        e => Tcg2Error::Log(e),
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use crate::hash::HashAlg;

    const SHA256: Banks = Banks::from_bitmap(0x2);

    fn capability() -> Capability {
        Capability {
            supported: Banks::from_bitmap(0x3),
            active: SHA256,
            manufacturer: 0x4A4E_5553,
            max_command: 4096,
            max_response: 4096,
        }
    }

    #[test]
    fn capability_bytes_for_each_caller_size() {
        let (full, n) = capability().to_bytes(30).unwrap();
        assert_eq!(n, 30);
        assert_eq!(full[0], 30);
        assert_eq!(full[1..5], [1, 1, 1, 1]);
        assert_eq!(full[5..9], 3u32.to_le_bytes());
        assert_eq!(full[9..13], 2u32.to_le_bytes());
        assert_eq!(full[13], 1);
        assert_eq!(full[14..18], [0, 0x10, 0, 0x10]);
        assert_eq!(full[18..22], 0x4A4E_5553u32.to_le_bytes());
        assert_eq!(full[22..26], 2u32.to_le_bytes());
        assert_eq!(full[26..30], 2u32.to_le_bytes());
        let (full64, n) = capability().to_bytes(64).unwrap();
        assert_eq!((full64, n), (full, 30));
        // A 1.0 caller gets the 1.0 structure, versions included, as edk2 answers it.
        let (old, n) = capability().to_bytes(22).unwrap();
        assert_eq!(n, 22);
        assert_eq!(old[0], 22);
        assert_eq!(old[1..5], [1, 0, 1, 0]);
        assert_eq!(old[5..22], full[5..22]);
        assert_eq!(capability().to_bytes(21), Err(30));
        assert_eq!(capability().to_bytes(0), Err(30));
    }

    fn event(size: u32, header_size: u32, pcr: u32, event_type: u32, data: &[u8]) -> Vec<u8> {
        let mut v = size.to_le_bytes().to_vec();
        v.extend_from_slice(&header_size.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&pcr.to_le_bytes());
        v.extend_from_slice(&event_type.to_le_bytes());
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn events_are_checked_as_tcg2dxe_checks_them() {
        let ok = event(21, 14, 4, ev::EV_EFI_ACTION, b"abc");
        let e = Tcg2Event::parse::<()>(&ok, true).unwrap();
        assert_eq!(
            (e.pcr, e.event_type, e.data),
            (PcrIndex::literal(4), 0x8000_0007, &b"abc"[..])
        );
        // An event with data needs a DataToHash; EV_NO_ACTION does not.
        assert_eq!(
            Tcg2Event::parse::<()>(&ok, false),
            Err(Tcg2Error::InvalidParameter)
        );
        let none = event(21, 14, 0, ev::EV_NO_ACTION, b"abc");
        assert_eq!(Tcg2Event::parse::<()>(&none, false).unwrap().data, b"abc");
        // Size must cover the size field and the header.
        assert_eq!(
            Tcg2Event::parse::<()>(&event(17, 14, 4, ev::EV_EFI_ACTION, b""), true),
            Err(Tcg2Error::InvalidParameter)
        );
        assert_eq!(
            Tcg2Event::parse::<()>(&event(18, 14, 4, ev::EV_EFI_ACTION, b""), true)
                .unwrap()
                .data,
            b""
        );
        // The PCR must exist.
        assert_eq!(
            Tcg2Event::parse::<()>(&event(21, 14, 24, ev::EV_EFI_ACTION, b"abc"), true),
            Err(Tcg2Error::InvalidParameter)
        );
        // A HeaderSize other than the header's: edk2 computes the data length from it and
        // reads at the fixed offset; what that would read past Size is refused.
        assert_eq!(
            Tcg2Event::parse::<()>(&event(21, 20, 4, ev::EV_EFI_ACTION, b"abc"), true),
            Err(Tcg2Error::InvalidParameter)
        );
        assert_eq!(
            Tcg2Event::parse::<()>(&event(21, 16, 4, ev::EV_EFI_ACTION, b"abc"), true)
                .unwrap()
                .data,
            b"a"
        );
        assert_eq!(
            Tcg2Event::parse::<()>(&event(21, 10, 4, ev::EV_EFI_ACTION, b"abc"), true),
            Err(Tcg2Error::InvalidParameter)
        );
        // ... even when the caller's buffer happens to go on past Size.
        let mut long = event(21, 10, 4, ev::EV_EFI_ACTION, b"abc");
        long.extend_from_slice(b"past the event");
        assert_eq!(
            Tcg2Event::parse::<()>(&long, true),
            Err(Tcg2Error::InvalidParameter)
        );
        // Shorter than a header: refused, not read past.
        for n in 0..18 {
            assert_eq!(
                Tcg2Event::parse::<()>(&ok[..n], true),
                Err(Tcg2Error::InvalidParameter)
            );
        }
        // Overflowing sizes.
        assert_eq!(
            Tcg2Event::parse::<()>(&event(u32::MAX, 14, 4, ev::EV_EFI_ACTION, b"abc"), true),
            Err(Tcg2Error::InvalidParameter)
        );
        assert_eq!(
            Tcg2Event::parse::<()>(&event(21, u32::MAX, 4, ev::EV_EFI_ACTION, b"abc"), true),
            Err(Tcg2Error::InvalidParameter)
        );
    }

    #[test]
    fn errors_map_to_the_specification_s_statuses() {
        type E = Tcg2Error<()>;
        assert_eq!(E::InvalidParameter.status(), Status::InvalidParameter);
        assert_eq!(E::Unsupported.status(), Status::Unsupported);
        assert_eq!(E::BufferTooSmall.status(), Status::BufferTooSmall);
        assert_eq!(E::LogFull.status(), Status::VolumeFull);
        assert_eq!(E::Tpm(TpmError::Malformed).status(), Status::DeviceError);
        assert_eq!(E::OutOfOrder(Phase::Platform).status(), Status::DeviceError);
        assert_eq!(E::Exited.status(), Status::DeviceError);
        assert_eq!(E::from(MeasureError::Log(LogError::Full)), E::LogFull);
        let _ = HashAlg::Sha256;
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every caller's event of up to 24 bytes: a parse that succeeds names the PCR and
    /// event type the caller wrote (so the PCR exists), keeps its data inside both the buffer
    /// and the event's `Size`, and had data to hash unless the event is `EV_NO_ACTION`.
    #[kani::proof]
    #[kani::unwind(26)]
    fn a_parsed_event_stays_inside_its_size() {
        let bytes: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 24);
        let data_present: bool = kani::any();
        if let Ok(e) = Tcg2Event::parse::<()>(&bytes[..len], data_present) {
            assert!(len >= EVENT_HEADER_SIZE);
            assert!(e.pcr.get() <= 23);
            let raw_pcr = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
            assert_eq!(e.pcr.get(), raw_pcr);
            assert_eq!(
                e.event_type,
                u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]])
            );
            let size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            assert!(EVENT_HEADER_SIZE + e.data.len() <= len);
            assert!(EVENT_HEADER_SIZE + e.data.len() <= size.max(EVENT_HEADER_SIZE));
            assert!(data_present || e.event_type == ev::EV_NO_ACTION);
        }
    }

    /// The capability structure never exceeds what the caller said it holds.
    #[kani::proof]
    fn the_capability_fits_the_caller_s_structure() {
        let c = Capability {
            supported: Banks::from_bitmap(kani::any()),
            active: Banks::from_bitmap(kani::any()),
            manufacturer: kani::any(),
            max_command: kani::any(),
            max_response: kani::any(),
        };
        let given: u8 = kani::any();
        match c.to_bytes(given) {
            Ok((_, n)) => {
                assert!(n <= usize::from(given));
                assert!(n == 22 || n == 30);
            }
            Err(needed) => {
                assert!(given < CAPABILITY_SIZE_1_0);
                assert_eq!(needed, CAPABILITY_SIZE);
            }
        }
    }
}
