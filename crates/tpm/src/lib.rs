// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! TPM 2.0 support for Cardea's `EFI_TCG2_PROTOCOL` and measured boot.
//!
//! - [`tis`]: a polled TIS FIFO driver at locality 0, over an [`tis::Mmio`] the firmware
//!   implements, which is a [`Transport`].
//! - [`Tpm`]: the commands a firmware sends (Startup, SelfTest, GetCapability, PCR_Extend,
//!   PCR_Read, GetRandom, Shutdown) and the raw [`Tpm::submit_command`] passthrough.
//! - [`hash`]: SHA-1/256/384/512 by `TPM_ALG_ID`, digest lists, multi-bank hashing.
//! - [`eventlog`]: the crypto-agile event log and the final events table over buffers the
//!   firmware allocates, with a parser and a replay to PCR values.
//! - [`events`]: the event types and event data structures edk2 logs, byte for byte.
//! - [`tcg2`]: the measured boot itself ([`tcg2::MeasuredBoot`]): the sequence below as phases
//!   that refuse a measurement out of its place, and the checks and statuses of every
//!   `EFI_TCG2_PROTOCOL` service. The firmware is only the ABI around it.
//!
//! # Bring-up
//!
//! ```text
//! let mut tpm = Tpm::new(Tis::new(mmio, delay));
//! tpm.transport().request_locality()?;
//! let mut boot = MeasuredBoot::start(tpm, log_buf, Some(final_buf), SpecIdParams::default())?;
//! boot.measure_platform(&[], firmware, firmware_base)?;   // 1-2 below
//! boot.secure_boot_policy(&mut vars)?;                   // 3-4, once the variables exist
//! boot.ready_to_boot(&mut vars)?;                        // 5-7, before each LoadImage
//! boot.measure_image(file, path)?;                       // 9, from LoadImage; 8 from the disk
//! boot.exit_boot_services(true)?;                        // 10-11
//! ```
//!
//! Only the *active* banks are extended (`PcrBanks::active`): a digest for a bank the TPM does
//! not implement is `TPM_RC_HASH` (janus implements only SHA-256). `PcrBanks::active_bitmap`
//! differing from `active.bitmap()` means an active bank this crate cannot hash (SM3).
//!
//! # The measurements edk2 makes on a boot without Secure Boot
//!
//! What ArmVirtKrun's Tcg2Pei and Tcg2Dxe (with DxeTpm2MeasureBootLib) log, in log order, on a
//! cold boot of a stock distribution disk. Platform settings behind it: `PcdTpmPlatformClass`
//! 0 (client), `PcdTcgPfpMeasurementRevision` 0, `PcdTpm2ScrtmPolicy` 1,
//! `PcdFirmwareVersionString` empty (`FIRMWARE_VER` is not defined), no SMBIOS measurement
//! driver, no StartupLocality HOB. "digest of X" means X is hashed in every active bank and
//! extended; unless said otherwise the event data is X itself.
//!
//! 0. The header: `TCG_PCR_EVENT`, PCR 0, `EV_NO_ACTION`, zero SHA-1 digest, data
//!    "Spec ID Event03" (platformClass 0, version 2.0, errata 0, uintnSize 2, the active
//!    banks, no vendor data). [`EventLog::new`] writes it. Nothing is extended.
//!
//! PEI (Tcg2Pei, after `TPM2_Startup(CLEAR)`, a check of the PCR allocation and
//! `TPM2_SelfTest(NO)`; the events are kept in HOBs and land in the log right after the
//! header):
//!
//! 1. PCR 0, `EV_S_CRTM_VERSION`: the firmware version string, UTF-16 with its NUL (empty:
//!    the bytes `00 00`). [`events::crtm_version`].
//! 2. PCR 0, `EV_EFI_PLATFORM_FIRMWARE_BLOB`: `{base, length}` of the boot firmware volume,
//!    digest of the volume's bytes. [`events::platform_firmware_blob`]. (Firmware volumes
//!    found inside it are not measured again; with errata 105 this is
//!    `EV_EFI_PLATFORM_FIRMWARE_BLOB2` with a `"Fv(<guid>)"` description.) Cardea, which has
//!    no firmware volumes, measures its own image here, which is the firmware file byte for byte.
//!
//! DXE, when the variable write architectural protocol is installed (Tcg2Dxe
//! `MeasureSecureBootPolicy`):
//!
//! 3. PCR 7, `EV_EFI_VARIABLE_DRIVER_CONFIG`, one event each, in this order: `SecureBoot`
//!    and `PK` and `KEK` (`EFI_GLOBAL_VARIABLE`), `db` and `dbx`
//!    (`EFI_IMAGE_SECURITY_DATABASE_GUID`). A variable that does not exist (all of them,
//!    without Secure Boot) is logged with empty data. Data and digest are the
//!    `UEFI_VARIABLE_DATA` ([`events::uefi_variable_data`]). Then `dbt`, only if it exists.
//! 4. PCR 7, `EV_SEPARATOR`, `00 00 00 00` ([`events::separator`]).
//!
//! BDS, at the first ReadyToBoot (Tcg2Dxe `OnReadyToBoot`):
//!
//! 5. PCR 1, `EV_EFI_VARIABLE_BOOT`: `BootOrder` if it exists, then each `Boot####` it lists
//!    that exists, in BootOrder's order (names upper-case hex,
//!    [`events::boot_option_name`]). The data is the `UEFI_VARIABLE_DATA`; the digest is of
//!    the variable's *contents* only. (edk2 uses `EV_EFI_VARIABLE_BOOT`, not `..._BOOT2`.)
//! 6. PCR 4, `EV_EFI_ACTION` "Calling EFI Application from Boot Option" (no NUL).
//! 7. PCRs 0, 1, 2, 3, 4, 5, 6, in that order: `EV_SEPARATOR`, `00 00 00 00`.
//!
//! LoadImage of the boot option (DxeTpm2MeasureBootLib, before the image runs):
//!
//! 8. PCR 5, `EV_EFI_GPT_EVENT`, once per boot, for the first GPT disk an image is loaded from:
//!    [`events::gpt_event`], digest of the event data.
//! 9. PCR 4, `EV_EFI_BOOT_SERVICES_APPLICATION`: [`events::image_load_event`] (file buffer
//!    address and size, PE `ImageBase`, full device path), digest = the PE Authenticode hash
//!    ([`EventLog::measure_digests`]). Driver images from the firmware's own (measured)
//!    volumes are not measured, applications from them are; a driver image loaded from
//!    elsewhere would be `EV_EFI_BOOT_SERVICES_DRIVER` / `EV_EFI_RUNTIME_SERVICES_DRIVER` in
//!    PCR 2.
//!
//! Then the loaded applications measure through `EFI_TCG2_PROTOCOL.HashLogExtendEvent`: shim
//! (PCR 4 the next image as `EV_EFI_BOOT_SERVICES_APPLICATION` when it loads it itself, PCR 14
//! MOK lists as `EV_IPL`, PCR 7 `SbatLevel` and the authorities it verifies with as
//! `EV_EFI_VARIABLE_AUTHORITY`),
//! GRUB (PCR 8 commands and PCR 9 files, `EV_IPL`), systemd-boot and the Linux EFI stub (PCR
//! 9 initrd and load options, `EV_EVENT_TAG`; PCR 4 a kernel it loads). If a boot option
//! returns, the next ReadyToBoot logs PCR 4 "Returning from EFI Application from Boot
//! Option", then "Calling EFI Application from Boot Option" again (no new separators).
//!
//! ExitBootServices (Tcg2Dxe `OnExitBootServices`; these reach the OS through the final
//! events table, since it read the log earlier):
//!
//! 10. PCR 5, `EV_EFI_ACTION` "Exit Boot Services Invocation".
//! 11. PCR 5, `EV_EFI_ACTION` "Exit Boot Services Returned with Success" (or "... with
//!     Failure" from the failure event).
//!
//! On ResetSystem, edk2 sends `TPM2_Shutdown(CLEAR)`.

#![no_std]

extern crate alloc;

pub mod command;
pub mod eventlog;
pub mod events;
pub mod hash;
#[cfg(feature = "mock")]
pub mod mock;
pub mod pcr;
pub mod rc;
pub mod tcg2;
pub mod tis;

pub use command::{PcrBanks, StartupType, Tpm};
pub use eventlog::{EventLog, LogError, MeasureError, SpecIdParams};
pub use hash::{Banks, Digest, DigestList, HashAlg, MultiHasher};
pub use pcr::PcrIndex;
pub use rc::ResponseCode;
pub use tcg2::{MeasuredBoot, Phase, Tcg2Error};
pub use tis::{Tis, TisError};

/// Something that carries one TPM command to the TPM and its response back.
pub trait Transport {
    type Error: TransportError;

    /// Sends `cmd`, a whole command frame, and writes the response into `rsp`, returning its
    /// length. A response with an error code is still `Ok`: only a failure to exchange the
    /// frames is an error.
    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, Self::Error>;
}

/// What a transport's failure means to `EFI_TCG2_PROTOCOL.SubmitCommand`, which answers
/// `EFI_BUFFER_TOO_SMALL` for a frame that did not fit and `EFI_DEVICE_ERROR` for the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFailure {
    /// The command is not a frame: shorter than a header, or its size field is not its length.
    InvalidCommand,
    /// The response is larger than the caller's buffer.
    ResponseTooLarge,
    /// The TPM did not take the command whole.
    CommandNotAccepted,
    /// The device did not answer, or answered nonsense.
    Device,
}

/// The classification every [`Transport::Error`] gives of itself.
pub trait TransportError {
    fn failure(&self) -> TransportFailure;
}

/// A transport that cannot say more than that it failed.
impl TransportError for () {
    fn failure(&self) -> TransportFailure {
        TransportFailure::Device
    }
}

/// Why a TPM command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmError<E> {
    /// The command did not get to the TPM, or its response did not get back.
    Transport(E),
    /// The TPM answered with this response code.
    Response(ResponseCode),
    /// The response does not parse, or disagrees with its own header.
    Malformed,
    /// An argument no TPM would accept (an empty digest list, a PCR read from a bank that is
    /// not allocated).
    InvalidArgument,
}

impl<E: core::fmt::Debug> core::fmt::Display for TpmError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}
