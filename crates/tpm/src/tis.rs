// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The TIS FIFO interface (TCG PC Client Platform TPM Profile, §6.5 "FIFO interface"), at
//! locality 0, polled.
//!
//! The sequence is edk2's `SecurityPkg/Library/Tpm2DeviceLibDTpm/Tpm2Tis.c`: request the
//! locality, set `commandReady`, write the command in bursts of `burstCount` bytes, check that
//! the TPM `expect`s no more, set `tpmGo`, wait for `dataAvail`, read the 10-byte response
//! header for the size and then the rest, and set `commandReady` again whatever happened, which
//! returns the TPM to idle. Timeouts are the profile's (`MdePkg/Include/IndustryStandard/TpmTis.h`).
//!
//! It is written against libkrun's TIS device (the vTPM limina runs), which executes a command
//! inside the `tpmGo` write and has no interrupts, but asks nothing of a TPM that the profile
//! does not guarantee, so it drives QEMU's `tpm-tis-device` and hardware alike. Cancellation
//! (`commandCancel`) and interrupts are not implemented.

use crate::{Transport, TransportError, TransportFailure};

/// Register offsets within a locality's 4 KiB window.
pub mod reg {
    pub const ACCESS: usize = 0x00;
    pub const INT_ENABLE: usize = 0x08;
    pub const INTF_CAPABILITY: usize = 0x14;
    pub const STS: usize = 0x18;
    pub const DATA_FIFO: usize = 0x24;
    pub const INTERFACE_ID: usize = 0x30;
    pub const DID_VID: usize = 0xF00;
    pub const RID: usize = 0xF04;
}

/// `TPM_ACCESS_x` bits.
pub mod access {
    pub const ESTABLISHMENT: u8 = 1 << 0;
    pub const REQUEST_USE: u8 = 1 << 1;
    pub const PENDING_REQUEST: u8 = 1 << 2;
    pub const SEIZE: u8 = 1 << 3;
    pub const BEEN_SEIZED: u8 = 1 << 4;
    pub const ACTIVE_LOCALITY: u8 = 1 << 5;
    pub const VALID: u8 = 1 << 7;
}

/// `TPM_STS_x` bits.
pub mod sts {
    pub const RESPONSE_RETRY: u32 = 1 << 1;
    pub const SELF_TEST_DONE: u32 = 1 << 2;
    pub const EXPECT: u32 = 1 << 3;
    pub const DATA_AVAIL: u32 = 1 << 4;
    pub const GO: u32 = 1 << 5;
    pub const COMMAND_READY: u32 = 1 << 6;
    pub const VALID: u32 = 1 << 7;
    pub const BURST_SHIFT: u32 = 8;
    pub const BURST_MASK: u32 = 0xFFFF;
}

/// Timeouts in microseconds (`TpmTis.h` TIS_TIMEOUT_A..D; `Tpm2Tis.c` TIS_TIMEOUT_MAX).
pub mod timeout {
    /// Locality grant.
    pub const A: u32 = 750_000;
    /// `commandReady`.
    pub const B: u32 = 2_000_000;
    /// `stsValid` after a FIFO write.
    pub const C: u32 = 750_000;
    /// A non-zero `burstCount`.
    pub const D: u32 = 750_000;
    /// Command execution: key generation can take this long on hardware.
    pub const MAX: u32 = 90_000_000;
}

/// How often a wait polls, as edk2 does.
const POLL_INTERVAL_US: u32 = 30;

/// Size of the `TPM2_RESPONSE_HEADER` / `TPM2_COMMAND_HEADER`: tag, size, code.
pub const HEADER_SIZE: usize = 10;

/// Access to the TIS register window of locality 0. `offset` is relative to the device's base
/// address; the implementation does volatile MMIO.
pub trait Mmio {
    fn read8(&mut self, offset: usize) -> u8;
    fn write8(&mut self, offset: usize, value: u8);
    fn read32(&mut self, offset: usize) -> u32;
    fn write32(&mut self, offset: usize, value: u32);
}

/// A busy-wait.
pub trait Delay {
    fn delay_us(&mut self, us: u32);
}

/// Where a TIS transaction failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TisError {
    /// ACCESS reads all ones: nothing is at the address.
    NotPresent,
    /// The locality was not granted within TIMEOUT_A.
    LocalityTimeout,
    /// `commandReady` did not come up within TIMEOUT_B.
    ReadyTimeout,
    /// `burstCount` stayed 0 for TIMEOUT_D.
    BurstTimeout,
    /// `stsValid` did not come up within TIMEOUT_C.
    StatusTimeout,
    /// The TPM still `expect`s bytes after the whole command was written: the command was
    /// shorter than its header says, or longer than the TPM takes.
    CommandNotAccepted,
    /// No response within TIMEOUT_MAX.
    ResponseTimeout,
    /// The command is not a well-formed frame: shorter than a header, or its header's size is
    /// not its length.
    InvalidCommand,
    /// The response header claims fewer bytes than a header, or more than the TPM delivered.
    InvalidResponse,
    /// The response does not fit the caller's buffer. The TPM was returned to idle and the
    /// response is lost.
    ResponseTooLarge { size: usize },
}

impl TransportError for TisError {
    fn failure(&self) -> TransportFailure {
        match self {
            TisError::InvalidCommand => TransportFailure::InvalidCommand,
            TisError::ResponseTooLarge { .. } => TransportFailure::ResponseTooLarge,
            TisError::CommandNotAccepted => TransportFailure::CommandNotAccepted,
            _ => TransportFailure::Device,
        }
    }
}

impl core::fmt::Display for TisError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

/// A TIS TPM at locality 0.
pub struct Tis<M: Mmio, D: Delay> {
    mmio: M,
    delay: D,
    has_locality: bool,
}

impl<M: Mmio, D: Delay> Tis<M, D> {
    pub fn new(mmio: M, delay: D) -> Self {
        Tis {
            mmio,
            delay,
            has_locality: false,
        }
    }

    pub fn into_inner(self) -> (M, D) {
        (self.mmio, self.delay)
    }

    pub fn mmio(&mut self) -> &mut M {
        &mut self.mmio
    }

    /// Whether a TIS register file answers at the address. `TPM_ACCESS` of a missing device
    /// reads all ones (the bus default); a TIS one always has `tpmRegValidSts` set. DID_VID is
    /// not checked: libkrun reports vendor 0.
    pub fn is_present(&mut self) -> bool {
        let a = self.mmio.read8(reg::ACCESS);
        a != 0xFF && a & access::VALID != 0
    }

    /// `TPM_DID_VID_0`: device id in the high half, vendor id in the low half.
    pub fn did_vid(&mut self) -> u32 {
        self.mmio.read32(reg::DID_VID)
    }

    /// `TPM_RID_0`.
    pub fn rid(&mut self) -> u8 {
        self.mmio.read8(reg::RID)
    }

    /// `TPM_INTF_CAPABILITY_0`.
    pub fn interface_capability(&mut self) -> u32 {
        self.mmio.read32(reg::INTF_CAPABILITY)
    }

    /// Requests locality 0 and waits for it (TIMEOUT_A). A no-op when it is already active.
    pub fn request_locality(&mut self) -> Result<(), TisError> {
        if !self.is_present() {
            return Err(TisError::NotPresent);
        }
        let want = access::ACTIVE_LOCALITY | access::VALID;
        if self.mmio.read8(reg::ACCESS) & want == want {
            self.has_locality = true;
            return Ok(());
        }
        self.mmio.write8(reg::ACCESS, access::REQUEST_USE);
        let r = self.wait(timeout::A, |s| s.mmio.read8(reg::ACCESS) & want == want);
        self.has_locality = r;
        if r {
            Ok(())
        } else {
            Err(TisError::LocalityTimeout)
        }
    }

    /// Gives locality 0 up, so that the OS's driver starts from an idle TPM.
    pub fn relinquish_locality(&mut self) {
        if self.is_present() && self.mmio.read8(reg::ACCESS) & access::ACTIVE_LOCALITY != 0 {
            self.mmio.write8(reg::ACCESS, access::ACTIVE_LOCALITY);
        }
        self.has_locality = false;
    }

    fn status(&mut self) -> u32 {
        self.mmio.read32(reg::STS)
    }

    /// Polls `done` every [`POLL_INTERVAL_US`] until it holds or `limit` microseconds of delay
    /// have passed. Time spent in the register accesses themselves is not counted, so a wait
    /// lasts at least `limit`.
    fn wait(&mut self, limit: u32, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let mut waited = 0u32;
        loop {
            if done(self) {
                return true;
            }
            if waited >= limit {
                return false;
            }
            self.delay.delay_us(POLL_INTERVAL_US);
            waited = waited.saturating_add(POLL_INTERVAL_US);
        }
    }

    fn wait_status(&mut self, set: u32, clear: u32, limit: u32) -> bool {
        self.wait(limit, |s| {
            let v = s.status();
            v & set == set && v & clear == 0
        })
    }

    fn burst_count(&mut self) -> Result<usize, TisError> {
        let mut burst = 0;
        if self.wait(timeout::D, |s| {
            burst = ((s.status() >> sts::BURST_SHIFT) & sts::BURST_MASK) as usize;
            burst != 0
        }) {
            Ok(burst)
        } else {
            Err(TisError::BurstTimeout)
        }
    }

    fn read_fifo(&mut self, out: &mut [u8]) -> Result<(), TisError> {
        let mut at = 0;
        while at < out.len() {
            let burst = self.burst_count()?;
            let n = burst.min(out.len() - at);
            for b in &mut out[at..at + n] {
                *b = self.mmio.read8(reg::DATA_FIFO);
            }
            at += n;
        }
        Ok(())
    }

    fn exchange(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, TisError> {
        self.mmio.write8(reg::STS, sts::COMMAND_READY as u8);
        if !self.wait_status(sts::VALID | sts::COMMAND_READY, 0, timeout::B) {
            return Err(TisError::ReadyTimeout);
        }
        let mut at = 0;
        while at < cmd.len() {
            let burst = self.burst_count()?;
            let n = burst.min(cmd.len() - at);
            for b in &cmd[at..at + n] {
                self.mmio.write8(reg::DATA_FIFO, *b);
            }
            at += n;
        }
        if !self.wait_status(sts::VALID, 0, timeout::C) {
            return Err(TisError::StatusTimeout);
        }
        if self.status() & sts::EXPECT != 0 {
            return Err(TisError::CommandNotAccepted);
        }
        self.mmio.write8(reg::STS, sts::GO as u8);
        if !self.wait_status(sts::VALID | sts::DATA_AVAIL, 0, timeout::MAX) {
            return Err(TisError::ResponseTimeout);
        }
        let mut header = [0u8; HEADER_SIZE];
        self.read_fifo(&mut header)?;
        let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
        if size < HEADER_SIZE {
            return Err(TisError::InvalidResponse);
        }
        if size > rsp.len() {
            return Err(TisError::ResponseTooLarge { size });
        }
        rsp[..HEADER_SIZE].copy_from_slice(&header);
        let mut at = HEADER_SIZE;
        while at < size {
            // The TPM says how much it has; a response that runs dry before its header's size
            // is malformed, and a burst count of 0 for TIMEOUT_D says so.
            let avail = self.status();
            if avail & sts::VALID != 0 && avail & sts::DATA_AVAIL == 0 {
                return Err(TisError::InvalidResponse);
            }
            let burst = self.burst_count().map_err(|_| TisError::InvalidResponse)?;
            let n = burst.min(size - at);
            for b in &mut rsp[at..at + n] {
                *b = self.mmio.read8(reg::DATA_FIFO);
            }
            at += n;
        }
        Ok(size)
    }
}

impl<M: Mmio, D: Delay> Transport for Tis<M, D> {
    type Error = TisError;

    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, TisError> {
        // A frame whose header disagrees with its length would leave the TPM expecting bytes
        // that never come (or stop taking them early): refuse it before touching the device.
        if cmd.len() < HEADER_SIZE
            || u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize != cmd.len()
        {
            return Err(TisError::InvalidCommand);
        }
        if !self.has_locality {
            self.request_locality()?;
        }
        let r = self.exchange(cmd, rsp);
        // Whatever happened, commandReady ends the transaction: it drops a response not read
        // and a command not executed, so the next command starts clean.
        self.mmio.write8(reg::STS, sts::COMMAND_READY as u8);
        if r.is_err() {
            // A failed transaction may have been a lost locality: ask again next time.
            self.has_locality = false;
        }
        r
    }
}
