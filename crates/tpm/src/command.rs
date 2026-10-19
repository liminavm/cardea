// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The TPM 2.0 commands a firmware sends, marshalled per TPM 2.0 Library Part 3, with the
//! choices edk2's `SecurityPkg/Library/Tpm2CommandLib` makes (a password session with an
//! empty password for `TPM2_PCR_Extend`, `TPM_RC_INITIALIZE` from `TPM2_Startup` taken as
//! success).
//!
//! Every response is checked against its header before anything in it is used; a response
//! that disagrees with itself is [`TpmError::Malformed`], never a panic.

use crate::hash::{
    Banks, Digest, DigestList, EFI_TCG2_BOOT_HASH_ALG_SM3_256, HashAlg, TPM_ALG_SM3_256,
};
use crate::pcr::PcrIndex;
use crate::rc::ResponseCode;
use crate::{TpmError, Transport};

/// `TPM_ST_NO_SESSIONS`.
pub const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`.
pub const ST_SESSIONS: u16 = 0x8002;
/// `TPM_RS_PW`: the password authorization session.
pub const RS_PW: u32 = 0x4000_0009;

/// `TPM_CC` values of the commands built here.
pub mod cc {
    pub const SELF_TEST: u32 = 0x143;
    pub const STARTUP: u32 = 0x144;
    pub const SHUTDOWN: u32 = 0x145;
    pub const GET_CAPABILITY: u32 = 0x17A;
    pub const GET_RANDOM: u32 = 0x17B;
    pub const PCR_READ: u32 = 0x17E;
    pub const PCR_EXTEND: u32 = 0x182;
}

/// `TPM_CAP` values.
pub mod cap {
    pub const ALGS: u32 = 0;
    pub const COMMANDS: u32 = 2;
    pub const PCRS: u32 = 5;
    pub const TPM_PROPERTIES: u32 = 6;
}

/// `TPM_PT` values a firmware reads (Part 2 §6.13; `EFI_TCG2_BOOT_SERVICE_CAPABILITY` needs
/// the first three).
pub mod pt {
    pub const MANUFACTURER: u32 = 0x105;
    pub const FIRMWARE_VERSION_1: u32 = 0x10B;
    pub const FIRMWARE_VERSION_2: u32 = 0x10C;
    pub const PCR_COUNT: u32 = 0x112;
    pub const MAX_COMMAND_SIZE: u32 = 0x11E;
    pub const MAX_RESPONSE_SIZE: u32 = 0x11F;
    pub const MAX_DIGEST: u32 = 0x120;
}

/// The buffer size for the commands and responses built here. PCR_Extend with all four
/// banks is the largest at 31 + 4 * 2 + 164 = 203 bytes; a capability response is at most
/// `MAX_CAP_BUFFER` (1024 on every TPM we know) plus a header.
const BUF: usize = 2048;

/// `TPM_SU`: how `TPM2_Startup` and `TPM2_Shutdown` treat saved state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupType {
    /// `TPM_SU_CLEAR`: a TPM Reset (PCRs reset, a fresh boot).
    Clear,
    /// `TPM_SU_STATE`: resume from the state a `TPM2_Shutdown(STATE)` saved (S3).
    State,
}

impl StartupType {
    const fn code(self) -> u16 {
        match self {
            StartupType::Clear => 0,
            StartupType::State => 1,
        }
    }
}

/// The TPM's PCR banks (`TPM_CAP_PCRS`, as edk2's `Tpm2GetCapabilitySupportedAndActivePcrs`
/// reads it): a bank is supported when the TPM lists it and active when any PCR is selected
/// in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcrBanks {
    /// Supported banks this crate can hash.
    pub supported: Banks,
    /// Active banks this crate can hash: every extend must carry a digest for each.
    pub active: Banks,
    /// The full `EFI_TCG2_EVENT_ALGORITHM_BITMAP` of supported banks, SM3 included.
    pub supported_bitmap: u32,
    /// The full bitmap of active banks, SM3 included. When it differs from `active`, the TPM
    /// has an active bank this crate cannot extend; edk2 would reallocate the banks and reset.
    pub active_bitmap: u32,
}

/// A command being marshalled into a fixed buffer, big-endian as on the wire.
struct Writer {
    buf: [u8; BUF],
    len: usize,
}

impl Writer {
    fn new(tag: u16, code: u32) -> Writer {
        let mut w = Writer {
            buf: [0; BUF],
            len: 0,
        };
        w.u16(tag);
        w.u32(0);
        w.u32(code);
        w
    }

    fn bytes(&mut self, b: &[u8]) {
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }

    fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    /// The command with its size filled in.
    fn finish(&mut self) -> &[u8] {
        let size = (self.len as u32).to_be_bytes();
        self.buf[2..6].copy_from_slice(&size);
        &self.buf[..self.len]
    }
}

/// A response being unmarshalled; every read is bounds-checked.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Reader(b)
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0
    }
}

/// Marshals a `TPML_DIGEST_VALUES`.
fn write_digests(w: &mut Writer, digests: &DigestList) {
    w.u32(digests.len() as u32);
    for d in digests.iter() {
        w.u16(d.alg().id());
        w.bytes(d.as_bytes());
    }
}

/// The parameters of a successful response, after its header (and, for a `TPM_ST_SESSIONS`
/// response, its `parameterSize`, with the authorization area cut off).
fn parameters(rsp: &[u8]) -> Result<&[u8], Malformed> {
    let mut r = Reader::new(rsp);
    let tag = r.u16().ok_or(Malformed)?;
    let size = r.u32().ok_or(Malformed)? as usize;
    let _rc = r.u32().ok_or(Malformed)?;
    if size != rsp.len() {
        return Err(Malformed);
    }
    match tag {
        ST_NO_SESSIONS => Ok(r.rest()),
        ST_SESSIONS => {
            let n = r.u32().ok_or(Malformed)? as usize;
            r.take(n).ok_or(Malformed)
        }
        _ => Err(Malformed),
    }
}

/// A response that does not parse.
pub(crate) struct Malformed;

/// A TPM 2.0 behind a [`Transport`].
pub struct Tpm<T: Transport> {
    transport: T,
}

impl<T: Transport> Tpm<T> {
    pub fn new(transport: T) -> Self {
        Tpm { transport }
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Sends a command as it is and returns the response's length in `rsp`, whatever its
    /// response code: `EFI_TCG2_PROTOCOL.SubmitCommand`. Only a transport failure is an error.
    pub fn submit_command(
        &mut self,
        cmd: &[u8],
        rsp: &mut [u8],
    ) -> Result<usize, TpmError<T::Error>> {
        self.transport
            .transmit(cmd, rsp)
            .map_err(TpmError::Transport)
    }

    /// Runs a command built here: the response is `rsp[..n]`, and a non-zero response code is
    /// an error.
    fn run<'r>(
        &mut self,
        cmd: &[u8],
        rsp: &'r mut [u8; BUF],
    ) -> Result<&'r [u8], TpmError<T::Error>> {
        let n = self.submit_command(cmd, rsp)?;
        let rsp = rsp.get(..n).ok_or(TpmError::Malformed)?;
        let mut r = Reader::new(rsp);
        let (_tag, size, rc) = (
            r.u16().ok_or(TpmError::Malformed)?,
            r.u32().ok_or(TpmError::Malformed)?,
            r.u32().ok_or(TpmError::Malformed)?,
        );
        if size as usize != rsp.len() {
            return Err(TpmError::Malformed);
        }
        let rc = ResponseCode::new(rc);
        if !rc.is_success() {
            return Err(TpmError::Response(rc));
        }
        Ok(rsp)
    }

    fn run_params<'r>(
        &mut self,
        cmd: &[u8],
        rsp: &'r mut [u8; BUF],
    ) -> Result<&'r [u8], TpmError<T::Error>> {
        let rsp = self.run(cmd, rsp)?;
        parameters(rsp).map_err(|_| TpmError::Malformed)
    }

    /// `TPM2_Startup`. A TPM that is already started answers `TPM_RC_INITIALIZE`, which edk2's
    /// `Tpm2Startup` counts as success, and so does this.
    pub fn startup(&mut self, kind: StartupType) -> Result<(), TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::STARTUP);
        w.u16(kind.code());
        match self.run(w.finish(), &mut [0; BUF]) {
            Err(TpmError::Response(rc)) if rc == ResponseCode::INITIALIZE => Ok(()),
            r => r.map(|_| ()),
        }
    }

    /// `TPM2_Shutdown`: `State` before S3, `Clear` before a reset or power-off.
    pub fn shutdown(&mut self, kind: StartupType) -> Result<(), TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::SHUTDOWN);
        w.u16(kind.code());
        self.run(w.finish(), &mut [0; BUF]).map(|_| ())
    }

    /// `TPM2_SelfTest`. Tcg2Pei sends `fullTest = NO`, testing only what has not been tested.
    pub fn self_test(&mut self, full: bool) -> Result<(), TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::SELF_TEST);
        w.u8(u8::from(full));
        self.run(w.finish(), &mut [0; BUF]).map(|_| ())
    }

    /// `TPM2_GetCapability(TPM_CAP_PCRS)`: which banks exist and which are active.
    pub fn pcr_banks(&mut self) -> Result<PcrBanks, TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::GET_CAPABILITY);
        w.u32(cap::PCRS);
        w.u32(0);
        w.u32(1);
        let mut buf = [0; BUF];
        let p = self.run_params(w.finish(), &mut buf)?;
        parse_pcr_banks(p).ok_or(TpmError::Malformed)
    }

    /// `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for one property; `None` when the TPM does
    /// not report it.
    pub fn property(&mut self, property: u32) -> Result<Option<u32>, TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::GET_CAPABILITY);
        w.u32(cap::TPM_PROPERTIES);
        w.u32(property);
        w.u32(1);
        let mut buf = [0; BUF];
        let p = self.run_params(w.finish(), &mut buf)?;
        let mut r = Reader::new(p);
        let _more = r.u8().ok_or(TpmError::Malformed)?;
        if r.u32() != Some(cap::TPM_PROPERTIES) {
            return Err(TpmError::Malformed);
        }
        let count = r.u32().ok_or(TpmError::Malformed)?;
        if count == 0 {
            return Ok(None);
        }
        // The TPM lists properties from the one asked for on; the first is that one only if
        // the TPM has it.
        let (t, v) = (
            r.u32().ok_or(TpmError::Malformed)?,
            r.u32().ok_or(TpmError::Malformed)?,
        );
        Ok((t == property).then_some(v))
    }

    /// `TPM_PT_MANUFACTURER`, for `EFI_TCG2_BOOT_SERVICE_CAPABILITY.ManufacturerID`.
    pub fn manufacturer_id(&mut self) -> Result<u32, TpmError<T::Error>> {
        self.property(pt::MANUFACTURER)?.ok_or(TpmError::Malformed)
    }

    /// `TPM_PT_MAX_COMMAND_SIZE` and `TPM_PT_MAX_RESPONSE_SIZE`, which bound
    /// `EFI_TCG2_PROTOCOL.SubmitCommand`.
    pub fn max_command_response_size(&mut self) -> Result<(u32, u32), TpmError<T::Error>> {
        let c = self
            .property(pt::MAX_COMMAND_SIZE)?
            .ok_or(TpmError::Malformed)?;
        let r = self
            .property(pt::MAX_RESPONSE_SIZE)?
            .ok_or(TpmError::Malformed)?;
        Ok((c, r))
    }

    /// `TPM2_PCR_Extend` of `pcr` with `digests`, authorized by the empty password (PC Client
    /// PCRs have no authValue). A bank without a digest in the list is left as it is.
    pub fn pcr_extend(
        &mut self,
        pcr: PcrIndex,
        digests: &DigestList,
    ) -> Result<(), TpmError<T::Error>> {
        if digests.is_empty() {
            return Err(TpmError::InvalidArgument);
        }
        let mut w = Writer::new(ST_SESSIONS, cc::PCR_EXTEND);
        w.u32(pcr.get());
        // authorizationSize, then TPMS_AUTH_COMMAND: TPM_RS_PW, an empty nonce, no session
        // attributes, an empty password.
        w.u32(9);
        w.u32(RS_PW);
        w.u16(0);
        w.u8(0);
        w.u16(0);
        write_digests(&mut w, digests);
        self.run_params(w.finish(), &mut [0; BUF]).map(|_| ())
    }

    /// `TPM2_PCR_Read` of one PCR in one bank.
    pub fn pcr_read(&mut self, pcr: PcrIndex, alg: HashAlg) -> Result<Digest, TpmError<T::Error>> {
        let mut w = Writer::new(ST_NO_SESSIONS, cc::PCR_READ);
        let mut select = [0u8; 3];
        select[pcr.index() / 8] = 1 << (pcr.index() % 8);
        w.u32(1);
        w.u16(alg.id());
        w.u8(3);
        w.bytes(&select);
        let mut buf = [0; BUF];
        let p = self.run_params(w.finish(), &mut buf)?;
        let mut r = Reader::new(p);
        let parse = |r: &mut Reader<'_>| -> Result<Digest, TpmError<T::Error>> {
            let _counter = r.u32().ok_or(TpmError::Malformed)?;
            let selections = r.u32().ok_or(TpmError::Malformed)?;
            for _ in 0..selections {
                let _alg = r.u16().ok_or(TpmError::Malformed)?;
                let n = r.u8().ok_or(TpmError::Malformed)?;
                r.take(usize::from(n)).ok_or(TpmError::Malformed)?;
            }
            let count = r.u32().ok_or(TpmError::Malformed)?;
            if count == 0 {
                // The TPM returned no value: the bank is not allocated.
                return Err(TpmError::InvalidArgument);
            }
            let n = r.u16().ok_or(TpmError::Malformed)?;
            let bytes = r.take(usize::from(n)).ok_or(TpmError::Malformed)?;
            // A digest of the wrong size for the bank asked for is the TPM's error, not ours.
            Digest::from_bytes(alg, bytes).ok_or(TpmError::Malformed)
        };
        parse(&mut r)
    }

    /// `TPM2_GetRandom`, repeated until `out` is full: a TPM returns at most its largest
    /// digest size per call.
    pub fn get_random(&mut self, out: &mut [u8]) -> Result<(), TpmError<T::Error>> {
        let mut at = 0;
        while at < out.len() {
            let want = (out.len() - at).min(64) as u16;
            let mut w = Writer::new(ST_NO_SESSIONS, cc::GET_RANDOM);
            w.u16(want);
            let mut buf = [0; BUF];
            let p = self.run_params(w.finish(), &mut buf)?;
            let mut r = Reader::new(p);
            let n = usize::from(r.u16().ok_or(TpmError::Malformed)?);
            let bytes = r.take(n).ok_or(TpmError::Malformed)?;
            if n == 0 || n > usize::from(want) {
                return Err(TpmError::Malformed);
            }
            out[at..at + n].copy_from_slice(bytes);
            at += n;
        }
        Ok(())
    }
}

/// Parses `TPM2_GetCapability(TPM_CAP_PCRS)`'s parameters: `moreData`, then a
/// `TPMS_CAPABILITY_DATA` holding a `TPML_PCR_SELECTION`.
fn parse_pcr_banks(p: &[u8]) -> Option<PcrBanks> {
    let mut r = Reader::new(p);
    let _more = r.u8()?;
    if r.u32()? != cap::PCRS {
        return None;
    }
    let count = r.u32()?;
    let mut banks = PcrBanks::default();
    for _ in 0..count {
        let alg = r.u16()?;
        let size = r.u8()?;
        let select = r.take(usize::from(size))?;
        let active = select.iter().any(|b| *b != 0);
        let bit = match HashAlg::from_id(alg) {
            Some(a) => {
                banks.supported.insert(a);
                if active {
                    banks.active.insert(a);
                }
                a.efi_bit()
            }
            None if alg == TPM_ALG_SM3_256 => EFI_TCG2_BOOT_HASH_ALG_SM3_256,
            // An algorithm with no EFI bank bit: it cannot be reported, and edk2 ignores it.
            None => continue,
        };
        banks.supported_bitmap |= bit;
        if active {
            banks.active_bitmap |= bit;
        }
    }
    Some(banks)
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A transport that records the command and answers with a canned response.
    struct Canned {
        sent: Vec<Vec<u8>>,
        answers: Vec<Vec<u8>>,
    }

    impl Canned {
        fn new(answers: &[&[u8]]) -> Self {
            Canned {
                sent: Vec::new(),
                answers: answers.iter().rev().map(|a| a.to_vec()).collect(),
            }
        }
    }

    impl Transport for Canned {
        type Error = ();
        fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, ()> {
            self.sent.push(cmd.to_vec());
            let a = self.answers.pop().ok_or(())?;
            rsp[..a.len()].copy_from_slice(&a);
            Ok(a.len())
        }
    }

    const OK: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];

    fn header(tag: u16, rc: u32, params: &[u8]) -> Vec<u8> {
        let mut v = tag.to_be_bytes().to_vec();
        v.extend_from_slice(&((10 + params.len()) as u32).to_be_bytes());
        v.extend_from_slice(&rc.to_be_bytes());
        v.extend_from_slice(params);
        v
    }

    #[test]
    fn startup_and_shutdown_marshal_as_part_3_shows_them() {
        let mut t = Tpm::new(Canned::new(&[&OK, &OK, &OK]));
        t.startup(StartupType::Clear).unwrap();
        t.startup(StartupType::State).unwrap();
        t.shutdown(StartupType::Clear).unwrap();
        let sent = &t.transport().sent;
        assert_eq!(sent[0], [0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x44, 0, 0]);
        assert_eq!(sent[1], [0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x44, 0, 1]);
        assert_eq!(sent[2], [0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x45, 0, 0]);
    }

    #[test]
    fn startup_takes_initialize_as_already_started() {
        let rsp = header(ST_NO_SESSIONS, ResponseCode::INITIALIZE.raw(), &[]);
        let mut t = Tpm::new(Canned::new(&[&rsp, &rsp]));
        t.startup(StartupType::Clear).unwrap();
        assert_eq!(
            t.shutdown(StartupType::Clear),
            Err(TpmError::Response(ResponseCode::INITIALIZE))
        );
    }

    #[test]
    fn self_test_marshals_full_test() {
        let mut t = Tpm::new(Canned::new(&[&OK, &OK]));
        t.self_test(false).unwrap();
        t.self_test(true).unwrap();
        let sent = &t.transport().sent;
        assert_eq!(sent[0], [0x80, 0x01, 0, 0, 0, 0x0B, 0, 0, 0x01, 0x43, 0]);
        assert_eq!(sent[1], [0x80, 0x01, 0, 0, 0, 0x0B, 0, 0, 0x01, 0x43, 1]);
    }

    #[test]
    fn pcr_extend_carries_a_password_session_and_every_digest() {
        let rsp = header(ST_SESSIONS, 0, &[0, 0, 0, 0, 0, 0, 1, 0, 0]);
        let mut t = Tpm::new(Canned::new(&[&rsp]));
        let digests = DigestList::hash(Banks::from_bitmap(0x3), b"abc");
        t.pcr_extend(PcrIndex::literal(7), &digests).unwrap();
        let mut want = vec![0x80, 0x02, 0, 0, 0, 0x57, 0, 0, 0x01, 0x82];
        want.extend_from_slice(&[0, 0, 0, 7]); // pcrHandle
        want.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]); // auth area
        want.extend_from_slice(&[0, 0, 0, 2, 0, 4]); // count, TPM_ALG_SHA1
        want.extend_from_slice(digests.get(HashAlg::Sha1).unwrap().as_bytes());
        want.extend_from_slice(&[0, 0x0B]);
        want.extend_from_slice(digests.get(HashAlg::Sha256).unwrap().as_bytes());
        assert_eq!(want.len(), 0x57);
        assert_eq!(t.transport().sent[0], want);
    }

    #[test]
    fn pcr_extend_refuses_an_empty_digest_list() {
        let mut t = Tpm::new(Canned::new(&[]));
        assert_eq!(
            t.pcr_extend(PcrIndex::literal(0), &DigestList::new()),
            Err(TpmError::InvalidArgument)
        );
        assert!(t.transport().sent.is_empty());
    }

    /// `TPM2_PCR_Read` answers: a digest of the bank's size, no digest (the bank is not
    /// allocated), or a digest of another size, which only a broken TPM sends.
    #[test]
    fn pcr_read_tells_a_missing_bank_from_a_malformed_digest() {
        let mut none = vec![0, 0, 0, 1, 0, 0, 0, 1, 0, 0x0B, 3, 1, 0, 0]; // update counter, selection
        none.extend_from_slice(&[0, 0, 0, 0]); // no digests
        let mut wrong = vec![0, 0, 0, 1, 0, 0, 0, 1, 0, 0x0B, 3, 1, 0, 0];
        wrong.extend_from_slice(&[0, 0, 0, 1, 0, 31]);
        wrong.extend_from_slice(&[0xAB; 31]);
        let mut right = vec![0, 0, 0, 1, 0, 0, 0, 1, 0, 0x0B, 3, 1, 0, 0];
        right.extend_from_slice(&[0, 0, 0, 1, 0, 32]);
        right.extend_from_slice(&[0xAB; 32]);
        let (none, wrong, right) = (
            header(ST_NO_SESSIONS, 0, &none),
            header(ST_NO_SESSIONS, 0, &wrong),
            header(ST_NO_SESSIONS, 0, &right),
        );
        let mut t = Tpm::new(Canned::new(&[&none, &wrong, &right]));
        let pcr = PcrIndex::literal(0);
        assert_eq!(
            t.pcr_read(pcr, HashAlg::Sha256),
            Err(TpmError::InvalidArgument)
        );
        assert_eq!(t.pcr_read(pcr, HashAlg::Sha256), Err(TpmError::Malformed));
        assert_eq!(
            t.pcr_read(pcr, HashAlg::Sha256).unwrap(),
            Digest::from_bytes(HashAlg::Sha256, &[0xAB; 32]).unwrap()
        );
    }

    #[test]
    fn pcr_banks_reads_supported_and_active() {
        // SHA-1 allocated but empty, SHA-256 active, SM3 active, an unknown algorithm.
        let mut p = vec![0, 0, 0, 0, 5, 0, 0, 0, 4];
        p.extend_from_slice(&[0, 0x04, 3, 0, 0, 0]);
        p.extend_from_slice(&[0, 0x0B, 3, 0xFF, 0xFF, 0xFF]);
        p.extend_from_slice(&[0, 0x12, 3, 0xFF, 0xFF, 0xFF]);
        p.extend_from_slice(&[0x12, 0x34, 3, 0xFF, 0xFF, 0xFF]);
        let rsp = header(ST_NO_SESSIONS, 0, &p);
        let mut t = Tpm::new(Canned::new(&[&rsp]));
        let banks = t.pcr_banks().unwrap();
        assert_eq!(banks.supported, Banks::from_bitmap(0x3));
        assert_eq!(banks.active, Banks::from_bitmap(0x2));
        assert_eq!(banks.supported_bitmap, 0x13);
        assert_eq!(banks.active_bitmap, 0x12);
        assert_eq!(
            t.transport().sent[0],
            [
                0x80, 1, 0, 0, 0, 0x16, 0, 0, 1, 0x7A, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1
            ]
        );
    }

    #[test]
    fn truncated_or_inconsistent_responses_are_malformed() {
        let mut p = vec![0, 0, 0, 0, 5, 0, 0, 0, 2];
        p.extend_from_slice(&[0, 0x0B, 3, 0xFF]);
        let short = header(ST_NO_SESSIONS, 0, &p);
        let mut lying = OK.to_vec();
        lying[5] = 12;
        let mut t = Tpm::new(Canned::new(&[&short, &lying, &[0x80]]));
        assert_eq!(t.pcr_banks(), Err(TpmError::Malformed));
        assert_eq!(t.startup(StartupType::Clear), Err(TpmError::Malformed));
        assert_eq!(t.startup(StartupType::Clear), Err(TpmError::Malformed));
    }

    #[test]
    fn property_returns_none_for_a_property_the_tpm_skips() {
        let mut p = vec![1, 0, 0, 0, 6, 0, 0, 0, 1];
        p.extend_from_slice(&[0, 0, 1, 0x05, 0x4A, 0x4E, 0x55, 0x53]);
        let rsp = header(ST_NO_SESSIONS, 0, &p);
        let mut later = vec![0, 0, 0, 0, 6, 0, 0, 0, 1];
        later.extend_from_slice(&[0, 0, 1, 0x06, 0, 0, 0, 0]);
        let later = header(ST_NO_SESSIONS, 0, &later);
        let mut t = Tpm::new(Canned::new(&[&rsp, &later]));
        assert_eq!(t.manufacturer_id().unwrap(), u32::from_be_bytes(*b"JNUS"));
        assert_eq!(t.property(pt::MANUFACTURER).unwrap(), None);
    }

    #[test]
    fn get_random_loops_until_full() {
        let a = header(ST_NO_SESSIONS, 0, &[0, 3, 1, 2, 3]);
        let b = header(ST_NO_SESSIONS, 0, &[0, 2, 4, 5]);
        let mut t = Tpm::new(Canned::new(&[&a, &b]));
        let mut out = [0u8; 5];
        t.get_random(&mut out).unwrap();
        assert_eq!(out, [1, 2, 3, 4, 5]);
        assert_eq!(
            t.transport().sent[1],
            [0x80, 1, 0, 0, 0, 0x0C, 0, 0, 1, 0x7B, 0, 2]
        );
        // A TPM answering more than was asked for is broken, not generous.
        let c = header(ST_NO_SESSIONS, 0, &[0, 3, 1, 2, 3]);
        let mut t = Tpm::new(Canned::new(&[&c]));
        assert_eq!(t.get_random(&mut [0; 2]), Err(TpmError::Malformed));
    }

    #[test]
    fn submit_command_passes_error_responses_through() {
        let rsp = header(ST_NO_SESSIONS, ResponseCode::COMMAND_CODE.raw(), &[]);
        let mut t = Tpm::new(Canned::new(&[&rsp]));
        let mut out = [0u8; 64];
        let n = t
            .submit_command(&[0x80, 1, 0, 0, 0, 10, 0, 0, 0x0F, 0xFF], &mut out)
            .unwrap();
        assert_eq!(&out[..n], &rsp[..]);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `Reader::take` either returns exactly `n` bytes from the front of what is left, or
    /// `None` without moving, for every buffer of up to 8 bytes and every `n`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_reader_stays_inside_the_buffer() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 8);
        let mut r = Reader::new(&bytes[..len]);
        let n: usize = kani::any();
        match r.take(n) {
            Some(head) => {
                assert!(n <= len);
                assert_eq!(head.len(), n);
                assert_eq!(r.rest().len(), len - n);
            }
            None => {
                assert!(n > len);
                assert_eq!(r.rest().len(), len);
            }
        }
        let left = r.rest().len();
        assert_eq!(r.u16().is_some(), left >= 2);
        let left = r.rest().len();
        assert_eq!(r.u32().is_some(), left >= 4);
    }

    /// A response yields parameters only when it is a whole frame: a known tag, a size field
    /// equal to its length, and (with sessions) a parameter area inside it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn parameters_come_only_from_a_whole_frame() {
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let rsp = &bytes[..len];
        if let Ok(p) = parameters(rsp) {
            assert!(len >= 10);
            let tag = u16::from_be_bytes([rsp[0], rsp[1]]);
            let size = u32::from_be_bytes([rsp[2], rsp[3], rsp[4], rsp[5]]) as usize;
            assert_eq!(size, len);
            assert!(tag == ST_NO_SESSIONS || tag == ST_SESSIONS);
            assert!(p.len() <= len - 10);
        }
    }
}
