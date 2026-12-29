// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The crypto-agile event log (TCG PC Client Platform Firmware Profile, §10 "Event Logging"),
//! in the layout edk2's `SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.c` writes and Linux reads through
//! `EFI_TCG2_PROTOCOL.GetEventLog(EFI_TCG2_EVENT_LOG_FORMAT_TCG_2)`.
//!
//! The log starts with one `TCG_PCR_EVENT` (the SHA-1 format) of type `EV_NO_ACTION` whose data
//! is a `TCG_EfiSpecIDEventStruct` ("Spec ID Event03") naming the active banks and their digest
//! sizes. Every later event is a `TCG_PCR_EVENT2`: PCR index, event type, a
//! `TPML_DIGEST_VALUES` with one digest per active bank in that order, the event size and the
//! event data. Everything is little-endian, unlike the TPM wire. Unused space is 0xFF, as edk2
//! leaves it.
//!
//! Events logged after the first `GetEventLog` are also appended to the
//! `EFI_TCG2_FINAL_EVENTS_TABLE` (`MdePkg/Include/Protocol/Tcg2Protocol.h`): a `u64` version
//! (1), a `u64` event count, then the events. The OS reads the events it missed there,
//! including the ExitBootServices actions, so that table must live in memory that survives
//! ExitBootServices (edk2 allocates it as `EfiACPIMemoryNVS` and installs it as a configuration
//! table under `EFI_TCG2_FINAL_EVENTS_TABLE_GUID`).

use crate::events::EV_NO_ACTION;
use crate::hash::{Banks, Digest, DigestList, HashAlg, TPM_ALG_SM3_256};
use crate::pcr::PcrIndex;

/// `"Spec ID Event03"` with its NUL.
pub const SPEC_ID_SIGNATURE: [u8; 16] = *b"Spec ID Event03\0";
/// `"StartupLocality"` with its NUL: the signature of the `EV_NO_ACTION` event that records a
/// `TPM2_Startup` from a locality other than 0 (PFP §10.4.5.3).
pub const STARTUP_LOCALITY_SIGNATURE: [u8; 16] = *b"StartupLocality\0";
/// `EFI_TCG2_FINAL_EVENTS_TABLE_VERSION`.
pub const FINAL_EVENTS_TABLE_VERSION: u64 = 1;
/// Size of the final events table's header.
pub const FINAL_EVENTS_HEADER_SIZE: usize = 16;

/// The `TCG_EfiSpecIDEventStruct` fields a platform chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecIdParams {
    /// `TCG_PLATFORM_TYPE_CLIENT` (0) or `_SERVER` (1); edk2's `PcdTpmPlatformClass`, 0.
    pub platform_class: u32,
    /// edk2's `PcdTcgPfpMeasurementRevision`: 0 by default, 105 for PFP revision 1.05 (which
    /// also switches edk2's firmware-volume events to `EV_EFI_PLATFORM_FIRMWARE_BLOB2`).
    pub spec_errata: u8,
    /// `sizeof (UINTN) / sizeof (UINT32)`: 2 on a 64-bit firmware.
    pub uintn_size: u8,
}

impl Default for SpecIdParams {
    fn default() -> Self {
        SpecIdParams {
            platform_class: 0,
            spec_errata: 0,
            uintn_size: 2,
        }
    }
}

/// Why an event was not logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// The log (or the final events table) has no room for the event. Like edk2, a log that
    /// overflowed once is marked truncated and takes no more events.
    Full,
    /// The digest list lacks a digest for an active bank.
    MissingDigest,
    /// The event data is larger than a `u32` can say.
    TooLarge,
    /// The log was built with no bank, or a buffer too small for even its header.
    InvalidSetup,
}

/// The outcome of a measurement that failed: either the PCR was not extended (and nothing was
/// logged), or it was and the log could not take the event. The second leaves the log out of
/// step with the TPM, which is what edk2's `EFI_VOLUME_FULL` reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureError<E> {
    Extend(E),
    Log(LogError),
}

/// The final events table, over a caller's buffer.
struct FinalEvents<'a> {
    buf: &'a mut [u8],
    len: usize,
    count: u64,
    truncated: bool,
}

impl<'a> FinalEvents<'a> {
    fn new(buf: &'a mut [u8]) -> Result<Self, LogError> {
        if buf.len() < FINAL_EVENTS_HEADER_SIZE {
            return Err(LogError::InvalidSetup);
        }
        buf.fill(0xFF);
        buf[..8].copy_from_slice(&FINAL_EVENTS_TABLE_VERSION.to_le_bytes());
        buf[8..16].copy_from_slice(&0u64.to_le_bytes());
        Ok(FinalEvents {
            buf,
            len: FINAL_EVENTS_HEADER_SIZE,
            count: 0,
            truncated: false,
        })
    }

    fn append(&mut self, header: &[u8], data: &[u8]) -> Result<(), LogError> {
        if self.truncated {
            return Err(LogError::Full);
        }
        let Some(end) = self
            .len
            .checked_add(header.len())
            .and_then(|e| e.checked_add(data.len()))
            .filter(|e| *e <= self.buf.len())
        else {
            self.truncated = true;
            return Err(LogError::Full);
        };
        self.buf[self.len..self.len + header.len()].copy_from_slice(header);
        self.buf[self.len + header.len()..end].copy_from_slice(data);
        self.len = end;
        self.count += 1;
        self.buf[8..16].copy_from_slice(&self.count.to_le_bytes());
        Ok(())
    }
}

/// An event header: PCR, type, digests, size. The largest is 4 + 4 + 4 + 4 * 2 + 164 + 4.
struct Header {
    buf: [u8; 188],
    len: usize,
}

impl Header {
    fn new(pcr: PcrIndex, event_type: u32, digests: &DigestList, size: u32) -> Header {
        let mut h = Header {
            buf: [0; 188],
            len: 0,
        };
        h.put(&pcr.get().to_le_bytes());
        h.put(&event_type.to_le_bytes());
        h.put(&(digests.len() as u32).to_le_bytes());
        for d in digests.iter() {
            h.put(&d.alg().id().to_le_bytes());
            h.put(d.as_bytes());
        }
        h.put(&size.to_le_bytes());
        h
    }

    fn put(&mut self, b: &[u8]) {
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The event log, over a buffer the firmware allocated (edk2: 64 KiB, `PcdTcgLogAreaMinLen`),
/// and optionally the final events table over another (edk2: 32 KiB,
/// `PcdTcg2FinalLogAreaLen`). Both buffers stay where they are for the whole boot: their
/// addresses are what `GetEventLog` and the configuration table hand out.
pub struct EventLog<'a> {
    buf: &'a mut [u8],
    len: usize,
    last: usize,
    banks: Banks,
    truncated: bool,
    final_events: Option<FinalEvents<'a>>,
    retrieved: bool,
}

impl<'a> EventLog<'a> {
    /// A log for `banks` (the TPM's active banks), with its Spec ID event written. Both
    /// buffers are filled with 0xFF first.
    pub fn new(
        buf: &'a mut [u8],
        final_table: Option<&'a mut [u8]>,
        banks: Banks,
        spec: SpecIdParams,
    ) -> Result<Self, LogError> {
        if banks.is_empty() {
            return Err(LogError::InvalidSetup);
        }
        buf.fill(0xFF);
        let final_events = final_table.map(FinalEvents::new).transpose()?;
        let mut log = EventLog {
            buf,
            len: 0,
            last: 0,
            banks,
            truncated: false,
            final_events,
            retrieved: false,
        };
        let spec_id = spec_id_event(banks, spec);
        let mut header = [0u8; 32];
        header[4..8].copy_from_slice(&EV_NO_ACTION.to_le_bytes());
        header[28..32].copy_from_slice(&(spec_id.1 as u32).to_le_bytes());
        log.write(&header, &spec_id.0[..spec_id.1])
            .map_err(|_| LogError::InvalidSetup)?;
        Ok(log)
    }

    /// The banks every event carries a digest for.
    pub fn banks(&self) -> Banks {
        self.banks
    }

    /// The log as written so far: what `GetEventLog`'s `EventLogLocation` points at.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether anything but the Spec ID event has been logged.
    pub fn is_empty(&self) -> bool {
        self.last == 0
    }

    /// The offset of the last event's first byte: `GetEventLog`'s `EventLogLastEntry` is the
    /// log's address plus this. It is 0 while the Spec ID event is the only one, as in edk2.
    pub fn last_event_offset(&self) -> usize {
        self.last
    }

    /// `GetEventLog`'s `EventLogTruncated`: an event did not fit.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The final events table as written so far (header included), if there is one.
    pub fn final_events(&self) -> Option<&[u8]> {
        self.final_events.as_ref().map(|f| &f.buf[..f.len])
    }

    /// Records that `GetEventLog` was called: from now on every event also goes to the final
    /// events table. Call it every time `GetEventLog` succeeds; only the first matters.
    pub fn mark_retrieved(&mut self) {
        self.retrieved = true;
    }

    fn write(&mut self, header: &[u8], data: &[u8]) -> Result<(), LogError> {
        if self.truncated {
            return Err(LogError::Full);
        }
        let Some(end) = self
            .len
            .checked_add(header.len())
            .and_then(|e| e.checked_add(data.len()))
            .filter(|e| *e <= self.buf.len())
        else {
            self.truncated = true;
            return Err(LogError::Full);
        };
        self.buf[self.len..self.len + header.len()].copy_from_slice(header);
        self.buf[self.len + header.len()..end].copy_from_slice(data);
        self.last = self.len;
        self.len = end;
        Ok(())
    }

    /// The digests the log records for an event: exactly one per active bank.
    fn select(&self, digests: &DigestList) -> Result<DigestList, LogError> {
        let d = digests.filtered(self.banks);
        if d.banks() == self.banks {
            Ok(d)
        } else {
            Err(LogError::MissingDigest)
        }
    }

    /// Logs an event whose PCR has already been extended with `digests` (digests for banks
    /// that are not active are left out, as edk2's `CopyDigestListToBuffer` does).
    pub fn log(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        digests: &DigestList,
        data: &[u8],
    ) -> Result<(), LogError> {
        let digests = self.select(digests)?;
        let size = u32::try_from(data.len()).map_err(|_| LogError::TooLarge)?;
        let header = Header::new(pcr, event_type, &digests, size);
        self.write(header.as_bytes(), data)?;
        if self.retrieved
            && let Some(f) = &mut self.final_events
        {
            f.append(header.as_bytes(), data)?;
        }
        Ok(())
    }

    /// Logs an `EV_NO_ACTION` event: all-zero digests, nothing extended.
    pub fn log_no_action(&mut self, pcr: PcrIndex, data: &[u8]) -> Result<(), LogError> {
        self.log(pcr, EV_NO_ACTION, &DigestList::zeros(self.banks), data)
    }

    /// Extends `pcr` with `digests` through `extend`, then logs the event:
    /// `HashLogExtendEvent` for a measurement whose digests are already known (a PE image's
    /// Authenticode hash, an `EV_EFI_VARIABLE_BOOT` hashed over the variable's data only).
    /// `EV_NO_ACTION` is logged without extending. Returns the digests that were extended.
    pub fn measure_digests<E>(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        digests: &DigestList,
        data: &[u8],
        extend: impl FnOnce(PcrIndex, &DigestList) -> Result<(), E>,
    ) -> Result<DigestList, MeasureError<E>> {
        if event_type == EV_NO_ACTION {
            self.log_no_action(pcr, data).map_err(MeasureError::Log)?;
            return Ok(DigestList::zeros(self.banks));
        }
        let digests = self.select(digests).map_err(MeasureError::Log)?;
        extend(pcr, &digests).map_err(MeasureError::Extend)?;
        self.log(pcr, event_type, &digests, data)
            .map_err(MeasureError::Log)?;
        Ok(digests)
    }

    /// Hashes `to_hash` in every active bank, extends `pcr` with the digests through `extend`,
    /// and logs `data` (edk2's `TcgDxeHashLogExtendEvent`). For most events `to_hash` and
    /// `data` are the same bytes.
    pub fn measure<E>(
        &mut self,
        pcr: PcrIndex,
        event_type: u32,
        to_hash: &[u8],
        data: &[u8],
        extend: impl FnOnce(PcrIndex, &DigestList) -> Result<(), E>,
    ) -> Result<DigestList, MeasureError<E>> {
        let digests = DigestList::hash(self.banks, to_hash);
        self.measure_digests(pcr, event_type, &digests, data, extend)
    }
}

/// The Spec ID event's data, and its length.
fn spec_id_event(banks: Banks, spec: SpecIdParams) -> ([u8; 64], usize) {
    let mut b = [0u8; 64];
    b[..16].copy_from_slice(&SPEC_ID_SIGNATURE);
    b[16..20].copy_from_slice(&spec.platform_class.to_le_bytes());
    b[20] = 0; // specVersionMinor (TPM 2.0: 0)
    b[21] = 2; // specVersionMajor
    b[22] = spec.spec_errata;
    b[23] = spec.uintn_size;
    b[24..28].copy_from_slice(&(banks.len() as u32).to_le_bytes());
    let mut at = 28;
    for alg in banks.iter() {
        b[at..at + 2].copy_from_slice(&alg.id().to_le_bytes());
        b[at + 2..at + 4].copy_from_slice(&(alg.digest_size() as u16).to_le_bytes());
        at += 4;
    }
    b[at] = 0; // vendorInfoSize
    (b, at + 1)
}

/// Why a log does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The log ends inside an event.
    Truncated,
    /// The first event is not a Spec ID event the parser understands.
    BadSpecId,
    /// An event's digests do not match the algorithms the Spec ID event lists.
    BadDigests,
    /// The final events table's header is wrong.
    BadFinalTable,
}

/// The parsed `TCG_EfiSpecIDEventStruct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecId {
    pub platform_class: u32,
    pub spec_version_minor: u8,
    pub spec_version_major: u8,
    pub spec_errata: u8,
    pub uintn_size: u8,
    algorithms: [(u16, u16); 8],
    algorithm_count: usize,
}

impl SpecId {
    /// `(algorithmId, digestSize)` for every algorithm, in log order.
    pub fn algorithms(&self) -> &[(u16, u16)] {
        &self.algorithms[..self.algorithm_count]
    }

    /// The listed algorithms this crate can hash.
    #[expect(
        clippy::disallowed_methods,
        reason = "collects into `Banks`, a bitmap: nothing is allocated"
    )]
    pub fn banks(&self) -> Banks {
        self.algorithms()
            .iter()
            .filter_map(|(id, _)| HashAlg::from_id(*id))
            .collect()
    }
}

/// One `TCG_PCR_EVENT2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event<'a> {
    /// Where the event starts in the buffer that was parsed.
    pub offset: usize,
    /// As logged: a log is untrusted input, so this may name a PCR that does not exist, which
    /// [`PcrValues::apply`] ignores.
    pub pcr: u32,
    pub event_type: u32,
    /// The digests for the algorithms this crate knows; others are skipped.
    pub digests: DigestList,
    pub data: &'a [u8],
}

/// The `TCG_PCR_EVENT2`s of a log or a final events table.
pub struct Events<'a> {
    buf: &'a [u8],
    at: usize,
    spec: SpecId,
    /// How many events are left to read, for a final events table.
    remaining: Option<u64>,
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

impl<'a> Events<'a> {
    fn parse_one(&mut self) -> Result<Event<'a>, ParseError> {
        let b = self.buf;
        let start = self.at;
        let pcr = le32(b, start).ok_or(ParseError::Truncated)?;
        let event_type = le32(b, start + 4).ok_or(ParseError::Truncated)?;
        let count = le32(b, start + 8).ok_or(ParseError::Truncated)? as usize;
        let algs = self.spec.algorithms();
        if count != algs.len() {
            return Err(ParseError::BadDigests);
        }
        let mut at = start + 12;
        let mut digests = DigestList::new();
        for (id, size) in algs {
            if le16(b, at).ok_or(ParseError::Truncated)? != *id {
                return Err(ParseError::BadDigests);
            }
            let end = at + 2 + usize::from(*size);
            let bytes = b.get(at + 2..end).ok_or(ParseError::Truncated)?;
            if let Some(alg) = HashAlg::from_id(*id) {
                digests.set(Digest::from_bytes(alg, bytes).ok_or(ParseError::BadDigests)?);
            }
            at = end;
        }
        let size = le32(b, at).ok_or(ParseError::Truncated)? as usize;
        let data = at
            .checked_add(4)
            .and_then(|s| Some((s, s.checked_add(size)?)))
            .and_then(|(s, e)| b.get(s..e))
            .ok_or(ParseError::Truncated)?;
        self.at = at + 4 + size;
        Ok(Event {
            offset: start,
            pcr,
            event_type,
            digests,
            data,
        })
    }
}

impl<'a> Iterator for Events<'a> {
    type Item = Result<Event<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.remaining {
            Some(0) => return None,
            Some(n) => *n -= 1,
            None if self.at >= self.buf.len() => return None,
            None => {}
        }
        let r = self.parse_one();
        if r.is_err() {
            // Nothing after a malformed event can be found.
            self.remaining = Some(0);
            self.at = self.buf.len();
        }
        Some(r)
    }
}

/// Parses a log's Spec ID event and returns it with an iterator over the events after it.
/// `log` must end at the last event (edk2 pads with 0xFF, which does not parse).
pub fn parse_log(log: &[u8]) -> Result<(SpecId, Events<'_>), ParseError> {
    // TCG_PCR_EVENT: PCRIndex, EventType, a 20-byte SHA-1 digest, EventSize, Event.
    let pcr = le32(log, 0).ok_or(ParseError::Truncated)?;
    let ty = le32(log, 4).ok_or(ParseError::Truncated)?;
    let size = le32(log, 28).ok_or(ParseError::Truncated)? as usize;
    let data = log.get(32..32 + size).ok_or(ParseError::Truncated)?;
    if pcr != 0 || ty != EV_NO_ACTION || data.len() < 29 || data[..16] != SPEC_ID_SIGNATURE {
        return Err(ParseError::BadSpecId);
    }
    let n = le32(data, 24).ok_or(ParseError::BadSpecId)? as usize;
    if n == 0 || n > 8 || data.len() < 28 + 4 * n + 1 {
        return Err(ParseError::BadSpecId);
    }
    let mut spec = SpecId {
        platform_class: le32(data, 16).ok_or(ParseError::BadSpecId)?,
        spec_version_minor: data[20],
        spec_version_major: data[21],
        spec_errata: data[22],
        uintn_size: data[23],
        algorithms: [(0, 0); 8],
        algorithm_count: n,
    };
    for (i, slot) in spec.algorithms.iter_mut().enumerate().take(n) {
        let id = le16(data, 28 + 4 * i).ok_or(ParseError::BadSpecId)?;
        let size = le16(data, 30 + 4 * i).ok_or(ParseError::BadSpecId)?;
        let known = HashAlg::from_id(id).map(|a| a.digest_size() as u16);
        if known.is_some_and(|k| k != size) || (id == TPM_ALG_SM3_256 && size != 32) {
            return Err(ParseError::BadSpecId);
        }
        *slot = (id, size);
    }
    let vendor = usize::from(data[28 + 4 * n]);
    if data.len() != 28 + 4 * n + 1 + vendor {
        return Err(ParseError::BadSpecId);
    }
    Ok((
        spec,
        Events {
            buf: log,
            at: 32 + size,
            spec,
            remaining: None,
        },
    ))
}

/// Parses an `EFI_TCG2_FINAL_EVENTS_TABLE`, whose events use the algorithms of `spec` (the
/// main log's Spec ID event).
pub fn parse_final_events<'a>(table: &'a [u8], spec: &SpecId) -> Result<Events<'a>, ParseError> {
    let version = table.get(..8).ok_or(ParseError::BadFinalTable)?;
    let count = table.get(8..16).ok_or(ParseError::BadFinalTable)?;
    if u64::from_le_bytes(version.try_into().unwrap_or([0; 8])) != FINAL_EVENTS_TABLE_VERSION {
        return Err(ParseError::BadFinalTable);
    }
    Ok(Events {
        buf: table,
        at: FINAL_EVENTS_HEADER_SIZE,
        spec: *spec,
        remaining: Some(u64::from_le_bytes(count.try_into().unwrap_or([0; 8]))),
    })
}

/// The PCR values a sequence of events produces from a TPM Reset, per bank.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PcrValues {
    banks: Banks,
    values: [[Digest; 24]; 4],
}

impl PcrValues {
    /// PCRs as `TPM2_Startup(CLEAR)` leaves them at locality 0 (PFP §3.3.4.1): 0-16 and 23
    /// zero, 17-22 all ones.
    pub fn reset(banks: Banks) -> PcrValues {
        let values = HashAlg::ALL.map(|alg| {
            let mut v = [Digest::zero(alg); 24];
            for p in v.iter_mut().take(23).skip(17) {
                *p = Digest::from_bytes(alg, &[0xFF; 64][..alg.digest_size()])
                    .unwrap_or(Digest::zero(alg));
            }
            v
        });
        PcrValues { banks, values }
    }

    pub fn get(&self, pcr: PcrIndex, alg: HashAlg) -> Option<&Digest> {
        if !self.banks.contains(alg) {
            return None;
        }
        self.values[alg as usize].get(pcr.index())
    }

    /// Applies one event: extends its PCR with its digests, or, for `EV_NO_ACTION`, applies a
    /// StartupLocality event to PCR 0 and ignores anything else. A StartupLocality event counts
    /// only as the `first` event after the Spec ID event (PFP §10.4.5.3): anywhere else it is
    /// a loader's `EV_NO_ACTION` event that happens to carry the signature, and must not reset
    /// a PCR the log has already extended.
    pub fn apply(&mut self, event: &Event<'_>, first: bool) {
        if event.event_type == EV_NO_ACTION {
            if first
                && event.pcr == 0
                && event.data.len() == 17
                && event.data[..16] == STARTUP_LOCALITY_SIGNATURE
            {
                for alg in self.banks.iter() {
                    let mut b = [0u8; 64];
                    b[alg.digest_size() - 1] = event.data[16];
                    if let Some(d) = Digest::from_bytes(alg, &b[..alg.digest_size()]) {
                        self.values[alg as usize][0] = d;
                    }
                }
            }
            return;
        }
        for d in event.digests.iter() {
            if self.banks.contains(d.alg())
                && let Some(p) = self.values[d.alg() as usize].get_mut(event.pcr as usize)
            {
                *p = p.extend(d);
            }
        }
    }
}

/// Replays a log (and, optionally, the final events table after it): the PCR values a TPM
/// that measured exactly these events from a TPM Reset holds. The final table repeats the
/// events the log took after `GetEventLog`, so give only the ones the log lacks.
pub fn replay<'a>(
    spec: &SpecId,
    events: impl IntoIterator<Item = Result<Event<'a>, ParseError>>,
) -> Result<PcrValues, ParseError> {
    let mut pcrs = PcrValues::reset(spec.banks());
    for (i, e) in events.into_iter().enumerate() {
        pcrs.apply(&e?, i == 0);
    }
    Ok(pcrs)
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use crate::events::{EV_EFI_ACTION, EV_SEPARATOR};
    use alloc::vec;
    use alloc::vec::Vec;

    const SHA256: Banks = Banks::from_bitmap(0x2);
    const SHA1_SHA256: Banks = Banks::from_bitmap(0x3);

    fn never(_: PcrIndex, _: &DigestList) -> Result<(), ()> {
        Ok(())
    }

    const fn p(n: u8) -> PcrIndex {
        PcrIndex::literal(n)
    }

    #[test]
    fn the_header_is_the_spec_id_event_linux_expects() {
        let mut buf = [0u8; 256];
        let log = EventLog::new(&mut buf, None, SHA256, SpecIdParams::default()).unwrap();
        let mut want = vec![0, 0, 0, 0, 3, 0, 0, 0];
        want.extend_from_slice(&[0; 20]);
        want.extend_from_slice(&[0x21, 0, 0, 0]);
        want.extend_from_slice(b"Spec ID Event03\0");
        want.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 2, 1, 0, 0, 0, 0x0B, 0, 0x20, 0, 0]);
        assert_eq!(log.as_bytes(), &want[..]);
        assert_eq!(log.last_event_offset(), 0);
        assert!(log.is_empty());
        assert!(buf[want.len()..].iter().all(|b| *b == 0xFF));
    }

    #[test]
    fn an_event2_is_laid_out_little_endian_with_every_bank() {
        let mut buf = [0u8; 512];
        let mut log = EventLog::new(&mut buf, None, SHA1_SHA256, SpecIdParams::default()).unwrap();
        let header = log.len();
        let d = log
            .measure(p(4), EV_EFI_ACTION, b"abc", b"abc", never)
            .unwrap();
        assert_eq!(log.last_event_offset(), header);
        let e = &log.as_bytes()[header..];
        let mut want = vec![4, 0, 0, 0, 7, 0, 0, 0x80, 2, 0, 0, 0, 4, 0];
        want.extend_from_slice(HashAlg::Sha1.digest(b"abc").as_bytes());
        want.extend_from_slice(&[0x0B, 0]);
        want.extend_from_slice(HashAlg::Sha256.digest(b"abc").as_bytes());
        want.extend_from_slice(&[3, 0, 0, 0]);
        want.extend_from_slice(b"abc");
        assert_eq!(e, &want[..]);
        assert_eq!(d, DigestList::hash(SHA1_SHA256, b"abc"));
    }

    #[test]
    fn a_log_parses_back_to_what_was_logged() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA1_SHA256, SpecIdParams::default()).unwrap();
        log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], never)
            .unwrap();
        log.log_no_action(p(0), b"note").unwrap();
        log.measure(p(23), EV_EFI_ACTION, b"x", b"yz", never)
            .unwrap();
        let (spec, events) = parse_log(log.as_bytes()).unwrap();
        assert_eq!(spec.banks(), SHA1_SHA256);
        assert_eq!(spec.algorithms(), &[(4, 20), (0x0B, 32)]);
        assert_eq!(spec.uintn_size, 2);
        let events: Vec<_> = events.collect::<Result<_, _>>().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].event_type, EV_NO_ACTION);
        assert_eq!(events[1].digests, DigestList::zeros(SHA1_SHA256));
        assert_eq!(events[2].pcr, 23);
        assert_eq!(events[2].data, b"yz");
        assert_eq!(events[2].digests, DigestList::hash(SHA1_SHA256, b"x"));
        assert_eq!(events[2].offset, log.last_event_offset());
    }

    #[test]
    fn replay_extends_from_the_reset_values_and_skips_no_action() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA1_SHA256, SpecIdParams::default()).unwrap();
        log.measure(p(7), EV_SEPARATOR, &[0; 4], &[0; 4], never)
            .unwrap();
        log.log_no_action(p(7), b"ignored").unwrap();
        log.measure(p(17), EV_EFI_ACTION, b"a", b"a", never)
            .unwrap();
        let (spec, events) = parse_log(log.as_bytes()).unwrap();
        let pcrs = replay(&spec, events).unwrap();
        for alg in [HashAlg::Sha1, HashAlg::Sha256] {
            let n = alg.digest_size();
            let sep = alg.digest(&[0; 4]);
            assert_eq!(pcrs.get(p(7), alg), Some(&Digest::zero(alg).extend(&sep)));
            let ones = Digest::from_bytes(alg, &[0xFF; 64][..n]).unwrap();
            assert_eq!(pcrs.get(p(17), alg), Some(&ones.extend(&alg.digest(b"a"))));
            assert_eq!(pcrs.get(p(0), alg), Some(&Digest::zero(alg)));
        }
        assert_eq!(pcrs.get(p(0), HashAlg::Sha384), None);
    }

    #[test]
    fn a_startup_locality_event_sets_pcr_0s_initial_value() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA256, SpecIdParams::default()).unwrap();
        log.log_no_action(p(0), &crate::events::startup_locality(3))
            .unwrap();
        let (spec, events) = parse_log(log.as_bytes()).unwrap();
        let pcrs = replay(&spec, events).unwrap();
        let mut want = [0u8; 32];
        want[31] = 3;
        assert_eq!(pcrs.get(p(0), HashAlg::Sha256).unwrap().as_bytes(), want);
    }

    /// A loader may log any `EV_NO_ACTION` event it likes through HashLogExtendEvent, the
    /// StartupLocality signature included; only the event right after the header is one.
    #[test]
    fn a_startup_locality_event_anywhere_else_is_not_one() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA256, SpecIdParams::default()).unwrap();
        log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], never)
            .unwrap();
        log.log_no_action(p(0), &crate::events::startup_locality(3))
            .unwrap();
        let (spec, events) = parse_log(log.as_bytes()).unwrap();
        let pcrs = replay(&spec, events).unwrap();
        let sep = HashAlg::Sha256.digest(&[0; 4]);
        assert_eq!(
            pcrs.get(p(0), HashAlg::Sha256),
            Some(&Digest::zero(HashAlg::Sha256).extend(&sep))
        );
    }

    #[test]
    fn final_events_start_only_after_the_log_was_retrieved() {
        let mut buf = vec![0u8; 4096];
        let mut fin = vec![0u8; 256];
        let mut log =
            EventLog::new(&mut buf, Some(&mut fin), SHA256, SpecIdParams::default()).unwrap();
        log.measure(p(4), EV_EFI_ACTION, b"before", b"before", never)
            .unwrap();
        assert_eq!(
            log.final_events().unwrap(),
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        log.mark_retrieved();
        log.measure(p(5), EV_EFI_ACTION, b"after", b"after", never)
            .unwrap();
        let (spec, events) = parse_log(log.as_bytes()).unwrap();
        let last = events.last().unwrap().unwrap();
        let table = log.final_events().unwrap();
        assert_eq!(table[8..16], 1u64.to_le_bytes());
        let finals: Vec<_> = parse_final_events(table, &spec)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(finals.len(), 1);
        assert_eq!(finals[0].data, b"after");
        assert_eq!(finals[0].digests, last.digests);
        // The final table fills up independently: its own overflow is a log error after the
        // main log took the event.
        let big = [0u8; 300];
        assert_eq!(
            log.measure(p(5), EV_EFI_ACTION, &big, &big, never),
            Err(MeasureError::Log(LogError::Full))
        );
        assert!(!log.truncated());
    }

    #[test]
    fn a_full_log_is_truncated_for_good_but_the_extend_still_happened() {
        let mut buf = vec![0u8; 140];
        let mut log = EventLog::new(&mut buf, None, SHA256, SpecIdParams::default()).unwrap();
        let mut extended = 0;
        let mut extend = |_: PcrIndex, _: &DigestList| -> Result<(), ()> {
            extended += 1;
            Ok(())
        };
        // The 65-byte header and a 54-byte event fit; a second event does not.
        log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], &mut extend)
            .unwrap();
        let len = log.len();
        assert_eq!(
            log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], &mut extend),
            Err(MeasureError::Log(LogError::Full))
        );
        assert!(log.truncated());
        // A smaller event would fit, but a truncated log takes nothing more.
        assert_eq!(log.log_no_action(p(0), &[]), Err(LogError::Full));
        assert_eq!(log.len(), len);
        assert_eq!(extended, 2);
    }

    #[test]
    fn a_failed_extend_logs_nothing() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA256, SpecIdParams::default()).unwrap();
        let len = log.len();
        assert_eq!(
            log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], |_, _| Err("tpm gone")),
            Err(MeasureError::Extend("tpm gone"))
        );
        assert_eq!(log.len(), len);
    }

    #[test]
    fn digests_must_cover_every_bank() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA1_SHA256, SpecIdParams::default()).unwrap();
        let only256 = DigestList::hash(SHA256, b"x");
        assert_eq!(
            log.log(p(0), EV_SEPARATOR, &only256, b""),
            Err(LogError::MissingDigest)
        );
        // Extra banks are dropped, as edk2 drops digests for inactive banks.
        let all = DigestList::hash(Banks::from_bitmap(0xF), b"x");
        log.log(p(0), EV_SEPARATOR, &all, b"").unwrap();
        let (_, mut events) = parse_log(log.as_bytes()).unwrap();
        assert_eq!(events.next().unwrap().unwrap().digests.banks(), SHA1_SHA256);
        assert!(EventLog::new(&mut [0u8; 64], None, SHA256, SpecIdParams::default()).is_err());
        assert!(
            EventLog::new(
                &mut [0u8; 256],
                None,
                Banks::empty(),
                SpecIdParams::default()
            )
            .is_err()
        );
    }

    #[test]
    fn no_truncation_or_corruption_of_a_log_panics_the_parser() {
        let mut buf = vec![0u8; 4096];
        let mut log = EventLog::new(&mut buf, None, SHA1_SHA256, SpecIdParams::default()).unwrap();
        log.measure(p(0), EV_SEPARATOR, &[0; 4], &[0; 4], never)
            .unwrap();
        log.measure(p(4), EV_EFI_ACTION, b"abc", b"abc", never)
            .unwrap();
        let good = log.as_bytes().to_vec();
        let walk = |b: &[u8]| {
            if let Ok((spec, events)) = parse_log(b) {
                let _ = replay(&spec, events);
            }
            let _ = parse_final_events(b, &parse_log(&good).unwrap().0).map(|e| e.count());
        };
        for n in 0..good.len() {
            walk(&good[..n]);
        }
        for i in 0..good.len() {
            for v in [0x00, 0x7F, 0xFF] {
                let mut b = good.clone();
                b[i] = v;
                walk(&b);
            }
        }
        assert!(
            parse_log(&good[..good.len() - 1])
                .unwrap()
                .1
                .any(|e| e.is_err())
        );
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The event header and the Spec ID event fit their fixed buffers for every set of banks
    /// (all 16, enumerated) and every PCR, event type and size.
    #[kani::proof]
    #[kani::unwind(17)]
    fn headers_fit_their_buffers_for_every_bank_set() {
        let pcr = PcrIndex::literal(kani::any::<u8>() % 24);
        let event_type: u32 = kani::any();
        let size: u32 = kani::any();
        for bitmap in 0..16u32 {
            let banks = Banks::from_bitmap(bitmap);
            let digests = DigestList::zeros(banks);
            let h = Header::new(pcr, event_type, &digests, size);
            let expected = 16
                + digests
                    .iter()
                    .map(|d| 2 + d.as_bytes().len())
                    .sum::<usize>();
            assert_eq!(h.as_bytes().len(), expected);
            assert!(h.as_bytes().len() <= 188);
            let (_, n) = spec_id_event(banks, SpecIdParams::default());
            assert_eq!(n, 29 + 4 * banks.len());
            assert!(n <= 64);
        }
    }

    /// Whatever the buffer's size, the log and the final events table write inside it: an
    /// event that does not fit is refused, leaves the buffer as it was, and marks the log
    /// truncated so that nothing is written after a gap.
    #[kani::proof]
    #[kani::unwind(10)]
    fn the_log_never_writes_past_its_buffer() {
        let mut buf = [0u8; 16];
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let mut log = EventLog {
            buf: &mut buf[..len],
            len: 0,
            last: 0,
            banks: Banks::from_bitmap(0x2),
            truncated: false,
            final_events: None,
            retrieved: false,
        };
        let header = [0xA5u8; 8];
        let data = [0x5Au8; 8];
        let h: usize = kani::any();
        let d: usize = kani::any();
        kani::assume(h <= 8 && d <= 8);
        match log.write(&header[..h], &data[..d]) {
            Ok(()) => {
                assert_eq!(log.len(), h + d);
                assert!(log.len() <= len);
                assert_eq!(log.last, 0);
            }
            Err(e) => {
                assert!(matches!(e, LogError::Full));
                assert!(h + d > len);
                assert_eq!(log.len(), 0);
                assert!(log.truncated);
                assert!(log.write(&[], &[]).is_err());
            }
        }
        let mut table = [0u8; 32];
        let tlen: usize = kani::any();
        kani::assume(tlen <= 32);
        let Ok(mut finals) = FinalEvents::new(&mut table[..tlen]) else {
            assert!(tlen < FINAL_EVENTS_HEADER_SIZE);
            return;
        };
        match finals.append(&header[..h], &data[..d]) {
            Ok(()) => {
                assert_eq!(finals.len, FINAL_EVENTS_HEADER_SIZE + h + d);
                assert!(finals.len <= tlen);
                assert_eq!(finals.count, 1);
            }
            Err(_) => {
                assert!(FINAL_EVENTS_HEADER_SIZE + h + d > tlen);
                assert_eq!(finals.len, FINAL_EVENTS_HEADER_SIZE);
                assert!(finals.append(&[], &[]).is_err());
            }
        }
    }
}
