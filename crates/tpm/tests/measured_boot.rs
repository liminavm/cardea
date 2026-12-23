// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! A whole measured boot through [`MeasuredBoot`], as the firmware drives it, against janus:
//! the events land in the order edk2 logs them, the log replays to the PCRs the TPM reports,
//! and every measurement asked for out of its place, or that cannot be made, is refused rather
//! than made wrong.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod common;

use cardea_tpm::eventlog::{self, Event, SpecIdParams};
use cardea_tpm::events::{self, Guid, action, var};
use cardea_tpm::hash::{Banks, DigestList, HashAlg};
use cardea_tpm::tcg2::{self, Capability, EXTEND_ONLY, PE_COFF_IMAGE, Tcg2Error, Variables};
use cardea_tpm::tis::Tis;
use cardea_tpm::{MeasuredBoot, PcrIndex, Phase, Tpm, TpmError, Transport};
use common::{Clock, Direct, MockTis};

const fn p(n: u8) -> PcrIndex {
    PcrIndex::literal(n)
}

/// A variable store with what a stock boot publishes.
#[derive(Default)]
struct Store(Vec<(Guid, Vec<u16>, Vec<u8>)>);

impl Store {
    fn set(&mut self, vendor: Guid, name: &[u16], data: &[u8]) {
        self.0.push((vendor, name.to_vec(), data.to_vec()));
    }

    /// `SecureBoot = 0`, `BootOrder = [1]`, one boot option.
    fn stock() -> Store {
        let mut s = Store::default();
        s.set(events::EFI_GLOBAL_VARIABLE, &var::SECURE_BOOT, &[0]);
        s.set(events::EFI_GLOBAL_VARIABLE, &var::BOOT_ORDER, &[1, 0]);
        s.set(
            events::EFI_GLOBAL_VARIABLE,
            &events::boot_option_name(1),
            b"\x01\0\0\0\x1c\0F\0e\0d\0o\0r\0a\0\0\0",
        );
        s
    }
}

impl Variables for Store {
    fn read(&mut self, vendor: &Guid, name: &[u16]) -> Option<Vec<u8>> {
        self.0
            .iter()
            .find(|(g, n, _)| g == vendor && n == name)
            .map(|(_, _, d)| d.clone())
    }
}

/// A PE32+ image for AArch64 with one section, enough for cardea-pe to parse, load and hash.
/// `trailing` bytes follow the section; `cert_size` declares a certificate table of that many
/// bytes at the end of the file (0 for none).
fn pe_image(subsystem: u16, trailing: usize, cert_size: u32) -> Vec<u8> {
    const HEADERS: usize = 0x400;
    const OPT: usize = 0x40 + 4 + 20;
    let put16 = |f: &mut [u8], o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |f: &mut [u8], o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let mut f = vec![0u8; HEADERS + 0x200];
    f[0..2].copy_from_slice(b"MZ");
    put32(&mut f, 0x3c, 0x40);
    f[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut f, 0x44, 0xAA64);
    put16(&mut f, 0x46, 1); // one section
    put16(&mut f, 0x54, 112 + 8 * 16); // SizeOfOptionalHeader
    put16(&mut f, 0x56, 0x0206);
    put16(&mut f, OPT, 0x20b);
    put32(&mut f, OPT + 16, 0x1000); // entry point
    put32(&mut f, OPT + 32, 0x1000); // SectionAlignment
    put32(&mut f, OPT + 36, 0x200); // FileAlignment
    put32(&mut f, OPT + 56, 0x2000); // SizeOfImage
    put32(&mut f, OPT + 60, HEADERS as u32);
    put16(&mut f, OPT + 68, subsystem);
    put32(&mut f, OPT + 108, 16); // NumberOfRvaAndSizes
    let table = OPT + 112 + 8 * 16;
    f[table..table + 5].copy_from_slice(b".text");
    put32(&mut f, table + 8, 0x200); // VirtualSize
    put32(&mut f, table + 12, 0x1000); // VirtualAddress
    put32(&mut f, table + 16, 0x200); // SizeOfRawData
    put32(&mut f, table + 20, HEADERS as u32); // PointerToRawData
    put32(&mut f, table + 36, 0x6000_0020);
    for (i, b) in f[HEADERS..].iter_mut().enumerate() {
        *b = i as u8;
    }
    f.extend((0..trailing).map(|i| 0xC0 | i as u8));
    if cert_size != 0 {
        let dirs = OPT + 112;
        let start = (f.len() as u32).saturating_sub(cert_size);
        put32(&mut f, dirs + 8 * 4, start);
        put32(&mut f, dirs + 8 * 4 + 4, cert_size);
    }
    f
}

fn start<'a, T: Transport>(
    tpm: Tpm<T>,
    buf: &'a mut [u8],
    fin: Option<&'a mut [u8]>,
) -> MeasuredBoot<'a, T>
where
    T::Error: core::fmt::Debug,
{
    MeasuredBoot::start(tpm, buf, fin, SpecIdParams::default()).unwrap()
}

fn janus_boot<'a>(buf: &'a mut [u8], fin: Option<&'a mut [u8]>) -> MeasuredBoot<'a, Direct> {
    start(Tpm::new(Direct(common::janus())), buf, fin)
}

fn kinds(log: &[u8]) -> Vec<(u32, u32)> {
    let (_, events) = eventlog::parse_log(log).unwrap();
    events
        .map(|e| e.map(|e| (e.pcr, e.event_type)))
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Every PCR the TPM reports is what the log (and the final events after it) replays to.
fn check_replay<T: Transport>(boot: &mut MeasuredBoot<'_, T>)
where
    T::Error: core::fmt::Debug,
{
    let log = boot.log().as_bytes().to_vec();
    let (spec, events) = eventlog::parse_log(&log).unwrap();
    let events: Vec<Event<'_>> = events.collect::<Result<_, _>>().unwrap();
    if let Some(table) = boot.final_events() {
        let finals: Vec<_> = eventlog::parse_final_events(table, &spec)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let strip = |e: &Event<'_>| (e.pcr, e.event_type, e.digests, e.data.to_vec());
        let tail: Vec<_> = events[events.len() - finals.len()..]
            .iter()
            .map(strip)
            .collect();
        assert_eq!(tail, finals.iter().map(strip).collect::<Vec<_>>());
    }
    let pcrs = eventlog::replay(&spec, events.iter().copied().map(Ok)).unwrap();
    for pcr in PcrIndex::all() {
        assert_eq!(
            pcrs.get(pcr, HashAlg::Sha256),
            Some(&boot.tpm().pcr_read(pcr, HashAlg::Sha256).unwrap()),
            "PCR {pcr}"
        );
    }
}

/// The stock boot, through the phases in the firmware's order, up to and including the
/// loader's own HashLogExtendEvent and the OS reading the log.
fn stock_boot<T: Transport>(boot: &mut MeasuredBoot<'_, T>, vars: &mut Store)
where
    T::Error: core::fmt::Debug,
{
    let firmware = vec![0xA5u8; 4096];
    boot.measure_platform(&[], &firmware, 0x4000_0000).unwrap();
    boot.secure_boot_policy(vars).unwrap();
    assert_eq!(boot.phase(), Phase::PolicyMeasured);
    boot.ready_to_boot(vars).unwrap();
    assert_eq!(boot.phase(), Phase::Booting);

    let mut header = [0u8; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[80..84].copy_from_slice(&128u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    let mut entries = vec![0u8; 128 * 128];
    entries[0] = 0x28;
    boot.measure_gpt(&header, &entries).unwrap();
    // A second disk read in the same boot measures nothing more.
    boot.measure_gpt(&header, &entries).unwrap();

    let shim = pe_image(10, 0, 0);
    boot.measure_image(&shim, &[0x7F, 0xFF, 4, 0]).unwrap();

    // The loader measures its own things through the protocol.
    let mut e = 32u32.to_le_bytes().to_vec();
    e.extend_from_slice(&14u32.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes());
    e.extend_from_slice(&14u32.to_le_bytes());
    e.extend_from_slice(&events::EV_IPL.to_le_bytes());
    e.extend_from_slice(b"MokListTrusted");
    boot.hash_log_extend_event(0, Some(b"MokListTrusted"), &e)
        .unwrap();

    let info = boot.event_log(tcg2::LOG_FORMAT_TCG_2).unwrap();
    assert!(!info.truncated);
    assert!(info.last_event_offset > 0);
}

const EXPECTED: &[(u32, u32)] = &[
    (0, events::EV_S_CRTM_VERSION),
    (0, events::EV_EFI_PLATFORM_FIRMWARE_BLOB),
    (7, events::EV_EFI_VARIABLE_DRIVER_CONFIG),
    (7, events::EV_EFI_VARIABLE_DRIVER_CONFIG),
    (7, events::EV_EFI_VARIABLE_DRIVER_CONFIG),
    (7, events::EV_EFI_VARIABLE_DRIVER_CONFIG),
    (7, events::EV_EFI_VARIABLE_DRIVER_CONFIG),
    (7, events::EV_SEPARATOR),
    (1, events::EV_EFI_VARIABLE_BOOT),
    (1, events::EV_EFI_VARIABLE_BOOT),
    (4, events::EV_EFI_ACTION),
    (0, events::EV_SEPARATOR),
    (1, events::EV_SEPARATOR),
    (2, events::EV_SEPARATOR),
    (3, events::EV_SEPARATOR),
    (4, events::EV_SEPARATOR),
    (5, events::EV_SEPARATOR),
    (6, events::EV_SEPARATOR),
    (5, events::EV_EFI_GPT_EVENT),
    (4, events::EV_EFI_BOOT_SERVICES_APPLICATION),
    (14, events::EV_IPL),
    (5, events::EV_EFI_ACTION),
    (5, events::EV_EFI_ACTION),
    (5, events::EV_EFI_ACTION),
];

/// The sequence the crate documents and edk2 logs, in that order, then ExitBootServices
/// (one failed attempt, then the real one), with the PCRs replaying from the log.
#[test]
fn a_stock_boot_logs_edk2_s_events_in_edk2_s_order_and_replays() {
    let mut buf = vec![0u8; 64 * 1024];
    let mut fin = vec![0u8; 32 * 1024];
    let mut boot = janus_boot(&mut buf, Some(&mut fin));
    let mut vars = Store::stock();
    stock_boot(&mut boot, &mut vars);
    boot.exit_boot_services(false).unwrap();
    assert_eq!(boot.phase(), Phase::Booting);
    boot.exit_boot_services(true).unwrap();
    assert_eq!(boot.phase(), Phase::Exited);

    assert_eq!(kinds(boot.log().as_bytes()), EXPECTED);
    let (_, events) = eventlog::parse_log(boot.log().as_bytes()).unwrap();
    let events: Vec<_> = events.map(Result::unwrap).collect();
    let n = events.len();
    assert_eq!(
        events[n - 3].data,
        action::EXIT_BOOT_SERVICES_FAILED.as_bytes()
    );
    assert_eq!(
        events[n - 2].data,
        action::EXIT_BOOT_SERVICES_INVOCATION.as_bytes()
    );
    assert_eq!(
        events[n - 1].data,
        action::EXIT_BOOT_SERVICES_SUCCEEDED.as_bytes()
    );
    // The policy measured SecureBoot as the OS reads it: one byte, 0.
    let sb = &events[2].data;
    assert_eq!(sb[24..32], 1u64.to_le_bytes());
    assert_eq!(sb[sb.len() - 1], 0);
    // The three ExitBootServices events reached the final table (the log was read before).
    assert_eq!(boot.final_events().unwrap()[8..16], 3u64.to_le_bytes());
    check_replay(&mut boot);

    // After ExitBootServices the TPM is the OS's.
    assert_eq!(
        boot.hash_log_extend_event(
            0,
            Some(b"x"),
            &[18, 0, 0, 0, 14, 0, 0, 0, 1, 0, 0, 0, 0, 0, 7, 0, 0, 0x80]
        ),
        Err(Tcg2Error::OutOfOrder(Phase::Exited))
    );
    assert_eq!(
        boot.submit_command(&[0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x7A], &mut [0; 64]),
        Err(Tcg2Error::Exited)
    );
    assert_eq!(
        boot.exit_boot_services(true),
        Err(Tcg2Error::OutOfOrder(Phase::Exited))
    );
}

/// The same boot through the TIS driver and a TIS register file, as the firmware runs it.
#[test]
fn the_same_boot_through_the_tis_driver() {
    let mut janus = common::janus();
    let mut dev = MockTis::new(move |cmd: &[u8]| janus.execute(janus::Locality::ZERO, cmd));
    let mut clock = Clock::default();
    let mut tpm = Tpm::new(Tis::new(&mut dev, &mut clock));
    tpm.transport().request_locality().unwrap();
    let mut buf = vec![0u8; 16 * 1024];
    let mut boot = start(tpm, &mut buf, None);
    stock_boot(&mut boot, &mut Store::stock());
    check_replay(&mut boot);
    boot.tpm().shutdown(cardea_tpm::StartupType::Clear).unwrap();
    boot.tpm().transport().relinquish_locality();
}

/// A boot option's image is measured after ReadyToBoot's events (edk2's `EfiBootManagerBoot`
/// signals ReadyToBoot before `LoadImage`); asking for it earlier is a firmware bug, refused.
/// A driver image is measured whenever it is loaded, as edk2 measures drivers.
#[test]
fn an_application_before_ready_to_boot_is_refused() {
    let mut buf = vec![0u8; 64 * 1024];
    let mut boot = janus_boot(&mut buf, None);
    let mut vars = Store::stock();
    let app = pe_image(10, 0, 0);
    let driver = pe_image(11, 0, 0);
    assert_eq!(
        boot.measure_image(&app, &[]),
        Err(Tcg2Error::OutOfOrder(Phase::Platform))
    );
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    assert_eq!(
        boot.measure_image(&app, &[]),
        Err(Tcg2Error::OutOfOrder(Phase::PolicyMeasured))
    );
    let before = kinds(boot.log().as_bytes());
    boot.measure_image(&driver, &[]).unwrap();
    let mut after = before.clone();
    after.push((2, events::EV_EFI_BOOT_SERVICES_DRIVER));
    assert_eq!(kinds(boot.log().as_bytes()), after);
    // A GPT read before any boot option stays owed; the disk the loader comes from is measured
    // when it is loaded.
    let mut header = [0u8; 512];
    header[80..84].copy_from_slice(&1u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    assert_eq!(
        boot.measure_gpt(&header, &[0; 128]),
        Err(Tcg2Error::OutOfOrder(Phase::PolicyMeasured))
    );
    boot.ready_to_boot(&mut vars).unwrap();
    boot.measure_image(&app, &[]).unwrap();
    assert_eq!(
        kinds(boot.log().as_bytes()).last(),
        Some(&(4, events::EV_EFI_BOOT_SERVICES_APPLICATION))
    );
    // The other phase rules: the policy comes once, before the first boot; ExitBootServices
    // needs a boot.
    assert_eq!(
        boot.secure_boot_policy(&mut vars),
        Err(Tcg2Error::OutOfOrder(Phase::Booting))
    );
    let mut buf2 = vec![0u8; 64 * 1024];
    let mut fresh = janus_boot(&mut buf2, None);
    assert_eq!(
        fresh.ready_to_boot(&mut vars),
        Err(Tcg2Error::OutOfOrder(Phase::Platform))
    );
    assert_eq!(
        fresh.exit_boot_services(true),
        Err(Tcg2Error::OutOfOrder(Phase::Platform))
    );
}

/// A second boot attempt logs the return from the first and the next call, nothing else.
#[test]
fn a_later_boot_attempt_logs_the_return_and_the_next_call() {
    let mut buf = vec![0u8; 64 * 1024];
    let mut boot = janus_boot(&mut buf, None);
    let mut vars = Store::stock();
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    boot.ready_to_boot(&mut vars).unwrap();
    let first = kinds(boot.log().as_bytes());
    boot.ready_to_boot(&mut vars).unwrap();
    let mut want = first;
    want.push((4, events::EV_EFI_ACTION));
    want.push((4, events::EV_EFI_ACTION));
    assert_eq!(kinds(boot.log().as_bytes()), want);
    let (_, events) = eventlog::parse_log(boot.log().as_bytes()).unwrap();
    let events: Vec<_> = events.map(Result::unwrap).collect();
    let n = events.len();
    assert_eq!(
        events[n - 2].data,
        action::RETURNING_FROM_EFI_APPLICATION.as_bytes()
    );
    assert_eq!(
        events[n - 1].data,
        action::CALLING_EFI_APPLICATION.as_bytes()
    );
}

/// janus behind a switch that makes the next command fail in the transport.
struct Faulty {
    tpm: janus::Janus<common::TestPlatform>,
    fail: bool,
}

impl Transport for Faulty {
    type Error = ();

    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, ()> {
        if self.fail {
            return Err(());
        }
        let r = self.tpm.execute(janus::Locality::ZERO, cmd);
        rsp.get_mut(..r.len()).ok_or(())?.copy_from_slice(&r);
        Ok(r.len())
    }
}

/// An image that cannot be measured is not measured and says so, so that LoadImage refuses it
/// (edk2's `MeasurePeImageAndExtend` fails LoadImage): not a PE image, a certificate table
/// that overlaps the hashed bytes, a subsystem with no PCR, a TPM that does not answer.
#[test]
fn an_image_that_cannot_be_measured_is_refused() {
    let mut buf = vec![0u8; 64 * 1024];
    let mut boot = start(
        Tpm::new(Faulty {
            tpm: common::janus(),
            fail: false,
        }),
        &mut buf,
        None,
    );
    let mut vars = Store::stock();
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    boot.ready_to_boot(&mut vars).unwrap();
    let before = kinds(boot.log().as_bytes());
    assert_eq!(
        boot.measure_image(b"not a PE image at all", &[]),
        Err(Tcg2Error::Unsupported)
    );
    // cardea-pe parses this image (the certificate table lies inside the file) but its
    // Authenticode ranges do not add up: 8 trailing bytes, a 16-byte certificate table.
    let lying = pe_image(10, 8, 16);
    assert!(cardea_pe::PeImage::parse(&lying).is_ok());
    assert_eq!(boot.measure_image(&lying, &[]), Err(Tcg2Error::Unsupported));
    assert_eq!(
        boot.measure_image(&pe_image(2, 0, 0), &[]),
        Err(Tcg2Error::Unsupported)
    );
    assert_eq!(kinds(boot.log().as_bytes()), before);
    boot.tpm().transport().fail = true;
    assert_eq!(
        boot.measure_image(&pe_image(10, 0, 0), &[]),
        Err(Tcg2Error::Tpm(TpmError::Transport(())))
    );
    assert_eq!(kinds(boot.log().as_bytes()), before);
    boot.tpm().transport().fail = false;
    boot.measure_image(&pe_image(10, 8, 0), &[]).unwrap();
    assert_eq!(kinds(boot.log().as_bytes()).len(), before.len() + 1);
}

/// A log with no room is not a reason to refuse an image: its PCR is extended and the log says it
/// is truncated, so the image loads, as `DxeTpm2MeasureBootHandler` lets it. The caller of
/// HashLogExtendEvent is still told.
#[test]
fn an_image_is_measured_when_the_log_is_full() {
    let app = pe_image(10, 0, 0);
    let mut buf = vec![0u8; 64 * 1024];
    let mut boot = janus_boot(&mut buf, None);
    let mut vars = Store::stock();
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    boot.ready_to_boot(&mut vars).unwrap();
    let big = tcg2_event(8, events::EV_IPL, &[0; 64 * 1024]);
    assert_eq!(
        boot.hash_log_extend_event(0, Some(b"x"), &big),
        Err(Tcg2Error::LogFull)
    );
    let logged = boot.log().as_bytes().to_vec();
    let before = boot.tpm().pcr_read(p(4), HashAlg::Sha256).unwrap();
    assert_eq!(boot.measure_image(&app, &[]), Ok(()));
    assert_ne!(
        boot.tpm().pcr_read(p(4), HashAlg::Sha256).unwrap(),
        before,
        "the image is in PCR 4"
    );
    assert_eq!(boot.log().as_bytes(), logged);
    assert!(boot.log().truncated());

    // The final events table, which every event also goes to once the log was read, is full
    // instead.
    let mut buf = vec![0u8; 64 * 1024];
    let mut fin = vec![0u8; 16];
    let mut boot = janus_boot(&mut buf, Some(&mut fin));
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    boot.ready_to_boot(&mut vars).unwrap();
    boot.event_log(tcg2::LOG_FORMAT_TCG_2).unwrap();
    assert_eq!(boot.measure_image(&app, &[]), Ok(()));
    assert_eq!(
        kinds(boot.log().as_bytes()).last(),
        Some(&(4, events::EV_EFI_BOOT_SERVICES_APPLICATION))
    );
}

fn tcg2_event(pcr: u32, event_type: u32, data: &[u8]) -> Vec<u8> {
    let mut e = (18 + data.len() as u32).to_le_bytes().to_vec();
    e.extend_from_slice(&14u32.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes());
    e.extend_from_slice(&pcr.to_le_bytes());
    e.extend_from_slice(&event_type.to_le_bytes());
    e.extend_from_slice(data);
    e
}

/// `HashLogExtendEvent` as `Tcg2HashLogExtendEvent` answers it: no data for an event that
/// hashes it is refused before anything else; `EV_NO_ACTION` is logged with zero digests and
/// never extended, flags or not; `EXTEND_ONLY` extends without logging; `PE_COFF_IMAGE`
/// extends the Authenticode digest.
#[test]
fn hash_log_extend_event_follows_tcg2dxe() {
    let mut buf = vec![0u8; 64 * 1024];
    let mut boot = janus_boot(&mut buf, None);
    let mut vars = Store::stock();
    boot.measure_platform(&[], &[0xA5; 64], 0).unwrap();
    boot.secure_boot_policy(&mut vars).unwrap();
    boot.ready_to_boot(&mut vars).unwrap();
    let read = |boot: &mut MeasuredBoot<'_, Direct>, pcr: u8| {
        boot.tpm().pcr_read(p(pcr), HashAlg::Sha256).unwrap()
    };
    let count = |boot: &MeasuredBoot<'_, Direct>| kinds(boot.log().as_bytes()).len();

    // A null DataToHash: refused for an event that hashes it, whatever else is wrong with the
    // event (here its size), as edk2 checks it first.
    let mut bad = tcg2_event(8, events::EV_IPL, b"grub_cmd");
    bad[0] = 0;
    assert_eq!(
        boot.hash_log_extend_event(0, None, &bad),
        Err(Tcg2Error::InvalidParameter)
    );
    assert_eq!(
        boot.hash_log_extend_event(0, None, &tcg2_event(8, events::EV_IPL, b"grub_cmd")),
        Err(Tcg2Error::InvalidParameter)
    );
    let n = count(&boot);

    // EV_NO_ACTION: logged with zero digests, nothing extended; with EXTEND_ONLY, nothing at
    // all. The data pointer is not needed.
    let pcr8 = read(&mut boot, 8);
    let note = tcg2_event(8, events::EV_NO_ACTION, b"informational");
    boot.hash_log_extend_event(0, None, &note).unwrap();
    assert_eq!(count(&boot), n + 1);
    assert_eq!(read(&mut boot, 8), pcr8);
    boot.hash_log_extend_event(EXTEND_ONLY, Some(b"informational"), &note)
        .unwrap();
    assert_eq!(count(&boot), n + 1);
    assert_eq!(
        read(&mut boot, 8),
        pcr8,
        "EXTEND_ONLY must not extend EV_NO_ACTION"
    );

    // EXTEND_ONLY: the PCR moves, the log does not.
    let d = DigestList::hash(Banks::from_bitmap(0x2), b"grub_cmd");
    boot.hash_log_extend_event(
        EXTEND_ONLY,
        Some(b"grub_cmd"),
        &tcg2_event(8, events::EV_IPL, b"grub_cmd"),
    )
    .unwrap();
    assert_eq!(count(&boot), n + 1);
    assert_eq!(
        read(&mut boot, 8),
        pcr8.extend(d.get(HashAlg::Sha256).unwrap())
    );

    // PE_COFF_IMAGE: the Authenticode digest, logged with the caller's event data.
    let image = pe_image(10, 0, 0);
    let mut want = read(&mut boot, 4);
    let digest = cardea_pe::PeImage::parse(&image)
        .unwrap()
        .authenticode_digest::<sha2::Sha256>()
        .unwrap();
    want = want.extend(&cardea_tpm::Digest::from_bytes(HashAlg::Sha256, &digest).unwrap());
    boot.hash_log_extend_event(
        PE_COFF_IMAGE,
        Some(&image),
        &tcg2_event(4, events::EV_EFI_BOOT_SERVICES_APPLICATION, b"load event"),
    )
    .unwrap();
    assert_eq!(read(&mut boot, 4), want);
    assert_eq!(count(&boot), n + 2);
    assert_eq!(
        boot.hash_log_extend_event(
            PE_COFF_IMAGE,
            Some(b"not an image"),
            &tcg2_event(4, events::EV_EFI_BOOT_SERVICES_APPLICATION, b""),
        ),
        Err(Tcg2Error::Unsupported)
    );
    // A PCR that does not exist, and an event shorter than its header, are the caller's error.
    assert_eq!(
        boot.hash_log_extend_event(0, Some(b"x"), &tcg2_event(24, events::EV_IPL, b"")),
        Err(Tcg2Error::InvalidParameter)
    );
    // The extend-only measurement above is, by design, the one thing the log cannot replay.
    let (spec, events) = eventlog::parse_log(boot.log().as_bytes()).unwrap();
    let pcrs = eventlog::replay(&spec, events).unwrap();
    for pcr in PcrIndex::all().filter(|p| p.get() != 8) {
        assert_eq!(
            pcrs.get(pcr, HashAlg::Sha256),
            Some(&read(&mut boot, pcr.get() as u8)),
            "PCR {pcr}"
        );
    }
}

/// `SubmitCommand` checks its sizes as edk2 does, passes error responses through, and reports a
/// response that does not fit as a small buffer, not a device error.
#[test]
fn submit_command_checks_sizes_and_reports_a_small_buffer() {
    let mut janus = common::janus();
    let mut dev = MockTis::new(move |cmd: &[u8]| janus.execute(janus::Locality::ZERO, cmd));
    let mut clock = Clock::default();
    let mut tpm = Tpm::new(Tis::new(&mut dev, &mut clock));
    tpm.transport().request_locality().unwrap();
    let mut buf = vec![0u8; 16 * 1024];
    let mut boot = start(tpm, &mut buf, None);
    let get_cap = [
        0x80u8, 1, 0, 0, 0, 0x16, 0, 0, 1, 0x7A, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    let max = usize::from(boot.capability().max_command);
    assert_eq!(
        boot.submit_command(&[], &mut [0; 64]),
        Err(Tcg2Error::InvalidParameter)
    );
    assert_eq!(
        boot.submit_command(&get_cap, &mut []),
        Err(Tcg2Error::InvalidParameter)
    );
    assert_eq!(
        boot.submit_command(&vec![0; max + 1], &mut [0; 64]),
        Err(Tcg2Error::InvalidParameter)
    );
    assert_eq!(
        boot.submit_command(&get_cap, &mut vec![0; max + 1]),
        Err(Tcg2Error::InvalidParameter)
    );
    assert_eq!(
        boot.submit_command(&get_cap, &mut [0; 16]),
        Err(Tcg2Error::BufferTooSmall)
    );
    // A frame whose header disagrees with its length never reaches the TPM.
    let mut lying = get_cap;
    lying[5] = 0x20;
    assert_eq!(
        boot.submit_command(&lying, &mut [0; 64]),
        Err(Tcg2Error::InvalidParameter)
    );
    let mut rsp = [0u8; 64];
    let n = boot.submit_command(&get_cap, &mut rsp).unwrap();
    assert!(n > 10);
    let n = boot
        .submit_command(&[0x80, 1, 0, 0, 0, 10, 0, 0, 0x01, 0x99], &mut rsp)
        .unwrap();
    assert_eq!(n, 10);
    assert_eq!(
        u32::from_be_bytes(rsp[6..10].try_into().unwrap()),
        cardea_tpm::ResponseCode::COMMAND_CODE.raw()
    );
}

#[test]
fn bank_services_answer_as_edk2_does() {
    let mut buf = vec![0u8; 16 * 1024];
    let boot = janus_boot(&mut buf, None);
    assert_eq!(boot.active_pcr_banks(), 0x2);
    assert_eq!(boot.unhashable_active_banks(), 0);
    assert_eq!(
        boot.set_active_pcr_banks(0),
        Tcg2Error::<()>::InvalidParameter
    );
    assert_eq!(
        boot.set_active_pcr_banks(0x10),
        Tcg2Error::<()>::InvalidParameter
    );
    assert_eq!(boot.set_active_pcr_banks(0x2), Tcg2Error::<()>::Unsupported);
    assert_eq!(
        *boot.capability(),
        Capability {
            supported: Banks::from_bitmap(0x2),
            active: Banks::from_bitmap(0x2),
            manufacturer: u32::from_be_bytes(*b"JNUS"),
            max_command: 4096,
            max_response: 4096,
        }
    );
    let mut buf2 = vec![0u8; 16 * 1024];
    let mut boot = janus_boot(&mut buf2, None);
    assert_eq!(boot.event_log(1), Err(Tcg2Error::InvalidParameter));
    let info = boot.event_log(2).unwrap();
    assert_eq!(info.last_event_offset, 0);
    assert_eq!(info.log.len(), 65);
}
