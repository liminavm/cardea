// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! End to end against janus, the TPM engine behind libkrun's TIS device: the commands a
//! firmware sends, and a whole measured boot whose event log must replay to the PCR values
//! the TPM reports, which is what the guest checks (`tpm2_eventlog` against `tpm2_pcrread`).

mod common;

use cardea_tpm::eventlog::{self, EventLog, SpecIdParams};
use cardea_tpm::events::{self, action, var};
use cardea_tpm::hash::{Banks, DigestList, HashAlg};
use cardea_tpm::rc::ResponseCode;
use cardea_tpm::tis::Tis;
use cardea_tpm::{PcrIndex, StartupType, Tpm, TpmError, Transport};
use common::{Clock, Direct, MockTis};

const fn p(n: u8) -> PcrIndex {
    PcrIndex::literal(n)
}

fn started<T: Transport>(tpm: &mut Tpm<T>)
where
    T::Error: core::fmt::Debug,
{
    tpm.startup(StartupType::Clear).unwrap();
    tpm.self_test(false).unwrap();
}

#[test]
fn janus_answers_the_firmware_commands() {
    let mut tpm = Tpm::new(Direct(common::janus()));
    // Before Startup, every other command is refused with TPM_RC_INITIALIZE.
    assert_eq!(
        tpm.pcr_banks(),
        Err(TpmError::Response(ResponseCode::INITIALIZE))
    );
    started(&mut tpm);
    // A second Startup is TPM_RC_INITIALIZE, which counts as started.
    tpm.startup(StartupType::Clear).unwrap();

    let banks = tpm.pcr_banks().unwrap();
    assert_eq!(
        banks.active,
        Banks::from_bitmap(0x2),
        "janus has one SHA-256 bank"
    );
    assert_eq!(banks.active_bitmap, banks.active.bitmap());
    assert_eq!(tpm.manufacturer_id().unwrap(), u32::from_be_bytes(*b"JNUS"));
    assert_eq!(tpm.max_command_response_size().unwrap(), (4096, 4096));

    let mut random = [0u8; 100];
    tpm.get_random(&mut random).unwrap();
    assert!(random.iter().any(|b| *b != 0));

    // Digests for banks janus lacks are refused (TPM_RC_SIZE for more digests than banks,
    // TPM_RC_HASH for one it does not implement): only the active banks may be extended.
    let all = DigestList::hash(Banks::from_bitmap(0xF), b"x");
    match tpm.pcr_extend(p(0), &all) {
        Err(TpmError::Response(rc)) => assert_eq!(rc.base(), ResponseCode::SIZE),
        r => panic!("{r:?}"),
    }
    let sha1 = DigestList::hash(Banks::from_bitmap(0x1), b"x");
    match tpm.pcr_extend(p(0), &sha1) {
        Err(TpmError::Response(rc)) => assert_eq!(rc.base(), ResponseCode::HASH),
        r => panic!("{r:?}"),
    }

    let d = DigestList::hash(banks.active, b"measured");
    let before = tpm.pcr_read(p(8), HashAlg::Sha256).unwrap();
    tpm.pcr_extend(p(8), &d).unwrap();
    let after = tpm.pcr_read(p(8), HashAlg::Sha256).unwrap();
    assert_eq!(after, before.extend(d.get(HashAlg::Sha256).unwrap()));
    // PCR 17 starts at all ones.
    assert_eq!(
        tpm.pcr_read(p(17), HashAlg::Sha256).unwrap().as_bytes(),
        &[0xFF; 32]
    );
    // A bank janus does not implement is refused, not read.
    assert!(tpm.pcr_read(p(0), HashAlg::Sha1).is_err());

    // An unimplemented command passes through SubmitCommand with its error.
    let mut rsp = [0u8; 64];
    let n = tpm
        .submit_command(&[0x80, 1, 0, 0, 0, 10, 0, 0, 0x01, 0x99], &mut rsp)
        .unwrap();
    assert_eq!(
        u32::from_be_bytes(rsp[6..10].try_into().unwrap()),
        ResponseCode::COMMAND_CODE.raw()
    );
    assert_eq!(n, 10);

    tpm.shutdown(StartupType::Clear).unwrap();
}

/// The events Tcg2Pei and Tcg2Dxe log on a boot without Secure Boot, measured into a TPM
/// through `extend`.
fn measured_boot<T: Transport>(tpm: &mut Tpm<T>, log: &mut EventLog<'_>)
where
    T::Error: core::fmt::Debug,
{
    let mut extend = |pcr: PcrIndex, d: &DigestList| tpm.pcr_extend(pcr, d);

    let v = events::crtm_version(&[]);
    log.measure(p(0), events::EV_S_CRTM_VERSION, &v, &v, &mut extend)
        .unwrap();
    let firmware = vec![0xA5u8; 4096];
    let blob = events::platform_firmware_blob(0x4000_0000, firmware.len() as u64);
    log.measure(
        p(0),
        events::EV_EFI_PLATFORM_FIRMWARE_BLOB,
        &firmware,
        &blob,
        &mut extend,
    )
    .unwrap();

    for (name, guid) in [
        (&var::SECURE_BOOT[..], events::EFI_GLOBAL_VARIABLE),
        (&var::PK[..], events::EFI_GLOBAL_VARIABLE),
        (&var::KEK[..], events::EFI_GLOBAL_VARIABLE),
        (&var::DB[..], events::EFI_IMAGE_SECURITY_DATABASE),
        (&var::DBX[..], events::EFI_IMAGE_SECURITY_DATABASE),
    ] {
        let data = events::uefi_variable_data(&guid, name, &[]);
        log.measure(
            p(7),
            events::EV_EFI_VARIABLE_DRIVER_CONFIG,
            &data,
            &data,
            &mut extend,
        )
        .unwrap();
    }
    let sep = events::separator(false);
    log.measure(p(7), events::EV_SEPARATOR, &sep, &sep, &mut extend)
        .unwrap();

    let order = [1u8, 0];
    let data = events::uefi_variable_data(&events::EFI_GLOBAL_VARIABLE, &var::BOOT_ORDER, &order);
    log.measure(
        p(1),
        events::EV_EFI_VARIABLE_BOOT,
        &order,
        &data,
        &mut extend,
    )
    .unwrap();
    let option = b"\x01\0\0\0\x1c\0F\0e\0d\0o\0r\0a\0\0\0";
    let data = events::uefi_variable_data(
        &events::EFI_GLOBAL_VARIABLE,
        &events::boot_option_name(1),
        option,
    );
    log.measure(
        p(1),
        events::EV_EFI_VARIABLE_BOOT,
        option,
        &data,
        &mut extend,
    )
    .unwrap();
    let a = action::CALLING_EFI_APPLICATION.as_bytes();
    log.measure(p(4), events::EV_EFI_ACTION, a, a, &mut extend)
        .unwrap();
    for pcr in 0..7 {
        log.measure(p(pcr), events::EV_SEPARATOR, &sep, &sep, &mut extend)
            .unwrap();
    }

    let mut header = [0u8; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[80..84].copy_from_slice(&128u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    let mut entries = vec![0u8; 128 * 128];
    entries[0] = 0x28; // an ESP-like type GUID in entry 0
    let gpt = events::gpt_event(&header, &entries).unwrap();
    log.measure(p(5), events::EV_EFI_GPT_EVENT, &gpt, &gpt, &mut extend)
        .unwrap();
    // The image's Authenticode digest is computed elsewhere; any digest list will do here.
    let authenticode = DigestList::hash(log.banks(), b"shimaa64.efi");
    let image = events::image_load_event(0x8000_0000, 0x10_0000, 0, &[0x7F, 0xFF, 4, 0]);
    log.measure_digests(
        p(4),
        events::EV_EFI_BOOT_SERVICES_APPLICATION,
        &authenticode,
        &image,
        &mut extend,
    )
    .unwrap();
}

fn check_replay<T: Transport>(tpm: &mut Tpm<T>, log: &EventLog<'_>)
where
    T::Error: core::fmt::Debug,
{
    let (spec, events) = eventlog::parse_log(log.as_bytes()).unwrap();
    let events: Vec<_> = events.collect::<Result<_, _>>().unwrap();
    if let Some(table) = log.final_events() {
        let last = events.last().map(|e| e.offset);
        let finals: Vec<_> = eventlog::parse_final_events(table, &spec)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // The final table repeats the tail of the log.
        let tail: Vec<_> = events[events.len() - finals.len()..]
            .iter()
            .map(|e| (e.pcr, e.event_type, e.digests, e.data))
            .collect();
        let finals_cmp: Vec<_> = finals
            .iter()
            .map(|e| (e.pcr, e.event_type, e.digests, e.data))
            .collect();
        assert_eq!(tail, finals_cmp);
        assert_eq!(last, Some(log.last_event_offset()));
    }
    let pcrs = eventlog::replay(&spec, events.iter().copied().map(Ok)).unwrap();
    for pcr in PcrIndex::all() {
        assert_eq!(
            pcrs.get(pcr, HashAlg::Sha256),
            Some(&tpm.pcr_read(pcr, HashAlg::Sha256).unwrap()),
            "PCR {pcr}"
        );
    }
}

#[test]
fn a_measured_boot_log_replays_to_the_tpm_s_pcrs() {
    let mut tpm = Tpm::new(Direct(common::janus()));
    started(&mut tpm);
    let banks = tpm.pcr_banks().unwrap().active;
    let mut buf = vec![0u8; 64 * 1024];
    let mut final_buf = vec![0u8; 32 * 1024];
    let mut log = EventLog::new(
        &mut buf,
        Some(&mut final_buf),
        banks,
        SpecIdParams::default(),
    )
    .unwrap();
    measured_boot(&mut tpm, &mut log);

    // The OS loader reads the log, then ExitBootServices measures two more events, which
    // reach the OS only through the final events table.
    log.mark_retrieved();
    for a in [
        action::EXIT_BOOT_SERVICES_INVOCATION,
        action::EXIT_BOOT_SERVICES_SUCCEEDED,
    ] {
        log.measure(
            p(5),
            events::EV_EFI_ACTION,
            a.as_bytes(),
            a.as_bytes(),
            |p, d| tpm.pcr_extend(p, d),
        )
        .unwrap();
    }
    let finals = log.final_events().unwrap();
    assert_eq!(u64::from_le_bytes(finals[8..16].try_into().unwrap()), 2);
    check_replay(&mut tpm, &log);
}

#[test]
fn the_same_boot_through_the_tis_driver_and_a_tis_register_file() {
    let mut janus = common::janus();
    let mut dev = MockTis::new(move |cmd: &[u8]| janus.execute(janus::Locality::ZERO, cmd));
    let mut clock = Clock::default();
    let mut tpm = Tpm::new(Tis::new(&mut dev, &mut clock));
    tpm.transport().request_locality().unwrap();
    started(&mut tpm);
    let banks = tpm.pcr_banks().unwrap().active;
    let mut buf = vec![0u8; 16 * 1024];
    let mut log = EventLog::new(&mut buf, None, banks, SpecIdParams::default()).unwrap();
    measured_boot(&mut tpm, &mut log);
    check_replay(&mut tpm, &log);
    tpm.shutdown(StartupType::Clear).unwrap();
    tpm.transport().relinquish_locality();
}
