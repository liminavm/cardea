// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! End to end against janus, the TPM engine behind libkrun's TIS device: the commands a
//! firmware sends. The measured boot itself is `tests/measured_boot.rs`.

mod common;

use cardea_tpm::hash::{Banks, DigestList, HashAlg};
use cardea_tpm::rc::ResponseCode;
use cardea_tpm::{PcrIndex, StartupType, Tpm, TpmError, Transport};
use common::Direct;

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
