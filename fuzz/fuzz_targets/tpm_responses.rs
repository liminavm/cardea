// SPDX-License-Identifier: MIT

//! Responses from a hostile TPM: every command's unmarshalling must return, never panic,
//! whatever the device answers.

#![no_main]

use cardea_tpm::hash::{Banks, DigestList, HashAlg};
use cardea_tpm::{PcrIndex, StartupType, Tpm, Transport};
use libfuzzer_sys::fuzz_target;

/// A TPM whose every response is the next length-prefixed chunk of the input.
struct Chunks<'a>(&'a [u8]);

impl Transport for Chunks<'_> {
    type Error = ();

    fn transmit(&mut self, _cmd: &[u8], rsp: &mut [u8]) -> Result<usize, ()> {
        let (&n, rest) = self.0.split_first().ok_or(())?;
        let n = usize::from(n).min(rest.len()).min(rsp.len());
        rsp[..n].copy_from_slice(&rest[..n]);
        self.0 = &rest[n..];
        Ok(n)
    }
}

fuzz_target!(|data: &[u8]| {
    let mut tpm = Tpm::new(Chunks(data));
    let pcr = PcrIndex::literal(0);
    let _ = tpm.startup(StartupType::Clear);
    let _ = tpm.self_test(false);
    let _ = tpm.pcr_banks();
    let _ = tpm.property(0x100);
    let _ = tpm.manufacturer_id();
    let _ = tpm.max_command_response_size();
    let digests = DigestList::hash(Banks::from_bitmap(0x3), b"measured");
    let _ = tpm.pcr_extend(pcr, &digests);
    let _ = tpm.pcr_read(pcr, HashAlg::Sha256);
    let _ = tpm.pcr_read(pcr, HashAlg::Sha1);
    let mut random = [0u8; 32];
    let _ = tpm.get_random(&mut random);
    let mut rsp = [0u8; 64];
    let _ = tpm.submit_command(&[0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x7A], &mut rsp);
    let _ = tpm.shutdown(StartupType::Clear);
});
