// SPDX-License-Identifier: MIT

//! EFI_TCG2_PROTOCOL as a hostile loader calls it: the caller's event, its capability
//! structure size, its command, and a measured boot over a TPM that answers anything.

#![no_main]

use cardea_tpm::eventlog::SpecIdParams;
use cardea_tpm::hash::Banks;
use cardea_tpm::tcg2::{Capability, Tcg2Event};
use cardea_tpm::{MeasuredBoot, Tpm, Transport};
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
    let Some((&given, rest)) = data.split_first() else {
        return;
    };
    let capability = Capability {
        supported: Banks::from_bitmap(u32::from(given)),
        active: Banks::from_bitmap(u32::from(given >> 4)),
        manufacturer: 0,
        max_command: 4096,
        max_response: 4096,
    };
    let _ = capability.to_bytes(given);
    let _ = Tcg2Event::parse::<()>(rest, given & 1 == 0);
    let (tpm, caller) = rest.split_at(rest.len() / 2);
    let mut log = vec![0u8; 4096];
    let mut table = vec![0u8; 1024];
    let Ok(mut boot) = MeasuredBoot::start(
        Tpm::new(Chunks(tpm)),
        &mut log,
        Some(&mut table),
        SpecIdParams::default(),
    ) else {
        return;
    };
    let flags = u64::from(given);
    let _ = boot.hash_log_extend_event(flags, Some(caller), caller);
    let _ = boot.hash_log_extend_event(flags, None, caller);
    let mut rsp = [0u8; 64];
    let _ = boot.submit_command(caller, &mut rsp);
    let _ = boot.set_active_pcr_banks(u32::from(given));
    let _ = boot.event_log(u32::from(given));
    let _ = boot.measure_image(caller, caller);
    let _ = boot.measure_gpt(caller, tpm);
    let _ = boot.exit_boot_services(given & 2 == 0);
});
