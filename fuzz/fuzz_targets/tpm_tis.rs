// SPDX-License-Identifier: MIT

//! The TIS driver against a register file whose TPM answers anything and may have any of the
//! mock's faults: every transaction must return, never panic or spin.

#![no_main]

use cardea_tpm::Transport;
use cardea_tpm::mock::{Backend, Clock, Faults, MockTis};
use cardea_tpm::tis::Tis;
use libfuzzer_sys::fuzz_target;

/// Answers each command with the next length-prefixed chunk of the input.
struct Replies(Vec<Vec<u8>>);

impl Backend for Replies {
    fn execute(&mut self, _cmd: &[u8]) -> Vec<u8> {
        self.0.pop().unwrap_or_default()
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&f, mut rest)) = data.split_first() else {
        return;
    };
    let mut replies = Vec::new();
    while let Some((&n, tail)) = rest.split_first() {
        let n = usize::from(n).min(tail.len());
        replies.push(tail[..n].to_vec());
        rest = &tail[n..];
    }
    replies.reverse();
    let command = replies.pop().unwrap_or_default();
    let mut dev = MockTis::new(Replies(replies));
    dev.faults = Faults {
        absent: f & 1 != 0,
        never_grant: f & 2 != 0,
        never_respond: f & 4 != 0,
        short_response: f & 8 != 0,
    };
    dev.burst = usize::from(f >> 4) + 1;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    let _ = tis.is_present();
    let _ = tis.did_vid();
    let _ = tis.interface_capability();
    let _ = tis.request_locality();
    let mut rsp = [0u8; 64];
    let _ = tis.transmit(&command, &mut rsp);
    let _ = tis.transmit(&[0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x7A], &mut rsp);
    tis.relinquish_locality();
});
