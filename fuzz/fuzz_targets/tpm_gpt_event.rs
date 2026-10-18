// SPDX-License-Identifier: MIT

//! A GPT header and entry array from a hostile disk: the event data must build or be refused,
//! never panic.

#![no_main]

use cardea_tpm::events::gpt_event;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let at = usize::from(split).min(rest.len());
    let (header, entries) = rest.split_at(at);
    let _ = gpt_event(header, entries);
    let _ = gpt_event(rest, &[]);
});
