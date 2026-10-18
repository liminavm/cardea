// SPDX-License-Identifier: MIT

//! A crypto-agile event log and a final events table from a hostile OS or a corrupted buffer:
//! parsing, iterating and replaying must return, never panic.

#![no_main]

use cardea_tpm::eventlog;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let at = usize::from(split) * rest.len() / 256;
    let (log, table) = rest.split_at(at);
    if let Ok((spec, events)) = eventlog::parse_log(log) {
        let events: Vec<_> = events.collect();
        if let Ok(finals) = eventlog::parse_final_events(table, &spec) {
            for _ in finals {}
        }
        let _ = eventlog::replay(&spec, events);
    }
    if let Ok((spec, events)) = eventlog::parse_log(data) {
        let _ = eventlog::replay(&spec, events);
    }
});
