// SPDX-License-Identifier: MIT

//! `EFI_TIME` from a caller (SetTime) and seconds from a clock (GetTime): both conversions
//! return for any input, a valid time round-trips, and a count round-trips through its time.

#![no_main]

use arbitrary::Arbitrary;
use cardea_time::{Time, UNSPECIFIED_TIMEZONE};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanosecond: u32,
    timezone: i16,
    daylight: u8,
    secs: u64,
}

fuzz_target!(|input: Input| {
    let t = Time {
        year: input.year,
        month: input.month,
        day: input.day,
        hour: input.hour,
        minute: input.minute,
        second: input.second,
        nanosecond: input.nanosecond,
        timezone: input.timezone,
        daylight: input.daylight,
    };
    if let Ok(secs) = t.to_epoch() {
        assert!(t.is_valid());
        let back = Time::from_epoch(secs).expect("a representable time has a date");
        assert_eq!(back.to_epoch(), Ok(secs));
        if t.timezone == UNSPECIFIED_TIMEZONE || t.timezone == 0 {
            assert_eq!((back.year, back.month, back.day), (t.year, t.month, t.day));
            assert_eq!((back.hour, back.minute, back.second), (t.hour, t.minute, t.second));
        }
    }
    if let Some(from_secs) = Time::from_epoch(input.secs) {
        assert!(from_secs.is_valid());
        assert_eq!(from_secs.to_epoch(), Ok(input.secs));
    }
});
