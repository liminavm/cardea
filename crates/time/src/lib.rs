// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! `EFI_TIME` (UEFI 2.10 §8.3) and the seconds-since-1970 a real-time clock counts: the
//! conversion both ways, and the validation SetTime owes before it trusts a caller's fields.

#![no_std]

/// `EFI_TIME`'s fields, without the padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    /// Minutes from UTC, `localtime = UTC - timezone`; or `UNSPECIFIED_TIMEZONE`.
    pub timezone: i16,
    pub daylight: u8,
}

pub const UNSPECIFIED_TIMEZONE: i16 = 0x07ff;
pub const ADJUST_DAYLIGHT: u8 = 0x01;
pub const IN_DAYLIGHT: u8 = 0x02;

/// The range `EFI_TIME` can express (§8.3: Year 1900..=9999), as seconds from 1970.
const MIN_YEAR: u16 = 1900;
const MAX_YEAR: u16 = 9999;
/// 1900-01-01T00:00:00 UTC is 25567 days before the epoch.
const MIN_EPOCH: i64 = -25567 * 86400;
/// 9999-12-31T23:59:59 UTC.
const MAX_EPOCH: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A field outside the range §8.3 allows (a day the month does not have, a 61st second, a
    /// time zone no clock keeps).
    InvalidField,
    /// A valid time the counter cannot hold (before 1970, or past its width).
    Unrepresentable,
}

const fn is_leap(y: u16) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

/// Days in a month, for a year.
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

impl Time {
    /// Whether every field is one §8.3 allows. The pad bytes are not fields.
    pub fn is_valid(&self) -> bool {
        (MIN_YEAR..=MAX_YEAR).contains(&self.year)
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour <= 23
            && self.minute <= 59
            && self.second <= 59
            && self.nanosecond <= 999_999_999
            && (self.timezone == UNSPECIFIED_TIMEZONE || (-1440..=1440).contains(&self.timezone))
            && self.daylight & !(ADJUST_DAYLIGHT | IN_DAYLIGHT) == 0
    }

    /// The civil date and time for `secs` after 1970-01-01T00:00:00, in UTC with the time zone
    /// unspecified; `None` past the year 9999.
    pub fn from_epoch(secs: u64) -> Option<Time> {
        let secs = i64::try_from(secs).ok()?;
        Self::from_signed_epoch(secs)
    }

    fn from_signed_epoch(secs: i64) -> Option<Time> {
        if !(MIN_EPOCH..=MAX_EPOCH).contains(&secs) {
            return None;
        }
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (year, month, day) = civil_from_days(days);
        Some(Time {
            year: u16::try_from(year).ok()?,
            month,
            day,
            hour: (rem / 3600) as u8,
            minute: (rem % 3600 / 60) as u8,
            second: (rem % 60) as u8,
            nanosecond: 0,
            timezone: UNSPECIFIED_TIMEZONE,
            daylight: 0,
        })
    }

    /// Seconds after 1970-01-01T00:00:00 UTC for a valid time, applying its time zone; times
    /// before 1970 are `Unrepresentable` for an unsigned counter.
    pub fn to_epoch(&self) -> Result<u64, Error> {
        if !self.is_valid() {
            return Err(Error::InvalidField);
        }
        let days = days_from_civil(self.year as i64, self.month, self.day);
        let mut secs =
            days * 86400 + self.hour as i64 * 3600 + self.minute as i64 * 60 + self.second as i64;
        if self.timezone != UNSPECIFIED_TIMEZONE {
            // localtime = UTC - timezone, so UTC = localtime + timezone.
            secs += self.timezone as i64 * 60;
        }
        u64::try_from(secs).map_err(|_| Error::Unrepresentable)
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u8, d: u8) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The date for days since 1970-01-01 (the inverse of `days_from_civil`).
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Time {
        Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond: 0,
            timezone: UNSPECIFIED_TIMEZONE,
            daylight: 0,
        }
    }

    #[test]
    fn known_instants() {
        assert_eq!(Time::from_epoch(0), Some(utc(1970, 1, 1, 0, 0, 0)));
        assert_eq!(utc(1970, 1, 1, 0, 0, 0).to_epoch(), Ok(0));
        assert_eq!(
            Time::from_epoch(951_782_400),
            Some(utc(2000, 2, 29, 0, 0, 0))
        );
        assert_eq!(utc(2000, 2, 29, 0, 0, 0).to_epoch(), Ok(951_782_400));
        assert_eq!(
            Time::from_epoch(u32::MAX as u64),
            Some(utc(2106, 2, 7, 6, 28, 15))
        );
        assert_eq!(utc(2026, 10, 18, 12, 34, 56).to_epoch(), Ok(1_792_326_896));
        assert_eq!(
            Time::from_epoch(MAX_EPOCH as u64),
            Some(utc(9999, 12, 31, 23, 59, 59))
        );
        assert_eq!(Time::from_epoch(MAX_EPOCH as u64 + 1), None);
        assert_eq!(Time::from_epoch(u64::MAX), None);
    }

    #[test]
    fn round_trips_every_day_boundary_for_a_long_while() {
        let mut secs = 0u64;
        while secs < 5_000_000_000 {
            let t = Time::from_epoch(secs).unwrap();
            assert!(t.is_valid(), "{t:?}");
            assert_eq!(t.to_epoch(), Ok(secs));
            secs += 86400 - 1;
        }
    }

    #[test]
    fn invalid_fields_are_refused() {
        assert_eq!(
            utc(2026, 2, 29, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2024, 2, 30, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 4, 31, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 13, 1, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 0, 1, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 1, 0, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 1, 1, 24, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 1, 1, 0, 60, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(2026, 1, 1, 0, 0, 60).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(1899, 12, 31, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        assert_eq!(
            utc(10000, 1, 1, 0, 0, 0).to_epoch(),
            Err(Error::InvalidField)
        );
        let mut t = utc(2026, 1, 1, 0, 0, 0);
        t.nanosecond = 1_000_000_000;
        assert_eq!(t.to_epoch(), Err(Error::InvalidField));
        t.nanosecond = 999_999_999;
        assert!(t.to_epoch().is_ok());
        t.timezone = 1441;
        assert_eq!(t.to_epoch(), Err(Error::InvalidField));
        t.timezone = -1441;
        assert_eq!(t.to_epoch(), Err(Error::InvalidField));
        t.timezone = 0;
        t.daylight = 4;
        assert_eq!(t.to_epoch(), Err(Error::InvalidField));
    }

    #[test]
    fn before_the_epoch_is_valid_but_unrepresentable() {
        assert_eq!(
            utc(1969, 12, 31, 23, 59, 59).to_epoch(),
            Err(Error::Unrepresentable)
        );
        assert!(utc(1969, 12, 31, 23, 59, 59).is_valid());
    }

    #[test]
    fn the_time_zone_is_applied() {
        let mut t = utc(1970, 1, 1, 1, 0, 0);
        t.timezone = 0;
        assert_eq!(t.to_epoch(), Ok(3600));
        // UTC-3 (Brasília) is spelled +180: local 01:00 is 04:00 UTC.
        t.timezone = 180;
        assert_eq!(t.to_epoch(), Ok(4 * 3600));
        t.timezone = -120;
        assert_eq!(t.to_epoch(), Err(Error::Unrepresentable));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Every counter value up to the PL031's width converts to a valid time that converts
    /// back to the same count.
    #[kani::proof]
    fn pl031_seconds_round_trip() {
        let secs: u32 = kani::any();
        let t = Time::from_epoch(secs as u64).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.to_epoch(), Ok(secs as u64));
    }

    /// `to_epoch` returns for every field value: no overflow, no slice index.
    #[kani::proof]
    fn to_epoch_never_panics() {
        let t = Time {
            year: kani::any(),
            month: kani::any(),
            day: kani::any(),
            hour: kani::any(),
            minute: kani::any(),
            second: kani::any(),
            nanosecond: kani::any(),
            timezone: kani::any(),
            daylight: kani::any(),
        };
        let _ = t.to_epoch();
    }
}
