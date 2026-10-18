// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The 32-byte short directory entry (FAT specification §6) and its date/time encoding.

use crate::Timestamp;

pub(crate) const ENTRY_SIZE: u64 = 32;
pub(crate) const ATTR_VOLUME_ID: u8 = 0x08;
pub(crate) const ATTR_LFN: u8 = 0x0F;
pub(crate) const FREE: u8 = 0xE5;
pub(crate) const END: u8 = 0x00;

#[derive(Clone, Copy)]
pub(crate) struct RawEntry(pub [u8; 32]);

impl RawEntry {
    pub(crate) fn name(&self) -> [u8; 11] {
        let mut n = [0u8; 11];
        n.copy_from_slice(&self.0[..11]);
        n
    }
    pub(crate) fn set_name(&mut self, n: &[u8; 11]) {
        self.0[..11].copy_from_slice(n);
    }
    pub(crate) fn attr(&self) -> u8 {
        self.0[11]
    }
    pub(crate) fn set_attr(&mut self, a: u8) {
        self.0[11] = a;
    }
    pub(crate) fn nt(&self) -> u8 {
        self.0[12]
    }
    pub(crate) fn is_lfn(&self) -> bool {
        self.attr() & 0x3F == ATTR_LFN
    }
    pub(crate) fn is_free(&self) -> bool {
        self.0[0] == FREE
    }
    pub(crate) fn is_end(&self) -> bool {
        self.0[0] == END
    }
    pub(crate) fn is_volume_label(&self) -> bool {
        !self.is_lfn() && self.attr() & ATTR_VOLUME_ID != 0
    }
    pub(crate) fn is_dot(&self) -> bool {
        self.0[0] == b'.'
    }
    pub(crate) fn cluster(&self, fat32: bool) -> u32 {
        let lo = u16::from_le_bytes([self.0[26], self.0[27]]) as u32;
        let hi = if fat32 {
            u16::from_le_bytes([self.0[20], self.0[21]]) as u32
        } else {
            0
        };
        hi << 16 | lo
    }
    pub(crate) fn set_cluster(&mut self, c: u32) {
        self.0[26..28].copy_from_slice(&(c as u16).to_le_bytes());
        self.0[20..22].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
    }
    pub(crate) fn size(&self) -> u32 {
        u32::from_le_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
    pub(crate) fn set_size(&mut self, s: u32) {
        self.0[28..32].copy_from_slice(&s.to_le_bytes());
    }
    pub(crate) fn created(&self) -> Timestamp {
        decode(
            u16::from_le_bytes([self.0[16], self.0[17]]),
            u16::from_le_bytes([self.0[14], self.0[15]]),
            self.0[13],
        )
    }
    pub(crate) fn accessed(&self) -> Timestamp {
        decode(u16::from_le_bytes([self.0[18], self.0[19]]), 0, 0)
    }
    pub(crate) fn modified(&self) -> Timestamp {
        decode(
            u16::from_le_bytes([self.0[24], self.0[25]]),
            u16::from_le_bytes([self.0[22], self.0[23]]),
            0,
        )
    }
    pub(crate) fn set_created(&mut self, t: &Timestamp) {
        let (d, tm, tenth) = encode(t);
        self.0[13] = tenth;
        self.0[14..16].copy_from_slice(&tm.to_le_bytes());
        self.0[16..18].copy_from_slice(&d.to_le_bytes());
    }
    pub(crate) fn set_accessed(&mut self, t: &Timestamp) {
        let (d, _, _) = encode(t);
        self.0[18..20].copy_from_slice(&d.to_le_bytes());
    }
    pub(crate) fn set_modified(&mut self, t: &Timestamp) {
        let (d, tm, _) = encode(t);
        self.0[22..24].copy_from_slice(&tm.to_le_bytes());
        self.0[24..26].copy_from_slice(&d.to_le_bytes());
    }

    /// A fresh short entry stamped with `now` for creation, access and modification.
    pub(crate) fn new(name: &[u8; 11], attr: u8, cluster: u32, now: &Timestamp) -> Self {
        let mut e = RawEntry([0; 32]);
        e.set_name(name);
        e.set_attr(attr);
        e.set_cluster(cluster);
        e.set_created(now);
        e.set_accessed(now);
        e.set_modified(now);
        e
    }
}

/// A FAT date of 0 means "not set"; it decodes to an all-zero timestamp.
fn decode(date: u16, time: u16, tenth: u8) -> Timestamp {
    if date == 0 {
        return Timestamp::default();
    }
    let tenth = if tenth < 200 { tenth as u32 } else { 0 };
    Timestamp {
        year: 1980 + (date >> 9),
        month: ((date >> 5) & 0xF) as u8,
        day: (date & 0x1F) as u8,
        hour: (time >> 11) as u8,
        minute: ((time >> 5) & 0x3F) as u8,
        second: ((time & 0x1F) * 2) as u8 + (tenth / 100) as u8,
        nanosecond: (tenth % 100) * 10_000_000,
    }
}

/// (date, time, creation tenths). Out-of-range years clamp to what FAT can store.
fn encode(t: &Timestamp) -> (u16, u16, u8) {
    if t.year == 0 || t.month == 0 || t.day == 0 {
        return (0, 0, 0);
    }
    let year = t.year.clamp(1980, 2107) - 1980;
    let date = year << 9 | (t.month.min(12) as u16) << 5 | t.day.min(31) as u16;
    let sec = t.second.min(59);
    let time = (t.hour.min(23) as u16) << 11 | (t.minute.min(59) as u16) << 5 | (sec / 2) as u16;
    let tenth = (sec % 2) * 100 + (t.nanosecond.min(999_999_999) / 10_000_000) as u8;
    (date, time, tenth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trip() {
        let t = Timestamp {
            year: 2026,
            month: 10,
            day: 18,
            hour: 15,
            minute: 42,
            second: 37,
            nanosecond: 250_000_000,
        };
        let e = RawEntry::new(b"A          ", 0, 0, &t);
        assert_eq!(e.created(), t);
        let m = e.modified();
        assert_eq!(
            (m.year, m.month, m.day, m.hour, m.minute, m.second),
            (2026, 10, 18, 15, 42, 36)
        );
        let a = e.accessed();
        assert_eq!((a.year, a.month, a.day, a.hour), (2026, 10, 18, 0));
        assert_eq!(RawEntry([0; 32]).created(), Timestamp::default());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every date, time and tenths byte on disk: decoding never panics, and a timestamp
    /// FAT can store (a set date, a second below 60, tenths below 200) survives a round
    /// trip through `encode`.
    #[kani::proof]
    fn timestamps_round_trip() {
        let date: u16 = kani::any();
        let time: u16 = kani::any();
        let tenth: u8 = kani::any();
        let t = decode(date, time, tenth);
        if date == 0 {
            assert_eq!(t, Timestamp::default());
            return;
        }
        assert!(t.year >= 1980 && t.year <= 2107);
        let storable = (1..=12).contains(&t.month)
            && (1..=31).contains(&t.day)
            && t.hour <= 23
            && t.minute <= 59
            && t.second <= 59
            && tenth < 200;
        if storable {
            assert_eq!(encode(&t), (date, time, tenth));
        }
    }
}
