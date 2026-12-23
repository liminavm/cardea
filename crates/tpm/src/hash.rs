// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! PCR bank hash algorithms, digests and digest lists.
//!
//! Algorithm identifiers are `TPM_ALG_ID` (TPM 2.0 Library Part 2 §6.3); the bank bitmap is
//! `EFI_TCG2_EVENT_ALGORITHM_BITMAP` (`MdePkg/Include/Protocol/Tcg2Protocol.h`), which is what
//! `EFI_TCG2_PROTOCOL.GetActivePcrBanks` reports. SM3 is not implemented: a TPM with an active
//! SM3 bank is reported as such by [`crate::PcrBanks`] and the firmware decides what to do.

use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

/// A hash algorithm this crate can compute, and therefore a PCR bank it can extend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// The largest digest of any [`HashAlg`].
pub const MAX_DIGEST_SIZE: usize = 64;

/// `TPM_ALG_SM3_256`, which this crate recognises but does not compute.
pub const TPM_ALG_SM3_256: u16 = 0x0012;
/// `EFI_TCG2_BOOT_HASH_ALG_SM3_256`.
pub const EFI_TCG2_BOOT_HASH_ALG_SM3_256: u32 = 0x10;

impl HashAlg {
    /// Every algorithm, in `TPM_ALG_ID` order: the order banks appear in digest lists and in
    /// the Spec ID event, as edk2 builds them.
    pub const ALL: [HashAlg; 4] = [
        HashAlg::Sha1,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ];

    /// The `TPM_ALG_ID`.
    pub const fn id(self) -> u16 {
        match self {
            HashAlg::Sha1 => 0x0004,
            HashAlg::Sha256 => 0x000B,
            HashAlg::Sha384 => 0x000C,
            HashAlg::Sha512 => 0x000D,
        }
    }

    pub const fn from_id(id: u16) -> Option<HashAlg> {
        match id {
            0x0004 => Some(HashAlg::Sha1),
            0x000B => Some(HashAlg::Sha256),
            0x000C => Some(HashAlg::Sha384),
            0x000D => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    pub const fn digest_size(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    /// The algorithm's `EFI_TCG2_BOOT_HASH_ALG_*` bit.
    pub const fn efi_bit(self) -> u32 {
        match self {
            HashAlg::Sha1 => 0x1,
            HashAlg::Sha256 => 0x2,
            HashAlg::Sha384 => 0x4,
            HashAlg::Sha512 => 0x8,
        }
    }

    /// The digest of `data`.
    pub fn digest(self, data: &[u8]) -> Digest {
        let mut h = Hasher::new(self);
        h.update(data);
        h.finalize()
    }
}

/// A digest, tagged with the algorithm that made it so that its length cannot disagree with it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest {
    alg: HashAlg,
    bytes: [u8; MAX_DIGEST_SIZE],
}

impl Digest {
    /// The all-zero digest, which `EV_NO_ACTION` events carry and PCRs 0-16 and 23 start at.
    pub const fn zero(alg: HashAlg) -> Digest {
        Digest {
            alg,
            bytes: [0; MAX_DIGEST_SIZE],
        }
    }

    /// A digest from its bytes; `None` unless `bytes` is exactly `alg`'s digest size.
    pub fn from_bytes(alg: HashAlg, bytes: &[u8]) -> Option<Digest> {
        if bytes.len() != alg.digest_size() {
            return None;
        }
        let mut d = Digest::zero(alg);
        d.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(d)
    }

    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.alg.digest_size()]
    }

    /// The value a PCR holding `self` takes when `measurement` is extended into it:
    /// `H(self || measurement)` (Part 1 §17.2).
    pub fn extend(&self, measurement: &Digest) -> Digest {
        let mut h = Hasher::new(self.alg);
        h.update(self.as_bytes());
        h.update(measurement.as_bytes());
        h.finalize()
    }
}

impl core::fmt::Debug for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}:", self.alg)?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// One algorithm's running hash.
#[derive(Clone)]
pub enum Hasher {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    pub fn new(alg: HashAlg) -> Hasher {
        match alg {
            HashAlg::Sha1 => Hasher::Sha1(Sha1::new()),
            HashAlg::Sha256 => Hasher::Sha256(Sha256::new()),
            HashAlg::Sha384 => Hasher::Sha384(Sha384::new()),
            HashAlg::Sha512 => Hasher::Sha512(Sha512::new()),
        }
    }

    pub fn alg(&self) -> HashAlg {
        match self {
            Hasher::Sha1(_) => HashAlg::Sha1,
            Hasher::Sha256(_) => HashAlg::Sha256,
            Hasher::Sha384(_) => HashAlg::Sha384,
            Hasher::Sha512(_) => HashAlg::Sha512,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finalize(self) -> Digest {
        let alg = self.alg();
        let mut d = Digest::zero(alg);
        let n = alg.digest_size();
        match self {
            Hasher::Sha1(h) => d.bytes[..n].copy_from_slice(&h.finalize()),
            Hasher::Sha256(h) => d.bytes[..n].copy_from_slice(&h.finalize()),
            Hasher::Sha384(h) => d.bytes[..n].copy_from_slice(&h.finalize()),
            Hasher::Sha512(h) => d.bytes[..n].copy_from_slice(&h.finalize()),
        }
        d
    }
}

/// A set of PCR banks, as an `EFI_TCG2_EVENT_ALGORITHM_BITMAP` restricted to the algorithms
/// this crate computes.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Banks(u32);

impl Banks {
    pub const fn empty() -> Banks {
        Banks(0)
    }

    /// The banks of `bitmap` that this crate can hash; other bits (SM3, reserved) are dropped.
    pub const fn from_bitmap(bitmap: u32) -> Banks {
        Banks(bitmap & 0xF)
    }

    pub const fn bitmap(self) -> u32 {
        self.0
    }

    pub const fn contains(self, alg: HashAlg) -> bool {
        self.0 & alg.efi_bit() != 0
    }

    pub fn insert(&mut self, alg: HashAlg) {
        self.0 |= alg.efi_bit();
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// The banks, in `TPM_ALG_ID` order.
    pub fn iter(self) -> impl Iterator<Item = HashAlg> {
        HashAlg::ALL.into_iter().filter(move |a| self.contains(*a))
    }
}

impl FromIterator<HashAlg> for Banks {
    fn from_iter<I: IntoIterator<Item = HashAlg>>(iter: I) -> Banks {
        let mut b = Banks::empty();
        for a in iter {
            b.insert(a);
        }
        b
    }
}

impl core::fmt::Debug for Banks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// A `TPML_DIGEST_VALUES`: at most one digest per algorithm, kept in `TPM_ALG_ID` order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DigestList {
    len: usize,
    digests: [Digest; 4],
}

impl Default for DigestList {
    fn default() -> DigestList {
        DigestList::new()
    }
}

impl DigestList {
    pub const fn new() -> DigestList {
        DigestList {
            len: 0,
            digests: [Digest::zero(HashAlg::Sha1); 4],
        }
    }

    /// The all-zero digest for every bank in `banks`, which `EV_NO_ACTION` events carry
    /// (PC Client PFP §10.4.5).
    pub fn zeros(banks: Banks) -> DigestList {
        let mut l = DigestList::new();
        for alg in banks.iter() {
            l.set(Digest::zero(alg));
        }
        l
    }

    /// The digest of `data` in every bank of `banks`.
    pub fn hash(banks: Banks, data: &[u8]) -> DigestList {
        let mut h = MultiHasher::new(banks);
        h.update(data);
        h.finalize()
    }

    /// Adds `d`, replacing a digest of the same algorithm.
    pub fn set(&mut self, d: Digest) {
        if let Some(slot) = self.digests[..self.len]
            .iter_mut()
            .find(|e| e.alg() == d.alg())
        {
            *slot = d;
            return;
        }
        // Four algorithms, at most one digest each: there is always room.
        let at = self.digests[..self.len]
            .iter()
            .position(|e| e.alg() > d.alg())
            .unwrap_or(self.len);
        self.digests.copy_within(at..self.len, at + 1);
        self.digests[at] = d;
        self.len += 1;
    }

    pub fn get(&self, alg: HashAlg) -> Option<&Digest> {
        self.as_slice().iter().find(|d| d.alg() == alg)
    }

    pub fn as_slice(&self) -> &[Digest] {
        &self.digests[..self.len]
    }

    pub fn iter(&self) -> impl Iterator<Item = &Digest> {
        self.as_slice().iter()
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The banks the list has a digest for.
    #[expect(
        clippy::disallowed_methods,
        reason = "collects into `Banks`, a bitmap: nothing is allocated"
    )]
    pub fn banks(&self) -> Banks {
        self.iter().map(Digest::alg).collect()
    }

    /// The list restricted to `banks`.
    pub fn filtered(&self, banks: Banks) -> DigestList {
        let mut l = DigestList::new();
        for d in self.iter().filter(|d| banks.contains(d.alg())) {
            l.set(*d);
        }
        l
    }
}

impl core::fmt::Debug for DigestList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// The running hash of one stream of data in several banks at once. Feed it piecewise when the
/// measured bytes are not contiguous (a PE image's Authenticode ranges, for instance).
#[derive(Clone)]
pub struct MultiHasher {
    hashers: [Option<Hasher>; 4],
}

impl MultiHasher {
    pub fn new(banks: Banks) -> MultiHasher {
        MultiHasher {
            hashers: HashAlg::ALL.map(|a| banks.contains(a).then(|| Hasher::new(a))),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        for h in self.hashers.iter_mut().flatten() {
            h.update(data);
        }
    }

    pub fn finalize(self) -> DigestList {
        let mut l = DigestList::new();
        for h in self.hashers.into_iter().flatten() {
            l.set(h.finalize());
        }
        l
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn known_answers_for_abc() {
        // FIPS 180-4 example vectors.
        let cases = [
            (HashAlg::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                HashAlg::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                HashAlg::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                HashAlg::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ];
        for (alg, want) in cases {
            let want: alloc::string::String = want.split_whitespace().collect();
            assert_eq!(alg.digest(b"abc").as_bytes(), hex(&want), "{alg:?}");
        }
    }

    #[test]
    fn piecewise_hashing_matches_one_shot() {
        let banks = Banks::from_bitmap(0xF);
        let mut h = MultiHasher::new(banks);
        h.update(b"hello, ");
        h.update(b"world");
        assert_eq!(h.finalize(), DigestList::hash(banks, b"hello, world"));
    }

    #[test]
    fn digest_lists_stay_in_algorithm_order_and_unique() {
        let mut l = DigestList::new();
        l.set(Digest::zero(HashAlg::Sha512));
        l.set(Digest::zero(HashAlg::Sha1));
        l.set(HashAlg::Sha256.digest(b"x"));
        l.set(HashAlg::Sha1.digest(b"y"));
        let algs: alloc::vec::Vec<_> = l.iter().map(Digest::alg).collect();
        assert_eq!(algs, [HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha512]);
        assert_eq!(l.get(HashAlg::Sha1), Some(&HashAlg::Sha1.digest(b"y")));
        assert_eq!(
            l.filtered(Banks::from_bitmap(0x2)).banks(),
            Banks::from_bitmap(0x2)
        );
    }

    #[test]
    fn banks_drop_what_cannot_be_hashed() {
        let b = Banks::from_bitmap(0x12);
        assert_eq!(b.bitmap(), 0x2);
        assert_eq!(b.iter().collect::<alloc::vec::Vec<_>>(), [HashAlg::Sha256]);
        assert!(Digest::from_bytes(HashAlg::Sha256, &[0; 20]).is_none());
    }
}
