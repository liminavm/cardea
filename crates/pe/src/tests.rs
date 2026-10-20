// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
use std::eprintln;
use std::format;
use std::path::PathBuf;
use std::string::String;
use std::vec;
use std::vec::Vec;

use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::*;

// ---------------------------------------------------------------------------------------------
// Synthetic images

struct Sec {
    name: &'static [u8],
    va: u32,
    vsize: u32,
    file_off: u32,
    raw: Vec<u8>,
    ch: u32,
}

struct Spec {
    machine: u16,
    directories: u32,
    characteristics: u16,
    image_base: u64,
    entry: u32,
    size_of_image: u32,
    section_alignment: u32,
    sections: Vec<Sec>,
    /// (rva, size) of the base relocation directory.
    reloc: Option<(u32, u32)>,
    trailing: Vec<u8>,
    certs: Vec<(u16, u16, Vec<u8>)>,
}

const HEADERS: u32 = 0x400;
const OPT: usize = 0x40 + 4 + 20;

impl Spec {
    fn new() -> Spec {
        Spec {
            machine: MACHINE_AARCH64,
            directories: 16,
            characteristics: 0x0206,
            image_base: 0,
            entry: 0x1000,
            size_of_image: 0x5000,
            section_alignment: 0x1000,
            sections: Vec::new(),
            reloc: None,
            trailing: Vec::new(),
            certs: Vec::new(),
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut end = HEADERS as usize;
        for s in &self.sections {
            end = end.max(s.file_off as usize + s.raw.len());
        }
        let mut f = vec![0u8; end];
        f[0..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        f[0x40..0x44].copy_from_slice(b"PE\0\0");
        let fh = 0x44;
        put16(&mut f, fh, self.machine);
        put16(&mut f, fh + 2, self.sections.len() as u16);
        put16(&mut f, fh + 16, (112 + 8 * self.directories) as u16);
        put16(&mut f, fh + 18, self.characteristics);
        put16(&mut f, OPT, 0x20b);
        put32(&mut f, OPT + 16, self.entry);
        f[OPT + 24..OPT + 32].copy_from_slice(&self.image_base.to_le_bytes());
        put32(&mut f, OPT + 32, self.section_alignment);
        put32(&mut f, OPT + 36, 0x200);
        put32(&mut f, OPT + 56, self.size_of_image);
        put32(&mut f, OPT + 60, HEADERS);
        put32(&mut f, OPT + 64, 0xdead_beef); // CheckSum: must not affect the digest
        put16(&mut f, OPT + 68, SUBSYSTEM_EFI_APPLICATION);
        put16(&mut f, OPT + 70, DLL_CHARACTERISTICS_NX_COMPAT);
        put32(&mut f, OPT + 108, self.directories);
        let dirs = OPT + 112;
        if let Some((rva, size)) = self.reloc {
            put32(&mut f, dirs + 8 * DIRECTORY_BASE_RELOCATION, rva);
            put32(&mut f, dirs + 8 * DIRECTORY_BASE_RELOCATION + 4, size);
        }
        let table = dirs + 8 * self.directories as usize;
        for (i, s) in self.sections.iter().enumerate() {
            let h = table + 40 * i;
            f[h..h + s.name.len()].copy_from_slice(s.name);
            put32(&mut f, h + 8, s.vsize);
            put32(&mut f, h + 12, s.va);
            put32(&mut f, h + 16, s.raw.len() as u32);
            put32(
                &mut f,
                h + 20,
                if s.raw.is_empty() { 0 } else { s.file_off },
            );
            put32(&mut f, h + 36, s.ch);
            let o = s.file_off as usize;
            f[o..o + s.raw.len()].copy_from_slice(&s.raw);
        }
        f.extend_from_slice(&self.trailing);
        if !self.certs.is_empty() {
            while !f.len().is_multiple_of(8) {
                f.push(0);
            }
            let start = f.len();
            for (rev, kind, data) in &self.certs {
                let len = 8 + data.len();
                f.extend_from_slice(&(len as u32).to_le_bytes());
                f.extend_from_slice(&rev.to_le_bytes());
                f.extend_from_slice(&kind.to_le_bytes());
                f.extend_from_slice(data);
                while !f.len().is_multiple_of(8) {
                    f.push(0);
                }
            }
            let size = f.len() - start;
            put32(&mut f, dirs + 8 * DIRECTORY_SECURITY, start as u32);
            put32(&mut f, dirs + 8 * DIRECTORY_SECURITY + 4, size as u32);
        }
        f
    }
}

fn put16(f: &mut [u8], o: usize, v: u16) {
    f[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], o: usize, v: u32) {
    f[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// A relocation block for `page` with the given (type, offset) entries.
fn reloc_block(page: u32, entries: &[(u8, u16)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&page.to_le_bytes());
    b.extend_from_slice(&((8 + 2 * entries.len()) as u32).to_le_bytes());
    for &(kind, off) in entries {
        b.extend_from_slice(&((u16::from(kind) << 12) | off).to_le_bytes());
    }
    b
}

/// An image with its sections out of order both in the table and in the file, a .bss-style
/// tail, and DIR64 relocations against an ImageBase of 0x10000.
fn sample() -> Spec {
    let mut data = pattern(0x300, 7);
    data[0x10..0x18].copy_from_slice(&0x0001_1234u64.to_le_bytes());
    data[0x2f8..0x300].copy_from_slice(&0x0001_3000u64.to_le_bytes());
    let mut relocs = reloc_block(0x3000, &[(10, 0x10), (0, 0), (10, 0x2f8), (0, 0)]);
    relocs.extend(reloc_block(0x1000, &[(10, 0x20)]));
    let mut text = pattern(0x200, 1);
    text[0x20..0x28].copy_from_slice(&0x0001_1000u64.to_le_bytes());
    let reloc_len = relocs.len() as u32;
    let mut s = Spec::new();
    s.image_base = 0x10000;
    s.sections = vec![
        Sec {
            name: b".data",
            va: 0x3000,
            vsize: 0x1800, // zero-filled beyond the 0x300 raw bytes
            file_off: 0x400,
            raw: data,
            ch: 0xC000_0040,
        },
        Sec {
            name: b".text",
            va: 0x1000,
            vsize: 0x1f0, // shorter than the raw data: only 0x1f0 bytes are copied
            file_off: 0x800,
            raw: text,
            ch: 0x6000_0020,
        },
        Sec {
            name: b".reloc",
            va: 0x2000,
            vsize: reloc_len,
            file_off: 0xa00,
            raw: relocs,
            ch: 0x4200_0040,
        },
    ];
    s.reloc = Some((0x2000, reloc_len));
    s.size_of_image = 0x5000;
    s
}

#[test]
fn parses_headers() {
    let f = sample().build();
    let img = PeImage::parse(&f).unwrap();
    assert_eq!(img.machine(), MACHINE_AARCH64);
    assert_eq!(img.subsystem(), SUBSYSTEM_EFI_APPLICATION);
    assert_eq!(img.size_of_image(), 0x5000);
    assert_eq!(img.size_of_headers(), HEADERS);
    assert_eq!(img.section_alignment(), 0x1000);
    assert_eq!(img.file_alignment(), 0x200);
    assert_eq!(img.image_base(), 0x10000);
    assert_eq!(img.address_of_entry_point(), 0x1000);
    assert!(img.nx_compat());
    assert!(!img.relocations_stripped());
    let names: Vec<&[u8]> = img.sections().map(|s| s.name).map(|n| leak(n)).collect();
    assert_eq!(names, [&b".data"[..], b".text", b".reloc"]);
    assert_eq!(
        img.base_relocation_directory().unwrap().address,
        Rva(0x2000)
    );
    assert_eq!(img.security_directory().unwrap().size, 0);
    assert_eq!(img.debug_directory().unwrap().size, 0);
    assert_eq!(img.data_directory(16), None);
}

fn leak(name: [u8; 8]) -> &'static [u8] {
    let n: &'static [u8; 8] = std::boxed::Box::leak(std::boxed::Box::new(name));
    let len = n.iter().position(|&b| b == 0).unwrap_or(8);
    &n[..len]
}

#[test]
fn rejects_other_machines_but_reports_them() {
    let mut s = sample();
    s.machine = 0x8664;
    let f = s.build();
    assert_eq!(
        PeImage::parse(&f).err(),
        Some(Error::UnsupportedMachine(0x8664))
    );
    assert_eq!(machine(&f), Ok(0x8664));
}

#[test]
fn rejects_pe32() {
    let mut f = sample().build();
    put16(&mut f, OPT, 0x10b);
    assert_eq!(
        PeImage::parse(&f).err(),
        Some(Error::UnsupportedFormat(0x10b))
    );
}

#[test]
fn rejects_bad_signatures() {
    let mut f = sample().build();
    f[0] = b'X';
    assert_eq!(PeImage::parse(&f).err(), Some(Error::BadDosSignature));
    let mut f = sample().build();
    f[0x41] = b'X';
    assert_eq!(PeImage::parse(&f).err(), Some(Error::BadPeSignature));
    let mut f = sample().build();
    put32(&mut f, 0x3c, 0xffff_fffe);
    assert_eq!(PeImage::parse(&f).err(), Some(Error::Truncated));
}

#[test]
fn rejects_section_outside_image() {
    let mut s = sample();
    s.sections[0].vsize = 0x3000; // 0x3000 + 0x3000 > SizeOfImage
    assert!(matches!(
        PeImage::parse(&s.build()),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn rejects_raw_data_past_the_file() {
    // A section whose raw data runs past the file: `Truncated`, never a read past the slice
    // in `load` or in the digest.
    let mut s = sample();
    s.sections[1].file_off = 0x800;
    let mut f = s.build();
    let text = OPT + 112 + 8 * 16 + 40; // the second section header
    put32(&mut f, text + 16, 0x1000); // SizeOfRawData
    assert_eq!(PeImage::parse(&f).err(), Some(Error::Truncated));
    put32(&mut f, text + 16, 0x200);
    put32(&mut f, text + 20, 0xffff_ff00); // PointerToRawData
    assert!(matches!(
        PeImage::parse(&f),
        Err(Error::Malformed("section raw data overflows"))
    ));
}

#[test]
fn rejects_zero_section_alignment() {
    let mut s = sample();
    s.section_alignment = 0;
    assert!(matches!(
        PeImage::parse(&s.build()),
        Err(Error::Malformed("SectionAlignment not a power of two"))
    ));
    s.section_alignment = 0x1800;
    assert!(matches!(
        PeImage::parse(&s.build()),
        Err(Error::Malformed("SectionAlignment not a power of two"))
    ));
}

#[test]
fn certificate_table_overlapping_hashed_data_is_an_error() {
    // HashPeImage step 16: with the certificate table larger than what follows the sections,
    // `FileSize < SumOfBytesHashed + CertSize` and the hash fails.
    let mut s = sample();
    s.certs = vec![(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        pattern(0x20, 1),
    )];
    let mut f = s.build();
    let dirs = OPT + 112;
    let start = u32::from_le_bytes(f[dirs + 32..dirs + 36].try_into().unwrap());
    let size = u32::from_le_bytes(f[dirs + 36..dirs + 40].try_into().unwrap());
    // Same end, so `parse` still accepts it; the table now claims the last section's bytes
    // (and more than the 0x100-byte gap between .data and .text could make up for).
    put32(&mut f, dirs + 32, start - 0x200);
    put32(&mut f, dirs + 36, size + 0x200);
    let img = PeImage::parse(&f).unwrap();
    assert_eq!(
        img.authenticode_digest::<Sha256>().err(),
        Some(Error::Malformed("certificate table overlaps hashed data"))
    );
}

#[test]
fn loads_and_relocates() {
    let f = sample().build();
    let img = PeImage::parse(&f).unwrap();
    let mut mem = vec![0xAAu8; 0x6000];
    let base = 0x4000_0000u64;
    let loaded = img.load(&mut mem, base).unwrap();
    assert_eq!(loaded.entry_point, base + 0x1000);
    assert_eq!(loaded.size, 0x5000);
    let delta = base - 0x10000;

    assert_eq!(&mem[..HEADERS as usize], &f[..HEADERS as usize]);
    assert!(mem[HEADERS as usize..0x1000].iter().all(|&b| b == 0));
    // .text: only VirtualSize bytes copied, the rest of the page zero.
    let text = &f[0x800..0xa00];
    assert_eq!(&mem[0x1000..0x1020], &text[..0x20]);
    assert_eq!(
        u64::from_le_bytes(mem[0x1020..0x1028].try_into().unwrap()),
        0x0001_1000 + delta
    );
    assert_eq!(&mem[0x1028..0x11f0], &text[0x28..0x1f0]);
    assert!(mem[0x11f0..0x2000].iter().all(|&b| b == 0));
    // .data: relocated slots, then zero fill up to VirtualSize and beyond.
    assert_eq!(
        u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()),
        0x0001_1234 + delta
    );
    assert_eq!(
        u64::from_le_bytes(mem[0x32f8..0x3300].try_into().unwrap()),
        0x0001_3000 + delta
    );
    assert_eq!(&mem[0x3000..0x3010], &f[0x400..0x410]);
    assert!(mem[0x3300..].iter().all(|&b| b == 0));
}

#[test]
fn load_at_image_base_is_identity() {
    let f = sample().build();
    let img = PeImage::parse(&f).unwrap();
    let mut mem = vec![0u8; 0x5000];
    img.load(&mut mem, 0x10000).unwrap();
    assert_eq!(&mem[0x3010..0x3018], &f[0x410..0x418]);
}

#[test]
fn load_checks_destination() {
    let f = sample().build();
    let img = PeImage::parse(&f).unwrap();
    let mut small = vec![0u8; 0x4fff];
    assert_eq!(
        img.load(&mut small, 0x4000_0000),
        Err(Error::BufferTooSmall { needed: 0x5000 })
    );
    let mut mem = vec![0u8; 0x5000];
    assert_eq!(img.load(&mut mem, 0), Err(Error::BadLoadAddress));
    assert_eq!(img.load(&mut mem, 0x4000_0800), Err(Error::BadLoadAddress));
    assert_eq!(img.load(&mut mem, !0xfffu64), Err(Error::BadLoadAddress));
}

#[test]
fn stripped_images_load_only_at_their_base() {
    let mut s = sample();
    s.characteristics |= FILE_RELOCS_STRIPPED;
    let f = s.build();
    let img = PeImage::parse(&f).unwrap();
    assert!(img.relocations_stripped());
    let mut mem = vec![0u8; 0x5000];
    assert_eq!(
        img.load(&mut mem, 0x2000_0000),
        Err(Error::RelocationsStripped {
            image_base: 0x10000
        })
    );
    img.load(&mut mem, 0x10000).unwrap();
}

#[test]
fn image_without_relocations_is_position_independent() {
    let mut s = sample();
    s.reloc = None;
    let f = s.build();
    let img = PeImage::parse(&f).unwrap();
    assert!(!img.relocations_stripped());
    let mut mem = vec![0u8; 0x5000];
    img.load(&mut mem, 0x2000_0000).unwrap();
    // Nothing fixed up.
    assert_eq!(&mem[0x3010..0x3018], &f[0x410..0x418]);
}

#[test]
fn unsupported_relocation_type_is_an_error() {
    let mut s = sample();
    let relocs = reloc_block(0x3000, &[(3, 0x10)]); // HIGHLOW
    s.sections[2].raw = relocs;
    s.sections[2].vsize = 10;
    s.reloc = Some((0x2000, 10));
    let f = s.build();
    let img = PeImage::parse(&f).unwrap();
    let mut mem = vec![0u8; 0x5000];
    assert_eq!(
        img.load(&mut mem, 0x2000_0000),
        Err(Error::UnsupportedRelocation(3))
    );
}

#[test]
fn relocation_outside_image_is_an_error() {
    let mut s = sample();
    s.sections[2].raw = reloc_block(0x4000, &[(10, 0xffc)]);
    s.sections[2].vsize = 10;
    s.reloc = Some((0x2000, 10));
    let img_bytes = s.build();
    let img = PeImage::parse(&img_bytes).unwrap();
    let mut mem = vec![0u8; 0x5000];
    assert_eq!(img.load(&mut mem, 0x2000_0000), Err(Error::BadRelocation));

    // Block size smaller than its header.
    let mut s = sample();
    let mut block = reloc_block(0x3000, &[]);
    block[4..8].copy_from_slice(&4u32.to_le_bytes());
    s.sections[2].raw = block;
    s.sections[2].vsize = 8;
    s.reloc = Some((0x2000, 8));
    let img_bytes = s.build();
    let img = PeImage::parse(&img_bytes).unwrap();
    assert_eq!(img.load(&mut mem, 0x2000_0000), Err(Error::BadRelocation));
}

#[test]
fn memory_protections_follow_sections() {
    let f = sample().build();
    let img = PeImage::parse(&f).unwrap();
    let ranges: Vec<MemoryProtection> = img.memory_protections().unwrap().collect();
    assert_eq!(
        ranges,
        [
            MemoryProtection {
                rva: Rva(0),
                size: 0x1000,
                writable: false,
                executable: false
            },
            MemoryProtection {
                rva: Rva(0x3000),
                size: 0x2000,
                writable: true,
                executable: false
            },
            MemoryProtection {
                rva: Rva(0x1000),
                size: 0x1000,
                writable: false,
                executable: true
            },
            MemoryProtection {
                rva: Rva(0x2000),
                size: 0x1000,
                writable: false,
                executable: false
            },
        ]
    );
    assert!(ranges[2].read_only() && !ranges[2].no_execute());
    assert!(!ranges[1].read_only() && ranges[1].no_execute());

    let mut s = sample();
    s.section_alignment = 0x200;
    let f = s.build();
    assert!(PeImage::parse(&f).unwrap().memory_protections().is_none());

    // Two sections sharing a page.
    let mut s = sample();
    s.sections[2].va = 0x1200;
    let f = s.build();
    assert!(PeImage::parse(&f).unwrap().memory_protections().is_none());
}

/// The Authenticode byte stream, assembled independently of the implementation.
fn expected_authenticode_stream(f: &[u8], sections_in_file_order: &[(usize, usize)]) -> Vec<u8> {
    let dirs = OPT + 112;
    let mut v = Vec::new();
    v.extend_from_slice(&f[..OPT + 64]);
    v.extend_from_slice(&f[OPT + 68..dirs + 32]);
    v.extend_from_slice(&f[dirs + 40..HEADERS as usize]);
    let mut sum = HEADERS as usize;
    for &(off, len) in sections_in_file_order {
        v.extend_from_slice(&f[off..off + len]);
        sum += len;
    }
    let cert = u32::from_le_bytes(f[dirs + 36..dirs + 40].try_into().unwrap()) as usize;
    v.extend_from_slice(&f[sum..f.len() - cert]);
    v
}

#[test]
fn authenticode_digest_of_synthetic_image() {
    let mut s = sample();
    s.trailing = pattern(0x33, 9);
    s.certs = vec![
        (
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
            pattern(0x45, 3),
        ),
        (
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_EFI_GUID,
            pattern(0x10, 4),
        ),
    ];
    let f = s.build();
    let img = PeImage::parse(&f).unwrap();
    let stream = expected_authenticode_stream(
        &f,
        &[
            (0x400, 0x300),
            (0x800, 0x200),
            (0xa00, s.sections[2].raw.len()),
        ],
    );
    assert_eq!(
        img.authenticode_digest::<Sha256>().unwrap(),
        Sha256::digest(&stream)
    );

    // Neither CheckSum nor the certificate directory entry nor the certificates themselves
    // affect the digest.
    let mut g = f.clone();
    put32(&mut g, OPT + 64, 0);
    let last = g.len() - 1;
    g[last] ^= 0xff;
    let img2 = PeImage::parse(&g).unwrap();
    assert_eq!(
        img.authenticode_digest::<Sha256>().unwrap(),
        img2.authenticode_digest::<Sha256>().unwrap()
    );

    let certs: Vec<Certificate> = img.certificates().map(Result::unwrap).collect();
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].certificate_type, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
    assert_eq!(certs[0].revision, WIN_CERT_REVISION_2_0);
    assert_eq!(certs[0].data, &pattern(0x45, 3)[..]);
    assert_eq!(certs[1].certificate_type, WIN_CERT_TYPE_EFI_GUID);
    assert_eq!(certs[1].data, &pattern(0x10, 4)[..]);
}

#[test]
fn authenticode_without_security_directory() {
    let mut s = sample();
    s.directories = 4;
    s.reloc = None;
    s.trailing = pattern(0x20, 2);
    let f = s.build();
    let img = PeImage::parse(&f).unwrap();
    assert!(img.security_directory().is_none());
    assert_eq!(img.certificates().count(), 0);
    let mut v = Vec::new();
    v.extend_from_slice(&f[..OPT + 64]);
    v.extend_from_slice(&f[OPT + 68..HEADERS as usize]);
    v.extend_from_slice(&f[0x400..0x700]);
    v.extend_from_slice(&f[0x800..0xa00]);
    let rlen = s.sections[2].raw.len();
    v.extend_from_slice(&f[0xa00..0xa00 + rlen]);
    // Trailing data starts at SUM_OF_BYTES_HASHED, not at the end of the last section: the
    // 0x100-byte gap between .data and .text in the file shifts it (edk2's HashPeImage step 16).
    v.extend_from_slice(&f[HEADERS as usize + 0x300 + 0x200 + rlen..]);
    assert_eq!(
        img.authenticode_digest::<Sha256>().unwrap(),
        Sha256::digest(&v)
    );
}

#[test]
fn bad_certificate_length_is_reported() {
    let mut s = sample();
    s.certs = vec![(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        pattern(8, 1),
    )];
    let mut f = s.build();
    let start = f.len() - 16;
    put32(&mut f, start, 0x1000);
    let img = PeImage::parse(&f).unwrap();
    let mut it = img.certificates();
    assert!(matches!(it.next(), Some(Err(Error::Malformed(_)))));
    assert!(it.next().is_none());
}

/// Deterministic xorshift for the corruption sweep.
fn rng(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn exercise(f: &[u8]) {
    let _ = machine(f);
    if let Ok(img) = PeImage::parse(f) {
        let mut mem = vec![0u8; img.size_of_image() as usize];
        let _ = img.load(&mut mem, 0x4000_0000);
        let _ = img.authenticode_digest::<Sha256>();
        for c in img.certificates() {
            let _ = c;
        }
        if let Some(p) = img.memory_protections() {
            for r in p {
                let _ = r;
            }
        }
    }
}

#[test]
fn hostile_input_never_panics() {
    let mut s = sample();
    s.certs = vec![(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        pattern(0x20, 1),
    )];
    let f = s.build();
    for len in 0..f.len() {
        exercise(&f[..len]);
    }
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..20000 {
        let mut g = f.clone();
        for _ in 0..1 + rng(&mut state) % 4 {
            // Bias towards the headers and the relocation table, where the parsing happens.
            let pos = if rng(&mut state).is_multiple_of(4) {
                rng(&mut state) as usize % g.len()
            } else if rng(&mut state).is_multiple_of(2) {
                rng(&mut state) as usize % 0x200
            } else {
                0xa00 + rng(&mut state) as usize % 0x20
            };
            g[pos] = rng(&mut state) as u8;
        }
        exercise(&g);
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures: real Fedora 44 aarch64 binaries, found through $CARDEA_FIXTURES/pe.

/// A fixture, or a loud failure: these tests are `#[ignore]`d, so whoever runs them asked
/// for the fixtures and must not get a vacuous pass.
fn fixture(name: &str) -> Vec<u8> {
    let dir = std::env::var_os("CARDEA_FIXTURES")
        .expect("CARDEA_FIXTURES must name the directory holding pe/*.efi");
    let path: PathBuf = [dir.into(), PathBuf::from("pe"), PathBuf::from(name)]
        .iter()
        .collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Expected {
    name: &'static str,
    /// Cross-checked with `osslsigncode verify` ("Calculated message digest").
    sha256: &'static str,
    /// From an independent Python implementation of edk2's HashPeImage (self-consistency).
    sha1: &'static str,
    sha384: &'static str,
    sha512: &'static str,
}

const EXPECTED: &[Expected] = &[
    Expected {
        name: "shimaa64.efi",
        sha256: "b133efe85567e402e1aae1fd5ac11ec2f74d82bd4cacbd1a860522092b5b11cb",
        sha1: "bfcad5667d3c54085991f003ef5ea24d718c42cb",
        sha384: "15a6bb7b85c74ef5e6d55f10b364cf87c9fa86683eb59a2ae64d6c869d760faef0611d777bde7d5acb7c40f95ff95247",
        sha512: "74d85c09f06ad4e4e927f184a2eae5c2d97a2db8c3952ca034330c08976f54cbae9fb450223b9517f410579c38325b5a114827e6e3444bec961bf1b8493d71b4",
    },
    Expected {
        name: "grubaa64.efi",
        sha256: "a08c88ca88d36758a8c3b28221d02f2d73ed07254d129f95436d2b41f9de56da",
        sha1: "3a0d15381fcb4bf52403a9cc8bff03d0f1624c2d",
        sha384: "b4cd5c7ab45bb1459c4a01424d27cdd395689bc3338526eb2305288945f9a354acaac69789a35dd80a6fee3fa59dddbc",
        sha512: "758667c287179683dd4f179a177e284d6ec21da8a743f70819e61bfb9c44e94498f0f13cb81730aabee8e96ae29e2b6572ca525a2f06e0d1802a48cf2353b2d4",
    },
    Expected {
        name: "mmaa64.efi",
        sha256: "e156d65747e3f63ce2b5647cee595c586e0e0a55064e8a94ad1aade3b832985c",
        sha1: "5fcc83e3b66d989e0043a592a4205917c13cb303",
        sha384: "17b58bcd7211ec82b3ee5b52288c1266f14dd67d0e18e81d213e80da5d7a8872f42bfc69db2126b86ca4ad95dfcadaa1",
        sha512: "65f482e48ac925a5ae84d3c805888cd94919ae4a4a0dfaa99bf0d29b5712b25da02200dd5e3a5c7a2537a90a19fc4f9138b564514820bfc764fd63be34c5ac9e",
    },
];

#[ignore = "needs CARDEA_FIXTURES=<dir> holding pe/*.efi and f44-efi.vars; run with `cargo test -- --ignored`"]
#[test]
fn fixture_authenticode_digests() {
    for e in EXPECTED {
        let f = fixture(e.name);
        let img = PeImage::parse(&f).unwrap();
        assert_eq!(
            hex(&img.authenticode_digest::<Sha256>().unwrap()),
            e.sha256,
            "{}",
            e.name
        );
        assert_eq!(
            hex(&img.authenticode_digest::<sha1::Sha1>().unwrap()),
            e.sha1,
            "{}",
            e.name
        );
        assert_eq!(
            hex(&img.authenticode_digest::<Sha384>().unwrap()),
            e.sha384,
            "{}",
            e.name
        );
        assert_eq!(
            hex(&img.authenticode_digest::<Sha512>().unwrap()),
            e.sha512,
            "{}",
            e.name
        );
    }
}

#[ignore = "needs CARDEA_FIXTURES=<dir> holding pe/*.efi and f44-efi.vars; run with `cargo test -- --ignored`"]
#[test]
fn fixture_certificates() {
    for e in EXPECTED {
        let f = fixture(e.name);
        let img = PeImage::parse(&f).unwrap();
        let certs: Vec<Certificate> = img.certificates().map(Result::unwrap).collect();
        assert!(!certs.is_empty(), "{} is signed", e.name);
        for c in &certs {
            eprintln!(
                "{}: WIN_CERTIFICATE rev {:#x} type {:#x} {} bytes",
                e.name,
                c.revision,
                c.certificate_type,
                c.data.len()
            );
            assert_eq!(c.revision, WIN_CERT_REVISION_2_0);
            assert_eq!(c.certificate_type, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
            // A DER SEQUENCE: the PKCS#7 ContentInfo.
            assert_eq!(c.data[0], 0x30);
        }
    }
}

#[ignore = "needs CARDEA_FIXTURES=<dir> holding pe/*.efi and f44-efi.vars; run with `cargo test -- --ignored`"]
#[test]
fn fixture_headers_and_load() {
    for e in EXPECTED {
        let f = fixture(e.name);
        let img = PeImage::parse(&f).unwrap();
        eprintln!(
            "{}: subsystem {} entry {:#x} base {:#x} image {:#x} headers {:#x} nx {} sections {}",
            e.name,
            img.subsystem(),
            img.address_of_entry_point(),
            img.image_base(),
            img.size_of_image(),
            img.size_of_headers(),
            img.nx_compat(),
            img.number_of_sections()
        );
        assert_eq!(img.subsystem(), SUBSYSTEM_EFI_APPLICATION);
        assert!(!img.relocations_stripped());

        let base = 0x8000_0000u64;
        let mut mem = vec![0u8; img.size_of_image() as usize];
        let loaded = img.load(&mut mem, base).unwrap();
        assert_eq!(
            loaded.entry_point,
            base + u64::from(img.address_of_entry_point())
        );

        // Every DIR64 target moved by exactly the load delta; everything else matches the file.
        let delta = base - img.image_base();
        let mut fixed = vec![false; mem.len()];
        if let Some(dir) = img.base_relocation_directory() {
            let mut reference = vec![0u8; mem.len()];
            for s in img.sections() {
                let n = s.copy_size() as usize;
                let src = s.pointer_to_raw_data.0 as usize;
                reference[s.virtual_address.0 as usize..][..n].copy_from_slice(&f[src..src + n]);
            }
            let (start, end) = (dir.address.0 as usize, (dir.address.0 + dir.size) as usize);
            let mut b = start;
            let mut count = 0;
            while b < end {
                let page = u32::from_le_bytes(reference[b..b + 4].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(reference[b + 4..b + 8].try_into().unwrap()) as usize;
                for i in 0..(size - 8) / 2 {
                    let entry = u16::from_le_bytes(
                        reference[b + 8 + 2 * i..b + 10 + 2 * i].try_into().unwrap(),
                    );
                    if entry >> 12 == 10 {
                        let t = page + usize::from(entry & 0xfff);
                        let orig = u64::from_le_bytes(reference[t..t + 8].try_into().unwrap());
                        let now = u64::from_le_bytes(mem[t..t + 8].try_into().unwrap());
                        assert_eq!(now, orig.wrapping_add(delta));
                        fixed[t..t + 8].fill(true);
                        count += 1;
                    }
                }
                b += size;
            }
            eprintln!("{}: {count} DIR64 relocations applied", e.name);
            for (i, (&m, &r)) in mem.iter().zip(reference.iter()).enumerate() {
                if i >= img.size_of_headers() as usize && !fixed[i] {
                    assert_eq!(m, r, "{} byte {i:#x}", e.name);
                }
            }
        }

        let ranges: Vec<MemoryProtection> = img.memory_protections().unwrap().collect();
        assert_eq!(
            ranges.len(),
            1 + img.sections().filter(|s| s.loaded_size() > 0).count()
        );
        assert!(ranges.iter().any(|r| r.executable && r.read_only()));
        assert!(ranges.iter().any(|r| r.writable && r.no_execute()));
    }
}

#[test]
fn a_linux_kernel_is_recognised_by_its_boot_header() {
    let mut kernel = vec![0u8; 0x40];
    kernel[..2].copy_from_slice(b"MZ");
    kernel[0x38..0x3c].copy_from_slice(b"ARM\x64");
    assert!(is_linux_arm64(&kernel));
    let mut other = kernel.clone();
    other[0x38..0x3c].copy_from_slice(&[0; 4]);
    assert!(!is_linux_arm64(&other));
    assert!(!is_linux_arm64(&kernel[..0x3a]));
}

#[test]
fn a_compressed_zboot_kernel_is_recognised_too() {
    let mut zboot = vec![0u8; 0x40];
    zboot[..2].copy_from_slice(b"MZ");
    zboot[4..8].copy_from_slice(b"zimg");
    zboot[0x38..0x3c].copy_from_slice(&[0xcd, 0x23, 0x82, 0x81]);
    assert!(is_linux_arm64(&zboot));
}
