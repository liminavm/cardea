// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Authenticode image digests and the attribute certificate table.
//!
//! The digest covers, in order (PE/COFF "Windows Authenticode Portable Executable Signature
//! Format", "Calculating the PE Image Hash"): the headers up to `SizeOfHeaders` minus the
//! `CheckSum` field and the certificate-table data directory entry; each section's raw data in
//! ascending `PointerToRawData` order; then any bytes after the sections except the trailing
//! certificate table. This is byte-for-byte edk2's `HashPeImage`
//! (`SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c`), which is also what
//! the TCG2 driver measures into PCR 4 for EFI applications.
//!
//! The certificate table is a sequence of `WIN_CERTIFICATE` structures, each padded to 8 bytes
//! (PE/COFF "The Attribute Certificate Table"); its directory address is a file offset.

use crate::digest::{Digest, Output};
use crate::{DIRECTORY_SECURITY, Error, FileOffset, PeImage, Section, read_u16, read_u32};

/// `WIN_CERT_REVISION_2_0`.
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`: an Authenticode PKCS#7 SignedData blob.
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// `WIN_CERT_TYPE_EFI_PKCS115`.
pub const WIN_CERT_TYPE_EFI_PKCS115: u16 = 0x0EF0;
/// `WIN_CERT_TYPE_EFI_GUID`.
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

pub(crate) const WIN_CERTIFICATE_HEADER_SIZE: usize = 8;

impl<'a> PeImage<'a> {
    /// Feeds the Authenticode-covered byte ranges of the image file to `update`, in hashing
    /// order. Use this to drive a hash the [`digest`](crate::digest) traits don't cover (e.g. a
    /// TPM hash sequence); [`authenticode_digest`](Self::authenticode_digest) wraps it.
    pub fn authenticode_update(&self, mut update: impl FnMut(&[u8])) -> Result<(), Error> {
        let data = self.data();
        let headers = self.size_of_headers() as usize;
        let checksum = self.checksum_offset();

        update(&data[..checksum]);
        if self.number_of_directories() <= DIRECTORY_SECURITY {
            update(&data[checksum + 4..headers]);
        } else {
            let cert_entry = self.directory_offset(DIRECTORY_SECURITY);
            update(&data[checksum + 4..cert_entry]);
            update(&data[cert_entry + 8..headers]);
        }

        // Sections by ascending PointerToRawData, ties in table order (edk2 uses a stable
        // insertion sort). A selection pass over the (small) table avoids allocating.
        let mut hashed = headers as u64;
        let mut previous: Option<(FileOffset, usize)> = None;
        loop {
            let mut next: Option<(FileOffset, usize, Section)> = None;
            for (index, s) in self.sections().enumerate() {
                if s.size_of_raw_data == 0 {
                    continue;
                }
                let key = (s.pointer_to_raw_data, index);
                if previous.is_some_and(|p| key <= p) {
                    continue;
                }
                if next.is_none_or(|(p, i, _)| key < (p, i)) {
                    next = Some((key.0, key.1, s));
                }
            }
            let Some((pointer, index, s)) = next else {
                break;
            };
            previous = Some((pointer, index));
            let start = pointer.0 as usize;
            // Validated by `parse` to lie within the file.
            update(&data[start..start + s.size_of_raw_data as usize]);
            hashed += u64::from(s.size_of_raw_data);
        }

        let file_size = data.len() as u64;
        if file_size > hashed {
            let cert_size = self.security_directory().map_or(0, |d| u64::from(d.size));
            if file_size > hashed + cert_size {
                update(&data[hashed as usize..(file_size - cert_size) as usize]);
            } else if file_size < hashed + cert_size {
                return Err(Error::Malformed("certificate table overlaps hashed data"));
            }
        }
        Ok(())
    }

    /// The Authenticode digest of the image with hash `D` (e.g. `sha2::Sha256`, `sha1::Sha1`).
    pub fn authenticode_digest<D: Digest>(&self) -> Result<Output<D>, Error> {
        let mut hasher = D::new();
        self.authenticode_update(|chunk| hasher.update(chunk))?;
        Ok(hasher.finalize())
    }

    /// The image's attribute certificates (empty when it is unsigned).
    pub fn certificates(&self) -> Certificates<'a> {
        let table = match self.security_directory() {
            Some(d) if d.size != 0 => {
                // `parse` checked the table lies within the file.
                let start = d.address.0 as usize;
                &self.data()[start..start + d.size as usize]
            }
            _ => &[],
        };
        Certificates { table, offset: 0 }
    }
}

/// One `WIN_CERTIFICATE` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// `wRevision`.
    pub revision: u16,
    /// `wCertificateType`.
    pub certificate_type: u16,
    /// `bCertificate`: `dwLength` minus the 8-byte header.
    pub data: &'a [u8],
}

/// Iterator over the attribute certificate table. Yields an error, then stops, when an entry's
/// length is impossible.
#[derive(Clone)]
pub struct Certificates<'a> {
    pub(crate) table: &'a [u8],
    pub(crate) offset: usize,
}

impl<'a> Iterator for Certificates<'a> {
    type Item = Result<Certificate<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        // Fewer than a header's worth of bytes left is alignment padding.
        if self.table.len().saturating_sub(self.offset) < WIN_CERTIFICATE_HEADER_SIZE {
            return None;
        }
        let at = self.offset;
        let parsed = (|| {
            let length = read_u32(self.table, at)? as usize;
            let revision = read_u16(self.table, at + 4)?;
            let certificate_type = read_u16(self.table, at + 6)?;
            if length < WIN_CERTIFICATE_HEADER_SIZE || length > self.table.len() - at {
                return Err(Error::Malformed("WIN_CERTIFICATE length"));
            }
            Ok((length, revision, certificate_type))
        })();
        match parsed {
            Ok((length, revision, certificate_type)) => {
                self.offset = at.saturating_add(length.next_multiple_of(8));
                Some(Ok(Certificate {
                    revision,
                    certificate_type,
                    data: &self.table[at + WIN_CERTIFICATE_HEADER_SIZE..at + length],
                }))
            }
            Err(e) => {
                self.offset = self.table.len();
                Some(Err(e))
            }
        }
    }
}
