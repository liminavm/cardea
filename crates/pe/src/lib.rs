// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! PE32+ images for the UEFI image services: parsing, loading at an arbitrary address, the
//! per-section memory protections the Memory Attribute protocol applies, and Authenticode
//! digests as TPM measured boot and Secure Boot compute them.
//!
//! Formats: Microsoft PE/COFF specification (headers, base relocations, attribute
//! certificates) and its "Windows Authenticode Portable Executable Signature Format" appendix.
//! Validation and load behaviour follow edk2's `MdePkg/Library/BasePeCoffLib/BasePeCoff.c`
//! (`PeCoffLoaderGetPeHeader`, `PeCoffLoaderLoadImage`, `PeCoffLoaderRelocateImage`) so that an
//! image edk2 boots, Cardea boots the same way. The digest follows `HashPeImage` in
//! `SecurityPkg/Library/DxeImageVerificationLib` (identical to `MeasurePeImageAndExtend` in
//! `SecurityPkg/Tcg/Tcg2Dxe/MeasureBootPeCoff.c`).
//!
//! Everything here works on borrowed byte slices and never allocates; hostile input yields an
//! [`Error`], never a panic or an out-of-bounds access.

#![no_std]

#[cfg(test)]
extern crate std;

mod authenticode;
mod load;

pub use authenticode::{
    Certificate, Certificates, WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_EFI_GUID,
    WIN_CERT_TYPE_EFI_PKCS115, WIN_CERT_TYPE_PKCS_SIGNED_DATA,
};
pub use load::{LoadedImage, MemoryProtection, MemoryProtections, PAGE_SIZE};
/// The `digest` traits the Authenticode functions are generic over (shared by `sha1` and
/// `sha2` 0.11).
pub use sha2::digest;

/// `IMAGE_FILE_MACHINE_ARM64`.
pub const MACHINE_AARCH64: u16 = 0xAA64;

/// Where a Linux kernel's EFI image keeps its magic: in the DOS header's reserved bytes, at the
/// boot header's offset (Linux `Documentation/arch/arm64/booting.rst`).
const LINUX_MAGIC_OFFSET: usize = 0x38;
/// The arm64 boot header's magic, `ARM\x64`: a plain `Image` built with the EFI stub.
const LINUX_ARM64_MAGIC: [u8; 4] = *b"ARM\x64";
/// `LINUX_PE_MAGIC` (Linux `include/linux/pe.h`): a compressed EFI zboot image, which is how
/// distributions ship arm64 kernels; its own stub reads the load options.
const LINUX_PE_MAGIC: [u8; 4] = 0x8182_23cd_u32.to_le_bytes();

/// Whether an image is an arm64 Linux kernel, from its first bytes.
pub fn is_linux_arm64(image: &[u8]) -> bool {
    image
        .get(LINUX_MAGIC_OFFSET..LINUX_MAGIC_OFFSET + 4)
        .is_some_and(|m| m == LINUX_ARM64_MAGIC || m == LINUX_PE_MAGIC)
}

/// `EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION`.
pub const SUBSYSTEM_EFI_APPLICATION: u16 = 10;
/// `EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER`.
pub const SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
/// `EFI_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER`.
pub const SUBSYSTEM_EFI_RUNTIME_DRIVER: u16 = 12;

/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`: the image tolerates non-executable data pages.
pub const DLL_CHARACTERISTICS_NX_COMPAT: u16 = 0x0100;

/// `IMAGE_FILE_RELOCS_STRIPPED`.
pub const FILE_RELOCS_STRIPPED: u16 = 0x0001;

/// `IMAGE_SCN_CNT_CODE`.
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
/// `IMAGE_SCN_MEM_EXECUTE`.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_READ`.
pub const SCN_MEM_READ: u32 = 0x4000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Data directory indices (PE/COFF "Optional Header Data Directories").
pub const DIRECTORY_SECURITY: usize = 4;
pub const DIRECTORY_BASE_RELOCATION: usize = 5;
pub const DIRECTORY_DEBUG: usize = 6;

const DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
const PE_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const PE32PLUS_MAGIC: u16 = 0x020B;
const FILE_HEADER_SIZE: usize = 20;
/// `EFI_IMAGE_OPTIONAL_HEADER64` without its data directory array.
const OPTIONAL_HEADER_FIXED_SIZE: usize = 112;
const SECTION_HEADER_SIZE: usize = 40;
const MAX_DIRECTORIES: u32 = 16;

// Offsets inside the PE32+ optional header.
const OPT_ENTRY_POINT: usize = 16;
const OPT_IMAGE_BASE: usize = 24;
const OPT_SECTION_ALIGNMENT: usize = 32;
const OPT_FILE_ALIGNMENT: usize = 36;
const OPT_SIZE_OF_IMAGE: usize = 56;
const OPT_SIZE_OF_HEADERS: usize = 60;
const OPT_CHECKSUM: usize = 64;
const OPT_SUBSYSTEM: usize = 68;
const OPT_DLL_CHARACTERISTICS: usize = 70;
const OPT_NUMBER_OF_RVA_AND_SIZES: usize = 108;

/// Why an image was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file ends before a structure the headers describe.
    Truncated,
    /// No "MZ" DOS header.
    BadDosSignature,
    /// No "PE\0\0" signature at `e_lfanew`.
    BadPeSignature,
    /// The image is for another architecture; the value is the COFF machine type.
    UnsupportedMachine(u16),
    /// The optional header is not PE32+ (the value is its magic; 0x10b is PE32).
    UnsupportedFormat(u16),
    /// A header field is inconsistent; the string names the check that failed.
    Malformed(&'static str),
    /// The destination buffer is smaller than `SizeOfImage`.
    BufferTooSmall { needed: usize },
    /// The load address is zero or not aligned to `SectionAlignment`.
    BadLoadAddress,
    /// The image has `IMAGE_FILE_RELOCS_STRIPPED` and can only run at its `ImageBase`.
    RelocationsStripped { image_base: u64 },
    /// A base relocation block or entry points outside the image.
    BadRelocation,
    /// A base relocation of a type this loader does not apply (the value is the type).
    UnsupportedRelocation(u8),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => f.write_str("image truncated"),
            Error::BadDosSignature => f.write_str("missing MZ signature"),
            Error::BadPeSignature => f.write_str("missing PE signature"),
            Error::UnsupportedMachine(m) => write!(f, "unsupported machine {m:#06x}"),
            Error::UnsupportedFormat(m) => write!(f, "unsupported optional header magic {m:#06x}"),
            Error::Malformed(what) => write!(f, "malformed image: {what}"),
            Error::BufferTooSmall { needed } => write!(f, "buffer too small, need {needed:#x}"),
            Error::BadLoadAddress => f.write_str("bad load address"),
            Error::RelocationsStripped { image_base } => {
                write!(f, "relocations stripped, must load at {image_base:#x}")
            }
            Error::BadRelocation => f.write_str("bad base relocation"),
            Error::UnsupportedRelocation(t) => write!(f, "unsupported base relocation type {t}"),
        }
    }
}

pub(crate) fn read_u16(data: &[u8], off: usize) -> Result<u16, Error> {
    let end = off.checked_add(2).ok_or(Error::Truncated)?;
    let b = data.get(off..end).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

pub(crate) fn read_u32(data: &[u8], off: usize) -> Result<u32, Error> {
    let end = off.checked_add(4).ok_or(Error::Truncated)?;
    let b = data.get(off..end).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn read_u64(data: &[u8], off: usize) -> Result<u64, Error> {
    let end = off.checked_add(8).ok_or(Error::Truncated)?;
    let b = data.get(off..end).ok_or(Error::Truncated)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(u64::from_le_bytes(a))
}

/// Offset of the "PE\0\0" signature, after checking the DOS header and the signature.
fn pe_header_offset(data: &[u8]) -> Result<usize, Error> {
    if read_u16(data, 0)? != DOS_SIGNATURE {
        return Err(Error::BadDosSignature);
    }
    let pe = read_u32(data, 0x3c)? as usize;
    if read_u32(data, pe)? != PE_SIGNATURE {
        return Err(Error::BadPeSignature);
    }
    Ok(pe)
}

/// The COFF machine type of a PE image, without validating anything past the file header.
///
/// [`PeImage::parse`] only accepts AArch64; this lets the firmware tell "wrong architecture"
/// apart from "not an image" (LoadImage returns `EFI_UNSUPPORTED` for the former).
pub fn machine(data: &[u8]) -> Result<u16, Error> {
    let pe = pe_header_offset(data)?;
    read_u16(data, pe + 4)
}

/// An offset from the image base: where something sits in the *loaded* image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rva(pub u32);

/// An offset into the image *file*. The two spaces differ wherever `PointerToRawData` and
/// `VirtualAddress` do, which is every image with a section alignment above its file
/// alignment; a slice taken in the wrong one reads the wrong bytes without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileOffset(pub u32);

/// One `IMAGE_DATA_DIRECTORY` entry: `A` says which space its address is in. The security
/// directory is the only one addressed by file offset (PE/COFF "Optional Header Data
/// Directories"); every other directory is an RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory<A> {
    pub address: A,
    pub size: u32,
}

/// One `IMAGE_SECTION_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// The raw 8-byte name; long names appear as "/NNN" string-table references.
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: Rva,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: FileOffset,
    pub characteristics: u32,
}

impl Section {
    /// The name up to its first NUL.
    pub fn name_bytes(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        &self.name[..len]
    }

    /// Bytes copied from the file when loading: edk2 copies `min(VirtualSize, SizeOfRawData)`,
    /// or `SizeOfRawData` when `VirtualSize` is zero.
    pub fn copy_size(&self) -> u32 {
        if self.virtual_size == 0 || self.virtual_size > self.size_of_raw_data {
            self.size_of_raw_data
        } else {
            self.virtual_size
        }
    }

    /// Size the section occupies in the loaded image.
    pub fn loaded_size(&self) -> u32 {
        self.virtual_size.max(self.copy_size())
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE) != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & SCN_MEM_WRITE != 0
    }

    fn from_bytes(b: &[u8]) -> Section {
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let mut name = [0u8; 8];
        name.copy_from_slice(&b[..8]);
        Section {
            name,
            virtual_size: u32_at(8),
            virtual_address: Rva(u32_at(12)),
            size_of_raw_data: u32_at(16),
            pointer_to_raw_data: FileOffset(u32_at(20)),
            characteristics: u32_at(36),
        }
    }
}

/// Iterator over the section table, in header order.
#[derive(Clone)]
pub struct Sections<'a> {
    table: &'a [u8],
}

impl Iterator for Sections<'_> {
    type Item = Section;

    fn next(&mut self) -> Option<Section> {
        if self.table.len() < SECTION_HEADER_SIZE {
            return None;
        }
        let (head, rest) = self.table.split_at(SECTION_HEADER_SIZE);
        self.table = rest;
        Some(Section::from_bytes(head))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.table.len() / SECTION_HEADER_SIZE;
        (n, Some(n))
    }
}

impl ExactSizeIterator for Sections<'_> {}

/// A validated PE32+ AArch64 image in its file form.
#[derive(Clone, Copy)]
pub struct PeImage<'a> {
    data: &'a [u8],
    /// Offset of the optional header.
    opt: usize,
    /// Offset of the section table.
    sections: usize,
    number_of_sections: usize,
    number_of_directories: usize,
    characteristics: u16,
    image_base: u64,
    entry_point: u32,
    section_alignment: u32,
    file_alignment: u32,
    size_of_image: u32,
    size_of_headers: u32,
    subsystem: u16,
    dll_characteristics: u16,
}

impl<'a> PeImage<'a> {
    /// Validates the headers and section table of `data`, the image file as read from disk.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let pe = pe_header_offset(data)?;
        let machine = read_u16(data, pe + 4)?;
        let number_of_sections = read_u16(data, pe + 6)? as usize;
        let size_of_optional_header = read_u16(data, pe + 20)? as usize;
        let characteristics = read_u16(data, pe + 22)?;
        let opt = pe + 4 + FILE_HEADER_SIZE;

        let magic = read_u16(data, opt)?;
        if machine != MACHINE_AARCH64 {
            return Err(Error::UnsupportedMachine(machine));
        }
        if magic != PE32PLUS_MAGIC {
            return Err(Error::UnsupportedFormat(magic));
        }
        if opt + OPTIONAL_HEADER_FIXED_SIZE > data.len() {
            return Err(Error::Truncated);
        }

        let number_of_directories = read_u32(data, opt + OPT_NUMBER_OF_RVA_AND_SIZES)?;
        if number_of_directories > MAX_DIRECTORIES {
            return Err(Error::Malformed("NumberOfRvaAndSizes above 16"));
        }
        let number_of_directories = number_of_directories as usize;
        // edk2 insists the optional header is exactly the fixed part plus the directories.
        if size_of_optional_header != OPTIONAL_HEADER_FIXED_SIZE + 8 * number_of_directories {
            return Err(Error::Malformed("SizeOfOptionalHeader"));
        }

        let image_base = read_u64(data, opt + OPT_IMAGE_BASE)?;
        let entry_point = read_u32(data, opt + OPT_ENTRY_POINT)?;
        let section_alignment = read_u32(data, opt + OPT_SECTION_ALIGNMENT)?;
        let file_alignment = read_u32(data, opt + OPT_FILE_ALIGNMENT)?;
        let size_of_image = read_u32(data, opt + OPT_SIZE_OF_IMAGE)?;
        let size_of_headers = read_u32(data, opt + OPT_SIZE_OF_HEADERS)?;
        let subsystem = read_u16(data, opt + OPT_SUBSYSTEM)?;
        let dll_characteristics = read_u16(data, opt + OPT_DLL_CHARACTERISTICS)?;

        if !section_alignment.is_power_of_two() {
            return Err(Error::Malformed("SectionAlignment not a power of two"));
        }

        let sections = opt + size_of_optional_header;
        let table_end = sections + number_of_sections * SECTION_HEADER_SIZE;
        let soh = size_of_headers as usize;
        if soh <= sections || soh < table_end {
            return Err(Error::Malformed(
                "SizeOfHeaders does not cover the section table",
            ));
        }
        if size_of_headers >= size_of_image {
            return Err(Error::Malformed("SizeOfHeaders not below SizeOfImage"));
        }
        if soh > data.len() {
            return Err(Error::Truncated);
        }
        if entry_point >= size_of_image {
            return Err(Error::Malformed("entry point outside the image"));
        }

        let image = PeImage {
            data,
            opt,
            sections,
            number_of_sections,
            number_of_directories,
            characteristics,
            image_base,
            entry_point,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem,
            dll_characteristics,
        };

        for s in image.sections() {
            let end = s
                .virtual_address
                .0
                .checked_add(s.loaded_size())
                .ok_or(Error::Malformed("section end overflows"))?;
            if end > size_of_image {
                return Err(Error::Malformed("section extends past SizeOfImage"));
            }
            if s.size_of_raw_data > 0 {
                if s.virtual_address.0 < size_of_headers
                    || s.pointer_to_raw_data.0 < size_of_headers
                {
                    return Err(Error::Malformed("section overlaps the headers"));
                }
                let raw_end = s
                    .pointer_to_raw_data
                    .0
                    .checked_add(s.size_of_raw_data)
                    .ok_or(Error::Malformed("section raw data overflows"))?;
                if raw_end as usize > data.len() {
                    return Err(Error::Truncated);
                }
            }
        }

        if let Some(sec) = image.security_directory()
            && sec.size != 0
        {
            let end = sec
                .address
                .0
                .checked_add(sec.size)
                .ok_or(Error::Malformed("certificate table overflows"))?;
            if end as usize > data.len() {
                return Err(Error::Truncated);
            }
        }

        Ok(image)
    }

    /// The image file this was parsed from.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn machine(&self) -> u16 {
        MACHINE_AARCH64
    }

    pub fn subsystem(&self) -> u16 {
        self.subsystem
    }

    pub fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    pub fn size_of_headers(&self) -> u32 {
        self.size_of_headers
    }

    pub fn section_alignment(&self) -> u32 {
        self.section_alignment
    }

    pub fn file_alignment(&self) -> u32 {
        self.file_alignment
    }

    pub fn image_base(&self) -> u64 {
        self.image_base
    }

    /// RVA of the entry point.
    pub fn address_of_entry_point(&self) -> u32 {
        self.entry_point
    }

    /// COFF file header `Characteristics`.
    pub fn characteristics(&self) -> u16 {
        self.characteristics
    }

    pub fn dll_characteristics(&self) -> u16 {
        self.dll_characteristics
    }

    /// Whether the image declares itself compatible with non-executable data pages.
    pub fn nx_compat(&self) -> bool {
        self.dll_characteristics & DLL_CHARACTERISTICS_NX_COMPAT != 0
    }

    /// True when the image can only run at [`image_base`](Self::image_base): edk2's sole
    /// criterion is `IMAGE_FILE_RELOCS_STRIPPED`. An image without a relocation directory but
    /// without that flag is position independent with nothing to fix up (the arm64 Linux EFI
    /// stub has that shape, with an ImageBase of 0).
    pub fn relocations_stripped(&self) -> bool {
        self.characteristics & FILE_RELOCS_STRIPPED != 0
    }

    pub fn number_of_sections(&self) -> usize {
        self.number_of_sections
    }

    pub fn sections(&self) -> Sections<'a> {
        let end = self.sections + self.number_of_sections * SECTION_HEADER_SIZE;
        Sections {
            table: &self.data[self.sections..end],
        }
    }

    /// The raw `(VirtualAddress, Size)` pair of the data directory at `index`, if the optional
    /// header has that many. The typed accessors below know which space the address is in;
    /// this is for the directories they do not cover.
    pub fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        if index >= self.number_of_directories {
            return None;
        }
        let off = self.opt + OPTIONAL_HEADER_FIXED_SIZE + 8 * index;
        Some((
            read_u32(self.data, off).ok()?,
            read_u32(self.data, off + 4).ok()?,
        ))
    }

    fn rva_directory(&self, index: usize) -> Option<DataDirectory<Rva>> {
        let (address, size) = self.data_directory(index)?;
        Some(DataDirectory {
            address: Rva(address),
            size,
        })
    }

    pub fn base_relocation_directory(&self) -> Option<DataDirectory<Rva>> {
        self.rva_directory(DIRECTORY_BASE_RELOCATION)
    }

    /// The attribute certificate table, the one directory addressed by file offset.
    pub fn security_directory(&self) -> Option<DataDirectory<FileOffset>> {
        let (address, size) = self.data_directory(DIRECTORY_SECURITY)?;
        Some(DataDirectory {
            address: FileOffset(address),
            size,
        })
    }

    pub fn debug_directory(&self) -> Option<DataDirectory<Rva>> {
        self.rva_directory(DIRECTORY_DEBUG)
    }

    pub(crate) fn checksum_offset(&self) -> usize {
        self.opt + OPT_CHECKSUM
    }

    pub(crate) fn directory_offset(&self, index: usize) -> usize {
        self.opt + OPTIONAL_HEADER_FIXED_SIZE + 8 * index
    }

    pub(crate) fn number_of_directories(&self) -> usize {
        self.number_of_directories
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The field readers either return the bytes at `off` or `Truncated`, for every offset and
    /// every buffer of up to 16 bytes: they never read outside the buffer, whatever the offset.
    #[kani::proof]
    #[kani::unwind(17)]
    fn readers_stay_inside_the_buffer() {
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let data = &bytes[..len];
        let off: usize = kani::any();
        match read_u32(data, off) {
            Ok(v) => {
                assert!(off + 4 <= len);
                assert_eq!(
                    v.to_le_bytes(),
                    [data[off], data[off + 1], data[off + 2], data[off + 3]]
                );
            }
            Err(e) => assert!(matches!(e, Error::Truncated) && off.saturating_add(4) > len),
        }
        assert_eq!(read_u16(data, off).is_ok(), off.saturating_add(2) <= len);
        assert_eq!(read_u64(data, off).is_ok(), off.saturating_add(8) <= len);
    }

    /// Whatever a section header says, what `load` copies never exceeds the raw data, and what
    /// the section occupies never falls short of either its virtual size or what is copied.
    #[kani::proof]
    fn section_sizes_nest() {
        let bytes: [u8; SECTION_HEADER_SIZE] = kani::any();
        let s = Section::from_bytes(&bytes);
        assert!(s.copy_size() <= s.size_of_raw_data);
        assert!(s.loaded_size() >= s.virtual_size);
        assert!(s.loaded_size() >= s.copy_size());
        assert!(s.name_bytes().len() <= 8);
    }

    /// The certificate table iterator stays inside its table for every table of up to 24
    /// bytes: each certificate's data lies within it, and the walk ends.
    #[kani::proof]
    #[kani::unwind(5)]
    fn certificates_stay_inside_the_table() {
        let bytes: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 24);
        let table = &bytes[..len];
        let mut it = Certificates { table, offset: 0 };
        let mut n = 0;
        while let Some(c) = it.next() {
            n += 1;
            assert!(n <= 3);
            if let Ok(c) = c {
                assert!(
                    c.data.len() <= len.saturating_sub(authenticode::WIN_CERTIFICATE_HEADER_SIZE)
                );
            }
        }
    }

    /// Rounding a size up to a page never goes below it, lands on a page, and saturates at
    /// the last page rather than wrapping.
    #[kani::proof]
    fn page_round_up_is_monotone_and_aligned() {
        let v: u32 = kani::any();
        let r = load::page_round_up(v);
        assert!(r >= v || v > !(PAGE_SIZE - 1));
        assert!(r % PAGE_SIZE == 0);
    }
}
