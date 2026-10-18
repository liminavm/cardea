// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Loading an image into memory and applying its base relocations (PE/COFF "The .reloc
//! Section"), with edk2's `PeCoffLoaderLoadImage` / `PeCoffLoaderRelocateImage` semantics; and
//! the page protections each part of the loaded image wants (the policy edk2's
//! `MdeModulePkg/Core/Dxe/Misc/MemoryProtection.c` derives from section characteristics).

use crate::{Error, PeImage, Rva, Section, read_u16, read_u32, read_u64};

/// `IMAGE_REL_BASED_ABSOLUTE`: padding, no fixup.
const REL_BASED_ABSOLUTE: u8 = 0;
/// `IMAGE_REL_BASED_DIR64`: add the delta to the 64-bit value.
const REL_BASED_DIR64: u8 = 10;

/// The UEFI page size the Memory Attribute protocol works in.
pub const PAGE_SIZE: u32 = 4096;

/// Result of [`PeImage::load`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedImage {
    /// Address the image was relocated to.
    pub base: u64,
    /// Absolute address of the entry point.
    pub entry_point: u64,
    /// Bytes of the destination the image occupies (`SizeOfImage`).
    pub size: usize,
}

impl PeImage<'_> {
    /// Loads the image into `dest`, which the caller has placed at `load_address`.
    ///
    /// The whole of `dest` is zeroed, the headers and each section's file data are copied in
    /// (the part of `VirtualSize` beyond `SizeOfRawData` stays zero), and base relocations are
    /// applied for the difference between `load_address` and `ImageBase`. Nothing else in the
    /// loaded headers is rewritten.
    ///
    /// `load_address` must be non-zero and aligned to `SectionAlignment`; an image with
    /// [`relocations_stripped`](Self::relocations_stripped) must be loaded at its `ImageBase`.
    pub fn load(&self, dest: &mut [u8], load_address: u64) -> Result<LoadedImage, Error> {
        let size = self.size_of_image() as usize;
        if dest.len() < size {
            return Err(Error::BufferTooSmall { needed: size });
        }
        if load_address == 0
            || load_address & (u64::from(self.section_alignment()) - 1) != 0
            || load_address.checked_add(size as u64).is_none()
        {
            return Err(Error::BadLoadAddress);
        }
        if self.relocations_stripped() && load_address != self.image_base() {
            return Err(Error::RelocationsStripped {
                image_base: self.image_base(),
            });
        }

        dest.fill(0);
        let data = self.data();
        let headers = self.size_of_headers() as usize;
        dest[..headers].copy_from_slice(&data[..headers]);

        // Sections may appear in any order in the table; each one lands at its own RVA.
        for s in self.sections() {
            if s.size_of_raw_data == 0 {
                continue;
            }
            let src = s.pointer_to_raw_data.0 as usize;
            let len = s.copy_size() as usize;
            let dst = s.virtual_address.0 as usize;
            // Bounds were validated by `parse`: raw data lies in the file and
            // VirtualAddress + loaded size within SizeOfImage.
            dest[dst..dst + len].copy_from_slice(&data[src..src + len]);
        }

        let delta = load_address.wrapping_sub(self.image_base());
        if delta != 0 {
            self.relocate(&mut dest[..size], delta)?;
        }

        Ok(LoadedImage {
            base: load_address,
            entry_point: load_address + u64::from(self.address_of_entry_point()),
            size,
        })
    }

    /// Applies the base relocation table of the loaded image in `image` for `delta`.
    fn relocate(&self, image: &mut [u8], delta: u64) -> Result<(), Error> {
        let Some(dir) = self.base_relocation_directory() else {
            return Ok(());
        };
        if dir.size == 0 {
            return Ok(());
        }
        let start = dir.address.0 as usize;
        let end = start
            .checked_add(dir.size as usize)
            .filter(|&e| e <= image.len())
            .ok_or(Error::BadRelocation)?;

        let mut block = start;
        while block < end {
            if end - block < 8 {
                return Err(Error::BadRelocation);
            }
            let page = read_u32(image, block)?;
            let block_size = read_u32(image, block + 4)? as usize;
            if block_size < 8 || block_size > end - block {
                return Err(Error::BadRelocation);
            }
            // A trailing odd byte (a block size that is not a multiple of 2) carries no entry.
            for i in 0..(block_size - 8) / 2 {
                let entry = read_u16(image, block + 8 + 2 * i)?;
                let kind = (entry >> 12) as u8;
                let target = (page as usize)
                    .checked_add(usize::from(entry & 0x0fff))
                    .ok_or(Error::BadRelocation)?;
                match kind {
                    REL_BASED_ABSOLUTE => {}
                    REL_BASED_DIR64 => {
                        if target.checked_add(8).is_none_or(|e| e > image.len()) {
                            return Err(Error::BadRelocation);
                        }
                        let value = read_u64(image, target)?.wrapping_add(delta);
                        image[target..target + 8].copy_from_slice(&value.to_le_bytes());
                    }
                    other => return Err(Error::UnsupportedRelocation(other)),
                }
            }
            block += block_size;
        }
        Ok(())
    }

    /// The protections the loaded image's pages want, for the UEFI Memory Attribute protocol:
    /// the headers read-only and non-executable, code sections read-only and executable, data
    /// sections writable and non-executable.
    ///
    /// Returns `None` when the image cannot be protected page by page — `SectionAlignment`
    /// below the 4 KiB UEFI page, a section not starting on a page, or two ranges sharing a
    /// page — which is the same set of images edk2's image-properties code leaves alone. Pages
    /// inside `SizeOfImage` that no range covers (gaps between sections) are not reported; the
    /// firmware chooses their default.
    pub fn memory_protections(&self) -> Option<MemoryProtections<'_>> {
        if self.section_alignment() < PAGE_SIZE {
            return None;
        }
        let protections = MemoryProtections {
            headers: Some(self.size_of_headers()),
            sections: self.sections(),
        };
        // Pairwise overlap check; section counts are small.
        for (i, a) in protections.clone().enumerate() {
            if a.rva.0 % PAGE_SIZE != 0 {
                return None;
            }
            let a_end = u64::from(a.rva.0) + u64::from(a.size);
            for b in protections.clone().skip(i + 1) {
                let b_end = u64::from(b.rva.0) + u64::from(b.size);
                if u64::from(a.rva.0) < b_end && u64::from(b.rva.0) < a_end {
                    return None;
                }
            }
        }
        Some(protections)
    }
}

/// Protection wanted for one page-aligned range of the loaded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryProtection {
    /// Offset from the image base; a multiple of 4 KiB.
    pub rva: Rva,
    /// Length, rounded up to 4 KiB.
    pub size: u32,
    pub writable: bool,
    pub executable: bool,
}

impl MemoryProtection {
    /// `EFI_MEMORY_RO` intent.
    pub fn read_only(&self) -> bool {
        !self.writable
    }

    /// `EFI_MEMORY_XP` intent.
    pub fn no_execute(&self) -> bool {
        !self.executable
    }
}

/// Iterator over [`MemoryProtection`] ranges: the headers first, then sections in table order
/// (not sorted by address); empty sections are skipped.
#[derive(Clone)]
pub struct MemoryProtections<'a> {
    /// `SizeOfHeaders`, until the header range has been yielded.
    headers: Option<u32>,
    sections: crate::Sections<'a>,
}

pub(crate) fn page_round_up(v: u32) -> u32 {
    // SizeOfImage-bounded values plus one page cannot overflow u64; saturate the u32 result.
    let r = (u64::from(v) + u64::from(PAGE_SIZE) - 1) & !(u64::from(PAGE_SIZE) - 1);
    r.min(u64::from(!(PAGE_SIZE - 1))) as u32
}

impl Iterator for MemoryProtections<'_> {
    type Item = MemoryProtection;

    fn next(&mut self) -> Option<MemoryProtection> {
        if let Some(headers) = self.headers.take() {
            return Some(MemoryProtection {
                rva: Rva(0),
                size: page_round_up(headers),
                writable: false,
                executable: false,
            });
        }
        loop {
            let s: Section = self.sections.next()?;
            let size = s.loaded_size();
            if size == 0 {
                continue;
            }
            return Some(MemoryProtection {
                rva: s.virtual_address,
                size: page_round_up(size),
                writable: s.is_writable(),
                executable: s.is_executable(),
            });
        }
    }
}
