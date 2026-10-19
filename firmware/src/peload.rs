// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Placing a PE/COFF image in memory for LoadImage, with cardea-pe.

#![expect(
    clippy::undocumented_unsafe_blocks,
    reason = "the ABI shim gives every entry point one documented translation"
)]

use cardea_pe::{MACHINE_AARCH64, PeImage};
use r_efi::efi::{self, Status};

use crate::{arch, mem};

pub struct Loaded {
    pub base: u64,
    pub pages: u64,
    pub entry: u64,
    pub subsystem: u16,
}

/// The memory type an image's code lives in, by subsystem.
fn code_type(subsystem: u16) -> efi::MemoryType {
    match subsystem {
        cardea_pe::SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => efi::BOOT_SERVICES_CODE,
        cardea_pe::SUBSYSTEM_EFI_RUNTIME_DRIVER => efi::RUNTIME_SERVICES_CODE,
        _ => efi::LOADER_CODE,
    }
}

pub fn load(bytes: &[u8]) -> Result<Loaded, Status> {
    let pe = match PeImage::parse(bytes) {
        Ok(pe) => pe,
        Err(cardea_pe::Error::UnsupportedMachine(m)) => {
            crate::debug!("cardea: image for machine {m:#x}, not {MACHINE_AARCH64:#x}");
            return Err(Status::UNSUPPORTED);
        }
        Err(e) => {
            crate::debug!("cardea: not a loadable image: {e:?}");
            return Err(Status::LOAD_ERROR);
        }
    };
    let subsystem = pe.subsystem();
    if !matches!(
        subsystem,
        cardea_pe::SUBSYSTEM_EFI_APPLICATION
            | cardea_pe::SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
            | cardea_pe::SUBSYSTEM_EFI_RUNTIME_DRIVER
    ) {
        return Err(Status::UNSUPPORTED);
    }
    let pages = mem::pages_for(pe.size_of_image() as u64);
    let align = (pe.section_alignment() as u64).max(mem::PAGE);
    let base = if pe.relocations_stripped() {
        mem::allocate_pages(
            efi::ALLOCATE_ADDRESS,
            code_type(subsystem),
            pages,
            pe.image_base(),
        )
    } else {
        mem::allocate_aligned(code_type(subsystem), pages, align)
    }
    .map_err(|_| Status::OUT_OF_RESOURCES)?;
    let dest =
        unsafe { core::slice::from_raw_parts_mut(base as *mut u8, (pages * mem::PAGE) as usize) };
    let loaded = match pe.load(dest, base) {
        Ok(l) => l,
        Err(e) => {
            crate::debug!("cardea: image did not load: {e:?}");
            let _ = mem::free_pages(base, pages);
            return Err(Status::LOAD_ERROR);
        }
    };
    arch::sync_icache(base, pages * mem::PAGE);
    Ok(Loaded {
        base,
        pages,
        entry: loaded.entry_point,
        subsystem,
    })
}

/// Feed `file`'s Authenticode-hashed ranges to `update`. Returns the image's link-time base,
/// or None if `file` is not a PE image.
pub fn authenticode(file: &[u8], update: &mut dyn FnMut(&[u8])) -> Option<u64> {
    let pe = PeImage::parse(file).ok()?;
    pe.authenticode_update(update).ok()?;
    Some(pe.image_base())
}
