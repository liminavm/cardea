// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot sector's BIOS Parameter Block and the volume layout derived from it (FAT
//! specification §3–§4, including the cluster-count rule that alone decides the FAT type).

use crate::{Error, FatType};

/// Where everything is, in bytes from the start of the volume.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub fat_type: FatType,
    pub cluster_size: u32,
    pub fat_offset: u64,
    /// Bytes per FAT copy.
    pub fat_size: u64,
    pub num_fats: u8,
    /// With FAT32 mirroring disabled, the one FAT in use; otherwise every copy is written.
    pub active_fat: Option<u8>,
    /// The fixed FAT12/16 root directory.
    pub root_offset: u64,
    pub root_entries: u32,
    pub data_offset: u64,
    /// Data clusters, numbered 2..cluster_count + 2. Clamped to what the device holds.
    pub cluster_count: u32,
    /// The FAT32 root directory's first cluster.
    pub root_cluster: u32,
    pub fsinfo_offset: Option<u64>,
    pub label: [u8; 11],
}

impl Layout {
    pub(crate) fn max_cluster(&self) -> u32 {
        self.cluster_count + 1
    }

    pub(crate) fn cluster_offset(&self, cluster: u32) -> u64 {
        self.data_offset + (cluster as u64 - 2) * self.cluster_size as u64
    }

    pub(crate) fn is_valid_cluster(&self, c: u32) -> bool {
        (2..=self.max_cluster()).contains(&c)
    }
}

fn le16(b: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u32
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Parse the boot sector. `sector` is at least 512 bytes; `device_bytes` bounds the volume.
pub(crate) fn parse(sector: &[u8], device_bytes: u64) -> Result<Layout, Error> {
    if sector.len() < 512 {
        return Err(Error::NotFat);
    }
    // A jump instruction: the one field every FAT formatter writes and non-FAT boot sectors
    // (MBRs, other filesystems) generally do not.
    if !(sector[0] == 0xEB && sector[2] == 0x90) && sector[0] != 0xE9 {
        return Err(Error::NotFat);
    }
    let bps = le16(sector, 11);
    let spc = sector[13] as u32;
    let reserved = le16(sector, 14);
    let num_fats = sector[16];
    let root_entries = le16(sector, 17);
    let total16 = le16(sector, 19);
    let fat16 = le16(sector, 22);
    let total32 = le32(sector, 32);
    if !matches!(bps, 512 | 1024 | 2048 | 4096)
        || spc == 0
        || !spc.is_power_of_two()
        || bps * spc > 256 * 1024
        || reserved == 0
        || num_fats == 0
    {
        return Err(Error::NotFat);
    }
    let total = if total16 != 0 { total16 } else { total32 } as u64;
    let fat_sectors = if fat16 != 0 { fat16 } else { le32(sector, 36) } as u64;
    if total == 0 || fat_sectors == 0 {
        return Err(Error::NotFat);
    }
    let root_sectors = (root_entries as u64 * 32).div_ceil(bps as u64);
    let data_start = reserved as u64 + num_fats as u64 * fat_sectors + root_sectors;
    if data_start >= total {
        return Err(Error::NotFat);
    }
    let clusters = (total - data_start) / spc as u64;
    let fat_type = if clusters < 4085 {
        FatType::Fat12
    } else if clusters < 65525 {
        FatType::Fat16
    } else {
        FatType::Fat32
    };
    if clusters == 0 || clusters > 0x0FFF_FFF5 {
        return Err(Error::NotFat);
    }
    let bps64 = bps as u64;
    let fat_size = fat_sectors * bps64;
    let needed = match fat_type {
        FatType::Fat12 => (clusters + 2) * 3 / 2 + 1,
        FatType::Fat16 => (clusters + 2) * 2,
        FatType::Fat32 => (clusters + 2) * 4,
    };
    if fat_size < needed {
        return Err(Error::Corrupt);
    }

    let mut layout = Layout {
        fat_type,
        cluster_size: bps * spc,
        fat_offset: reserved as u64 * bps64,
        fat_size,
        num_fats,
        active_fat: None,
        root_offset: (reserved as u64 + num_fats as u64 * fat_sectors) * bps64,
        root_entries,
        data_offset: data_start * bps64,
        cluster_count: clusters as u32,
        root_cluster: 0,
        fsinfo_offset: None,
        label: [b' '; 11],
    };

    if fat_type == FatType::Fat32 {
        // A FAT32 BPB has no fixed root and its FAT size lives in the extended field.
        if root_entries != 0 || fat16 != 0 || le16(sector, 42) != 0 {
            return Err(Error::NotFat);
        }
        let ext_flags = le16(sector, 40);
        if ext_flags & 0x80 != 0 {
            let active = (ext_flags & 0x0F) as u8;
            if active >= num_fats {
                return Err(Error::Corrupt);
            }
            layout.active_fat = Some(active);
        }
        layout.root_cluster = le32(sector, 44);
        let fsinfo = le16(sector, 48);
        if fsinfo != 0 && fsinfo != 0xFFFF && fsinfo < reserved {
            layout.fsinfo_offset = Some(fsinfo as u64 * bps64);
        }
        if sector[66] == 0x29 {
            layout.label.copy_from_slice(&sector[71..82]);
        }
    } else {
        if root_entries == 0 {
            return Err(Error::NotFat);
        }
        if sector[38] == 0x29 {
            layout.label.copy_from_slice(&sector[43..54]);
        }
    }

    // A volume that claims more than the device holds keeps its FAT type, but clusters that
    // would lie past the end of the device are never used.
    if layout.data_offset >= device_bytes {
        return Err(Error::Corrupt);
    }
    let fits = (device_bytes - layout.data_offset) / layout.cluster_size as u64;
    if fits < layout.cluster_count as u64 {
        layout.cluster_count = fits as u32;
    }
    if layout.cluster_count == 0
        || layout.fat_offset + layout.fat_size * num_fats as u64 > device_bytes
        || layout.root_offset + root_entries as u64 * 32 > device_bytes
    {
        return Err(Error::Corrupt);
    }
    if fat_type == FatType::Fat32 && !layout.is_valid_cluster(layout.root_cluster) {
        return Err(Error::Corrupt);
    }
    Ok(layout)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every boot sector and device size: parsing never panics, and a layout it accepts
    /// keeps every structure it names (FATs, the fixed root, every data cluster) inside the
    /// device, with a FAT long enough for the clusters it addresses.
    #[kani::proof]
    fn accepted_layouts_lie_inside_the_device() {
        let sector: [u8; 512] = kani::any();
        let device_bytes: u64 = kani::any();
        let Ok(l) = parse(&sector, device_bytes) else {
            return;
        };
        let cs = l.cluster_size as u64;
        assert!(cs.is_power_of_two() && cs >= 512 && cs <= 256 * 1024);
        assert!(l.cluster_count >= 1);
        assert!(l.fat_offset + l.fat_size * l.num_fats as u64 <= device_bytes);
        assert!(l.root_offset + l.root_entries as u64 * 32 <= device_bytes);
        assert!(l.cluster_offset(l.max_cluster()) + cs <= device_bytes);
        let needed = match l.fat_type {
            FatType::Fat12 => (l.max_cluster() as u64 + 1) * 3 / 2 + 1,
            FatType::Fat16 => (l.max_cluster() as u64 + 1) * 2,
            FatType::Fat32 => (l.max_cluster() as u64 + 1) * 4,
        };
        assert!(l.fat_size >= needed);
        if let Some(a) = l.active_fat {
            assert!(a < l.num_fats);
        }
        if l.fat_type == FatType::Fat32 {
            assert!(l.is_valid_cluster(l.root_cluster));
        } else {
            assert!(l.root_entries != 0);
        }
    }
}
