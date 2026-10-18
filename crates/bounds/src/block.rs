// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! EFI_BLOCK_IO_PROTOCOL and EFI_DISK_IO_PROTOCOL ranges (UEFI 2.10 §13.9, §13.7) against a
//! disk of `last_block + 1` blocks, in the form of edk2's `VirtioBlkDxe`
//! `VerifyReadWriteRequest`, which cannot wrap on either side of its comparisons.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The byte count is not whole blocks (`EFI_BAD_BUFFER_SIZE`).
    BadBufferSize,
    /// The range runs past the last block (`EFI_INVALID_PARAMETER`).
    OutOfRange,
}

/// The number of blocks a request of `bytes` at `lba` covers on a disk whose last block is
/// `last_block`, or why it is refused. `bytes` is positive (a zero-byte request is answered
/// before any check, as edk2 does).
pub fn blocks(lba: u64, bytes: u64, block_size: u32, last_block: u64) -> Result<u64, Refusal> {
    let bs = block_size as u64;
    if bs == 0 || bytes == 0 || !bytes.is_multiple_of(bs) {
        return Err(Refusal::BadBufferSize);
    }
    let count = bytes / bs;
    if lba > last_block || count - 1 > last_block - lba {
        return Err(Refusal::OutOfRange);
    }
    Ok(count)
}

/// Whether `len` bytes at byte `offset` lie on the disk.
pub fn bytes(offset: u64, len: u64, block_size: u32, last_block: u64) -> Result<(), Refusal> {
    let bs = block_size as u64;
    let end = offset.checked_add(len).ok_or(Refusal::OutOfRange)?;
    let size = last_block
        .checked_add(1)
        .and_then(|n| n.checked_mul(bs))
        .ok_or(Refusal::OutOfRange)?;
    if end > size {
        return Err(Refusal::OutOfRange);
    }
    Ok(())
}

/// A disk's last block from a virtio-blk capacity in 512-byte sectors, or None for a capacity
/// that is no whole block or whose byte count does not fit.
pub fn last_block(sectors: u64, block_size: u32) -> Option<u64> {
    let bs = block_size as u64;
    if bs == 0 {
        return None;
    }
    let bytes = sectors.checked_mul(512)?;
    (bytes / bs).checked_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_blocks_inside_the_disk_are_counted() {
        assert_eq!(blocks(0, 512, 512, 99), Ok(1));
        assert_eq!(blocks(99, 512, 512, 99), Ok(1));
        assert_eq!(blocks(90, 10 * 512, 512, 99), Ok(10));
        assert_eq!(blocks(0, 4096, 4096, 0), Ok(1));
    }

    #[test]
    fn partial_blocks_are_a_bad_buffer_size() {
        assert_eq!(blocks(0, 513, 512, 99), Err(Refusal::BadBufferSize));
        assert_eq!(blocks(0, 0, 512, 99), Err(Refusal::BadBufferSize));
        assert_eq!(blocks(0, 512, 0, 99), Err(Refusal::BadBufferSize));
    }

    #[test]
    fn ranges_past_the_end_are_refused_without_wrapping() {
        assert_eq!(blocks(100, 512, 512, 99), Err(Refusal::OutOfRange));
        assert_eq!(blocks(90, 11 * 512, 512, 99), Err(Refusal::OutOfRange));
        // `lba + count` would wrap here; the subtraction form does not.
        assert_eq!(blocks(u64::MAX, 512, 512, u64::MAX), Ok(1));
        assert_eq!(blocks(u64::MAX - 1, 1024, 512, u64::MAX), Ok(2));
        assert_eq!(
            blocks(u64::MAX, 1024, 512, u64::MAX),
            Err(Refusal::OutOfRange)
        );
        assert_eq!(
            blocks(u64::MAX - 1, 3 * 512, 512, u64::MAX),
            Err(Refusal::OutOfRange)
        );
    }

    #[test]
    fn byte_ranges_are_checked_against_the_disk_size() {
        assert_eq!(bytes(0, 100 * 512, 512, 99), Ok(()));
        assert_eq!(bytes(100 * 512 - 1, 1, 512, 99), Ok(()));
        assert_eq!(bytes(100 * 512, 1, 512, 99), Err(Refusal::OutOfRange));
        assert_eq!(bytes(u64::MAX, 1, 512, 99), Err(Refusal::OutOfRange));
        assert_eq!(bytes(0, 1, 512, u64::MAX), Err(Refusal::OutOfRange));
        assert_eq!(bytes(0, 0, 512, 0), Ok(()));
    }

    #[test]
    fn capacity_is_whole_blocks_that_fit() {
        assert_eq!(last_block(100, 512), Some(99));
        assert_eq!(last_block(8, 4096), Some(0));
        assert_eq!(last_block(0, 512), None);
        assert_eq!(last_block(7, 4096), None);
        assert_eq!(last_block(1 << 55, 512), None);
        // A product that wraps to a small nonzero capacity.
        assert_eq!(last_block((1 << 55) + 1, 512), None);
        assert_eq!(last_block(100, 0), None);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Over every `lba`, byte count and disk size, for one block size: a counted request lies
    /// on the disk (`lba + count - 1 <= last_block`, computed without wrapping) and covers
    /// exactly `bytes`; an accepted byte range ends on the disk; an accepted capacity has at
    /// least one block that fits. The block sizes are constants so the multiplications are
    /// shifts; the comparisons, where the wrapping was, are over the full range.
    fn ranges_lie_on_the_disk<const BS: u32>() {
        let (lba, bytes, last_block): (u64, u64, u64) = kani::any();
        if let Ok(count) = blocks(lba, bytes, BS, last_block) {
            assert!(count >= 1);
            assert!(count * BS as u64 == bytes);
            assert!(
                lba.checked_add(count - 1)
                    .is_some_and(|last| last <= last_block)
            );
        }
        if super::bytes(lba, bytes, BS, last_block).is_ok() {
            let size = last_block
                .checked_add(1)
                .and_then(|n| n.checked_mul(BS as u64));
            assert!(
                lba.checked_add(bytes)
                    .is_some_and(|end| size.is_some_and(|s| end <= s))
            );
        }
        if let Some(last) = super::last_block(lba, BS) {
            assert!((last + 1) * BS as u64 <= lba * 512);
        }
    }

    #[kani::proof]
    fn ranges_lie_on_the_disk_in_512_byte_blocks() {
        ranges_lie_on_the_disk::<512>();
    }

    #[kani::proof]
    fn ranges_lie_on_the_disk_in_4096_byte_blocks() {
        ranges_lie_on_the_disk::<4096>();
    }
}
