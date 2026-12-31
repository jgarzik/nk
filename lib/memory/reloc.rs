//! Per-page PE32+ base relocation applicator with cross-page fixup support.
//!
//! When a `SEC_IMAGE` view cannot be mapped at its preferred `ImageBase`,
//! relocations touching each demand-paged 4 KiB page are applied on page-in
//! without materialising the whole image upfront. Fixups that straddle a 4 KiB
//! page boundary (e.g. a 64-bit `IMAGE_REL_BASED_DIR64` at page offset
//! `0xFF9..=0xFFF`) read the original un-relocated 8 bytes via a caller-supplied
//! reader and patch the slice lying inside the target page.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use crate::lib::memory::PAGE_SIZE;
use alloc::vec::Vec;

const REL_ABSOLUTE: u16 = 0;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

/// Intentional NK kernel-pool hardening ceiling on `.reloc` directory bytes
/// snapshotted into kernel pool for a single `SEC_IMAGE` section (16 MiB).
/// Larger relocation directories are rejected so a crafted PE image cannot
/// exhaust kernel pool on section creation.
pub const MAX_RELOC_BYTES: u32 = 16 * 1024 * 1024;

/// Validate a PE `DIR_BASERELOC` `(rva, size)` against `image_size` and the
/// backing `file_size`.
///
/// Rejects virtual-only `.reloc` directories larger than the backing file or
/// exceeding [`MAX_RELOC_BYTES`] so a small crafted PE cannot reserve
/// hundreds of megabytes of kernel pool.
pub fn validate_reloc_dir(rva: u32, size: u32, image_size: u64, file_size: u64) -> bool {
    if size == 0 {
        return true;
    }
    if size > MAX_RELOC_BYTES || u64::from(size) > file_size {
        return false;
    }
    rva.checked_add(size)
        .is_some_and(|end| u64::from(end) <= image_size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocError {
    MalformedBlock,
    UnsupportedType(u16),
    ReadFailed,
}

/// Sorted `(page_rva, byte_offset)` index over a `.reloc` directory so
/// relocated demand-page faults locate relevant blocks in O(log N).
#[derive(Debug, Default)]
pub struct RelocIndex {
    blocks: Vec<(u32, u32)>,
    malformed: bool,
}

impl RelocIndex {
    /// Build a sorted block index over `relocs` using fallible allocation.
    /// Returns `None` only on allocation failure.
    pub fn build(relocs: &[u8]) -> Option<Self> {
        let mut blocks = Vec::new();
        let mut off = 0usize;
        let mut malformed = false;
        while let Some(hdr) = relocs.get(off..).and_then(|s| s.first_chunk::<8>()) {
            let [b0, b1, b2, b3, b4, b5, b6, b7] = *hdr;
            let block_rva = u32::from_le_bytes([b0, b1, b2, b3]);
            let block_size = u32::from_le_bytes([b4, b5, b6, b7]) as usize;
            if block_size == 0 {
                break;
            }
            let Some(next_off) = off
                .checked_add(block_size)
                .filter(|&n| block_size >= 8 && n <= relocs.len())
            else {
                malformed = true;
                break;
            };
            let Ok(off_u32) = u32::try_from(off) else {
                malformed = true;
                break;
            };
            blocks.try_reserve(1).ok()?;
            blocks.push((block_rva, off_u32));
            off = next_off;
        }
        // Sort by `(page_rva, byte_offset)` without allocating extra scratch.
        blocks.sort_unstable();
        Some(Self { blocks, malformed })
    }
}

fn u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes(*s))
}

fn u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*s))
}

#[derive(Clone, Copy)]
enum FixupKind {
    HighLow,
    Dir64,
}

fn apply_block<F>(
    block: &[u8],
    block_rva: u32,
    page_start: u64,
    delta: u64,
    page: &mut [u8; PAGE_SIZE as usize],
    read_orig: &mut F,
) -> Result<(), RelocError>
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let page_end = page_start
        .checked_add(PAGE_SIZE)
        .ok_or(RelocError::MalformedBlock)?;
    let mut pos = 8usize;
    while pos.checked_add(2).is_some_and(|e| e <= block.len()) {
        let entry = u16_le(block, pos).ok_or(RelocError::MalformedBlock)?;
        pos = pos.checked_add(2).ok_or(RelocError::MalformedBlock)?;
        let kind = match entry >> 12 {
            REL_ABSOLUTE => continue,
            REL_HIGHLOW => FixupKind::HighLow,
            REL_DIR64 => FixupKind::Dir64,
            other => return Err(RelocError::UnsupportedType(other)),
        };
        let width: u64 = match kind {
            FixupKind::HighLow => 4,
            FixupKind::Dir64 => 8,
        };
        let elem_off = u64::from(entry & 0x0FFF);
        let fix_rva = u64::from(block_rva)
            .checked_add(elem_off)
            .ok_or(RelocError::MalformedBlock)?;
        let fix_end = fix_rva
            .checked_add(width)
            .ok_or(RelocError::MalformedBlock)?;
        if fix_end <= page_start || fix_rva >= page_end {
            continue;
        }
        if fix_rva >= page_start && fix_end <= page_end {
            // Entirely inside this page: fast in-place update.
            let i = fix_rva
                .checked_sub(page_start)
                .ok_or(RelocError::MalformedBlock)? as usize;
            match kind {
                FixupKind::Dir64 => {
                    let end = i.checked_add(8).ok_or(RelocError::MalformedBlock)?;
                    let slot = page.get_mut(i..end).ok_or(RelocError::MalformedBlock)?;
                    let bytes: [u8; 8] =
                        (*slot).try_into().map_err(|_| RelocError::MalformedBlock)?;
                    let val = u64::from_le_bytes(bytes);
                    slot.copy_from_slice(&val.wrapping_add(delta).to_le_bytes());
                }
                FixupKind::HighLow => {
                    let end = i.checked_add(4).ok_or(RelocError::MalformedBlock)?;
                    let slot = page.get_mut(i..end).ok_or(RelocError::MalformedBlock)?;
                    let bytes: [u8; 4] =
                        (*slot).try_into().map_err(|_| RelocError::MalformedBlock)?;
                    let val = u32::from_le_bytes(bytes);
                    slot.copy_from_slice(&val.wrapping_add(delta as u32).to_le_bytes());
                }
            }
        } else {
            // Cross-page fixup: read the full original value and write
            // the subslice overlapping `[page_start, page_end)`.
            let mut raw = [0u8; 8];
            let w = width as usize;
            let raw_slice = raw.get_mut(..w).ok_or(RelocError::MalformedBlock)?;
            if !read_orig(fix_rva as u32, raw_slice) {
                return Err(RelocError::ReadFailed);
            }
            let mut patched = [0u8; 8];
            match kind {
                FixupKind::Dir64 => {
                    let val = u64::from_le_bytes(raw);
                    patched.copy_from_slice(&val.wrapping_add(delta).to_le_bytes());
                }
                FixupKind::HighLow => {
                    let head = raw.first_chunk::<4>().ok_or(RelocError::MalformedBlock)?;
                    let val = u32::from_le_bytes(*head);
                    patched
                        .get_mut(..4)
                        .ok_or(RelocError::MalformedBlock)?
                        .copy_from_slice(&val.wrapping_add(delta as u32).to_le_bytes());
                }
            }
            let ov_start = fix_rva.max(page_start);
            let ov_end = fix_end.min(page_end);
            let src_off = ov_start
                .checked_sub(fix_rva)
                .ok_or(RelocError::MalformedBlock)? as usize;
            let dst_off = ov_start
                .checked_sub(page_start)
                .ok_or(RelocError::MalformedBlock)? as usize;
            let len = ov_end
                .checked_sub(ov_start)
                .ok_or(RelocError::MalformedBlock)? as usize;
            let src_end = src_off.checked_add(len).ok_or(RelocError::MalformedBlock)?;
            let dst_end = dst_off.checked_add(len).ok_or(RelocError::MalformedBlock)?;
            let src = patched
                .get(src_off..src_end)
                .ok_or(RelocError::MalformedBlock)?;
            let dst = page
                .get_mut(dst_off..dst_end)
                .ok_or(RelocError::MalformedBlock)?;
            dst.copy_from_slice(src);
        }
    }
    Ok(())
}

/// Apply the PE base relocations of the `.reloc` directory `relocs`, whose
/// blocks `index` lists, to the 4 KiB image page at `page_rva` (page-aligned).
/// `delta` is `actual_base.wrapping_sub(preferred_base)`.
///
/// `read_orig(rva, dst)` fills `dst` (4 or 8 bytes) with the original,
/// unrelocated image bytes at `rva` when a fixup straddles a page boundary.
pub fn apply_page_relocs_indexed<F>(
    relocs: &[u8],
    index: &RelocIndex,
    page_rva: u32,
    delta: u64,
    page: &mut [u8; PAGE_SIZE as usize],
    mut read_orig: F,
) -> Result<(), RelocError>
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    if delta == 0 || relocs.is_empty() {
        return Ok(());
    }
    if index.malformed {
        return Err(RelocError::MalformedBlock);
    }
    let page_start = u64::from(page_rva);
    let targets = [page_rva.checked_sub(PAGE_SIZE as u32), Some(page_rva)];
    for target in targets.into_iter().flatten() {
        let mut idx = index.blocks.partition_point(|&(rva, _)| rva < target);
        while let Some(&(block_rva, off_u32)) = index.blocks.get(idx) {
            if block_rva != target {
                break;
            }
            let off = off_u32 as usize;
            let block_size = off
                .checked_add(4)
                .and_then(|p| u32_le(relocs, p))
                .ok_or(RelocError::MalformedBlock)? as usize;
            let block = relocs
                .get(
                    off..off
                        .checked_add(block_size)
                        .ok_or(RelocError::MalformedBlock)?,
                )
                .ok_or(RelocError::MalformedBlock)?;
            apply_block(block, block_rva, page_start, delta, page, &mut read_orig)?;
            idx = idx.saturating_add(1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Index `relocs` and relocate one page, as the kernel does.
    fn relocate(
        relocs: &[u8],
        page_rva: u32,
        delta: u64,
        page: &mut [u8; 4096],
        read_orig: impl FnMut(u32, &mut [u8]) -> bool,
    ) -> Result<(), RelocError> {
        let index = RelocIndex::build(relocs).unwrap();
        apply_page_relocs_indexed(relocs, &index, page_rva, delta, page, read_orig)
    }

    fn push_block(out: &mut alloc::vec::Vec<u8>, page_rva: u32, entries: &[u16]) {
        let size = (8 + entries.len() * 2) as u32;
        out.extend_from_slice(&page_rva.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        for &e in entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }

    #[test]
    fn in_page_and_cross_page_dir64_relocations() {
        let mut image = alloc::vec![0u8; 8192];
        // Normal DIR64 at 0x0010.
        image[0x0010..0x0018].copy_from_slice(&0x0000_0001_4000_1234u64.to_le_bytes());
        // Cross-page DIR64 straddling 0x0FFC..0x1004 (4 bytes on page 0, 4 bytes on page 1).
        let cross_orig: u64 = 0x0000_0001_4000_FFFF;
        image[0x0FFC..0x1004].copy_from_slice(&cross_orig.to_le_bytes());
        // Cross-page DIR64 straddling 0x0FF9..0x1001? Test a second image or test 0x0FFC + 0x1020.
        image[0x1020..0x1024].copy_from_slice(&0x1000_0050u32.to_le_bytes());

        let mut relocs = alloc::vec::Vec::new();
        push_block(
            &mut relocs,
            0x0000,
            &[(REL_DIR64 << 12) | 0x010, (REL_DIR64 << 12) | 0xFFC, 0],
        );
        push_block(&mut relocs, 0x1000, &[(REL_HIGHLOW << 12) | 0x020, 0]);

        let delta: u64 = 0x0000_0000_0001_0000; // carries across low 32->high 32 on 0x4000_FFFF? Try 0xFFFF_0001!
        let delta2: u64 = 0x0000_0002_FFFF_0002; // forces carry into upper 32 bits!
        let _ = delta;

        let mut p0: [u8; 4096] = image[0..4096].try_into().unwrap();
        let mut p1: [u8; 4096] = image[4096..8192].try_into().unwrap();

        let mut reader = |rva: u32, dst: &mut [u8]| -> bool {
            let s = rva as usize;
            if s + dst.len() > image.len() {
                return false;
            }
            dst.copy_from_slice(&image[s..s + dst.len()]);
            true
        };

        relocate(&relocs, 0x0000, delta2, &mut p0, &mut reader).unwrap();
        relocate(&relocs, 0x1000, delta2, &mut p1, &mut reader).unwrap();

        let got_in = u64::from_le_bytes(p0[0x10..0x18].try_into().unwrap());
        assert_eq!(got_in, 0x0000_0001_4000_1234u64.wrapping_add(delta2));

        let mut joined = [0u8; 8];
        joined[0..4].copy_from_slice(&p0[0xFFC..0x1000]);
        joined[4..8].copy_from_slice(&p1[0x000..0x004]);
        assert_eq!(u64::from_le_bytes(joined), cross_orig.wrapping_add(delta2));

        let got_hl = u32::from_le_bytes(p1[0x20..0x24].try_into().unwrap());
        assert_eq!(got_hl, 0x1000_0050u32.wrapping_add(delta2 as u32));
        // Out-of-bounds read returns false.
        let mut tmp = [0u8; 8];
        assert!(!reader(8190, &mut tmp));
    }

    #[test]
    fn cross_page_highlow_and_edge_cases() {
        let mut fail_read = |_: u32, _: &mut [u8]| false;

        // Helper bounds checks.
        assert_eq!(u16_le(&[1], 0), None);
        assert_eq!(u16_le(&[1, 2], usize::MAX), None);
        assert_eq!(u32_le(&[1, 2, 3], 0), None);
        assert_eq!(u32_le(&[1, 2, 3, 4], usize::MAX), None);

        // Zero delta or empty relocs is a no-op.
        let mut page = [0xAAu8; 4096];
        relocate(&[], 0, 0x1000, &mut page, &mut fail_read).unwrap();
        relocate(&[1, 2, 3, 4], 0, 0, &mut page, &mut fail_read).unwrap();
        assert_eq!(page[0], 0xAA);

        // Zero block_size terminates cleanly.
        let zero_term = [0u8; 8];
        relocate(&zero_term, 0, 0x1000, &mut page, &mut fail_read).unwrap();

        // Malformed blocks: size < 8 or size exceeding buffer.
        let mut bad_small = alloc::vec::Vec::new();
        bad_small.extend_from_slice(&0u32.to_le_bytes());
        bad_small.extend_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            relocate(&bad_small, 0, 0x1000, &mut page, &mut fail_read,),
            Err(RelocError::MalformedBlock)
        );
        let mut bad_trunc = alloc::vec::Vec::new();
        bad_trunc.extend_from_slice(&0u32.to_le_bytes());
        bad_trunc.extend_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            relocate(&bad_trunc, 0, 0x1000, &mut page, &mut fail_read,),
            Err(RelocError::MalformedBlock)
        );

        // Unsupported relocation type returns UnsupportedType.
        let mut unsupported = alloc::vec::Vec::new();
        push_block(&mut unsupported, 0x0000, &[(5u16 << 12) | 0x004]);
        assert_eq!(
            relocate(&unsupported, 0, 0x1000, &mut page, &mut fail_read,),
            Err(RelocError::UnsupportedType(5))
        );

        // Cross-page HIGHLOW straddling 0x0FFE..0x1002 + ReadFailed when reader fails.
        let mut image = alloc::vec![0u8; 8192];
        let orig_hl: u32 = 0x1234_FFFF;
        image[0x0FFE..0x1002].copy_from_slice(&orig_hl.to_le_bytes());
        let mut hl_relocs = alloc::vec::Vec::new();
        push_block(&mut hl_relocs, 0x0000, &[(REL_HIGHLOW << 12) | 0xFFE]);

        let mut p0: [u8; 4096] = image[0..4096].try_into().unwrap();
        let mut p1: [u8; 4096] = image[4096..8192].try_into().unwrap();
        assert_eq!(
            relocate(&hl_relocs, 0x0000, 0x0001_0002, &mut p0, &mut fail_read,),
            Err(RelocError::ReadFailed)
        );

        let mut reader = |rva: u32, dst: &mut [u8]| -> bool {
            let s = rva as usize;
            dst.copy_from_slice(&image[s..s + dst.len()]);
            true
        };
        relocate(&hl_relocs, 0x0000, 0x0001_0002, &mut p0, &mut reader).unwrap();
        relocate(&hl_relocs, 0x1000, 0x0001_0002, &mut p1, &mut reader).unwrap();
        let joined = [p0[0xFFE], p0[0xFFF], p1[0x000], p1[0x001]];
        assert_eq!(
            u32::from_le_bytes(joined),
            orig_hl.wrapping_add(0x0001_0002)
        );
    }

    #[test]
    fn validate_reloc_dir_caps_size_and_file_backing() {
        assert!(validate_reloc_dir(0x3000, 0, 0x4000, 0x2000));
        assert!(validate_reloc_dir(0x3000, 12, 0x4000, 0x2000));
        // Virtual-only `.reloc` exceeding file size is rejected.
        assert!(!validate_reloc_dir(0x3000, 0x4000, 0x10_0000, 0x2000));
        // `.reloc` exceeding 16 MiB cap is rejected even if the file is huge.
        assert!(!validate_reloc_dir(
            0x1000,
            MAX_RELOC_BYTES + 1,
            u64::from(MAX_RELOC_BYTES) + 0x10_0000,
            u64::from(MAX_RELOC_BYTES) + 0x10_0000,
        ));
        // Overflow in rva + size is rejected.
        assert!(!validate_reloc_dir(u32::MAX - 4, 16, u64::MAX, u64::MAX));
    }

    /// The blocks of a page apply in any order, and more than one block may
    /// be for the same page.
    #[test]
    fn blocks_are_found_unsorted_and_repeated() {
        const FIXUPS: [usize; 3] = [0x0FFC, 0x1010, 0x1020];
        const VALUE: u64 = 0x0000_0001_4000_FFFF;
        let mut image = alloc::vec![0u8; 12288];
        let mut relocated = image.clone();
        let delta = 0x2_0001_0000u64;
        for at in FIXUPS {
            image[at..at + 8].copy_from_slice(&VALUE.to_le_bytes());
            relocated[at..at + 8].copy_from_slice(&(VALUE + delta).to_le_bytes());
        }

        let mut relocs = alloc::vec::Vec::new();
        push_block(&mut relocs, 0x1000, &[(REL_DIR64 << 12) | 0x010]);
        push_block(&mut relocs, 0x0000, &[(REL_DIR64 << 12) | 0xFFC]);
        push_block(&mut relocs, 0x1000, &[(REL_DIR64 << 12) | 0x020]);

        let mut pages = image.clone();
        for (at, page) in pages.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
            let read = |rva: u32, dst: &mut [u8]| -> bool {
                let start = rva as usize;
                dst.copy_from_slice(&image[start..start + dst.len()]);
                true
            };
            relocate(&relocs, at as u32 * 4096, delta, page, read).unwrap();
        }
        assert_eq!(pages, relocated);

        // Overflowing block_size marks index malformed; non-overlapping entries
        // in the preceding page block are skipped cleanly.
        let mut bad_ovf = alloc::vec::Vec::new();
        bad_ovf.extend_from_slice(&0u32.to_le_bytes());
        bad_ovf.extend_from_slice(&u32::MAX.to_le_bytes());
        let bad_idx = RelocIndex::build(&bad_ovf).unwrap();
        let mut scratch = [0u8; 4096];
        assert_eq!(
            apply_page_relocs_indexed(&bad_ovf, &bad_idx, 0, 0x1000, &mut scratch, |_, _| false),
            Err(RelocError::MalformedBlock)
        );
        // Preceding page block (0x0000) with in-page entry (0x010) skipped when
        // relocating page 0x1000.
        let mut skip_relocs = alloc::vec::Vec::new();
        push_block(&mut skip_relocs, 0x0000, &[(REL_DIR64 << 12) | 0x010]);
        relocate(&skip_relocs, 0x1000, 0x1000, &mut scratch, |_, _| false).unwrap();
    }
}
