//! Pure PE32+ image page-descriptor construction and un-relocated byte reading.
//!
//! Translates PE headers and section descriptors into per-4 KiB page mappings
//! (`file_off`, `copy_len`, `mm_prot`) and slices un-relocated image byte ranges
//! across pages (for `.reloc` snapshotting and cross-page relocation fixups).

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
use crate::lib::memory::protect::{
    MM_PROT_EXECUTE_READ, MM_PROT_EXECUTE_WRITECOPY, MM_PROT_NOACCESS, MM_PROT_READONLY,
    MM_PROT_WRITECOPY,
};
use alloc::vec::Vec;

const PAGE_USIZE: usize = PAGE_SIZE as usize;

/// PE section characteristic flags used to compute page protection.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Hard ceiling on 4 KiB pages per user `SEC_IMAGE` section (1 GiB).
pub const MAX_IMAGE_PAGES: usize = 0x4_0000;

/// Per-page backing description for one 4 KiB page of a `SEC_IMAGE` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImagePageDesc {
    /// File offset where the initialized bytes for this page start.
    pub file_off: u32,
    /// Number of bytes (`0..=4096`) to copy from the file; remainder is zero-filled.
    pub copy_len: u16,
    /// Initial NK 5-bit `MM_PROT_*` protection.
    pub mm_prot: u8,
}

/// Pure metadata for one PE section used by [`build_image_page_descs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSlice {
    pub rva: u32,
    pub mem_size: u32,
    pub raw_off: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

/// Failure constructing an image's page-descriptor table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageLayoutError {
    /// `SizeOfImage` rounded to pages is zero or exceeds [`MAX_IMAGE_PAGES`].
    InvalidImageSize,
    /// Allocation for the page-descriptor table failed.
    OutOfMemory,
}

/// Translate PE section characteristics (`SCN_MEM_*`) into NK's 5-bit `MM_PROT_*`.
/// Writable image sections start as copy-on-write (`WRITECOPY` / `EXECUTE_WRITECOPY`).
#[inline]
pub const fn pe_chars_to_mm_prot(chars: u32, no_exec: bool) -> u8 {
    let w = (chars & SCN_MEM_WRITE) != 0;
    let x = !no_exec && (chars & SCN_MEM_EXECUTE) != 0;
    let r = (chars & SCN_MEM_READ) != 0;
    match (w, x, r) {
        (true, true, _) => MM_PROT_EXECUTE_WRITECOPY,
        (true, false, _) => MM_PROT_WRITECOPY,
        (false, true, _) => MM_PROT_EXECUTE_READ,
        (false, false, true) => MM_PROT_READONLY,
        (false, false, false) => MM_PROT_NOACCESS,
    }
}

/// Build the per-page descriptor table for a PE image with `size_of_image`,
/// `size_of_headers`, `file_size`, and `sections`.
///
/// Returns `(aligned_image_size, pages)` where `pages.len() == aligned_image_size / 4096`.
/// Overlapping sections follow Windows/PE last-writer-wins order.
pub fn build_image_page_descs(
    size_of_image: u32,
    size_of_headers: u32,
    file_size: u64,
    sections: impl IntoIterator<Item = SectionSlice>,
    no_exec: bool,
) -> Result<(u64, Vec<ImagePageDesc>), ImageLayoutError> {
    let Some(image_size) = u64::from(size_of_image).checked_next_multiple_of(PAGE_SIZE) else {
        return Err(ImageLayoutError::InvalidImageSize);
    };
    let npages_u64 = image_size / PAGE_SIZE;
    let Ok(npages) = usize::try_from(npages_u64) else {
        return Err(ImageLayoutError::InvalidImageSize);
    };
    if npages == 0 || npages > MAX_IMAGE_PAGES {
        return Err(ImageLayoutError::InvalidImageSize);
    }

    let mut pages = Vec::new();
    if pages.try_reserve_exact(npages).is_err() {
        return Err(ImageLayoutError::OutOfMemory);
    }
    pages.resize(
        npages,
        ImagePageDesc {
            file_off: 0,
            copy_len: 0,
            mm_prot: MM_PROT_NOACCESS,
        },
    );

    // Headers occupy `[0, min(size_of_headers, file_size))` as read-only.
    let hdr_bytes =
        usize::try_from(u64::from(size_of_headers).min(file_size)).unwrap_or(usize::MAX);
    let hdr_pages = hdr_bytes.div_ceil(PAGE_USIZE).min(npages);
    for (p, desc) in pages.iter_mut().enumerate().take(hdr_pages) {
        let off = p.saturating_mul(PAGE_USIZE);
        let len = hdr_bytes.saturating_sub(off).min(PAGE_USIZE);
        desc.file_off = u32::try_from(off).unwrap_or(u32::MAX);
        desc.copy_len = len as u16;
        desc.mm_prot = MM_PROT_READONLY;
    }

    // Each PE section maps `[s.rva, s.rva + s.mem_size)`.
    for s in sections {
        let rva = s.rva as usize;
        let mem_sz = s.mem_size as usize;
        let raw_sz = (s.raw_size as usize).min(mem_sz);
        let prot = pe_chars_to_mm_prot(s.characteristics, no_exec);
        let first_pg = rva / PAGE_USIZE;
        let end_pg = rva.saturating_add(mem_sz).div_ceil(PAGE_USIZE).min(npages);
        for (pg, slot) in pages.iter_mut().enumerate().take(end_pg).skip(first_pg) {
            let pg_rva = pg.saturating_mul(PAGE_USIZE);
            let rel = pg_rva.saturating_sub(rva);
            let copy_len = if rel < raw_sz {
                raw_sz.saturating_sub(rel).min(PAGE_USIZE)
            } else {
                0
            };
            let file_off = if copy_len > 0 {
                s.raw_off
                    .saturating_add(u32::try_from(rel).unwrap_or(u32::MAX))
            } else {
                0
            };
            *slot = ImagePageDesc {
                file_off,
                copy_len: copy_len as u16,
                mm_prot: prot,
            };
        }
    }

    Ok((image_size, pages))
}

/// Error returned by [`read_unrelocated_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageReadError<E> {
    /// Requested RVA span falls outside `pages`.
    OutOfBounds,
    /// Underlying file/source read callback failed.
    Source(E),
}

/// Read un-relocated image bytes at arbitrary `rva` into `out` using `pages`
/// and a backing reader `read_at(file_offset, dst)`.
///
/// Bytes past a page's `copy_len` (BSS / zero-filled tail) are zeroed.
pub fn read_unrelocated_image<E>(
    pages: &[ImagePageDesc],
    rva: u32,
    out: &mut [u8],
    mut read_at: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<(), ImageReadError<E>> {
    let mut cur_rva = rva as usize;
    let mut dst = out;
    while !dst.is_empty() {
        let pg = cur_rva / PAGE_USIZE;
        let off = cur_rva % PAGE_USIZE;
        let chunk = dst.len().min(PAGE_USIZE.saturating_sub(off));
        let Some(desc) = pages.get(pg) else {
            return Err(ImageReadError::OutOfBounds);
        };
        let Some((head, tail)) = dst.split_at_mut_checked(chunk) else {
            return Err(ImageReadError::OutOfBounds);
        };
        let copy_len = usize::from(desc.copy_len);
        if off >= copy_len {
            head.fill(0);
        } else {
            let from_file = chunk.min(copy_len.saturating_sub(off));
            let Some((file_dst, zero_dst)) = head.split_at_mut_checked(from_file) else {
                return Err(ImageReadError::OutOfBounds);
            };
            let file_off = u64::from(desc.file_off).saturating_add(off as u64);
            read_at(file_off, file_dst).map_err(ImageReadError::Source)?;
            zero_dst.fill(0);
        }
        cur_rva = cur_rva.saturating_add(chunk);
        dst = tail;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_characteristics_map_to_cow_and_rx() {
        assert_eq!(
            pe_chars_to_mm_prot(SCN_MEM_READ | SCN_MEM_EXECUTE, false),
            MM_PROT_EXECUTE_READ
        );
        assert_eq!(
            pe_chars_to_mm_prot(SCN_MEM_READ | SCN_MEM_EXECUTE, true),
            MM_PROT_READONLY
        );
        assert_eq!(
            pe_chars_to_mm_prot(SCN_MEM_READ | SCN_MEM_WRITE, false),
            MM_PROT_WRITECOPY
        );
        assert_eq!(
            pe_chars_to_mm_prot(SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE, false),
            MM_PROT_EXECUTE_WRITECOPY
        );
        assert_eq!(
            pe_chars_to_mm_prot(SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE, true),
            MM_PROT_WRITECOPY
        );
        assert_eq!(pe_chars_to_mm_prot(SCN_MEM_READ, false), MM_PROT_READONLY);
        assert_eq!(pe_chars_to_mm_prot(0, false), MM_PROT_NOACCESS);
    }

    #[test]
    fn build_page_descs_covers_headers_sections_and_bss() {
        let sections = [
            SectionSlice {
                rva: 0x1000,
                mem_size: 0x1200,
                raw_off: 0x400,
                raw_size: 0x1200,
                characteristics: SCN_MEM_READ | SCN_MEM_EXECUTE,
            },
            SectionSlice {
                rva: 0x3000,
                mem_size: 0x2000,
                raw_off: 0x1600,
                raw_size: 0x800,
                characteristics: SCN_MEM_READ | SCN_MEM_WRITE,
            },
        ];
        let (size, pages) = build_image_page_descs(0x5000, 0x400, 0x2000, sections, false).unwrap();
        assert_eq!(size, 0x5000);
        assert_eq!(pages.len(), 5);
        // Header page
        assert_eq!(
            pages[0],
            ImagePageDesc {
                file_off: 0,
                copy_len: 0x400,
                mm_prot: MM_PROT_READONLY,
            }
        );
        // .text pages (1 full, 1 partial)
        assert_eq!(
            pages[1],
            ImagePageDesc {
                file_off: 0x400,
                copy_len: 0x1000,
                mm_prot: MM_PROT_EXECUTE_READ,
            }
        );
        assert_eq!(
            pages[2],
            ImagePageDesc {
                file_off: 0x1400,
                copy_len: 0x200,
                mm_prot: MM_PROT_EXECUTE_READ,
            }
        );
        // .data + BSS tail
        assert_eq!(
            pages[3],
            ImagePageDesc {
                file_off: 0x1600,
                copy_len: 0x800,
                mm_prot: MM_PROT_WRITECOPY,
            }
        );
        assert_eq!(
            pages[4],
            ImagePageDesc {
                file_off: 0,
                copy_len: 0,
                mm_prot: MM_PROT_WRITECOPY,
            }
        );
    }

    #[test]
    fn build_page_descs_rejects_zero_and_oversized() {
        assert_eq!(
            build_image_page_descs(0, 0, 0, [], false),
            Err(ImageLayoutError::InvalidImageSize)
        );
        let too_big = u32::try_from((MAX_IMAGE_PAGES + 1) * PAGE_USIZE).unwrap();
        assert_eq!(
            build_image_page_descs(too_big, 0, 0, [], false),
            Err(ImageLayoutError::InvalidImageSize)
        );
    }

    #[test]
    fn read_unrelocated_straddles_pages_and_zero_fills_bss() {
        let mut backing = alloc::vec![0u8; 0x3000];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
        let sections = [SectionSlice {
            rva: 0x1000,
            mem_size: 0x2000,
            raw_off: 0x400,
            raw_size: 0x1004,
            characteristics: SCN_MEM_READ,
        }];
        let (_, pages) =
            build_image_page_descs(0x3000, 0x400, backing.len() as u64, sections, false).unwrap();

        let mut read = |off: u64, dst: &mut [u8]| -> Result<(), u32> {
            let start = off as usize;
            dst.copy_from_slice(&backing[start..start + dst.len()]);
            Ok(())
        };
        let mut out = [0xAAu8; 16];
        read_unrelocated_image(&pages, 0x1FFC, &mut out, &mut read).unwrap();
        // First 4 bytes from end of page 1 (file_off 0x400 + 0xFFC = 0x13FC)
        assert_eq!(&out[0..4], &backing[0x13FC..0x1400]);
        // Next 4 bytes from start of page 2 (file_off 0x1400..0x1404)
        assert_eq!(&out[4..8], &backing[0x1400..0x1404]);
        // Remaining 8 bytes past copy_len are zeroed
        assert_eq!(&out[8..16], &[0u8; 8]);

        // Out-of-bounds read fails cleanly
        assert_eq!(
            read_unrelocated_image(&pages, 0x2FF8, &mut out, &mut read),
            Err(ImageReadError::OutOfBounds)
        );

        // Pure BSS page (off >= copy_len) zero-fills without calling read_at,
        // and source I/O errors propagate as ImageReadError::Source.
        let mut bss = [0x55u8; 8];
        let mut fail_read = |_: u64, _: &mut [u8]| -> Result<(), u32> { Err(42) };
        read_unrelocated_image(&pages, 0x2100, &mut bss, &mut fail_read).unwrap();
        assert_eq!(bss, [0u8; 8]);
        assert_eq!(
            read_unrelocated_image(&pages, 0x1000, &mut bss, &mut fail_read),
            Err(ImageReadError::Source(42))
        );
    }
}
