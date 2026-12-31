//! Microsoft System Deployment Image (`$SDI0001`) header and TOC helpers.
//!
//! Used by `nkload` when assembling an in-memory RAM-disk boot image from
//! `\boot\boot.sdi` + `\sources\boot.wim`: `boot.sdi` begins with a 4 KiB
//! header + TOC (`0x400`) containing a `PART` (NTFS RAM disk) blob and a
//! `WIM` placeholder entry whose byte length is patched to the appended
//! `boot.wim` size.

/// 8-byte signature at offset 0 of a valid SDI image.
pub const SDI_MAGIC: &[u8; 8] = b"$SDI0001";
/// Byte offset of the TOC array inside an SDI image.
pub const SDI_TOC_OFFSET: usize = 0x400;
/// Size of one SDI TOC entry in bytes.
pub const SDI_TOC_ENTRY_SIZE: usize = 64;
/// Maximum TOC entries in the 3 KiB TOC area (`0x400..0x1000`).
pub const SDI_MAX_ENTRIES: usize = 48;

/// One parsed `$SDI0001` TOC entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdiBlob {
    /// 8-byte ASCII blob type (NUL-padded), e.g. `b"PART\0\0\0\0"` or `b"WIM\0\0\0\0\0"`.
    pub kind: [u8; 8],
    pub attr: u64,
    pub offset: u64,
    pub size: u64,
    pub base: u64,
    /// TOC entry index (`0..SDI_MAX_ENTRIES`).
    pub index: usize,
}

impl SdiBlob {
    pub fn is_type(&self, tag: &[u8]) -> bool {
        let len = self.kind.iter().position(|&b| b == 0).unwrap_or(8);
        &self.kind[..len] == tag
    }
}

/// Errors parsing or patching an SDI image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdiError {
    TooSmall,
    BadMagic,
    MissingPart,
    MissingWimSlot,
    OutOfBounds,
}

/// Validate `$SDI0001` magic and locate a TOC entry by ASCII tag (`b"PART"`, `b"WIM"`).
pub fn find_blob(sdi: &[u8], tag: &[u8]) -> Result<SdiBlob, SdiError> {
    if sdi.len() < SDI_TOC_OFFSET + SDI_TOC_ENTRY_SIZE {
        return Err(SdiError::TooSmall);
    }
    if &sdi[..8] != SDI_MAGIC {
        return Err(SdiError::BadMagic);
    }
    for index in 0..SDI_MAX_ENTRIES {
        let off = SDI_TOC_OFFSET + index * SDI_TOC_ENTRY_SIZE;
        if off + SDI_TOC_ENTRY_SIZE > sdi.len() {
            break;
        }
        let ent = &sdi[off..off + SDI_TOC_ENTRY_SIZE];
        if ent[..8] == [0u8; 8] {
            break;
        }
        let mut kind = [0u8; 8];
        kind.copy_from_slice(&ent[..8]);
        let blob = SdiBlob {
            kind,
            attr: u64::from_le_bytes(ent[8..16].try_into().unwrap()),
            offset: u64::from_le_bytes(ent[16..24].try_into().unwrap()),
            size: u64::from_le_bytes(ent[24..32].try_into().unwrap()),
            base: u64::from_le_bytes(ent[32..40].try_into().unwrap()),
            index,
        };
        if blob.is_type(tag) {
            return Ok(blob);
        }
    }
    Err(if tag == b"PART" {
        SdiError::MissingPart
    } else {
        SdiError::MissingWimSlot
    })
}

/// Layout of a combined in-memory SDI + WIM RAM-disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdiWimLayout {
    /// Byte offset of the `PART` NTFS boot volume inside the SDI image (typically `0x2000`).
    pub part_offset: u64,
    /// Byte length of the `PART` NTFS boot volume.
    pub part_size: u64,
    /// Byte offset where the untouched `boot.wim` payload is placed (typically `0x306000`).
    pub wim_offset: u64,
    /// Byte length of the untouched `boot.wim` payload.
    pub wim_size: u64,
    /// Total contiguous RAM bytes required (`wim_offset + wim_size`, page-aligned up by caller).
    pub total_size: u64,
}

/// Inspect `sdi` and compute the combined in-memory layout for appending `wim_size` bytes.
pub fn plan_sdi_wim(sdi: &[u8], wim_size: u64) -> Result<SdiWimLayout, SdiError> {
    let part = find_blob(sdi, b"PART")?;
    let wim = find_blob(sdi, b"WIM")?;
    let part_end = part
        .offset
        .checked_add(part.size)
        .ok_or(SdiError::OutOfBounds)?;
    if part.size == 0 || part_end > sdi.len() as u64 {
        return Err(SdiError::OutOfBounds);
    }
    if wim.offset < part_end || wim.offset > sdi.len() as u64 {
        return Err(SdiError::OutOfBounds);
    }
    let total_size = wim
        .offset
        .checked_add(wim_size)
        .ok_or(SdiError::OutOfBounds)?;
    Ok(SdiWimLayout {
        part_offset: part.offset,
        part_size: part.size,
        wim_offset: wim.offset,
        wim_size,
        total_size,
    })
}

/// Patch the `WIM` TOC entry's size field in an in-memory SDI header buffer to
/// `wim_size` (matching what `winload` does after appending `boot.wim`).
pub fn patch_wim_size(sdi_buf: &mut [u8], wim_size: u64) -> Result<(), SdiError> {
    let wim = find_blob(sdi_buf, b"WIM")?;
    let size_off = SDI_TOC_OFFSET + wim.index * SDI_TOC_ENTRY_SIZE + 24;
    if size_off + 8 > sdi_buf.len() {
        return Err(SdiError::OutOfBounds);
    }
    sdi_buf[size_off..size_off + 8].copy_from_slice(&wim_size.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_sdi(
        part_off: u64,
        part_sz: u64,
        wim_off: u64,
        total_len: usize,
    ) -> alloc::vec::Vec<u8> {
        let mut buf = vec![0u8; total_len];
        buf[..8].copy_from_slice(SDI_MAGIC);
        let e0 = SDI_TOC_OFFSET;
        buf[e0..e0 + 4].copy_from_slice(b"PART");
        buf[e0 + 16..e0 + 24].copy_from_slice(&part_off.to_le_bytes());
        buf[e0 + 24..e0 + 32].copy_from_slice(&part_sz.to_le_bytes());
        let e1 = SDI_TOC_OFFSET + SDI_TOC_ENTRY_SIZE;
        buf[e1..e1 + 3].copy_from_slice(b"WIM");
        buf[e1 + 16..e1 + 24].copy_from_slice(&wim_off.to_le_bytes());
        buf
    }

    #[test]
    fn sdi_bounds_overflow_and_patch_validation() {
        assert_eq!(find_blob(&[0u8; 64], b"PART"), Err(SdiError::TooSmall));
        let mut bad_magic = vec![0u8; 0x1000];
        bad_magic[..8].copy_from_slice(b"NOPE0000");
        assert_eq!(find_blob(&bad_magic, b"PART"), Err(SdiError::BadMagic));

        let mut no_part = vec![0u8; 0x1000];
        no_part[..8].copy_from_slice(SDI_MAGIC);
        assert_eq!(find_blob(&no_part, b"PART"), Err(SdiError::MissingPart));
        assert_eq!(find_blob(&no_part, b"WIM"), Err(SdiError::MissingWimSlot));

        // Overflow in `part.offset + part.size` and `wim.offset + wim_size`.
        let ovf_part = make_sdi(u64::MAX - 8, 16, 0x2000, 0x3000);
        assert_eq!(plan_sdi_wim(&ovf_part, 0x1000), Err(SdiError::OutOfBounds));
        let mut ok = make_sdi(0x1000, 0x1000, 0x2000, 0x3000);
        assert_eq!(plan_sdi_wim(&ok, u64::MAX), Err(SdiError::OutOfBounds));
        let plan = plan_sdi_wim(&ok, 0x4000).unwrap();
        assert_eq!(plan.total_size, 0x6000);
        patch_wim_size(&mut ok, 0x4000).unwrap();
        assert_eq!(find_blob(&ok, b"WIM").unwrap().size, 0x4000);
    }
}
