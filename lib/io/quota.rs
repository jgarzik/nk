//! Validation of Windows `FILE_QUOTA_INFORMATION` buffers
//! (`IoCheckQuotaBufferValidity`).
//!
//! Each entry has a `0x28`-byte header followed by a variable-length `SID`:
//! - `0..4`: `NextEntryOffset: u32` (0 for last entry; else 8-byte aligned >= entry size)
//! - `4..8`: `SidLength: u32` (must equal `RtlLengthSid(&entry.Sid)`)
//! - `8..40`: `ChangeTime`, `QuotaUsed`, `QuotaThreshold`, `QuotaLimit` (`4 * i64`)
//! - `40..40 + SidLength`: valid Windows `SID` (revision == 1, `SubAuthorityCount <= 15`)

/// Minimum bytes in a `FILE_QUOTA_INFORMATION` entry (`0x28` header + `0x0C` min SID).
const MIN_QUOTA_ENTRY: usize = 0x34;
/// Offset of `Sid` inside `FILE_QUOTA_INFORMATION`.
const SID_OFFSET: usize = 0x28;
/// Maximum sub-authorities in a valid Windows `SID` (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// Error kind matching Windows `IoCheckQuotaBufferValidity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    /// Buffer length exceeds `i32::MAX` (`STATUS_EA_LIST_INCONSISTENT`).
    LengthTooLarge,
    /// Base pointer not 8-byte aligned (`STATUS_DATATYPE_MISALIGNMENT`).
    Misaligned,
    /// Entry at byte offset `usize` is malformed (`STATUS_QUOTA_LIST_INCONSISTENT`).
    Inconsistent(usize),
}

/// Validate a packed `FILE_QUOTA_INFORMATION` buffer.
pub fn validate_quota_list(buf: &[u8], base_aligned_8: bool) -> Result<(), QuotaError> {
    if buf.len() > i32::MAX as usize {
        return Err(QuotaError::LengthTooLarge);
    }
    if !base_aligned_8 {
        return Err(QuotaError::Misaligned);
    }
    let mut offset = 0usize;
    loop {
        let rem = buf.len().saturating_sub(offset);
        if rem < MIN_QUOTA_ENTRY {
            return Err(QuotaError::Inconsistent(offset));
        }
        let sid_rev = buf[offset + SID_OFFSET];
        let sub_auth = usize::from(buf[offset + SID_OFFSET + 1]);
        if sid_rev != 1 || sub_auth > MAX_SUB_AUTHORITIES {
            return Err(QuotaError::Inconsistent(offset));
        }
        let actual_sid_len = 8 + 4 * sub_auth;
        let entry_len = SID_OFFSET + actual_sid_len;
        if rem < entry_len {
            return Err(QuotaError::Inconsistent(offset));
        }
        let declared_sid_len = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        if declared_sid_len != actual_sid_len {
            return Err(QuotaError::Inconsistent(offset));
        }
        let next = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        if next == 0 {
            return Ok(());
        }
        let next_usize = next as usize;
        if (next as i32) < 0 || next_usize < entry_len || (next_usize & 7) != 0 || next_usize > rem
        {
            return Err(QuotaError::Inconsistent(offset));
        }
        offset += next_usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    fn pack_quota(next: u32, sub_auths: &[u32]) -> Vec<u8> {
        let sid_len = 8 + 4 * sub_auths.len();
        let mut v = vec![0u8; SID_OFFSET + sid_len];
        v[0..4].copy_from_slice(&next.to_le_bytes());
        v[4..8].copy_from_slice(&(sid_len as u32).to_le_bytes());
        v[SID_OFFSET] = 1; // Revision = 1
        v[SID_OFFSET + 1] = sub_auths.len() as u8;
        v[SID_OFFSET + 7] = 5; // SECURITY_NT_AUTHORITY
        for (i, &sa) in sub_auths.iter().enumerate() {
            let at = SID_OFFSET + 8 + 4 * i;
            v[at..at + 4].copy_from_slice(&sa.to_le_bytes());
        }
        v
    }

    #[test]
    fn valid_single_and_chained_quota_entries() {
        let single = pack_quota(0, &[18]);
        assert_eq!(validate_quota_list(&single, true), Ok(()));

        let mut e1 = pack_quota(0, &[18]);
        let pad = (8 - (e1.len() % 8)) % 8;
        e1.resize(e1.len() + pad, 0);
        let next = e1.len() as u32;
        e1[0..4].copy_from_slice(&next.to_le_bytes());
        let e2 = pack_quota(0, &[32, 544]);
        e1.extend_from_slice(&e2);
        assert_eq!(validate_quota_list(&e1, true), Ok(()));
    }

    #[test]
    fn rejects_misaligned_bad_sid_and_bad_next() {
        let good = pack_quota(0, &[18]);
        assert_eq!(
            validate_quota_list(&good, false),
            Err(QuotaError::Misaligned)
        );
        assert_eq!(
            validate_quota_list(&[0u8; 16], true),
            Err(QuotaError::Inconsistent(0))
        );

        let mut bad_rev = good.clone();
        bad_rev[SID_OFFSET] = 2;
        assert_eq!(
            validate_quota_list(&bad_rev, true),
            Err(QuotaError::Inconsistent(0))
        );

        let mut bad_sid_len = good.clone();
        bad_sid_len[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            validate_quota_list(&bad_sid_len, true),
            Err(QuotaError::Inconsistent(0))
        );

        let mut unaligned_next = pack_quota(0x34, &[18]);
        unaligned_next.resize(0x80, 0);
        assert_eq!(
            validate_quota_list(&unaligned_next, true),
            Err(QuotaError::Inconsistent(0))
        );
    }
}
