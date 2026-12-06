//! Validation of Windows `FILE_FULL_EA_INFORMATION` buffers
//! (`IoCheckEaBufferValidity`).
//!
//! Each entry in the buffer has a 9-byte fixed prefix:
//! - `0..4`: `NextEntryOffset: u32` (0 for last entry; otherwise 4-byte aligned
//!   delta to the next entry)
//! - `4`: `Flags: u8`
//! - `5`: `EaNameLength: u8` (excluding NUL terminator)
//! - `6..8`: `EaValueLength: u16`
//! - `8..8 + EaNameLength`: ASCII EA name bytes
//! - `8 + EaNameLength`: NUL terminator (`0`)
//! - `9 + EaNameLength..9 + EaNameLength + EaValueLength`: opaque EA value

use nk_pod::ByteSource;

/// Minimum bytes in a single `FILE_FULL_EA_INFORMATION` entry (header + NUL).
const MIN_ENTRY_LEN: usize = 9;

/// Validate a packed `FILE_FULL_EA_INFORMATION` buffer, returning `Ok(())` if
/// every entry is well-formed and fits inside `buf`, or `Err(offset)` naming
/// the byte offset of the first malformed entry (matching Windows
/// `IoCheckEaBufferValidity` / `STATUS_EA_LIST_INCONSISTENT`).
pub fn validate_full_ea_list(buf: &(impl ByteSource + ?Sized)) -> Result<(), usize> {
    if buf.len() < MIN_ENTRY_LEN {
        return Err(0);
    }
    let mut offset = 0usize;
    loop {
        let rem = buf.len().checked_sub(offset).ok_or(offset)?;
        if rem < MIN_ENTRY_LEN {
            return Err(offset);
        }
        let next = buf.get_u32_le(offset).ok_or(offset)? as usize;
        let name_len = usize::from(buf.get_u8(offset + 5).ok_or(offset)?);
        let val_len = usize::from(buf.get_u16_le(offset + 6).ok_or(offset)?);
        let entry_len = 8usize
            .checked_add(name_len)
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(val_len))
            .ok_or(offset)?;
        if entry_len > rem {
            return Err(offset);
        }
        // `EaName` must be NUL-terminated at `offset + 8 + name_len`.
        if buf.get_u8(offset + 8 + name_len) != Some(0) {
            return Err(offset);
        }
        if next == 0 {
            return Ok(());
        }
        let aligned = (entry_len + 3) & !3;
        if next != aligned || next > i32::MAX as usize || next > rem {
            return Err(offset);
        }
        offset = offset.checked_add(next).ok_or(offset)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec::Vec;

    fn pack_entry(next: u32, flags: u8, name: &[u8], val: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&next.to_le_bytes());
        v.push(flags);
        v.push(name.len() as u8);
        v.extend_from_slice(&(val.len() as u16).to_le_bytes());
        v.extend_from_slice(name);
        v.push(0);
        v.extend_from_slice(val);
        v
    }

    #[test]
    fn valid_afd_open_packet_single_entry() {
        let pkt = pack_entry(0, 0, b"AfdOpenPacketXX", &[0u8; 40]);
        assert_eq!(validate_full_ea_list(pkt.as_slice()), Ok(()));
    }

    #[test]
    fn valid_chained_entries_with_padding() {
        let mut e1 = pack_entry(0, 0, b"First", b"abc");
        let pad = (4 - (e1.len() % 4)) % 4;
        e1.resize(e1.len() + pad, 0);
        let next = e1.len() as u32;
        e1[0..4].copy_from_slice(&next.to_le_bytes());
        let e2 = pack_entry(0, 0, b"Second", b"xyz123");
        e1.extend_from_slice(&e2);
        assert_eq!(validate_full_ea_list(e1.as_slice()), Ok(()));
    }

    #[test]
    fn rejects_short_unterminated_unaligned_and_oob() {
        assert_eq!(validate_full_ea_list(&[0u8; 4]), Err(0));

        // Missing NUL terminator
        let mut bad_nul = pack_entry(0, 0, b"Afd", b"12");
        bad_nul[8 + 3] = b'X';
        assert_eq!(validate_full_ea_list(bad_nul.as_slice()), Err(0));

        // Truncated value
        let mut trunc = pack_entry(0, 0, b"Afd", b"1234");
        trunc.pop();
        assert_eq!(validate_full_ea_list(trunc.as_slice()), Err(0));

        // Unaligned NextEntryOffset
        let mut unaligned = pack_entry(13, 0, b"A", b"1");
        unaligned.resize(32, 0);
        assert_eq!(validate_full_ea_list(unaligned.as_slice()), Err(0));

        // NextEntryOffset smaller than entry length
        let mut small_next = pack_entry(8, 0, b"AfdOpen", b"1234");
        small_next.resize(64, 0);
        assert_eq!(validate_full_ea_list(small_next.as_slice()), Err(0));

        // NextEntryOffset pointing past end
        let oob = pack_entry(64, 0, b"Afd", b"1");
        assert_eq!(validate_full_ea_list(oob.as_slice()), Err(0));
    }
}
