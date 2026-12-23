//! RTL atom table system call adapters
//! (`NtAddAtomEx`, `NtFindAtom`, `NtDeleteAtom`, `NtQueryInformationAtom`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::atom;
use crate::syscall::capture::{Requestor, UserInBuf, UserOut, UserOutBuf};
use alloc::vec::Vec;
use nk_ntabi::status::{
    NtError, NtResult, NtSuccess, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
};

fn capture_atom_name(atom_name: UserInBuf<'_>, length: u32) -> Result<Vec<u16>, NtError> {
    if atom_name.is_null() || length == 0 {
        return Ok(Vec::new());
    }
    if length > 512 || (length & 1) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let bytes = length as usize;
    let mut raw = crate::rt::try_zeroed_bytes(bytes)?;
    atom_name.copy_to_slice(&mut raw)?;
    let mut out = crate::rt::try_vec_with_capacity::<u16>(bytes >> 1)?;
    for &ch in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(ch);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    Ok(out)
}

/// `NtAddAtomEx`: add a string or integer atom to the global atom table.
pub(crate) fn add_atom_ex(
    _rq: &Requestor<'_>,
    atom_name: UserInBuf<'_>,
    length: u32,
    atom_out: UserOut<'_, u16>,
    flags: u32,
) -> NtResult {
    if atom_name.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let wide = capture_atom_name(atom_name, length)?;
    let val = atom::add_global_atom(wide, flags)?;
    atom_out.write_opt(val)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtFindAtom`: look up a string or integer atom in the global atom table.
pub(crate) fn find_atom(
    _rq: &Requestor<'_>,
    atom_name: UserInBuf<'_>,
    length: u32,
    atom_out: UserOut<'_, u16>,
) -> NtResult {
    if atom_name.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let wide = capture_atom_name(atom_name, length)?;
    let val = atom::find_global_atom(&wide)?;
    atom_out.write_opt(val)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtDeleteAtom`: decrement the reference count of an atom in the global table.
pub(crate) fn delete_atom(_rq: &Requestor<'_>, atom_val: u16) -> NtResult {
    NtSuccess::from_status(atom::delete_global_atom(atom_val))
}

/// `NtQueryInformationAtom`: query `AtomBasicInformation` (class 0).
pub(crate) fn query_information_atom(
    _rq: &Requestor<'_>,
    atom_val: u16,
    info_class: u32,
    mut info: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    if info_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let mut name_buf = [0u16; 256];
    let (usage, flags, name_len) = atom::query_global_atom(atom_val, &mut name_buf)?;
    let name_bytes = u32::try_from(name_len.saturating_mul(2)).unwrap_or(u32::MAX);
    // `ATOM_BASIC_INFORMATION`: UsageCount(u16), Flags(u16), NameLength(u16), Name[1](u16)
    let needed = name_bytes.saturating_add(8);
    return_len.write_opt(needed)?;
    if info.is_null() || info_len < needed {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let mut out = crate::rt::try_vec_with_capacity::<u8>(needed as usize)?;
    out.extend_from_slice(&u16::try_from(usage).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(flags).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(name_bytes).unwrap_or(u16::MAX).to_le_bytes());
    let chars = (name_bytes as usize) >> 1;
    if let Some(slice) = name_buf.get(..chars) {
        for &ch in slice {
            out.extend_from_slice(&ch.to_le_bytes());
        }
    }
    out.extend_from_slice(&[0u8, 0u8]);
    info.copy_from_slice(&out)?;
    Ok(NtSuccess::SUCCESS)
}
