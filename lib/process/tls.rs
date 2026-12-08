//! Pure header validation, update planning, and result encoding for
//! `NtSetInformationProcess(ProcessTlsInformation = 35)` and
//! `NtSetInformationThread(ThreadZeroTlsCell = 10)`.
//!
//! Keeps all length/overflow checks, sentinel handling, and buffer layout
//! arithmetic host-testable in `#![forbid(unsafe_code)]`.

/// Byte length of the `PROCESS_TLS_INFORMATION` header.
pub const HDR_LEN: usize = 16;
/// Byte length of each `THREAD_TLS_INFORMATION` entry.
pub const ENTRY_LEN: usize = 24;
/// `ProcessTlsReplaceIndex`.
pub const OP_REPLACE_INDEX: u32 = 0;
/// `ProcessTlsReplaceVector`.
pub const OP_REPLACE_VECTOR: u32 = 1;
/// `THREAD_TLS_INFORMATION.Flags` bit indicating the slot/vector was replaced.
pub const FLAG_REPLACED: u32 = 2;
/// Maximum `ProcessTlsInformation` buffer accepted (256 KiB).
pub const MAX_TLS_INFO_BYTES: usize = 256 * 1024;
/// Maximum TLS slot count accepted for `ProcessTlsInformation`.
pub const MAX_TLS_SLOTS: usize = 4096;

/// `TLS_MINIMUM_AVAILABLE` inline TEB slots (`ThreadZeroTlsCell`).
pub const TLS_MINIMUM_AVAILABLE: u32 = 64;
/// `TLS_EXPANSION_SLOTS` overflow array slots (`ThreadZeroTlsCell`).
pub const TLS_EXPANSION_SLOTS: u32 = 1024;

/// Parsed `ProcessTlsInformation` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsOperation {
    /// Replace a single module TLS slot index (`ProcessTlsReplaceIndex`).
    ReplaceIndex { slot_index: usize },
    /// Replace the per-thread TLS pointer vector (`ProcessTlsReplaceVector`),
    /// copying `prev_len` existing 8-byte pointers into each replacement vector.
    ReplaceVector { prev_len: usize },
}

/// Validated `PROCESS_TLS_INFORMATION` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRequestHeader {
    pub operation: TlsOperation,
    pub count: usize,
}

/// Validation errors for `ProcessTlsInformation` header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// `STATUS_INFO_LENGTH_MISMATCH`
    InfoLengthMismatch,
    /// `STATUS_INSUFFICIENT_RESOURCES`
    InsufficientResources,
    /// `STATUS_INVALID_PARAMETER`
    InvalidParameter,
}

impl TlsRequestHeader {
    /// Validate the caller-supplied buffer length before capturing.
    pub const fn check_length(len: usize) -> Result<(), TlsError> {
        if len < HDR_LEN {
            return Err(TlsError::InfoLengthMismatch);
        }
        if len > MAX_TLS_INFO_BYTES {
            return Err(TlsError::InsufficientResources);
        }
        Ok(())
    }

    /// Parse and validate a captured `PROCESS_TLS_INFORMATION` buffer.
    pub fn parse(buf: &[u8]) -> Result<Self, TlsError> {
        Self::check_length(buf.len())?;
        let reserved = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let op_raw = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let index_or_prev_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        if reserved != 0 {
            return Err(TlsError::InvalidParameter);
        }
        let operation = match op_raw {
            OP_REPLACE_INDEX => {
                if index_or_prev_len >= MAX_TLS_SLOTS {
                    return Err(TlsError::InvalidParameter);
                }
                TlsOperation::ReplaceIndex {
                    slot_index: index_or_prev_len,
                }
            }
            OP_REPLACE_VECTOR => {
                if index_or_prev_len > MAX_TLS_SLOTS {
                    return Err(TlsError::InvalidParameter);
                }
                TlsOperation::ReplaceVector {
                    prev_len: index_or_prev_len,
                }
            }
            _ => return Err(TlsError::InvalidParameter),
        };
        let expected = count
            .checked_mul(ENTRY_LEN)
            .and_then(|n| n.checked_add(HDR_LEN))
            .ok_or(TlsError::InfoLengthMismatch)?;
        if buf.len() < expected {
            return Err(TlsError::InfoLengthMismatch);
        }
        Ok(Self { operation, count })
    }

    /// Byte size of the temporary copy buffer needed when `ReplaceVector` copies
    /// existing entries (`0` for `ReplaceIndex` or `prev_len == 0`).
    pub const fn copy_bytes(&self) -> usize {
        match self.operation {
            TlsOperation::ReplaceVector { prev_len } => prev_len.saturating_mul(8),
            TlsOperation::ReplaceIndex { .. } => 0,
        }
    }
}

/// Byte offset of `THREAD_TLS_INFORMATION` entry `entry_idx` within the buffer,
/// or `None` on arithmetic overflow.
pub const fn entry_offset(entry_idx: usize) -> Option<usize> {
    match entry_idx.checked_mul(ENTRY_LEN) {
        Some(n) => n.checked_add(HDR_LEN),
        None => None,
    }
}

/// Read the caller-provided replacement pointer (`NewTlsData`) from entry at `off`.
pub fn entry_new_ptr(buf: &[u8], off: usize) -> Option<u64> {
    let start = off.checked_add(8)?;
    let end = off.checked_add(16)?;
    let bytes: [u8; 8] = buf.get(start..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Write the completion fields (`Flags = FLAG_REPLACED`, `OldTlsData`, `ThreadId`)
/// into the `THREAD_TLS_INFORMATION` entry at `off`.
pub fn write_entry_result(buf: &mut [u8], off: usize, old_out: u64, tid: u64) -> bool {
    let Some(end) = off.checked_add(ENTRY_LEN) else {
        return false;
    };
    let Some(entry) = buf.get_mut(off..end) else {
        return false;
    };
    entry[0..4].copy_from_slice(&FLAG_REPLACED.to_le_bytes());
    entry[8..16].copy_from_slice(&old_out.to_le_bytes());
    entry[16..24].copy_from_slice(&tid.to_le_bytes());
    true
}

/// Action required for a single thread's TEB during `ProcessTlsInformation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadTlsStep {
    /// Thread has no active TLS vector (or sentinel on `ReplaceIndex`); skip it.
    Skip,
    /// `ReplaceVector`: optionally copy `copy_bytes` from `old_vec` to `new_ptr`
    /// (when `copy_from_old` is `Some`), then replace `*teb_tls_va = new_ptr` and
    /// report `old_out`.
    ReplaceVector {
        target_va: usize,
        copy_from_old: Option<usize>,
        old_out: u64,
    },
    /// `ReplaceIndex`: read `*slot_va` as `old_out` and replace `*slot_va = new_ptr`.
    ReplaceIndex { slot_va: usize },
}

/// Decide the per-thread action for `operation` given the thread's `teb_tls_va`
/// address and its current `ThreadLocalStoragePointer` value `old_vec`.
///
/// Returns `None` on address overflow (`STATUS_ACCESS_VIOLATION`).
pub fn plan_thread_step(
    operation: TlsOperation,
    teb_tls_va: usize,
    old_vec: u64,
) -> Option<ThreadTlsStep> {
    if old_vec == 0 {
        return Some(ThreadTlsStep::Skip);
    }
    let is_sentinel = old_vec == teb_tls_va as u64;
    match operation {
        TlsOperation::ReplaceVector { prev_len } => {
            let copy_from_old = (!is_sentinel && prev_len > 0).then_some(old_vec as usize);
            Some(ThreadTlsStep::ReplaceVector {
                target_va: teb_tls_va,
                copy_from_old,
                old_out: if is_sentinel { 0 } else { old_vec },
            })
        }
        TlsOperation::ReplaceIndex { slot_index } => {
            if is_sentinel {
                return Some(ThreadTlsStep::Skip);
            }
            let slot_va = (old_vec as usize).checked_add(slot_index.checked_mul(8)?)?;
            Some(ThreadTlsStep::ReplaceIndex { slot_va })
        }
    }
}

/// Validate a `ThreadZeroTlsCell` slot index.
pub const fn valid_zero_tls_slot(slot: u32) -> bool {
    slot < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS
}

/// Compute the target VA of an inline `TEB.TlsSlots[slot]` cell (for
/// `slot < TLS_MINIMUM_AVAILABLE`) or an expansion slot cell given `exp_base`.
pub const fn zero_tls_cell_va(
    slot: u32,
    teb_va: usize,
    tls_slots_off: usize,
    exp_base: Option<usize>,
) -> Option<usize> {
    if slot < TLS_MINIMUM_AVAILABLE {
        let Some(base) = teb_va.checked_add(tls_slots_off) else {
            return None;
        };
        base.checked_add((slot as usize) * 8)
    } else if slot < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS {
        let Some(exp) = exp_base else {
            return None;
        };
        if exp == 0 {
            return None;
        }
        exp.checked_add(((slot - TLS_MINIMUM_AVAILABLE) as usize) * 8)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_buf(
        reserved: u32,
        op: u32,
        count: u32,
        idx_or_prev: u32,
        extra_bytes: usize,
    ) -> alloc::vec::Vec<u8> {
        let mut buf = vec![0u8; HDR_LEN + (count as usize) * ENTRY_LEN + extra_bytes];
        buf[0..4].copy_from_slice(&reserved.to_le_bytes());
        buf[4..8].copy_from_slice(&op.to_le_bytes());
        buf[8..12].copy_from_slice(&count.to_le_bytes());
        buf[12..16].copy_from_slice(&idx_or_prev.to_le_bytes());
        buf
    }

    #[test]
    fn header_parsing_validates_bounds_and_operations() {
        assert_eq!(
            TlsRequestHeader::parse(&[0; 15]),
            Err(TlsError::InfoLengthMismatch)
        );
        assert_eq!(
            TlsRequestHeader::check_length(MAX_TLS_INFO_BYTES + 1),
            Err(TlsError::InsufficientResources)
        );
        let bad_res = make_buf(1, OP_REPLACE_INDEX, 1, 0, 0);
        assert_eq!(
            TlsRequestHeader::parse(&bad_res),
            Err(TlsError::InvalidParameter)
        );
        let bad_op = make_buf(0, 2, 1, 0, 0);
        assert_eq!(
            TlsRequestHeader::parse(&bad_op),
            Err(TlsError::InvalidParameter)
        );
        let bad_idx = make_buf(0, OP_REPLACE_INDEX, 1, MAX_TLS_SLOTS as u32, 0);
        assert_eq!(
            TlsRequestHeader::parse(&bad_idx),
            Err(TlsError::InvalidParameter)
        );
        let ok_vec = make_buf(0, OP_REPLACE_VECTOR, 2, MAX_TLS_SLOTS as u32, 0);
        let parsed = TlsRequestHeader::parse(&ok_vec).unwrap();
        assert_eq!(
            parsed,
            TlsRequestHeader {
                operation: TlsOperation::ReplaceVector {
                    prev_len: MAX_TLS_SLOTS
                },
                count: 2,
            }
        );
        assert_eq!(parsed.copy_bytes(), MAX_TLS_SLOTS * 8);

        // Short buffer for declared count is rejected.
        let mut short = make_buf(0, OP_REPLACE_INDEX, 1, 3, 0);
        short.pop();
        assert_eq!(
            TlsRequestHeader::parse(&short),
            Err(TlsError::InfoLengthMismatch)
        );
    }

    #[test]
    fn thread_step_planning_and_entry_encoding() {
        let teb_tls = 0x1000_0058usize;
        assert_eq!(
            plan_thread_step(TlsOperation::ReplaceVector { prev_len: 4 }, teb_tls, 0),
            Some(ThreadTlsStep::Skip)
        );
        // Sentinel: old_vec == teb_tls_va reports old_out = 0 and skips copy.
        assert_eq!(
            plan_thread_step(
                TlsOperation::ReplaceVector { prev_len: 4 },
                teb_tls,
                teb_tls as u64
            ),
            Some(ThreadTlsStep::ReplaceVector {
                target_va: teb_tls,
                copy_from_old: None,
                old_out: 0,
            })
        );
        // Sentinel on ReplaceIndex is skipped.
        assert_eq!(
            plan_thread_step(
                TlsOperation::ReplaceIndex { slot_index: 2 },
                teb_tls,
                teb_tls as u64
            ),
            Some(ThreadTlsStep::Skip)
        );
        // Normal ReplaceIndex computes old_vec + slot_index * 8.
        assert_eq!(
            plan_thread_step(
                TlsOperation::ReplaceIndex { slot_index: 3 },
                teb_tls,
                0x2000
            ),
            Some(ThreadTlsStep::ReplaceIndex {
                slot_va: 0x2000 + 24
            })
        );
        // Overflow rejected.
        assert_eq!(
            plan_thread_step(
                TlsOperation::ReplaceIndex { slot_index: 1 },
                teb_tls,
                u64::MAX
            ),
            None
        );

        let mut buf = make_buf(0, OP_REPLACE_INDEX, 1, 0, 0);
        let off = entry_offset(0).unwrap();
        buf[off + 8..off + 16].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
        assert_eq!(entry_new_ptr(&buf, off), Some(0xDEAD_BEEF));
        assert!(write_entry_result(&mut buf, off, 0x1111, 0x2222));
        assert_eq!(&buf[off..off + 4], &FLAG_REPLACED.to_le_bytes());
        assert_eq!(&buf[off + 8..off + 16], &0x1111u64.to_le_bytes());
        assert_eq!(&buf[off + 16..off + 24], &0x2222u64.to_le_bytes());
        assert_eq!(entry_offset(usize::MAX), None);
        assert_eq!(entry_new_ptr(&buf, usize::MAX - 4), None);
        assert!(!write_entry_result(&mut buf, usize::MAX - 4, 0, 0));
    }

    #[test]
    fn zero_tls_cell_addressing() {
        assert!(valid_zero_tls_slot(0));
        assert!(valid_zero_tls_slot(63));
        assert!(valid_zero_tls_slot(64));
        assert!(valid_zero_tls_slot(64 + 1023));
        assert!(!valid_zero_tls_slot(64 + 1024));
        assert_eq!(zero_tls_cell_va(2, 0x1000, 0x1480, None), Some(0x2490));
        assert_eq!(zero_tls_cell_va(64, 0x1000, 0x1480, None), None);
        assert_eq!(zero_tls_cell_va(64, 0x1000, 0x1480, Some(0)), None);
        assert_eq!(
            zero_tls_cell_va(66, 0x1000, 0x1480, Some(0x5000)),
            Some(0x5010)
        );
    }

    #[test]
    fn tls_header_parser_survives_prng_sweep() {
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut buf = alloc::vec::Vec::new();
        buf.try_reserve_exact(128).unwrap();
        for _ in 0..2_000 {
            buf.clear();
            let n = (next() as usize) % 128;
            for _ in 0..n {
                buf.push(next() as u8);
            }
            if let Ok(hdr) = TlsRequestHeader::parse(&buf) {
                for i in 0..hdr.count {
                    let off = entry_offset(i).unwrap();
                    assert!(entry_new_ptr(&buf, off).is_some());
                }
            }
        }
    }
}
