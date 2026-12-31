//! Windows 10 `.LOG1` / `.LOG2` (`HvLE`) dirty-sector transaction logs,
//! Marvin32 integrity hashing, and crash-recovery replay.
//!
//! Layout follows Windows 8.1/10/11 new-format transaction logs (`FileType = 6`,
//! `HvLE` log entries):
//! - Base block (512 bytes): `regf` signature, `PrimarySequence == SecondarySequence`,
//!   `MajorVersion = 1`, `MinorVersion = 5`, `FileType = 6`, `FileFormat = 1`,
//!   `HeaderChecksum`.
//! - Sequence of 512-byte-aligned `HvLE` entries starting at offset 512:
//!   - `0x00..0x04`: `b"HvLE"`
//!   - `0x04..0x08`: `Size` (u32, total entry byte size, 512-byte multiple)
//!   - `0x08..0x0C`: `Flags` (u32, 0)
//!   - `0x0C..0x10`: `SequenceNumber` (u32)
//!   - `0x10..0x14`: `HiveBinsDataSize` (u32, 4 KiB multiple)
//!   - `0x14..0x18`: `DirtyPagesCount` (u32)
//!   - `0x18..0x20`: `Hash1` (u64, Marvin32 over `entry[40..Size]`)
//!   - `0x20..0x28`: `Hash2` (u64, Marvin32 over `entry[0..32]`)
//!   - `0x28..`: `DirtyPagesCount` descriptors of `(Offset: u32, Size: u32)`,
//!     followed by the concatenated dirty page bytes and zero-padding to `Size`.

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

use crate::lib::registry::regf::{BASE_BLOCK, checksum};
use alloc::vec::Vec;

/// Windows registry log Marvin32 seed (`SymCryptMarvin32ExpandSeed` in `ntoskrnl.exe`).
pub const MARVIN32_SEED: u64 = 0x82EF_4D88_7A4E_55C5;
/// Sector size for `HvLE` log headers and entry alignment.
pub const LOG_SECTOR: usize = 512;
/// Page size for dirty-page diffs and bin offsets.
pub const PAGE_SIZE: usize = 4096;
/// `HFILE_TYPE_LOG` (new format, Windows 8.1+).
pub const FILE_TYPE_LOG_NEW: u32 = 6;
/// Size of the fixed `HvLE` entry header.
pub const HVLE_HEADER: usize = 40;
/// The largest hive image (base block and bins) the format can address: a
/// stable cell index has 31 bits, so the bins hold at most 2 GiB. A hive
/// file or `HvLE` replay growth beyond it is [`LogError::Corrupt`]; within
/// it, memory for the image is reserved fallibly, so a size the system
/// cannot hold fails for want of memory rather than by fiat. (An installed
/// Windows 10's SOFTWARE hive is past 64 MiB.)
pub const MAX_HIVE_BYTES: usize = BASE_BLOCK + (1 << 31);

/// Why log construction or replay failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    /// Primary hive header is truncated, missing `regf`, or has a bad checksum.
    BadPrimary,
    /// Primary hive is dirty, and no valid log entries cover its sequence gap.
    MissingLog,
    /// Log entry specifies an out-of-bounds hive size or dirty-page range.
    Corrupt,
    /// Allocation failed.
    NoMemory,
}

/// Which transaction log file slot (`.LOG1` or `.LOG2`) an entry belongs to
/// or should be targeted on the next flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSlot {
    /// Primary transaction log (`.LOG1`).
    Log1,
    /// Alternate transaction log (`.LOG2`).
    Log2,
}

impl LogSlot {
    /// Alternate to the other transaction log slot.
    pub const fn other(self) -> Self {
        match self {
            Self::Log1 => Self::Log2,
            Self::Log2 => Self::Log1,
        }
    }

    /// File suffix for this log slot (`".LOG1"` or `".LOG2"`).
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Log1 => ".LOG1",
            Self::Log2 => ".LOG2",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Log1 => 0,
            Self::Log2 => 1,
        }
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[inline]
fn write_slice(dst: &mut [u8], off: usize, src: &[u8]) -> Option<()> {
    let end = off.checked_add(src.len())?;
    dst.get_mut(off..end)?.copy_from_slice(src);
    Some(())
}

#[inline]
fn marvin32_mix(p: &mut u32, q: &mut u32) {
    *q ^= *p;
    *p = p.rotate_left(20);
    *p = p.wrapping_add(*q);
    *q = q.rotate_left(9);
    *q ^= *p;
    *p = p.rotate_left(27);
    *p = p.wrapping_add(*q);
    *q = q.rotate_left(19);
}

/// Microsoft Marvin32 64-bit hash (used by `HvLE` `Hash1` and `Hash2`).
pub fn marvin32(data: &[u8], seed: u64) -> u64 {
    let mut lo = seed as u32;
    let mut hi = (seed >> 32) as u32;

    let (chunks, tail) = data.as_chunks::<4>();
    for chunk in chunks {
        lo = lo.wrapping_add(u32::from_le_bytes(*chunk));
        marvin32_mix(&mut lo, &mut hi);
    }

    let final_word: u32 = match *tail {
        [] => 0x0000_0080,
        [a] => 0x0000_8000 | u32::from(a),
        [a, b] => 0x0080_0000 | u32::from(a) | (u32::from(b) << 8),
        [a, b, c] => 0x8000_0000 | u32::from(a) | (u32::from(b) << 8) | (u32::from(c) << 16),
        // `as_chunks::<4>()` guarantees `tail.len() < 4`.
        _ => 0x0000_0080,
    };
    lo = lo.wrapping_add(final_word);
    marvin32_mix(&mut lo, &mut hi);
    marvin32_mix(&mut lo, &mut hi);

    u64::from(lo) | (u64::from(hi) << 32)
}

/// A contiguous run of dirty 4 KiB pages within the hive bins data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRange {
    /// Offset from the start of hive bins (file offset `BASE_BLOCK + offset`), 4 KiB-aligned.
    pub offset: u32,
    /// Length in bytes, 4 KiB-aligned and non-zero.
    pub size: u32,
}

/// Compute contiguous 4 KiB dirty page runs between `old_hive` (optional prior
/// flushed image) and `new_hive`. If `old_hive` is `None`, all bin pages in
/// `new_hive` are marked dirty.
pub fn diff_dirty_pages(
    old_hive: Option<&[u8]>,
    new_hive: &[u8],
) -> Result<Vec<DirtyRange>, LogError> {
    let new_bins = new_hive.get(BASE_BLOCK..).ok_or(LogError::BadPrimary)?;
    if new_bins.is_empty() || new_bins.len() & (PAGE_SIZE - 1) != 0 {
        return Err(LogError::BadPrimary);
    }
    let _ = u32::try_from(new_bins.len()).map_err(|_| LogError::BadPrimary)?;
    let old_bins = old_hive.and_then(|o| o.get(BASE_BLOCK..));
    let mut ranges: Vec<DirtyRange> = Vec::new();
    let page_u32 = PAGE_SIZE as u32;

    for (p, new_page) in new_bins.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
        let off = p.checked_mul(PAGE_SIZE).ok_or(LogError::BadPrimary)?;
        let off_end = off.checked_add(PAGE_SIZE).ok_or(LogError::BadPrimary)?;
        let off_u32 = u32::try_from(off).map_err(|_| LogError::BadPrimary)?;
        let dirty = match old_bins.and_then(|ob| ob.get(off..off_end)) {
            Some(old_page) => old_page != new_page.as_slice(),
            None => true,
        };
        if dirty {
            if let Some(last) = ranges.last_mut()
                && last.offset.checked_add(last.size) == Some(off_u32)
            {
                last.size = last
                    .size
                    .checked_add(page_u32)
                    .ok_or(LogError::BadPrimary)?;
                continue;
            }
            ranges.try_reserve(1).map_err(|_| LogError::NoMemory)?;
            ranges.push(DirtyRange {
                offset: off_u32,
                size: page_u32,
            });
        }
    }
    Ok(ranges)
}

/// Build a complete Windows 10 `.LOG1`/`.LOG2` file containing a 512-byte
/// `regf` log base block (`FileType = 6`) followed by one `HvLE` log entry
/// capturing `dirty` pages from `new_hive` at `sequence`.
pub fn build_log_file(
    new_hive: &[u8],
    sequence: u32,
    dirty: &[DirtyRange],
) -> Result<Vec<u8>, LogError> {
    let new_bins = new_hive.get(BASE_BLOCK..).ok_or(LogError::BadPrimary)?;
    if new_bins.is_empty() || new_bins.len() & (PAGE_SIZE - 1) != 0 {
        return Err(LogError::BadPrimary);
    }
    let timestamp = new_hive.get(0x0C..0x14).ok_or(LogError::BadPrimary)?;
    let root_cell = new_hive.get(0x24..0x28).ok_or(LogError::BadPrimary)?;
    let bins_size = u32::try_from(new_bins.len()).map_err(|_| LogError::BadPrimary)?;
    let desc_bytes = dirty.len().checked_mul(8).ok_or(LogError::NoMemory)?;
    let mut payload_bytes = 0usize;
    for r in dirty {
        let end = (r.offset as usize)
            .checked_add(r.size as usize)
            .ok_or(LogError::BadPrimary)?;
        if end > new_bins.len()
            || (r.offset as usize) & (PAGE_SIZE - 1) != 0
            || (r.size as usize) & (PAGE_SIZE - 1) != 0
        {
            return Err(LogError::BadPrimary);
        }
        payload_bytes = payload_bytes
            .checked_add(r.size as usize)
            .ok_or(LogError::NoMemory)?;
    }

    let raw_entry_size = HVLE_HEADER
        .checked_add(desc_bytes)
        .and_then(|n| n.checked_add(payload_bytes))
        .ok_or(LogError::NoMemory)?;
    let entry_size = raw_entry_size
        .checked_add(LOG_SECTOR - 1)
        .map(|n| n & !(LOG_SECTOR - 1))
        .ok_or(LogError::NoMemory)?;
    let entry_size_u32 = u32::try_from(entry_size).map_err(|_| LogError::NoMemory)?;
    let dirty_len_u32 = u32::try_from(dirty.len()).map_err(|_| LogError::NoMemory)?;
    let total_size = LOG_SECTOR
        .checked_add(entry_size)
        .ok_or(LogError::NoMemory)?;

    let mut out = Vec::new();
    out.try_reserve_exact(total_size)
        .map_err(|_| LogError::NoMemory)?;
    out.resize(total_size, 0);

    // 512-byte log base block (`FileType = 6`).
    write_slice(&mut out, 0x00, b"regf").ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x04, &sequence.to_le_bytes()).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x08, &sequence.to_le_bytes()).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x0C, timestamp).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x14, &1u32.to_le_bytes()).ok_or(LogError::BadPrimary)?; // Major = 1
    write_slice(&mut out, 0x18, &5u32.to_le_bytes()).ok_or(LogError::BadPrimary)?; // Minor = 5
    write_slice(&mut out, 0x1C, &FILE_TYPE_LOG_NEW.to_le_bytes()).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x20, &1u32.to_le_bytes()).ok_or(LogError::BadPrimary)?; // Format = 1
    write_slice(&mut out, 0x24, root_cell).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x28, &bins_size.to_le_bytes()).ok_or(LogError::BadPrimary)?;
    write_slice(&mut out, 0x2C, &1u32.to_le_bytes()).ok_or(LogError::BadPrimary)?; // ClusteringFactor
    let hdr_sum = checksum(out.get(..LOG_SECTOR).ok_or(LogError::BadPrimary)?);
    write_slice(&mut out, 0x1FC, &hdr_sum.to_le_bytes()).ok_or(LogError::BadPrimary)?;

    // `HvLE` entry at offset 512.
    let entry_end = LOG_SECTOR
        .checked_add(entry_size)
        .ok_or(LogError::NoMemory)?;
    let entry = out
        .get_mut(LOG_SECTOR..entry_end)
        .ok_or(LogError::NoMemory)?;
    write_slice(entry, 0x00, b"HvLE").ok_or(LogError::NoMemory)?;
    write_slice(entry, 0x04, &entry_size_u32.to_le_bytes()).ok_or(LogError::NoMemory)?;
    write_slice(entry, 0x08, &0u32.to_le_bytes()).ok_or(LogError::NoMemory)?; // Flags
    write_slice(entry, 0x0C, &sequence.to_le_bytes()).ok_or(LogError::NoMemory)?;
    write_slice(entry, 0x10, &bins_size.to_le_bytes()).ok_or(LogError::NoMemory)?;
    write_slice(entry, 0x14, &dirty_len_u32.to_le_bytes()).ok_or(LogError::NoMemory)?;

    let mut pos = HVLE_HEADER;
    for r in dirty {
        write_slice(entry, pos, &r.offset.to_le_bytes()).ok_or(LogError::NoMemory)?;
        let pos_sz = pos.checked_add(4).ok_or(LogError::NoMemory)?;
        write_slice(entry, pos_sz, &r.size.to_le_bytes()).ok_or(LogError::NoMemory)?;
        pos = pos.checked_add(8).ok_or(LogError::NoMemory)?;
    }
    for r in dirty {
        let off = r.offset as usize;
        let sz = r.size as usize;
        let src_end = off.checked_add(sz).ok_or(LogError::BadPrimary)?;
        let src = new_bins.get(off..src_end).ok_or(LogError::BadPrimary)?;
        write_slice(entry, pos, src).ok_or(LogError::NoMemory)?;
        pos = pos.checked_add(sz).ok_or(LogError::NoMemory)?;
    }

    let hash1 = marvin32(
        entry.get(HVLE_HEADER..).ok_or(LogError::NoMemory)?,
        MARVIN32_SEED,
    );
    write_slice(entry, 0x18, &hash1.to_le_bytes()).ok_or(LogError::NoMemory)?;
    let hash2 = marvin32(entry.get(..0x20).ok_or(LogError::NoMemory)?, MARVIN32_SEED);
    write_slice(entry, 0x20, &hash2.to_le_bytes()).ok_or(LogError::NoMemory)?;

    Ok(out)
}

/// A parsed and Marvin32-verified `HvLE` log entry borrowing from its log buffer.
struct ParsedEntry<'a> {
    sequence: u32,
    bins_size: u32,
    root_cell_offset: u32,
    descriptors: &'a [u8],
    dirty_count: usize,
    payload: &'a [u8],
}

/// Parse all valid, Marvin32-verified `HvLE` entries from a `.LOG1`/`.LOG2` buffer.
fn parse_log_entries<'a>(log: &'a [u8]) -> Result<Vec<ParsedEntry<'a>>, LogError> {
    let mut out = Vec::new();
    let Some(base) = log.get(..LOG_SECTOR) else {
        return Ok(out);
    };
    if base.get(0..4) != Some(b"regf".as_slice()) {
        return Ok(out);
    }
    let Some(stored_sum) = read_u32_le(base, 0x1FC) else {
        return Ok(out);
    };
    if stored_sum != checksum(base) {
        return Ok(out);
    }
    if read_u32_le(base, 0x1C) != Some(FILE_TYPE_LOG_NEW) {
        return Ok(out);
    }
    let Some(root_cell_offset) = read_u32_le(base, 0x24) else {
        return Ok(out);
    };

    let mut off = LOG_SECTOR;
    while let Some(hdr_end) = off.checked_add(HVLE_HEADER)
        && let Some(hdr) = log.get(off..hdr_end)
    {
        if hdr.get(0..4) != Some(b"HvLE".as_slice()) {
            break;
        }
        let Some(size_u32) = read_u32_le(hdr, 4) else {
            break;
        };
        let size = size_u32 as usize;
        let Some(entry_end) = off.checked_add(size) else {
            break;
        };
        if size < HVLE_HEADER || size & (LOG_SECTOR - 1) != 0 {
            break;
        }
        let Some(entry) = log.get(off..entry_end) else {
            break;
        };
        let Some(hash1) = read_u64_le(entry, 0x18) else {
            break;
        };
        let Some(hash2) = read_u64_le(entry, 0x20) else {
            break;
        };
        let (Some(prefix), Some(body)) = (entry.get(..0x20), entry.get(HVLE_HEADER..)) else {
            break;
        };
        if marvin32(prefix, MARVIN32_SEED) != hash2 {
            break;
        }
        if marvin32(body, MARVIN32_SEED) != hash1 {
            break;
        }
        let (Some(sequence), Some(bins_size), Some(dirty_u32)) = (
            read_u32_le(entry, 0x0C),
            read_u32_le(entry, 0x10),
            read_u32_le(entry, 0x14),
        ) else {
            break;
        };
        let dirty_count = dirty_u32 as usize;
        if bins_size == 0 || (bins_size as usize) & (PAGE_SIZE - 1) != 0 {
            break;
        }
        let Some(desc_bytes) = dirty_count.checked_mul(8) else {
            break;
        };
        let Some(payload_start) = HVLE_HEADER.checked_add(desc_bytes) else {
            break;
        };
        let Some(descriptors) = entry.get(HVLE_HEADER..payload_start) else {
            break;
        };
        let mut total_dirty = 0usize;
        let mut valid_descs = true;
        for d in descriptors.as_chunks::<8>().0 {
            let d_off = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
            let d_sz = u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize;
            if d_off & (PAGE_SIZE - 1) != 0
                || d_sz == 0
                || d_sz & (PAGE_SIZE - 1) != 0
                || d_off
                    .checked_add(d_sz)
                    .is_none_or(|e| e > bins_size as usize)
            {
                valid_descs = false;
                break;
            }
            match total_dirty.checked_add(d_sz) {
                Some(n) => total_dirty = n,
                None => {
                    valid_descs = false;
                    break;
                }
            }
        }
        let Some(payload_end) = payload_start.checked_add(total_dirty) else {
            break;
        };
        if !valid_descs || payload_end > size {
            break;
        }
        let Some(payload) = entry.get(payload_start..payload_end) else {
            break;
        };
        out.try_reserve(1).map_err(|_| LogError::NoMemory)?;
        out.push(ParsedEntry {
            sequence,
            bins_size,
            root_cell_offset,
            descriptors,
            dirty_count,
            payload,
        });
        off = entry_end;
    }
    Ok(out)
}

/// Replay valid `.LOG1`/`.LOG2` `HvLE` entries onto a dirty primary hive image.
///
/// - If `primary` is already clean (`PrimarySequence == SecondarySequence`),
///   returns `Ok(0)` without modifying `primary`.
/// - If `primary` is dirty (`PrimarySequence != SecondarySequence`), gathers
///   all Marvin32-verified `HvLE` entries from `log1` and `log2`, applies the
///   contiguous chain starting at `SecondarySequence + 1`, updates
///   `PrimarySequence`, `SecondarySequence`, `HiveBinsDataSize`, and
///   `HeaderChecksum`, and returns the number of replayed entries.
#[cfg(test)]
pub fn replay(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<u32, LogError> {
    replay_with_slot(primary, log1, log2).map(|(applied, _)| applied)
}

/// Like [`replay`], additionally returning the active recovery log slot
/// (`Some(LogSlot::Log1)` for `.LOG1`, `Some(LogSlot::Log2)` for `.LOG2`)
/// that supplied the highest replayed sequence so the caller can target the
/// inactive log slot on the next flush.
pub fn replay_with_slot(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<(u32, Option<LogSlot>), LogError> {
    replay_with_slot_capped(primary, log1, log2, MAX_HIVE_BYTES)
}

/// Whether `primary` is a hive that was being written when that stopped: it
/// has to be replayed onto from its logs. What is no hive is not dirty.
pub fn is_dirty(primary: &[u8]) -> bool {
    primary.starts_with(b"regf") && read_u32_le(primary, 0x04) != read_u32_le(primary, 0x08)
}

/// Like [`replay_with_slot`], rejecting any `HvLE` entry whose `HiveBinsDataSize`
/// would expand `primary` beyond `max_hive_bytes`.
pub fn replay_with_slot_capped(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
    max_hive_bytes: usize,
) -> Result<(u32, Option<LogSlot>), LogError> {
    let base = primary.get(..BASE_BLOCK).ok_or(LogError::BadPrimary)?;
    if base.get(0..4) != Some(b"regf".as_slice()) {
        return Err(LogError::BadPrimary);
    }
    let stored_sum = read_u32_le(base, 0x1FC).ok_or(LogError::BadPrimary)?;
    if stored_sum != checksum(base) {
        return Err(LogError::BadPrimary);
    }
    let primary_seq = read_u32_le(base, 0x04).ok_or(LogError::BadPrimary)?;
    let secondary_seq = read_u32_le(base, 0x08).ok_or(LogError::BadPrimary)?;
    if primary_seq == secondary_seq {
        return Ok((0, None));
    }

    let mut entries: Vec<(LogSlot, ParsedEntry<'_>)> = Vec::new();
    for (slot, maybe_log) in [(LogSlot::Log1, log1), (LogSlot::Log2, log2)] {
        if let Some(buf) = maybe_log {
            let parsed = parse_log_entries(buf)?;
            entries
                .try_reserve(parsed.len())
                .map_err(|_| LogError::NoMemory)?;
            entries.extend(parsed.into_iter().map(|e| (slot, e)));
        }
    }

    // Apply contiguous entries starting from `secondary_seq + 1` (skipping 0 on wrap).
    let next_seq = |s: u32| {
        let n = s.wrapping_add(1);
        if n == 0 { 1 } else { n }
    };

    let mut expected = next_seq(secondary_seq);
    // Sort once in-place (O(N log N), zero scratch allocation) by cyclic
    // distance from `expected` (skipping 0), breaking ties deterministically
    // by `.LOG1` before `.LOG2`.
    let seq_distance = |seq: u32| -> u32 {
        if seq == 0 {
            u32::MAX
        } else {
            let mut d = seq.wrapping_sub(expected);
            if expected > seq {
                d = d.wrapping_sub(1);
            }
            d
        }
    };
    entries.sort_unstable_by_key(|(slot, e)| (seq_distance(e.sequence), slot.rank()));

    let mut applied = 0u32;
    let mut last_seq = secondary_seq;
    let mut last_slot: Option<LogSlot> = None;

    for (slot, entry) in &entries {
        if entry.sequence != expected {
            if applied > 0 && entry.sequence == last_seq {
                continue;
            }
            break;
        }
        let Some(target_len) = BASE_BLOCK.checked_add(entry.bins_size as usize) else {
            return Err(LogError::Corrupt);
        };
        if target_len > max_hive_bytes {
            return Err(LogError::Corrupt);
        }
        if let Some(grow) = target_len.checked_sub(primary.len())
            && grow > 0
        {
            primary.try_reserve(grow).map_err(|_| LogError::NoMemory)?;
        }
        primary.resize(target_len, 0);

        let mut p_off = 0usize;
        for d in entry
            .descriptors
            .as_chunks::<8>()
            .0
            .iter()
            .take(entry.dirty_count)
        {
            let d_off = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
            let d_sz = u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize;
            let Some(dst_start) = BASE_BLOCK.checked_add(d_off) else {
                return Err(LogError::Corrupt);
            };
            let Some(dst_end) = dst_start.checked_add(d_sz) else {
                return Err(LogError::Corrupt);
            };
            let Some(src_end) = p_off.checked_add(d_sz) else {
                return Err(LogError::Corrupt);
            };
            let Some(src_slice) = entry.payload.get(p_off..src_end) else {
                return Err(LogError::Corrupt);
            };
            let Some(dst_slice) = primary.get_mut(dst_start..dst_end) else {
                return Err(LogError::Corrupt);
            };
            dst_slice.copy_from_slice(src_slice);
            p_off = src_end;
        }
        if entry.root_cell_offset != 0 {
            write_slice(primary, 0x24, &entry.root_cell_offset.to_le_bytes())
                .ok_or(LogError::Corrupt)?;
        }
        write_slice(primary, 0x28, &entry.bins_size.to_le_bytes()).ok_or(LogError::Corrupt)?;
        last_seq = entry.sequence;
        last_slot = Some(*slot);
        applied = applied.checked_add(1).ok_or(LogError::Corrupt)?;
        expected = next_seq(expected);
    }

    if applied == 0 {
        return Err(LogError::MissingLog);
    }

    write_slice(primary, 0x04, &last_seq.to_le_bytes()).ok_or(LogError::Corrupt)?;
    write_slice(primary, 0x08, &last_seq.to_le_bytes()).ok_or(LogError::Corrupt)?;
    let new_sum = checksum(primary.get(..BASE_BLOCK).ok_or(LogError::Corrupt)?);
    write_slice(primary, 0x1FC, &new_sum.to_le_bytes()).ok_or(LogError::Corrupt)?;
    Ok((applied, last_slot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::registry::regf::{Regf, RegfError};
    use crate::lib::registry::save::save;
    use crate::lib::registry::writer::w;
    use crate::lib::registry::{Hive, import};

    #[test]
    fn marvin32_deterministic_and_sensitive() {
        let a = marvin32(b"Hello, Windows 10 HvLE!", MARVIN32_SEED);
        let b = marvin32(b"Hello, Windows 10 HvLE!", MARVIN32_SEED);
        let c = marvin32(b"Hello, Windows 10 HvLE?", MARVIN32_SEED);
        assert_eq!(a, b);
        assert_ne!(a, c);
        // Empty input produces a non-zero mixed value.
        assert_ne!(marvin32(b"", MARVIN32_SEED), 0);
    }

    #[test]
    fn only_a_hive_can_be_dirty() {
        let mut image = [0u8; 16];
        image[4] = 2;
        image[8] = 1;
        assert!(!is_dirty(&image));
        image[..4].copy_from_slice(b"regf");
        assert!(is_dirty(&image));
        image[8] = 2;
        assert!(!is_dirty(&image));
        assert!(!is_dirty(b""));
    }

    #[test]
    fn dirty_hive_recovers_via_hvle_log_after_torn_write() {
        // Build initial clean hive at seq = 1.
        let mut h = Hive::new();
        let root = h.root().unwrap();
        h.create(root, &w("Machine")).unwrap();
        let (sys, _) = h.create(root, &w("Machine\\System")).unwrap();
        h.create(sys, &w("Control")).unwrap();
        let (k1, _) = h.create(sys, &w("Control\\Session Manager")).unwrap();
        h.set_value(k1, &w("Before"), 4, &1u32.to_le_bytes())
            .unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        // Mutate hive and produce target image at seq = 2 (also grow hive bins with big value).
        h.set_value(k1, &w("After"), 4, &0xCAFE_BABEu32.to_le_bytes())
            .unwrap();
        let big = alloc::vec![0x5Au8; 20_000];
        h.set_value(k1, &w("Payload"), 3, &big).unwrap();
        let v2 = save(&h, sys, 2).unwrap();

        // Step 1 of Windows atomic flush: generate .LOG1 with dirty page diff.
        let dirty = diff_dirty_pages(Some(&v1), &v2).unwrap();
        assert!(!dirty.is_empty());
        let log1 = build_log_file(&v2, 2, &dirty).unwrap();

        // Simulate crash mid-flush: primary has PrimarySequence=2, SecondarySequence=1,
        // RootCellOffset from v2, and half-corrupted / stale bins!
        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes()); // PrimarySequence = 2
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes()); // SecondarySequence = 1 (dirty!)
        torn[0x24..0x28].copy_from_slice(&v2[0x24..0x28]);
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        // Corrupt a bin byte to prove replay overwrites torn primary bins cleanly.
        torn[BASE_BLOCK + 0x40] ^= 0xFF;

        // Without replay, Regf::parse must refuse the dirty hive.
        assert_eq!(Regf::parse(&torn).unwrap_err(), RegfError::Dirty);

        // Replay recovers the hive cleanly to seq = 2!
        let replayed = replay(&mut torn, Some(&log1), None).unwrap();
        assert_eq!(replayed, 1);

        let parsed = Regf::parse(&torn).unwrap();
        let mut h_rec = Hive::new();
        let rr = h_rec.root().unwrap();
        h_rec.create(rr, &w("Machine")).unwrap();
        let (sys_r, _) = h_rec.create(rr, &w("Machine\\System")).unwrap();
        import(&mut h_rec, sys_r, &parsed).unwrap();

        let kr = h_rec.open(sys_r, &w("Control\\Session Manager")).unwrap();
        assert_eq!(
            h_rec.value(kr, &w("Before")).unwrap().2,
            &1u32.to_le_bytes()
        );
        assert_eq!(
            h_rec.value(kr, &w("After")).unwrap().2,
            &0xCAFE_BABEu32.to_le_bytes()
        );
        assert_eq!(h_rec.value(kr, &w("Payload")).unwrap().2, big.as_slice());
    }

    #[test]
    fn corrupt_hvle_hash_is_rejected() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();
        h.set_value(sys, &w("X"), 4, &42u32.to_le_bytes()).unwrap();
        let v2 = save(&h, sys, 2).unwrap();

        let dirty = diff_dirty_pages(Some(&v1), &v2).unwrap();
        let mut bad_log = build_log_file(&v2, 2, &dirty).unwrap();
        // Flip a payload byte -> Hash1 mismatch!
        let last = bad_log.len() - 1;
        bad_log[last] ^= 0x01;

        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(
            replay(&mut torn, Some(&bad_log), None),
            Err(LogError::MissingLog)
        );
    }

    #[test]
    fn clean_hive_skips_replay() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let mut clean = save(&h, sys, 5).unwrap();
        assert_eq!(replay(&mut clean, None, None), Ok(0));
    }

    #[test]
    fn marvin32_covers_all_tail_lengths() {
        let h0 = marvin32(b"abcd", MARVIN32_SEED);
        let h1 = marvin32(b"abcde", MARVIN32_SEED);
        let h2 = marvin32(b"abcdef", MARVIN32_SEED);
        let h3 = marvin32(b"abcdefg", MARVIN32_SEED);
        assert_ne!(h0, h1);
        assert_ne!(h1, h2);
        assert_ne!(h2, h3);
        assert_eq!(marvin32(b"a", MARVIN32_SEED), marvin32(b"a", MARVIN32_SEED));
        assert_eq!(
            marvin32(b"ab", MARVIN32_SEED),
            marvin32(b"ab", MARVIN32_SEED)
        );
    }

    #[test]
    fn diff_and_build_validate_inputs_and_merge_ranges() {
        // Truncated, empty bins, or non-page-aligned bins are rejected.
        assert_eq!(
            diff_dirty_pages(None, &[0u8; 100]),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            diff_dirty_pages(None, &[0u8; BASE_BLOCK]),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            diff_dirty_pages(None, &[0u8; BASE_BLOCK + 100]),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            build_log_file(&[0u8; BASE_BLOCK], 1, &[]),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            build_log_file(&[0u8; BASE_BLOCK + 512], 1, &[]),
            Err(LogError::BadPrimary)
        );

        // Two separated dirty pages produce two distinct DirtyRanges, while None marks all.
        let old = alloc::vec![0u8; BASE_BLOCK + 3 * PAGE_SIZE];
        let mut new = old.clone();
        new[BASE_BLOCK] = 0xAA;
        new[BASE_BLOCK + 2 * PAGE_SIZE] = 0xBB;
        let ranges = diff_dirty_pages(Some(&old), &new).unwrap();
        assert_eq!(
            ranges,
            alloc::vec![
                DirtyRange {
                    offset: 0,
                    size: PAGE_SIZE as u32
                },
                DirtyRange {
                    offset: (2 * PAGE_SIZE) as u32,
                    size: PAGE_SIZE as u32
                },
            ]
        );
        let all = diff_dirty_pages(None, &new).unwrap();
        assert_eq!(
            all,
            alloc::vec![DirtyRange {
                offset: 0,
                size: (3 * PAGE_SIZE) as u32
            }]
        );

        // Bad dirty descriptors rejected by build_log_file.
        assert_eq!(
            build_log_file(
                &new,
                1,
                &[DirtyRange {
                    offset: 1,
                    size: PAGE_SIZE as u32
                }]
            ),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            build_log_file(
                &new,
                1,
                &[DirtyRange {
                    offset: 0,
                    size: 512
                }]
            ),
            Err(LogError::BadPrimary)
        );
        assert_eq!(
            build_log_file(
                &new,
                1,
                &[DirtyRange {
                    offset: (3 * PAGE_SIZE) as u32,
                    size: PAGE_SIZE as u32
                }]
            ),
            Err(LogError::BadPrimary)
        );
    }

    #[test]
    fn parse_log_entries_rejects_malformed_headers_and_entries() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();
        let dirty = diff_dirty_pages(None, &v1).unwrap();
        let valid_log = build_log_file(&v1, 2, &dirty).unwrap();

        // Helper to re-sign an HvLE entry at LOG_SECTOR after mutating fields.
        let resign = |buf: &mut [u8]| {
            let entry = &mut buf[LOG_SECTOR..];
            let h1 = marvin32(&entry[HVLE_HEADER..], MARVIN32_SEED);
            entry[0x18..0x20].copy_from_slice(&h1.to_le_bytes());
            let h2 = marvin32(&entry[..0x20], MARVIN32_SEED);
            entry[0x20..0x28].copy_from_slice(&h2.to_le_bytes());
        };

        // Too short base block.
        assert!(parse_log_entries(&[0u8; 64]).unwrap().is_empty());

        // Bad regf signature in log.
        let mut bad_sig = valid_log.clone();
        bad_sig[0..4].copy_from_slice(b"XXXX");
        assert!(parse_log_entries(&bad_sig).unwrap().is_empty());

        // Bad checksum in log base block.
        let mut bad_sum = valid_log.clone();
        bad_sum[0x1FC] ^= 0xFF;
        assert!(parse_log_entries(&bad_sum).unwrap().is_empty());

        // Wrong FileType in log base block.
        let mut bad_type = valid_log.clone();
        bad_type[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        let sum = checksum(&bad_type[..LOG_SECTOR]);
        bad_type[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        assert!(parse_log_entries(&bad_type).unwrap().is_empty());

        // Bad HvLE signature.
        let mut bad_hvle = valid_log.clone();
        bad_hvle[LOG_SECTOR..LOG_SECTOR + 4].copy_from_slice(b"NOPE");
        assert!(parse_log_entries(&bad_hvle).unwrap().is_empty());

        // Unaligned / out-of-bounds entry size.
        let mut bad_size = valid_log.clone();
        bad_size[LOG_SECTOR + 4..LOG_SECTOR + 8].copy_from_slice(&123u32.to_le_bytes());
        assert!(parse_log_entries(&bad_size).unwrap().is_empty());

        // Bad Hash2.
        let mut bad_h2 = valid_log.clone();
        bad_h2[LOG_SECTOR + 0x20] ^= 1;
        assert!(parse_log_entries(&bad_h2).unwrap().is_empty());

        // Valid hashes, bad bins_size (0 or unaligned).
        let mut bad_bins = valid_log.clone();
        bad_bins[LOG_SECTOR + 0x10..LOG_SECTOR + 0x14].copy_from_slice(&0u32.to_le_bytes());
        resign(&mut bad_bins);
        assert!(parse_log_entries(&bad_bins).unwrap().is_empty());

        // Valid hashes, payload_start > size (dirty_count too large for entry).
        let mut bad_count = valid_log.clone();
        bad_count[LOG_SECTOR + 0x14..LOG_SECTOR + 0x18].copy_from_slice(&1000u32.to_le_bytes());
        resign(&mut bad_count);
        assert!(parse_log_entries(&bad_count).unwrap().is_empty());

        // Valid hashes, invalid descriptor (unaligned offset).
        let mut bad_desc = valid_log.clone();
        bad_desc[LOG_SECTOR + HVLE_HEADER..LOG_SECTOR + HVLE_HEADER + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        resign(&mut bad_desc);
        assert!(parse_log_entries(&bad_desc).unwrap().is_empty());

        // Valid hashes, valid descriptors whose total_dirty exceeds entry size.
        let mut over_dirty = valid_log.clone();
        over_dirty[LOG_SECTOR + 0x10..LOG_SECTOR + 0x14]
            .copy_from_slice(&((16 * PAGE_SIZE) as u32).to_le_bytes());
        over_dirty[LOG_SECTOR + HVLE_HEADER + 4..LOG_SECTOR + HVLE_HEADER + 8]
            .copy_from_slice(&((16 * PAGE_SIZE) as u32).to_le_bytes());
        resign(&mut over_dirty);
        assert!(parse_log_entries(&over_dirty).unwrap().is_empty());
    }

    #[test]
    fn replay_validates_primary_and_chains_log1_and_log2() {
        // Invalid primary: too short, bad magic, bad checksum.
        let mut short = alloc::vec![0u8; 64];
        assert_eq!(replay(&mut short, None, None), Err(LogError::BadPrimary));
        let mut bad_magic = alloc::vec![0u8; BASE_BLOCK];
        assert_eq!(
            replay(&mut bad_magic, None, None),
            Err(LogError::BadPrimary)
        );
        let mut bad_sum = alloc::vec![0u8; BASE_BLOCK];
        bad_sum[0..4].copy_from_slice(b"regf");
        bad_sum[0x1FC..0x200].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(replay(&mut bad_sum, None, None), Err(LogError::BadPrimary));

        // Chain seq 2 from log1 and seq 3 from log2.
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        h.set_value(sys, &w("Step"), 4, &2u32.to_le_bytes())
            .unwrap();
        let v2 = save(&h, sys, 2).unwrap();
        let log1 = build_log_file(&v2, 2, &diff_dirty_pages(Some(&v1), &v2).unwrap()).unwrap();

        h.set_value(sys, &w("Step"), 4, &3u32.to_le_bytes())
            .unwrap();
        let v3 = save(&h, sys, 3).unwrap();
        let log2 = build_log_file(&v3, 3, &diff_dirty_pages(Some(&v2), &v3).unwrap()).unwrap();

        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&3u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        torn[0x24..0x28].copy_from_slice(&v3[0x24..0x28]);
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(replay(&mut torn, Some(&log1), Some(&log2)), Ok(2));
        let parsed = Regf::parse(&torn).unwrap();
        let mut h_rec = Hive::new();
        let rr = h_rec.root().unwrap();
        let (sys_r, _) = h_rec.create(rr, &w("System")).unwrap();
        import(&mut h_rec, sys_r, &parsed).unwrap();
        assert_eq!(
            h_rec.value(sys_r, &w("Step")).unwrap().2,
            &3u32.to_le_bytes()
        );
    }

    #[test]
    fn replay_updates_root_cell_offset_from_log_header() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        h.set_value(sys, &w("K"), 4, &9u32.to_le_bytes()).unwrap();
        let mut v2 = save(&h, sys, 2).unwrap();
        let new_root_off: u32 = 0x120;
        v2[0x24..0x28].copy_from_slice(&new_root_off.to_le_bytes());
        let log1 = build_log_file(&v2, 2, &diff_dirty_pages(Some(&v1), &v2).unwrap()).unwrap();

        // Dirty primary still carries v1's old RootCellOffset at 0x24..0x28.
        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(replay(&mut torn, Some(&log1), None), Ok(1));
        assert_eq!(
            u32::from_le_bytes(torn[0x24..0x28].try_into().unwrap()),
            new_root_off
        );
    }

    #[test]
    fn replay_with_slot_reports_active_log_slot() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();
        h.set_value(sys, &w("K"), 4, &42u32.to_le_bytes()).unwrap();
        let v2 = save(&h, sys, 2).unwrap();
        let log2 = build_log_file(&v2, 2, &diff_dirty_pages(Some(&v1), &v2).unwrap()).unwrap();

        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        // Winning entry lives in `.LOG2` (`LogSlot::Log2`), so caller must choose `.LOG1` next.
        assert_eq!(
            replay_with_slot(&mut torn, None, Some(&log2)),
            Ok((1, Some(LogSlot::Log2)))
        );
        assert_eq!(LogSlot::Log2.other(), LogSlot::Log1);
        assert_eq!(LogSlot::Log1.other(), LogSlot::Log2);
        assert_eq!(LogSlot::Log1.suffix(), ".LOG1");
        assert_eq!(LogSlot::Log2.suffix(), ".LOG2");
    }

    #[test]
    fn replay_handles_out_of_order_duplicates_and_u32_wraparound() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v0 = save(&h, sys, u32::MAX - 1).unwrap();

        // Sequence u32::MAX
        h.set_value(sys, &w("Step"), 4, &1u32.to_le_bytes())
            .unwrap();
        let v1 = save(&h, sys, u32::MAX).unwrap();
        let e1 = build_log_file(&v1, u32::MAX, &diff_dirty_pages(Some(&v0), &v1).unwrap()).unwrap();

        // Sequence 1 (wraps past u32::MAX, skipping 0)
        h.set_value(sys, &w("Step"), 4, &2u32.to_le_bytes())
            .unwrap();
        let v2 = save(&h, sys, 1).unwrap();
        let e2 = build_log_file(&v2, 1, &diff_dirty_pages(Some(&v1), &v2).unwrap()).unwrap();

        // Sequence 2
        h.set_value(sys, &w("Step"), 4, &3u32.to_le_bytes())
            .unwrap();
        let v3 = save(&h, sys, 2).unwrap();
        let e3 = build_log_file(&v3, 2, &diff_dirty_pages(Some(&v2), &v3).unwrap()).unwrap();

        // Pack entries in reverse order inside `.LOG1` (seq 2 then seq u32::MAX),
        // plus seq 1 and duplicate seq u32::MAX in `.LOG2`.
        let mut log1 = e3.clone();
        log1.extend_from_slice(&e1[LOG_SECTOR..]);
        let mut log2 = e2.clone();
        log2.extend_from_slice(&e1[LOG_SECTOR..]);

        let mut torn = v0.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(
            replay_with_slot(&mut torn, Some(&log1), Some(&log2)),
            Ok((3, Some(LogSlot::Log1)))
        );
        let parsed = Regf::parse(&torn).unwrap();
        let mut h_rec = Hive::new();
        let rr = h_rec.root().unwrap();
        let (sys_r, _) = h_rec.create(rr, &w("System")).unwrap();
        import(&mut h_rec, sys_r, &parsed).unwrap();
        assert_eq!(
            h_rec.value(sys_r, &w("Step")).unwrap().2,
            &3u32.to_le_bytes()
        );
    }

    #[test]
    fn hvle_growth_past_64_mib_is_replayed() {
        // An installed Windows 10's SOFTWARE hive is already past 64 MiB;
        // growth within the format's 2 GiB of cells is replayed.
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        let mut log1 = build_log_file(&v1, 2, &[]).unwrap();
        let grown: u32 = 65 * 1024 * 1024;
        let entry = &mut log1[LOG_SECTOR..LOG_SECTOR * 2];
        entry[0x10..0x14].copy_from_slice(&grown.to_le_bytes());
        let h1 = marvin32(&entry[HVLE_HEADER..], MARVIN32_SEED);
        entry[0x18..0x20].copy_from_slice(&h1.to_le_bytes());
        let h2 = marvin32(&entry[..0x20], MARVIN32_SEED);
        entry[0x20..0x28].copy_from_slice(&h2.to_le_bytes());

        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(
            replay_with_slot(&mut torn, Some(&log1), None),
            Ok((1, Some(LogSlot::Log1)))
        );
        assert_eq!(torn.len(), BASE_BLOCK + grown as usize);
    }

    #[test]
    fn hvle_bins_size_above_cap_is_refused() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        // Craft a valid-hash 512-byte HvLE entry claiming a HiveBinsDataSize
        // past the format's 2 GiB of cell space, with zero dirty pages.
        let mut log1 = build_log_file(&v1, 2, &[]).unwrap();
        let oversized: u32 = 0x8000_1000;
        let entry = &mut log1[LOG_SECTOR..LOG_SECTOR * 2];
        entry[0x10..0x14].copy_from_slice(&oversized.to_le_bytes());
        let h1 = marvin32(&entry[HVLE_HEADER..], MARVIN32_SEED);
        entry[0x18..0x20].copy_from_slice(&h1.to_le_bytes());
        let h2 = marvin32(&entry[..0x20], MARVIN32_SEED);
        entry[0x20..0x28].copy_from_slice(&h2.to_le_bytes());

        let mut torn = v1.clone();
        torn[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        torn[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        let sum = checksum(&torn[..BASE_BLOCK]);
        torn[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(
            replay_with_slot(&mut torn, Some(&log1), None),
            Err(LogError::Corrupt)
        );
    }
}
