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

use crate::regf::{BASE_BLOCK, checksum};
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
/// Intentional NK kernel-pool hardening ceiling on hive image size (base block
/// and bins) during `HvLE` log replay (64 MiB). Hive images or replay growth
/// beyond this limit are rejected with [`LogError::Corrupt`] rather than
/// attempting unbounded kernel-pool allocations from untrusted on-disk metadata.
pub const MAX_HIVE_BYTES: usize = 64 * 1024 * 1024;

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

    let final_word: u32 = match tail.len() {
        0 => 0x0000_0080,
        1 => 0x0000_8000 | u32::from(tail[0]),
        2 => 0x0080_0000 | u32::from(tail[0]) | (u32::from(tail[1]) << 8),
        3 => {
            0x8000_0000
                | u32::from(tail[0])
                | (u32::from(tail[1]) << 8)
                | (u32::from(tail[2]) << 16)
        }
        _ => unreachable!(),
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
    if new_bins.is_empty() || new_bins.len() % PAGE_SIZE != 0 {
        return Err(LogError::BadPrimary);
    }
    let old_bins = old_hive.and_then(|o| o.get(BASE_BLOCK..));
    let mut ranges: Vec<DirtyRange> = Vec::new();
    let page_count = new_bins.len() / PAGE_SIZE;

    for p in 0..page_count {
        let off = p * PAGE_SIZE;
        let new_page = &new_bins[off..off + PAGE_SIZE];
        let dirty = match old_bins.and_then(|ob| ob.get(off..off + PAGE_SIZE)) {
            Some(old_page) => old_page != new_page,
            None => true,
        };
        if dirty {
            if let Some(last) = ranges.last_mut()
                && last.offset as usize + last.size as usize == off
            {
                last.size += PAGE_SIZE as u32;
                continue;
            }
            ranges.try_reserve(1).map_err(|_| LogError::NoMemory)?;
            ranges.push(DirtyRange {
                offset: off as u32,
                size: PAGE_SIZE as u32,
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
    if new_bins.is_empty() || new_bins.len() % PAGE_SIZE != 0 {
        return Err(LogError::BadPrimary);
    }
    let bins_size = u32::try_from(new_bins.len()).map_err(|_| LogError::BadPrimary)?;
    let desc_bytes = dirty.len().checked_mul(8).ok_or(LogError::NoMemory)?;
    let mut payload_bytes = 0usize;
    for r in dirty {
        let end = (r.offset as usize)
            .checked_add(r.size as usize)
            .ok_or(LogError::BadPrimary)?;
        if end > new_bins.len()
            || r.offset as usize % PAGE_SIZE != 0
            || r.size as usize % PAGE_SIZE != 0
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
    out[0x00..0x04].copy_from_slice(b"regf");
    out[0x04..0x08].copy_from_slice(&sequence.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&sequence.to_le_bytes());
    out[0x0C..0x14].copy_from_slice(&new_hive[0x0C..0x14]); // timestamp
    out[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // Major = 1
    out[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes()); // Minor = 5
    out[0x1C..0x20].copy_from_slice(&FILE_TYPE_LOG_NEW.to_le_bytes());
    out[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // Format = 1
    out[0x24..0x28].copy_from_slice(&new_hive[0x24..0x28]); // RootCellOffset
    out[0x28..0x2C].copy_from_slice(&bins_size.to_le_bytes());
    out[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // ClusteringFactor
    let hdr_sum = checksum(&out[..LOG_SECTOR]);
    out[0x1FC..0x200].copy_from_slice(&hdr_sum.to_le_bytes());

    // `HvLE` entry at offset 512.
    let entry = &mut out[LOG_SECTOR..LOG_SECTOR + entry_size];
    entry[0x00..0x04].copy_from_slice(b"HvLE");
    entry[0x04..0x08].copy_from_slice(&entry_size_u32.to_le_bytes());
    entry[0x08..0x0C].copy_from_slice(&0u32.to_le_bytes()); // Flags
    entry[0x0C..0x10].copy_from_slice(&sequence.to_le_bytes());
    entry[0x10..0x14].copy_from_slice(&bins_size.to_le_bytes());
    entry[0x14..0x18].copy_from_slice(&dirty_len_u32.to_le_bytes());

    let mut pos = HVLE_HEADER;
    for r in dirty {
        entry[pos..pos + 4].copy_from_slice(&r.offset.to_le_bytes());
        entry[pos + 4..pos + 8].copy_from_slice(&r.size.to_le_bytes());
        pos += 8;
    }
    for r in dirty {
        let off = r.offset as usize;
        let sz = r.size as usize;
        entry[pos..pos + sz].copy_from_slice(&new_bins[off..off + sz]);
        pos += sz;
    }

    let hash1 = marvin32(&entry[HVLE_HEADER..], MARVIN32_SEED);
    entry[0x18..0x20].copy_from_slice(&hash1.to_le_bytes());
    let hash2 = marvin32(&entry[..0x20], MARVIN32_SEED);
    entry[0x20..0x28].copy_from_slice(&hash2.to_le_bytes());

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
fn parse_log_entries<'a>(log: &'a [u8]) -> Vec<ParsedEntry<'a>> {
    let mut out = Vec::new();
    let Some(base) = log.get(..LOG_SECTOR) else {
        return out;
    };
    if &base[0..4] != b"regf" {
        return out;
    }
    let stored_sum = u32::from_le_bytes([base[0x1FC], base[0x1FD], base[0x1FE], base[0x1FF]]);
    if stored_sum != checksum(base) {
        return out;
    }
    let file_type = u32::from_le_bytes([base[0x1C], base[0x1D], base[0x1E], base[0x1F]]);
    if file_type != FILE_TYPE_LOG_NEW {
        return out;
    }
    let root_cell_offset = u32::from_le_bytes([base[0x24], base[0x25], base[0x26], base[0x27]]);

    let mut off = LOG_SECTOR;
    while off + HVLE_HEADER <= log.len() {
        let hdr = &log[off..off + HVLE_HEADER];
        if &hdr[0..4] != b"HvLE" {
            break;
        }
        let size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if size < HVLE_HEADER
            || size % LOG_SECTOR != 0
            || off.checked_add(size).is_none_or(|end| end > log.len())
        {
            break;
        }
        let entry = &log[off..off + size];
        let hash1 = u64::from_le_bytes(entry[0x18..0x20].try_into().unwrap());
        let hash2 = u64::from_le_bytes(entry[0x20..0x28].try_into().unwrap());
        if marvin32(&entry[..0x20], MARVIN32_SEED) != hash2 {
            break;
        }
        if marvin32(&entry[HVLE_HEADER..], MARVIN32_SEED) != hash1 {
            break;
        }
        let sequence = u32::from_le_bytes(entry[0x0C..0x10].try_into().unwrap());
        let bins_size = u32::from_le_bytes(entry[0x10..0x14].try_into().unwrap());
        let dirty_count = u32::from_le_bytes(entry[0x14..0x18].try_into().unwrap()) as usize;
        if bins_size == 0 || bins_size as usize % PAGE_SIZE != 0 {
            break;
        }
        let Some(desc_bytes) = dirty_count.checked_mul(8) else {
            break;
        };
        let Some(payload_start) = HVLE_HEADER.checked_add(desc_bytes) else {
            break;
        };
        if payload_start > size {
            break;
        }
        let descriptors = &entry[HVLE_HEADER..payload_start];
        let mut total_dirty = 0usize;
        let mut valid_descs = true;
        for d in descriptors.as_chunks::<8>().0 {
            let d_off = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
            let d_sz = u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize;
            if d_off % PAGE_SIZE != 0
                || d_sz == 0
                || d_sz % PAGE_SIZE != 0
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
        if !valid_descs || payload_start + total_dirty > size {
            break;
        }
        if out.try_reserve(1).is_err() {
            break;
        }
        out.push(ParsedEntry {
            sequence,
            bins_size,
            root_cell_offset,
            descriptors,
            dirty_count,
            payload: &entry[payload_start..payload_start + total_dirty],
        });
        off += size;
    }
    out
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
pub fn replay(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<u32, LogError> {
    replay_with_slot(primary, log1, log2).map(|(applied, _)| applied)
}

/// Like [`replay`], additionally returning the active recovery log slot
/// (`Some(0)` for `.LOG1`, `Some(1)` for `.LOG2`) that supplied the highest
/// replayed sequence so the caller can target the inactive log slot on the
/// next flush.
pub fn replay_with_slot(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
) -> Result<(u32, Option<u8>), LogError> {
    replay_with_slot_capped(primary, log1, log2, MAX_HIVE_BYTES)
}

/// Like [`replay_with_slot`], rejecting any `HvLE` entry whose `HiveBinsDataSize`
/// would expand `primary` beyond `max_hive_bytes`.
pub fn replay_with_slot_capped(
    primary: &mut Vec<u8>,
    log1: Option<&[u8]>,
    log2: Option<&[u8]>,
    max_hive_bytes: usize,
) -> Result<(u32, Option<u8>), LogError> {
    if primary.len() < BASE_BLOCK || &primary[0..4] != b"regf" {
        return Err(LogError::BadPrimary);
    }
    let stored_sum = u32::from_le_bytes(primary[0x1FC..0x200].try_into().unwrap());
    if stored_sum != checksum(&primary[..BASE_BLOCK]) {
        return Err(LogError::BadPrimary);
    }
    let primary_seq = u32::from_le_bytes(primary[0x04..0x08].try_into().unwrap());
    let secondary_seq = u32::from_le_bytes(primary[0x08..0x0C].try_into().unwrap());
    if primary_seq == secondary_seq {
        return Ok((0, None));
    }

    let mut entries: Vec<(u8, ParsedEntry<'_>)> = Vec::new();
    for (slot, maybe_log) in [(0u8, log1), (1u8, log2)] {
        if let Some(buf) = maybe_log {
            let parsed = parse_log_entries(buf);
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
    let mut applied = 0u32;
    let mut last_seq = secondary_seq;
    let mut last_slot: Option<u8> = None;

    while let Some((slot, entry)) = entries.iter().find(|(_, e)| e.sequence == expected) {
        let Some(target_len) = BASE_BLOCK.checked_add(entry.bins_size as usize) else {
            return Err(LogError::Corrupt);
        };
        if target_len > max_hive_bytes {
            return Err(LogError::Corrupt);
        }
        if primary.len() < target_len {
            primary
                .try_reserve(target_len - primary.len())
                .map_err(|_| LogError::NoMemory)?;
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
            if dst_end > primary.len() || src_end > entry.payload.len() {
                return Err(LogError::Corrupt);
            }
            primary[dst_start..dst_end].copy_from_slice(&entry.payload[p_off..src_end]);
            p_off = src_end;
        }
        if entry.root_cell_offset != 0 {
            primary[0x24..0x28].copy_from_slice(&entry.root_cell_offset.to_le_bytes());
        }
        primary[0x28..0x2C].copy_from_slice(&entry.bins_size.to_le_bytes());
        last_seq = entry.sequence;
        last_slot = Some(*slot);
        applied += 1;
        expected = next_seq(expected);
    }

    if applied == 0 {
        return Err(LogError::MissingLog);
    }

    primary[0x04..0x08].copy_from_slice(&last_seq.to_le_bytes());
    primary[0x08..0x0C].copy_from_slice(&last_seq.to_le_bytes());
    let new_sum = checksum(&primary[..BASE_BLOCK]);
    primary[0x1FC..0x200].copy_from_slice(&new_sum.to_le_bytes());
    Ok((applied, last_slot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regf::{Regf, RegfError};
    use crate::save::save;
    use crate::writer::w;
    use crate::{Hive, import};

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
        assert!(parse_log_entries(&[0u8; 64]).is_empty());

        // Bad regf signature in log.
        let mut bad_sig = valid_log.clone();
        bad_sig[0..4].copy_from_slice(b"XXXX");
        assert!(parse_log_entries(&bad_sig).is_empty());

        // Bad checksum in log base block.
        let mut bad_sum = valid_log.clone();
        bad_sum[0x1FC] ^= 0xFF;
        assert!(parse_log_entries(&bad_sum).is_empty());

        // Wrong FileType in log base block.
        let mut bad_type = valid_log.clone();
        bad_type[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        let sum = checksum(&bad_type[..LOG_SECTOR]);
        bad_type[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        assert!(parse_log_entries(&bad_type).is_empty());

        // Bad HvLE signature.
        let mut bad_hvle = valid_log.clone();
        bad_hvle[LOG_SECTOR..LOG_SECTOR + 4].copy_from_slice(b"NOPE");
        assert!(parse_log_entries(&bad_hvle).is_empty());

        // Unaligned / out-of-bounds entry size.
        let mut bad_size = valid_log.clone();
        bad_size[LOG_SECTOR + 4..LOG_SECTOR + 8].copy_from_slice(&123u32.to_le_bytes());
        assert!(parse_log_entries(&bad_size).is_empty());

        // Bad Hash2.
        let mut bad_h2 = valid_log.clone();
        bad_h2[LOG_SECTOR + 0x20] ^= 1;
        assert!(parse_log_entries(&bad_h2).is_empty());

        // Valid hashes, bad bins_size (0 or unaligned).
        let mut bad_bins = valid_log.clone();
        bad_bins[LOG_SECTOR + 0x10..LOG_SECTOR + 0x14].copy_from_slice(&0u32.to_le_bytes());
        resign(&mut bad_bins);
        assert!(parse_log_entries(&bad_bins).is_empty());

        // Valid hashes, payload_start > size (dirty_count too large for entry).
        let mut bad_count = valid_log.clone();
        bad_count[LOG_SECTOR + 0x14..LOG_SECTOR + 0x18].copy_from_slice(&1000u32.to_le_bytes());
        resign(&mut bad_count);
        assert!(parse_log_entries(&bad_count).is_empty());

        // Valid hashes, invalid descriptor (unaligned offset).
        let mut bad_desc = valid_log.clone();
        bad_desc[LOG_SECTOR + HVLE_HEADER..LOG_SECTOR + HVLE_HEADER + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        resign(&mut bad_desc);
        assert!(parse_log_entries(&bad_desc).is_empty());

        // Valid hashes, valid descriptors whose total_dirty exceeds entry size.
        let mut over_dirty = valid_log.clone();
        over_dirty[LOG_SECTOR + 0x10..LOG_SECTOR + 0x14]
            .copy_from_slice(&((16 * PAGE_SIZE) as u32).to_le_bytes());
        over_dirty[LOG_SECTOR + HVLE_HEADER + 4..LOG_SECTOR + HVLE_HEADER + 8]
            .copy_from_slice(&((16 * PAGE_SIZE) as u32).to_le_bytes());
        resign(&mut over_dirty);
        assert!(parse_log_entries(&over_dirty).is_empty());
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

        // Winning entry lives in `.LOG2` (slot 1), so caller must choose `.LOG1` (slot 0) next.
        assert_eq!(
            replay_with_slot(&mut torn, None, Some(&log2)),
            Ok((1, Some(1)))
        );
    }

    #[test]
    fn hvle_bins_size_above_cap_is_refused() {
        let mut h = Hive::new();
        let root = h.root().unwrap();
        let (sys, _) = h.create(root, &w("System")).unwrap();
        let v1 = save(&h, sys, 1).unwrap();

        // Craft a valid-hash 512-byte HvLE entry claiming 128 MiB HiveBinsDataSize
        // (well above the 64 MiB cap) with zero dirty pages.
        let mut log1 = build_log_file(&v1, 2, &[]).unwrap();
        let oversized: u32 = 128 * 1024 * 1024;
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
