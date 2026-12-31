//! Persistent append-only Kernel Transaction Manager (KTM) write-ahead log
//! codec and crash-recovery replay engine.
//!
//! Each record is framed with a 16-byte header (`NKTM` magic, version, record
//! kind, payload length, and IEEE CRC-32 checksum) followed by its payload.
//! Replay scans sequentially until EOF or the first truncated/corrupt tail
//! record, reconstructing every unforgotten enlistment's recovery outcome
//! (`Committed` vs `Aborted` for rolled-back or in-doubt transactions) along
//! with its persisted `recovery_info` payload and virtual clock.

use crate::lib::transaction::state::Outcome;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Four-byte magic framing every persistent KTM log record.
pub const MAGIC: [u8; 4] = *b"NKTM";
/// Current on-disk KTM log record format version.
pub const VERSION: u16 = 1;
/// Size of the fixed record header in bytes.
pub const HEADER_LEN: usize = 16;

const KIND_ENLIST: u16 = 1;
const KIND_RECOVERY_INFO: u16 = 2;
const KIND_PREPARE: u16 = 3;
const KIND_COMMIT: u16 = 4;
const KIND_ROLLBACK: u16 = 5;
const KIND_FORGET: u16 = 6;

/// A single persistent KTM write-ahead log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// An enlistment was created linking `(rm_guid, tx_guid, en_guid)`.
    Enlist {
        rm_guid: [u8; 16],
        tx_guid: [u8; 16],
        en_guid: [u8; 16],
        notification_mask: u32,
        recovery_info: Vec<u8>,
    },
    /// Updated opaque RM recovery info (`NtSetInformationEnlistment`).
    RecoveryInfo {
        en_guid: [u8; 16],
        recovery_info: Vec<u8>,
    },
    /// Transaction entered the prepared state.
    Prepare {
        tx_guid: [u8; 16],
        virtual_clock: i64,
    },
    /// Transaction committed durably (decision record).
    Commit {
        tx_guid: [u8; 16],
        virtual_clock: i64,
    },
    /// Transaction rolled back durably (decision record).
    Rollback {
        tx_guid: [u8; 16],
        virtual_clock: i64,
    },
    /// Enlistment completed commit/rollback processing and may be forgotten.
    Forget { en_guid: [u8; 16] },
}

/// An unforgotten enlistment reconstructed by replaying a persistent KTM log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredEnlistment {
    pub rm_guid: [u8; 16],
    pub tx_guid: [u8; 16],
    pub en_guid: [u8; 16],
    pub notification_mask: u32,
    pub outcome: Outcome,
    pub virtual_clock: i64,
    pub recovery_info: Vec<u8>,
}

/// Outcome of replaying a persistent KTM log buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayResult {
    /// Byte offset of the end of the last valid record (next append LSN).
    pub valid_bytes: usize,
    /// Number of valid records replayed.
    pub records_replayed: usize,
    /// Highest virtual clock observed across all valid records.
    pub max_virtual_clock: i64,
    /// Unforgotten enlistments requiring RM recovery notifications, in log order.
    pub pending: Vec<RecoveredEnlistment>,
}

#[cfg(test)]
impl ReplayResult {
    /// Return all pending recovered enlistments owned by `rm_guid`.
    pub fn for_rm(&self, rm_guid: &[u8; 16]) -> Vec<RecoveredEnlistment> {
        self.pending
            .iter()
            .filter(|e| &e.rm_guid == rm_guid)
            .cloned()
            .collect()
    }
}

/// Update a running IEEE 802.3 CRC-32 state with `data`.
fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn record_crc(kind: u16, payload: &[u8]) -> u32 {
    let crc = crc32_update(0xFFFF_FFFFu32, &kind.to_le_bytes());
    let crc = crc32_update(crc, &(payload.len() as u32).to_le_bytes());
    !crc32_update(crc, payload)
}

/// Encode a single [`Record`] into its checksummed on-disk frame.
pub fn encode_record(record: &Record) -> Vec<u8> {
    let mut payload = Vec::new();
    let kind = match record {
        Record::Enlist {
            rm_guid,
            tx_guid,
            en_guid,
            notification_mask,
            recovery_info,
        } => {
            payload.extend_from_slice(rm_guid);
            payload.extend_from_slice(tx_guid);
            payload.extend_from_slice(en_guid);
            payload.extend_from_slice(&notification_mask.to_le_bytes());
            payload.extend_from_slice(&(recovery_info.len() as u32).to_le_bytes());
            payload.extend_from_slice(recovery_info);
            KIND_ENLIST
        }
        Record::RecoveryInfo {
            en_guid,
            recovery_info,
        } => {
            payload.extend_from_slice(en_guid);
            payload.extend_from_slice(&(recovery_info.len() as u32).to_le_bytes());
            payload.extend_from_slice(recovery_info);
            KIND_RECOVERY_INFO
        }
        Record::Prepare {
            tx_guid,
            virtual_clock,
        } => {
            payload.extend_from_slice(tx_guid);
            payload.extend_from_slice(&virtual_clock.to_le_bytes());
            KIND_PREPARE
        }
        Record::Commit {
            tx_guid,
            virtual_clock,
        } => {
            payload.extend_from_slice(tx_guid);
            payload.extend_from_slice(&virtual_clock.to_le_bytes());
            KIND_COMMIT
        }
        Record::Rollback {
            tx_guid,
            virtual_clock,
        } => {
            payload.extend_from_slice(tx_guid);
            payload.extend_from_slice(&virtual_clock.to_le_bytes());
            KIND_ROLLBACK
        }
        Record::Forget { en_guid } => {
            payload.extend_from_slice(en_guid);
            KIND_FORGET
        }
    };
    let checksum = record_crc(kind, &payload);
    let mut out = Vec::new();
    out.try_reserve_exact(HEADER_LEN + payload.len()).ok();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn read_guid(slice: &[u8]) -> Option<[u8; 16]> {
    slice.get(..16)?.try_into().ok()
}

fn read_u32(slice: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(slice.get(..4)?.try_into().ok()?))
}

fn read_i64(slice: &[u8]) -> Option<i64> {
    Some(i64::from_le_bytes(slice.get(..8)?.try_into().ok()?))
}

/// Decode one record starting at `bytes[0]`, returning `(Record, bytes_consumed)`
/// or `None` if the frame is truncated, malformed, or fails CRC verification.
pub fn decode_record(bytes: &[u8]) -> Option<(Record, usize)> {
    if bytes.len() < HEADER_LEN || bytes[..4] != MAGIC {
        return None;
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != VERSION {
        return None;
    }
    let kind = u16::from_le_bytes([bytes[6], bytes[7]]);
    let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let stored_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let end = HEADER_LEN.checked_add(payload_len)?;
    let payload = bytes.get(HEADER_LEN..end)?;
    if record_crc(kind, payload) != stored_crc {
        return None;
    }
    let rec = match kind {
        KIND_ENLIST => {
            if payload.len() < 56 {
                return None;
            }
            let rm_guid = read_guid(&payload[0..16])?;
            let tx_guid = read_guid(&payload[16..32])?;
            let en_guid = read_guid(&payload[32..48])?;
            let notification_mask = read_u32(&payload[48..52])?;
            let info_len = read_u32(&payload[52..56])? as usize;
            if payload.len() != 56 + info_len {
                return None;
            }
            Record::Enlist {
                rm_guid,
                tx_guid,
                en_guid,
                notification_mask,
                recovery_info: payload[56..].to_vec(),
            }
        }
        KIND_RECOVERY_INFO => {
            if payload.len() < 20 {
                return None;
            }
            let en_guid = read_guid(&payload[0..16])?;
            let info_len = read_u32(&payload[16..20])? as usize;
            if payload.len() != 20 + info_len {
                return None;
            }
            Record::RecoveryInfo {
                en_guid,
                recovery_info: payload[20..].to_vec(),
            }
        }
        KIND_PREPARE => {
            if payload.len() != 24 {
                return None;
            }
            Record::Prepare {
                tx_guid: read_guid(&payload[0..16])?,
                virtual_clock: read_i64(&payload[16..24])?,
            }
        }
        KIND_COMMIT => {
            if payload.len() != 24 {
                return None;
            }
            Record::Commit {
                tx_guid: read_guid(&payload[0..16])?,
                virtual_clock: read_i64(&payload[16..24])?,
            }
        }
        KIND_ROLLBACK => {
            if payload.len() != 24 {
                return None;
            }
            Record::Rollback {
                tx_guid: read_guid(&payload[0..16])?,
                virtual_clock: read_i64(&payload[16..24])?,
            }
        }
        KIND_FORGET => {
            if payload.len() != 16 {
                return None;
            }
            Record::Forget {
                en_guid: read_guid(&payload[0..16])?,
            }
        }
        _ => return None,
    };
    Some((rec, end))
}

struct PendingEntry {
    order: usize,
    rm_guid: [u8; 16],
    tx_guid: [u8; 16],
    notification_mask: u32,
    recovery_info: Vec<u8>,
}

fn replay_inner(records: impl IntoIterator<Item = (Record, usize)>) -> ReplayResult {
    let mut valid_bytes = 0usize;
    let mut records_replayed = 0usize;
    let mut max_virtual_clock = 0i64;
    let mut tx_outcomes: BTreeMap<[u8; 16], (Outcome, i64)> = BTreeMap::new();
    let mut enlistments: BTreeMap<[u8; 16], PendingEntry> = BTreeMap::new();
    let mut next_order = 0usize;

    for (rec, consumed) in records {
        valid_bytes += consumed;
        records_replayed += 1;
        match rec {
            Record::Enlist {
                rm_guid,
                tx_guid,
                en_guid,
                notification_mask,
                recovery_info,
            } => {
                enlistments.insert(
                    en_guid,
                    PendingEntry {
                        order: next_order,
                        rm_guid,
                        tx_guid,
                        notification_mask,
                        recovery_info,
                    },
                );
                next_order += 1;
            }
            Record::RecoveryInfo {
                en_guid,
                recovery_info,
            } => {
                if let Some(entry) = enlistments.get_mut(&en_guid) {
                    entry.recovery_info = recovery_info;
                }
            }
            Record::Prepare {
                tx_guid,
                virtual_clock,
            } => {
                max_virtual_clock = max_virtual_clock.max(virtual_clock);
                tx_outcomes
                    .entry(tx_guid)
                    .or_insert((Outcome::Undetermined, virtual_clock));
            }
            Record::Commit {
                tx_guid,
                virtual_clock,
            } => {
                max_virtual_clock = max_virtual_clock.max(virtual_clock);
                tx_outcomes.insert(tx_guid, (Outcome::Committed, virtual_clock));
            }
            Record::Rollback {
                tx_guid,
                virtual_clock,
            } => {
                max_virtual_clock = max_virtual_clock.max(virtual_clock);
                tx_outcomes.insert(tx_guid, (Outcome::Aborted, virtual_clock));
            }
            Record::Forget { en_guid } => {
                enlistments.remove(&en_guid);
            }
        }
    }

    let mut ordered: Vec<(usize, [u8; 16], PendingEntry)> = enlistments
        .into_iter()
        .map(|(en_guid, e)| (e.order, en_guid, e))
        .collect();
    ordered.sort_by_key(|(order, _, _)| *order);

    let pending = ordered
        .into_iter()
        .map(|(_, en_guid, entry)| {
            let (raw_outcome, virtual_clock) = tx_outcomes
                .get(&entry.tx_guid)
                .copied()
                .unwrap_or((Outcome::Undetermined, 0));
            let outcome = match raw_outcome {
                Outcome::Committed => Outcome::Committed,
                Outcome::Aborted | Outcome::Undetermined => Outcome::Aborted,
            };
            RecoveredEnlistment {
                rm_guid: entry.rm_guid,
                tx_guid: entry.tx_guid,
                en_guid,
                notification_mask: entry.notification_mask,
                outcome,
                virtual_clock,
                recovery_info: entry.recovery_info,
            }
        })
        .collect();

    ReplayResult {
        valid_bytes,
        records_replayed,
        max_virtual_clock,
        pending,
    }
}

/// Replay a sequence of already-decoded KTM [`Record`]s (for example, records
/// read sequentially from a CLFS log stream via `ClfsReadLogRecord` /
/// `ClfsReadNextLogRecord`).
pub fn replay_records(records: impl IntoIterator<Item = Record>) -> ReplayResult {
    replay_inner(records.into_iter().map(|r| (r, 0)))
}

/// Replay a persistent KTM log stream from byte 0, stopping cleanly at EOF or
/// the first torn/corrupt tail frame.
///
/// Per 2PC crash-recovery semantics:
/// - Transactions with a durable `Commit` record resolve to `Outcome::Committed`.
/// - Transactions with a durable `Rollback` record OR in-doubt transactions
///   (enlisted/prepared without a durable `Commit`) resolve to `Outcome::Aborted`.
/// - Enlistments with a durable `Forget` record (`CommitComplete` or
///   `RollbackComplete`) are excluded from `pending`.
pub fn replay(bytes: &[u8]) -> ReplayResult {
    let mut offset = 0usize;
    replay_inner(core::iter::from_fn(|| {
        if offset >= bytes.len() {
            return None;
        }
        let (rec, consumed) = decode_record(&bytes[offset..])?;
        offset += consumed;
        Some((rec, consumed))
    }))
}

/// Return `true` if `units` equals ASCII `ascii` case-insensitively.
fn eq_ascii_ignore_case(units: &[u16], ascii: &[u8]) -> bool {
    units.len() == ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&u, &b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b))
}

/// Return the index of the first `::` multiplexed stream separator in `units`.
fn find_double_colon(units: &[u16]) -> Option<usize> {
    units
        .windows(2)
        .position(|w| w[0] == u16::from(b':') && w[1] == u16::from(b':'))
}

/// Normalize a KTM log file path into a CLFS stream name suitable for
/// `ClfsCreateLogFile`.
///
/// - If `raw` already starts with `LOG:` (ASCII case-insensitive), preserve it
///   verbatim (including any `::stream` multiplexed suffix).
/// - Otherwise, strip a trailing `.blf` suffix (ASCII case-insensitive, only if
///   no `::` multiplexed stream suffix is present) and prepend `LOG:`.
pub fn clfs_log_stream_name(raw: &[u16]) -> Vec<u16> {
    if raw.len() >= 4 && eq_ascii_ignore_case(&raw[..4], b"LOG:") {
        return raw.to_vec();
    }
    let has_stream_sep = find_double_colon(raw).is_some();
    let base = if !has_stream_sep
        && raw.len() >= 4
        && eq_ascii_ignore_case(&raw[raw.len() - 4..], b".blf")
    {
        &raw[..raw.len() - 4]
    } else {
        raw
    };
    let mut out = Vec::new();
    out.try_reserve_exact(4 + base.len()).ok();
    for &b in b"LOG:" {
        out.push(u16::from(b));
    }
    out.extend_from_slice(base);
    out
}

/// Return `true` when `stream_name` names a multiplexed CLFS stream
/// (`LOG:<path>::<stream>`).
pub fn clfs_is_multiplexed(stream_name: &[u16]) -> bool {
    let rest = if stream_name.len() >= 4 && eq_ascii_ignore_case(&stream_name[..4], b"LOG:") {
        &stream_name[4..]
    } else {
        stream_name
    };
    find_double_colon(rest).is_some()
}

/// Extract the physical base path (`\??\C:\KTM`) from a normalized or raw CLFS
/// stream name by stripping any leading `LOG:` prefix (case-insensitive), any
/// `::stream` multiplexed suffix, and any trailing `.blf` suffix
/// (case-insensitive).
pub fn clfs_base_path(stream_name: &[u16]) -> &[u16] {
    let without_prefix =
        if stream_name.len() >= 4 && eq_ascii_ignore_case(&stream_name[..4], b"LOG:") {
            &stream_name[4..]
        } else {
            stream_name
        };
    let without_stream = match find_double_colon(without_prefix) {
        Some(pos) => &without_prefix[..pos],
        None => without_prefix,
    };
    if without_stream.len() >= 4
        && eq_ascii_ignore_case(&without_stream[without_stream.len() - 4..], b".blf")
    {
        &without_stream[..without_stream.len() - 4]
    } else {
        without_stream
    }
}

/// Derive the physical `.blf` base log file path (`<base>.blf`) from a
/// normalized or raw CLFS stream name.
pub fn clfs_blf_path(stream_name: &[u16]) -> Vec<u16> {
    let base = clfs_base_path(stream_name);
    let mut out = Vec::new();
    out.try_reserve_exact(base.len() + 4).ok();
    out.extend_from_slice(base);
    for &b in b".blf" {
        out.push(u16::from(b));
    }
    out
}

/// Validate a normalized CLFS stream name supplied by an untrusted caller
/// (`UserMode`) before handing it to kernel-mode `ClfsCreateLogFile`.
///
/// Rejects embedded NULs, `..` traversal components, missing/empty base
/// filenames, and malformed/empty `::stream` multiplexed suffixes.
pub fn clfs_validate_stream_name(stream_name: &[u16]) -> bool {
    if stream_name.is_empty() || stream_name.contains(&0u16) {
        return false;
    }
    let without_prefix =
        if stream_name.len() >= 4 && eq_ascii_ignore_case(&stream_name[..4], b"LOG:") {
            &stream_name[4..]
        } else {
            stream_name
        };
    let (phys, stream_suffix) = match find_double_colon(without_prefix) {
        Some(pos) => (&without_prefix[..pos], Some(&without_prefix[pos + 2..])),
        None => (without_prefix, None),
    };
    if let Some(sfx) = stream_suffix
        && (sfx.is_empty()
            || sfx
                .iter()
                .any(|&c| c == u16::from(b'\\') || c == u16::from(b'/') || c == u16::from(b':')))
    {
        return false;
    }
    let base = clfs_base_path(stream_name);
    if base.is_empty() {
        return false;
    }
    let Some(slash) = base.iter().rposition(|&c| c == u16::from(b'\\')) else {
        return false;
    };
    let leaf = &base[slash + 1..];
    if leaf.is_empty()
        || leaf == [u16::from(b'.')]
        || leaf == [u16::from(b'.'), u16::from(b'.')]
        || leaf.contains(&u16::from(b'/'))
    {
        return false;
    }
    // Reject any `..` traversal component in the physical path.
    for comp in phys.split(|&c| c == u16::from(b'\\') || c == u16::from(b'/')) {
        if comp == [u16::from(b'.'), u16::from(b'.')] {
            return false;
        }
    }
    true
}

/// Derive a physical CLFS container path (`<base>.cont<index>`) from a
/// normalized or raw CLFS stream name.
///
/// Strips any leading `LOG:` prefix (case-insensitive), any `::stream`
/// multiplexed suffix, and any trailing `.blf` suffix (case-insensitive), then
/// appends `.cont<index>` in UTF-16.
pub fn clfs_container_path(stream_name: &[u16], index: u32) -> Vec<u16> {
    let base = clfs_base_path(stream_name);
    let mut out = Vec::new();
    out.try_reserve_exact(base.len() + 16).ok();
    out.extend_from_slice(base);
    for &b in b".cont" {
        out.push(u16::from(b));
    }
    // Format `index` in decimal without `alloc::format!` overhead.
    let mut digits = [0u8; 10];
    let mut n = index;
    let mut len = 0usize;
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for &d in digits[..len].iter().rev() {
        out.push(u16::from(d));
    }
    out
}

/// Outcome of truncating and flushing a drained WAL file back to 0 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactOutcome {
    /// New append cursor matching the live file EOF (`0` whenever truncation
    /// succeeded, even if the subsequent flush failed).
    pub next_offset: u64,
    /// Whether the truncation itself succeeded.
    pub truncated: bool,
    /// Whether the post-truncation flush succeeded (durability signal).
    pub flushed: bool,
}

/// Compact a drained WAL file by truncating to 0 bytes and then flushing.
///
/// Once `truncate()` succeeds, the open file's live EOF is already 0 bytes;
/// `next_offset` is updated to `0` so subsequent appends never write beyond
/// EOF and leave a zero-filled gap that stops [`replay`]. Flush success is
/// reported separately in [`CompactOutcome::flushed`].
pub fn compact_empty_log(
    current_offset: u64,
    truncate: impl FnOnce() -> bool,
    flush: impl FnOnce() -> bool,
) -> CompactOutcome {
    if !truncate() {
        return CompactOutcome {
            next_offset: current_offset,
            truncated: false,
            flushed: false,
        };
    }
    let flushed = flush();
    CompactOutcome {
        next_offset: 0,
        truncated: true,
        flushed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn guid(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    #[test]
    fn round_trip_every_record_kind() {
        let records = vec![
            Record::Enlist {
                rm_guid: guid(1),
                tx_guid: guid(2),
                en_guid: guid(3),
                notification_mask: 0x1F,
                recovery_info: b"init".to_vec(),
            },
            Record::RecoveryInfo {
                en_guid: guid(3),
                recovery_info: b"updated-payload".to_vec(),
            },
            Record::Prepare {
                tx_guid: guid(2),
                virtual_clock: 100,
            },
            Record::Commit {
                tx_guid: guid(2),
                virtual_clock: 200,
            },
            Record::Rollback {
                tx_guid: guid(4),
                virtual_clock: 300,
            },
            Record::Forget { en_guid: guid(3) },
        ];
        for rec in records {
            let frame = encode_record(&rec);
            let (decoded, len) = decode_record(&frame).expect("valid frame");
            assert_eq!(len, frame.len());
            assert_eq!(decoded, rec);
        }
    }

    #[test]
    fn replay_recovers_committed_indoubt_and_explicit_rollback_but_skips_forgotten() {
        let rm_a = guid(0xA0);
        let rm_b = guid(0xB0);
        let tx_commit = guid(1);
        let tx_indoubt = guid(2);
        let tx_rollback = guid(3);
        let tx_done = guid(4);

        let mut stream = Vec::new();
        for rec in [
            // TX1: enlisted, recovery info updated, prepared, committed (NOT forgotten).
            Record::Enlist {
                rm_guid: rm_a,
                tx_guid: tx_commit,
                en_guid: guid(0x11),
                notification_mask: 0x3F,
                recovery_info: b"old".to_vec(),
            },
            Record::RecoveryInfo {
                en_guid: guid(0x11),
                recovery_info: b"tx1-committed".to_vec(),
            },
            Record::Prepare {
                tx_guid: tx_commit,
                virtual_clock: 10,
            },
            Record::Commit {
                tx_guid: tx_commit,
                virtual_clock: 20,
            },
            // TX2: enlisted + prepared without Commit -> in-doubt -> Aborted.
            Record::Enlist {
                rm_guid: rm_a,
                tx_guid: tx_indoubt,
                en_guid: guid(0x22),
                notification_mask: 0x3F,
                recovery_info: b"tx2-indoubt".to_vec(),
            },
            Record::Prepare {
                tx_guid: tx_indoubt,
                virtual_clock: 25,
            },
            // TX3: explicitly rolled back on RM_B without Forget -> Aborted.
            Record::Enlist {
                rm_guid: rm_b,
                tx_guid: tx_rollback,
                en_guid: guid(0x33),
                notification_mask: 0x10,
                recovery_info: b"tx3-rb".to_vec(),
            },
            Record::Rollback {
                tx_guid: tx_rollback,
                virtual_clock: 30,
            },
            // TX4: committed AND forgotten -> must NOT appear in pending.
            Record::Enlist {
                rm_guid: rm_a,
                tx_guid: tx_done,
                en_guid: guid(0x44),
                notification_mask: 0x3F,
                recovery_info: b"tx4-done".to_vec(),
            },
            Record::Commit {
                tx_guid: tx_done,
                virtual_clock: 40,
            },
            Record::Forget {
                en_guid: guid(0x44),
            },
            // RecoveryInfo for unknown enlistment is safely ignored.
            Record::RecoveryInfo {
                en_guid: guid(0xFF),
                recovery_info: b"orphan".to_vec(),
            },
        ] {
            stream.extend_from_slice(&encode_record(&rec));
        }

        let res = replay(&stream);
        assert_eq!(res.valid_bytes, stream.len());
        assert_eq!(res.records_replayed, 12);
        assert_eq!(res.max_virtual_clock, 40);
        assert_eq!(res.pending.len(), 3);

        let a_list = res.for_rm(&rm_a);
        assert_eq!(a_list.len(), 2);
        assert_eq!(a_list[0].tx_guid, tx_commit);
        assert_eq!(a_list[0].outcome, Outcome::Committed);
        assert_eq!(a_list[0].virtual_clock, 20);
        assert_eq!(a_list[0].recovery_info, b"tx1-committed");
        assert_eq!(a_list[1].tx_guid, tx_indoubt);
        assert_eq!(a_list[1].outcome, Outcome::Aborted);
        assert_eq!(a_list[1].virtual_clock, 25);
        assert_eq!(a_list[1].recovery_info, b"tx2-indoubt");

        let b_list = res.for_rm(&rm_b);
        assert_eq!(b_list.len(), 1);
        assert_eq!(b_list[0].tx_guid, tx_rollback);
        assert_eq!(b_list[0].outcome, Outcome::Aborted);
        assert_eq!(b_list[0].virtual_clock, 30);
    }

    #[test]
    fn replay_handles_torn_and_corrupt_tail_cleanly() {
        let mut stream = encode_record(&Record::Enlist {
            rm_guid: guid(1),
            tx_guid: guid(2),
            en_guid: guid(3),
            notification_mask: 0xF,
            recovery_info: b"ok".to_vec(),
        });
        let valid_len = stream.len();
        // Append a torn second record (missing last 5 bytes).
        let second = encode_record(&Record::Commit {
            tx_guid: guid(2),
            virtual_clock: 99,
        });
        stream.extend_from_slice(&second[..second.len() - 5]);

        let res = replay(&stream);
        assert_eq!(res.valid_bytes, valid_len);
        assert_eq!(res.records_replayed, 1);
        assert_eq!(res.pending.len(), 1);
        assert_eq!(res.pending[0].outcome, Outcome::Aborted);

        // Corrupt a single payload byte -> CRC rejects the second record.
        let mut corrupt = stream[..valid_len].to_vec();
        let mut bad_second = second.clone();
        let last = bad_second.len() - 1;
        bad_second[last] ^= 0xFF;
        corrupt.extend_from_slice(&bad_second);
        let res2 = replay(&corrupt);
        assert_eq!(res2.valid_bytes, valid_len);
        assert_eq!(res2.records_replayed, 1);
    }

    #[test]
    fn decode_rejects_malformed_headers_and_payloads() {
        assert!(decode_record(&[]).is_none());
        assert!(decode_record(&[0u8; 16]).is_none());

        // Bad version.
        let mut bad_ver = encode_record(&Record::Forget { en_guid: guid(1) });
        bad_ver[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert!(decode_record(&bad_ver).is_none());

        // Helper to build a valid-CRC frame with arbitrary kind + payload.
        let make_raw = |kind: u16, payload: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&MAGIC);
            out.extend_from_slice(&VERSION.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&record_crc(kind, payload).to_le_bytes());
            out.extend_from_slice(payload);
            out
        };

        // Unknown kind.
        assert!(decode_record(&make_raw(99, &[])).is_none());
        // Short payloads for each kind.
        assert!(decode_record(&make_raw(KIND_ENLIST, &[0u8; 10])).is_none());
        assert!(decode_record(&make_raw(KIND_ENLIST, &[0u8; 60])).is_none()); // info_len=0 != 4 trailing
        assert!(decode_record(&make_raw(KIND_RECOVERY_INFO, &[0u8; 10])).is_none());
        assert!(decode_record(&make_raw(KIND_RECOVERY_INFO, &[0u8; 24])).is_none());
        assert!(decode_record(&make_raw(KIND_PREPARE, &[0u8; 8])).is_none());
        assert!(decode_record(&make_raw(KIND_COMMIT, &[0u8; 8])).is_none());
        assert!(decode_record(&make_raw(KIND_ROLLBACK, &[0u8; 8])).is_none());
        assert!(decode_record(&make_raw(KIND_FORGET, &[0u8; 8])).is_none());
    }

    #[test]
    fn compact_updates_cursor_when_truncate_succeeds_and_flush_fails() {
        // Build a drained WAL containing one committed + forgotten enlistment.
        let mut file = Vec::new();
        file.extend_from_slice(&encode_record(&Record::Enlist {
            rm_guid: guid(1),
            tx_guid: guid(2),
            en_guid: guid(3),
            notification_mask: 0xF,
            recovery_info: b"old".to_vec(),
        }));
        file.extend_from_slice(&encode_record(&Record::Commit {
            tx_guid: guid(2),
            virtual_clock: 1,
        }));
        file.extend_from_slice(&encode_record(&Record::Forget { en_guid: guid(3) }));
        let old_offset = file.len() as u64;
        assert!(replay(&file).pending.is_empty());

        // Truncation shortens the open file to 0 bytes, then flush fails.
        let out = compact_empty_log(
            old_offset,
            || {
                file.clear();
                true
            },
            || false,
        );
        assert!(out.truncated);
        assert!(!out.flushed);
        assert_eq!(out.next_offset, 0);

        // Simulate a subsequent append at `out.next_offset` (zero-filling any
        // gap past live EOF, matching filesystem write semantics).
        let next_rec = encode_record(&Record::Enlist {
            rm_guid: guid(10),
            tx_guid: guid(20),
            en_guid: guid(30),
            notification_mask: 0xF,
            recovery_info: b"new".to_vec(),
        });
        let off = out.next_offset as usize;
        if file.len() < off {
            file.resize(off, 0);
        }
        file.truncate(off);
        file.extend_from_slice(&next_rec);

        let replayed = replay(&file);
        assert_eq!(replayed.pending.len(), 1);
        assert_eq!(replayed.pending[0].en_guid, guid(30));

        // If truncation itself fails, cursor must stay unchanged and flush must not run.
        let mut flush_called = false;
        let out_fail = compact_empty_log(
            old_offset,
            || false,
            || {
                flush_called = true;
                true
            },
        );
        assert!(!out_fail.truncated);
        assert!(!out_fail.flushed);
        assert!(!flush_called);
        assert_eq!(out_fail.next_offset, old_offset);
    }

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn clfs_stream_name_normalization() {
        assert_eq!(
            clfs_log_stream_name(&utf16(r"\??\C:\KTM.BLF")),
            utf16(r"LOG:\??\C:\KTM")
        );
        assert_eq!(
            clfs_log_stream_name(&utf16(r"\??\C:\ktm.blf")),
            utf16(r"LOG:\??\C:\ktm")
        );
        assert_eq!(
            clfs_log_stream_name(&utf16(r"\??\C:\KTM")),
            utf16(r"LOG:\??\C:\KTM")
        );
        // Existing `LOG:` prefix (any case) is preserved verbatim, including `::stream`.
        assert_eq!(
            clfs_log_stream_name(&utf16(r"LOG:\??\C:\MIXED::KTM")),
            utf16(r"LOG:\??\C:\MIXED::KTM")
        );
        assert_eq!(
            clfs_log_stream_name(&utf16(r"log:\??\C:\MIXED::RM")),
            utf16(r"log:\??\C:\MIXED::RM")
        );
        assert_eq!(
            clfs_log_stream_name(&utf16(r"Log:\??\C:\KEEP.BLF")),
            utf16(r"Log:\??\C:\KEEP.BLF")
        );
        // Multiplexed suffix prevents `.blf` stripping.
        assert_eq!(
            clfs_log_stream_name(&utf16(r"\??\C:\SHARED::S.BLF")),
            utf16(r"LOG:\??\C:\SHARED::S.BLF")
        );
        assert!(clfs_is_multiplexed(&utf16(r"LOG:\??\C:\MIXED::KTM")));
        assert!(!clfs_is_multiplexed(&utf16(r"LOG:\??\C:\KTM")));
    }

    #[test]
    fn clfs_container_path_derivation() {
        assert_eq!(
            clfs_container_path(&utf16(r"LOG:\??\C:\KTM"), 0),
            utf16(r"\??\C:\KTM.cont0")
        );
        assert_eq!(
            clfs_container_path(&utf16(r"LOG:\??\C:\KTM"), 1),
            utf16(r"\??\C:\KTM.cont1")
        );
        assert_eq!(
            clfs_container_path(&utf16(r"LOG:\??\C:\SHARED::KTM"), 0),
            utf16(r"\??\C:\SHARED.cont0")
        );
        assert_eq!(
            clfs_container_path(&utf16(r"log:\??\C:\SHARED::RM"), 12),
            utf16(r"\??\C:\SHARED.cont12")
        );
        assert_eq!(
            clfs_container_path(&utf16(r"\??\C:\KTM.BLF"), 2),
            utf16(r"\??\C:\KTM.cont2")
        );
        assert_eq!(
            clfs_blf_path(&utf16(r"LOG:\??\C:\SHARED::KTM")),
            utf16(r"\??\C:\SHARED.blf")
        );
    }

    #[test]
    fn clfs_stream_name_validation_rejects_malformed_paths() {
        assert!(clfs_validate_stream_name(&utf16(r"LOG:\??\C:\KTM")));
        assert!(clfs_validate_stream_name(&utf16(r"LOG:\??\C:\MIXED::KTM")));
        assert!(!clfs_validate_stream_name(&utf16("")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\.blf")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\MIXED::")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\MIXED::A\B")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\MIXED::A:B")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:\??\C:\TMP\..\KTM")));
        assert!(!clfs_validate_stream_name(&utf16(r"LOG:relative")));
        let mut with_nul = utf16(r"LOG:\??\C:\KTM");
        with_nul.push(0);
        assert!(!clfs_validate_stream_name(&with_nul));
    }

    #[test]
    fn replay_records_matches_byte_stream_replay() {
        let recs = vec![
            Record::Enlist {
                rm_guid: guid(1),
                tx_guid: guid(2),
                en_guid: guid(3),
                notification_mask: 0x3F,
                recovery_info: b"clfs-commit".to_vec(),
            },
            Record::Commit {
                tx_guid: guid(2),
                virtual_clock: 77,
            },
            Record::Enlist {
                rm_guid: guid(1),
                tx_guid: guid(4),
                en_guid: guid(5),
                notification_mask: 0x3F,
                recovery_info: b"clfs-indoubt".to_vec(),
            },
            Record::Prepare {
                tx_guid: guid(4),
                virtual_clock: 88,
            },
        ];
        let mut raw = Vec::new();
        for r in &recs {
            raw.extend_from_slice(&encode_record(r));
        }
        let from_bytes = replay(&raw);
        let from_recs = replay_records(recs);
        assert_eq!(from_recs.records_replayed, from_bytes.records_replayed);
        assert_eq!(from_recs.max_virtual_clock, from_bytes.max_virtual_clock);
        assert_eq!(from_recs.pending, from_bytes.pending);
    }
}
