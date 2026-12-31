//! Pure Windows NT directory change notification matching and record packing.
//!
//! Handles case-insensitive UTF-16 directory prefix matching (direct child vs
//! subtree watch), completion-filter filtering, and `FILE_NOTIFY_INFORMATION`
//! buffer packing with overflow detection (`STATUS_NOTIFY_ENUM_DIR`).

use alloc::vec::Vec;
use nk_pod::ByteSink;

/// Standard `FILE_ACTION_*` constants.
#[cfg(test)]
pub const FILE_ACTION_ADDED: u32 = 1;

#[cfg(test)]
pub const FILE_ACTION_REMOVED: u32 = 2;

#[cfg(test)]
pub const FILE_ACTION_MODIFIED: u32 = 3;

#[cfg(test)]
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;

#[cfg(test)]
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

/// `FILE_NOTIFY_INFORMATION` fixed header size (`NextEntryOffset`, `Action`, `FileNameLength`).
pub const NOTIFY_INFO_HEADER_SIZE: usize = 12;

/// Uppercase an ASCII UTF-16 code unit (matches FAT/NTFS simple case folding for
/// path matching; non-ASCII units pass through unchanged).
#[inline]
fn upcase_u16(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) {
        c - 32
    } else {
        c
    }
}

/// Strip leading and trailing `\` from a UTF-16 path slice.
fn trim_slashes(mut s: &[u16]) -> &[u16] {
    while let Some((&first, rest)) = s.split_first() {
        if first == u16::from(b'\\') {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == u16::from(b'\\') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Check if a reported full target path (and optional `:stream`) matches a watch
/// rooted at `watch_dir` (with `watch_tree`), and if so return the relative UTF-16
/// name to report in `FILE_NOTIFY_INFORMATION.FileName`.
///
/// Both `watch_dir` and `full_target` are volume-relative paths (e.g. `\` or
/// `\dir` or `\dir\sub\file.txt`).
pub fn match_watch_path(
    watch_dir: &[u16],
    watch_tree: bool,
    full_target: &[u16],
    stream_name: Option<&[u16]>,
) -> Option<Vec<u16>> {
    let dir = trim_slashes(watch_dir);
    let target = trim_slashes(full_target);
    if target.is_empty() {
        return None;
    }

    let rel: &[u16] = if dir.is_empty() {
        // Watching volume root `\`: every non-empty path is inside it.
        target
    } else {
        if target.len() <= dir.len() {
            return None;
        }
        // Prefix must match case-insensitively and be followed by `\`.
        for (&a, &b) in dir.iter().zip(target.iter()) {
            if upcase_u16(a) != upcase_u16(b) {
                return None;
            }
        }
        if target[dir.len()] != u16::from(b'\\') {
            return None;
        }
        let tail = &target[dir.len() + 1..];
        if tail.is_empty() {
            return None;
        }
        tail
    };

    // If not watching subtree, `rel` must be a direct child (no further `\`).
    if !watch_tree && rel.contains(&u16::from(b'\\')) {
        return None;
    }

    let mut out = Vec::new();
    out.try_reserve_exact(
        rel.len()
            .checked_add(stream_name.map_or(0, |s| s.len() + 1))?,
    )
    .ok()?;
    out.extend_from_slice(rel);
    if let Some(stream) = stream_name
        && !stream.is_empty()
    {
        if stream[0] != u16::from(b':') {
            out.push(u16::from(b':'));
        }
        out.extend_from_slice(stream);
    }
    Some(out)
}

/// Accumulated `FILE_NOTIFY_INFORMATION` records waiting for a caller's buffer.
#[derive(Debug, Default)]
pub struct NotifyBuffer {
    /// Packed bytes of zero or more 4-byte-aligned `FILE_NOTIFY_INFORMATION` records.
    data: Vec<u8>,
    /// Byte offset of the start of the most recent record (to patch `NextEntryOffset`).
    last_entry_offset: Option<usize>,
    /// Maximum capacity in bytes (0 means always overflow / ignore buffer).
    max_bytes: usize,
    /// True if at least one event could not fit in `max_bytes` -> report `STATUS_NOTIFY_ENUM_DIR`.
    overflowed: bool,
}

impl NotifyBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            data: Vec::new(),
            last_entry_offset: None,
            max_bytes,
            overflowed: false,
        }
    }

    /// True if either buffered records exist or an overflow occurred.
    pub fn has_pending(&self) -> bool {
        self.overflowed || !self.data.is_empty()
    }

    /// True if the buffer overflowed (`STATUS_NOTIFY_ENUM_DIR`).
    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Mark the buffer as overflowed (dropping buffered records).
    pub fn mark_overflow(&mut self) {
        self.data.clear();
        self.last_entry_offset = None;
        self.overflowed = true;
    }

    /// Append one `FILE_NOTIFY_INFORMATION` record (`action`, UTF-16 `rel_name`).
    /// Returns `true` if appended, `false` if it overflowed the buffer.
    pub fn push_record(&mut self, action: u32, rel_name: &[u16]) -> bool {
        if self.overflowed {
            return false;
        }
        let name_bytes = rel_name.len().saturating_mul(2);
        let rec_len = NOTIFY_INFO_HEADER_SIZE.saturating_add(name_bytes);
        // Align previous entry to a 4-byte boundary before starting a new entry.
        let start = if self.data.is_empty() {
            0
        } else {
            (self.data.len() + 3) & !3
        };
        if self.max_bytes == 0 || start.saturating_add(rec_len) > self.max_bytes {
            self.mark_overflow();
            return false;
        }
        if let Some(prev) = self.last_entry_offset {
            let delta = (start - prev) as u32;
            self.data[prev..prev + 4].copy_from_slice(&delta.to_le_bytes());
        }
        self.data.resize(start, 0);
        self.last_entry_offset = Some(start);
        self.data.extend_from_slice(&0u32.to_le_bytes()); // NextEntryOffset = 0
        self.data.extend_from_slice(&action.to_le_bytes());
        self.data
            .extend_from_slice(&(name_bytes as u32).to_le_bytes());
        for &ch in rel_name {
            self.data.extend_from_slice(&ch.to_le_bytes());
        }
        true
    }

    /// Discard any buffered events and clear overflow state.
    pub fn clear(&mut self) {
        self.data.clear();
        self.last_entry_offset = None;
        self.overflowed = false;
    }

    /// Drain all buffered events into `dst`.
    /// Returns `Some(bytes_written)` if everything fit cleanly, or `None` if
    /// overflowed (`STATUS_NOTIFY_ENUM_DIR`) — resetting the buffer either way.
    pub fn drain_into(&mut self, dst: &mut (impl ByteSink + ?Sized)) -> Option<usize> {
        let was_overflow = self.overflowed;
        let len = self.data.len();
        if was_overflow || len > dst.cap() || !dst.put_at(0, &self.data) {
            self.clear();
            return None;
        }
        self.clear();
        Some(len)
    }

    /// Pack a single event directly into `dst` (fast path when an IRP is already waiting).
    pub fn pack_single(
        dst: &mut (impl ByteSink + ?Sized),
        action: u32,
        rel_name: &[u16],
    ) -> Option<usize> {
        let name_bytes = rel_name.len().saturating_mul(2);
        let rec_len = NOTIFY_INFO_HEADER_SIZE.saturating_add(name_bytes);
        if rec_len > dst.cap() {
            return None;
        }
        if !dst.put_u32_le(0, 0)
            || !dst.put_u32_le(4, action)
            || !dst.put_u32_le(8, name_bytes as u32)
        {
            return None;
        }
        for (i, &ch) in rel_name.iter().enumerate() {
            if !dst.put_u16_le(12 + i * 2, ch) {
                return None;
            }
        }
        Some(rec_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn match_root_and_subtree() {
        assert_eq!(
            match_watch_path(&u16s("\\"), false, &u16s("\\alpha.txt"), None),
            Some(u16s("alpha.txt"))
        );
        // Non-subtree root watch ignores nested files.
        assert_eq!(
            match_watch_path(&u16s("\\"), false, &u16s("\\sub\\alpha.txt"), None),
            None
        );
        // Subtree root watch captures nested relative path.
        assert_eq!(
            match_watch_path(&u16s("\\"), true, &u16s("\\sub\\alpha.txt"), None),
            Some(u16s("sub\\alpha.txt"))
        );
    }

    #[test]
    fn match_subdirectory_case_insensitive_and_boundary() {
        assert_eq!(
            match_watch_path(&u16s("\\Dir"), false, &u16s("\\dir\\File.bin"), None),
            Some(u16s("File.bin"))
        );
        // Prefix boundary: `\dir2\file` must NOT match watch on `\dir`!
        assert_eq!(
            match_watch_path(&u16s("\\dir"), true, &u16s("\\dir2\\file.bin"), None),
            None
        );
        // Stream suffix appends `:stream`.
        assert_eq!(
            match_watch_path(
                &u16s("\\dir"),
                false,
                &u16s("\\dir\\a.txt"),
                Some(&u16s("alt"))
            ),
            Some(u16s("a.txt:alt"))
        );
    }

    #[test]
    fn buffer_packs_aligned_records_and_detects_overflow() {
        let mut buf = NotifyBuffer::new(64);
        assert!(!buf.has_pending());
        // Record 1: 12 + 3*2 = 18 bytes -> next starts at 20 (4-byte aligned).
        assert!(buf.push_record(FILE_ACTION_ADDED, &u16s("abc")));
        // Record 2: 12 + 4*2 = 20 bytes -> total 40 bytes <= 64.
        assert!(buf.push_record(FILE_ACTION_MODIFIED, &u16s("test")));
        assert!(buf.has_pending());
        assert!(!buf.is_overflowed());

        let mut out = [0u8; 64];
        let n = buf.drain_into(&mut out).expect("fits");
        assert_eq!(n, 40);
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 20);
        assert_eq!(
            u32::from_le_bytes(out[4..8].try_into().unwrap()),
            FILE_ACTION_ADDED
        );
        assert_eq!(u32::from_le_bytes(out[8..12].try_into().unwrap()), 6);
        assert_eq!(u32::from_le_bytes(out[20..24].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(out[24..28].try_into().unwrap()),
            FILE_ACTION_MODIFIED
        );
        assert_eq!(u32::from_le_bytes(out[28..32].try_into().unwrap()), 8);
        assert!(!buf.has_pending());

        // Overflow when record exceeds max_bytes.
        let mut small = NotifyBuffer::new(16);
        assert!(!small.push_record(FILE_ACTION_REMOVED, &u16s("longname.txt")));
        assert!(small.is_overflowed());
        // Pushing again while already overflowed stays false.
        assert!(!small.push_record(FILE_ACTION_ADDED, &u16s("a")));
        assert!(small.drain_into(&mut out).is_none());
        assert!(!small.has_pending());
    }

    #[test]
    fn match_edge_cases_and_pack_single() {
        // Trailing slashes trimmed on both watch_dir and full_target.
        assert_eq!(
            match_watch_path(&u16s("\\Dir\\"), false, &u16s("\\dir\\item.txt\\"), None),
            Some(u16s("item.txt"))
        );
        // Empty target after trimming returns None.
        assert_eq!(match_watch_path(&u16s("\\"), true, &u16s("\\"), None), None);
        assert_eq!(
            match_watch_path(&u16s("\\dir"), true, &u16s(""), None),
            None
        );
        // Target shorter than or equal to watch_dir returns None.
        assert_eq!(
            match_watch_path(&u16s("\\dir\\sub"), true, &u16s("\\dir"), None),
            None
        );
        assert_eq!(
            match_watch_path(&u16s("\\dir"), true, &u16s("\\dir"), None),
            None
        );
        // Mismatching directory prefix returns None.
        assert_eq!(
            match_watch_path(&u16s("\\alpha"), true, &u16s("\\beta\\file.txt"), None),
            None
        );
        // Stream name already prefixed with `:` does not duplicate the colon.
        assert_eq!(
            match_watch_path(
                &u16s("\\dir"),
                false,
                &u16s("\\dir\\f.txt"),
                Some(&u16s(":stream"))
            ),
            Some(u16s("f.txt:stream"))
        );

        // pack_single encodes header + UTF-16 name and rejects undersized buffers.
        let mut tiny = [0u8; 14];
        assert_eq!(
            NotifyBuffer::pack_single(&mut tiny, FILE_ACTION_RENAMED_NEW_NAME, &u16s("ab")),
            None
        );
        let mut dst = [0u8; 32];
        let written =
            NotifyBuffer::pack_single(&mut dst, FILE_ACTION_RENAMED_OLD_NAME, &u16s("hi"))
                .expect("fits");
        assert_eq!(written, 16);
        assert_eq!(u32::from_le_bytes(dst[0..4].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(dst[4..8].try_into().unwrap()),
            FILE_ACTION_RENAMED_OLD_NAME
        );
        assert_eq!(u32::from_le_bytes(dst[8..12].try_into().unwrap()), 4);
        assert_eq!(&dst[12..16], &[b'h', 0, b'i', 0]);
    }
}
