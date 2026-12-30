//! Pure, host-testable ALPC completion-list ring and bitmap protocol.
//!
//! Implements the exact Windows 10 19045.2006 binary layout consumed by
//! unmodified `ntdll!AlpcGetMessageFromCompletionList` and
//! `ntdll!AlpcFreeCompletionListMessage`:
//!
//! - `0x0000..0x1000`: `_ALPC_COMPLETION_LIST_HEADER` (384 bytes)
//! - `0x1000..0x3000`: `List` — 2048 × `u32` byte offsets relative to
//!   `DataOffset` (`0x4000`), initialized to `0xFFFF_FFFF`
//! - `0x3000..0x4000`: `Bitmap` — 4096 bytes (32,768 bits), 1 bit per 64-byte
//!   chunk of `Data`
//! - `0x4000..TotalSize`: `Data` — 64-byte-aligned message slots holding
//!   `PORT_MESSAGE` + payload followed immediately at `align8(TotalLength)` by
//!   `ALPC_MESSAGE_ATTRIBUTES` of length `AttributeSize`.
//!
//! `Header.State` (`+64`, `u64`) packs:
//! - bits `0..24`: `Head` (`0xFFFFFF` when empty)
//! - bits `24..48`: `Tail` (`0xFFFFFF` when empty; inclusive index of the most
//!   recently enqueued entry)
//! - bits `48..64`: `ActiveThreadCount` (maintained by user mode, preserved by
//!   kernel CAS updates).

#![forbid(unsafe_code)]

use nk_ntabi::alpc::{
    ALPC_COMPLETION_LIST_EMPTY_STATE, ALPC_COMPLETION_LIST_END_MAGIC,
    ALPC_COMPLETION_LIST_START_MAGIC, alpc_header_size,
};

/// Page size (4 KiB) used for completion-list region alignment.
pub const CL_PAGE_SIZE: usize = 0x1000;
/// Byte offset of the `List` ring array (`2048 * 4 = 0x2000` bytes).
pub const CL_LIST_OFFSET: usize = 0x1000;
pub const CL_LIST_SIZE: usize = 0x2000;
pub const CL_LIST_ENTRIES: usize = CL_LIST_SIZE / 4;
/// Byte offset of the 64-byte-chunk allocation bitmap (`0x1000` bytes = 32,768 bits).
pub const CL_BITMAP_OFFSET: usize = 0x3000;
pub const CL_BITMAP_SIZE: usize = 0x1000;
pub const CL_BITMAP_WORDS: usize = CL_BITMAP_SIZE / 4;
/// Byte offset of the message `Data` region.
pub const CL_DATA_OFFSET: usize = 0x4000;
/// Minimum total completion-list buffer size (4 metadata pages + at least 1 data page).
pub const CL_MIN_SIZE: usize = CL_DATA_OFFSET + CL_PAGE_SIZE;
/// Maximum total completion-list buffer size addressable by the 32,768-bit bitmap (2 MiB data).
pub const CL_MAX_SIZE: usize = CL_DATA_OFFSET + CL_BITMAP_SIZE * 8 * CL_CHUNK_SIZE;
/// Allocation granularity of each bitmap bit in the `Data` region.
pub const CL_CHUNK_SIZE: usize = 64;

/// Sentinel index for `Head`/`Tail` when the completion list ring is empty.
pub const CL_EMPTY_INDEX: u64 = 0x00FF_FFFF;
/// Initial value of unused entries in `List`.
pub const CL_EMPTY_ENTRY: u32 = 0xFFFF_FFFF;

// `_ALPC_COMPLETION_LIST_HEADER` field byte offsets (verified against PDB & Windows 10).
const OFF_START_MAGIC: usize = 0;
const OFF_TOTAL_SIZE: usize = 8;
const OFF_LIST_OFFSET: usize = 12;
const OFF_LIST_SIZE: usize = 16;
const OFF_BITMAP_OFFSET: usize = 20;
const OFF_BITMAP_SIZE: usize = 24;
const OFF_DATA_OFFSET: usize = 28;
const OFF_DATA_SIZE: usize = 32;
const OFF_ATTR_FLAGS: usize = 36;
const OFF_ATTR_SIZE: usize = 40;
const OFF_STATE: usize = 64;
const OFF_LAST_MSG_ID: usize = 72;
const OFF_LAST_CB_ID: usize = 76;
const OFF_POST_COUNT: usize = 128;
#[cfg(test)]
const OFF_RETURN_COUNT: usize = 192;
const OFF_END_MAGIC: usize = 328;

/// Failure reasons when posting a message into a completion list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClError {
    /// Invalid buffer geometry or misaligned/out-of-bounds offset.
    InvalidGeometry,
    /// Message + attributes do not fit in any contiguous run of free 64-byte chunks.
    DataFull,
    /// The 2048-entry `List` ring is full.
    ListFull,
    /// Too many concurrent CAS retries against user mode.
    Contention,
}

/// Abstract backing storage for a completion list.
///
/// Implemented on `&mut [u8]` for host unit tests and on pinned physical user
/// pages (`PinnedUserPages`) in the kernel, avoiding raw pointers or unsafe
/// code in the protocol logic.
pub trait CompletionListStorage {
    fn len_bytes(&self) -> usize;
    fn write_bytes(&self, off: usize, src: &[u8]) -> bool;
    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> bool;
    fn zero_range(&self, off: usize, len: usize) -> bool;
    fn fill_u32(&self, off: usize, count: usize, val: u32) -> bool;
    fn load_u64(&self, off: usize) -> Option<u64>;
    fn cas_u64(&self, off: usize, cur: u64, new: u64) -> Option<Result<u64, u64>>;
    fn load_u32(&self, off: usize) -> Option<u32>;
    fn cas_u32(&self, off: usize, cur: u32, new: u32) -> Option<Result<u32, u32>>;
    fn fetch_add_u32(&self, off: usize, delta: u32) -> Option<u32>;
}

/// Return whether `total_size` is a valid page-aligned completion-list buffer size.
#[inline]
pub const fn validate_geometry(total_size: usize) -> bool {
    total_size >= CL_MIN_SIZE && total_size <= CL_MAX_SIZE && (total_size & (CL_PAGE_SIZE - 1)) == 0
}

/// Round `n` up to an 8-byte boundary (matching `ntdll!AlpcGetMessageFromCompletionList`).
#[inline]
pub const fn align8(n: usize) -> usize {
    (n.saturating_add(7)) & !7
}

/// Number of 64-byte chunks required to hold a message of `total_msg_len` bytes
/// followed at `align8(total_msg_len)` by `attr_size` bytes of attributes.
#[inline]
pub const fn chunks_needed(total_msg_len: usize, attr_size: usize) -> usize {
    let bytes = align8(total_msg_len).saturating_add(attr_size);
    let c = bytes.div_ceil(CL_CHUNK_SIZE);
    if c == 0 { 1 } else { c }
}

/// Initialize the header page, `List` ring (`0xFFFF_FFFF`), and `Bitmap` (zeroed)
/// for a freshly registered completion list.
pub fn init_completion_list<S: CompletionListStorage>(
    storage: &S,
    total_size: usize,
    attribute_flags: u32,
) -> Result<(), ClError> {
    if !validate_geometry(total_size) || storage.len_bytes() < total_size {
        return Err(ClError::InvalidGeometry);
    }
    let data_size = total_size - CL_DATA_OFFSET;
    let attr_size = alpc_header_size(attribute_flags);
    let total_u32 = u32::try_from(total_size).map_err(|_| ClError::InvalidGeometry)?;
    let data_u32 = u32::try_from(data_size).map_err(|_| ClError::InvalidGeometry)?;
    let attr_u32 = u32::try_from(attr_size).map_err(|_| ClError::InvalidGeometry)?;

    if !storage.zero_range(0, CL_PAGE_SIZE) {
        return Err(ClError::InvalidGeometry);
    }
    if !storage.fill_u32(CL_LIST_OFFSET, CL_LIST_ENTRIES, CL_EMPTY_ENTRY) {
        return Err(ClError::InvalidGeometry);
    }
    if !storage.zero_range(CL_BITMAP_OFFSET, CL_BITMAP_SIZE) {
        return Err(ClError::InvalidGeometry);
    }

    let ok = storage.write_bytes(
        OFF_START_MAGIC,
        &ALPC_COMPLETION_LIST_START_MAGIC.to_le_bytes(),
    ) && storage.write_bytes(OFF_TOTAL_SIZE, &total_u32.to_le_bytes())
        && storage.write_bytes(OFF_LIST_OFFSET, &(CL_LIST_OFFSET as u32).to_le_bytes())
        && storage.write_bytes(OFF_LIST_SIZE, &(CL_LIST_SIZE as u32).to_le_bytes())
        && storage.write_bytes(OFF_BITMAP_OFFSET, &(CL_BITMAP_OFFSET as u32).to_le_bytes())
        && storage.write_bytes(OFF_BITMAP_SIZE, &(CL_BITMAP_SIZE as u32).to_le_bytes())
        && storage.write_bytes(OFF_DATA_OFFSET, &(CL_DATA_OFFSET as u32).to_le_bytes())
        && storage.write_bytes(OFF_DATA_SIZE, &data_u32.to_le_bytes())
        && storage.write_bytes(OFF_ATTR_FLAGS, &attribute_flags.to_le_bytes())
        && storage.write_bytes(OFF_ATTR_SIZE, &attr_u32.to_le_bytes())
        && storage.write_bytes(OFF_STATE, &ALPC_COMPLETION_LIST_EMPTY_STATE.to_le_bytes())
        && storage.write_bytes(OFF_END_MAGIC, &ALPC_COMPLETION_LIST_END_MAGIC.to_le_bytes());

    if ok {
        Ok(())
    } else {
        Err(ClError::InvalidGeometry)
    }
}

/// Atomically claim `count` contiguous zero bits in the bitmap starting at some
/// bit index `< total_bits`, returning the starting bit index.
fn alloc_bitmap_chunks<S: CompletionListStorage>(
    storage: &S,
    total_bits: usize,
    count: usize,
) -> Option<usize> {
    if count == 0 || count > total_bits {
        return None;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    let mut bit = 0usize;
    while bit < total_bits {
        let word_idx = bit / 32;
        let word = storage.load_u32(CL_BITMAP_OFFSET + word_idx * 4)?;
        let bit_in_word = bit % 32;
        if bit_in_word == 0 && word == u32::MAX {
            run_len = 0;
            bit = (word_idx + 1) * 32;
            run_start = bit;
            continue;
        }
        if bit_in_word == 0 && word == 0 && bit + 32 <= total_bits {
            if run_len == 0 {
                run_start = bit;
            }
            let take = (count - run_len).min(32);
            run_len += take;
            bit += take;
        } else {
            if (word & (1u32 << bit_in_word)) == 0 {
                if run_len == 0 {
                    run_start = bit;
                }
                run_len += 1;
            } else {
                run_len = 0;
            }
            bit += 1;
        }
        if run_len == count {
            if try_set_bitmap_range(storage, run_start, count) {
                return Some(run_start);
            }
            // Lost a race on this run; restart search after `run_start`.
            run_len = 0;
            bit = run_start + 1;
            run_start = bit;
        }
    }
    None
}

/// Atomically set `[start, start + count)` in the bitmap using CAS per `u32`
/// word, rolling back any earlier words if a later word already has a bit set.
fn try_set_bitmap_range<S: CompletionListStorage>(storage: &S, start: usize, count: usize) -> bool {
    let mut cur = start;
    let end = start + count;
    let mut set_count = 0usize;
    while cur < end {
        let word_idx = cur / 32;
        let bit_in_word = cur % 32;
        let n = (end - cur).min(32 - bit_in_word);
        let mask = if n == 32 {
            u32::MAX
        } else {
            ((1u32 << n) - 1) << bit_in_word
        };
        let off = CL_BITMAP_OFFSET + word_idx * 4;
        let mut acquired = false;
        for _ in 0..64 {
            let Some(old) = storage.load_u32(off) else {
                break;
            };
            if (old & mask) != 0 {
                break;
            }
            match storage.cas_u32(off, old, old | mask) {
                Some(Ok(_)) => {
                    acquired = true;
                    break;
                }
                Some(Err(_)) => {}
                None => break,
            }
        }
        if !acquired {
            if set_count > 0 {
                clear_bitmap_range(storage, start, set_count);
            }
            return false;
        }
        set_count += n;
        cur += n;
    }
    true
}

/// Atomically clear `[start, start + count)` in the bitmap.
pub fn clear_bitmap_range<S: CompletionListStorage>(storage: &S, start: usize, count: usize) {
    let mut cur = start;
    let end = start + count;
    while cur < end {
        let word_idx = cur / 32;
        let bit_in_word = cur % 32;
        let n = (end - cur).min(32 - bit_in_word);
        let mask = if n == 32 {
            u32::MAX
        } else {
            ((1u32 << n) - 1) << bit_in_word
        };
        let off = CL_BITMAP_OFFSET + word_idx * 4;
        for _ in 0..64 {
            let Some(old) = storage.load_u32(off) else {
                break;
            };
            match storage.cas_u32(off, old, old & !mask) {
                Some(Ok(_)) | None => break,
                Some(Err(_)) => {}
            }
        }
        cur += n;
    }
}

/// Write a message (`msg_bytes`) and its attributes (`attr_bytes`, whose length
/// must match `alpc_header_size(attribute_flags)`) into the completion list,
/// enqueueing its `Data`-relative offset in `List` and updating `State`,
/// `LastMessageId`, `LastCallbackId`, and `PostCount`.
pub fn try_post_message<S: CompletionListStorage>(
    storage: &S,
    total_size: usize,
    attribute_flags: u32,
    msg_bytes: &[u8],
    attr_bytes: &[u8],
    msg_id: u32,
    callback_id: u32,
) -> Result<u32, ClError> {
    if !validate_geometry(total_size) || storage.len_bytes() < total_size {
        return Err(ClError::InvalidGeometry);
    }
    let expected_attr = alpc_header_size(attribute_flags);
    if attr_bytes.len() != expected_attr {
        return Err(ClError::InvalidGeometry);
    }
    let data_size = total_size - CL_DATA_OFFSET;
    let total_bits = data_size / CL_CHUNK_SIZE;
    let chunks = chunks_needed(msg_bytes.len(), attr_bytes.len());
    let start_chunk = alloc_bitmap_chunks(storage, total_bits, chunks).ok_or(ClError::DataFull)?;
    let data_rel = start_chunk * CL_CHUNK_SIZE;
    let msg_off = CL_DATA_OFFSET + data_rel;
    let aligned_msg = align8(msg_bytes.len());
    let pad_len = aligned_msg - msg_bytes.len();
    let attr_off = msg_off + aligned_msg;

    let write_ok = storage.write_bytes(msg_off, msg_bytes)
        && (pad_len == 0 || storage.zero_range(msg_off + msg_bytes.len(), pad_len))
        && storage.write_bytes(attr_off, attr_bytes);
    if !write_ok {
        clear_bitmap_range(storage, start_chunk, chunks);
        return Err(ClError::InvalidGeometry);
    }

    let data_rel_u32 = u32::try_from(data_rel).map_err(|_| {
        clear_bitmap_range(storage, start_chunk, chunks);
        ClError::InvalidGeometry
    })?;

    // Atomically push `data_rel_u32` onto the `List` ring and advance `State`.
    // Kernel callers are serialized by ALPC `STATE`; only user-mode consumers
    // concurrently advance `Head` or clear `State` to empty.
    for _ in 0..256 {
        let Some(cur_state) = storage.load_u64(OFF_STATE) else {
            clear_bitmap_range(storage, start_chunk, chunks);
            return Err(ClError::InvalidGeometry);
        };
        let head = cur_state & CL_EMPTY_INDEX;
        let tail = (cur_state >> 24) & CL_EMPTY_INDEX;
        let active = cur_state & (0xFFFFu64 << 48);

        let (slot, new_state) = if head == CL_EMPTY_INDEX {
            (0usize, active)
        } else {
            let next_tail = ((tail as usize) + 1) % CL_LIST_ENTRIES;
            if next_tail == (head as usize) {
                clear_bitmap_range(storage, start_chunk, chunks);
                return Err(ClError::ListFull);
            }
            let st = active | head | ((next_tail as u64) << 24);
            (next_tail, st)
        };

        let list_entry_off = CL_LIST_OFFSET + slot * 4;
        if !storage.write_bytes(list_entry_off, &data_rel_u32.to_le_bytes()) {
            clear_bitmap_range(storage, start_chunk, chunks);
            return Err(ClError::InvalidGeometry);
        }
        match storage.cas_u64(OFF_STATE, cur_state, new_state) {
            Some(Ok(_)) => {
                let _ = storage.write_bytes(OFF_LAST_MSG_ID, &msg_id.to_le_bytes());
                let _ = storage.write_bytes(OFF_LAST_CB_ID, &callback_id.to_le_bytes());
                let _ = storage.fetch_add_u32(OFF_POST_COUNT, 1);
                return Ok(data_rel_u32);
            }
            Some(Err(_)) => {}
            None => {
                clear_bitmap_range(storage, start_chunk, chunks);
                return Err(ClError::InvalidGeometry);
            }
        }
    }

    clear_bitmap_range(storage, start_chunk, chunks);
    Err(ClError::Contention)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::RefCell;
    use nk_ntabi::alpc::{ALPC_MESSAGE_CONTEXT_ATTRIBUTE, PORT_MESSAGE};

    /// Host-test `CompletionListStorage` backed by a byte `Vec`.
    struct VecStorage(RefCell<alloc::vec::Vec<u8>>);

    impl VecStorage {
        fn new(size: usize) -> Self {
            Self(RefCell::new(vec![0xAA; size]))
        }

        fn read_u32(&self, off: usize) -> u32 {
            let mut b = [0u8; 4];
            assert!(self.read_bytes(off, &mut b));
            u32::from_le_bytes(b)
        }

        fn read_u64(&self, off: usize) -> u64 {
            let mut b = [0u8; 8];
            assert!(self.read_bytes(off, &mut b));
            u64::from_le_bytes(b)
        }
    }

    impl CompletionListStorage for VecStorage {
        fn len_bytes(&self) -> usize {
            self.0.borrow().len()
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> bool {
            let mut buf = self.0.borrow_mut();
            let Some(end) = off.checked_add(src.len()) else {
                return false;
            };
            let Some(dst) = buf.get_mut(off..end) else {
                return false;
            };
            dst.copy_from_slice(src);
            true
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> bool {
            let buf = self.0.borrow();
            let Some(end) = off.checked_add(dst.len()) else {
                return false;
            };
            let Some(src) = buf.get(off..end) else {
                return false;
            };
            dst.copy_from_slice(src);
            true
        }

        fn zero_range(&self, off: usize, len: usize) -> bool {
            let mut buf = self.0.borrow_mut();
            let Some(end) = off.checked_add(len) else {
                return false;
            };
            let Some(dst) = buf.get_mut(off..end) else {
                return false;
            };
            dst.fill(0);
            true
        }

        fn fill_u32(&self, off: usize, count: usize, val: u32) -> bool {
            let bytes = val.to_le_bytes();
            let mut buf = self.0.borrow_mut();
            let Some(end) = count.checked_mul(4).and_then(|n| off.checked_add(n)) else {
                return false;
            };
            let Some(dst) = buf.get_mut(off..end) else {
                return false;
            };
            for chunk in dst.as_chunks_mut::<4>().0 {
                *chunk = bytes;
            }
            true
        }

        fn load_u64(&self, off: usize) -> Option<u64> {
            let mut b = [0u8; 8];
            self.read_bytes(off, &mut b).then(|| u64::from_le_bytes(b))
        }

        fn cas_u64(&self, off: usize, cur: u64, new: u64) -> Option<Result<u64, u64>> {
            let actual = self.load_u64(off)?;
            if actual == cur {
                assert!(self.write_bytes(off, &new.to_le_bytes()));
                Some(Ok(cur))
            } else {
                Some(Err(actual))
            }
        }

        fn load_u32(&self, off: usize) -> Option<u32> {
            let mut b = [0u8; 4];
            self.read_bytes(off, &mut b).then(|| u32::from_le_bytes(b))
        }

        fn cas_u32(&self, off: usize, cur: u32, new: u32) -> Option<Result<u32, u32>> {
            let actual = self.load_u32(off)?;
            if actual == cur {
                assert!(self.write_bytes(off, &new.to_le_bytes()));
                Some(Ok(cur))
            } else {
                Some(Err(actual))
            }
        }

        fn fetch_add_u32(&self, off: usize, delta: u32) -> Option<u32> {
            let cur = self.load_u32(off)?;
            self.write_bytes(off, &cur.wrapping_add(delta).to_le_bytes())
                .then_some(cur)
        }
    }

    /// Exact clean-room model of `ntdll!AlpcGetMessageFromCompletionList`.
    fn user_pop_message(st: &VecStorage) -> Option<(usize, usize)> {
        let cur = st.load_u64(OFF_STATE)?;
        let head = cur & CL_EMPTY_INDEX;
        let tail = (cur >> 24) & CL_EMPTY_INDEX;
        let active = cur & (0xFFFFu64 << 48);
        if head == CL_EMPTY_INDEX {
            return None;
        }
        let data_rel = st.read_u32(CL_LIST_OFFSET + (head as usize) * 4) as usize;
        let next = if head == tail {
            active | ALPC_COMPLETION_LIST_EMPTY_STATE
        } else {
            let nh = ((head as usize) + 1) % CL_LIST_ENTRIES;
            active | (nh as u64) | (tail << 24)
        };
        st.cas_u64(OFF_STATE, cur, next)?.ok()?;
        let msg_off = CL_DATA_OFFSET + data_rel;
        let mut hdr_lens = [0u8; 4];
        st.read_bytes(msg_off, &mut hdr_lens);
        let total_len = u16::from_le_bytes([hdr_lens[2], hdr_lens[3]]) as usize;
        let attr_off = msg_off + align8(total_len);
        Some((msg_off, attr_off))
    }

    /// Exact clean-room model of `ntdll!AlpcFreeCompletionListMessage`.
    fn user_free_message(st: &VecStorage, msg_off: usize) {
        let mut hdr_lens = [0u8; 4];
        assert!(st.read_bytes(msg_off, &mut hdr_lens));
        let total_len = u16::from_le_bytes([hdr_lens[2], hdr_lens[3]]) as usize;
        let attr_size = st.read_u32(OFF_ATTR_SIZE) as usize;
        let start_chunk = (msg_off - CL_DATA_OFFSET) / CL_CHUNK_SIZE;
        let chunks = chunks_needed(total_len, attr_size);
        clear_bitmap_range(st, start_chunk, chunks);
        let _ = st.fetch_add_u32(OFF_RETURN_COUNT, 1);
    }

    fn make_msg_bytes(data_len: u16, payload_tag: u32) -> alloc::vec::Vec<u8> {
        let total_len = core::mem::size_of::<PORT_MESSAGE>() as u16 + data_len;
        let mut v = vec![0u8; usize::from(total_len)];
        v[0..2].copy_from_slice(&data_len.to_le_bytes());
        v[2..4].copy_from_slice(&total_len.to_le_bytes());
        if data_len >= 4 {
            v[40..44].copy_from_slice(&payload_tag.to_le_bytes());
        }
        v
    }

    #[test]
    fn matches_windows10_probe6_byte_transitions() {
        let sz = 0x10000usize;
        let st = VecStorage::new(sz);
        let aflags = ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        let attr_sz = alpc_header_size(aflags);
        assert_eq!(attr_sz, 40);

        init_completion_list(&st, sz, aflags).unwrap();
        assert_eq!(
            st.read_u64(OFF_START_MAGIC),
            ALPC_COMPLETION_LIST_START_MAGIC
        );
        assert_eq!(st.read_u32(OFF_TOTAL_SIZE), 0x10000);
        assert_eq!(st.read_u32(OFF_LIST_OFFSET), 0x1000);
        assert_eq!(st.read_u32(OFF_LIST_SIZE), 0x2000);
        assert_eq!(st.read_u32(OFF_BITMAP_OFFSET), 0x3000);
        assert_eq!(st.read_u32(OFF_BITMAP_SIZE), 0x1000);
        assert_eq!(st.read_u32(OFF_DATA_OFFSET), 0x4000);
        assert_eq!(st.read_u32(OFF_DATA_SIZE), 0xC000);
        assert_eq!(st.read_u32(OFF_ATTR_FLAGS), aflags);
        assert_eq!(st.read_u32(OFF_ATTR_SIZE), 40);
        assert_eq!(st.read_u64(OFF_STATE), ALPC_COMPLETION_LIST_EMPTY_STATE);
        assert_eq!(st.read_u64(OFF_END_MAGIC), ALPC_COMPLETION_LIST_END_MAGIC);
        assert_eq!(st.read_u32(CL_LIST_OFFSET), CL_EMPTY_ENTRY);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0);

        // 1. Connection request (40B message + 40B attrs = 80B -> 2 chunks).
        let conn_msg = make_msg_bytes(0, 0);
        let attr_bytes = vec![0u8; attr_sz];
        assert_eq!(
            try_post_message(&st, sz, aflags, &conn_msg, &attr_bytes, 5480, 69867),
            Ok(0)
        );
        assert_eq!(st.read_u64(OFF_STATE), 0x0000_0000_0000_0000);
        assert_eq!(st.read_u32(OFF_LAST_MSG_ID), 5480);
        assert_eq!(st.read_u32(OFF_LAST_CB_ID), 69867);
        assert_eq!(st.read_u32(OFF_POST_COUNT), 1);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0x0000_0003);
        let (m1, a1) = user_pop_message(&st).unwrap();
        assert_eq!((m1, a1), (0x4000, 0x4028));
        assert_eq!(st.read_u64(OFF_STATE), ALPC_COMPLETION_LIST_EMPTY_STATE);
        user_free_message(&st, m1);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0);
        assert_eq!(st.read_u32(OFF_RETURN_COUNT), 1);

        // 2. Three 44-byte datagrams back-to-back before popping any.
        for k in 0..3u32 {
            let dg = make_msg_bytes(4, 0x100 + k);
            assert_eq!(
                try_post_message(&st, sz, aflags, &dg, &attr_bytes, 5944, 69868 + k),
                Ok(k * 0x80)
            );
        }
        assert_eq!(st.read_u64(OFF_STATE), 0x0000_0000_0200_0000);
        assert_eq!(st.read_u32(OFF_POST_COUNT), 4);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0x0000_003F);
        assert_eq!(st.read_u32(CL_LIST_OFFSET), 0x0000_0000);
        assert_eq!(st.read_u32(CL_LIST_OFFSET + 4), 0x0000_0080);
        assert_eq!(st.read_u32(CL_LIST_OFFSET + 8), 0x0000_0100);

        // Pop all 3 and check exact Head/Tail/attr_off transitions.
        let (p1, pa1) = user_pop_message(&st).unwrap();
        assert_eq!((p1, pa1), (0x4000, 0x4030));
        assert_eq!(st.read_u64(OFF_STATE), 0x0000_0000_0200_0001);
        let (p2, pa2) = user_pop_message(&st).unwrap();
        assert_eq!((p2, pa2), (0x4080, 0x40B0));
        assert_eq!(st.read_u64(OFF_STATE), 0x0000_0000_0200_0002);
        let (p3, pa3) = user_pop_message(&st).unwrap();
        assert_eq!((p3, pa3), (0x4100, 0x4130));
        assert_eq!(st.read_u64(OFF_STATE), ALPC_COMPLETION_LIST_EMPTY_STATE);
        assert_eq!(user_pop_message(&st), None);

        // Free all 3 and check bitmap bit clearing.
        user_free_message(&st, p1);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0x0000_003C);
        user_free_message(&st, p2);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0x0000_0030);
        user_free_message(&st, p3);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0x0000_0000);
        assert_eq!(st.read_u32(OFF_RETURN_COUNT), 4);
    }

    #[test]
    fn multiword_bitmap_fragmentation_and_ring_wraparound() {
        // Minimal 0x5000 buffer: 4 KiB data = 64 chunks (2 u32 bitmap words).
        let sz = CL_MIN_SIZE;
        let st = VecStorage::new(sz);
        let attr_bytes = vec![0u8; alpc_header_size(0)];
        init_completion_list(&st, sz, 0).unwrap();

        // Allocate a large message spanning > 32 chunks (across both bitmap words).
        let big = make_msg_bytes(2200, 0xCAFE);
        let rel = try_post_message(&st, sz, 0, &big, &attr_bytes, 1, 1).unwrap();
        assert_eq!(rel, 0);
        let chunks = chunks_needed(big.len(), attr_bytes.len());
        assert!(chunks > 32 && chunks < 64);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), u32::MAX);
        assert_ne!(st.read_u32(CL_BITMAP_OFFSET + 4), 0);

        // Second equally big message cannot fit -> DataFull, bitmap unchanged!
        let bmp1_before = st.read_u32(CL_BITMAP_OFFSET + 4);
        assert_eq!(
            try_post_message(&st, sz, 0, &big, &attr_bytes, 2, 2),
            Err(ClError::DataFull)
        );
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET + 4), bmp1_before);

        // Pop & free -> bitmap returns to 0 and accepts another big message.
        let (m, _) = user_pop_message(&st).unwrap();
        user_free_message(&st, m);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET), 0);
        assert_eq!(st.read_u32(CL_BITMAP_OFFSET + 4), 0);

        // Ring wrap-around past 2048 entries with a 256 KiB data region.
        let big_sz = CL_DATA_OFFSET + 0x40000;
        let st2 = VecStorage::new(big_sz);
        init_completion_list(&st2, big_sz, 0).unwrap();
        let small = make_msg_bytes(4, 7);
        // Push 1, then push+pop 2100 times keeping 1 in flight so head/tail wrap 2048!
        try_post_message(&st2, big_sz, 0, &small, &attr_bytes, 1, 1).unwrap();
        for i in 2..=2100u32 {
            try_post_message(&st2, big_sz, 0, &small, &attr_bytes, i, i).unwrap();
            let (popped, _) = user_pop_message(&st2).unwrap();
            user_free_message(&st2, popped);
        }
        let (last, _) = user_pop_message(&st2).unwrap();
        user_free_message(&st2, last);
        assert_eq!(st2.read_u64(OFF_STATE), ALPC_COMPLETION_LIST_EMPTY_STATE);
        assert_eq!(st2.read_u32(OFF_POST_COUNT), 2100);
        assert_eq!(st2.read_u32(OFF_RETURN_COUNT), 2100);
        assert_eq!(st2.read_u32(CL_BITMAP_OFFSET), 0);

        // Fill all 2048 ring slots -> 2049th returns ListFull without leaking bits.
        for i in 0..CL_LIST_ENTRIES {
            try_post_message(&st2, big_sz, 0, &small, &attr_bytes, i as u32 + 1, 1).unwrap();
        }
        assert_eq!(
            try_post_message(&st2, big_sz, 0, &small, &attr_bytes, 9999, 1),
            Err(ClError::ListFull)
        );
        // Drain all 2048 and confirm zero leaked bitmap bits.
        for _ in 0..CL_LIST_ENTRIES {
            let (p, _) = user_pop_message(&st2).unwrap();
            user_free_message(&st2, p);
        }
        assert_eq!(user_pop_message(&st2), None);
        for w in 0..CL_BITMAP_WORDS {
            assert_eq!(st2.read_u32(CL_BITMAP_OFFSET + w * 4), 0);
        }
    }

    #[test]
    fn error_paths_geometry_contention_and_write_failure_rollback() {
        let small = VecStorage::new(0x1000);
        // Geometry validation errors in init and try_post_message.
        assert_eq!(
            init_completion_list(&small, 0x4000, 0),
            Err(ClError::InvalidGeometry)
        );
        assert_eq!(
            init_completion_list(&small, 0x5001, 0),
            Err(ClError::InvalidGeometry)
        );
        assert_eq!(
            init_completion_list(&small, CL_MIN_SIZE, 0),
            Err(ClError::InvalidGeometry)
        );
        assert_eq!(
            try_post_message(&small, CL_MIN_SIZE, 0, &[0u8; 40], &[], 1, 1),
            Err(ClError::InvalidGeometry)
        );

        let sz = CL_MIN_SIZE;
        let st = VecStorage::new(sz);
        init_completion_list(&st, sz, 0).unwrap();
        // Wrong attribute buffer length.
        assert_eq!(
            try_post_message(&st, sz, 0, &[0u8; 40], &[0u8; 4], 1, 1),
            Err(ClError::InvalidGeometry)
        );
        // Zero-length message uses 1 chunk (`chunks_needed(0, 0) == 1`).
        assert_eq!(chunks_needed(0, 0), 1);

        // Storage wrapper that fails CAS or writes to exercise rollback & Contention.
        struct FaultStorage {
            inner: VecStorage,
            fail_cas64: Option<bool>, // Some(true)=Err, Some(false)=None
            fail_write_at_data: bool,
            fail_write_at_list: bool,
            fail_write_at_hdr: bool,
            fail_cas32_word1: Option<bool>, // Some(true)=Err, Some(false)=None
            fail_zero_at: Option<usize>,
            fail_fill: bool,
            fail_load64: bool,
            fail_load32: bool,
        }
        impl CompletionListStorage for FaultStorage {
            fn len_bytes(&self) -> usize {
                self.inner.len_bytes()
            }
            fn write_bytes(&self, off: usize, src: &[u8]) -> bool {
                if self.fail_write_at_data && off >= CL_DATA_OFFSET {
                    return false;
                }
                if self.fail_write_at_list && (CL_LIST_OFFSET..CL_BITMAP_OFFSET).contains(&off) {
                    return false;
                }
                if self.fail_write_at_hdr && off == OFF_END_MAGIC {
                    return false;
                }
                self.inner.write_bytes(off, src)
            }
            fn read_bytes(&self, off: usize, dst: &mut [u8]) -> bool {
                self.inner.read_bytes(off, dst)
            }
            fn zero_range(&self, off: usize, len: usize) -> bool {
                if self.fail_zero_at == Some(off) {
                    return false;
                }
                self.inner.zero_range(off, len)
            }
            fn fill_u32(&self, off: usize, count: usize, val: u32) -> bool {
                if self.fail_fill {
                    return false;
                }
                self.inner.fill_u32(off, count, val)
            }
            fn load_u64(&self, off: usize) -> Option<u64> {
                if self.fail_load64 {
                    return None;
                }
                self.inner.load_u64(off)
            }
            fn cas_u64(&self, off: usize, cur: u64, new: u64) -> Option<Result<u64, u64>> {
                match self.fail_cas64 {
                    Some(true) => Some(Err(cur)),
                    Some(false) => None,
                    None => self.inner.cas_u64(off, cur, new),
                }
            }
            fn load_u32(&self, off: usize) -> Option<u32> {
                if self.fail_load32 {
                    return None;
                }
                self.inner.load_u32(off)
            }
            fn cas_u32(&self, off: usize, cur: u32, new: u32) -> Option<Result<u32, u32>> {
                if off == CL_BITMAP_OFFSET + 4 {
                    match self.fail_cas32_word1 {
                        Some(true) => return Some(Err(cur)),
                        Some(false) => return None,
                        None => {}
                    }
                }
                self.inner.cas_u32(off, cur, new)
            }
            fn fetch_add_u32(&self, off: usize, delta: u32) -> Option<u32> {
                self.inner.fetch_add_u32(off, delta)
            }
        }

        // Exercise VecStorage OOB guards directly.
        let mut scratch = [0u8; 4];
        assert!(!st.write_bytes(usize::MAX, &scratch));
        assert!(!st.write_bytes(sz, &scratch));
        assert!(!st.read_bytes(usize::MAX, &mut scratch));
        assert!(!st.read_bytes(sz, &mut scratch));
        assert!(!st.zero_range(usize::MAX, 4));
        assert!(!st.zero_range(sz, 4));
        assert!(!st.fill_u32(usize::MAX, 1, 0));
        assert!(!st.fill_u32(sz, 1, 0));
        assert_eq!(
            st.cas_u64(OFF_STATE, 0x1234, 0),
            Some(Err(ALPC_COMPLETION_LIST_EMPTY_STATE))
        );
        assert_eq!(st.cas_u32(CL_BITMAP_OFFSET, 0x1234, 0), Some(Err(0)));

        let attr = vec![0u8; alpc_header_size(0)];
        let msg = make_msg_bytes(5, 0x11); // odd len exercises pad_len > 0 zeroing

        let mut fs = FaultStorage {
            inner: VecStorage::new(sz),
            fail_cas64: None,
            fail_write_at_data: false,
            fail_write_at_list: false,
            fail_write_at_hdr: false,
            fail_cas32_word1: None,
            fail_zero_at: Some(0),
            fail_fill: false,
            fail_load64: false,
            fail_load32: false,
        };
        assert_eq!(
            init_completion_list(&fs, sz, 0),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_zero_at = None;
        fs.fail_fill = true;
        assert_eq!(
            init_completion_list(&fs, sz, 0),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_fill = false;
        fs.fail_zero_at = Some(CL_BITMAP_OFFSET);
        assert_eq!(
            init_completion_list(&fs, sz, 0),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_zero_at = None;
        fs.fail_write_at_hdr = true;
        assert_eq!(
            init_completion_list(&fs, sz, 0),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_write_at_hdr = false;
        init_completion_list(&fs, sz, 0).unwrap();
        assert!(fs.read_bytes(0, &mut scratch));
        assert!(fs.fetch_add_u32(OFF_POST_COUNT, 0).is_some());

        // Data write, list write, load_u64, and cas_u64 None failures roll back claimed bitmap bits.
        fs.fail_write_at_data = true;
        assert_eq!(
            try_post_message(&fs, sz, 0, &msg, &attr, 1, 1),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_write_at_data = false;
        fs.fail_write_at_list = true;
        assert_eq!(
            try_post_message(&fs, sz, 0, &msg, &attr, 1, 1),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_write_at_list = false;
        fs.fail_load64 = true;
        assert_eq!(
            try_post_message(&fs, sz, 0, &msg, &attr, 1, 1),
            Err(ClError::InvalidGeometry)
        );
        fs.fail_load64 = false;
        fs.fail_cas64 = Some(false);
        assert_eq!(
            try_post_message(&fs, sz, 0, &msg, &attr, 1, 1),
            Err(ClError::InvalidGeometry)
        );
        assert_eq!(fs.inner.read_u32(CL_BITMAP_OFFSET), 0);

        // CAS contention on State returns ClError::Contention and rolls back bitmap bits.
        fs.fail_cas64 = Some(true);
        assert_eq!(
            try_post_message(&fs, sz, 0, &msg, &attr, 2, 2),
            Err(ClError::Contention)
        );
        assert_eq!(fs.inner.read_u32(CL_BITMAP_OFFSET), 0);

        // Multi-word bitmap CAS Err and None on word 1 roll back word 0 cleanly.
        fs.fail_cas64 = None;
        let big = make_msg_bytes(2200, 0x22);
        for mode in [Some(true), Some(false)] {
            fs.fail_cas32_word1 = mode;
            assert_eq!(
                try_post_message(&fs, sz, 0, &big, &attr, 3, 3),
                Err(ClError::DataFull)
            );
            assert_eq!(fs.inner.read_u32(CL_BITMAP_OFFSET), 0);
            assert_eq!(fs.inner.read_u32(CL_BITMAP_OFFSET + 4), 0);
        }
        // clear_bitmap_range tolerates load_u32 None and cas_u32 Err.
        fs.fail_cas32_word1 = Some(true);
        clear_bitmap_range(&fs, 32, 4);
        fs.fail_cas32_word1 = None;
        fs.fail_load32 = true;
        clear_bitmap_range(&fs, 0, 4);
        assert_eq!(alloc_bitmap_chunks(&fs, 64, 0), None);
    }
}
