//! Dynamic hash tables (`Rtl*HashTable`, 17 exports).
//!
//! Implements Windows' Litwin linear-hashing table (`RTL_DYNAMIC_HASH_TABLE`)
//! shared by `ndis.sys`, `netio.sys`, `tcpip.sys`, `fwpkclnt.sys`, and
//! `ntfs.sys`. Bucket index arithmetic and expand/contract transitions live
//! in `crate::lib::rtl::hashtable`.
//!
//! Bucket heads are allocated in fixed-address chunks of `CHUNK_SIZE` (128)
//! `LIST_ENTRY` heads behind an opaque `Directory` block so `ChainHead`
//! pointers stored in caller `RTL_DYNAMIC_HASH_TABLE_CONTEXT` and
//! `RTL_DYNAMIC_HASH_TABLE_ENUMERATOR` values never move when the table
//! grows or shrinks. Each bucket chain is sorted ascending by `Signature`
//! (skipping `Signature == 0` weak-enumerator sentinels), keeping duplicate
//! signatures contiguous for `RtlGetNextEntryHashTable`.

#![allow(non_snake_case)]

pub(super) use crate::executive::list;
use crate::lib::rtl::hashtable::{self, CHUNK_SIZE};
pub(super) use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    RTL_DYNAMIC_HASH_TABLE, RTL_DYNAMIC_HASH_TABLE_ENTRY, RTL_HASH_ALLOCATED_HEADER,
    RTL_HASH_RESERVED_SIGNATURE,
};

const TAG: u32 = u32::from_le_bytes(*b"RtlH");

/// RAII owner for one pool-allocated chunk of `CHUNK_SIZE` `LIST_ENTRY` bucket
/// heads at a stable address. Dropping a `Chunk` frees its backing pool block
/// automatically, preventing OOM leaks during creation/expansion.
pub(super) struct Chunk(pool::PoolBlock);

impl Chunk {
    /// Allocate and initialise one chunk of `CHUNK_SIZE` empty `LIST_ENTRY` heads.
    pub(super) fn try_new() -> Option<Self> {
        let bytes = CHUNK_SIZE * size_of::<LIST_ENTRY>();
        let mut block = pool::PoolBlock::try_alloc(bytes, TAG).ok()?;
        let raw = block.as_mut_ptr().cast::<LIST_ENTRY>();
        for i in 0..CHUNK_SIZE {
            // SAFETY: `raw` is a fresh pool block holding `CHUNK_SIZE` `LIST_ENTRY`s.
            unsafe { list::init_head(raw.wrapping_add(i)) };
        }
        Some(Self(block))
    }

    #[inline]
    fn as_ptr(&self) -> *mut LIST_ENTRY {
        self.0.as_ptr().cast_mut().cast()
    }
}

/// Opaque bucket directory stored in `RTL_DYNAMIC_HASH_TABLE.Directory`.
/// Each chunk is a pool allocation of `CHUNK_SIZE` `LIST_ENTRY` bucket heads
/// at a stable address.
pub(super) struct Directory {
    pub(super) chunks: Vec<Chunk>,
}

/// Run `f` with a shared borrow of `table->Directory` scoped to this call so
/// shared and mutable directory borrows can never interleave.
///
/// # Safety
/// `table` is a live hash table created by `RtlCreateHashTable*`, with no
/// concurrent mutable borrow of its `Directory`.
unsafe fn with_dir<R>(table: *const RTL_DYNAMIC_HASH_TABLE, f: impl FnOnce(&Directory) -> R) -> R {
    let dir_slot = table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Directory))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let dir_ptr = unsafe { dir_slot.read() }.cast::<Directory>();
    // SAFETY: `Directory` is a live `PoolBox<Directory>` with no concurrent mutable borrow.
    let dir = unsafe { &*dir_ptr };
    f(dir)
}

/// Run `f` with an exclusive borrow of `table->Directory` scoped to this call.
///
/// # Safety
/// `table` is a live hash table and the caller holds exclusive access.
pub(super) unsafe fn with_dir_mut<R>(
    table: *mut RTL_DYNAMIC_HASH_TABLE,
    f: impl FnOnce(&mut Directory) -> R,
) -> R {
    let dir_slot = table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Directory))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let dir_ptr = unsafe { dir_slot.read() }.cast::<Directory>();
    // SAFETY: `Directory` is a live `PoolBox<Directory>` and caller holds exclusive access.
    let dir = unsafe { &mut *dir_ptr };
    f(dir)
}

/// Pointer to the `LIST_ENTRY` head of bucket `index` within `dir`.
pub(super) fn bucket_head_in(dir: &Directory, index: u32) -> *mut LIST_ENTRY {
    let (chunk, slot) = hashtable::chunk_coords(index);
    dir.chunks[chunk].as_ptr().wrapping_add(slot)
}

/// Pointer to the `LIST_ENTRY` head of bucket `index`.
///
/// # Safety
/// `table` is live, `index < table.TableSize`, and no mutable borrow of
/// `table->Directory` is active.
pub(super) unsafe fn bucket_head(
    table: *const RTL_DYNAMIC_HASH_TABLE,
    index: u32,
) -> *mut LIST_ENTRY {
    // SAFETY: per the contract.
    unsafe { with_dir(table, |dir| bucket_head_in(dir, index)) }
}

/// Pointer to the bucket head for `signature`.
///
/// # Safety
/// `table` is live.
pub(super) unsafe fn bucket_for(
    table: *const RTL_DYNAMIC_HASH_TABLE,
    signature: usize,
) -> *mut LIST_ENTRY {
    let shift_slot = table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Shift))
        .cast::<u32>();
    // SAFETY: caller guarantees `table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let shift = unsafe { shift_slot.read() };
    let mask_slot = table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, DivisorMask))
        .cast::<u32>();
    // SAFETY: caller guarantees `table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let divisor_mask = unsafe { mask_slot.read() };
    let pivot_slot = table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Pivot))
        .cast::<u32>();
    // SAFETY: caller guarantees `table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let pivot = unsafe { pivot_slot.read() };
    let idx = hashtable::bucket_index(signature, shift, divisor_mask, pivot);
    // SAFETY: caller guarantees `table` is live and `idx < TableSize`.
    unsafe { bucket_head(table, idx) }
}

/// Whether `head` contains at least one non-sentinel entry (`Signature != 0`).
///
/// # Safety
/// `head` is a valid circular bucket chain head.
pub(super) unsafe fn bucket_has_entries(head: *mut LIST_ENTRY) -> bool {
    let head_flink = head
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular bucket chain head.
    let mut cur = unsafe { head_flink.read() };
    while cur != head {
        let sig_slot = cur
            .cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>()
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: every non-head node in the bucket chain is a live `RTL_DYNAMIC_HASH_TABLE_ENTRY`.
        if unsafe { sig_slot.read() } != RTL_HASH_RESERVED_SIGNATURE {
            return true;
        }
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live list node in `head`'s circular chain.
        cur = unsafe { next_slot.read() };
    }
    false
}

/// Insert `entry` into bucket `head` in ascending `Signature` order.
///
/// # Safety
/// `head` is a valid bucket head; `entry` is unlinked with `Signature != 0`.
pub(super) unsafe fn insert_sorted(
    head: *mut LIST_ENTRY,
    entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
) {
    let sig_slot = entry
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
        .cast::<usize>();
    // SAFETY: caller guarantees `entry` is a valid `RTL_DYNAMIC_HASH_TABLE_ENTRY`.
    let sig = unsafe { sig_slot.read() };
    let mut prev = head;
    let head_flink = head
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular bucket chain head.
    let mut cur = unsafe { head_flink.read() };
    while cur != head {
        let cur_sig_slot = cur
            .cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>()
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: every non-head node in `head`'s chain is a live `RTL_DYNAMIC_HASH_TABLE_ENTRY`.
        let cur_sig = unsafe { cur_sig_slot.read() };
        if cur_sig != RTL_HASH_RESERVED_SIGNATURE && cur_sig >= sig {
            break;
        }
        prev = cur;
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live list node in `head`'s circular chain.
        cur = unsafe { next_slot.read() };
    }
    // SAFETY: `prev` is a live node in `head`'s chain and `entry` is unlinked.
    unsafe { list::insert_after(prev, entry.cast()) };
}

pub(super) enum PreparedHashTable {
    /// Pool-allocated header (caller passed `*hash_table == null`).
    Allocated(*mut RTL_DYNAMIC_HASH_TABLE),
    /// Initialised header value to write into caller-supplied `*hash_table`.
    CallerHeader(RTL_DYNAMIC_HASH_TABLE),
}

pub(super) fn prepare_hash_table(
    allocate_header: bool,
    layout: (u32, u32, usize),
    shift: u32,
) -> Option<PreparedHashTable> {
    let (table_size, divisor_mask, chunk_count) = layout;
    let mut chunks = Vec::new();
    if chunks.try_reserve_exact(chunk_count).is_err() {
        return None;
    }
    for _ in 0..chunk_count {
        chunks.push(Chunk::try_new()?);
    }
    let dir = PoolBox::try_new(TAG, Directory { chunks }).ok()?;
    let dir_ptr = dir.into_raw().cast::<c_void>();
    let header = RTL_DYNAMIC_HASH_TABLE {
        Flags: if allocate_header {
            RTL_HASH_ALLOCATED_HEADER
        } else {
            0
        },
        Shift: shift,
        TableSize: table_size,
        Pivot: 0,
        DivisorMask: divisor_mask,
        NumEntries: 0,
        NonEmptyBuckets: 0,
        NumEnumerators: 0,
        Directory: dir_ptr,
    };
    if allocate_header {
        let Ok(raw_box) = PoolBox::try_new(TAG, header) else {
            // SAFETY: `dir_ptr` came from `PoolBox::into_raw` above and was not published.
            drop(unsafe { PoolBox::from_raw(dir_ptr.cast::<Directory>()) });
            return None;
        };
        Some(PreparedHashTable::Allocated(raw_box.into_raw()))
    } else {
        Some(PreparedHashTable::CallerHeader(header))
    }
}
