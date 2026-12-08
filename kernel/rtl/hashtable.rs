//! Dynamic hash tables (`Rtl*HashTable`, 17 exports).
//!
//! Implements Windows' Litwin linear-hashing table (`RTL_DYNAMIC_HASH_TABLE`)
//! shared by `ndis.sys`, `netio.sys`, `tcpip.sys`, `fwpkclnt.sys`, and
//! `ntfs.sys`. Bucket index arithmetic and expand/contract transitions live
//! in `nk_rtl::hashtable`.
//!
//! Bucket heads are allocated in fixed-address chunks of `CHUNK_SIZE` (128)
//! `LIST_ENTRY` heads behind an opaque `Directory` block so `ChainHead`
//! pointers stored in caller `RTL_DYNAMIC_HASH_TABLE_CONTEXT` and
//! `RTL_DYNAMIC_HASH_TABLE_ENUMERATOR` values never move when the table
//! grows or shrinks. Each bucket chain is sorted ascending by `Signature`
//! (skipping `Signature == 0` weak-enumerator sentinels), keeping duplicate
//! signatures contiguous for `RtlGetNextEntryHashTable`.

#![allow(non_snake_case)]

use crate::executive::list;
use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use core::ptr::{NonNull, null_mut};
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    RTL_DYNAMIC_HASH_TABLE, RTL_DYNAMIC_HASH_TABLE_CONTEXT, RTL_DYNAMIC_HASH_TABLE_ENTRY,
    RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, RTL_HASH_ALLOCATED_HEADER, RTL_HASH_RESERVED_SIGNATURE,
};
use nk_rtl::hashtable::{self, CHUNK_SIZE};

const TAG: u32 = u32::from_le_bytes(*b"RtlH");

/// RAII owner for one pool-allocated chunk of `CHUNK_SIZE` `LIST_ENTRY` bucket
/// heads at a stable address. Dropping a `Chunk` frees its backing pool block
/// automatically, preventing OOM leaks during creation/expansion.
struct Chunk(NonNull<LIST_ENTRY>);

impl Chunk {
    /// Allocate and initialise one chunk of `CHUNK_SIZE` empty `LIST_ENTRY` heads.
    fn try_new() -> Option<Self> {
        let bytes = CHUNK_SIZE * size_of::<LIST_ENTRY>();
        let raw = NonNull::new(pool::alloc(bytes, TAG).cast::<LIST_ENTRY>())?;
        for i in 0..CHUNK_SIZE {
            // SAFETY: `raw` is a fresh pool block holding `CHUNK_SIZE` `LIST_ENTRY`s.
            unsafe { list::init_head(raw.as_ptr().wrapping_add(i)) };
        }
        Some(Self(raw))
    }

    #[inline]
    fn as_ptr(&self) -> *mut LIST_ENTRY {
        self.0.as_ptr()
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `pool::alloc` in `Chunk::try_new` and is uniquely owned.
        unsafe { pool::free_checked(self.0.as_ptr().cast()) };
    }
}

/// Opaque bucket directory stored in `RTL_DYNAMIC_HASH_TABLE.Directory`.
/// Each chunk is a pool allocation of `CHUNK_SIZE` `LIST_ENTRY` bucket heads
/// at a stable address.
struct Directory {
    chunks: Vec<Chunk>,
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
unsafe fn with_dir_mut<R>(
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
fn bucket_head_in(dir: &Directory, index: u32) -> *mut LIST_ENTRY {
    let (chunk, slot) = hashtable::chunk_coords(index);
    dir.chunks[chunk].as_ptr().wrapping_add(slot)
}

/// Pointer to the `LIST_ENTRY` head of bucket `index`.
///
/// # Safety
/// `table` is live, `index < table.TableSize`, and no mutable borrow of
/// `table->Directory` is active.
unsafe fn bucket_head(table: *const RTL_DYNAMIC_HASH_TABLE, index: u32) -> *mut LIST_ENTRY {
    // SAFETY: per the contract.
    unsafe { with_dir(table, |dir| bucket_head_in(dir, index)) }
}

/// Pointer to the bucket head for `signature`.
///
/// # Safety
/// `table` is live.
unsafe fn bucket_for(table: *const RTL_DYNAMIC_HASH_TABLE, signature: usize) -> *mut LIST_ENTRY {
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
unsafe fn bucket_has_entries(head: *mut LIST_ENTRY) -> bool {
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
unsafe fn insert_sorted(head: *mut LIST_ENTRY, entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY) {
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

enum PreparedHashTable {
    /// Pool-allocated header (caller passed `*hash_table == null`).
    Allocated(*mut RTL_DYNAMIC_HASH_TABLE),
    /// Initialised header value to write into caller-supplied `*hash_table`.
    CallerHeader(RTL_DYNAMIC_HASH_TABLE),
}

fn prepare_hash_table(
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

/// [`RtlCreateHashTableEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcreatehashtableex):
/// initialise a dynamic hash table, allocating the header if `*hash_table`
/// is null. Returns `TRUE` on success, `FALSE` on invalid arguments or OOM.
///
/// # Safety
/// `hash_table` points to a readable/writable `*mut RTL_DYNAMIC_HASH_TABLE`.
pub(crate) unsafe extern "C" fn RtlCreateHashTableEx(
    hash_table: *mut *mut RTL_DYNAMIC_HASH_TABLE,
    initial_size: u32,
    shift: u32,
    flags: u32,
) -> u8 {
    if hash_table.is_null() || flags != 0 {
        return 0;
    }
    let Some(layout) = hashtable::initial_layout(initial_size) else {
        return 0;
    };
    // SAFETY: `hash_table` is non-null per check above and readable per caller contract.
    let existing = unsafe { hash_table.read_unaligned() };
    let table = match prepare_hash_table(existing.is_null(), layout, shift) {
        Some(PreparedHashTable::Allocated(ptr)) => ptr,
        Some(PreparedHashTable::CallerHeader(header)) => {
            // SAFETY: non-null `existing` is caller-provided writable storage for a table header.
            unsafe { existing.write_unaligned(header) };
            existing
        }
        None => return 0,
    };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { hash_table.write_unaligned(table) };
    1
}

/// [`RtlCreateHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcreatehashtable).
///
/// # Safety
/// As [`RtlCreateHashTableEx`].
pub(crate) unsafe extern "C" fn RtlCreateHashTable(
    hash_table: *mut *mut RTL_DYNAMIC_HASH_TABLE,
    shift: u32,
    flags: u32,
) -> u8 {
    if hash_table.is_null() || flags != 0 {
        return 0;
    }
    let Some(layout) = hashtable::initial_layout(hashtable::DEFAULT_SIZE) else {
        return 0;
    };
    // SAFETY: `hash_table` is non-null per check above and readable per caller contract.
    let existing = unsafe { hash_table.read_unaligned() };
    let table = match prepare_hash_table(existing.is_null(), layout, shift) {
        Some(PreparedHashTable::Allocated(ptr)) => ptr,
        Some(PreparedHashTable::CallerHeader(header)) => {
            // SAFETY: non-null `existing` is caller-provided writable storage for a table header.
            unsafe { existing.write_unaligned(header) };
            existing
        }
        None => return 0,
    };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { hash_table.write_unaligned(table) };
    1
}

/// [`RtlDeleteHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeletehashtable):
/// free the bucket directory and, if `RTL_HASH_ALLOCATED_HEADER` is set, the
/// header itself.
///
/// # Safety
/// `hash_table` came from `RtlCreateHashTable*` and is not used afterwards.
pub(crate) unsafe extern "C" fn RtlDeleteHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE) {
    if hash_table.is_null() {
        return;
    }
    let dir_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Directory))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `hash_table` is a live `RTL_DYNAMIC_HASH_TABLE`.
    let dir_ptr = unsafe { dir_slot.read() }.cast::<Directory>();
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { dir_slot.write(null_mut()) };
    if !dir_ptr.is_null() {
        // SAFETY: `dir_ptr` came from `PoolBox::into_raw` in `alloc_hash_table` and is now detached.
        drop(unsafe { PoolBox::from_raw(dir_ptr) });
    }
    let flags_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Flags))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is still readable before conditional header free.
    let flags = unsafe { flags_slot.read() };
    if flags & RTL_HASH_ALLOCATED_HEADER != 0 {
        // SAFETY: header was allocated via `PoolBox::into_raw` in `alloc_hash_table`.
        drop(unsafe { PoolBox::from_raw(hash_table) });
    }
}

/// [`RtlExpandHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlexpandhashtable):
/// grow the table by one bucket, splitting `Pivot`. Fails (`FALSE`) while
/// enumerators are active, at maximum size, or on OOM.
///
/// # Safety
/// `hash_table` is a live hash table and caller holds exclusive access.
pub(crate) unsafe extern "C" fn RtlExpandHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE) -> u8 {
    if hash_table.is_null() {
        return 0;
    }
    let enums_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is live with exclusive access.
    if unsafe { enums_slot.read() } != 0 {
        return 0;
    }
    let size_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let table_size = unsafe { size_slot.read() };
    let pivot_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Pivot))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let pivot = unsafe { pivot_slot.read() };
    let mask_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, DivisorMask))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let divisor_mask = unsafe { mask_slot.read() };
    let shift_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Shift))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let shift = unsafe { shift_slot.read() };
    let Some(step) = hashtable::expand_step(table_size, pivot, divisor_mask) else {
        return 0;
    };
    // SAFETY: caller holds exclusive access to `hash_table` and its `Directory`.
    let Some((old_head, new_head)) = (unsafe {
        with_dir_mut(hash_table, |dir| {
            while dir.chunks.len() < step.chunks_needed {
                if dir.chunks.try_reserve_exact(1).is_err() {
                    return None;
                }
                let chunk = Chunk::try_new()?;
                dir.chunks.push(chunk);
            }
            Some((
                bucket_head_in(dir, step.old_bucket),
                bucket_head_in(dir, step.new_bucket),
            ))
        })
    }) else {
        return 0;
    };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { size_slot.write(step.next_table_size) };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { pivot_slot.write(step.next_pivot) };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { mask_slot.write(step.next_divisor_mask) };

    // SAFETY: `old_head` is a valid circular bucket chain head.
    let had_old = unsafe { bucket_has_entries(old_head) };
    let old_flink = old_head
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `old_head` is a valid circular bucket chain head.
    let mut cur = unsafe { old_flink.read() };
    while cur != old_head {
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live node in `old_head`'s chain.
        let next = unsafe { next_slot.read() };
        let sig_slot = cur
            .cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>()
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: `cur` is a live `RTL_DYNAMIC_HASH_TABLE_ENTRY` in `old_head`.
        let sig = unsafe { sig_slot.read() };
        if sig != RTL_HASH_RESERVED_SIGNATURE {
            let target =
                hashtable::bucket_index(sig, shift, step.next_divisor_mask, step.next_pivot);
            if target == step.new_bucket {
                // SAFETY: `cur` is currently linked in `old_head`.
                unsafe { list::remove_entry(cur) };
                // Preserve ascending signature order by appending to new_head's tail.
                // SAFETY: `new_head` is a live bucket head and `cur` was just unlinked.
                unsafe { list::insert_tail(new_head, cur) };
            }
        }
        cur = next;
    }
    // SAFETY: `old_head` is a valid circular bucket chain head.
    let has_old = unsafe { bucket_has_entries(old_head) };
    // SAFETY: `new_head` is a valid circular bucket chain head.
    let has_new = unsafe { bucket_has_entries(new_head) };
    let non_empty_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let non_empty = unsafe { non_empty_slot.read() };
    let delta = i32::from(has_old) + i32::from(has_new) - i32::from(had_old);
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { non_empty_slot.write(non_empty.wrapping_add_signed(delta)) };
    1
}

/// [`RtlContractHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcontracthashtable):
/// shrink the table by one bucket, merging the tail bucket into its pair.
///
/// # Safety
/// `hash_table` is a live hash table and caller holds exclusive access.
pub(crate) unsafe extern "C" fn RtlContractHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
) -> u8 {
    if hash_table.is_null() {
        return 0;
    }
    let enums_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is live with exclusive access.
    if unsafe { enums_slot.read() } != 0 {
        return 0;
    }
    let size_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let table_size = unsafe { size_slot.read() };
    let pivot_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, Pivot))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let pivot = unsafe { pivot_slot.read() };
    let mask_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, DivisorMask))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let divisor_mask = unsafe { mask_slot.read() };
    let Some(step) = hashtable::contract_step(table_size, pivot, divisor_mask) else {
        return 0;
    };
    // SAFETY: `step.src_bucket < table_size` and `hash_table` is live.
    let src_head = unsafe { bucket_head(hash_table, step.src_bucket) };
    // SAFETY: `step.dst_bucket < table_size` and `hash_table` is live.
    let dst_head = unsafe { bucket_head(hash_table, step.dst_bucket) };
    // SAFETY: `src_head` is a valid circular bucket chain head.
    let had_src = unsafe { bucket_has_entries(src_head) };
    // SAFETY: `dst_head` is a valid circular bucket chain head.
    let had_dst = unsafe { bucket_has_entries(dst_head) };

    let src_flink = src_head
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `src_head` is a valid circular bucket chain head.
    let mut cur = unsafe { src_flink.read() };
    while cur != src_head {
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live node in `src_head`'s chain.
        let next = unsafe { next_slot.read() };
        let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
        let sig_slot = entry
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: `entry` is a live `RTL_DYNAMIC_HASH_TABLE_ENTRY` in `src_head`.
        if unsafe { sig_slot.read() } != RTL_HASH_RESERVED_SIGNATURE {
            // SAFETY: `cur` is currently linked in `src_head`.
            unsafe { list::remove_entry(cur) };
            // SAFETY: `dst_head` is a valid bucket head and `entry` was just unlinked.
            unsafe { insert_sorted(dst_head, entry) };
        }
        cur = next;
    }
    // SAFETY: `dst_head` is a valid circular bucket chain head.
    let has_dst = unsafe { bucket_has_entries(dst_head) };
    let non_empty_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let non_empty = unsafe { non_empty_slot.read() };
    let delta = i32::from(has_dst) - i32::from(had_src) - i32::from(had_dst);
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { non_empty_slot.write(non_empty.wrapping_add_signed(delta)) };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { size_slot.write(step.next_table_size) };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { pivot_slot.write(step.next_pivot) };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { mask_slot.write(step.next_divisor_mask) };

    // SAFETY: caller holds exclusive access to `hash_table` and its `Directory`.
    unsafe {
        with_dir_mut(hash_table, |dir| {
            dir.chunks.truncate(step.chunks_needed);
        });
    }
    1
}

/// [`RtlInsertEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertentryhashtable):
/// insert `entry` with `signature` (must be non-zero). Uses `context` as an
/// O(1) insertion hint when initialised by a preceding lookup.
///
/// # Safety
/// `hash_table` is live; `entry` is writable and unlinked; `context` is null
/// or a valid `RTL_DYNAMIC_HASH_TABLE_CONTEXT`.
pub(crate) unsafe extern "C" fn RtlInsertEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
    signature: usize,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> u8 {
    if hash_table.is_null() || entry.is_null() {
        return 0;
    }
    let sig_slot = entry
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
        .cast::<usize>();
    // SAFETY: caller guarantees `entry` is writable.
    unsafe { sig_slot.write(signature) };
    let mut ctx_had_chain = false;
    let (head, prev_hint) = if !context.is_null() {
        let chain_slot = context
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, ChainHead))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: caller guarantees non-null `context` is readable.
        let chain = unsafe { chain_slot.read_unaligned() };
        if !chain.is_null() {
            ctx_had_chain = true;
            let prev_slot = context
                .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, PrevLinkage))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: caller guarantees non-null `context` is readable.
            let prev = unsafe { prev_slot.read_unaligned() };
            (chain, (!prev.is_null()).then_some(prev))
        } else {
            // SAFETY: caller guarantees `hash_table` is live.
            (unsafe { bucket_for(hash_table, signature) }, None)
        }
    } else {
        // SAFETY: caller guarantees `hash_table` is live.
        (unsafe { bucket_for(hash_table, signature) }, None)
    };
    // SAFETY: `head` is a valid bucket head in `hash_table`.
    let was_empty = !unsafe { bucket_has_entries(head) };
    if let Some(prev) = prev_hint {
        // SAFETY: `prev` is a live node in `head`'s chain and `entry` is unlinked.
        unsafe { list::insert_after(prev, entry.cast()) };
    } else {
        // SAFETY: `head` is a valid bucket head and `entry` is unlinked.
        unsafe { insert_sorted(head, entry) };
    }
    let entries_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEntries))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let entries = unsafe { entries_slot.read() };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { entries_slot.write(entries.wrapping_add(1)) };
    if was_empty {
        let non_empty_slot = hash_table
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets))
            .cast::<u32>();
        // SAFETY: caller guarantees `hash_table` is readable.
        let non_empty = unsafe { non_empty_slot.read() };
        // SAFETY: caller guarantees `hash_table` is writable.
        unsafe { non_empty_slot.write(non_empty.wrapping_add(1)) };
    }
    if !context.is_null() && !ctx_had_chain {
        let blink_slot = entry
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Linkage.Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `entry` was just linked into `head`'s chain.
        let prev_linkage = unsafe { blink_slot.read() };
        // SAFETY: caller guarantees non-null `context` is writable.
        unsafe {
            context.write_unaligned(RTL_DYNAMIC_HASH_TABLE_CONTEXT {
                ChainHead: head,
                PrevLinkage: prev_linkage,
                Signature: signature,
            });
        }
    }
    1
}

/// [`RtlRemoveEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlremoveentryhashtable):
/// unlink `entry` from `hash_table`.
///
/// # Safety
/// `hash_table` is live; `entry` is currently linked in `hash_table`;
/// `context` is null or valid.
pub(crate) unsafe extern "C" fn RtlRemoveEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> u8 {
    if hash_table.is_null() || entry.is_null() {
        return 0;
    }
    let sig_slot = entry
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
        .cast::<usize>();
    // SAFETY: caller guarantees `entry` is a live linked entry.
    let sig = unsafe { sig_slot.read() };
    let head = if !context.is_null() {
        let chain_slot = context
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, ChainHead))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: caller guarantees non-null `context` is readable.
        let chain = unsafe { chain_slot.read_unaligned() };
        if !chain.is_null() {
            chain
        } else {
            // SAFETY: caller guarantees `hash_table` is live.
            unsafe { bucket_for(hash_table, sig) }
        }
    } else {
        // SAFETY: caller guarantees `hash_table` is live.
        unsafe { bucket_for(hash_table, sig) }
    };
    // SAFETY: caller guarantees `entry` is currently linked in `hash_table`.
    unsafe { list::remove_entry(entry.cast()) };
    let entries_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEntries))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let entries = unsafe { entries_slot.read() };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { entries_slot.write(entries.wrapping_sub(1)) };
    // SAFETY: `head` is a valid circular bucket chain head.
    if !unsafe { bucket_has_entries(head) } {
        let non_empty_slot = hash_table
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets))
            .cast::<u32>();
        // SAFETY: caller guarantees `hash_table` is readable.
        let non_empty = unsafe { non_empty_slot.read() };
        // SAFETY: caller guarantees `hash_table` is writable.
        unsafe { non_empty_slot.write(non_empty.wrapping_sub(1)) };
    }
    1
}

/// [`RtlLookupEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupentryhashtable):
/// return the first entry matching `signature`, or null. Populates `context`
/// (if non-null) for subsequent `RtlGetNextEntryHashTable` or
/// `RtlInsertEntryHashTable` calls.
///
/// # Safety
/// `hash_table` is live; `context` is null or writable.
pub(crate) unsafe extern "C" fn RtlLookupEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    signature: usize,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `hash_table` is live.
    let head = unsafe { bucket_for(hash_table, signature) };
    let mut prev = head;
    let head_flink = head
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `head` is a valid circular bucket chain head.
    let mut cur = unsafe { head_flink.read() };
    let mut found = null_mut();
    while cur != head {
        let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
        let sig_slot = entry
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: `entry` is a live node in `head`'s bucket chain.
        let cur_sig = unsafe { sig_slot.read() };
        if cur_sig != RTL_HASH_RESERVED_SIGNATURE {
            if cur_sig == signature {
                found = entry;
                break;
            }
            if cur_sig > signature {
                break;
            }
        }
        prev = cur;
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live node in `head`'s bucket chain.
        cur = unsafe { next_slot.read() };
    }
    if !context.is_null() {
        // SAFETY: caller guarantees non-null `context` is writable.
        unsafe {
            context.write_unaligned(RTL_DYNAMIC_HASH_TABLE_CONTEXT {
                ChainHead: head,
                PrevLinkage: prev,
                Signature: signature,
            });
        }
    }
    found
}

/// [`RtlGetNextEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetnextentryhashtable):
/// advance `context` to the next entry sharing `context->Signature`, or
/// return null when no more matching entries exist in the bucket.
///
/// # Safety
/// `hash_table` is live; `context` was populated by
/// `RtlLookupEntryHashTable`.
pub(crate) unsafe extern "C" fn RtlGetNextEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || context.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `context` is readable.
    let ctx = unsafe { context.read_unaligned() };
    if ctx.ChainHead.is_null() || ctx.PrevLinkage.is_null() {
        return null_mut();
    }
    // `ctx.PrevLinkage->Flink` is the entry previously returned by Lookup /
    // GetNext; advance past it to find the next entry with the same
    // signature.
    let prev_flink = ctx
        .PrevLinkage
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `ctx.PrevLinkage` is a live node in `ctx.ChainHead`'s chain.
    let mut cur = unsafe { prev_flink.read() };
    if cur == ctx.ChainHead {
        return null_mut();
    }
    let mut prev = cur;
    let cur_flink = cur
        .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `cur` is a live node in `ctx.ChainHead`'s chain.
    cur = unsafe { cur_flink.read() };
    while cur != ctx.ChainHead {
        let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
        let sig_slot = entry
            .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
            .cast::<usize>();
        // SAFETY: `entry` is a live node in `ctx.ChainHead`'s chain.
        let sig = unsafe { sig_slot.read() };
        if sig != RTL_HASH_RESERVED_SIGNATURE {
            if sig == ctx.Signature {
                let prev_slot = context
                    .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, PrevLinkage))
                    .cast::<*mut LIST_ENTRY>();
                // SAFETY: caller guarantees `context` is writable.
                unsafe { prev_slot.write_unaligned(prev) };
                return entry;
            }
            break;
        }
        prev = cur;
        let next_slot = cur
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur` is a live node in `ctx.ChainHead`'s chain.
        cur = unsafe { next_slot.read() };
    }
    null_mut()
}

/// [`RtlInitWeakEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitweakenumerationhashtable):
/// initialise a weak enumerator by linking its sentinel node (`Signature = 0`)
/// into bucket 0 and incrementing `NumEnumerators`.
///
/// # Safety
/// `hash_table` is live; `enumerator` is writable and stays pinned until
/// `RtlEndWeakEnumerationHashTable`.
pub(crate) unsafe extern "C" fn RtlInitWeakEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> u8 {
    if hash_table.is_null() || enumerator.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `hash_table` is live and has at least bucket 0.
    let head = unsafe { bucket_head(hash_table, 0) };
    let sentinel = enumerator
        .wrapping_byte_add(offset_of!(
            RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
            Entry.HashEntry
        ))
        .cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
    let sig_slot = sentinel
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
        .cast::<usize>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { sig_slot.write(RTL_HASH_RESERVED_SIGNATURE) };
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { chain_slot.write(head) };
    let idx_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex))
        .cast::<u32>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { idx_slot.write(0) };
    // SAFETY: `head` is a valid bucket head and `sentinel` is pinned for the enumeration.
    unsafe { list::insert_after(head, sentinel.cast()) };
    let enums_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let enums = unsafe { enums_slot.read() };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { enums_slot.write(enums.wrapping_add(1)) };
    1
}

/// [`RtlWeaklyEnumerateEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlweaklyenumerateentryhashtable):
/// yield the next entry, moving the enumerator's sentinel past it so callers
/// may safely remove the returned entry during iteration.
///
/// # Safety
/// `enumerator` was initialised by `RtlInit[Weak]EnumerationHashTable`.
pub(crate) unsafe extern "C" fn RtlWeaklyEnumerateEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || enumerator.is_null() {
        return null_mut();
    }
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is initialized.
    let mut head = unsafe { chain_slot.read() };
    if head.is_null() {
        return null_mut();
    }
    let sentinel = enumerator
        .wrapping_byte_add(offset_of!(
            RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
            Entry.HashEntry
        ))
        .cast::<LIST_ENTRY>();
    let size_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is live.
    let table_size = unsafe { size_slot.read() };
    let idx_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex))
        .cast::<u32>();
    loop {
        let sentinel_flink = sentinel
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `sentinel` is linked in `head`'s bucket chain.
        let mut cur = unsafe { sentinel_flink.read() };
        while cur != head {
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            let sig_slot = entry
                .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
                .cast::<usize>();
            // SAFETY: `entry` is a live node in `head`'s bucket chain.
            if unsafe { sig_slot.read() } != RTL_HASH_RESERVED_SIGNATURE {
                // SAFETY: `sentinel` is currently linked in `head`'s bucket chain.
                unsafe { list::remove_entry(sentinel) };
                // SAFETY: `cur` is a live node in `head`'s bucket chain and `sentinel` was just unlinked.
                unsafe { list::insert_after(cur, sentinel) };
                return entry;
            }
            let next_slot = cur
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `cur` is a live node in `head`'s bucket chain.
            cur = unsafe { next_slot.read() };
        }
        // SAFETY: `sentinel` is currently linked in `head`'s bucket chain.
        unsafe { list::remove_entry(sentinel) };
        // SAFETY: caller guarantees `enumerator` is readable.
        let mut idx = unsafe { idx_slot.read() } + 1;
        while idx < table_size {
            // SAFETY: `idx < table_size` and `hash_table` is live.
            let candidate = unsafe { bucket_head(hash_table, idx) };
            // SAFETY: `candidate` is a valid circular bucket chain head.
            if unsafe { bucket_has_entries(candidate) } {
                // SAFETY: caller guarantees `enumerator` is writable.
                unsafe { idx_slot.write(idx) };
                // SAFETY: caller guarantees `enumerator` is writable.
                unsafe { chain_slot.write(candidate) };
                // SAFETY: `candidate` is a valid bucket head and `sentinel` is unlinked.
                unsafe { list::insert_after(candidate, sentinel) };
                head = candidate;
                break;
            }
            idx += 1;
        }
        if idx >= table_size {
            // SAFETY: caller guarantees `enumerator` is writable.
            unsafe { idx_slot.write(table_size) };
            // SAFETY: caller guarantees `enumerator` is writable.
            unsafe { chain_slot.write(null_mut()) };
            return null_mut();
        }
    }
}

/// [`RtlEndWeakEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlendweakenumerationhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInit[Weak]EnumerationHashTable`.
pub(crate) unsafe extern "C" fn RtlEndWeakEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) {
    if hash_table.is_null() || enumerator.is_null() {
        return;
    }
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is initialized.
    if !unsafe { chain_slot.read() }.is_null() {
        let sentinel = enumerator
            .wrapping_byte_add(offset_of!(
                RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
                Entry.HashEntry
            ))
            .cast::<LIST_ENTRY>();
        // SAFETY: `ChainHead` is non-null, so `sentinel` is linked in its bucket chain.
        unsafe { list::remove_entry(sentinel) };
        // SAFETY: caller guarantees `enumerator` is writable.
        unsafe { chain_slot.write(null_mut()) };
    }
    let enums_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is readable.
    let enums = unsafe { enums_slot.read() };
    // SAFETY: caller guarantees `hash_table` is writable.
    unsafe { enums_slot.write(enums.wrapping_sub(1)) };
}

/// [`RtlInitStrongEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitstrongenumerationhashtable):
/// read-only enumerator that does not mutate bucket chains.
///
/// # Safety
/// `hash_table` is live and not mutated during strong enumeration;
/// `enumerator` is writable.
pub(crate) unsafe extern "C" fn RtlInitStrongEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> u8 {
    if hash_table.is_null() || enumerator.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `hash_table` is live and has at least bucket 0.
    let head = unsafe { bucket_head(hash_table, 0) };
    let cur_slot = enumerator
        .wrapping_byte_add(offset_of!(
            RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
            Entry.CurEntry
        ))
        .cast::<*mut RTL_DYNAMIC_HASH_TABLE_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { cur_slot.write(head.cast()) };
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { chain_slot.write(head) };
    let idx_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex))
        .cast::<u32>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { idx_slot.write(0) };
    1
}

/// [`RtlStronglyEnumerateEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlstronglyenumerateentryhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInitStrongEnumerationHashTable`.
pub(crate) unsafe extern "C" fn RtlStronglyEnumerateEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || enumerator.is_null() {
        return null_mut();
    }
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is initialized.
    let mut head = unsafe { chain_slot.read() };
    if head.is_null() {
        return null_mut();
    }
    let size_slot = hash_table
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `hash_table` is live.
    let table_size = unsafe { size_slot.read() };
    let cur_slot = enumerator
        .wrapping_byte_add(offset_of!(
            RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
            Entry.CurEntry
        ))
        .cast::<*mut RTL_DYNAMIC_HASH_TABLE_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is initialized.
    let mut cur_link = unsafe { cur_slot.read() }.cast::<LIST_ENTRY>();
    let idx_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex))
        .cast::<u32>();
    loop {
        let cur_flink = cur_link
            .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `cur_link` is `head` or a live node in `head`'s chain.
        let mut next = unsafe { cur_flink.read() };
        while next != head {
            let entry = next.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            let sig_slot = entry
                .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature))
                .cast::<usize>();
            // SAFETY: `entry` is a live node in `head`'s bucket chain.
            if unsafe { sig_slot.read() } != RTL_HASH_RESERVED_SIGNATURE {
                // SAFETY: caller guarantees `enumerator` is writable.
                unsafe { cur_slot.write(entry) };
                return entry;
            }
            let next_flink = next
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `next` is a live node in `head`'s bucket chain.
            next = unsafe { next_flink.read() };
        }
        // SAFETY: caller guarantees `enumerator` is readable.
        let idx = unsafe { idx_slot.read() } + 1;
        if idx >= table_size {
            // SAFETY: caller guarantees `enumerator` is writable.
            unsafe { idx_slot.write(table_size) };
            // SAFETY: caller guarantees `enumerator` is writable.
            unsafe { chain_slot.write(null_mut()) };
            // SAFETY: caller guarantees `enumerator` is writable.
            unsafe { cur_slot.write(null_mut()) };
            return null_mut();
        }
        // SAFETY: `idx < table_size` and `hash_table` is live.
        head = unsafe { bucket_head(hash_table, idx) };
        // SAFETY: caller guarantees `enumerator` is writable.
        unsafe { idx_slot.write(idx) };
        // SAFETY: caller guarantees `enumerator` is writable.
        unsafe { chain_slot.write(head) };
        cur_link = head;
    }
}

/// [`RtlEndStrongEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlendstrongenumerationhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInitStrongEnumerationHashTable`.
pub(crate) unsafe extern "C" fn RtlEndStrongEnumerationHashTable(
    _hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) {
    if enumerator.is_null() {
        return;
    }
    let chain_slot = enumerator
        .wrapping_byte_add(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { chain_slot.write(null_mut()) };
    let cur_slot = enumerator
        .wrapping_byte_add(offset_of!(
            RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
            Entry.CurEntry
        ))
        .cast::<*mut RTL_DYNAMIC_HASH_TABLE_ENTRY>();
    // SAFETY: caller guarantees `enumerator` is writable.
    unsafe { cur_slot.write(null_mut()) };
}
