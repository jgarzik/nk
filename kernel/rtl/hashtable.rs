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

use crate::mm::pool::{self, PoolBox};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    RTL_DYNAMIC_HASH_TABLE, RTL_DYNAMIC_HASH_TABLE_CONTEXT, RTL_DYNAMIC_HASH_TABLE_ENTRY,
    RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, RTL_HASH_ALLOCATED_HEADER, RTL_HASH_RESERVED_SIGNATURE,
};
use nk_rtl::hashtable::{self, CHUNK_SIZE};

const TAG: u32 = u32::from_le_bytes(*b"RtlH");

/// Opaque bucket directory stored in `RTL_DYNAMIC_HASH_TABLE.Directory`.
/// Each chunk is a pool allocation of `CHUNK_SIZE` `LIST_ENTRY` bucket heads
/// at a stable address.
struct Directory {
    chunks: Vec<*mut LIST_ENTRY>,
}

/// Allocate and initialise one chunk of `CHUNK_SIZE` empty `LIST_ENTRY` heads.
fn alloc_chunk() -> Option<*mut LIST_ENTRY> {
    let bytes = CHUNK_SIZE * size_of::<LIST_ENTRY>();
    let raw = pool::alloc(bytes, TAG).cast::<LIST_ENTRY>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a fresh pool block holding `CHUNK_SIZE` `LIST_ENTRY`s.
    unsafe {
        for i in 0..CHUNK_SIZE {
            let head = raw.add(i);
            head.write(LIST_ENTRY {
                Flink: head,
                Blink: head,
            });
        }
    }
    Some(raw)
}

/// Free one chunk allocated by [`alloc_chunk`].
///
/// # Safety
/// `chunk` came from [`alloc_chunk`] and no list head inside it is referenced.
unsafe fn free_chunk(chunk: *mut LIST_ENTRY) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    let _ = unsafe { pool::free(chunk.cast()) };
}

/// Run `f` with a shared borrow of `table->Directory` scoped to this call so
/// shared and mutable directory borrows can never interleave.
///
/// # Safety
/// `table` is a live hash table created by `RtlCreateHashTable*`, with no
/// concurrent mutable borrow of its `Directory`.
unsafe fn with_dir<R>(table: *const RTL_DYNAMIC_HASH_TABLE, f: impl FnOnce(&Directory) -> R) -> R {
    // SAFETY: per the contract, `Directory` is a live `Box<Directory>` pointer.
    let dir = unsafe { &*(&raw const (*table).Directory).read().cast::<Directory>() };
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
    // SAFETY: per the contract, `Directory` is a live `Box<Directory>` pointer.
    let dir = unsafe { &mut *(&raw const (*table).Directory).read().cast::<Directory>() };
    f(dir)
}

/// Pointer to the `LIST_ENTRY` head of bucket `index` within `dir`.
///
/// # Safety
/// `index < table.TableSize` so `(chunk, slot)` lies within `dir.chunks`.
unsafe fn bucket_head_in(dir: &Directory, index: u32) -> *mut LIST_ENTRY {
    let (chunk, slot) = hashtable::chunk_coords(index);
    // SAFETY: per the contract, `chunk < dir.chunks.len()` and `slot < CHUNK_SIZE`.
    unsafe { dir.chunks[chunk].add(slot) }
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
    // SAFETY: per the contract.
    unsafe {
        let idx = hashtable::bucket_index(
            signature,
            (&raw const (*table).Shift).read(),
            (&raw const (*table).DivisorMask).read(),
            (&raw const (*table).Pivot).read(),
        );
        bucket_head(table, idx)
    }
}

/// Whether `head` contains at least one non-sentinel entry (`Signature != 0`).
///
/// # Safety
/// `head` is a valid circular bucket chain head.
unsafe fn bucket_has_entries(head: *mut LIST_ENTRY) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let mut cur = (&raw const (*head).Flink).read();
        while cur != head {
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            if (&raw const (*entry).Signature).read() != RTL_HASH_RESERVED_SIGNATURE {
                return true;
            }
            cur = (&raw const (*cur).Flink).read();
        }
    }
    false
}

/// Link `node` immediately after `prev` in a circular doubly-linked list.
///
/// # Safety
/// `prev` is a linked `LIST_ENTRY` and `node` is writable and unlinked.
unsafe fn link_after(prev: *mut LIST_ENTRY, node: *mut LIST_ENTRY) {
    // SAFETY: per the contract.
    unsafe {
        let next = (&raw const (*prev).Flink).read();
        (&raw mut (*node).Flink).write(next);
        (&raw mut (*node).Blink).write(prev);
        (&raw mut (*next).Blink).write(node);
        (&raw mut (*prev).Flink).write(node);
    }
}

/// Unlink `node` from its circular doubly-linked list.
///
/// # Safety
/// `node` is linked in a valid circular doubly-linked list.
unsafe fn unlink(node: *mut LIST_ENTRY) {
    // SAFETY: per the contract.
    unsafe {
        let next = (&raw const (*node).Flink).read();
        let prev = (&raw const (*node).Blink).read();
        (&raw mut (*prev).Flink).write(next);
        (&raw mut (*next).Blink).write(prev);
        (&raw mut (*node).Flink).write(node);
        (&raw mut (*node).Blink).write(node);
    }
}

/// Insert `entry` into bucket `head` in ascending `Signature` order.
///
/// # Safety
/// `head` is a valid bucket head; `entry` is unlinked with `Signature != 0`.
unsafe fn insert_sorted(head: *mut LIST_ENTRY, entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY) {
    // SAFETY: per the contract.
    unsafe {
        let sig = (&raw const (*entry).Signature).read();
        let mut prev = head;
        let mut cur = (&raw const (*head).Flink).read();
        while cur != head {
            let cur_sig =
                (&raw const (*cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>()).Signature).read();
            if cur_sig != RTL_HASH_RESERVED_SIGNATURE && cur_sig >= sig {
                break;
            }
            prev = cur;
            cur = (&raw const (*cur).Flink).read();
        }
        link_after(prev, entry.cast());
    }
}

/// [`RtlCreateHashTableEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcreatehashtableex):
/// initialise a dynamic hash table, allocating the header if `*hash_table`
/// is null. Returns `TRUE` on success, `FALSE` on invalid arguments or OOM.
///
/// # Safety
/// `hash_table` points to a readable/writable `*mut RTL_DYNAMIC_HASH_TABLE`.
pub unsafe extern "C" fn RtlCreateHashTableEx(
    hash_table: *mut *mut RTL_DYNAMIC_HASH_TABLE,
    initial_size: u32,
    shift: u32,
    flags: u32,
) -> u8 {
    if hash_table.is_null() || flags != 0 {
        return 0;
    }
    let Some((table_size, divisor_mask, chunk_count)) = hashtable::initial_layout(initial_size)
    else {
        return 0;
    };
    let mut chunks = Vec::new();
    if chunks.try_reserve_exact(chunk_count).is_err() {
        return 0;
    }
    for _ in 0..chunk_count {
        let Some(chunk) = alloc_chunk() else {
            for c in chunks {
                // SAFETY: freshly allocated chunks owned exclusively here.
                unsafe { free_chunk(c) };
            }
            return 0;
        };
        chunks.push(chunk);
    }
    let Ok(dir) = PoolBox::try_new(TAG, Directory { chunks }) else {
        return 0;
    };
    // SAFETY: `hash_table` is non-null per check above.
    let existing = unsafe { hash_table.read_unaligned() };
    let (table, table_flags) = if existing.is_null() {
        let Ok(raw_box) = PoolBox::try_new(
            TAG,
            RTL_DYNAMIC_HASH_TABLE {
                Flags: RTL_HASH_ALLOCATED_HEADER,
                Shift: shift,
                TableSize: table_size,
                Pivot: 0,
                DivisorMask: divisor_mask,
                NumEntries: 0,
                NonEmptyBuckets: 0,
                NumEnumerators: 0,
                Directory: null_mut(),
            },
        ) else {
            for c in dir.chunks.iter().copied() {
                // SAFETY: freshly allocated chunks owned exclusively here.
                unsafe { free_chunk(c) };
            }
            return 0;
        };
        (raw_box.into_raw(), RTL_HASH_ALLOCATED_HEADER)
    } else {
        (existing, 0)
    };
    let dir = dir.into_raw();
    // SAFETY: `table` is writable (caller-supplied or just allocated); `hash_table` is writable.
    unsafe {
        table.write(RTL_DYNAMIC_HASH_TABLE {
            Flags: table_flags,
            Shift: shift,
            TableSize: table_size,
            Pivot: 0,
            DivisorMask: divisor_mask,
            NumEntries: 0,
            NonEmptyBuckets: 0,
            NumEnumerators: 0,
            Directory: dir.cast::<c_void>(),
        });
        hash_table.write_unaligned(table);
    }
    1
}

/// [`RtlCreateHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcreatehashtable).
///
/// # Safety
/// As [`RtlCreateHashTableEx`].
pub unsafe extern "C" fn RtlCreateHashTable(
    hash_table: *mut *mut RTL_DYNAMIC_HASH_TABLE,
    shift: u32,
    flags: u32,
) -> u8 {
    // SAFETY: per the contract.
    unsafe { RtlCreateHashTableEx(hash_table, hashtable::DEFAULT_SIZE, shift, flags) }
}

/// [`RtlDeleteHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeletehashtable):
/// free the bucket directory and, if `RTL_HASH_ALLOCATED_HEADER` is set, the
/// header itself.
///
/// # Safety
/// `hash_table` came from `RtlCreateHashTable*` and is not used afterwards.
pub unsafe extern "C" fn RtlDeleteHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE) {
    if hash_table.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let dir_ptr = (&raw const (*hash_table).Directory)
            .read()
            .cast::<Directory>();
        (&raw mut (*hash_table).Directory).write(null_mut());
        if !dir_ptr.is_null() {
            let dir = PoolBox::from_raw(dir_ptr);
            for chunk in dir.chunks.iter().copied() {
                free_chunk(chunk);
            }
        }
        let flags = (&raw const (*hash_table).Flags).read();
        if flags & RTL_HASH_ALLOCATED_HEADER != 0 {
            drop(PoolBox::from_raw(hash_table));
        }
    }
}

/// [`RtlExpandHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlexpandhashtable):
/// grow the table by one bucket, splitting `Pivot`. Fails (`FALSE`) while
/// enumerators are active, at maximum size, or on OOM.
///
/// # Safety
/// `hash_table` is a live hash table and caller holds exclusive access.
pub unsafe extern "C" fn RtlExpandHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE) -> u8 {
    if hash_table.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        if (&raw const (*hash_table).NumEnumerators).read() != 0 {
            return 0;
        }
        let table_size = (&raw const (*hash_table).TableSize).read();
        let pivot = (&raw const (*hash_table).Pivot).read();
        let divisor_mask = (&raw const (*hash_table).DivisorMask).read();
        let shift = (&raw const (*hash_table).Shift).read();
        let Some(step) = hashtable::expand_step(table_size, pivot, divisor_mask) else {
            return 0;
        };
        let Some((old_head, new_head)) = with_dir_mut(hash_table, |dir| {
            while dir.chunks.len() < step.chunks_needed {
                if dir.chunks.try_reserve_exact(1).is_err() {
                    return None;
                }
                let chunk = alloc_chunk()?;
                dir.chunks.push(chunk);
            }
            Some((
                bucket_head_in(dir, step.old_bucket),
                bucket_head_in(dir, step.new_bucket),
            ))
        }) else {
            return 0;
        };
        (&raw mut (*hash_table).TableSize).write(step.next_table_size);
        (&raw mut (*hash_table).Pivot).write(step.next_pivot);
        (&raw mut (*hash_table).DivisorMask).write(step.next_divisor_mask);

        let had_old = bucket_has_entries(old_head);
        let mut cur = (&raw const (*old_head).Flink).read();
        while cur != old_head {
            let next = (&raw const (*cur).Flink).read();
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            let sig = (&raw const (*entry).Signature).read();
            if sig != RTL_HASH_RESERVED_SIGNATURE {
                let target =
                    hashtable::bucket_index(sig, shift, step.next_divisor_mask, step.next_pivot);
                if target == step.new_bucket {
                    unlink(cur);
                    // Preserve ascending signature order by appending to new_head's tail.
                    link_after((&raw const (*new_head).Blink).read(), cur);
                }
            }
            cur = next;
        }
        let has_old = bucket_has_entries(old_head);
        let has_new = bucket_has_entries(new_head);
        let non_empty = (&raw const (*hash_table).NonEmptyBuckets).read();
        let delta = i32::from(has_old) + i32::from(has_new) - i32::from(had_old);
        (&raw mut (*hash_table).NonEmptyBuckets).write(non_empty.wrapping_add_signed(delta));
    }
    1
}

/// [`RtlContractHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcontracthashtable):
/// shrink the table by one bucket, merging the tail bucket into its pair.
///
/// # Safety
/// `hash_table` is a live hash table and caller holds exclusive access.
pub unsafe extern "C" fn RtlContractHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE) -> u8 {
    if hash_table.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        if (&raw const (*hash_table).NumEnumerators).read() != 0 {
            return 0;
        }
        let table_size = (&raw const (*hash_table).TableSize).read();
        let pivot = (&raw const (*hash_table).Pivot).read();
        let divisor_mask = (&raw const (*hash_table).DivisorMask).read();
        let Some(step) = hashtable::contract_step(table_size, pivot, divisor_mask) else {
            return 0;
        };
        let src_head = bucket_head(hash_table, step.src_bucket);
        let dst_head = bucket_head(hash_table, step.dst_bucket);
        let had_src = bucket_has_entries(src_head);
        let had_dst = bucket_has_entries(dst_head);

        let mut cur = (&raw const (*src_head).Flink).read();
        while cur != src_head {
            let next = (&raw const (*cur).Flink).read();
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            if (&raw const (*entry).Signature).read() != RTL_HASH_RESERVED_SIGNATURE {
                unlink(cur);
                insert_sorted(dst_head, entry);
            }
            cur = next;
        }
        let has_dst = bucket_has_entries(dst_head);
        let non_empty = (&raw const (*hash_table).NonEmptyBuckets).read();
        let delta = i32::from(has_dst) - i32::from(had_src) - i32::from(had_dst);
        (&raw mut (*hash_table).NonEmptyBuckets).write(non_empty.wrapping_add_signed(delta));
        (&raw mut (*hash_table).TableSize).write(step.next_table_size);
        (&raw mut (*hash_table).Pivot).write(step.next_pivot);
        (&raw mut (*hash_table).DivisorMask).write(step.next_divisor_mask);

        with_dir_mut(hash_table, |dir| {
            while dir.chunks.len() > step.chunks_needed {
                if let Some(chunk) = dir.chunks.pop() {
                    free_chunk(chunk);
                }
            }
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
pub unsafe extern "C" fn RtlInsertEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
    signature: usize,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> u8 {
    if hash_table.is_null() || entry.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        (&raw mut (*entry).Signature).write(signature);
        let (head, prev_hint) = if !context.is_null() {
            let chain = (&raw const (*context).ChainHead).read_unaligned();
            if !chain.is_null() {
                let prev = (&raw const (*context).PrevLinkage).read_unaligned();
                (chain, (!prev.is_null()).then_some(prev))
            } else {
                (bucket_for(hash_table, signature), None)
            }
        } else {
            (bucket_for(hash_table, signature), None)
        };
        let was_empty = !bucket_has_entries(head);
        if let Some(prev) = prev_hint {
            link_after(prev, entry.cast());
        } else {
            insert_sorted(head, entry);
        }
        let entries = (&raw const (*hash_table).NumEntries).read();
        (&raw mut (*hash_table).NumEntries).write(entries.wrapping_add(1));
        if was_empty {
            let non_empty = (&raw const (*hash_table).NonEmptyBuckets).read();
            (&raw mut (*hash_table).NonEmptyBuckets).write(non_empty.wrapping_add(1));
        }
        if !context.is_null() && (&raw const (*context).ChainHead).read_unaligned().is_null() {
            context.write_unaligned(RTL_DYNAMIC_HASH_TABLE_CONTEXT {
                ChainHead: head,
                PrevLinkage: (&raw const (*entry).Linkage.Blink).read(),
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
pub unsafe extern "C" fn RtlRemoveEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> u8 {
    if hash_table.is_null() || entry.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        let sig = (&raw const (*entry).Signature).read();
        let head = if !context.is_null() {
            let chain = (&raw const (*context).ChainHead).read_unaligned();
            if !chain.is_null() {
                chain
            } else {
                bucket_for(hash_table, sig)
            }
        } else {
            bucket_for(hash_table, sig)
        };
        unlink(entry.cast());
        let entries = (&raw const (*hash_table).NumEntries).read();
        (&raw mut (*hash_table).NumEntries).write(entries.wrapping_sub(1));
        if !bucket_has_entries(head) {
            let non_empty = (&raw const (*hash_table).NonEmptyBuckets).read();
            (&raw mut (*hash_table).NonEmptyBuckets).write(non_empty.wrapping_sub(1));
        }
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
pub unsafe extern "C" fn RtlLookupEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    signature: usize,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let head = bucket_for(hash_table, signature);
        let mut prev = head;
        let mut cur = (&raw const (*head).Flink).read();
        let mut found = null_mut();
        while cur != head {
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            let cur_sig = (&raw const (*entry).Signature).read();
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
            cur = (&raw const (*cur).Flink).read();
        }
        if !context.is_null() {
            context.write_unaligned(RTL_DYNAMIC_HASH_TABLE_CONTEXT {
                ChainHead: head,
                PrevLinkage: prev,
                Signature: signature,
            });
        }
        found
    }
}

/// [`RtlGetNextEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetnextentryhashtable):
/// advance `context` to the next entry sharing `context->Signature`, or
/// return null when no more matching entries exist in the bucket.
///
/// # Safety
/// `hash_table` is live; `context` was populated by
/// `RtlLookupEntryHashTable`.
pub unsafe extern "C" fn RtlGetNextEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || context.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let ctx = context.read_unaligned();
        if ctx.ChainHead.is_null() || ctx.PrevLinkage.is_null() {
            return null_mut();
        }
        // `ctx.PrevLinkage->Flink` is the entry previously returned by Lookup /
        // GetNext; advance past it to find the next entry with the same
        // signature.
        let mut cur = (&raw const (*ctx.PrevLinkage).Flink).read();
        if cur == ctx.ChainHead {
            return null_mut();
        }
        let mut prev = cur;
        cur = (&raw const (*cur).Flink).read();
        while cur != ctx.ChainHead {
            let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
            let sig = (&raw const (*entry).Signature).read();
            if sig != RTL_HASH_RESERVED_SIGNATURE {
                if sig == ctx.Signature {
                    (&raw mut (*context).PrevLinkage).write_unaligned(prev);
                    return entry;
                }
                break;
            }
            prev = cur;
            cur = (&raw const (*cur).Flink).read();
        }
        null_mut()
    }
}

/// [`RtlInitWeakEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitweakenumerationhashtable):
/// initialise a weak enumerator by linking its sentinel node (`Signature = 0`)
/// into bucket 0 and incrementing `NumEnumerators`.
///
/// # Safety
/// `hash_table` is live; `enumerator` is writable and stays pinned until
/// `RtlEndWeakEnumerationHashTable`.
pub unsafe extern "C" fn RtlInitWeakEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> u8 {
    if hash_table.is_null() || enumerator.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        let head = bucket_head(hash_table, 0);
        let sentinel = (&raw mut (*enumerator).Entry.HashEntry);
        (&raw mut (*sentinel).Signature).write(RTL_HASH_RESERVED_SIGNATURE);
        (&raw mut (*enumerator).ChainHead).write(head);
        (&raw mut (*enumerator).BucketIndex).write(0);
        link_after(head, sentinel.cast());
        let enums = (&raw const (*hash_table).NumEnumerators).read();
        (&raw mut (*hash_table).NumEnumerators).write(enums.wrapping_add(1));
    }
    1
}

/// [`RtlWeaklyEnumerateEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlweaklyenumerateentryhashtable):
/// yield the next entry, moving the enumerator's sentinel past it so callers
/// may safely remove the returned entry during iteration.
///
/// # Safety
/// `enumerator` was initialised by `RtlInit[Weak]EnumerationHashTable`.
pub unsafe extern "C" fn RtlWeaklyEnumerateEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || enumerator.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let mut head = (&raw const (*enumerator).ChainHead).read();
        if head.is_null() {
            return null_mut();
        }
        let sentinel = (&raw mut (*enumerator).Entry.HashEntry).cast::<LIST_ENTRY>();
        let table_size = (&raw const (*hash_table).TableSize).read();
        loop {
            let mut cur = (&raw const (*sentinel).Flink).read();
            while cur != head {
                let entry = cur.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
                if (&raw const (*entry).Signature).read() != RTL_HASH_RESERVED_SIGNATURE {
                    unlink(sentinel);
                    link_after(cur, sentinel);
                    return entry;
                }
                cur = (&raw const (*cur).Flink).read();
            }
            unlink(sentinel);
            let mut idx = (&raw const (*enumerator).BucketIndex).read() + 1;
            while idx < table_size {
                let candidate = bucket_head(hash_table, idx);
                if bucket_has_entries(candidate) {
                    (&raw mut (*enumerator).BucketIndex).write(idx);
                    (&raw mut (*enumerator).ChainHead).write(candidate);
                    link_after(candidate, sentinel);
                    head = candidate;
                    break;
                }
                idx += 1;
            }
            if idx >= table_size {
                (&raw mut (*enumerator).BucketIndex).write(table_size);
                (&raw mut (*enumerator).ChainHead).write(null_mut());
                return null_mut();
            }
        }
    }
}

/// [`RtlEndWeakEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlendweakenumerationhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInit[Weak]EnumerationHashTable`.
pub unsafe extern "C" fn RtlEndWeakEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) {
    if hash_table.is_null() || enumerator.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        if !(&raw const (*enumerator).ChainHead).read().is_null() {
            let sentinel = (&raw mut (*enumerator).Entry.HashEntry).cast::<LIST_ENTRY>();
            unlink(sentinel);
            (&raw mut (*enumerator).ChainHead).write(null_mut());
        }
        let enums = (&raw const (*hash_table).NumEnumerators).read();
        (&raw mut (*hash_table).NumEnumerators).write(enums.wrapping_sub(1));
    }
}

/// [`RtlInitEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitenumerationhashtable).
///
/// # Safety
/// As [`RtlInitWeakEnumerationHashTable`].
pub unsafe extern "C" fn RtlInitEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> u8 {
    // SAFETY: per the contract.
    unsafe { RtlInitWeakEnumerationHashTable(hash_table, enumerator) }
}

/// [`RtlEnumerateEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerateentryhashtable).
///
/// # Safety
/// As [`RtlWeaklyEnumerateEntryHashTable`].
pub unsafe extern "C" fn RtlEnumerateEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    // SAFETY: per the contract.
    unsafe { RtlWeaklyEnumerateEntryHashTable(hash_table, enumerator) }
}

/// [`RtlEndEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlendenumerationhashtable).
///
/// # Safety
/// As [`RtlEndWeakEnumerationHashTable`].
pub unsafe extern "C" fn RtlEndEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) {
    // SAFETY: per the contract.
    unsafe { RtlEndWeakEnumerationHashTable(hash_table, enumerator) }
}

/// [`RtlInitStrongEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitstrongenumerationhashtable):
/// read-only enumerator that does not mutate bucket chains.
///
/// # Safety
/// `hash_table` is live and not mutated during strong enumeration;
/// `enumerator` is writable.
pub unsafe extern "C" fn RtlInitStrongEnumerationHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> u8 {
    if hash_table.is_null() || enumerator.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        let head = bucket_head(hash_table, 0);
        (&raw mut (*enumerator).Entry.CurEntry).write(head.cast());
        (&raw mut (*enumerator).ChainHead).write(head);
        (&raw mut (*enumerator).BucketIndex).write(0);
    }
    1
}

/// [`RtlStronglyEnumerateEntryHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlstronglyenumerateentryhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInitStrongEnumerationHashTable`.
pub unsafe extern "C" fn RtlStronglyEnumerateEntryHashTable(
    hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY {
    if hash_table.is_null() || enumerator.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let mut head = (&raw const (*enumerator).ChainHead).read();
        if head.is_null() {
            return null_mut();
        }
        let table_size = (&raw const (*hash_table).TableSize).read();
        let mut cur_link = (&raw const (*enumerator).Entry.CurEntry)
            .read()
            .cast::<LIST_ENTRY>();
        loop {
            let mut next = (&raw const (*cur_link).Flink).read();
            while next != head {
                let entry = next.cast::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
                if (&raw const (*entry).Signature).read() != RTL_HASH_RESERVED_SIGNATURE {
                    (&raw mut (*enumerator).Entry.CurEntry).write(entry);
                    return entry;
                }
                next = (&raw const (*next).Flink).read();
            }
            let idx = (&raw const (*enumerator).BucketIndex).read() + 1;
            if idx >= table_size {
                (&raw mut (*enumerator).BucketIndex).write(table_size);
                (&raw mut (*enumerator).ChainHead).write(null_mut());
                (&raw mut (*enumerator).Entry.CurEntry).write(null_mut());
                return null_mut();
            }
            head = bucket_head(hash_table, idx);
            (&raw mut (*enumerator).BucketIndex).write(idx);
            (&raw mut (*enumerator).ChainHead).write(head);
            cur_link = head;
        }
    }
}

/// [`RtlEndStrongEnumerationHashTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlendstrongenumerationhashtable).
///
/// # Safety
/// `enumerator` was initialised by `RtlInitStrongEnumerationHashTable`.
pub unsafe extern "C" fn RtlEndStrongEnumerationHashTable(
    _hash_table: *mut RTL_DYNAMIC_HASH_TABLE,
    enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
) {
    if enumerator.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        (&raw mut (*enumerator).ChainHead).write(null_mut());
        (&raw mut (*enumerator).Entry.CurEntry).write(null_mut());
    }
}
