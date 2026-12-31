//! The store of security descriptors: one counted copy per distinct
//! descriptor, found again by what the descriptor says.
//!
//! A descriptor here is a run of bytes; two are the same descriptor if
//! their bytes are equal. Each stored copy has an [`Entry`] in front of
//! it, in one block the kernel allocates, and the entries hang in
//! buckets by a hash of the bytes. The store owns no memory and is
//! only touched under its owner's lock; the count alone may also be
//! raised without it, by someone who already holds a reference.
//!
//! This is the shape of the store Windows keeps for the descriptors of
//! its objects (`ObLogSecurityDescriptor`); the hash and the entry's
//! fields are NK's own, no binary can see them.

use core::sync::atomic::{AtomicIsize, Ordering};

/// Buckets of the store.
pub const BUCKETS: usize = 256;

/// A hash of a descriptor's bytes (FNV-1a). Equal bytes, equal hash.
#[cfg(test)]
pub fn hash(descriptor: &[u8]) -> u64 {
    hash_iter(descriptor.iter().copied())
}

/// FNV-1a 64-bit hash over any byte iterator (avoids forming `&[u8]` over
/// foreign or freshly populated pool buffers).
pub fn hash_iter(bytes: impl IntoIterator<Item = u8>) -> u64 {
    bytes.into_iter().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// What precedes a stored descriptor in its block. As large and as
/// aligned as a pool block's alignment, so the descriptor after it is
/// 16-byte aligned: the low four bits of a pointer to it are free, as
/// the fast reference in an object's header needs.
#[repr(C, align(16))]
#[derive(Debug)]
pub struct Entry {
    /// The next entry of the bucket. The store's lock.
    next: *mut Entry,
    /// How many refer to the descriptor.
    references: AtomicIsize,
    hash: u64,
    /// The descriptor's length in bytes.
    length: usize,
}

const _: () = assert!(size_of::<Entry>() == 32 && align_of::<Entry>() == 16);

impl Entry {
    /// The entry for a descriptor of `length` bytes that hash to
    /// `hash`, referred to `references` times, in no bucket yet.
    pub const fn new(hash: u64, length: usize, references: isize) -> Self {
        Self {
            next: core::ptr::null_mut(),
            references: AtomicIsize::new(references),
            hash,
            length,
        }
    }

    /// Where the descriptor of `entry` is: right after it.
    pub const fn descriptor(entry: *mut Entry) -> *mut u8 {
        entry.wrapping_add(1).cast()
    }

    /// The entry of a stored `descriptor`.
    pub const fn of(descriptor: *mut u8) -> *mut Entry {
        descriptor.cast::<Entry>().wrapping_sub(1)
    }

    /// Count `count` more references to a descriptor the caller already
    /// holds one to. `false` if it had none, if `count` is zero, or if adding
    /// `count` would overflow `isize::MAX`: nothing is changed on failure.
    ///
    /// # Safety
    /// `entry` is an entry whose block is still allocated.
    pub unsafe fn add(entry: *mut Entry, count: usize) -> bool {
        let Ok(delta) = isize::try_from(count) else {
            return false;
        };
        if delta <= 0 {
            return false;
        }
        // SAFETY: per the contract; the count is atomic.
        let references = unsafe { &(*entry).references };
        let mut cur = references.load(Ordering::Acquire);
        loop {
            if cur <= 0 {
                return false;
            }
            let Some(next) = cur.checked_add(delta) else {
                return false;
            };
            match references.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// The bytes of the entry's descriptor.
    ///
    /// # Safety
    /// `entry` is an entry followed by its descriptor, and the block
    /// stays allocated and unchanged for `'a`.
    unsafe fn bytes<'a>(entry: *mut Entry) -> &'a [u8] {
        // SAFETY: `entry` points to an initialized `Entry` whose block stays
        // allocated for `'a` per caller contract.
        let length = unsafe { (*entry).length };
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned immutable security descriptor store entry pinned by reference count"
        )]
        // SAFETY: `Self::descriptor(entry)` points to `length` initialized,
        // immutable bytes immediately following `entry` for `'a`.
        unsafe {
            core::slice::from_raw_parts(Self::descriptor(entry), length)
        }
    }

    /// Borrow the immutable self-relative descriptor bytes for a stored
    /// descriptor pointer returned by [`Store::log`].
    ///
    /// # Safety
    /// `descriptor` must point to a live stored descriptor preceded by its
    /// [`Entry`] whose reference count remains positive for `'a`.
    pub unsafe fn descriptor_bytes<'a>(descriptor: *mut u8) -> &'a [u8] {
        // SAFETY: per the contract.
        unsafe { Self::bytes(Self::of(descriptor)) }
    }
}

/// What giving up references did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Released {
    /// Others still refer to the descriptor.
    Kept,
    /// Those were the last: the entry is out of the store and its block
    /// is the caller's to free.
    Last,
    /// More were given up than were held. Nothing was changed.
    TooMany,
}

/// The buckets.
#[derive(Debug)]
pub struct Store {
    buckets: [*mut Entry; BUCKETS],
}

// SAFETY: the store is pointers; whoever holds the lock around it may
// use it from any processor.
unsafe impl Send for Store {}

impl Store {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(|head| head.is_null())
    }

    pub const fn new() -> Self {
        Self {
            buckets: [core::ptr::null_mut(); BUCKETS],
        }
    }

    const fn bucket(hash: u64) -> usize {
        (hash % BUCKETS as u64) as usize
    }

    /// The stored descriptor equal to that of `candidate`, with `bias`
    /// more references; or, if there is none, `candidate` itself, now
    /// stored, with the references it was made with. A candidate that
    /// was not stored is the caller's to free.
    ///
    /// # Safety
    /// `candidate` is an entry in no bucket, followed by its descriptor,
    /// in a block that stays allocated until [`Store::release`] says
    /// otherwise; every stored entry is likewise valid.
    pub unsafe fn log(&mut self, candidate: *mut Entry, bias: usize) -> *mut Entry {
        let delta = isize::try_from(bias).expect("descriptor log bias exceeds isize::MAX");
        assert!(delta > 0, "descriptor log bias must be positive");
        // SAFETY: `candidate` points to an initialized `Entry` valid for this call.
        let hash = unsafe { (*candidate).hash };
        // SAFETY: `candidate` is followed by its immutable descriptor bytes for
        // the duration of this call.
        let bytes = unsafe { Entry::bytes(candidate) };
        let head = &mut self.buckets[Self::bucket(hash)];
        let mut entry = *head;
        while !entry.is_null() {
            // SAFETY: every stored `entry` in a bucket is a live initialized `Entry`.
            let entry_hash = unsafe { (*entry).hash };
            // SAFETY: every stored `entry` is followed by its immutable
            // descriptor bytes while in the store.
            if entry_hash == hash && unsafe { Entry::bytes(entry) } == bytes {
                // SAFETY: `entry` is a live stored `Entry` in the bucket.
                let ok = unsafe { Entry::add(entry, bias) };
                assert!(ok, "stored descriptor refcount overflow or underflow");
                return entry;
            }
            // SAFETY: `entry` is a live stored `Entry` in this bucket.
            entry = unsafe { (*entry).next };
        }
        // SAFETY: `candidate` is an initialized, unlinked `Entry` uniquely owned
        // by this call under the store lock.
        unsafe { (*candidate).next = *head };
        *head = candidate;
        candidate
    }

    /// Give up `count` references to a stored descriptor.
    ///
    /// # Safety
    /// `entry` is a stored entry; every stored entry is valid.
    pub unsafe fn release(&mut self, entry: *mut Entry, count: usize) -> Released {
        let Ok(delta) = isize::try_from(count) else {
            return Released::TooMany;
        };
        if delta <= 0 {
            return Released::TooMany;
        }
        // SAFETY: `entry` points to a live stored `Entry` whose `references`
        // field is an `AtomicIsize`.
        let references = unsafe { &(*entry).references };
        let held = references.load(Ordering::Acquire);
        if held <= 0 || delta > held {
            return Released::TooMany;
        }
        // Raised only by holders, so it cannot rise from nothing:
        // a count that reaches zero here stays there.
        if references.fetch_sub(delta, Ordering::AcqRel) != delta {
            return Released::Kept;
        }
        // SAFETY: `entry` is a live stored `Entry` whose `hash` is immutable.
        let hash = unsafe { (*entry).hash };
        // SAFETY: `entry` is a live stored `Entry` and the store lock serializes
        // bucket list traversal and mutation.
        let next_after = unsafe { (*entry).next };
        let head = &mut self.buckets[Self::bucket(hash)];
        if *head == entry {
            *head = next_after;
        } else {
            let mut prev = *head;
            loop {
                // SAFETY: `prev` is a live stored `Entry` in this bucket;
                // `entry` is stored here so traversal reaches `entry` before null.
                let cur = unsafe { (*prev).next };
                if cur == entry {
                    // SAFETY: `prev` is a live stored `Entry` and the store lock
                    // serializes bucket mutation.
                    unsafe { (*prev).next = next_after };
                    break;
                }
                prev = cur;
            }
        }
        Released::Last
    }

    /// Descriptors stored.
    #[cfg(any(test, feature = "selftest"))]
    pub fn len(&self) -> usize {
        let mut entries = 0;
        for &head in &self.buckets {
            let mut entry = head;
            while !entry.is_null() {
                entries += 1;
                // SAFETY: stored entries are valid.
                entry = unsafe { (*entry).next };
            }
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    /// An entry and room for a small descriptor, as one block.
    #[repr(C)]
    struct Block {
        entry: Entry,
        bytes: [u8; 16],
    }

    fn block(bytes: &[u8], hash: u64, references: isize) -> *mut Entry {
        let mut room = [0; 16];
        room[..bytes.len()].copy_from_slice(bytes);
        Box::into_raw(Box::new(Block {
            entry: Entry::new(hash, bytes.len(), references),
            bytes: room,
        }))
        .cast()
    }

    fn candidate(bytes: &[u8], references: isize) -> *mut Entry {
        block(bytes, hash(bytes), references)
    }

    fn free(entry: *mut Entry) {
        // SAFETY: a block from `block`, in no store.
        drop(unsafe { Box::from_raw(entry.cast::<Block>()) });
    }

    fn references(entry: *mut Entry) -> isize {
        // SAFETY: the tests' blocks are live.
        unsafe { (*entry).references.load(Ordering::Acquire) }
    }

    fn log_entry(store: &mut Store, entry: *mut Entry, bias: usize) -> *mut Entry {
        // SAFETY: the tests allocate live blocks that outlive the store's use.
        unsafe { store.log(entry, bias) }
    }

    fn release_entry(store: &mut Store, entry: *mut Entry, count: usize) -> Released {
        // SAFETY: `entry` is a live stored block in `store`.
        unsafe { store.release(entry, count) }
    }

    fn add_refs(entry: *mut Entry, count: usize) -> bool {
        // SAFETY: `entry` is a live block allocated by `block`.
        unsafe { Entry::add(entry, count) }
    }

    #[test]
    fn the_hash_goes_by_the_bytes() {
        assert_eq!(hash(b"owner"), hash(b"owner"));
        assert_ne!(hash(b"owner"), hash(b"ownes"));
        assert_ne!(hash(b""), hash(b"\0"));
    }

    #[test]
    fn a_descriptor_sits_right_after_its_entry() {
        let entry = candidate(b"abc", 1);
        let descriptor = Entry::descriptor(entry);
        assert_eq!(descriptor.addr(), entry.addr() + 32);
        assert_eq!(descriptor.addr() % 16, 0);
        assert_eq!(Entry::of(descriptor), entry);
        free(entry);
    }

    #[test]
    fn equal_bytes_are_stored_once_and_counted() {
        let mut store = Store::new();
        assert!(store.is_empty());
        let first = candidate(b"one", 1);
        assert_eq!(log_entry(&mut store, first, 1), first);
        assert_eq!(references(first), 1, "made with its references");
        let again = candidate(b"one", 3);
        assert_eq!(
            log_entry(&mut store, again, 3),
            first,
            "the stored copy comes back"
        );
        assert_eq!(references(first), 4);
        free(again);
        let other = candidate(b"two", 1);
        assert_eq!(log_entry(&mut store, other, 1), other);
        assert_eq!(store.len(), 2);

        assert!(add_refs(first, 2));
        assert_eq!(references(first), 6);
        assert_eq!(release_entry(&mut store, first, 5), Released::Kept);
        assert_eq!(release_entry(&mut store, first, 2), Released::TooMany);
        assert_eq!(references(first), 1, "too many changes nothing");
        assert_eq!(release_entry(&mut store, first, 1), Released::Last);
        assert_eq!(store.len(), 1);
        // Gone from the store: the same bytes are stored anew.
        let anew = candidate(b"one", 1);
        assert_eq!(log_entry(&mut store, anew, 1), anew);
        free(first);
        assert_eq!(release_entry(&mut store, anew, 1), Released::Last);
        assert_eq!(release_entry(&mut store, other, 1), Released::Last);
        free(anew);
        free(other);
        assert!(store.is_empty());
    }

    #[test]
    fn a_reference_to_nothing_is_reported() {
        let entry = candidate(b"x", 0);
        assert!(!add_refs(entry, 1));
        free(entry);
    }

    #[test]
    fn descriptors_that_share_a_bucket_stay_apart() {
        let mut store = Store::new();
        // The same hash, forced: only the bytes tell them apart. And
        // one more with the same bytes but another length.
        let entries: Vec<*mut Entry> = [&b"aa"[..], b"ab", b"ac", b"a"]
            .iter()
            .map(|bytes| block(bytes, 7, 1))
            .collect();
        for &entry in &entries {
            assert_eq!(log_entry(&mut store, entry, 1), entry);
        }
        assert_eq!(store.len(), 4);
        let probe = block(b"ab", 7, 1);
        assert_eq!(log_entry(&mut store, probe, 1), entries[1]);
        free(probe);
        assert_eq!(references(entries[1]), 2);
        // Taken out of the middle, the front and the back of the
        // bucket's chain.
        assert_eq!(release_entry(&mut store, entries[1], 2), Released::Last);
        assert_eq!(release_entry(&mut store, entries[3], 1), Released::Last);
        assert_eq!(release_entry(&mut store, entries[0], 1), Released::Last);
        assert_eq!(store.len(), 1);
        assert_eq!(release_entry(&mut store, entries[2], 1), Released::Last);
        assert!(store.is_empty());
        for entry in entries {
            free(entry);
        }
    }

    #[test]
    fn zero_and_overflow_counts_are_rejected_without_corrupting_refcount() {
        let mut store = Store::new();
        let entry = candidate(b"sd", 1);
        assert_eq!(log_entry(&mut store, entry, 1), entry);
        // Zero count must be rejected without altering references.
        assert!(!add_refs(entry, 0));
        assert_eq!(references(entry), 1);
        assert_eq!(release_entry(&mut store, entry, 0), Released::TooMany);
        assert_eq!(references(entry), 1);
        // Counts > isize::MAX must not wrap negative and decrement/increment.
        let huge = (isize::MAX as usize) + 1;
        assert!(!add_refs(entry, huge));
        assert_eq!(references(entry), 1);
        assert!(!add_refs(entry, usize::MAX));
        assert_eq!(references(entry), 1);
        assert_eq!(release_entry(&mut store, entry, huge), Released::TooMany);
        assert_eq!(references(entry), 1);
        assert_eq!(
            release_entry(&mut store, entry, usize::MAX),
            Released::TooMany
        );
        assert_eq!(references(entry), 1);
        // Overflow of held + count must also be rejected.
        assert!(!add_refs(entry, isize::MAX as usize));
        assert_eq!(references(entry), 1);

        assert_eq!(release_entry(&mut store, entry, 1), Released::Last);
        free(entry);
        assert!(store.is_empty());
    }
}
