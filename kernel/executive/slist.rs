//! Sequenced singly linked lists (`SLIST_HEADER`): a lock-free stack
//! whose 16-byte head is the driver's memory.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/singly-and-doubly-linked-lists>
//!
//! The header's fields and transitions are `nk_executive::slist`'s. Here each
//! transition is stored with one 16-byte compare-and-swap
//! (`arch::swap_pair`) and started over if the header changed meanwhile.
//!
//! The header is read as two quadwords, one after the other, so what is
//! read need not be a header that ever was. The swap settles it: it
//! succeeds only if the header is, at that moment, exactly what was
//! read, and since every push changes the sequence number, a header
//! that reads the same stands for the same list.
//!
//! A pop reads the first entry's `Next` before its swap, and by then
//! another processor may have popped that entry and its owner freed it.
//! What is read is then stale and the swap fails, so the value is never
//! used; but the read itself happens. Windows makes the same read and
//! forgives a fault in it. NK has no fault to forgive where entries are
//! pool blocks, as a lookaside list's are: pool memory is never
//! unmapped. An entry in a driver's own image is, when the driver is
//! unloaded; a driver that unloads while another thread is still
//! popping its list stops the system with a page fault.
//!
//! An entry that is not 16-byte aligned cannot be named by a header:
//! pushing one stops the system.

#![allow(non_snake_case)]

pub(super) use crate::arch;
#[cfg(feature = "selftest")]
use core::sync::atomic::AtomicU64;
pub(super) use core::sync::atomic::Ordering;
use nk_executive::slist::{self, Header};
use nk_ntabi::ex::{SLIST_ENTRY, SLIST_HEADER};

/// The header as its two quadwords are now.
pub(super) fn load(header: &SLIST_HEADER) -> Header {
    Header {
        alignment: header.Alignment.load(Ordering::Acquire),
        region: header.Region.load(Ordering::Acquire),
    }
}

const fn pair(header: Header) -> u128 {
    header.alignment as u128 | (header.region as u128) << 64
}

/// Make the header `new` if it is `old`.
pub(super) fn swap(header: &SLIST_HEADER, old: Header, new: Header) -> bool {
    // SAFETY: `SLIST_HEADER` is 16-byte aligned and consists solely of two
    // `AtomicU64` (`UnsafeCell<u64>`) fields, so 16-byte atomic CAS through
    // `&SLIST_HEADER` respects interior mutability and alignment.
    unsafe {
        arch::swap_pair(
            core::ptr::from_ref(header).cast::<u128>().cast_mut(),
            pair(old),
            pair(new),
        )
    }
}

/// Atomically remove every entry from `header`, returning the first entry (or
/// null if empty).
pub(crate) fn flush(header: &SLIST_HEADER) -> *mut SLIST_ENTRY {
    loop {
        let old = load(header);
        let Some(first) = slist::first(old) else {
            return core::ptr::null_mut();
        };
        if swap(header, old, slist::flush(old)) {
            return first as *mut SLIST_ENTRY;
        }
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use super::super::stress;
    use crate::test::Slot;
    use core::sync::atomic::{AtomicPtr, AtomicU32};

    /// An entry as a driver declares one: the link first, its own data
    /// after.
    #[repr(C, align(16))]
    struct Item {
        entry: SLIST_ENTRY,
        number: u32,
        /// How often the item was popped; written by whoever holds it.
        visits: u32,
    }

    const ITEMS: usize = 16;
    static LIST: Slot<SLIST_HEADER> = Slot::new();
    static STORE: Slot<[Item; ITEMS]> = Slot::new();

    fn item(index: usize) -> *mut Item {
        STORE.ptr().cast::<Item>().wrapping_add(index)
    }

    /// The number of the item an entry is in; 0 for no entry.
    fn number(entry: *mut SLIST_ENTRY) -> u32 {
        if entry.is_null() {
            0
        } else {
            // SAFETY: every entry the tests list is the first field of an
            // initialized `Item` in `STORE`.
            unsafe { (*entry.cast::<Item>()).number }
        }
    }

    /// The depth and the low 16 bits of the sequence number.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentionally extracts low 32 bits of alignment"
    )]
    fn low_half() -> u32 {
        // SAFETY: the static header.
        load(unsafe { &*LIST.ptr() }).alignment as u32
    }

    fn fresh() {
        // SAFETY: `LIST` is static test storage not accessed concurrently during setup.
        unsafe {
            LIST.ptr()
                .cast::<u8>()
                .write_bytes(0xEE, size_of::<SLIST_HEADER>());
        }
        // SAFETY: `LIST` is 16-byte aligned writable storage not accessed concurrently.
        unsafe { crate::executive::exports::InitializeSListHead(LIST.ptr()) };
        for (index, number) in (0..ITEMS).zip(1u32..) {
            let slot = item(index);
            // SAFETY: `STORE[index]` is exclusive static test storage during setup.
            unsafe {
                slot.write(Item {
                    entry: SLIST_ENTRY {
                        Next: AtomicPtr::new(core::ptr::null_mut()),
                    },
                    number,
                    visits: 0,
                });
            }
        }
    }

    /// The 16-byte swap happens only when both quadwords are as expected,
    /// and then writes both.
    pub(crate) fn swap_test() -> Result<(), &'static str> {
        let old = Header {
            alignment: 0x1111_2222_3333_4444,
            region: 0x5555_6666_7777_8880,
        };
        let new = Header {
            alignment: 0x9999_AAAA_BBBB_CCCC,
            region: 0xDDDD_EEEE_FFFF_0000,
        };
        let list = LIST.ptr();
        let set = |to: Header| {
            // SAFETY: `LIST` is exclusively owned by this single-threaded test.
            unsafe {
                list.write(SLIST_HEADER {
                    Alignment: AtomicU64::new(to.alignment),
                    Region: AtomicU64::new(to.region),
                });
            }
        };
        for wrong in [
            Header {
                alignment: 0,
                ..old
            },
            Header { region: 0, ..old },
            new,
        ] {
            set(old);
            // SAFETY: `LIST` was just initialized by `set(old)` and has no concurrent writers.
            let hdr = unsafe { &*list };
            if swap(hdr, wrong, new) || load(hdr) != old {
                return Err("a swap went through against a header that differs");
            }
        }
        set(old);
        // SAFETY: `LIST` was just initialized by `set(old)` and has no concurrent writers.
        let hdr = unsafe { &*list };
        if !swap(hdr, old, new) || load(hdr) != new {
            return Err("a swap against the header as it is did not replace both quadwords");
        }
        Ok(())
    }

    /// Push, pop and flush, single-handed: last in is first out, and the
    /// header counts as Windows' does. Returns the header's low half at the
    /// end.
    pub(crate) fn order_test() -> Result<u32, &'static str> {
        fresh();
        let list = LIST.ptr();
        // SAFETY: `LIST` was initialized by `fresh()`.
        let init_depth = unsafe { crate::executive::exports::ExQueryDepthSList(list) };
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let init_pop = unsafe { crate::executive::exports::ExpInterlockedPopEntrySList(list) };
        if init_depth != 0 || low_half() != 0 || !init_pop.is_null() {
            return Err("an initialised list is not empty and zero");
        }
        for index in 0u32..3 {
            let entry = item(index as usize).cast();
            // SAFETY: `LIST` is live and `STORE[index]` is initialized and unlinked.
            let was_first =
                unsafe { crate::executive::exports::ExpInterlockedPushEntrySList(list, entry) };
            if number(was_first) != index {
                return Err("a push did not return the entry that was first");
            }
            let count = index + 1;
            // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
            let depth = unsafe { crate::executive::exports::ExQueryDepthSList(list) };
            if u32::from(depth) != count || low_half() != count << 16 | count {
                return Err("a push did not add one to the depth and to the sequence number");
            }
        }
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let popped = unsafe { crate::executive::exports::ExpInterlockedPopEntrySList(list) };
        if number(popped) != 3 || low_half() != 0x0003_0002 {
            return Err("a pop did not take the last entry pushed and leave the sequence number");
        }
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let chain = unsafe { crate::executive::exports::ExpInterlockedFlushSList(list) };
        let second = if chain.is_null() {
            chain
        } else {
            // SAFETY: `chain` is a non-null entry popped from `STORE`.
            unsafe { (*chain).Next.load(Ordering::Relaxed) }
        };
        let end = if second.is_null() {
            second
        } else {
            // SAFETY: `second` is a non-null entry linked from `STORE`.
            unsafe { (*second).Next.load(Ordering::Relaxed) }
        };
        if (number(chain), number(second), number(end)) != (2, 1, 0) {
            return Err("a flush did not hand back the chain, newest first");
        }
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let depth_after_flush = unsafe { crate::executive::exports::ExQueryDepthSList(list) };
        if depth_after_flush != 0 || low_half() != 0x0003_0000 {
            return Err("a flushed list is not empty with its sequence number kept");
        }
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let empty_flush = unsafe { crate::executive::exports::ExpInterlockedFlushSList(list) };
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let empty_pop = unsafe { crate::executive::exports::ExpInterlockedPopEntrySList(list) };
        if !empty_flush.is_null() || !empty_pop.is_null() || low_half() != 0x0003_0000 {
            return Err("flushing or popping an empty list changed it");
        }
        // SAFETY: `LIST` is live and `STORE[0]` was flushed off the list above.
        let repush = unsafe {
            crate::executive::exports::ExpInterlockedPushEntrySList(list, item(0).cast())
        };
        if !repush.is_null() || low_half() != 0x0004_0001 {
            return Err("the sequence number did not go on from where it was");
        }
        // SAFETY: `LIST` is an initialized static `SLIST_HEADER`.
        let _ = unsafe { crate::executive::exports::ExpInterlockedPopEntrySList(list) };
        Ok(low_half())
    }

    const THREADS: usize = 4;
    const ROUNDS: u32 = 4000;
    static POPS: AtomicU32 = AtomicU32::new(0);

    /// Take an entry, mark it, put it back; now and then take the whole
    /// list and put it back entry by entry.
    fn contender(index: usize) {
        let list = LIST.ptr();
        let mut pops = 0;
        for round in 0..ROUNDS {
            let mut taken = if (round % 97) as usize == index {
                // SAFETY: `LIST` is an initialized static `SLIST_HEADER` with `STORE` entries.
                unsafe { crate::executive::exports::ExpInterlockedFlushSList(list) }
            } else {
                // SAFETY: `LIST` is an initialized static `SLIST_HEADER` with `STORE` entries.
                let one = unsafe { crate::executive::exports::ExpInterlockedPopEntrySList(list) };
                if !one.is_null() {
                    // SAFETY: `one` was popped exclusively by this thread from `STORE`.
                    unsafe { (*one).Next.store(core::ptr::null_mut(), Ordering::Relaxed) };
                }
                one
            };
            while !taken.is_null() {
                // SAFETY: `taken` is exclusively owned by this thread until pushed back.
                let next = unsafe { (*taken).Next.load(Ordering::Relaxed) };
                // SAFETY: `taken` is the first field of an initialized `Item` in `STORE`,
                // exclusively owned by this thread while off the list.
                unsafe { (*taken.cast::<Item>()).visits += 1 };
                pops += 1;
                if round % 64 == 0 {
                    crate::kcore::thread::yield_now();
                }
                // SAFETY: `LIST` is live and `taken` is an unlinked `STORE` entry.
                unsafe { crate::executive::exports::ExpInterlockedPushEntrySList(list, taken) };
                taken = next;
            }
        }
        POPS.fetch_add(pops, Ordering::AcqRel);
    }

    /// Threads pop, flush and push the same few entries at once: none is
    /// lost, none is on the list twice, and every taking is accounted for.
    /// Returns the takings.
    pub(crate) fn contention_test() -> Result<u32, &'static str> {
        fresh();
        POPS.store(0, Ordering::Release);
        let list = LIST.ptr();
        // SAFETY: the static header and store.
        unsafe {
            for index in 0..ITEMS {
                crate::executive::exports::ExpInterlockedPushEntrySList(list, item(index).cast());
            }
        }
        stress::run(THREADS, contender)?;
        let pops = POPS.load(Ordering::Acquire);
        // SAFETY: all contender threads have joined; `LIST` is live and uncontended.
        let depth = unsafe { crate::executive::exports::ExQueryDepthSList(list) };
        if usize::from(depth) != ITEMS {
            return Err("the depth is not the number of entries put on the list");
        }
        let (mut seen, mut visits) = (0u32, 0u32);
        // SAFETY: `LIST` is live and uncontended after `stress::run` joined.
        let mut at = unsafe { crate::executive::exports::ExpInterlockedFlushSList(list) };
        for _ in 0..ITEMS {
            if at.is_null() {
                break;
            }
            seen |= 1 << (number(at) - 1);
            // SAFETY: `at` is an initialized `Item` in `STORE` with no concurrent writers.
            visits += unsafe { (*at.cast::<Item>()).visits };
            // SAFETY: `at` is a live `SLIST_ENTRY` in `STORE`.
            at = unsafe { (*at).Next.load(Ordering::Relaxed) };
        }
        if !at.is_null() || seen != (1 << ITEMS) - 1 {
            return Err("an entry was lost, or is on the list twice");
        }
        if visits != pops {
            return Err("an entry was taken by two threads at once");
        }
        Ok(pops)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
