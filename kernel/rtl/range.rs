//! Range lists. The header is the driver's; the entries are pool
//! blocks of the kernel's, each a range as the iterator hands it out
//! followed by its links, chained from the header in order. The rules
//! are `crate::lib::rtl::range`, which says how NK's one chain stands to
//! Windows' two levels. The caller serialises the calls on one list, as
//! on Windows.
//!
//! The routines allocate, so they are called below dispatch level, as
//! on Windows, where the entries come from a paged lookaside list.

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::lib::rtl::range::{self, Ranges};
pub(super) use crate::memory::pool;
pub(super) use core::ffi::c_void;
pub(super) use core::mem::{offset_of, size_of};
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{RTL_RANGE, RTL_RANGE_LIST_ITERATOR};
use nk_ntabi::status::*;

/// One range of a list: what a driver sees of it, then its place in the
/// chain. The links lie where Windows' entries have theirs.
#[repr(C)]
pub(super) struct Entry {
    range: RTL_RANGE,
    links: LIST_ENTRY,
}

const _: () = {
    assert!(offset_of!(Entry, links) == 0x28);
    assert!(size_of::<Entry>() == 0x38);
};

/// Pool tag of the entries.
const TAG: u32 = u32::from_le_bytes(*b"RRle");

pub(super) mod adapter {
    use super::{Entry, TAG};
    use crate::lib::rtl::range::{Range, Ranges};
    use crate::memory::pool;
    use core::mem::{offset_of, size_of};
    use nk_ntabi::ke::LIST_ENTRY;
    use nk_ntabi::rtl::{RTL_RANGE, RTL_RANGE_LIST};

    /// Opaque handle to a live range-list [`Entry`], constructible only by
    /// [`Driver`] from a validated list or freshly allocated pool block.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::rtl) struct EntryId(*mut Entry);

    impl EntryId {
        pub(in crate::rtl) fn as_ptr(self) -> *mut Entry {
            self.0
        }

        pub(in crate::rtl) fn addr(self) -> usize {
            self.0.addr()
        }
    }

    /// A driver's range list.
    ///
    /// # Invariants
    /// `self.0` points to an initialised `RTL_RANGE_LIST` that remains live,
    /// along with every `Entry` linked from it, for the lifetime of this
    /// adapter, with no concurrent mutation.
    pub(in crate::rtl) struct Driver(*mut RTL_RANGE_LIST);

    impl Driver {
        /// # Safety
        /// `list` is an initialised range list, and stays valid, with every
        /// entry chained from it, while the result is used; nothing else
        /// changes it meanwhile.
        pub(in crate::rtl) unsafe fn of(list: *mut RTL_RANGE_LIST) -> Self {
            Self(list)
        }

        /// Wrap an existing iterator's current entry pointer into an [`EntryId`].
        ///
        /// # Safety
        /// `ptr` is null or points to a live [`Entry`] currently linked in `self`.
        pub(in crate::rtl) unsafe fn cursor(&self, ptr: *mut Entry) -> Option<EntryId> {
            (!ptr.is_null()).then_some(EntryId(ptr))
        }

        /// Allocate a fresh unlinked entry initialised with `range`.
        pub(in crate::rtl) fn alloc_entry(range: RTL_RANGE) -> Option<EntryId> {
            let entry = pool::PoolBlock::try_alloc(size_of::<Entry>(), TAG)
                .ok()?
                .into_raw()
                .cast::<Entry>();
            let slot = entry
                .wrapping_byte_add(offset_of!(Entry, range))
                .cast::<RTL_RANGE>();
            // SAFETY: fresh pool block sized for `Entry`.
            unsafe { slot.write(range) };
            Some(EntryId(entry))
        }

        /// Allocate a fresh unlinked entry copied from `src` (incrementing the
        /// counted user-data share count if `COUNTED` is set).
        pub(in crate::rtl) fn clone_entry(&self, src: EntryId) -> Option<EntryId> {
            let twin = pool::PoolBlock::try_alloc(size_of::<Entry>(), TAG)
                .ok()?
                .into_raw()
                .cast::<Entry>();
            let src_slot = src
                .0
                .wrapping_byte_add(offset_of!(Entry, range))
                .cast::<RTL_RANGE>();
            // SAFETY: `src` is a live entry of `self`.
            let copied = unsafe { src_slot.read() };
            let flags = copied.Flags;
            let user_data = copied.UserData;
            let dst_slot = twin
                .wrapping_byte_add(offset_of!(Entry, range))
                .cast::<RTL_RANGE>();
            // SAFETY: `twin` is a fresh pool block sized for `Entry`.
            unsafe { dst_slot.write(copied) };
            if flags & crate::lib::rtl::range::COUNTED != 0 {
                let count = user_data.cast::<u32>();
                // SAFETY: counted user data starts with a caller-owned `u32` reference count.
                let cur = unsafe { count.read_unaligned() };
                // SAFETY: caller serialises range-list mutations, so `count` is writable.
                unsafe { count.write_unaligned(cur.wrapping_add(1)) };
            }
            Some(EntryId(twin))
        }

        /// Count one change to the list: `by` more ranges, and a new stamp.
        pub(in crate::rtl) fn changed(&mut self, by: i32) {
            let count_slot = self
                .0
                .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Count))
                .cast::<u32>();
            // SAFETY: `Driver::of` guarantees `self.0` is a live `RTL_RANGE_LIST`.
            let cur_count = unsafe { count_slot.read() };
            // SAFETY: `Driver::of` guarantees `self.0` is writable.
            unsafe { count_slot.write(cur_count.wrapping_add_signed(by)) };
            let stamp_slot = self
                .0
                .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Stamp))
                .cast::<u32>();
            // SAFETY: `Driver::of` guarantees `self.0` is a live `RTL_RANGE_LIST`.
            let cur_stamp = unsafe { stamp_slot.read() };
            // SAFETY: `Driver::of` guarantees `self.0` is writable.
            unsafe { stamp_slot.write(cur_stamp.wrapping_add(1)) };
        }

        /// Clear the header's `Flags` and `Count` fields (leaving `Stamp`).
        pub(in crate::rtl) fn reset_header(&mut self) {
            let flags_slot = self
                .0
                .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Flags))
                .cast::<u32>();
            // SAFETY: `Driver::of` guarantees `self.0` is a live writable range list.
            unsafe { flags_slot.write(0) };
            let count_slot = self
                .0
                .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Count))
                .cast::<u32>();
            // SAFETY: `Driver::of` guarantees `self.0` is a live writable range list.
            unsafe { count_slot.write(0) };
        }

        fn head(&self) -> *mut LIST_ENTRY {
            self.0.cast()
        }

        /// Follow the `Flink`/`Blink` slot at `link_offset` from either the
        /// list head (`base == None`) or `id`'s embedded `Entry::links`.
        fn follow_link(&self, base: Option<EntryId>, link_offset: usize) -> Option<EntryId> {
            let slot = match base {
                None => self.head().wrapping_byte_add(link_offset),
                Some(id) => {
                    id.0.wrapping_byte_add(offset_of!(Entry, links) + link_offset)
                        .cast::<LIST_ENTRY>()
                }
            }
            .cast::<*mut LIST_ENTRY>();
            // SAFETY: `Driver::of` guarantees the list head and all live entries are valid.
            let links = unsafe { slot.read() };
            (links != self.head())
                .then(|| EntryId(links.wrapping_byte_sub(offset_of!(Entry, links)).cast()))
        }
    }

    impl Ranges for Driver {
        type Id = EntryId;

        fn first(&self) -> Option<EntryId> {
            self.follow_link(None, offset_of!(LIST_ENTRY, Flink))
        }

        fn last(&self) -> Option<EntryId> {
            self.follow_link(None, offset_of!(LIST_ENTRY, Blink))
        }

        fn next(&self, id: EntryId) -> Option<EntryId> {
            self.follow_link(Some(id), offset_of!(LIST_ENTRY, Flink))
        }

        fn previous(&self, id: EntryId) -> Option<EntryId> {
            self.follow_link(Some(id), offset_of!(LIST_ENTRY, Blink))
        }

        fn range(&self, id: EntryId) -> Range {
            let slot =
                id.0.wrapping_byte_add(offset_of!(Entry, range))
                    .cast::<RTL_RANGE>();
            // SAFETY: `Driver::of` guarantees `id` is a live entry of this list.
            let raw = unsafe { slot.read() };
            Range {
                start: raw.Start,
                end: raw.End,
                attributes: raw.Attributes,
                flags: raw.Flags,
                owner: raw.Owner.addr(),
            }
        }

        fn set_flags(&mut self, id: EntryId, flags: u8) {
            let slot =
                id.0.wrapping_byte_add(offset_of!(Entry, range.Flags))
                    .cast::<u8>();
            // SAFETY: `Driver::of` guarantees `id` is a live writable entry of this list.
            unsafe { slot.write(flags) }
        }

        fn insert(&mut self, new: EntryId, before: Option<EntryId>) {
            let after = match before {
                Some(before) => before
                    .0
                    .wrapping_byte_add(offset_of!(Entry, links))
                    .cast::<LIST_ENTRY>(),
                None => self.head(),
            };
            let links = new
                .0
                .wrapping_byte_add(offset_of!(Entry, links))
                .cast::<LIST_ENTRY>();
            let after_blink = after
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `after` is the list head or a live linked entry.
            let previous = unsafe { after_blink.read() };
            // SAFETY: `new` is a live writable pool entry.
            unsafe {
                links.write(LIST_ENTRY {
                    Flink: after,
                    Blink: previous,
                });
            }
            let prev_flink = previous
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `previous` is the list head or a live linked entry.
            unsafe { prev_flink.write(links) };
            // SAFETY: `after` is the list head or a live linked entry.
            unsafe { after_blink.write(links) };
        }

        fn remove(&mut self, id: EntryId) {
            let links_slot =
                id.0.wrapping_byte_add(offset_of!(Entry, links))
                    .cast::<LIST_ENTRY>();
            // SAFETY: `id` is a live linked entry of this list.
            let LIST_ENTRY { Flink, Blink } = unsafe { links_slot.read() };
            let blink_flink = Blink
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `Blink` is the list head or a live linked entry.
            unsafe { blink_flink.write(Flink) };
            let flink_blink = Flink
                .wrapping_byte_add(offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `Flink` is the list head or a live linked entry.
            unsafe { flink_blink.write(Blink) };
        }
    }
}

use adapter::{Driver, EntryId};

/// Give an entry back to the pool. One added with the flag 0x10 gives
/// up its share of its user data, a pool block of the driver's that
/// starts with a count of the entries pointing to it, and frees the
/// block with the last share (per WDK `RTL_RANGE_LIST` / `pci.sys` usage;
/// `RtlpFreeRangeListEntry` in `ntkrnlmp.pdb`).
///
/// # Safety
/// `entry` must be a live, unlinked pool block allocated by [`Driver`] and
/// must not be freed or accessed again afterwards.
pub(super) unsafe fn free(entry: EntryId) {
    let entry = entry.as_ptr();
    let range_slot = entry
        .wrapping_byte_add(offset_of!(Entry, range))
        .cast::<RTL_RANGE>();
    // SAFETY: caller guarantees `entry` is a live unlinked pool entry.
    let raw = unsafe { range_slot.read() };
    if raw.Flags & range::COUNTED != 0 {
        let data = raw.UserData;
        let count = data.cast::<u32>();
        // SAFETY: counted user data is a pool block starting with a `u32` share count.
        let left = unsafe { count.read_unaligned() }.wrapping_sub(1);
        // SAFETY: caller serialises range-list access, so `count` is writable.
        unsafe { count.write_unaligned(left) };
        if left == 0 {
            // SAFETY: last share released; `data` is a pool block owned by the range list.
            drop(unsafe { pool::PoolBlock::adopt(data.cast()) });
        }
    }
    // SAFETY: `entry` is an unlinked pool block allocated by `Driver` and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(entry.cast()) });
}

pub(super) fn clear_list(ranges: &mut Driver) {
    ranges.reset_header();
    while let Some(entry) = ranges.first() {
        ranges.remove(entry);
        // SAFETY: `entry` was unlinked from `ranges`, which exclusively owns its entries.
        unsafe { free(entry) };
    }
}

pub(super) fn add_range_entry(ranges: &mut Driver, item: RTL_RANGE, flags: u32) -> NTSTATUS {
    if item.End < item.Start {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(entry) = Driver::alloc_entry(item) else {
        // Windows' status for an entry it cannot allocate.
        return STATUS_UNSUCCESSFUL;
    };
    if range::add(ranges, entry, flags & range::ADD_IF_CONFLICT != 0).is_err() {
        // SAFETY: `entry` was just allocated above and not linked.
        unsafe { free(entry) };
        return STATUS_RANGE_LIST_CONFLICT;
    }
    ranges.changed(1);
    STATUS_SUCCESS
}

/// A caller's `PRTL_CONFLICT_RANGE_CALLBACK`, as the search asks it
/// whether to pass a range over.
///
/// # Safety
/// `callback` is null or a routine of that type, callable with
/// `context`.
pub(super) unsafe fn asker(
    context: *mut c_void,
    callback: *const c_void,
) -> impl FnMut(EntryId) -> bool {
    move |entry| {
        if callback.is_null() {
            return false;
        }
        // The entry starts with the range a driver may see. The search
        // holds nothing a driver's exception would leave behind.
        let arguments = [context.addr(), entry.addr(), 0, 0];
        // SAFETY: per the contract.
        let answer = unsafe { seh::call(callback.addr(), arguments, &Guard::Nothing) };
        // A `BOOLEAN`: only the low byte is the answer.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "C-ABI BOOLEAN return value is in the low byte of the return register"
        )]
        {
            answer as u8 != 0
        }
    }
}

/// Store where an iterator now is, and say whether that is a range.
///
/// # Safety
/// `iterator` and `found` are writable.
pub(super) unsafe fn at(
    iterator: *mut RTL_RANGE_LIST_ITERATOR,
    found: *mut *mut RTL_RANGE,
    entry: Option<EntryId>,
) -> NTSTATUS {
    let entry = entry.map_or(core::ptr::null_mut(), EntryId::as_ptr);
    let current_slot = iterator
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST_ITERATOR, Current))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `iterator` is writable.
    unsafe { current_slot.write(entry.cast()) };
    // SAFETY: caller guarantees `found` is writable.
    unsafe { found.write_unaligned(entry.cast()) };
    if entry.is_null() {
        STATUS_NO_MORE_ENTRIES
    } else {
        STATUS_SUCCESS
    }
}

pub(super) fn invert_ranges(from: &Driver, to: &mut Driver, template: &RTL_RANGE) -> NTSTATUS {
    for (start, end) in range::gaps(from) {
        let item = RTL_RANGE {
            Start: start,
            End: end,
            UserData: template.UserData,
            Owner: template.Owner,
            Attributes: template.Attributes,
            Flags: template.Flags,
        };
        let status = add_range_entry(to, item, 0);
        if !nt_success(status) {
            return status;
        }
    }
    STATUS_SUCCESS
}
