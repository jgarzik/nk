//! WDK driver DDI exports extracted from `kernel/rtl/range.rs`.

#![allow(non_snake_case)]

use super::super::range::*;
use crate::lib::rtl::range::{self, FindError, Ranges, Tolerance};
use adapter::Driver;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{RTL_RANGE, RTL_RANGE_LIST, RTL_RANGE_LIST_ITERATOR};
use nk_ntabi::status::*;

/// `RtlInitializeRangeList`: make `list` an empty list.
///
/// # Safety
/// `list` is writable.
pub(crate) unsafe extern "C" fn RtlInitializeRangeList(list: *mut RTL_RANGE_LIST) {
    // SAFETY: per the contract.
    unsafe {
        list.write(RTL_RANGE_LIST {
            ListHead: LIST_ENTRY {
                Flink: list.cast(),
                Blink: list.cast(),
            },
            Flags: 0,
            Count: 0,
            Stamp: 0,
        });
    }
}

/// `RtlFreeRangeList`: free every range of `list`, which is then empty.
/// The stamp is left as it is, as on Windows.
///
/// # Safety
/// `list` is an initialised range list.
pub(crate) unsafe extern "C" fn RtlFreeRangeList(list: *mut RTL_RANGE_LIST) {
    // SAFETY: per the contract.
    let mut ranges = unsafe { Driver::of(list) };
    clear_list(&mut ranges);
}

/// `RtlAddRange`: add `start..=end` to the list. `STATUS_RANGE_LIST_CONFLICT`
/// if it overlaps a range it may not share with, unless the flags say
/// to add it anyway.
///
/// # Safety
/// `list` is an initialised range list; with the flag 0x10,
/// `user_data` is such a block.
pub(crate) unsafe extern "C" fn RtlAddRange(
    list: *mut RTL_RANGE_LIST,
    start: u64,
    end: u64,
    attributes: u8,
    flags: u32,
    user_data: *mut c_void,
    owner: *mut c_void,
) -> NTSTATUS {
    let item = RTL_RANGE {
        Start: start,
        End: end,
        UserData: user_data,
        Owner: owner,
        Attributes: attributes,
        Flags: if flags & range::ADD_SHARED != 0 {
            range::SHARED
        } else {
            0
        } | if flags & range::ADD_COUNTED != 0 {
            range::COUNTED
        } else {
            0
        },
    };
    // SAFETY: the list is the caller's, per the contract.
    let mut ranges = unsafe { Driver::of(list) };
    add_range_entry(&mut ranges, item, flags)
}

/// `RtlDeleteRange`: delete the range that starts and ends there and
/// has that owner; `STATUS_RANGE_NOT_FOUND` if there is none.
///
/// # Safety
/// `list` is an initialised range list.
pub(crate) unsafe extern "C" fn RtlDeleteRange(
    list: *mut RTL_RANGE_LIST,
    start: u64,
    end: u64,
    owner: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let mut ranges = unsafe { Driver::of(list) };
    let Some(entry) = range::find_exact(&ranges, start, end, owner.addr()) else {
        return STATUS_RANGE_NOT_FOUND;
    };
    range::remove(&mut ranges, entry);
    // SAFETY: `entry` was just unlinked from `ranges` and is exclusively owned.
    unsafe { free(entry) };
    ranges.changed(-1);
    STATUS_SUCCESS
}

/// `RtlDeleteOwnersRanges`: delete every range of that owner.
///
/// # Safety
/// `list` is an initialised range list.
pub(crate) unsafe extern "C" fn RtlDeleteOwnersRanges(
    list: *mut RTL_RANGE_LIST,
    owner: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let mut ranges = unsafe { Driver::of(list) };
    while let Some(entry) = range::owned_by(&ranges, owner.addr()) {
        range::remove(&mut ranges, entry);
        // SAFETY: `entry` was just unlinked from `ranges` and is exclusively owned.
        unsafe { free(entry) };
        ranges.changed(-1);
    }
    STATUS_SUCCESS
}

/// `RtlCopyRangeList`: make `copy`, which must hold no ranges, a copy of
/// `source`, flags, count and stamp included. Counted user data
/// (`RtlAddRange`'s flag 0x10) is counted once more for each copy of an
/// entry that points to it.
///
/// # Safety
/// Both are initialised range lists.
pub(crate) unsafe extern "C" fn RtlCopyRangeList(
    copy: *mut RTL_RANGE_LIST,
    source: *mut RTL_RANGE_LIST,
) -> NTSTATUS {
    let copy_count_slot = copy
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Count))
        .cast::<u32>();
    // SAFETY: caller guarantees `copy` is an initialised `RTL_RANGE_LIST`.
    if unsafe { copy_count_slot.read() } != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `source` is an initialised `RTL_RANGE_LIST`.
    let src_hdr = unsafe { source.read() };
    let copy_flags_slot = copy
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Flags))
        .cast::<u32>();
    // SAFETY: caller guarantees `copy` is writable.
    unsafe { copy_flags_slot.write(src_hdr.Flags) };
    // SAFETY: caller guarantees `copy` is writable.
    unsafe { copy_count_slot.write(src_hdr.Count) };
    let copy_stamp_slot = copy
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Stamp))
        .cast::<u32>();
    // SAFETY: caller guarantees `copy` is writable.
    unsafe { copy_stamp_slot.write(src_hdr.Stamp) };
    // SAFETY: caller guarantees `source` is an initialised `RTL_RANGE_LIST`.
    let from = unsafe { Driver::of(source) };
    // SAFETY: caller guarantees `copy` is an initialised `RTL_RANGE_LIST`.
    let mut to = unsafe { Driver::of(copy) };
    let mut at = from.first();
    while let Some(entry) = at {
        let Some(twin) = from.clone_entry(entry) else {
            clear_list(&mut to);
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        to.insert(twin, None);
        at = from.next(entry);
    }
    STATUS_SUCCESS
}

/// `RtlFindRange`: the highest start, a multiple of `alignment`, of
/// `length` available bytes between `minimum` and `maximum`. What makes
/// a place available is stated at `crate::lib::rtl::range`.
/// `STATUS_UNSUCCESSFUL` if there is none.
///
/// # Safety
/// `list` is an initialised range list, `callback` is null or a
/// `PRTL_CONFLICT_RANGE_CALLBACK`, and `start` is writable.
pub(crate) unsafe extern "C" fn RtlFindRange(
    list: *mut RTL_RANGE_LIST,
    minimum: u64,
    maximum: u64,
    length: u64,
    alignment: u64,
    flags: u32,
    attribute_available_mask: u8,
    context: *mut c_void,
    callback: *const c_void,
    start: *mut u64,
) -> NTSTATUS {
    let tolerance = Tolerance {
        flags,
        attributes: attribute_available_mask,
    };
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let ranges = unsafe { Driver::of(list) };
    // SAFETY: caller guarantees `callback` is null or a valid conflict callback for `context`.
    let mut ask = unsafe { asker(context, callback) };
    match range::find(
        &ranges,
        (minimum, maximum),
        length,
        alignment,
        tolerance,
        &mut ask,
    ) {
        Ok(found) => {
            // SAFETY: caller guarantees `start` is writable.
            unsafe { start.write_unaligned(found) };
            STATUS_SUCCESS
        }
        Err(FindError::InvalidParameter) => STATUS_INVALID_PARAMETER,
        Err(FindError::Unsuccessful) => STATUS_UNSUCCESSFUL,
    }
}

/// `RtlIsRangeAvailable`: whether `start..=end` is available.
///
/// # Safety
/// `list` is an initialised range list, `callback` is null or a
/// `PRTL_CONFLICT_RANGE_CALLBACK`, and `available` is writable.
pub(crate) unsafe extern "C" fn RtlIsRangeAvailable(
    list: *mut RTL_RANGE_LIST,
    start: u64,
    end: u64,
    flags: u32,
    attribute_available_mask: u8,
    context: *mut c_void,
    callback: *const c_void,
    available: *mut u8,
) -> NTSTATUS {
    let tolerance = Tolerance {
        flags,
        attributes: attribute_available_mask,
    };
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let ranges = unsafe { Driver::of(list) };
    // SAFETY: caller guarantees `callback` is null or a valid conflict callback for `context`.
    let mut ask = unsafe { asker(context, callback) };
    let met = range::in_the_way(
        &ranges,
        ranges.first(),
        true,
        (start, end),
        tolerance,
        &mut ask,
    );
    // SAFETY: caller guarantees `available` is writable.
    unsafe { available.write(u8::from(met.is_none())) };
    STATUS_SUCCESS
}

/// `RtlGetFirstRange`: start `iterator` at the first range of `list`.
/// `STATUS_NO_MORE_ENTRIES`, and a null range, if the list is empty.
///
/// # Safety
/// `list` is an initialised range list; `iterator` and `found` are
/// writable.
pub(crate) unsafe extern "C" fn RtlGetFirstRange(
    list: *mut RTL_RANGE_LIST,
    iterator: *mut RTL_RANGE_LIST_ITERATOR,
    found: *mut *mut RTL_RANGE,
) -> NTSTATUS {
    let head_slot = iterator
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST_ITERATOR, RangeListHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `iterator` is writable.
    unsafe { head_slot.write(list.cast()) };
    let merged_slot = iterator
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST_ITERATOR, MergedHead))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `iterator` is writable.
    unsafe { merged_slot.write(core::ptr::null_mut()) };
    let list_stamp_slot = list
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Stamp))
        .cast::<u32>();
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let stamp = unsafe { list_stamp_slot.read() };
    let iter_stamp_slot = iterator
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST_ITERATOR, Stamp))
        .cast::<u32>();
    // SAFETY: caller guarantees `iterator` is writable.
    unsafe { iter_stamp_slot.write(stamp) };
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let first = unsafe { Driver::of(list) }.first();
    // SAFETY: caller guarantees `iterator` and `found` are writable.
    unsafe { at(iterator, found, first) }
}

/// `RtlGetNextRange`: move `iterator` to the range after, or before,
/// the one it is at. `STATUS_INVALID_PARAMETER` if the list has changed
/// since the iterator was started; `STATUS_NO_MORE_ENTRIES`, and a null
/// range, past either end.
///
/// # Safety
/// `iterator` was started by `RtlGetFirstRange` on a list that is still
/// initialised; `found` is writable.
pub(crate) unsafe extern "C" fn RtlGetNextRange(
    iterator: *mut RTL_RANGE_LIST_ITERATOR,
    found: *mut *mut RTL_RANGE,
    move_forwards: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `iterator` was initialised by `RtlGetFirstRange`.
    let iter_val = unsafe { iterator.read() };
    let list = iter_val.RangeListHead.cast::<RTL_RANGE_LIST>();
    let list_stamp_slot = list
        .wrapping_byte_add(offset_of!(RTL_RANGE_LIST, Stamp))
        .cast::<u32>();
    // SAFETY: caller guarantees the underlying range list is still initialised.
    if unsafe { list_stamp_slot.read() } != iter_val.Stamp {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees the underlying range list is still initialised.
    let ranges = unsafe { Driver::of(list) };
    // SAFETY: matching stamp guarantees `iter_val.Current` is null or a live entry of `list`.
    let current = unsafe { ranges.cursor(iter_val.Current.cast::<Entry>()) };
    let entry = match current {
        None => None,
        Some(cur) if move_forwards != 0 => ranges.next(cur),
        Some(cur) => ranges.previous(cur),
    };
    // SAFETY: caller guarantees `iterator` and `found` are writable.
    unsafe { at(iterator, found, entry) }
}

/// `RtlInvertRangeListEx`: add to `inverted` a range for every gap
/// between the ranges of `list`, each with these attributes, user data
/// and owner.
///
/// # Safety
/// Both are initialised range lists.
pub(crate) unsafe extern "C" fn RtlInvertRangeListEx(
    inverted: *mut RTL_RANGE_LIST,
    list: *mut RTL_RANGE_LIST,
    attributes: u8,
    user_data: *mut c_void,
    owner: *mut c_void,
) -> NTSTATUS {
    let template = RTL_RANGE {
        Start: 0,
        End: 0,
        UserData: user_data,
        Owner: owner,
        Attributes: attributes,
        Flags: 0,
    };
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let ranges = unsafe { Driver::of(list) };
    // SAFETY: caller guarantees `inverted` is an initialised `RTL_RANGE_LIST`.
    let mut out = unsafe { Driver::of(inverted) };
    invert_ranges(&ranges, &mut out, &template)
}

/// `RtlInvertRangeList`: [`RtlInvertRangeListEx`] with no attributes,
/// user data or owner.
///
/// # Safety
/// Both are initialised range lists.
pub(crate) unsafe extern "C" fn RtlInvertRangeList(
    inverted: *mut RTL_RANGE_LIST,
    list: *mut RTL_RANGE_LIST,
) -> NTSTATUS {
    let template = RTL_RANGE {
        Start: 0,
        End: 0,
        UserData: core::ptr::null_mut(),
        Owner: core::ptr::null_mut(),
        Attributes: 0,
        Flags: 0,
    };
    // SAFETY: caller guarantees `list` is an initialised `RTL_RANGE_LIST`.
    let ranges = unsafe { Driver::of(list) };
    // SAFETY: caller guarantees `inverted` is an initialised `RTL_RANGE_LIST`.
    let mut out = unsafe { Driver::of(inverted) };
    invert_ranges(&ranges, &mut out, &template)
}
