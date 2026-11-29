//! Splay-tree generic table (`RTL_GENERIC_TABLE`): `RtlInitializeGenericTable`,
//! `RtlInsertElementGenericTable`, `RtlDeleteElementGenericTable`,
//! `RtlLookupElementGenericTable`, `RtlGetElementGenericTable`,
//! `RtlEnumerateGenericTableWithoutSplaying`, `RtlNumberGenericTableElements`.
//!
//! Each node allocated via the caller's `AllocateRoutine` holds a `TABLE_ENTRY_HEADER`
//! (`RTL_SPLAY_LINKS` + `LIST_ENTRY` = 40 bytes on x64) followed immediately by
//! the caller's element bytes.

#![allow(non_snake_case)]

use super::splay::{RtlDelete, RtlSplay};
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    GENERIC_EQUAL, GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_GENERIC_TABLE, RTL_SPLAY_LINKS,
};

/// Header preceding the caller's element inside each `RTL_GENERIC_TABLE` node.
#[repr(C)]
struct EntryHeader {
    splay: RTL_SPLAY_LINKS,
    list: LIST_ENTRY,
}

const HEADER_SIZE: usize = size_of::<EntryHeader>();
const LIST_OFF: usize = offset_of!(EntryHeader, list);

const _: () = {
    assert!(HEADER_SIZE == 40);
    assert!(LIST_OFF == 24);
};

fn elem_ptr(header: *mut EntryHeader) -> *mut c_void {
    // SAFETY: caller's element immediately follows `EntryHeader`.
    unsafe { header.cast::<u8>().add(HEADER_SIZE).cast() }
}

fn header_from_list(list: *mut LIST_ENTRY) -> *mut EntryHeader {
    // SAFETY: `list` is the `list` field inside an `EntryHeader`.
    unsafe { list.cast::<u8>().sub(LIST_OFF).cast() }
}

/// [`RtlInitializeGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictable).
///
/// # Safety
/// `table` points to writable `RTL_GENERIC_TABLE` storage.
pub unsafe extern "C" fn RtlInitializeGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    compare: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, *mut c_void, *mut c_void) -> u32>,
    allocate: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, u32) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, *mut c_void)>,
    context: *mut c_void,
) {
    if table.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let head = &raw mut (*table).InsertOrderList;
        (*head).Flink = head;
        (*head).Blink = head;
        (*table).TableRoot = null_mut();
        (*table).OrderedPointer = head;
        (*table).WhichOrderedElement = 0;
        (*table).NumberGenericTableElements = 0;
        (*table).CompareRoutine = compare;
        (*table).AllocateRoutine = allocate;
        (*table).FreeRoutine = free;
        (*table).TableContext = context;
    }
}

/// Search `table` for `buffer`; returns `(result_code, matched_or_parent_node)`.
/// `0` = empty, `1` = found, `2` = insert as left child, `3` = insert as right child.
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
unsafe fn find_node(table: *mut RTL_GENERIC_TABLE, buffer: *mut c_void) -> (u8, *mut EntryHeader) {
    // SAFETY: per the contract.
    unsafe {
        let mut node = (*table).TableRoot.cast::<EntryHeader>();
        if node.is_null() {
            return (0, null_mut());
        }
        let compare = (*table)
            .CompareRoutine
            .expect("RTL_GENERIC_TABLE CompareRoutine");
        loop {
            match compare(table, buffer, elem_ptr(node)) {
                GENERIC_LESS_THAN => {
                    let left = (*node).splay.LeftChild.cast::<EntryHeader>();
                    if left.is_null() {
                        return (2, node);
                    }
                    node = left;
                }
                GENERIC_GREATER_THAN => {
                    let right = (*node).splay.RightChild.cast::<EntryHeader>();
                    if right.is_null() {
                        return (3, node);
                    }
                    node = right;
                }
                _ => return (1, node),
            }
        }
    }
}

/// [`RtlInsertElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictable).
///
/// # Safety
/// `table` is initialized; `buffer` is readable for `buffer_size` bytes; `new_element` is null or writable.
pub unsafe extern "C" fn RtlInsertElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
    buffer_size: u32,
    new_element: *mut u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let (kind, parent) = find_node(table, buffer);
        if kind == 1 {
            (*table).TableRoot = RtlSplay(&raw mut (*parent).splay);
            if !new_element.is_null() {
                new_element.write(0);
            }
            return elem_ptr(parent);
        }
        let alloc_fn = (*table)
            .AllocateRoutine
            .expect("RTL_GENERIC_TABLE AllocateRoutine");
        let total = HEADER_SIZE.saturating_add(buffer_size as usize);
        let Ok(total_u32) = u32::try_from(total) else {
            return null_mut();
        };
        let raw = alloc_fn(table, total_u32).cast::<EntryHeader>();
        if raw.is_null() {
            if !new_element.is_null() {
                new_element.write(0);
            }
            return null_mut();
        }
        (*raw).splay.LeftChild = null_mut();
        (*raw).splay.RightChild = null_mut();
        (*raw).splay.Parent = &raw mut (*raw).splay;
        if buffer_size > 0 && !buffer.is_null() {
            elem_ptr(raw)
                .cast::<u8>()
                .copy_from_nonoverlapping(buffer.cast::<u8>(), buffer_size as usize);
        }
        match kind {
            0 => {
                (*table).TableRoot = &raw mut (*raw).splay;
            }
            2 => {
                (*parent).splay.LeftChild = &raw mut (*raw).splay;
                (*raw).splay.Parent = &raw mut (*parent).splay;
                (*table).TableRoot = RtlSplay(&raw mut (*raw).splay);
            }
            _ => {
                (*parent).splay.RightChild = &raw mut (*raw).splay;
                (*raw).splay.Parent = &raw mut (*parent).splay;
                (*table).TableRoot = RtlSplay(&raw mut (*raw).splay);
            }
        }
        // Append to `InsertOrderList` tail.
        let head = &raw mut (*table).InsertOrderList;
        let tail = (*head).Blink;
        let entry = &raw mut (*raw).list;
        (*entry).Flink = head;
        (*entry).Blink = tail;
        (*tail).Flink = entry;
        (*head).Blink = entry;
        (*table).NumberGenericTableElements += 1;
        if !new_element.is_null() {
            new_element.write(1);
        }
        elem_ptr(raw)
    }
}

/// [`RtlLookupElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictable).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub unsafe extern "C" fn RtlLookupElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let (kind, node) = find_node(table, buffer);
        if kind == 1 {
            (*table).TableRoot = RtlSplay(&raw mut (*node).splay);
            elem_ptr(node)
        } else {
            null_mut()
        }
    }
}

/// [`RtlDeleteElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictable).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub unsafe extern "C" fn RtlDeleteElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> u8 {
    if table.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe {
        let (kind, node) = find_node(table, buffer);
        if kind != 1 {
            return 0;
        }
        (*table).TableRoot = RtlDelete(&raw mut (*node).splay);
        // Unlink from `InsertOrderList`.
        let entry = &raw mut (*node).list;
        let prev = (*entry).Blink;
        let next = (*entry).Flink;
        (*prev).Flink = next;
        (*next).Blink = prev;
        let head = &raw mut (*table).InsertOrderList;
        (*table).OrderedPointer = head;
        (*table).WhichOrderedElement = 0;
        (*table).NumberGenericTableElements = (*table).NumberGenericTableElements.saturating_sub(1);
        let free_fn = (*table).FreeRoutine.expect("RTL_GENERIC_TABLE FreeRoutine");
        free_fn(table, node.cast());
        1
    }
}

/// [`RtlNumberGenericTableElements`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelements).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub unsafe extern "C" fn RtlNumberGenericTableElements(table: *mut RTL_GENERIC_TABLE) -> u32 {
    if table.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe { (*table).NumberGenericTableElements }
}

/// [`RtlGetElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetelementgenerictable):
/// return the `i`-th element in insertion order (0-based), or null if out of range.
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub unsafe extern "C" fn RtlGetElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    i: u32,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        if i >= (*table).NumberGenericTableElements {
            return null_mut();
        }
        let head = &raw mut (*table).InsertOrderList;
        let mut cur = (*head).Flink;
        for _ in 0..i {
            if cur == head || cur.is_null() {
                return null_mut();
            }
            cur = (*cur).Flink;
        }
        if cur == head || cur.is_null() {
            return null_mut();
        }
        (*table).OrderedPointer = cur;
        (*table).WhichOrderedElement = i + 1;
        elem_ptr(header_from_list(cur))
    }
}

/// [`RtlEnumerateGenericTableWithoutSplaying`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplaying):
/// in-order traversal over the splay tree without modifying tree links.
///
/// # Safety
/// `table` is initialized; `restart_key` is writable.
pub unsafe extern "C" fn RtlEnumerateGenericTableWithoutSplaying(
    table: *mut RTL_GENERIC_TABLE,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let root = (*table).TableRoot;
        if root.is_null() {
            restart_key.write(null_mut());
            return null_mut();
        }
        let prev = restart_key.read().cast::<RTL_SPLAY_LINKS>();
        let next = if prev.is_null() {
            let mut n = root;
            while !(*n).LeftChild.is_null() {
                n = (*n).LeftChild;
            }
            n
        } else if !(*prev).RightChild.is_null() {
            let mut n = (*prev).RightChild;
            while !(*n).LeftChild.is_null() {
                n = (*n).LeftChild;
            }
            n
        } else {
            let mut cur = prev;
            loop {
                let parent = (*cur).Parent;
                if parent.is_null() || parent == cur {
                    cur = null_mut();
                    break;
                }
                if (*parent).LeftChild == cur {
                    cur = parent;
                    break;
                }
                cur = parent;
            }
            cur
        };
        restart_key.write(next.cast());
        if next.is_null() {
            null_mut()
        } else {
            elem_ptr(next.cast::<EntryHeader>())
        }
    }
}

#[allow(dead_code)]
const _CHECK_GENERIC_EQUAL: u32 = GENERIC_EQUAL;
