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
use crate::ke::seh::{DriverFn, Guard};
use core::cmp::Ordering;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    GENERIC_EQUAL, GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_GENERIC_TABLE, RTL_SPLAY_LINKS,
};
use nk_rtl::generic_table::{self as core_gt, Search};

mod adapter {
    use core::ptr::null_mut;
    use nk_ntabi::rtl::RTL_SPLAY_LINKS;
    use nk_rtl::splay::Links;

    /// Adapter over live `RTL_SPLAY_LINKS` nodes; constructible only via
    /// `unsafe fn new` (`EXRTL-1`).
    pub(super) struct RawSplayLinks(());

    impl RawSplayLinks {
        /// # Safety
        /// Every non-null `RTL_SPLAY_LINKS` pointer reachable from the tree
        /// passed alongside this adapter must be live and writable for the call.
        pub(super) unsafe fn new() -> Self {
            Self(())
        }
    }

    impl Links for RawSplayLinks {
        type Node = *mut RTL_SPLAY_LINKS;
        const NULL: Self::Node = null_mut();
        fn parent(&self, n: Self::Node) -> Self::Node {
            // SAFETY: `RawSplayLinks::new` guarantees `n` is a live `RTL_SPLAY_LINKS`.
            unsafe { (*n).Parent }
        }
        fn left(&self, n: Self::Node) -> Self::Node {
            // SAFETY: as above.
            unsafe { (*n).LeftChild }
        }
        fn right(&self, n: Self::Node) -> Self::Node {
            // SAFETY: as above.
            unsafe { (*n).RightChild }
        }
        fn set_parent(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n).Parent = to };
        }
        fn set_left(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n).LeftChild = to };
        }
        fn set_right(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n).RightChild = to };
        }
    }
}

use adapter::RawSplayLinks;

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

/// Search `table` for `buffer` via `nk_rtl::generic_table::find_node`.
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
unsafe fn find_node(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> Search<*mut RTL_SPLAY_LINKS> {
    // SAFETY: per the contract.
    unsafe {
        let root = (*table).TableRoot;
        if root.is_null() {
            return Search::Empty;
        }
        let compare = DriverFn::new((*table).CompareRoutine);
        let links = RawSplayLinks::new();
        core_gt::find_node(&links, root, |node| {
            let res = compare
                .invoke(
                    [
                        table.addr(),
                        buffer.addr(),
                        elem_ptr(node.cast::<EntryHeader>()).addr(),
                        0,
                    ],
                    &Guard::Nothing,
                )
                .expect("RTL_GENERIC_TABLE CompareRoutine") as u32;
            match res {
                GENERIC_LESS_THAN => Ordering::Less,
                GENERIC_GREATER_THAN => Ordering::Greater,
                _ => Ordering::Equal,
            }
        })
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
        let pos = find_node(table, buffer);
        if let Search::Found(existing) = pos {
            (*table).TableRoot = RtlSplay(existing);
            if !new_element.is_null() {
                new_element.write(0);
            }
            return elem_ptr(existing.cast::<EntryHeader>());
        }
        let alloc_fn = DriverFn::new((*table).AllocateRoutine);
        let total = HEADER_SIZE.saturating_add(buffer_size as usize);
        let Ok(total_u32) = u32::try_from(total) else {
            return null_mut();
        };
        let raw_addr = alloc_fn
            .invoke([table.addr(), total_u32 as usize, 0, 0], &Guard::Nothing)
            .expect("RTL_GENERIC_TABLE AllocateRoutine");
        let raw = core::ptr::with_exposed_provenance_mut::<EntryHeader>(raw_addr);
        if raw.is_null() {
            if !new_element.is_null() {
                new_element.write(0);
            }
            return null_mut();
        }
        if buffer_size > 0 && !buffer.is_null() {
            elem_ptr(raw)
                .cast::<u8>()
                .copy_from_nonoverlapping(buffer.cast::<u8>(), buffer_size as usize);
        }
        let mut links = RawSplayLinks::new();
        (*table).TableRoot = core_gt::link_and_splay(&mut links, pos, &raw mut (*raw).splay);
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
        if let Search::Found(node) = find_node(table, buffer) {
            (*table).TableRoot = RtlSplay(node);
            elem_ptr(node.cast::<EntryHeader>())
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
        let Search::Found(splay_node) = find_node(table, buffer) else {
            return 0;
        };
        let node = splay_node.cast::<EntryHeader>();
        (*table).TableRoot = RtlDelete(splay_node);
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
        let free_fn = DriverFn::new((*table).FreeRoutine);
        free_fn
            .invoke([table.addr(), node.addr(), 0, 0], &Guard::Nothing)
            .expect("RTL_GENERIC_TABLE FreeRoutine");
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

/// [`RtlEnumerateGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictable):
/// in-order traversal over the splay tree, splaying each yielded node to the root.
///
/// # Safety
/// `table` is initialized.
pub unsafe extern "C" fn RtlEnumerateGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    restart: u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let root = (*table).TableRoot;
        if root.is_null() {
            return null_mut();
        }
        let prev = if restart != 0 { null_mut() } else { root };
        let links = RawSplayLinks::new();
        let next = core_gt::next_in_order(&links, root, prev);
        if next.is_null() {
            return null_mut();
        }
        (*table).TableRoot = RtlSplay(next);
        elem_ptr(next.cast::<EntryHeader>())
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
        let links = RawSplayLinks::new();
        let next = core_gt::next_in_order(&links, root, prev);
        restart_key.write(next.cast());
        if next.is_null() {
            null_mut()
        } else {
            elem_ptr(next.cast::<EntryHeader>())
        }
    }
}

const TABLE_EMPTY_TREE: u32 = 0;
const TABLE_FOUND_NODE: u32 = 1;
const TABLE_INSERT_AS_LEFT: u32 = 2;
const TABLE_INSERT_AS_RIGHT: u32 = 3;

/// [`RtlLookupElementGenericTableFull`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictablefull):
/// search `table` for `buffer`, returning the matching element (if found) and
/// recording the node/parent pointer and `TABLE_SEARCH_RESULT` for a subsequent
/// [`RtlInsertElementGenericTableFull`].
///
/// # Safety
/// `table` is initialized; `node_or_parent` and `search_result` are writable.
pub unsafe extern "C" fn RtlLookupElementGenericTableFull(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
    node_or_parent: *mut *mut c_void,
    search_result: *mut u32,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        match find_node(table, buffer) {
            Search::Empty => {
                if !node_or_parent.is_null() {
                    node_or_parent.write_unaligned(null_mut());
                }
                if !search_result.is_null() {
                    search_result.write_unaligned(TABLE_EMPTY_TREE);
                }
                null_mut()
            }
            Search::Found(node) => {
                (*table).TableRoot = RtlSplay(node);
                if !node_or_parent.is_null() {
                    node_or_parent.write_unaligned(node.cast());
                }
                if !search_result.is_null() {
                    search_result.write_unaligned(TABLE_FOUND_NODE);
                }
                elem_ptr(node.cast::<EntryHeader>())
            }
            Search::InsertLeft(parent) => {
                if !node_or_parent.is_null() {
                    node_or_parent.write_unaligned(parent.cast());
                }
                if !search_result.is_null() {
                    search_result.write_unaligned(TABLE_INSERT_AS_LEFT);
                }
                null_mut()
            }
            Search::InsertRight(parent) => {
                if !node_or_parent.is_null() {
                    node_or_parent.write_unaligned(parent.cast());
                }
                if !search_result.is_null() {
                    search_result.write_unaligned(TABLE_INSERT_AS_RIGHT);
                }
                null_mut()
            }
        }
    }
}

/// [`RtlInsertElementGenericTableFull`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefull):
/// insert `buffer` at the position reported by [`RtlLookupElementGenericTableFull`].
///
/// # Safety
/// `table` is initialized; `node_or_parent` and `search_result` came from a
/// matching `RtlLookupElementGenericTableFull` call.
pub unsafe extern "C" fn RtlInsertElementGenericTableFull(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
    buffer_size: u32,
    new_element: *mut u8,
    node_or_parent: *mut c_void,
    search_result: u32,
) -> *mut c_void {
    if table.is_null() || (search_result != TABLE_EMPTY_TREE && node_or_parent.is_null()) {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        if search_result == TABLE_FOUND_NODE {
            if !new_element.is_null() {
                new_element.write(0);
            }
            let node = node_or_parent.cast::<RTL_SPLAY_LINKS>();
            (*table).TableRoot = RtlSplay(node);
            return elem_ptr(node.cast::<EntryHeader>());
        }
        let pos = match search_result {
            TABLE_EMPTY_TREE => Search::Empty,
            TABLE_INSERT_AS_LEFT => Search::InsertLeft(node_or_parent.cast::<RTL_SPLAY_LINKS>()),
            TABLE_INSERT_AS_RIGHT => Search::InsertRight(node_or_parent.cast::<RTL_SPLAY_LINKS>()),
            _ => return null_mut(),
        };
        let alloc_fn = DriverFn::new((*table).AllocateRoutine);
        let Some(total) = buffer_size.checked_add(core::mem::size_of::<EntryHeader>() as u32)
        else {
            if !new_element.is_null() {
                new_element.write(0);
            }
            return null_mut();
        };
        let raw_addr = alloc_fn
            .invoke([table.addr(), total as usize, 0, 0], &Guard::Nothing)
            .expect("RTL_GENERIC_TABLE AllocateRoutine");
        let raw = core::ptr::with_exposed_provenance_mut::<EntryHeader>(raw_addr);
        if raw.is_null() {
            if !new_element.is_null() {
                new_element.write(0);
            }
            return null_mut();
        }
        if buffer_size > 0 && !buffer.is_null() {
            elem_ptr(raw)
                .cast::<u8>()
                .copy_from_nonoverlapping(buffer.cast::<u8>(), buffer_size as usize);
        }
        let mut links = RawSplayLinks::new();
        (*table).TableRoot = core_gt::link_and_splay(&mut links, pos, &raw mut (*raw).splay);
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

#[allow(dead_code)]
const _CHECK_GENERIC_EQUAL: u32 = GENERIC_EQUAL;
