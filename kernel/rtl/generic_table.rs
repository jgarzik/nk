//! Splay-tree generic table (`RTL_GENERIC_TABLE`): `RtlInitializeGenericTable`,
//! `RtlInsertElementGenericTable`, `RtlDeleteElementGenericTable`,
//! `RtlLookupElementGenericTable`, `RtlGetElementGenericTable`,
//! `RtlEnumerateGenericTableWithoutSplaying`, `RtlNumberGenericTableElements`.
//!
//! Each node allocated via the caller's `AllocateRoutine` holds a `TABLE_ENTRY_HEADER`
//! (`RTL_SPLAY_LINKS` + `LIST_ENTRY` = 40 bytes on x64) followed immediately by
//! the caller's element bytes.

#![allow(non_snake_case)]

use crate::kcore::seh::{DriverCall, DriverFn, Guard};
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

    /// Opaque handle to a validated `RTL_SPLAY_LINKS` node.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct SplayNode(*mut RTL_SPLAY_LINKS);

    impl SplayNode {
        pub(super) fn as_ptr(self) -> *mut RTL_SPLAY_LINKS {
            self.0
        }

        pub(super) fn is_null(self) -> bool {
            self.0.is_null()
        }
    }

    /// Adapter over live `RTL_SPLAY_LINKS` nodes; constructible only via
    /// `unsafe fn new`.
    ///
    /// # Invariants
    /// Every non-null `SplayNode` returned by [`RawSplayLinks::new`] or
    /// reachable through its links points to a live, writable `RTL_SPLAY_LINKS`
    /// exclusively accessed by the caller for the duration of this adapter.
    pub(super) struct RawSplayLinks(());

    impl RawSplayLinks {
        /// # Safety
        /// `a` and `b` (when non-null), and every `RTL_SPLAY_LINKS` pointer
        /// reachable from them, must be live and writable for the call.
        pub(super) unsafe fn new(
            a: *mut RTL_SPLAY_LINKS,
            b: *mut RTL_SPLAY_LINKS,
        ) -> (Self, SplayNode, SplayNode) {
            (Self(()), SplayNode(a), SplayNode(b))
        }
    }

    impl Links for RawSplayLinks {
        type Node = SplayNode;
        const NULL: Self::Node = SplayNode(null_mut());
        fn parent(&self, n: Self::Node) -> Self::Node {
            // SAFETY: `RawSplayLinks::new` guarantees `n` is a live `RTL_SPLAY_LINKS`.
            SplayNode(unsafe { (*n.0).Parent })
        }
        fn left(&self, n: Self::Node) -> Self::Node {
            // SAFETY: as above.
            SplayNode(unsafe { (*n.0).LeftChild })
        }
        fn right(&self, n: Self::Node) -> Self::Node {
            // SAFETY: as above.
            SplayNode(unsafe { (*n.0).RightChild })
        }
        fn set_parent(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n.0).Parent = to.0 };
        }
        fn set_left(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n.0).LeftChild = to.0 };
        }
        fn set_right(&mut self, n: Self::Node, to: Self::Node) {
            // SAFETY: as above.
            unsafe { (*n.0).RightChild = to.0 };
        }
    }
}

use adapter::{RawSplayLinks, SplayNode};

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

macro_rules! elem_ptr {
    ($header:expr) => {{
        let h: *mut EntryHeader = $header;
        h.wrapping_byte_add(HEADER_SIZE).cast::<c_void>()
    }};
}

macro_rules! header_from_list {
    ($list:expr) => {{
        let l: *mut LIST_ENTRY = $list;
        l.wrapping_byte_sub(LIST_OFF).cast::<EntryHeader>()
    }};
}

/// [`RtlInitializeGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictable).
///
/// # Safety
/// `table` points to writable `RTL_GENERIC_TABLE` storage.
pub(crate) unsafe extern "C" fn RtlInitializeGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    compare: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, *mut c_void, *mut c_void) -> u32>,
    allocate: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, u32) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, *mut c_void)>,
    context: *mut c_void,
) {
    if table.is_null() {
        return;
    }
    let head = table
        .wrapping_byte_add(offset_of!(RTL_GENERIC_TABLE, InsertOrderList))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller guarantees `table` points to writable `RTL_GENERIC_TABLE` storage.
    unsafe {
        table.write(RTL_GENERIC_TABLE {
            TableRoot: null_mut(),
            InsertOrderList: LIST_ENTRY {
                Flink: head,
                Blink: head,
            },
            OrderedPointer: head,
            WhichOrderedElement: 0,
            NumberGenericTableElements: 0,
            CompareRoutine: DriverFn::new(compare),
            AllocateRoutine: DriverFn::new(allocate),
            FreeRoutine: DriverFn::new(free),
            TableContext: context,
        });
    }
}

/// Search `table` for `buffer` via `nk_rtl::generic_table::find_node`.
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
unsafe fn find_node(table: *mut RTL_GENERIC_TABLE, buffer: *mut c_void) -> Search<SplayNode> {
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let root = unsafe { (*table).TableRoot };
    if root.is_null() {
        return Search::Empty;
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let compare = unsafe { (*table).CompareRoutine };
    // SAFETY: caller guarantees `root` and all reachable splay links in `table` are live.
    let (links, root_node, _) = unsafe { RawSplayLinks::new(root, null_mut()) };
    core_gt::find_node(&links, root_node, |node| {
        // SAFETY: `CompareRoutine` was installed in `table` by the caller for comparing elements.
        let res = unsafe {
            compare.call(
                (
                    table,
                    buffer,
                    elem_ptr!(node.as_ptr().cast::<EntryHeader>()),
                ),
                &Guard::Nothing,
            )
        }
        .expect("RTL_GENERIC_TABLE CompareRoutine");
        match res {
            GENERIC_LESS_THAN => Ordering::Less,
            GENERIC_GREATER_THAN => Ordering::Greater,
            _ => Ordering::Equal,
        }
    })
}

/// [`RtlInsertElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictable).
///
/// # Safety
/// `table` is initialized; `buffer` is readable for `buffer_size` bytes; `new_element` is null or writable.
pub(crate) unsafe extern "C" fn RtlInsertElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
    buffer_size: u32,
    new_element: *mut u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let pos = unsafe { find_node(table, buffer) };
    if let Search::Found(existing) = pos {
        // SAFETY: `existing` belongs to `table`'s live splay tree.
        let (mut links, node, _) = unsafe { RawSplayLinks::new(existing.as_ptr(), null_mut()) };
        let new_root = nk_rtl::splay::splay(&mut links, node).as_ptr();
        // SAFETY: caller guarantees `table` is writable.
        unsafe { (*table).TableRoot = new_root };
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(0) };
        }
        return elem_ptr!(existing.as_ptr().cast::<EntryHeader>());
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let alloc_fn = unsafe { (*table).AllocateRoutine };
    let total = HEADER_SIZE.saturating_add(buffer_size as usize);
    let Ok(total_u32) = u32::try_from(total) else {
        return null_mut();
    };
    // SAFETY: `AllocateRoutine` was installed in `table` by the caller to allocate nodes.
    let raw = unsafe { alloc_fn.call((table, total_u32), &Guard::Nothing) }
        .expect("RTL_GENERIC_TABLE AllocateRoutine")
        .cast::<EntryHeader>();
    if raw.is_null() {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(0) };
        }
        return null_mut();
    }
    if buffer_size > 0 && !buffer.is_null() {
        // SAFETY: `raw` holds `HEADER_SIZE + buffer_size` writable bytes; `buffer` is readable.
        unsafe {
            elem_ptr!(raw)
                .cast::<u8>()
                .copy_from_nonoverlapping(buffer.cast::<u8>(), buffer_size as usize);
        }
    }
    let splay_slot = raw
        .wrapping_byte_add(offset_of!(EntryHeader, splay))
        .cast::<RTL_SPLAY_LINKS>();
    // SAFETY: `splay_slot` is the header of the freshly allocated live node.
    let (mut links, new_node, _) = unsafe { RawSplayLinks::new(splay_slot, null_mut()) };
    let new_root = core_gt::link_and_splay(&mut links, pos, new_node).as_ptr();
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).TableRoot = new_root };
    // Append to `InsertOrderList` tail.
    let head = table
        .wrapping_byte_add(offset_of!(RTL_GENERIC_TABLE, InsertOrderList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `InsertOrderList` is an initialized circular list head inside `table`.
    let tail = unsafe { (*head).Blink };
    let entry = raw
        .wrapping_byte_add(offset_of!(EntryHeader, list))
        .cast::<LIST_ENTRY>();
    // SAFETY: `entry` is the writable `LIST_ENTRY` inside the freshly allocated node.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: head,
            Blink: tail,
        });
    }
    // SAFETY: `tail` is a live node in `table`'s circular `InsertOrderList`.
    unsafe { (*tail).Flink = entry };
    // SAFETY: `head` is writable inside `table`.
    unsafe { (*head).Blink = entry };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements += 1 };
    if !new_element.is_null() {
        // SAFETY: caller guarantees non-null `new_element` is writable.
        unsafe { new_element.write(1) };
    }
    elem_ptr!(raw)
}

/// [`RtlLookupElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictable).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub(crate) unsafe extern "C" fn RtlLookupElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    if let Search::Found(node) = unsafe { find_node(table, buffer) } {
        // SAFETY: per the contract; `node` belongs to `table`'s splay tree.
        let (mut links, splay_node, _) = unsafe { RawSplayLinks::new(node.as_ptr(), null_mut()) };
        let new_root = nk_rtl::splay::splay(&mut links, splay_node).as_ptr();
        // SAFETY: per the contract; `table` is writable.
        unsafe { (*table).TableRoot = new_root };
        elem_ptr!(node.as_ptr().cast::<EntryHeader>())
    } else {
        null_mut()
    }
}

/// [`RtlDeleteElementGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictable).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub(crate) unsafe extern "C" fn RtlDeleteElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> u8 {
    if table.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let Search::Found(splay_node) = (unsafe { find_node(table, buffer) }) else {
        return 0;
    };
    let splay_node = splay_node.as_ptr();
    let node = splay_node.cast::<EntryHeader>();
    // SAFETY: `splay_node` belongs to `table`'s live splay tree.
    let (mut links, del_node, _) = unsafe { RawSplayLinks::new(splay_node, null_mut()) };
    let new_root = nk_rtl::splay::delete(&mut links, del_node).as_ptr();
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).TableRoot = new_root };
    // Unlink from `InsertOrderList`.
    let entry = node
        .wrapping_byte_add(offset_of!(EntryHeader, list))
        .cast::<LIST_ENTRY>();
    // SAFETY: `entry` is a live `LIST_ENTRY` linked into `table`'s `InsertOrderList`.
    let links_val = unsafe { entry.read() };
    // SAFETY: `links_val.Blink` is a live list node in `table`'s circular list.
    unsafe { (*links_val.Blink).Flink = links_val.Flink };
    // SAFETY: `links_val.Flink` is a live list node in `table`'s circular list.
    unsafe { (*links_val.Flink).Blink = links_val.Blink };
    let head = table
        .wrapping_byte_add(offset_of!(RTL_GENERIC_TABLE, InsertOrderList))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = head };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = 0 };
    // SAFETY: caller guarantees `table` is readable.
    let count = unsafe { (*table).NumberGenericTableElements };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements = count.saturating_sub(1) };
    // SAFETY: caller guarantees `table` is readable.
    let free_fn = unsafe { (*table).FreeRoutine };
    // SAFETY: `FreeRoutine` was installed in `table` by the caller; `node` is now unlinked.
    unsafe { free_fn.call((table, node.cast()), &Guard::Nothing) }
        .expect("RTL_GENERIC_TABLE FreeRoutine");
    1
}

/// [`RtlNumberGenericTableElements`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelements).
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub(crate) unsafe extern "C" fn RtlNumberGenericTableElements(
    table: *mut RTL_GENERIC_TABLE,
) -> u32 {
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
pub(crate) unsafe extern "C" fn RtlGetElementGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    i: u32,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let count = unsafe { (*table).NumberGenericTableElements };
    if i >= count {
        return null_mut();
    }
    let head = table
        .wrapping_byte_add(offset_of!(RTL_GENERIC_TABLE, InsertOrderList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `InsertOrderList` is an initialized list head inside `table`.
    let mut cur = unsafe { (*head).Flink };
    for _ in 0..i {
        if cur == head || cur.is_null() {
            return null_mut();
        }
        // SAFETY: `cur` is a live node in `table`'s `InsertOrderList`.
        cur = unsafe { (*cur).Flink };
    }
    if cur == head || cur.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = cur };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = i + 1 };
    elem_ptr!(header_from_list!(cur))
}

/// [`RtlEnumerateGenericTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictable):
/// in-order traversal over the splay tree, splaying each yielded node to the root.
///
/// # Safety
/// `table` is initialized.
pub(crate) unsafe extern "C" fn RtlEnumerateGenericTable(
    table: *mut RTL_GENERIC_TABLE,
    restart: u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let root = unsafe { (*table).TableRoot };
    if root.is_null() {
        return null_mut();
    }
    let prev = if restart != 0 { null_mut() } else { root };
    // SAFETY: `root` and `prev` belong to `table`'s live splay tree.
    let (links, root_node, prev_node) = unsafe { RawSplayLinks::new(root, prev) };
    let next = core_gt::next_in_order(&links, root_node, prev_node);
    if next.is_null() {
        return null_mut();
    }
    // SAFETY: `next` is a live node in `table`'s splay tree.
    let (mut links, next_node, _) = unsafe { RawSplayLinks::new(next.as_ptr(), null_mut()) };
    let new_root = nk_rtl::splay::splay(&mut links, next_node).as_ptr();
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).TableRoot = new_root };
    elem_ptr!(next.as_ptr().cast::<EntryHeader>())
}

/// [`RtlEnumerateGenericTableWithoutSplaying`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplaying):
/// in-order traversal over the splay tree without modifying tree links.
///
/// # Safety
/// `table` is initialized; `restart_key` is writable.
pub(crate) unsafe extern "C" fn RtlEnumerateGenericTableWithoutSplaying(
    table: *mut RTL_GENERIC_TABLE,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let root = unsafe { (*table).TableRoot };
    if root.is_null() {
        // SAFETY: caller guarantees `restart_key` is writable.
        unsafe { restart_key.write(null_mut()) };
        return null_mut();
    }
    // SAFETY: caller guarantees `restart_key` is readable.
    let prev = unsafe { restart_key.read() }.cast::<RTL_SPLAY_LINKS>();
    // SAFETY: `root` and `prev` belong to `table`'s live splay tree.
    let (links, root_node, prev_node) = unsafe { RawSplayLinks::new(root, prev) };
    let next = core_gt::next_in_order(&links, root_node, prev_node);
    // SAFETY: caller guarantees `restart_key` is writable.
    unsafe { restart_key.write(next.as_ptr().cast()) };
    if next.is_null() {
        null_mut()
    } else {
        elem_ptr!(next.as_ptr().cast::<EntryHeader>())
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
pub(crate) unsafe extern "C" fn RtlLookupElementGenericTableFull(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
    node_or_parent: *mut *mut c_void,
    search_result: *mut u32,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let found = unsafe { find_node(table, buffer) };
    let (out_node, out_res, ret) = match found {
        Search::Empty => (null_mut(), TABLE_EMPTY_TREE, null_mut()),
        Search::Found(node) => {
            let node = node.as_ptr();
            // SAFETY: `node` belongs to `table`'s live splay tree.
            let (mut links, splay_node, _) = unsafe { RawSplayLinks::new(node, null_mut()) };
            let new_root = nk_rtl::splay::splay(&mut links, splay_node).as_ptr();
            // SAFETY: caller guarantees `table` is writable.
            unsafe { (*table).TableRoot = new_root };
            (
                node.cast(),
                TABLE_FOUND_NODE,
                elem_ptr!(node.cast::<EntryHeader>()),
            )
        }
        Search::InsertLeft(parent) => (parent.as_ptr().cast(), TABLE_INSERT_AS_LEFT, null_mut()),
        Search::InsertRight(parent) => (parent.as_ptr().cast(), TABLE_INSERT_AS_RIGHT, null_mut()),
    };
    if !node_or_parent.is_null() {
        // SAFETY: caller guarantees non-null `node_or_parent` is writable.
        unsafe { node_or_parent.write_unaligned(out_node) };
    }
    if !search_result.is_null() {
        // SAFETY: caller guarantees non-null `search_result` is writable.
        unsafe { search_result.write_unaligned(out_res) };
    }
    ret
}

/// [`RtlInsertElementGenericTableFull`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefull):
/// insert `buffer` at the position reported by [`RtlLookupElementGenericTableFull`].
///
/// # Safety
/// `table` is initialized; `node_or_parent` and `search_result` came from a
/// matching `RtlLookupElementGenericTableFull` call.
pub(crate) unsafe extern "C" fn RtlInsertElementGenericTableFull(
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
    if search_result == TABLE_FOUND_NODE {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(0) };
        }
        let node = node_or_parent.cast::<RTL_SPLAY_LINKS>();
        // SAFETY: `node` belongs to `table`'s live splay tree per lookup contract.
        let (mut links, splay_node, _) = unsafe { RawSplayLinks::new(node, null_mut()) };
        let new_root = nk_rtl::splay::splay(&mut links, splay_node).as_ptr();
        // SAFETY: caller guarantees `table` is writable.
        unsafe { (*table).TableRoot = new_root };
        return elem_ptr!(node.cast::<EntryHeader>());
    }
    let parent_ptr = match search_result {
        TABLE_EMPTY_TREE => null_mut(),
        TABLE_INSERT_AS_LEFT | TABLE_INSERT_AS_RIGHT => node_or_parent.cast::<RTL_SPLAY_LINKS>(),
        _ => return null_mut(),
    };
    // SAFETY: caller guarantees `table` is an initialized `RTL_GENERIC_TABLE`.
    let alloc_fn = unsafe { (*table).AllocateRoutine };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "EntryHeader size fits in u32"
    )]
    let Some(total) = buffer_size.checked_add(core::mem::size_of::<EntryHeader>() as u32) else {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(0) };
        }
        return null_mut();
    };
    // SAFETY: `AllocateRoutine` was installed in `table` by the caller.
    let raw = unsafe { alloc_fn.call((table, total), &Guard::Nothing) }
        .expect("RTL_GENERIC_TABLE AllocateRoutine")
        .cast::<EntryHeader>();
    if raw.is_null() {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(0) };
        }
        return null_mut();
    }
    if buffer_size > 0 && !buffer.is_null() {
        // SAFETY: `raw` holds `HEADER_SIZE + buffer_size` writable bytes; `buffer` is readable.
        unsafe {
            elem_ptr!(raw)
                .cast::<u8>()
                .copy_from_nonoverlapping(buffer.cast::<u8>(), buffer_size as usize);
        }
    }
    let splay_slot = raw
        .wrapping_byte_add(offset_of!(EntryHeader, splay))
        .cast::<RTL_SPLAY_LINKS>();
    // SAFETY: `splay_slot` is the header of the freshly allocated node; `parent_ptr` is live or null.
    let (mut links, new_node, parent_node) = unsafe { RawSplayLinks::new(splay_slot, parent_ptr) };
    let pos = match search_result {
        TABLE_EMPTY_TREE => Search::Empty,
        TABLE_INSERT_AS_LEFT => Search::InsertLeft(parent_node),
        TABLE_INSERT_AS_RIGHT => Search::InsertRight(parent_node),
        _ => return null_mut(),
    };
    let new_root = core_gt::link_and_splay(&mut links, pos, new_node).as_ptr();
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).TableRoot = new_root };
    let head = table
        .wrapping_byte_add(offset_of!(RTL_GENERIC_TABLE, InsertOrderList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `InsertOrderList` is an initialized circular list head inside `table`.
    let tail = unsafe { (*head).Blink };
    let entry = raw
        .wrapping_byte_add(offset_of!(EntryHeader, list))
        .cast::<LIST_ENTRY>();
    // SAFETY: `entry` is the writable `LIST_ENTRY` inside the freshly allocated node.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: head,
            Blink: tail,
        });
    }
    // SAFETY: `tail` is a live list node in `table`'s circular list.
    unsafe { (*tail).Flink = entry };
    // SAFETY: `head` is writable inside `table`.
    unsafe { (*head).Blink = entry };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements += 1 };
    if !new_element.is_null() {
        // SAFETY: caller guarantees non-null `new_element` is writable.
        unsafe { new_element.write(1) };
    }
    elem_ptr!(raw)
}

#[allow(dead_code)]
const _CHECK_GENERIC_EQUAL: u32 = GENERIC_EQUAL;
