//! Splay-tree generic table (`RTL_GENERIC_TABLE`): `RtlInitializeGenericTable`,
//! `RtlInsertElementGenericTable`, `RtlDeleteElementGenericTable`,
//! `RtlLookupElementGenericTable`, `RtlGetElementGenericTable`,
//! `RtlEnumerateGenericTableWithoutSplaying`, `RtlNumberGenericTableElements`.
//!
//! Each node allocated via the caller's `AllocateRoutine` holds a `TABLE_ENTRY_HEADER`
//! (`RTL_SPLAY_LINKS` + `LIST_ENTRY` = 40 bytes on x64) followed immediately by
//! the caller's element bytes.

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{DriverCall, Guard};
pub(super) use core::cmp::Ordering;
pub(super) use core::ffi::c_void;
pub(super) use core::mem::{offset_of, size_of};
pub(super) use core::ptr::null_mut;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::rtl::{
    GENERIC_EQUAL, GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_GENERIC_TABLE, RTL_SPLAY_LINKS,
};
pub(super) use nk_rtl::generic_table::{self as core_gt, Search};

pub(super) mod adapter {
    use core::ptr::null_mut;
    use nk_ntabi::rtl::RTL_SPLAY_LINKS;
    use nk_rtl::splay::Links;

    /// Opaque handle to a validated `RTL_SPLAY_LINKS` node.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::rtl) struct SplayNode(*mut RTL_SPLAY_LINKS);

    impl SplayNode {
        pub(in crate::rtl) fn as_ptr(self) -> *mut RTL_SPLAY_LINKS {
            self.0
        }

        pub(in crate::rtl) fn is_null(self) -> bool {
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
    pub(in crate::rtl) struct RawSplayLinks(());

    impl RawSplayLinks {
        /// # Safety
        /// `a` and `b` (when non-null), and every `RTL_SPLAY_LINKS` pointer
        /// reachable from them, must be live and writable for the call.
        pub(in crate::rtl) unsafe fn new(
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
pub(super) struct EntryHeader {
    pub(super) splay: RTL_SPLAY_LINKS,
    pub(super) list: LIST_ENTRY,
}

pub(super) const HEADER_SIZE: usize = size_of::<EntryHeader>();
pub(super) const LIST_OFF: usize = offset_of!(EntryHeader, list);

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
pub(super) use elem_ptr;

macro_rules! header_from_list {
    ($list:expr) => {{
        let l: *mut LIST_ENTRY = $list;
        l.wrapping_byte_sub(LIST_OFF).cast::<EntryHeader>()
    }};
}
pub(super) use header_from_list;

/// Search `table` for `buffer` via `nk_rtl::generic_table::find_node`.
///
/// # Safety
/// `table` is an initialized `RTL_GENERIC_TABLE`.
pub(super) unsafe fn find_node(
    table: *mut RTL_GENERIC_TABLE,
    buffer: *mut c_void,
) -> Search<SplayNode> {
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

pub(super) const TABLE_EMPTY_TREE: u32 = 0;
pub(super) const TABLE_FOUND_NODE: u32 = 1;
pub(super) const TABLE_INSERT_AS_LEFT: u32 = 2;
pub(super) const TABLE_INSERT_AS_RIGHT: u32 = 3;

#[allow(dead_code)]
const _CHECK_GENERIC_EQUAL: u32 = GENERIC_EQUAL;
