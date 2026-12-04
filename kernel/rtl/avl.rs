//! The [AVL generic table](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl).
//!
//! Everything is the driver's: the table header, the nodes its allocate
//! routine returns (each an `RTL_BALANCED_LINKS` with the element after
//! it) and the order its compare routine defines. The kernel only links
//! nodes, through raw reads and writes of the driver's memory; the
//! balancing is `nk_rtl::avl`. The caller serialises the calls on one
//! table and calls at the IRQL its own routines allow, as on Windows.

#![allow(non_snake_case)]

use crate::ke::seh::{self, DriverFn, Guard};
use core::cmp::Ordering;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{addr_of_mut, null_mut};
use nk_ntabi::rtl::*;
use nk_rtl::avl::{self, Links, Search};
use nk_rtl::rb::{self, RbTree};

/// Bytes of a node before the driver's element.
const HEADER: usize = size_of::<RTL_BALANCED_LINKS>();

mod adapter {
    use core::cmp::Ordering;
    use core::ffi::c_void;
    use core::ptr::addr_of_mut;

    use crate::ke::seh::{DriverFn, Guard};
    use nk_ntabi::rtl::{
        GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_AVL_TABLE, RTL_AVL_TREE, RTL_BALANCED_LINKS,
        RTL_BALANCED_NODE,
    };
    use nk_rtl::avl::{self, Links, Search};

    use super::{BALANCED_HEAD, HEADER};

    /// A driver's AVL table: nodes are addresses of `RTL_BALANCED_LINKS`.
    /// Constructible only via `unsafe fn new` (`EXRTL-1`).
    pub(super) struct Table(*mut RTL_AVL_TABLE);

    impl Table {
        /// # Safety
        /// `table` must point to an initialised `RTL_AVL_TABLE` whose nodes
        /// remain live and writable for the duration of this adapter.
        pub(super) unsafe fn new(table: *mut RTL_AVL_TABLE) -> Self {
            Self(table)
        }

        pub(super) fn head(&self) -> usize {
            // SAFETY: `Table::new` guarantees `self.0` is a live `RTL_AVL_TABLE`.
            unsafe { addr_of_mut!((*self.0).BalancedRoot) as usize }
        }

        fn node(at: usize) -> *mut RTL_BALANCED_LINKS {
            at as *mut RTL_BALANCED_LINKS
        }

        /// How `buffer` compares with the element of node `at`.
        ///
        /// # Safety
        /// The table was initialised with a compare routine; `at` is a node.
        pub(super) unsafe fn order(&self, buffer: *mut c_void, at: usize) -> Ordering {
            // SAFETY: per the contract; no NK RAII guards are held.
            unsafe {
                let compare = DriverFn::new((*self.0).CompareRoutine);
                let res = compare
                    .invoke(
                        [self.0.addr(), buffer.addr(), at + HEADER, 0],
                        &Guard::Nothing,
                    )
                    .expect("an AVL table's compare routine") as u32;
                match res {
                    GENERIC_LESS_THAN => Ordering::Less,
                    GENERIC_GREATER_THAN => Ordering::Greater,
                    _ => Ordering::Equal,
                }
            }
        }

        /// The node holding an element equal to `buffer`, or where one goes.
        ///
        /// # Safety
        /// As for [`Table::order`].
        pub(super) unsafe fn search(&self, buffer: *mut c_void) -> Search {
            // SAFETY: per the contract; the search hands back only nodes.
            avl::find(self, self.head(), |at| unsafe { self.order(buffer, at) })
        }
    }

    impl Links for Table {
        fn parent(&self, at: usize) -> usize {
            // SAFETY: `at` is the head or a node of this table.
            unsafe { (*Self::node(at)).Parent as usize }
        }
        fn left(&self, at: usize) -> usize {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).LeftChild as usize }
        }
        fn right(&self, at: usize) -> usize {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).RightChild as usize }
        }
        fn balance(&self, at: usize) -> i8 {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).Balance }
        }
        fn set_parent(&mut self, at: usize, to: usize) {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).Parent = Self::node(to) }
        }
        fn set_left(&mut self, at: usize, to: usize) {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).LeftChild = Self::node(to) }
        }
        fn set_right(&mut self, at: usize, to: usize) {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).RightChild = Self::node(to) }
        }
        fn set_balance(&mut self, at: usize, to: i8) {
            // SAFETY: as in `parent`.
            unsafe { (*Self::node(at)).Balance = to }
        }
    }

    /// Adapter over an intrusive `RTL_AVL_TREE` (`RTL_BALANCED_NODE`).
    /// Constructible only via `unsafe fn new` (`EXRTL-1`).
    pub(super) struct BalancedTree(*mut RTL_AVL_TREE);

    impl BalancedTree {
        /// # Safety
        /// `tree` must point to a live `RTL_AVL_TREE` whose reachable nodes
        /// are live and writable for the duration of this adapter.
        pub(super) unsafe fn new(tree: *mut RTL_AVL_TREE) -> Self {
            Self(tree)
        }

        fn node(at: usize) -> *mut RTL_BALANCED_NODE {
            core::ptr::with_exposed_provenance_mut(at)
        }
    }

    impl Links for BalancedTree {
        fn parent(&self, at: usize) -> usize {
            if at == BALANCED_HEAD {
                return BALANCED_HEAD;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            let raw = unsafe { (*Self::node(at)).ParentValue & !3 };
            if raw == 0 { BALANCED_HEAD } else { raw }
        }

        fn left(&self, at: usize) -> usize {
            if at == BALANCED_HEAD {
                return 0;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Left.addr() }
        }

        fn right(&self, at: usize) -> usize {
            if at == BALANCED_HEAD {
                // SAFETY: `self.0` is a live `RTL_AVL_TREE`.
                return unsafe { (*self.0).Root.addr() };
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Right.addr() }
        }

        fn balance(&self, at: usize) -> i8 {
            if at == BALANCED_HEAD {
                return 0;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            let bits = unsafe { (*Self::node(at)).ParentValue & 3 };
            match bits {
                1 => 1,
                3 => -1,
                _ => 0,
            }
        }

        fn set_parent(&mut self, at: usize, to: usize) {
            if at == BALANCED_HEAD {
                return;
            }
            let parent_bits = if to == BALANCED_HEAD { 0 } else { to & !3 };
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe {
                let cur = (*Self::node(at)).ParentValue & 3;
                (*Self::node(at)).ParentValue = parent_bits | cur;
            }
        }

        fn set_left(&mut self, at: usize, to: usize) {
            if at == BALANCED_HEAD {
                return;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Left = Self::node(to) };
        }

        fn set_right(&mut self, at: usize, to: usize) {
            if at == BALANCED_HEAD {
                // SAFETY: `self.0` is a live `RTL_AVL_TREE`.
                unsafe { (*self.0).Root = Self::node(to) };
                return;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Right = Self::node(to) };
        }

        fn set_balance(&mut self, at: usize, to: i8) {
            if at == BALANCED_HEAD {
                return;
            }
            let bits = (to as usize) & 3;
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe {
                let parent_bits = (*Self::node(at)).ParentValue & !3;
                (*Self::node(at)).ParentValue = parent_bits | bits;
            }
        }
    }
}

use adapter::{BalancedTree, Table};

/// [`RtlInitializeGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl):
/// an empty table with the driver's routines. Allocates nothing.
///
/// # Safety
/// `table` is writable for an `RTL_AVL_TABLE`.
pub unsafe extern "system" fn RtlInitializeGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    compare: Option<AvlCompare>,
    allocate: Option<AvlAllocate>,
    free: Option<AvlFree>,
    context: *mut c_void,
) {
    // SAFETY: per the contract; the header is written field by field.
    unsafe {
        let root = addr_of_mut!((*table).BalancedRoot);
        (*root).Parent = root;
        (*root).LeftChild = null_mut();
        (*root).RightChild = null_mut();
        (*root).Balance = 0;
        (*root).Reserved = [0; 3];
        (*table).OrderedPointer = null_mut();
        (*table).WhichOrderedElement = 0;
        (*table).NumberGenericTableElements = 0;
        (*table).DepthOfTree = 0;
        (*table).RestartKey = null_mut();
        (*table).DeleteCount = 0;
        (*table).CompareRoutine = compare;
        (*table).AllocateRoutine = allocate;
        (*table).FreeRoutine = free;
        (*table).TableContext = context;
    }
}

/// [`RtlInsertElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictableavl):
/// the element equal to `buffer` if the table has one, else a copy of
/// `buffer` in a node from the allocate routine. Null if that routine
/// fails. `new_element`, if given, says which.
///
/// # Safety
/// `table` was initialised; `buffer` holds `size` bytes.
pub unsafe extern "C" fn RtlInsertElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    size: u32,
    new_element: *mut u8,
) -> *mut c_void {
    // SAFETY: per the contract.
    let mut tree = unsafe { Table::new(table) };
    // SAFETY: per the contract.
    unsafe {
        let say = |new: bool| {
            if !new_element.is_null() {
                new_element.write(u8::from(new));
            }
        };
        let (parent, left) = match tree.search(buffer) {
            Search::Found(at) => {
                say(false);
                return (at + HEADER) as *mut c_void;
            }
            Search::Absent { parent, left } => (parent, left),
        };
        let allocate = DriverFn::new((*table).AllocateRoutine);
        let node = allocate
            .invoke(
                [table.addr(), (size + HEADER as u32) as usize, 0, 0],
                &Guard::Nothing,
            )
            .expect("an AVL table's allocate routine");
        let node = core::ptr::with_exposed_provenance_mut::<c_void>(node);
        if node.is_null() {
            return null_mut();
        }
        let element = node.cast::<u8>().add(HEADER);
        core::ptr::copy_nonoverlapping(buffer.cast::<u8>(), element, size as usize);
        let head = tree.head();
        avl::insert(&mut tree, head, parent, left, node as usize);
        let depth = avl::depth(&tree, head, node as usize);
        (*table).NumberGenericTableElements += 1;
        (*table).DepthOfTree = (*table).DepthOfTree.max(depth);
        (*table).WhichOrderedElement = 0;
        (*table).OrderedPointer = null_mut();
        say(true);
        element.cast()
    }
}

/// [`RtlInsertElementGenericTableFullAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefullavl):
/// insert `buffer` using the `node_or_parent` and `search_result` obtained
/// from a prior [`RtlLookupElementGenericTableFullAvl`] call.
///
/// # Safety
/// `table` was initialised; `buffer` holds `size` bytes; `node_or_parent` and
/// `search_result` came from a matching `RtlLookupElementGenericTableFullAvl`
/// without intervening tree modifications.
pub unsafe extern "C" fn RtlInsertElementGenericTableFullAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    size: u32,
    new_element: *mut u8,
    node_or_parent: *mut c_void,
    search_result: u32,
) -> *mut c_void {
    // SAFETY: per the contract.
    let mut tree = unsafe { Table::new(table) };
    // SAFETY: per the contract.
    unsafe {
        let say = |new: bool| {
            if !new_element.is_null() {
                new_element.write(u8::from(new));
            }
        };
        if search_result == TABLE_FOUND_NODE {
            say(false);
            return (node_or_parent as usize + HEADER) as *mut c_void;
        }
        let allocate = DriverFn::new((*table).AllocateRoutine);
        let node = allocate
            .invoke(
                [table.addr(), (size + HEADER as u32) as usize, 0, 0],
                &Guard::Nothing,
            )
            .expect("an AVL table's allocate routine");
        let node = core::ptr::with_exposed_provenance_mut::<c_void>(node);
        if node.is_null() {
            say(false);
            return null_mut();
        }
        let element = node.cast::<u8>().add(HEADER);
        core::ptr::copy_nonoverlapping(buffer.cast::<u8>(), element, size as usize);
        let head = tree.head();
        let (parent, left) = if search_result == TABLE_EMPTY_TREE || node_or_parent.is_null() {
            (head, false)
        } else {
            (
                node_or_parent as usize,
                search_result == TABLE_INSERT_AS_LEFT,
            )
        };
        avl::insert(&mut tree, head, parent, left, node as usize);
        let depth = avl::depth(&tree, head, node as usize);
        (*table).NumberGenericTableElements += 1;
        (*table).DepthOfTree = (*table).DepthOfTree.max(depth);
        (*table).WhichOrderedElement = 0;
        (*table).OrderedPointer = null_mut();
        say(true);
        element.cast()
    }
}

/// [`RtlNumberGenericTableElementsAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelementsavl):
/// return the number of elements currently stored in `table`.
///
/// # Safety
/// `table` was initialised.
pub unsafe extern "system" fn RtlNumberGenericTableElementsAvl(table: *mut RTL_AVL_TABLE) -> u32 {
    if table.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    unsafe { (*table).NumberGenericTableElements }
}

/// [`RtlIsGenericTableEmptyAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisgenerictableemptyavl):
/// return `1` if `table` contains no elements, else `0`.
///
/// # Safety
/// `table` was initialised.
pub unsafe extern "system" fn RtlIsGenericTableEmptyAvl(table: *mut RTL_AVL_TABLE) -> u8 {
    // SAFETY: per caller contract.
    u8::from(table.is_null() || unsafe { (*table).NumberGenericTableElements == 0 })
}

/// [`RtlEnumerateGenericTableWithoutSplayingAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplayingavl):
/// stateless in-order enumeration controlled by caller-supplied `*restart_key`.
///
/// # Safety
/// `table` was initialised; `restart_key` is writable.
pub unsafe extern "system" fn RtlEnumerateGenericTableWithoutSplayingAvl(
    table: *mut RTL_AVL_TABLE,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    let tree = unsafe { Table::new(table) };
    let head = tree.head();
    // SAFETY: per caller contract.
    unsafe {
        if (*table).NumberGenericTableElements == 0 {
            restart_key.write_unaligned(null_mut());
            return null_mut();
        }
        let prev = restart_key.read_unaligned() as usize;
        let next = if prev == 0 {
            avl::first(&tree, head)
        } else {
            avl::next(&tree, head, prev)
        };
        if next == 0 {
            null_mut()
        } else {
            restart_key.write_unaligned(next as *mut c_void);
            (next + HEADER) as *mut c_void
        }
    }
}

/// [`RtlLookupFirstMatchingElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupfirstmatchingelementgenerictableavl):
/// locate the first in-order element comparing equal to `buffer` and return it,
/// recording the node handle in `restart_key`.
///
/// # Safety
/// `table` was initialised; `restart_key` is writable.
pub unsafe extern "C" fn RtlLookupFirstMatchingElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    let tree = unsafe { Table::new(table) };
    let head = tree.head();
    // SAFETY: per caller contract.
    unsafe {
        let mut candidate = 0usize;
        let mut at = tree.right(head);
        while at != 0 {
            match tree.order(buffer, at) {
                Ordering::Equal => {
                    candidate = at;
                    at = tree.left(at);
                }
                Ordering::Less => at = tree.left(at),
                Ordering::Greater => at = tree.right(at),
            }
        }
        restart_key.write_unaligned(candidate as *mut c_void);
        if candidate == 0 {
            null_mut()
        } else {
            (candidate + HEADER) as *mut c_void
        }
    }
}

/// [`RtlLookupElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictableavl):
/// the element equal to `buffer`, or null.
///
/// # Safety
/// `table` was initialised.
pub unsafe extern "C" fn RtlLookupElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
) -> *mut c_void {
    // SAFETY: per the contract.
    match unsafe { Table::new(table).search(buffer) } {
        Search::Found(at) => (at + HEADER) as *mut c_void,
        Search::Absent { .. } => null_mut(),
    }
}

/// [`RtlDeleteElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavl):
/// unlink the element equal to `buffer` and give its node to the free
/// routine. FALSE if there is none.
///
/// # Safety
/// `table` was initialised.
pub unsafe extern "C" fn RtlDeleteElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
) -> u8 {
    // SAFETY: per the contract.
    let mut tree = unsafe { Table::new(table) };
    // SAFETY: per the contract.
    unsafe {
        let Search::Found(node) = tree.search(buffer) else {
            return 0;
        };
        let head = tree.head();
        avl::remove(&mut tree, head, node);
        (*table).NumberGenericTableElements -= 1;
        (*table).DeleteCount += 1;
        (*table).RestartKey = null_mut();
        (*table).WhichOrderedElement = 0;
        (*table).OrderedPointer = null_mut();
        let free = DriverFn::new((*table).FreeRoutine);
        free.invoke([table.addr(), node, 0, 0], &Guard::Nothing)
            .expect("an AVL table's free routine");
        1
    }
}

/// [`RtlDeleteElementGenericTableAvlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavlex):
/// delete the node identified by `node_or_parent` (returned by
/// [`RtlLookupElementGenericTableFullAvl`]) directly without searching again.
///
/// # Safety
/// `table` was initialised and `node_or_parent` is a live node in `table`.
pub unsafe extern "C" fn RtlDeleteElementGenericTableAvlEx(
    table: *mut RTL_AVL_TABLE,
    node_or_parent: *mut c_void,
) {
    if table.is_null() || node_or_parent.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let mut tree = unsafe { Table::new(table) };
    let head = tree.head();
    let node = node_or_parent.expose_provenance();
    // SAFETY: per the contract.
    unsafe {
        avl::remove(&mut tree, head, node);
        (*table).NumberGenericTableElements = (*table).NumberGenericTableElements.saturating_sub(1);
        (*table).DeleteCount = (*table).DeleteCount.wrapping_add(1);
        (*table).RestartKey = null_mut();
        (*table).WhichOrderedElement = 0;
        (*table).OrderedPointer = null_mut();
        let free = DriverFn::new((*table).FreeRoutine);
        free.invoke([table.addr(), node_or_parent.addr(), 0, 0], &Guard::Nothing)
            .expect("an AVL table's free routine");
    }
}

const TABLE_EMPTY_TREE: u32 = 0;
const TABLE_FOUND_NODE: u32 = 1;
const TABLE_INSERT_AS_LEFT: u32 = 2;
const TABLE_INSERT_AS_RIGHT: u32 = 3;

/// [`RtlLookupElementGenericTableFullAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictablefullavl):
/// search `table` for `buffer`, reporting the matching node or insertion
/// parent and the `TABLE_SEARCH_RESULT` enum.
///
/// # Safety
/// `table` was initialised; `node_or_parent` and `search_result` are writable.
pub unsafe extern "C" fn RtlLookupElementGenericTableFullAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    node_or_parent: *mut *mut c_void,
    search_result: *mut u32,
) -> *mut c_void {
    // SAFETY: per the contract.
    let tree = unsafe { Table::new(table) };
    let head = tree.head();
    // SAFETY: per the contract.
    unsafe {
        if (*table).NumberGenericTableElements == 0 {
            node_or_parent.write_unaligned(null_mut());
            search_result.write_unaligned(TABLE_EMPTY_TREE);
            return null_mut();
        }
        match tree.search(buffer) {
            Search::Found(at) => {
                node_or_parent.write_unaligned(at as *mut c_void);
                search_result.write_unaligned(TABLE_FOUND_NODE);
                (at + HEADER) as *mut c_void
            }
            Search::Absent { parent, left } => {
                node_or_parent.write_unaligned(if parent == head {
                    null_mut()
                } else {
                    parent as *mut c_void
                });
                search_result.write_unaligned(if left {
                    TABLE_INSERT_AS_LEFT
                } else {
                    TABLE_INSERT_AS_RIGHT
                });
                null_mut()
            }
        }
    }
}

/// [`RtlEnumerateGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictableavl):
/// stateful in-order enumeration of `table` using `OrderedPointer`.
///
/// # Safety
/// `table` was initialized with [`RtlInitializeGenericTableAvl`].
pub unsafe extern "system" fn RtlEnumerateGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    restart: u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    let tree = unsafe { Table::new(table) };
    let head = tree.head();
    // SAFETY: per the contract.
    unsafe {
        if (*table).NumberGenericTableElements == 0 {
            (*table).OrderedPointer = null_mut();
            return null_mut();
        }
        let next = if restart != 0 || (*table).OrderedPointer.is_null() {
            avl::first(&tree, head)
        } else {
            avl::next(&tree, head, (*table).OrderedPointer as usize)
        };
        (*table).OrderedPointer = next as *mut c_void;
        if next == 0 {
            null_mut()
        } else {
            (next + HEADER) as *mut c_void
        }
    }
}

/// [`RtlEnumerateGenericTableLikeADirectory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablelikeadirectory):
/// in-order enumeration supporting deletion-tolerant resumption via
/// `restart_key`, `delete_count`, `buffer`, and optional `match_function`.
///
/// # Safety
/// `table` was initialised; `restart_key` and `delete_count` are writable;
/// `buffer` is null or a valid key buffer; `match_function` is null or a valid
/// `PRTL_AVL_MATCH_FUNCTION`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn RtlEnumerateGenericTableLikeADirectory(
    table: *mut RTL_AVL_TABLE,
    match_function: *const c_void,
    match_data: *mut c_void,
    next_flag: u32,
    restart_key: *mut *mut c_void,
    delete_count: *mut u32,
    buffer: *mut c_void,
) -> *mut c_void {
    use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};
    const STATUS_NO_MATCH: NTSTATUS = 0xC000_0272_u32 as NTSTATUS;

    // SAFETY: per the contract.
    let tree = unsafe { Table::new(table) };
    let head = tree.head();
    // SAFETY: per the contract.
    unsafe {
        if (*table).NumberGenericTableElements == 0 {
            restart_key.write_unaligned(null_mut());
            return null_mut();
        }
        let key = restart_key.read_unaligned() as usize;
        let current_deletes = (*table).DeleteCount;
        let mut node = if key != 0 && delete_count.read_unaligned() == current_deletes {
            if next_flag != 0 {
                avl::next(&tree, head, key)
            } else {
                key
            }
        } else if !buffer.is_null() {
            // Find the first node >= `buffer` (or strictly > `buffer` when
            // `next_flag != 0` or resuming after a deletion).
            let strictly_greater = next_flag != 0 || key != 0;
            let mut candidate = 0usize;
            let mut at = tree.right(head);
            while at != 0 {
                match tree.order(buffer, at) {
                    Ordering::Equal => {
                        candidate = if strictly_greater {
                            avl::next(&tree, head, at)
                        } else {
                            at
                        };
                        break;
                    }
                    Ordering::Less => {
                        candidate = at;
                        at = tree.left(at);
                    }
                    Ordering::Greater => {
                        at = tree.right(at);
                    }
                }
            }
            candidate
        } else {
            avl::first(&tree, head)
        };

        let match_addr = (!match_function.is_null()).then(|| match_function.addr());

        while node != 0 {
            let elem = (node + HEADER) as *mut c_void;
            if let Some(m) = match_addr {
                let st = seh::call(
                    m,
                    [table.addr(), elem.addr(), match_data.addr(), 0],
                    &Guard::Nothing,
                ) as NTSTATUS;
                if st == STATUS_NO_MATCH {
                    node = avl::next(&tree, head, node);
                    continue;
                }
                restart_key.write_unaligned(node as *mut c_void);
                delete_count.write_unaligned(current_deletes);
                return if st == STATUS_SUCCESS {
                    elem
                } else {
                    null_mut()
                };
            }
            restart_key.write_unaligned(node as *mut c_void);
            delete_count.write_unaligned(current_deletes);
            return elem;
        }
        restart_key.write_unaligned(null_mut());
        null_mut()
    }
}

/// Virtual dummy-head token for [`BalancedTree`] (never collides with an
/// 8-byte-aligned `RTL_BALANCED_NODE`).
const BALANCED_HEAD: usize = 1;

/// `RtlAvlInsertNodeEx`: insert `node` as the left (`right == 0`) or right
/// (`right != 0`) child of `parent` (or as root when `parent` is null) in `tree`,
/// and rebalance the AVL tree.
///
/// # Safety
/// `tree` and `node` are valid writable pointers; `parent` is null or a node in `tree`.
pub unsafe extern "C" fn RtlAvlInsertNodeEx(
    tree: *mut RTL_AVL_TREE,
    parent: *mut RTL_BALANCED_NODE,
    right: u8,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let mut t = unsafe { BalancedTree::new(tree) };
    let node_addr = node.expose_provenance();
    let (parent_addr, left) = if parent.is_null() {
        (BALANCED_HEAD, false)
    } else {
        (parent.expose_provenance(), right == 0)
    };
    avl::insert(&mut t, BALANCED_HEAD, parent_addr, left, node_addr);
}

/// `RtlAvlRemoveNode`: remove `node` from `tree` and rebalance.
///
/// # Safety
/// `tree` is a live `RTL_AVL_TREE` containing `node`.
pub unsafe extern "C" fn RtlAvlRemoveNode(tree: *mut RTL_AVL_TREE, node: *mut RTL_BALANCED_NODE) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let mut t = unsafe { BalancedTree::new(tree) };
    avl::remove(&mut t, BALANCED_HEAD, node.expose_provenance());
}

/// Adapter for Windows' intrusive `RTL_RB_TREE` (`RtlRbInsertNodeEx` /
/// `RtlRbRemoveNode`), supporting both unencoded and XOR-encoded (`Min & 1`)
/// link pointers.
struct RawRbTree {
    tree: *mut RTL_RB_TREE,
    encoded: bool,
}

impl RawRbTree {
    /// # Safety
    /// `tree` points to an initialized `RTL_RB_TREE`.
    unsafe fn new(tree: *mut RTL_RB_TREE) -> Self {
        // SAFETY: per the contract.
        let encoded = unsafe { (*tree).Min.addr() & 1 != 0 };
        Self { tree, encoded }
    }

    fn decode(&self, container: usize, raw: usize) -> usize {
        if raw == 0 {
            0
        } else if self.encoded {
            raw ^ container
        } else {
            raw
        }
    }

    fn encode(&self, container: usize, ptr: usize) -> usize {
        if ptr == 0 {
            0
        } else if self.encoded {
            ptr ^ container
        } else {
            ptr
        }
    }

    fn node(at: usize) -> *mut RTL_BALANCED_NODE {
        core::ptr::with_exposed_provenance_mut(at)
    }
}

impl RbTree for RawRbTree {
    fn root(&self) -> usize {
        // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
        let raw = unsafe { (*self.tree).Root.addr() };
        self.decode(self.tree.addr(), raw)
    }

    fn set_root(&mut self, node: usize) {
        let enc = self.encode(self.tree.addr(), node);
        // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
        unsafe { (*self.tree).Root = Self::node(enc) };
    }

    fn min(&self) -> usize {
        // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
        let raw = unsafe { (*self.tree).Min.addr() & !1 };
        self.decode(self.tree.addr(), raw)
    }

    fn set_min(&mut self, node: usize) {
        let flag = usize::from(self.encoded);
        let enc = self.encode(self.tree.addr(), node) | flag;
        // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
        unsafe { (*self.tree).Min = Self::node(enc) };
    }

    fn left(&self, node: usize) -> usize {
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        let raw = unsafe { (*Self::node(node)).Left.addr() };
        self.decode(node, raw)
    }

    fn set_left(&mut self, node: usize, child: usize) {
        let enc = self.encode(node, child);
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        unsafe { (*Self::node(node)).Left = Self::node(enc) };
    }

    fn right(&self, node: usize) -> usize {
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        let raw = unsafe { (*Self::node(node)).Right.addr() };
        self.decode(node, raw)
    }

    fn set_right(&mut self, node: usize, child: usize) {
        let enc = self.encode(node, child);
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        unsafe { (*Self::node(node)).Right = Self::node(enc) };
    }

    fn parent(&self, node: usize) -> usize {
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        let raw = unsafe { (*Self::node(node)).ParentValue & !3 };
        self.decode(node, raw)
    }

    fn set_parent(&mut self, node: usize, parent: usize) {
        let enc = self.encode(node, parent) & !3;
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        unsafe {
            let color = (*Self::node(node)).ParentValue & 1;
            (*Self::node(node)).ParentValue = enc | color;
        }
    }

    fn is_red(&self, node: usize) -> bool {
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        unsafe { (*Self::node(node)).ParentValue & 1 != 0 }
    }

    fn set_red(&mut self, node: usize, red: bool) {
        // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
        unsafe {
            let p = (*Self::node(node)).ParentValue & !1;
            (*Self::node(node)).ParentValue = p | usize::from(red);
        }
    }
}

/// [`RtlRbInsertNodeEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// insert `node` as the left (`right == 0`) or right (`right != 0`) child of
/// `parent` (or as root when `parent` is null) in `tree`, updating `Min` and
/// rebalancing the Red-Black tree.
///
/// # Safety
/// `tree` and `node` are valid writable pointers; `parent` is null or a node in `tree`.
pub unsafe extern "C" fn RtlRbInsertNodeEx(
    tree: *mut RTL_RB_TREE,
    parent: *mut RTL_BALANCED_NODE,
    right: u8,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let mut t = unsafe { RawRbTree::new(tree) };
    let parent_addr = if parent.is_null() {
        0
    } else {
        parent.expose_provenance()
    };
    rb::insert(&mut t, parent_addr, right != 0, node.expose_provenance());
}

/// [`RtlRbRemoveNode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// remove `node` from `tree`, updating `Min` and rebalancing the Red-Black tree.
///
/// # Safety
/// `tree` is a live `RTL_RB_TREE` containing `node`.
pub unsafe extern "C" fn RtlRbRemoveNode(tree: *mut RTL_RB_TREE, node: *mut RTL_BALANCED_NODE) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let mut t = unsafe { RawRbTree::new(tree) };
    rb::remove(&mut t, node.expose_provenance());
}
