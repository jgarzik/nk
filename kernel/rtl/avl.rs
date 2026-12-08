//! The [AVL generic table](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl).
//!
//! Everything is the driver's: the table header, the nodes its allocate
//! routine returns (each an `RTL_BALANCED_LINKS` with the element after
//! it) and the order its compare routine defines. The kernel only links
//! nodes, through raw reads and writes of the driver's memory; the
//! balancing is `nk_rtl::avl`. The caller serialises the calls on one
//! table and calls at the IRQL its own routines allow, as on Windows.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use core::cmp::Ordering;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;
use nk_ntabi::rtl::*;
use nk_rtl::avl::{self, Links, Search};
use nk_rtl::rb;

/// Bytes of a node before the driver's element.
const HEADER: usize = size_of::<RTL_BALANCED_LINKS>();

mod adapter {
    use core::cmp::Ordering;
    use core::ffi::c_void;
    use core::mem::offset_of;

    use crate::kcore::seh::{DriverCall, Guard};
    use nk_ntabi::rtl::{
        GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_AVL_TABLE, RTL_AVL_TREE, RTL_BALANCED_LINKS,
        RTL_BALANCED_NODE, RTL_RB_TREE,
    };
    use nk_rtl::avl::{self, Links, Search};
    use nk_rtl::rb::RbTree;

    use super::{BALANCED_HEAD, HEADER};

    /// Opaque handle to a validated `RTL_BALANCED_LINKS` node inside a [`Table`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct AvlNode(*mut RTL_BALANCED_LINKS);

    impl AvlNode {
        pub(super) const NULL: Self = Self(core::ptr::null_mut());

        pub(super) fn is_null(self) -> bool {
            self.0.is_null()
        }

        pub(super) fn as_ptr(self) -> *mut c_void {
            self.0.cast()
        }

        pub(super) fn elem_ptr(self) -> *mut c_void {
            self.0.wrapping_byte_add(HEADER).cast()
        }
    }

    /// A driver's AVL table: nodes are opaque [`AvlNode`] handles over
    /// `RTL_BALANCED_LINKS`. Constructible only via `unsafe fn new`.
    ///
    /// # Invariants
    /// `self.0` points to an initialised `RTL_AVL_TABLE` whose nodes remain
    /// live and writable for the duration of this adapter, with no concurrent
    /// mutation.
    pub(super) struct Table(*mut RTL_AVL_TABLE);

    impl Table {
        /// # Safety
        /// `table` must point to an initialised `RTL_AVL_TABLE` whose nodes
        /// remain live and writable for the duration of this adapter.
        /// `cursor`, when non-null, must point to a live `RTL_BALANCED_LINKS`
        /// node belonging to `table`.
        pub(super) unsafe fn new(
            table: *mut RTL_AVL_TABLE,
            cursor: *mut c_void,
        ) -> (Self, AvlNode) {
            (Self(table), AvlNode(cursor.cast()))
        }

        pub(super) fn head(&self) -> AvlNode {
            AvlNode(
                self.0
                    .wrapping_byte_add(offset_of!(RTL_AVL_TABLE, BalancedRoot))
                    .cast(),
            )
        }

        pub(super) fn ordered_pointer(&self) -> AvlNode {
            // SAFETY: `Table::new` guarantees `self.0` is a live `RTL_AVL_TABLE`.
            AvlNode(unsafe { (*self.0).OrderedPointer.cast() })
        }

        /// Allocate a fresh node using `table`'s `AllocateRoutine`, returning
        /// its opaque [`AvlNode`] handle and element payload pointer.
        pub(super) fn alloc_node(&self, size: u32) -> Option<(AvlNode, *mut u8)> {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "RTL_BALANCED_LINKS header size fits in u32"
            )]
            let header_bytes = HEADER as u32;
            // SAFETY: `Table::new` guarantees `self.0` is an initialised `RTL_AVL_TABLE`.
            let allocate = unsafe { (*self.0).AllocateRoutine };
            // SAFETY: `AllocateRoutine` was installed by the caller; no NK RAII guards are held.
            let ptr = unsafe { allocate.call((self.0, size + header_bytes), &Guard::Nothing) }
                .expect("an AVL table's allocate routine");
            if ptr.is_null() {
                return None;
            }
            let elem = ptr.cast::<u8>().wrapping_add(HEADER);
            Some((AvlNode(ptr.cast()), elem))
        }

        /// How `buffer` compares with the element of node `at`.
        ///
        /// # Safety
        /// The table was initialised with a compare routine and `buffer` is valid for it.
        pub(super) unsafe fn order(&self, buffer: *mut c_void, at: AvlNode) -> Ordering {
            // SAFETY: `Table::new` guarantees `self.0` is an initialised `RTL_AVL_TABLE`.
            let compare = unsafe { (*self.0).CompareRoutine };
            // SAFETY: caller guarantees `buffer` is valid for `CompareRoutine`; no NK RAII guards are held.
            let res = unsafe { compare.call((self.0, buffer, at.elem_ptr()), &Guard::Nothing) }
                .expect("an AVL table's compare routine");
            match res {
                GENERIC_LESS_THAN => Ordering::Less,
                GENERIC_GREATER_THAN => Ordering::Greater,
                _ => Ordering::Equal,
            }
        }

        /// The node holding an element equal to `buffer`, or where one goes.
        ///
        /// # Safety
        /// As for [`Table::order`].
        pub(super) unsafe fn search(&self, buffer: *mut c_void) -> Search<AvlNode> {
            // SAFETY: per the contract; the search hands back only nodes.
            avl::find(self, self.head(), |at| unsafe { self.order(buffer, at) })
        }
    }

    impl Links for Table {
        type Node = AvlNode;
        const NULL: AvlNode = AvlNode::NULL;

        fn parent(&self, at: AvlNode) -> AvlNode {
            // SAFETY: `at` is the head or a node of this table.
            AvlNode(unsafe { (*at.0).Parent })
        }
        fn left(&self, at: AvlNode) -> AvlNode {
            // SAFETY: as in `parent`.
            AvlNode(unsafe { (*at.0).LeftChild })
        }
        fn right(&self, at: AvlNode) -> AvlNode {
            // SAFETY: as in `parent`.
            AvlNode(unsafe { (*at.0).RightChild })
        }
        fn balance(&self, at: AvlNode) -> i8 {
            // SAFETY: as in `parent`.
            unsafe { (*at.0).Balance }
        }
        fn set_parent(&mut self, at: AvlNode, to: AvlNode) {
            // SAFETY: as in `parent`.
            unsafe { (*at.0).Parent = to.0 }
        }
        fn set_left(&mut self, at: AvlNode, to: AvlNode) {
            // SAFETY: as in `parent`.
            unsafe { (*at.0).LeftChild = to.0 }
        }
        fn set_right(&mut self, at: AvlNode, to: AvlNode) {
            // SAFETY: as in `parent`.
            unsafe { (*at.0).RightChild = to.0 }
        }
        fn set_balance(&mut self, at: AvlNode, to: i8) {
            // SAFETY: as in `parent`.
            unsafe { (*at.0).Balance = to }
        }
    }

    /// Opaque handle to a validated `RTL_BALANCED_NODE` inside a [`BalancedTree`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct BalancedNode(usize);

    impl BalancedNode {
        pub(super) const HEAD: Self = Self(BALANCED_HEAD);
    }

    /// Adapter over an intrusive `RTL_AVL_TREE` (`RTL_BALANCED_NODE`).
    /// Constructible only via `unsafe fn new`.
    ///
    /// # Invariants
    /// `self.0` points to a live `RTL_AVL_TREE` whose reachable nodes remain
    /// live and writable for the duration of this adapter.
    pub(super) struct BalancedTree(*mut RTL_AVL_TREE);

    impl BalancedTree {
        /// # Safety
        /// `tree` must point to a live `RTL_AVL_TREE` whose reachable nodes
        /// are live and writable for the duration of this adapter. `node` is a
        /// live `RTL_BALANCED_NODE`; `parent` is null or a live node in `tree`.
        pub(super) unsafe fn new(
            tree: *mut RTL_AVL_TREE,
            node: *mut RTL_BALANCED_NODE,
            parent: *mut RTL_BALANCED_NODE,
        ) -> (Self, BalancedNode, BalancedNode) {
            let n = BalancedNode(node.expose_provenance());
            let p = if parent.is_null() {
                BalancedNode::HEAD
            } else {
                BalancedNode(parent.expose_provenance())
            };
            (Self(tree), n, p)
        }

        fn node(at: BalancedNode) -> *mut RTL_BALANCED_NODE {
            core::ptr::with_exposed_provenance_mut(at.0)
        }
    }

    impl Links for BalancedTree {
        type Node = BalancedNode;
        const NULL: BalancedNode = BalancedNode(0);

        fn parent(&self, at: BalancedNode) -> BalancedNode {
            if at == BalancedNode::HEAD {
                return BalancedNode::HEAD;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            let raw = unsafe { (*Self::node(at)).ParentValue & !3 };
            if raw == 0 {
                BalancedNode::HEAD
            } else {
                BalancedNode(raw)
            }
        }

        fn left(&self, at: BalancedNode) -> BalancedNode {
            if at == BalancedNode::HEAD {
                return Self::NULL;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            BalancedNode(unsafe { (*Self::node(at)).Left.addr() })
        }

        fn right(&self, at: BalancedNode) -> BalancedNode {
            if at == BalancedNode::HEAD {
                // SAFETY: `self.0` is a live `RTL_AVL_TREE`.
                return BalancedNode(unsafe { (*self.0).Root.addr() });
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            BalancedNode(unsafe { (*Self::node(at)).Right.addr() })
        }

        fn balance(&self, at: BalancedNode) -> i8 {
            if at == BalancedNode::HEAD {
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

        fn set_parent(&mut self, at: BalancedNode, to: BalancedNode) {
            if at == BalancedNode::HEAD {
                return;
            }
            let parent_bits = if to == BalancedNode::HEAD {
                0
            } else {
                to.0 & !3
            };
            let node = Self::node(at);
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            let cur = unsafe { (*node).ParentValue } & 3;
            // SAFETY: `at` is a live writable `RTL_BALANCED_NODE`.
            unsafe { (*node).ParentValue = parent_bits | cur };
        }

        fn set_left(&mut self, at: BalancedNode, to: BalancedNode) {
            if at == BalancedNode::HEAD {
                return;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Left = Self::node(to) };
        }

        fn set_right(&mut self, at: BalancedNode, to: BalancedNode) {
            if at == BalancedNode::HEAD {
                // SAFETY: `self.0` is a live `RTL_AVL_TREE`.
                unsafe { (*self.0).Root = Self::node(to) };
                return;
            }
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(at)).Right = Self::node(to) };
        }

        fn set_balance(&mut self, at: BalancedNode, to: i8) {
            if at == BalancedNode::HEAD {
                return;
            }
            let bits = usize::from(to.cast_unsigned() & 3);
            let node = Self::node(at);
            // SAFETY: `at` is a live `RTL_BALANCED_NODE`.
            let parent_bits = unsafe { (*node).ParentValue } & !3;
            // SAFETY: `at` is a live writable `RTL_BALANCED_NODE`.
            unsafe { (*node).ParentValue = parent_bits | bits };
        }
    }

    /// Opaque handle to a validated `RTL_BALANCED_NODE` inside a [`RawRbTree`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct RbNode(usize);

    /// Adapter for Windows' intrusive `RTL_RB_TREE` (`RtlRbInsertNodeEx` /
    /// `RtlRbRemoveNode`), supporting both unencoded and XOR-encoded (`Min & 1`)
    /// link pointers.
    ///
    /// # Invariants
    /// `self.tree` points to an initialised `RTL_RB_TREE` whose reachable nodes
    /// remain live and writable for the duration of this adapter.
    pub(super) struct RawRbTree {
        tree: *mut RTL_RB_TREE,
        encoded: bool,
    }

    impl RawRbTree {
        /// # Safety
        /// `tree` points to an initialized `RTL_RB_TREE`; `node` is a valid
        /// writable `RTL_BALANCED_NODE`; `parent` is null or a live node in `tree`.
        pub(super) unsafe fn new(
            tree: *mut RTL_RB_TREE,
            node: *mut RTL_BALANCED_NODE,
            parent: *mut RTL_BALANCED_NODE,
        ) -> (Self, RbNode, RbNode) {
            // SAFETY: per the contract.
            let encoded = unsafe { (*tree).Min.addr() & 1 != 0 };
            let n = RbNode(node.expose_provenance());
            let p = if parent.is_null() {
                RbNode(0)
            } else {
                RbNode(parent.expose_provenance())
            };
            (Self { tree, encoded }, n, p)
        }

        fn decode(&self, container: usize, raw: usize) -> RbNode {
            if raw == 0 {
                RbNode(0)
            } else if self.encoded {
                RbNode(raw ^ container)
            } else {
                RbNode(raw)
            }
        }

        fn encode(&self, container: usize, ptr: RbNode) -> usize {
            if ptr.0 == 0 {
                0
            } else if self.encoded {
                ptr.0 ^ container
            } else {
                ptr.0
            }
        }

        fn node(at: usize) -> *mut RTL_BALANCED_NODE {
            core::ptr::with_exposed_provenance_mut(at)
        }
    }

    impl RbTree for RawRbTree {
        type Node = RbNode;
        const NULL: RbNode = RbNode(0);

        fn root(&self) -> RbNode {
            // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
            let raw = unsafe { (*self.tree).Root.addr() };
            self.decode(self.tree.addr(), raw)
        }

        fn set_root(&mut self, node: RbNode) {
            let enc = self.encode(self.tree.addr(), node);
            // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
            unsafe { (*self.tree).Root = Self::node(enc) };
        }

        fn min(&self) -> RbNode {
            // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
            let raw = unsafe { (*self.tree).Min.addr() & !1 };
            self.decode(self.tree.addr(), raw)
        }

        fn set_min(&mut self, node: RbNode) {
            let flag = usize::from(self.encoded);
            let enc = self.encode(self.tree.addr(), node) | flag;
            // SAFETY: `self.tree` is a live `RTL_RB_TREE`.
            unsafe { (*self.tree).Min = Self::node(enc) };
        }

        fn left(&self, node: RbNode) -> RbNode {
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            let raw = unsafe { (*Self::node(node.0)).Left.addr() };
            self.decode(node.0, raw)
        }

        fn set_left(&mut self, node: RbNode, child: RbNode) {
            let enc = self.encode(node.0, child);
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(node.0)).Left = Self::node(enc) };
        }

        fn right(&self, node: RbNode) -> RbNode {
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            let raw = unsafe { (*Self::node(node.0)).Right.addr() };
            self.decode(node.0, raw)
        }

        fn set_right(&mut self, node: RbNode, child: RbNode) {
            let enc = self.encode(node.0, child);
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(node.0)).Right = Self::node(enc) };
        }

        fn parent(&self, node: RbNode) -> RbNode {
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            let raw = unsafe { (*Self::node(node.0)).ParentValue & !3 };
            self.decode(node.0, raw)
        }

        fn set_parent(&mut self, node: RbNode, parent: RbNode) {
            let enc = self.encode(node.0, parent) & !3;
            let node_ptr = Self::node(node.0);
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            let color = unsafe { (*node_ptr).ParentValue } & 1;
            // SAFETY: `node` is a live writable `RTL_BALANCED_NODE`.
            unsafe { (*node_ptr).ParentValue = enc | color };
        }

        fn is_red(&self, node: RbNode) -> bool {
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            unsafe { (*Self::node(node.0)).ParentValue & 1 != 0 }
        }

        fn set_red(&mut self, node: RbNode, red: bool) {
            let node_ptr = Self::node(node.0);
            // SAFETY: `node` is a live `RTL_BALANCED_NODE`.
            let p = unsafe { (*node_ptr).ParentValue } & !1;
            // SAFETY: `node` is a live writable `RTL_BALANCED_NODE`.
            unsafe { (*node_ptr).ParentValue = p | usize::from(red) };
        }
    }
}

use adapter::{AvlNode, BalancedNode, BalancedTree, RawRbTree, Table};

/// [`RtlInitializeGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl):
/// an empty table with the driver's routines. Allocates nothing.
///
/// # Safety
/// `table` is writable for an `RTL_AVL_TABLE`.
pub(crate) unsafe extern "system" fn RtlInitializeGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    compare: Option<AvlCompare>,
    allocate: Option<AvlAllocate>,
    free: Option<AvlFree>,
    context: *mut c_void,
) {
    let root = table
        .wrapping_byte_add(offset_of!(RTL_AVL_TABLE, BalancedRoot))
        .cast::<RTL_BALANCED_LINKS>();
    // SAFETY: caller guarantees `table` points to writable `RTL_AVL_TABLE` storage.
    unsafe {
        table.write(RTL_AVL_TABLE {
            BalancedRoot: RTL_BALANCED_LINKS {
                Parent: root,
                LeftChild: null_mut(),
                RightChild: null_mut(),
                Balance: 0,
                Reserved: [0; 3],
            },
            OrderedPointer: null_mut(),
            WhichOrderedElement: 0,
            NumberGenericTableElements: 0,
            DepthOfTree: 0,
            RestartKey: null_mut(),
            DeleteCount: 0,
            CompareRoutine: DriverFn::new(compare),
            AllocateRoutine: DriverFn::new(allocate),
            FreeRoutine: DriverFn::new(free),
            TableContext: context,
        });
    }
}

/// [`RtlInsertElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictableavl):
/// the element equal to `buffer` if the table has one, else a copy of
/// `buffer` in a node from the allocate routine. Null if that routine
/// fails. `new_element`, if given, says which.
///
/// # Safety
/// `table` was initialised; `buffer` holds `size` bytes.
pub(crate) unsafe extern "C" fn RtlInsertElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    size: u32,
    new_element: *mut u8,
) -> *mut c_void {
    // SAFETY: per the contract.
    let (mut tree, _) = unsafe { Table::new(table, null_mut()) };
    let say = |new: bool| {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(u8::from(new)) };
        }
    };
    // SAFETY: caller guarantees `table` is initialised and `buffer` is valid for its compare routine.
    let found = unsafe { tree.search(buffer) };
    let (parent, left) = match found {
        Search::Found(at) => {
            say(false);
            return at.elem_ptr();
        }
        Search::Absent { parent, left } => (parent, left),
    };
    let Some((node, element)) = tree.alloc_node(size) else {
        return null_mut();
    };
    // SAFETY: `element` points to `size` freshly allocated writable bytes; `buffer` is readable.
    unsafe { core::ptr::copy_nonoverlapping(buffer.cast::<u8>(), element, size as usize) };
    let head = tree.head();
    avl::insert(&mut tree, head, parent, left, node);
    let depth = avl::depth(&tree, head, node);
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements += 1 };
    // SAFETY: caller guarantees `table` is readable.
    let old_depth = unsafe { (*table).DepthOfTree };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).DepthOfTree = old_depth.max(depth) };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = 0 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = null_mut() };
    say(true);
    element.cast()
}

/// [`RtlInsertElementGenericTableFullAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefullavl):
/// insert `buffer` using the `node_or_parent` and `search_result` obtained
/// from a prior [`RtlLookupElementGenericTableFullAvl`] call.
///
/// # Safety
/// `table` was initialised; `buffer` holds `size` bytes; `node_or_parent` and
/// `search_result` came from a matching `RtlLookupElementGenericTableFullAvl`
/// without intervening tree modifications.
pub(crate) unsafe extern "C" fn RtlInsertElementGenericTableFullAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    size: u32,
    new_element: *mut u8,
    node_or_parent: *mut c_void,
    search_result: u32,
) -> *mut c_void {
    // SAFETY: per the contract.
    let (mut tree, hint) = unsafe { Table::new(table, node_or_parent) };
    let say = |new: bool| {
        if !new_element.is_null() {
            // SAFETY: caller guarantees non-null `new_element` is writable.
            unsafe { new_element.write(u8::from(new)) };
        }
    };
    if search_result == TABLE_FOUND_NODE {
        say(false);
        return hint.elem_ptr();
    }
    let Some((node, element)) = tree.alloc_node(size) else {
        say(false);
        return null_mut();
    };
    // SAFETY: `element` points to `size` freshly allocated writable bytes; `buffer` is readable.
    unsafe { core::ptr::copy_nonoverlapping(buffer.cast::<u8>(), element, size as usize) };
    let head = tree.head();
    let (parent, left) = if search_result == TABLE_EMPTY_TREE || hint.is_null() {
        (head, false)
    } else {
        (hint, search_result == TABLE_INSERT_AS_LEFT)
    };
    avl::insert(&mut tree, head, parent, left, node);
    let depth = avl::depth(&tree, head, node);
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements += 1 };
    // SAFETY: caller guarantees `table` is readable.
    let old_depth = unsafe { (*table).DepthOfTree };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).DepthOfTree = old_depth.max(depth) };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = 0 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = null_mut() };
    say(true);
    element.cast()
}

/// [`RtlNumberGenericTableElementsAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelementsavl):
/// return the number of elements currently stored in `table`.
///
/// # Safety
/// `table` was initialised.
pub(crate) unsafe extern "system" fn RtlNumberGenericTableElementsAvl(
    table: *mut RTL_AVL_TABLE,
) -> u32 {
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
pub(crate) unsafe extern "system" fn RtlIsGenericTableEmptyAvl(table: *mut RTL_AVL_TABLE) -> u8 {
    // SAFETY: per caller contract.
    u8::from(table.is_null() || unsafe { (*table).NumberGenericTableElements == 0 })
}

/// [`RtlEnumerateGenericTableWithoutSplayingAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplayingavl):
/// stateless in-order enumeration controlled by caller-supplied `*restart_key`.
///
/// # Safety
/// `table` was initialised; `restart_key` is writable.
pub(crate) unsafe extern "system" fn RtlEnumerateGenericTableWithoutSplayingAvl(
    table: *mut RTL_AVL_TABLE,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees `table` is an initialised `RTL_AVL_TABLE`.
    let count = unsafe { (*table).NumberGenericTableElements };
    if count == 0 {
        // SAFETY: caller guarantees `restart_key` is writable.
        unsafe { restart_key.write_unaligned(null_mut()) };
        return null_mut();
    }
    // SAFETY: caller guarantees `restart_key` is readable.
    let raw_key = unsafe { restart_key.read_unaligned() };
    // SAFETY: caller guarantees `table` is initialised and `raw_key` is null or a live node in `table`.
    let (tree, prev) = unsafe { Table::new(table, raw_key) };
    let head = tree.head();
    let next = if prev.is_null() {
        avl::first(&tree, head)
    } else {
        avl::next(&tree, head, prev)
    };
    if next.is_null() {
        null_mut()
    } else {
        // SAFETY: caller guarantees `restart_key` is writable.
        unsafe { restart_key.write_unaligned(next.as_ptr()) };
        next.elem_ptr()
    }
}

/// [`RtlLookupFirstMatchingElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupfirstmatchingelementgenerictableavl):
/// locate the first in-order element comparing equal to `buffer` and return it,
/// recording the node handle in `restart_key`.
///
/// # Safety
/// `table` was initialised; `restart_key` is writable.
pub(crate) unsafe extern "C" fn RtlLookupFirstMatchingElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    if table.is_null() || restart_key.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    let (tree, _) = unsafe { Table::new(table, null_mut()) };
    let head = tree.head();
    let mut candidate = AvlNode::NULL;
    let mut at = tree.right(head);
    while !at.is_null() {
        // SAFETY: caller guarantees `buffer` is valid for `table`'s compare routine.
        match unsafe { tree.order(buffer, at) } {
            Ordering::Equal => {
                candidate = at;
                at = tree.left(at);
            }
            Ordering::Less => at = tree.left(at),
            Ordering::Greater => at = tree.right(at),
        }
    }
    // SAFETY: caller guarantees `restart_key` is writable.
    unsafe { restart_key.write_unaligned(candidate.as_ptr()) };
    if candidate.is_null() {
        null_mut()
    } else {
        candidate.elem_ptr()
    }
}

/// [`RtlLookupElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictableavl):
/// the element equal to `buffer`, or null.
///
/// # Safety
/// `table` was initialised.
pub(crate) unsafe extern "C" fn RtlLookupElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
) -> *mut c_void {
    // SAFETY: caller guarantees `table` is an initialised `RTL_AVL_TABLE`.
    let (tree, _) = unsafe { Table::new(table, null_mut()) };
    // SAFETY: caller guarantees `buffer` is valid for `table`'s compare routine.
    match unsafe { tree.search(buffer) } {
        Search::Found(at) => at.elem_ptr(),
        Search::Absent { .. } => null_mut(),
    }
}

/// [`RtlDeleteElementGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavl):
/// unlink the element equal to `buffer` and give its node to the free
/// routine. FALSE if there is none.
///
/// # Safety
/// `table` was initialised.
pub(crate) unsafe extern "C" fn RtlDeleteElementGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
) -> u8 {
    // SAFETY: per the contract.
    let (mut tree, _) = unsafe { Table::new(table, null_mut()) };
    // SAFETY: caller guarantees `buffer` is valid for `table`'s compare routine.
    let Search::Found(node) = (unsafe { tree.search(buffer) }) else {
        return 0;
    };
    let head = tree.head();
    avl::remove(&mut tree, head, node);
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements -= 1 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).DeleteCount += 1 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).RestartKey = null_mut() };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = 0 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = null_mut() };
    // SAFETY: caller guarantees `table` is readable.
    let free = unsafe { (*table).FreeRoutine };
    // SAFETY: `FreeRoutine` was installed by the caller; `node` has been unlinked from `table`.
    unsafe { free.call((table, node.as_ptr()), &Guard::Nothing) }
        .expect("an AVL table's free routine");
    1
}

/// [`RtlDeleteElementGenericTableAvlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavlex):
/// delete the node identified by `node_or_parent` (returned by
/// [`RtlLookupElementGenericTableFullAvl`]) directly without searching again.
///
/// # Safety
/// `table` was initialised and `node_or_parent` is a live node in `table`.
pub(crate) unsafe extern "C" fn RtlDeleteElementGenericTableAvlEx(
    table: *mut RTL_AVL_TABLE,
    node_or_parent: *mut c_void,
) {
    if table.is_null() || node_or_parent.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let (mut tree, node) = unsafe { Table::new(table, node_or_parent) };
    let head = tree.head();
    avl::remove(&mut tree, head, node);
    // SAFETY: caller guarantees `table` is readable.
    let count = unsafe { (*table).NumberGenericTableElements };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).NumberGenericTableElements = count.saturating_sub(1) };
    // SAFETY: caller guarantees `table` is readable.
    let deletes = unsafe { (*table).DeleteCount };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).DeleteCount = deletes.wrapping_add(1) };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).RestartKey = null_mut() };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).WhichOrderedElement = 0 };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = null_mut() };
    // SAFETY: caller guarantees `table` is readable.
    let free = unsafe { (*table).FreeRoutine };
    // SAFETY: `FreeRoutine` was installed by the caller; `node_or_parent` has been unlinked.
    unsafe { free.call((table, node_or_parent), &Guard::Nothing) }
        .expect("an AVL table's free routine");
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
pub(crate) unsafe extern "C" fn RtlLookupElementGenericTableFullAvl(
    table: *mut RTL_AVL_TABLE,
    buffer: *mut c_void,
    node_or_parent: *mut *mut c_void,
    search_result: *mut u32,
) -> *mut c_void {
    // SAFETY: per the contract.
    let (tree, _) = unsafe { Table::new(table, null_mut()) };
    let head = tree.head();
    // SAFETY: caller guarantees `table` is readable.
    let count = unsafe { (*table).NumberGenericTableElements };
    if count == 0 {
        // SAFETY: caller guarantees `node_or_parent` is writable.
        unsafe { node_or_parent.write_unaligned(null_mut()) };
        // SAFETY: caller guarantees `search_result` is writable.
        unsafe { search_result.write_unaligned(TABLE_EMPTY_TREE) };
        return null_mut();
    }
    // SAFETY: caller guarantees `buffer` is valid for `table`'s compare routine.
    let (out_node, out_res, ret) = match unsafe { tree.search(buffer) } {
        Search::Found(at) => (at.as_ptr(), TABLE_FOUND_NODE, at.elem_ptr()),
        Search::Absent { parent, left } => (
            if parent == head {
                null_mut()
            } else {
                parent.as_ptr()
            },
            if left {
                TABLE_INSERT_AS_LEFT
            } else {
                TABLE_INSERT_AS_RIGHT
            },
            null_mut(),
        ),
    };
    // SAFETY: caller guarantees `node_or_parent` is writable.
    unsafe { node_or_parent.write_unaligned(out_node) };
    // SAFETY: caller guarantees `search_result` is writable.
    unsafe { search_result.write_unaligned(out_res) };
    ret
}

/// [`RtlEnumerateGenericTableAvl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictableavl):
/// stateful in-order enumeration of `table` using `OrderedPointer`.
///
/// # Safety
/// `table` was initialized with [`RtlInitializeGenericTableAvl`].
pub(crate) unsafe extern "system" fn RtlEnumerateGenericTableAvl(
    table: *mut RTL_AVL_TABLE,
    restart: u8,
) -> *mut c_void {
    if table.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    let (tree, _) = unsafe { Table::new(table, null_mut()) };
    let head = tree.head();
    // SAFETY: caller guarantees `table` is readable.
    let count = unsafe { (*table).NumberGenericTableElements };
    if count == 0 {
        // SAFETY: caller guarantees `table` is writable.
        unsafe { (*table).OrderedPointer = null_mut() };
        return null_mut();
    }
    let ordered = tree.ordered_pointer();
    let next = if restart != 0 || ordered.is_null() {
        avl::first(&tree, head)
    } else {
        avl::next(&tree, head, ordered)
    };
    // SAFETY: caller guarantees `table` is writable.
    unsafe { (*table).OrderedPointer = next.as_ptr() };
    if next.is_null() {
        null_mut()
    } else {
        next.elem_ptr()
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
pub(crate) unsafe extern "C" fn RtlEnumerateGenericTableLikeADirectory(
    table: *mut RTL_AVL_TABLE,
    match_function: *const c_void,
    match_data: *mut c_void,
    next_flag: u32,
    restart_key: *mut *mut c_void,
    delete_count: *mut u32,
    buffer: *mut c_void,
) -> *mut c_void {
    use nk_ntabi::status::{NTSTATUS, STATUS_NO_MATCH, STATUS_SUCCESS};

    // SAFETY: caller guarantees `table` is readable.
    let count = unsafe { (*table).NumberGenericTableElements };
    if count == 0 {
        // SAFETY: caller guarantees `restart_key` is writable.
        unsafe { restart_key.write_unaligned(null_mut()) };
        return null_mut();
    }
    // SAFETY: caller guarantees `restart_key` is readable.
    let raw_key = unsafe { restart_key.read_unaligned() };
    // SAFETY: caller guarantees `table` is initialised and `raw_key` is null or a live node in `table`.
    let (tree, key) = unsafe { Table::new(table, raw_key) };
    let head = tree.head();
    // SAFETY: caller guarantees `table` is readable.
    let current_deletes = unsafe { (*table).DeleteCount };
    let same_deletes = if key.is_null() {
        false
    } else {
        // SAFETY: caller guarantees `delete_count` is readable.
        unsafe { delete_count.read_unaligned() == current_deletes }
    };
    let mut node = if same_deletes {
        if next_flag != 0 {
            avl::next(&tree, head, key)
        } else {
            key
        }
    } else if !buffer.is_null() {
        // Find the first node >= `buffer` (or strictly > `buffer` when
        // `next_flag != 0` or resuming after a deletion).
        let strictly_greater = next_flag != 0 || !key.is_null();
        let mut candidate = AvlNode::NULL;
        let mut at = tree.right(head);
        while !at.is_null() {
            // SAFETY: caller guarantees `buffer` is valid for `table`'s compare routine.
            match unsafe { tree.order(buffer, at) } {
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

    while !node.is_null() {
        let elem = node.elem_ptr();
        if let Some(m) = match_addr {
            // SAFETY: caller guarantees non-null `match_function` is a valid `PRTL_AVL_MATCH_FUNCTION`.
            let raw_st = unsafe {
                seh::call(
                    m,
                    [table.addr(), elem.addr(), match_data.addr(), 0],
                    &Guard::Nothing,
                )
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "NTSTATUS return value is in the low 32 bits of the C-ABI return register"
            )]
            let st = raw_st as NTSTATUS;
            if st == STATUS_NO_MATCH {
                node = avl::next(&tree, head, node);
                continue;
            }
            // SAFETY: caller guarantees `restart_key` is writable.
            unsafe { restart_key.write_unaligned(node.as_ptr()) };
            // SAFETY: caller guarantees `delete_count` is writable.
            unsafe { delete_count.write_unaligned(current_deletes) };
            return if st == STATUS_SUCCESS {
                elem
            } else {
                null_mut()
            };
        }
        // SAFETY: caller guarantees `restart_key` is writable.
        unsafe { restart_key.write_unaligned(node.as_ptr()) };
        // SAFETY: caller guarantees `delete_count` is writable.
        unsafe { delete_count.write_unaligned(current_deletes) };
        return elem;
    }
    // SAFETY: caller guarantees `restart_key` is writable.
    unsafe { restart_key.write_unaligned(null_mut()) };
    null_mut()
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
pub(crate) unsafe extern "C" fn RtlAvlInsertNodeEx(
    tree: *mut RTL_AVL_TREE,
    parent: *mut RTL_BALANCED_NODE,
    right: u8,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let (mut t, node_id, parent_id) = unsafe { BalancedTree::new(tree, node, parent) };
    let left = !parent.is_null() && right == 0;
    avl::insert(&mut t, BalancedNode::HEAD, parent_id, left, node_id);
}

/// `RtlAvlRemoveNode`: remove `node` from `tree` and rebalance.
///
/// # Safety
/// `tree` is a live `RTL_AVL_TREE` containing `node`.
pub(crate) unsafe extern "C" fn RtlAvlRemoveNode(
    tree: *mut RTL_AVL_TREE,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let (mut t, node_id, _) = unsafe { BalancedTree::new(tree, node, null_mut()) };
    avl::remove(&mut t, BalancedNode::HEAD, node_id);
}

/// [`RtlRbInsertNodeEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// insert `node` as the left (`right == 0`) or right (`right != 0`) child of
/// `parent` (or as root when `parent` is null) in `tree`, updating `Min` and
/// rebalancing the Red-Black tree.
///
/// # Safety
/// `tree` and `node` are valid writable pointers; `parent` is null or a node in `tree`.
pub(crate) unsafe extern "C" fn RtlRbInsertNodeEx(
    tree: *mut RTL_RB_TREE,
    parent: *mut RTL_BALANCED_NODE,
    right: u8,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let (mut t, node_id, parent_id) = unsafe { RawRbTree::new(tree, node, parent) };
    rb::insert(&mut t, parent_id, right != 0, node_id);
}

/// [`RtlRbRemoveNode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// remove `node` from `tree`, updating `Min` and rebalancing the Red-Black tree.
///
/// # Safety
/// `tree` is a live `RTL_RB_TREE` containing `node`.
pub(crate) unsafe extern "C" fn RtlRbRemoveNode(
    tree: *mut RTL_RB_TREE,
    node: *mut RTL_BALANCED_NODE,
) {
    if tree.is_null() || node.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let (mut t, node_id, _) = unsafe { RawRbTree::new(tree, node, null_mut()) };
    rb::remove(&mut t, node_id);
}
