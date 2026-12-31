//! The [AVL generic table](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl).
//!
//! Everything is the driver's: the table header, the nodes its allocate
//! routine returns (each an `RTL_BALANCED_LINKS` with the element after
//! it) and the order its compare routine defines. The kernel only links
//! nodes, through raw reads and writes of the driver's memory; the
//! balancing is `crate::lib::rtl::avl`. The caller serialises the calls on one
//! table and calls at the IRQL its own routines allow, as on Windows.

#![allow(non_snake_case)]

pub(super) use core::mem::size_of;
pub(super) use nk_ntabi::rtl::*;

/// Bytes of a node before the driver's element.
const HEADER: usize = size_of::<RTL_BALANCED_LINKS>();

pub(super) mod adapter {
    use core::cmp::Ordering;
    use core::ffi::c_void;
    use core::mem::offset_of;

    use crate::kcore::seh::{DriverCall, Guard};
    use crate::lib::rtl::avl::{self, Links, Search};
    use crate::lib::rtl::rb::RbTree;
    use nk_ntabi::rtl::{
        GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_AVL_TABLE, RTL_AVL_TREE, RTL_BALANCED_LINKS,
        RTL_BALANCED_NODE, RTL_RB_TREE,
    };

    use super::{BALANCED_HEAD, HEADER};

    /// Opaque handle to a validated `RTL_BALANCED_LINKS` node inside a [`Table`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::rtl) struct AvlNode(*mut RTL_BALANCED_LINKS);

    impl AvlNode {
        pub(in crate::rtl) const NULL: Self = Self(core::ptr::null_mut());

        pub(in crate::rtl) fn is_null(self) -> bool {
            self.0.is_null()
        }

        pub(in crate::rtl) fn as_ptr(self) -> *mut c_void {
            self.0.cast()
        }

        pub(in crate::rtl) fn elem_ptr(self) -> *mut c_void {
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
    pub(in crate::rtl) struct Table(*mut RTL_AVL_TABLE);

    impl Table {
        /// # Safety
        /// `table` must point to an initialised `RTL_AVL_TABLE` whose nodes
        /// remain live and writable for the duration of this adapter.
        /// `cursor`, when non-null, must point to a live `RTL_BALANCED_LINKS`
        /// node belonging to `table`.
        pub(in crate::rtl) unsafe fn new(
            table: *mut RTL_AVL_TABLE,
            cursor: *mut c_void,
        ) -> (Self, AvlNode) {
            (Self(table), AvlNode(cursor.cast()))
        }

        pub(in crate::rtl) fn head(&self) -> AvlNode {
            AvlNode(
                self.0
                    .wrapping_byte_add(offset_of!(RTL_AVL_TABLE, BalancedRoot))
                    .cast(),
            )
        }

        pub(in crate::rtl) fn ordered_pointer(&self) -> AvlNode {
            // SAFETY: `Table::new` guarantees `self.0` is a live `RTL_AVL_TABLE`.
            AvlNode(unsafe { (*self.0).OrderedPointer.cast() })
        }

        /// Allocate a fresh node using `table`'s `AllocateRoutine`, returning
        /// its opaque [`AvlNode`] handle and element payload pointer.
        pub(in crate::rtl) fn alloc_node(&self, size: u32) -> Option<(AvlNode, *mut u8)> {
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
        pub(in crate::rtl) unsafe fn order(&self, buffer: *mut c_void, at: AvlNode) -> Ordering {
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
        pub(in crate::rtl) unsafe fn search(&self, buffer: *mut c_void) -> Search<AvlNode> {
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
    pub(in crate::rtl) struct BalancedNode(usize);

    impl BalancedNode {
        pub(in crate::rtl) const HEAD: Self = Self(BALANCED_HEAD);
    }

    /// Adapter over an intrusive `RTL_AVL_TREE` (`RTL_BALANCED_NODE`).
    /// Constructible only via `unsafe fn new`.
    ///
    /// # Invariants
    /// `self.0` points to a live `RTL_AVL_TREE` whose reachable nodes remain
    /// live and writable for the duration of this adapter.
    pub(in crate::rtl) struct BalancedTree(*mut RTL_AVL_TREE);

    impl BalancedTree {
        /// # Safety
        /// `tree` must point to a live `RTL_AVL_TREE` whose reachable nodes
        /// are live and writable for the duration of this adapter. `node` is a
        /// live `RTL_BALANCED_NODE`; `parent` is null or a live node in `tree`.
        pub(in crate::rtl) unsafe fn new(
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
    pub(in crate::rtl) struct RbNode(usize);

    /// Adapter for Windows' intrusive `RTL_RB_TREE` (`RtlRbInsertNodeEx` /
    /// `RtlRbRemoveNode`), supporting both unencoded and XOR-encoded (`Min & 1`)
    /// link pointers.
    ///
    /// # Invariants
    /// `self.tree` points to an initialised `RTL_RB_TREE` whose reachable nodes
    /// remain live and writable for the duration of this adapter.
    pub(in crate::rtl) struct RawRbTree {
        tree: *mut RTL_RB_TREE,
        encoded: bool,
    }

    impl RawRbTree {
        /// # Safety
        /// `tree` points to an initialized `RTL_RB_TREE`; `node` is a valid
        /// writable `RTL_BALANCED_NODE`; `parent` is null or a live node in `tree`.
        pub(in crate::rtl) unsafe fn new(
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

pub(super) const TABLE_EMPTY_TREE: u32 = 0;
pub(super) const TABLE_FOUND_NODE: u32 = 1;
pub(super) const TABLE_INSERT_AS_LEFT: u32 = 2;
pub(super) const TABLE_INSERT_AS_RIGHT: u32 = 3;

/// Virtual dummy-head token for [`BalancedTree`] (never collides with an
/// 8-byte-aligned `RTL_BALANCED_NODE`).
const BALANCED_HEAD: usize = 1;
