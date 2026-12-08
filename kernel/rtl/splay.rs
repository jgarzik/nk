//! Splay trees in a driver's memory: `RtlSplay` and `RtlDelete`, over
//! the rules of `nk_rtl::splay`.

#![allow(non_snake_case)]

use nk_ntabi::rtl::RTL_SPLAY_LINKS;
use nk_rtl::splay;

mod adapter {
    use core::mem::offset_of;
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
    }

    /// The links of the nodes of one driver's tree, read and written in
    /// place.
    ///
    /// # Invariants
    /// Every non-null `SplayNode` reachable from the root handed to
    /// [`Tree::new`] points to a live, writable `RTL_SPLAY_LINKS` exclusively
    /// accessed by the caller for the duration of this adapter.
    pub(super) struct Tree(());

    impl Tree {
        /// # Safety
        /// `links` and every node reached through its links are the driver's
        /// valid `RTL_SPLAY_LINKS`, which nothing else changes while the tree
        /// is in use.
        pub(super) unsafe fn new(links: *mut RTL_SPLAY_LINKS) -> (Self, SplayNode) {
            (Tree(()), SplayNode(links))
        }
    }

    impl Links for Tree {
        type Node = SplayNode;
        const NULL: SplayNode = SplayNode(null_mut());
        fn parent(&self, n: SplayNode) -> SplayNode {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, Parent))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live tree node.
            SplayNode(unsafe { slot.read_unaligned() })
        }
        fn left(&self, n: SplayNode) -> SplayNode {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, LeftChild))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live tree node.
            SplayNode(unsafe { slot.read_unaligned() })
        }
        fn right(&self, n: SplayNode) -> SplayNode {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, RightChild))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live tree node.
            SplayNode(unsafe { slot.read_unaligned() })
        }
        fn set_parent(&mut self, n: SplayNode, to: SplayNode) {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, Parent))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live writable tree node.
            unsafe { slot.write_unaligned(to.0) }
        }
        fn set_left(&mut self, n: SplayNode, to: SplayNode) {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, LeftChild))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live writable tree node.
            unsafe { slot.write_unaligned(to.0) }
        }
        fn set_right(&mut self, n: SplayNode, to: SplayNode) {
            let slot =
                n.0.wrapping_byte_add(offset_of!(RTL_SPLAY_LINKS, RightChild))
                    .cast::<*mut RTL_SPLAY_LINKS>();
            // SAFETY: `Tree::new`'s contract guarantees `n` is a live writable tree node.
            unsafe { slot.write_unaligned(to.0) }
        }
    }
}

use adapter::Tree;

type Node = *mut RTL_SPLAY_LINKS;

/// [`RtlSplay`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlsplay):
/// make `links` the root of its tree; returns it.
///
/// # Safety
/// `links` is a node of a well-formed tree the caller holds.
pub(crate) unsafe extern "C" fn RtlSplay(links: Node) -> Node {
    // SAFETY: per the contract.
    let (mut tree, node) = unsafe { Tree::new(links) };
    splay::splay(&mut tree, node).as_ptr()
}

/// [`RtlDelete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldelete):
/// take `links` out of its tree; returns the new root, null if the tree
/// is empty.
///
/// # Safety
/// As [`RtlSplay`].
pub(crate) unsafe extern "C" fn RtlDelete(links: Node) -> Node {
    // SAFETY: per the contract.
    let (mut tree, node) = unsafe { Tree::new(links) };
    splay::delete(&mut tree, node).as_ptr()
}

/// [`RtlDeleteNoSplay`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeletenosplay):
/// unlink `links` without splaying, updating `*root` if `links` was the root.
///
/// # Safety
/// `links` is a node of a well-formed tree rooted at `*root`.
pub(crate) unsafe extern "C" fn RtlDeleteNoSplay(links: Node, root: *mut Node) {
    // SAFETY: per the contract.
    let (mut tree, node) = unsafe { Tree::new(links) };
    if let Some(new_root) = splay::delete_no_splay(&mut tree, node)
        && !root.is_null()
    {
        // SAFETY: per the contract.
        unsafe { root.write_unaligned(new_root.as_ptr()) };
    }
}
