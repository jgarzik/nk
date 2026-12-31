//! WDK driver DDI exports extracted from `kernel/rtl/splay.rs`.

#![allow(non_snake_case)]

use super::super::splay::*;
use crate::lib::rtl::splay;
use adapter::Tree;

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

/// [`RtlRealSuccessor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealsuccessor):
/// the node after `links` in order, or null.
///
/// # Safety
/// As [`RtlSplay`].
pub(crate) unsafe extern "C" fn RtlRealSuccessor(links: Node) -> Node {
    // SAFETY: per the contract.
    let (tree, node) = unsafe { Tree::new(links) };
    splay::successor(&tree, node).as_ptr()
}

/// [`RtlRealPredecessor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrealpredecessor):
/// the node before `links` in order, or null.
///
/// # Safety
/// As [`RtlSplay`].
pub(crate) unsafe extern "C" fn RtlRealPredecessor(links: Node) -> Node {
    // SAFETY: per the contract.
    let (tree, node) = unsafe { Tree::new(links) };
    splay::predecessor(&tree, node).as_ptr()
}
