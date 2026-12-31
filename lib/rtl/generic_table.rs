//! Pure splay-tree generic table logic (`RTL_GENERIC_TABLE`).
//!
//! Operates through [`Store`] so the kernel binds it directly to caller-owned
//! `RTL_GENERIC_TABLE` / `EntryHeader` nodes while host unit tests run against
//! an in-memory arena.

use crate::lib::rtl::splay::{self, Links};
use core::cmp::Ordering;

/// Search outcome for inserting/looking up a key in a splay tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search<N> {
    Empty,
    Found(N),
    InsertLeft(N),
    InsertRight(N),
}

/// Find `key` (via `cmp(node)` returning `Ordering::Less` when key < node,
/// `Greater` when key > node, `Equal` when matched) starting from `root`.
pub fn find_node<L: Links>(
    tree: &L,
    root: L::Node,
    mut cmp: impl FnMut(L::Node) -> Ordering,
) -> Search<L::Node> {
    if root == L::NULL {
        return Search::Empty;
    }
    let mut node = root;
    loop {
        match cmp(node) {
            Ordering::Less => {
                let left = tree.left(node);
                if left == L::NULL {
                    return Search::InsertLeft(node);
                }
                node = left;
            }
            Ordering::Greater => {
                let right = tree.right(node);
                if right == L::NULL {
                    return Search::InsertRight(node);
                }
                node = right;
            }
            Ordering::Equal => return Search::Found(node),
        }
    }
}

/// Attach a fresh isolated `node` (whose children are `NULL` and parent is self)
/// according to `pos` from [`find_node`], and splay it to the root.
pub fn link_and_splay<L: Links>(tree: &mut L, pos: Search<L::Node>, node: L::Node) -> L::Node {
    tree.set_left(node, L::NULL);
    tree.set_right(node, L::NULL);
    tree.set_parent(node, node);
    match pos {
        Search::Empty => node,
        Search::InsertLeft(parent) => {
            tree.set_left(parent, node);
            tree.set_parent(node, parent);
            splay::splay(tree, node)
        }
        Search::InsertRight(parent) => {
            tree.set_right(parent, node);
            tree.set_parent(node, parent);
            splay::splay(tree, node)
        }
        Search::Found(existing) => splay::splay(tree, existing),
    }
}

/// In-order successor without modifying the tree (`RtlEnumerateGenericTableWithoutSplaying`).
/// Pass `prev == L::NULL` to start at the minimum element.
pub fn next_in_order<L: Links>(tree: &L, root: L::Node, prev: L::Node) -> L::Node {
    if root == L::NULL {
        return L::NULL;
    }
    if prev == L::NULL {
        let mut n = root;
        while tree.left(n) != L::NULL {
            n = tree.left(n);
        }
        return n;
    }
    let right = tree.right(prev);
    if right != L::NULL {
        let mut n = right;
        while tree.left(n) != L::NULL {
            n = tree.left(n);
        }
        return n;
    }
    let mut cur = prev;
    loop {
        let parent = tree.parent(cur);
        if parent == L::NULL || parent == cur {
            return L::NULL;
        }
        if tree.left(parent) == cur {
            return parent;
        }
        cur = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[derive(Clone, Copy)]
    struct Node {
        key: i32,
        parent: usize,
        left: usize,
        right: usize,
    }

    struct Arena {
        nodes: Vec<Node>,
    }

    impl Arena {
        fn new() -> Self {
            Self { nodes: Vec::new() }
        }
        fn push(&mut self, key: i32) -> usize {
            let idx = self.nodes.len();
            self.nodes.push(Node {
                key,
                parent: idx,
                left: usize::MAX,
                right: usize::MAX,
            });
            idx
        }
    }

    impl Links for Arena {
        type Node = usize;
        const NULL: usize = usize::MAX;
        fn parent(&self, n: usize) -> usize {
            self.nodes[n].parent
        }
        fn left(&self, n: usize) -> usize {
            self.nodes[n].left
        }
        fn right(&self, n: usize) -> usize {
            self.nodes[n].right
        }
        fn set_parent(&mut self, n: usize, to: usize) {
            self.nodes[n].parent = to;
        }
        fn set_left(&mut self, n: usize, to: usize) {
            self.nodes[n].left = to;
        }
        fn set_right(&mut self, n: usize, to: usize) {
            self.nodes[n].right = to;
        }
    }

    #[test]
    fn insert_lookup_enumerate_and_delete_preserve_sorted_order() {
        let mut arena = Arena::new();
        let mut root = Arena::NULL;
        let keys = [50, 20, 70, 10, 30, 60, 80, 25, 35];
        for &k in &keys {
            let pos = find_node(&arena, root, |n| k.cmp(&arena.nodes[n].key));
            assert!(!matches!(pos, Search::Found(_)));
            let idx = arena.push(k);
            root = link_and_splay(&mut arena, pos, idx);
        }
        // Duplicate lookup finds existing node and splays it to root.
        let pos = find_node(&arena, root, |n| 30.cmp(&arena.nodes[n].key));
        let Search::Found(found) = pos else {
            panic!("expected 30");
        };
        assert_eq!(arena.nodes[found].key, 30);
        root = splay::splay(&mut arena, found);
        assert_eq!(root, found);

        // In-order enumeration visits every element in ascending order without splaying.
        let mut cur = Arena::NULL;
        let mut out = Vec::new();
        loop {
            cur = next_in_order(&arena, root, cur);
            if cur == Arena::NULL {
                break;
            }
            out.push(arena.nodes[cur].key);
        }
        assert_eq!(out, [10, 20, 25, 30, 35, 50, 60, 70, 80]);

        // Delete interior/root/leaf nodes and re-check in-order traversal.
        for del_k in [30, 10, 80, 50] {
            let Search::Found(n) = find_node(&arena, root, |n| del_k.cmp(&arena.nodes[n].key))
            else {
                panic!("missing {del_k}");
            };
            root = splay::delete(&mut arena, n);
        }
        let mut cur = Arena::NULL;
        let mut rem = Vec::new();
        loop {
            cur = next_in_order(&arena, root, cur);
            if cur == Arena::NULL {
                break;
            }
            rem.push(arena.nodes[cur].key);
        }
        assert_eq!(rem, [20, 25, 35, 60, 70]);
    }
}
