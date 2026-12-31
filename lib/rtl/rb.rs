//! Pure intrusive Red-Black tree balancing for Windows `RTL_RB_TREE`
//! (`RtlRbInsertNodeEx` / `RtlRbRemoveNode`).
//!
//! Node handles are non-zero `usize` values; `0` is null. Color is a single
//! bit (`true` = Red, `false` = Black), matching `_RTL_BALANCED_NODE::Red`
//! (bit 0 of `ParentValue`).

/// Storage operations on an intrusive Red-Black tree.
pub trait RbTree {
    /// Opaque handle naming a node of the tree (plus [`Self::NULL`]).
    type Node: Copy + PartialEq;
    /// Sentinel representing "no node".
    const NULL: Self::Node;

    fn root(&self) -> Self::Node;
    fn set_root(&mut self, node: Self::Node);
    fn min(&self) -> Self::Node;
    fn set_min(&mut self, node: Self::Node);
    fn left(&self, node: Self::Node) -> Self::Node;
    fn set_left(&mut self, node: Self::Node, child: Self::Node);
    fn right(&self, node: Self::Node) -> Self::Node;
    fn set_right(&mut self, node: Self::Node, child: Self::Node);
    fn parent(&self, node: Self::Node) -> Self::Node;
    fn set_parent(&mut self, node: Self::Node, parent: Self::Node);
    fn is_red(&self, node: Self::Node) -> bool;
    fn set_red(&mut self, node: Self::Node, red: bool);
}

fn child<T: RbTree>(t: &T, node: T::Node, right: bool) -> T::Node {
    if right { t.right(node) } else { t.left(node) }
}

fn set_child<T: RbTree>(t: &mut T, node: T::Node, right: bool, c: T::Node) {
    if right {
        t.set_right(node, c);
    } else {
        t.set_left(node, c);
    }
}

fn rotate<T: RbTree>(t: &mut T, x: T::Node, dir_right: bool) {
    // `dir_right == false`: left-rotate (`y = x.right`);
    // `dir_right == true`: right-rotate (`y = x.left`).
    let y = child(t, x, !dir_right);
    if y == T::NULL {
        return;
    }
    let b = child(t, y, dir_right);
    set_child(t, x, !dir_right, b);
    if b != T::NULL {
        t.set_parent(b, x);
    }
    let p = t.parent(x);
    t.set_parent(y, p);
    if p == T::NULL {
        t.set_root(y);
    } else if t.left(p) == x {
        t.set_left(p, y);
    } else {
        t.set_right(p, y);
    }
    set_child(t, y, dir_right, x);
    t.set_parent(x, y);
}

/// `RtlRbReplaceNode`: put `new`, which is in no tree, where `old` is.
pub fn replace<T: RbTree>(t: &mut T, old: T::Node, new: T::Node) {
    let (parent, left, right) = (t.parent(old), t.left(old), t.right(old));
    let red = t.is_red(old);
    t.set_left(new, left);
    t.set_right(new, right);
    t.set_parent(new, parent);
    t.set_red(new, red);
    for child in [left, right] {
        if child != T::NULL {
            t.set_parent(child, new);
        }
    }
    if parent == T::NULL {
        t.set_root(new);
    } else {
        let is_right = t.right(parent) == old;
        set_child(t, parent, is_right, new);
    }
    if t.min() == old {
        t.set_min(new);
    }
}

/// Insert `node` as the left (`right == false`) or right (`right == true`)
/// child of `parent` (or as root when `parent == T::NULL`), update `Min`, and
/// restore Red-Black invariants.
pub fn insert<T: RbTree>(t: &mut T, parent: T::Node, right: bool, node: T::Node) {
    t.set_left(node, T::NULL);
    t.set_right(node, T::NULL);
    t.set_parent(node, parent);
    t.set_red(node, true);

    if parent == T::NULL {
        t.set_root(node);
        t.set_min(node);
        t.set_red(node, false);
        return;
    }

    set_child(t, parent, right, node);
    if !right && t.min() == parent {
        t.set_min(node);
    }

    let mut x = node;
    loop {
        let p = t.parent(x);
        if p == T::NULL || !t.is_red(p) {
            break;
        }
        let g = t.parent(p);
        if g == T::NULL {
            t.set_red(p, false);
            break;
        }
        let p_is_right = t.right(g) == p;
        let u = child(t, g, !p_is_right);
        if u != T::NULL && t.is_red(u) {
            t.set_red(p, false);
            t.set_red(u, false);
            t.set_red(g, true);
            x = g;
            continue;
        }
        if child(t, p, !p_is_right) == x {
            rotate(t, p, p_is_right);
            x = p;
        }
        let p = t.parent(x);
        let g = t.parent(p);
        t.set_red(p, false);
        t.set_red(g, true);
        rotate(t, g, !p_is_right);
        break;
    }
    let root = t.root();
    if root != T::NULL {
        t.set_red(root, false);
    }
}

fn leftmost<T: RbTree>(t: &T, mut n: T::Node) -> T::Node {
    while n != T::NULL {
        let l = t.left(n);
        if l == T::NULL {
            break;
        }
        n = l;
    }
    n
}

fn transplant<T: RbTree>(t: &mut T, u: T::Node, v: T::Node) {
    let p = t.parent(u);
    if p == T::NULL {
        t.set_root(v);
    } else if t.left(p) == u {
        t.set_left(p, v);
    } else {
        t.set_right(p, v);
    }
    if v != T::NULL {
        t.set_parent(v, p);
    }
}

/// Remove `node` from `t`, update `Min`, and restore Red-Black invariants.
pub fn remove<T: RbTree>(t: &mut T, node: T::Node) {
    if node == T::NULL {
        return;
    }
    let was_min = t.min() == node;
    let l = t.left(node);
    let r = t.right(node);

    let (mut y_orig_red, fix_node, fix_parent) = if l == T::NULL {
        let p = t.parent(node);
        let red = t.is_red(node);
        transplant(t, node, r);
        (red, r, p)
    } else if r == T::NULL {
        let p = t.parent(node);
        let red = t.is_red(node);
        transplant(t, node, l);
        (red, l, p)
    } else {
        let y = leftmost(t, r);
        let red = t.is_red(y);
        let x = t.right(y);
        let fp = if t.parent(y) == node {
            if x != T::NULL {
                t.set_parent(x, y);
            }
            y
        } else {
            let yp = t.parent(y);
            transplant(t, y, x);
            t.set_right(y, r);
            t.set_parent(r, y);
            yp
        };
        transplant(t, node, y);
        t.set_left(y, l);
        t.set_parent(l, y);
        t.set_red(y, t.is_red(node));
        (red, x, fp)
    };

    t.set_left(node, T::NULL);
    t.set_right(node, T::NULL);
    t.set_parent(node, T::NULL);
    t.set_red(node, false);

    if was_min {
        let root = t.root();
        t.set_min(leftmost(t, root));
    }

    if !y_orig_red {
        let mut x = fix_node;
        let mut p = fix_parent;
        while x != t.root() && (x == T::NULL || !t.is_red(x)) {
            if p == T::NULL {
                break;
            }
            let x_is_left = t.left(p) == x;
            let mut w = child(t, p, x_is_left);
            if w != T::NULL && t.is_red(w) {
                t.set_red(w, false);
                t.set_red(p, true);
                rotate(t, p, !x_is_left);
                w = child(t, p, x_is_left);
            }
            if w == T::NULL {
                x = p;
                p = t.parent(x);
                continue;
            }
            let wl = child(t, w, !x_is_left);
            let wr = child(t, w, x_is_left);
            if (wl == T::NULL || !t.is_red(wl)) && (wr == T::NULL || !t.is_red(wr)) {
                t.set_red(w, true);
                x = p;
                p = t.parent(x);
            } else {
                if wr == T::NULL || !t.is_red(wr) {
                    if wl != T::NULL {
                        t.set_red(wl, false);
                    }
                    t.set_red(w, true);
                    rotate(t, w, x_is_left);
                    w = child(t, p, x_is_left);
                }
                if w != T::NULL {
                    t.set_red(w, t.is_red(p));
                    let far = child(t, w, x_is_left);
                    if far != T::NULL {
                        t.set_red(far, false);
                    }
                }
                t.set_red(p, false);
                rotate(t, p, !x_is_left);
                x = t.root();
                break;
            }
        }
        if x != T::NULL {
            t.set_red(x, false);
        }
        y_orig_red = true;
    }
    let _ = y_orig_red;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[derive(Default, Clone)]
    struct Node {
        key: i32,
        left: usize,
        right: usize,
        parent: usize,
        red: bool,
    }

    struct MemTree {
        nodes: Vec<Node>, // 1-based indexing; slot 0 unused
        root: usize,
        min: usize,
    }

    impl MemTree {
        fn new() -> Self {
            Self {
                nodes: alloc::vec![Node::default()],
                root: 0,
                min: 0,
            }
        }

        fn insert_key(&mut self, key: i32) -> usize {
            let id = self.nodes.len();
            self.nodes.push(Node {
                key,
                ..Node::default()
            });
            let mut cur = self.root;
            let mut parent = 0;
            let mut right = false;
            while cur != 0 {
                parent = cur;
                if key < self.nodes[cur].key {
                    right = false;
                    cur = self.nodes[cur].left;
                } else {
                    right = true;
                    cur = self.nodes[cur].right;
                }
            }
            insert(self, parent, right, id);
            self.verify();
            id
        }

        fn inorder(&self, n: usize, out: &mut Vec<i32>) {
            if n == 0 {
                return;
            }
            self.inorder(self.nodes[n].left, out);
            out.push(self.nodes[n].key);
            self.inorder(self.nodes[n].right, out);
        }

        fn check_rb(&self, n: usize) -> usize {
            if n == 0 {
                return 1;
            }
            let l = self.nodes[n].left;
            let r = self.nodes[n].right;
            if l != 0 {
                assert_eq!(self.nodes[l].parent, n);
                assert!(!(self.nodes[n].red && self.nodes[l].red));
            }
            if r != 0 {
                assert_eq!(self.nodes[r].parent, n);
                assert!(!(self.nodes[n].red && self.nodes[r].red));
            }
            let bl = self.check_rb(l);
            let br = self.check_rb(r);
            assert_eq!(bl, br, "black height mismatch at node {n}");
            bl + usize::from(!self.nodes[n].red)
        }

        fn verify(&self) {
            if self.root == 0 {
                assert_eq!(self.min, 0);
                return;
            }
            assert!(!self.nodes[self.root].red);
            assert_eq!(self.nodes[self.root].parent, 0);
            self.check_rb(self.root);
            assert_eq!(self.min, leftmost(self, self.root));
        }
    }

    impl RbTree for MemTree {
        type Node = usize;
        const NULL: usize = 0;

        fn root(&self) -> usize {
            self.root
        }
        fn set_root(&mut self, node: usize) {
            self.root = node;
        }
        fn min(&self) -> usize {
            self.min
        }
        fn set_min(&mut self, node: usize) {
            self.min = node;
        }
        fn left(&self, node: usize) -> usize {
            self.nodes[node].left
        }
        fn set_left(&mut self, node: usize, child: usize) {
            self.nodes[node].left = child;
        }
        fn right(&self, node: usize) -> usize {
            self.nodes[node].right
        }
        fn set_right(&mut self, node: usize, child: usize) {
            self.nodes[node].right = child;
        }
        fn parent(&self, node: usize) -> usize {
            self.nodes[node].parent
        }
        fn set_parent(&mut self, node: usize, parent: usize) {
            self.nodes[node].parent = parent;
        }
        fn is_red(&self, node: usize) -> bool {
            self.nodes[node].red
        }
        fn set_red(&mut self, node: usize, red: bool) {
            self.nodes[node].red = red;
        }
    }

    #[test]
    fn a_replaced_node_leaves_its_place_to_the_new_one() {
        let mut t = MemTree::new();
        let ids: Vec<usize> = [5, 2, 8, 1, 3, 7, 9, 4].map(|key| t.insert_key(key)).into();
        for old in ids {
            let new = t.nodes.len();
            let key = t.nodes[old].key;
            t.nodes.push(Node {
                key,
                ..Node::default()
            });
            replace(&mut t, old, new);
            // The walk below would show it, were it still reached.
            t.nodes[old].key = 99;
            t.verify();
            let mut keys = Vec::new();
            t.inorder(t.root, &mut keys);
            assert_eq!(keys, [1, 2, 3, 4, 5, 7, 8, 9]);
        }
    }

    #[test]
    fn rb_insert_remove_preserves_order_min_and_invariants() {
        let mut t = MemTree::new();
        let mut ids = Vec::new();
        // Mix ascending, descending, and pseudo-random keys to hit every rotation case.
        let mut x = 13u32;
        for i in 0..64 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let k = ((x >> 16) as i32) ^ (i * 7);
            ids.push((k, t.insert_key(k)));
        }
        let mut got = Vec::new();
        t.inorder(t.root, &mut got);
        let mut want: Vec<i32> = ids.iter().map(|&(k, _)| k).collect();
        want.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(t.nodes[t.min].key, want[0]);

        // Delete in interleaved order including min, root, internal, and leaf nodes.
        for &(k, id) in ids.iter().rev() {
            remove(&mut t, id);
            t.verify();
            let pos = want.iter().position(|&v| v == k).unwrap();
            want.remove(pos);
            got.clear();
            t.inorder(t.root, &mut got);
            assert_eq!(got, want);
        }
        assert_eq!(t.root, 0);
        assert_eq!(t.min, 0);
    }
}
