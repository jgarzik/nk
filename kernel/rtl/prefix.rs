//! The Unicode prefix table. The table, its entries and the names they
//! point to are the driver's memory, laid out as `ntifs.h` declares
//! them; the algorithm is `crate::lib::rtl::prefix`, which is handed the
//! driver's fields to read and write through raw pointers ([`Driver`]).
//! Nothing is kept here, and the caller serialises the calls on one
//! table, as on Windows.

#![allow(non_snake_case)]

use super::string::Wide;
use crate::lib::rtl::Text;
use crate::lib::rtl::prefix::Nodes;
pub(super) use core::mem::offset_of;
use nk_ntabi::rtl::{RTL_SPLAY_LINKS, UNICODE_PREFIX_TABLE, UNICODE_PREFIX_TABLE_ENTRY};

impl Text for Wide<'_> {
    fn length(&self) -> usize {
        self.len()
    }
    fn unit(&self, at: usize) -> u16 {
        Wide::unit(self, at)
    }
}

type Entry = *mut UNICODE_PREFIX_TABLE_ENTRY;

/// A driver's table. A node is the address of the table or of an
/// entry: the table's first three fields lie where an entry's do
/// (`nk_ntabi::rtl` asserts it) and are reached as an entry's.
pub(super) struct Driver<'a>(*mut UNICODE_PREFIX_TABLE, core::marker::PhantomData<&'a ()>);

impl<'a> Driver<'a> {
    /// # Safety
    /// `table` is a prefix table, and it and every entry linked into
    /// it, with the name each points to, are valid for `'a`; so is any
    /// entry handed to the algorithm with it.
    pub(super) unsafe fn of(table: *mut UNICODE_PREFIX_TABLE) -> Self {
        Self(table, core::marker::PhantomData)
    }
}

/// The entry a link points into, if any: links point at `Links`.
macro_rules! linked {
    ($links:expr) => {{
        let links: *mut RTL_SPLAY_LINKS = $links;
        (!links.is_null()).then(|| {
            links
                .wrapping_byte_sub(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, Links))
                .cast::<UNICODE_PREFIX_TABLE_ENTRY>()
        })
    }};
}

/// The link that points at `entry`; null for none.
fn link(entry: Option<Entry>) -> *mut RTL_SPLAY_LINKS {
    entry.map_or(core::ptr::null_mut(), |entry| {
        entry
            .wrapping_byte_add(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, Links))
            .cast()
    })
}

/// Read or write one field of a driver's entry. The entries are the
/// driver's memory: no reference is formed, and a driver may pack them,
/// so nothing assumes alignment.
macro_rules! field {
    ($node:expr, $($field:ident).+) => {
        // SAFETY: the contract of `Driver::of`, or of the export using
        // the field itself.
        unsafe { (&raw const (*$node).$($field).+).read_unaligned() }
    };
    ($node:expr, $($field:ident).+ = $value:expr) => {
        // SAFETY: as above.
        unsafe { (&raw mut (*$node).$($field).+).write_unaligned($value) }
    };
}
pub(super) use field;

impl<'a> Nodes for Driver<'a> {
    type Node = Entry;
    type Name = Wide<'a>;

    fn table(&self) -> Entry {
        self.0.cast()
    }
    fn kind(&self, node: Entry) -> i16 {
        field!(node, NodeTypeCode)
    }
    fn set_kind(&mut self, node: Entry, kind: i16) {
        field!(node, NodeTypeCode = kind);
    }
    fn name_length(&self, node: Entry) -> i16 {
        field!(node, NameLength)
    }
    fn set_name_length(&mut self, node: Entry, length: i16) {
        field!(node, NameLength = length);
    }
    fn next_tree(&self, node: Entry) -> Option<Entry> {
        let next = field!(node, NextPrefixTree);
        (!next.is_null()).then_some(next)
    }
    fn set_next_tree(&mut self, node: Entry, next: Option<Entry>) {
        field!(node, NextPrefixTree = next.unwrap_or(core::ptr::null_mut()));
    }
    fn case_match(&self, entry: Entry) -> Entry {
        field!(entry, CaseMatch)
    }
    fn set_case_match(&mut self, entry: Entry, next: Entry) {
        field!(entry, CaseMatch = next);
    }
    fn parent(&self, entry: Entry) -> Entry {
        // A sound entry's parent link is never null: a root's is its
        // own.
        linked!(field!(entry, Links.Parent)).unwrap_or(entry)
    }
    fn set_parent(&mut self, entry: Entry, parent: Entry) {
        field!(entry, Links.Parent = link(Some(parent)));
    }
    fn left(&self, entry: Entry) -> Option<Entry> {
        linked!(field!(entry, Links.LeftChild))
    }
    fn set_left(&mut self, entry: Entry, child: Option<Entry>) {
        field!(entry, Links.LeftChild = link(child));
    }
    fn right(&self, entry: Entry) -> Option<Entry> {
        linked!(field!(entry, Links.RightChild))
    }
    fn set_right(&mut self, entry: Entry, child: Option<Entry>) {
        field!(entry, Links.RightChild = link(child));
    }
    fn name(&self, entry: Entry) -> Wide<'a> {
        let name = field!(entry, Prefix);
        // SAFETY: an entry in a table points to the name it was
        // inserted under, which its owner keeps valid while it is in.
        unsafe { Wide::of(name) }
    }
    fn forget_enumeration(&mut self) {
        field!(self.0, LastNextEntry = core::ptr::null_mut());
    }
    fn last_next(&self) -> Option<Entry> {
        let p = field!(self.0, LastNextEntry);
        (!p.is_null()).then_some(p)
    }
    fn set_last_next(&mut self, entry: Option<Entry>) {
        field!(
            self.0,
            LastNextEntry = entry.unwrap_or(core::ptr::null_mut())
        );
    }
}
