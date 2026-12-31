//! The registry: a tree of named keys, each holding named values.
//!
//! Pure and in memory. Names of keys and values are compared without
//! regard to case, as Windows compares them: upper case against upper
//! case, by the full table (`crate::lib::rtl::upcase_char`). A key is known by a
//! [`KeyId`]; the root is what Windows calls `\Registry`. A key's
//! subkeys are kept, and enumerated, in the order of their upper-cased
//! names; its values in the order they were first set.
//!
//! [`regf`] reads a hive file in place; [`import`] copies one into the
//! tree. [`manifest`] reads registry content written as text and lays
//! it over the tree. [`query`] works through the query tables of
//! `RtlQueryRegistryValues`; [`services`] orders the drivers the
//! service keys name.
//!
//! Every allocation asks for exactly what it needs, so that
//! [`Hive::storage`] can say how much pool the tree holds.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::cmp::Ordering;

#[allow(
    dead_code,
    reason = "the loader and tools/bootset read hive files before NK runs"
)]
pub mod boot;
#[cfg(test)]
mod fixture_tests;
mod import;
mod info;
pub mod log;
pub mod manifest;
#[cfg(test)]
mod manifest_tests;
pub mod notify;
pub mod query;
pub mod regf;
#[cfg(test)]
mod regf_tests;
pub mod save;
pub mod services;
#[cfg(test)]
mod writer;

pub use import::{ImportError, import};
pub use info::{
    KeyInfo, fixed_information, flag_information, key_basic_information, key_cached_information,
    key_full_information, key_name_information, key_node_information, value_basic_information,
};

/// A key in a hive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyId(usize);

impl KeyId {
    /// The number to keep in a key object.
    pub const fn index(self) -> usize {
        self.0
    }

    /// The key a number from [`KeyId::index`] stands for.
    pub const fn from_index(index: usize) -> Self {
        Self(index)
    }
}

/// Maximum byte length of a single registry value's data payload (16 MiB).
pub const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// Default cumulative live payload byte quota for a [`Hive`] (256 MiB:
/// comfortably above combined Windows 10 system/software/driver hives while
/// preventing unbounded kernel pool exhaustion by writers with `KEY_SET_VALUE`).
pub const DEFAULT_MAX_HIVE_BYTES: usize = 256 * 1024 * 1024;

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No such key (`STATUS_OBJECT_NAME_NOT_FOUND`).
    NotFound,
    /// No memory for the change; nothing was changed.
    NoMemory,
    /// The key has been deleted (`STATUS_KEY_DELETED`).
    Deleted,
    /// The key has subkeys and so cannot be deleted
    /// (`STATUS_CANNOT_DELETE`).
    HasSubkeys,
    /// The write would exceed `MAX_VALUE_BYTES` or the hive's live byte quota
    /// (`STATUS_REGISTRY_QUOTA_LIMIT`); nothing was changed.
    QuotaExceeded,
    /// A key that is not volatile cannot be made under a volatile one
    /// (`STATUS_CHILD_MUST_BE_VOLATILE`).
    ChildMustBeVolatile,
    /// A symbolic link in a user's hive leads out of the users' hives
    /// (`STATUS_ACCESS_DENIED`).
    LinkLeavesUsers,
}

struct Value {
    name: Vec<u16>,
    kind: u32,
    data: Vec<u8>,
}

struct Key {
    name: Vec<u16>,
    parent: usize,
    /// Its subkeys, in the order of their upper-cased names.
    children: Vec<usize>,
    values: Vec<Value>,
    /// The class it was given: bytes, UTF-16 by convention.
    class: Vec<u8>,
    /// The longest it has had since it last had none, in bytes: subkey
    /// name, subkey class, value name, value data. Windows keeps these
    /// numbers in the key and does not lower them when the longest
    /// goes while others stay.
    longest: Longest,
    /// Its security descriptor, self-relative; empty if it has none.
    security: Vec<u8>,
    /// When it was last written, as a `FILETIME`.
    last_write: u64,
    /// It is a symbolic link to another key.
    link: bool,
    /// Volatile (`REG_OPTION_VOLATILE`): kept in memory only, never
    /// written to its hive's file. Its subkeys are volatile too.
    volatile: bool,
    /// How many handles are open to it.
    open: u32,
    /// Deleted: gone from its parent, empty, and refusing every
    /// request. Its place in the table is reused once no handle is
    /// open to it.
    deleted: bool,
}

/// The lengths a key remembers: the longest subkey name, subkey class,
/// value name and value data, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Longest {
    pub name: u32,
    pub class: u32,
    pub value_name: u32,
    pub value_data: u32,
}

impl Longest {
    /// Each length the longer of the two.
    fn raise(&mut self, other: Longest) {
        self.name = self.name.max(other.name);
        self.class = self.class.max(other.class);
        self.value_name = self.value_name.max(other.value_name);
        self.value_data = self.value_data.max(other.value_data);
    }
}

/// Keys per slab chunk (512 * ~160 B = ~80 KiB), preventing multi-megabyte
/// contiguous pool allocations when large Windows hives (`SOFTWARE`, `DRIVERS`,
/// `SCHEMA.DAT`) grow the registry tree.
const CHUNK_SHIFT: u32 = 9;
const CHUNK_LEN: usize = 1 << CHUNK_SHIFT;
const CHUNK_MASK: usize = CHUNK_LEN - 1;

/// Chunked O(1)-indexed storage for [`Key`] entries.
struct KeySlab {
    chunks: Vec<Vec<Key>>,
    len: usize,
}

impl KeySlab {
    const fn new() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, key: Key) -> Result<usize, Error> {
        let idx = self.len;
        let ci = idx >> CHUNK_SHIFT;
        if ci == self.chunks.len() {
            if self.chunks.len() < 8 {
                self.chunks
                    .try_reserve_exact(1)
                    .map_err(|_| Error::NoMemory)?;
            } else {
                self.chunks.try_reserve(1).map_err(|_| Error::NoMemory)?;
            }
            let mut chunk = Vec::new();
            if ci == 0 {
                chunk.try_reserve_exact(1).map_err(|_| Error::NoMemory)?;
            } else {
                chunk
                    .try_reserve_exact(CHUNK_LEN)
                    .map_err(|_| Error::NoMemory)?;
            }
            self.chunks.push(chunk);
        }
        let chunk = &mut self.chunks[ci];
        if chunk.len() == chunk.capacity() {
            let next_cap = if chunk.len() < 8 {
                chunk.len() + 1
            } else {
                (chunk.len() * 2).min(CHUNK_LEN)
            };
            chunk
                .try_reserve_exact(next_cap - chunk.len())
                .map_err(|_| Error::NoMemory)?;
        }
        chunk.push(key);
        self.len += 1;
        Ok(idx)
    }

    #[cfg(any(test, feature = "selftest"))]
    fn iter(&self) -> impl Iterator<Item = &Key> {
        self.chunks.iter().flat_map(|c| c.iter())
    }
}

impl core::ops::Index<usize> for KeySlab {
    type Output = Key;

    fn index(&self, index: usize) -> &Self::Output {
        &self.chunks[index >> CHUNK_SHIFT][index & CHUNK_MASK]
    }
}

impl core::ops::IndexMut<usize> for KeySlab {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.chunks[index >> CHUNK_SHIFT][index & CHUNK_MASK]
    }
}

/// A registry.
pub struct Hive {
    /// Key 0 is the root, once there is one.
    keys: KeySlab,
    /// Head of intrusive O(1) free list of deleted key slots with `open == 0`
    /// (threaded through `Key::parent` with `usize::MAX` sentinel; zero extra
    /// heap allocations).
    free_head: Option<usize>,
    /// Live payload bytes currently stored across all non-deleted keys
    /// (key names, classes, security descriptors, value names, and value data).
    live_bytes: usize,
    /// Maximum allowed [`live_bytes`] before writes fail with [`Error::QuotaExceeded`].
    max_bytes: usize,
}

fn key_payload_bytes(key: &Key) -> usize {
    let mut total = key
        .name
        .len()
        .saturating_mul(2)
        .saturating_add(key.class.len())
        .saturating_add(key.security.len());
    for value in &key.values {
        total = total
            .saturating_add(value.name.len().saturating_mul(2))
            .saturating_add(value.data.len());
    }
    total
}

/// The value a symbolic link keeps its target in, `SymbolicLinkValue`,
/// and that value's type: as on Windows.
const LINK_VALUE: &[u16] = &{
    let ascii = *b"SymbolicLinkValue";
    let mut name = [0u16; 17];
    let mut i = 0;
    while i < name.len() {
        name[i] = ascii[i] as u16;
        i += 1;
    }
    name
};
pub const REG_LINK: u32 = 6;

/// How many symbolic links one look-up follows. NK's own bound: what
/// matters is that a link to itself ends.
const MAX_LINKS: u32 = 32;

/// The name of the root, as paths spell it.
const ROOT: &[u16] = &[0x52, 0x45, 0x47, 0x49, 0x53, 0x54, 0x52, 0x59];

/// The key the users' hives are below.
const USERS: &[u16] = &[0x55, 0x53, 0x45, 0x52];

fn same(a: &[u16], b: &[u16]) -> bool {
    crate::lib::rtl::names_equal(a, b)
}

/// The order Windows keeps and enumerates subkeys in: by upper-cased
/// name, a name before any longer one it starts.
fn order(a: &[u16], b: &[u16]) -> Ordering {
    crate::lib::rtl::upcase::order_unicode_string(a, b, true)
}

/// The parts of a path between backslashes.
fn components(path: &[u16]) -> impl Iterator<Item = &[u16]> {
    path.split(|&c| c == u16::from(b'\\'))
        .filter(|part| !part.is_empty())
}

/// A copy of `items` in a vector of exactly their size.
fn exact<T: Copy>(items: &[T]) -> Result<Vec<T>, Error> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(items.len())
        .map_err(|_| Error::NoMemory)?;
    copy.extend_from_slice(items);
    Ok(copy)
}

impl Default for Hive {
    fn default() -> Self {
        Self::new()
    }
}

impl Hive {
    /// An empty registry, without even a root, using [`DEFAULT_MAX_HIVE_BYTES`].
    pub const fn new() -> Self {
        Self::with_quota(DEFAULT_MAX_HIVE_BYTES)
    }

    /// An empty registry with an explicit cumulative live payload byte quota.
    pub const fn with_quota(max_bytes: usize) -> Self {
        Self {
            keys: KeySlab::new(),
            free_head: None,
            live_bytes: 0,
            max_bytes,
        }
    }

    /// Current live payload bytes accounted against this hive's quota.
    #[cfg(test)]
    pub const fn live_bytes(&self) -> usize {
        self.live_bytes
    }

    /// Check whether replacing `old_bytes` with `new_bytes` stays within
    /// `self.max_bytes`, returning the new [`live_bytes`] total on success.
    pub(crate) fn check_quota(&self, old_bytes: usize, new_bytes: usize) -> Result<usize, Error> {
        let after = self
            .live_bytes
            .saturating_sub(old_bytes)
            .checked_add(new_bytes)
            .ok_or(Error::QuotaExceeded)?;
        if after > self.max_bytes {
            return Err(Error::QuotaExceeded);
        }
        Ok(after)
    }

    /// Push a deleted slot with `open == 0` onto the intrusive O(1) free list.
    fn push_free(&mut self, index: usize) {
        self.keys[index].parent = self.free_head.unwrap_or(usize::MAX);
        self.free_head = Some(index);
    }

    /// The root key, made on first use.
    pub fn root(&mut self) -> Result<KeyId, Error> {
        if self.keys.is_empty() {
            self.add(ROOT, 0)?;
        }
        Ok(KeyId(0))
    }

    /// The root key, if it has already been created and is live.
    pub fn root_id(&self) -> Option<KeyId> {
        (!self.keys.is_empty() && !self.keys[0].deleted).then_some(KeyId(0))
    }

    /// Whether `key` refers to a live (non-deleted) key.
    pub fn is_live(&self, key: KeyId) -> bool {
        self.live(key).is_ok()
    }

    fn add(&mut self, name: &[u16], parent: usize) -> Result<usize, Error> {
        let name_bytes = name.len().checked_mul(2).ok_or(Error::QuotaExceeded)?;
        let after = self.check_quota(0, name_bytes)?;
        let key = Key {
            name: exact(name)?,
            parent,
            children: Vec::new(),
            values: Vec::new(),
            class: Vec::new(),
            longest: Longest::default(),
            security: Vec::new(),
            last_write: 0,
            link: false,
            volatile: false,
            open: 0,
            deleted: false,
        };
        // Reuse a deleted key slot nobody has open any more in O(1), or
        // append a new slot to the slab.
        let idx = if let Some(vacant) = self.free_head {
            let next = self.keys[vacant].parent;
            self.free_head = (next != usize::MAX).then_some(next);
            self.keys[vacant] = key;
            vacant
        } else {
            self.keys.push(key)?
        };
        self.live_bytes = after;
        Ok(idx)
    }

    fn live(&self, key: KeyId) -> Result<usize, Error> {
        if key.0 >= self.keys.len || self.keys[key.0].deleted {
            Err(Error::Deleted)
        } else {
            Ok(key.0)
        }
    }

    /// A handle has been opened to `key`.
    pub fn opened(&mut self, key: KeyId) {
        if key.0 < self.keys.len {
            self.keys[key.0].open = self.keys[key.0].open.saturating_add(1);
        }
    }

    /// How many handles are open to `key`.
    #[cfg(any(test, feature = "selftest"))]
    pub fn handles(&self, key: KeyId) -> Result<u32, Error> {
        Ok(self.keys[self.live(key)?].open)
    }

    /// A handle to `key` has been closed.
    pub fn closed(&mut self, key: KeyId) {
        if key.0 < self.keys.len {
            let became_free = {
                let slot = &mut self.keys[key.0];
                let was_open = slot.open > 0;
                slot.open = slot.open.saturating_sub(1);
                was_open && slot.deleted && slot.open == 0
            };
            if became_free {
                self.push_free(key.0);
            }
        }
    }

    /// Delete `key`: it leaves its parent and loses its values at once,
    /// and every later request through a handle still open to it is
    /// refused. A key with subkeys is not deleted; nor is the root.
    pub fn delete(&mut self, key: KeyId) -> Result<(), Error> {
        let index = self.live(key)?;
        if !self.keys[index].children.is_empty() || index == 0 {
            return Err(Error::HasSubkeys);
        }
        let parent = self.keys[index].parent;
        let above = &mut self.keys[parent];
        above.children.retain(|&child| child != index);
        above.children.shrink_to_fit();
        if above.children.is_empty() {
            above.longest.name = 0;
            above.longest.class = 0;
        }
        let (reclaimed, free_now) = {
            let gone = &mut self.keys[index];
            let reclaimed = key_payload_bytes(gone);
            gone.deleted = true;
            gone.name = Vec::new();
            gone.values = Vec::new();
            gone.class = Vec::new();
            gone.security = Vec::new();
            (reclaimed, gone.open == 0)
        };
        self.live_bytes = self.live_bytes.saturating_sub(reclaimed);
        if free_now {
            self.push_free(index);
        }
        Ok(())
    }

    /// Whether `candidate` is `ancestor` itself or a descendant of `ancestor`.
    pub fn is_descendant(&self, ancestor: KeyId, candidate: KeyId) -> bool {
        let Ok(anc) = self.live(ancestor) else {
            return false;
        };
        let Ok(mut cur) = self.live(candidate) else {
            return false;
        };
        loop {
            if cur == anc {
                return true;
            }
            if cur == 0 {
                return false;
            }
            cur = self.keys[cur].parent;
        }
    }

    /// Whether `root` or any key below it currently has an open handle.
    pub fn subtree_has_open_handles(&self, root: KeyId) -> Result<bool, Error> {
        let start = self.live(root)?;
        let mut stack = Vec::new();
        stack.try_reserve(16).map_err(|_| Error::NoMemory)?;
        stack.push(start);
        while let Some(idx) = stack.pop() {
            if self.keys[idx].open > 0 {
                return Ok(true);
            }
            for &c in &self.keys[idx].children {
                stack.try_reserve(1).map_err(|_| Error::NoMemory)?;
                stack.push(c);
            }
        }
        Ok(false)
    }

    /// Recursively detach and delete `root` and all its descendants (used by
    /// `NtUnloadKey`). Refuses to unload the registry root (`KeyId(0)`).
    pub fn remove_subtree(&mut self, root: KeyId, force: bool) -> Result<(), Error> {
        let start = self.live(root)?;
        if start == 0 {
            return Err(Error::HasSubkeys);
        }
        if !force && self.subtree_has_open_handles(root)? {
            return Err(Error::HasSubkeys);
        }
        let mut stack = Vec::new();
        stack.try_reserve(16).map_err(|_| Error::NoMemory)?;
        stack.push(start);
        let mut all = Vec::new();
        while let Some(idx) = stack.pop() {
            all.try_reserve(1).map_err(|_| Error::NoMemory)?;
            all.push(idx);
            for &c in &self.keys[idx].children {
                stack.try_reserve(1).map_err(|_| Error::NoMemory)?;
                stack.push(c);
            }
        }
        let parent = self.keys[start].parent;
        let above = &mut self.keys[parent];
        above.children.retain(|&child| child != start);
        above.children.shrink_to_fit();
        if above.children.is_empty() {
            above.longest.name = 0;
            above.longest.class = 0;
        }
        for idx in all {
            let (reclaimed, free_now) = {
                let gone = &mut self.keys[idx];
                let newly_deleted = !gone.deleted;
                let reclaimed = if newly_deleted {
                    key_payload_bytes(gone)
                } else {
                    0
                };
                gone.deleted = true;
                gone.children = Vec::new();
                gone.name = Vec::new();
                gone.values = Vec::new();
                gone.class = Vec::new();
                gone.security = Vec::new();
                (reclaimed, newly_deleted && gone.open == 0)
            };
            self.live_bytes = self.live_bytes.saturating_sub(reclaimed);
            if free_now {
                self.push_free(idx);
            }
        }
        Ok(())
    }

    /// Overlay all keys, values, metadata, and security descriptors from a
    /// pre-validated staging hive `src` (rooted at `src_root`) onto `under`.
    ///
    /// Pre-checks quota across the entire overlay before mutating `self` so a
    /// quota failure never leaves a half-grafted subtree behind.
    pub fn graft(&mut self, under: KeyId, src: &Hive, src_root: KeyId) -> Result<(), Error> {
        let under_idx = self.live(under)?;
        let src_start = src.live(src_root)?;

        // Dry-run quota accounting across the full subtree (checking every
        // intermediate peak as well as the final total) before any mutation.
        {
            let mut running = self.live_bytes;
            let mut check_step = |old_bytes: usize, new_bytes: usize| -> Result<(), Error> {
                running = running
                    .saturating_sub(old_bytes)
                    .checked_add(new_bytes)
                    .ok_or(Error::QuotaExceeded)?;
                if running > self.max_bytes {
                    return Err(Error::QuotaExceeded);
                }
                Ok(())
            };
            let check_node = |dst_opt: Option<usize>,
                              src_key: &Key,
                              check_step: &mut dyn FnMut(usize, usize) -> Result<(), Error>|
             -> Result<(), Error> {
                let dst = dst_opt.map(|idx| &self.keys[idx]);
                check_step(dst.map_or(0, |k| k.class.len()), src_key.class.len())?;
                check_step(dst.map_or(0, |k| k.security.len()), src_key.security.len())?;
                for val in &src_key.values {
                    if let Some(existing) =
                        dst.and_then(|k| k.values.iter().find(|v| same(&v.name, &val.name)))
                    {
                        check_step(existing.data.len(), val.data.len())?;
                    } else {
                        let added = val
                            .name
                            .len()
                            .checked_mul(2)
                            .and_then(|n| n.checked_add(val.data.len()))
                            .ok_or(Error::QuotaExceeded)?;
                        check_step(0, added)?;
                    }
                }
                Ok(())
            };

            check_node(Some(under_idx), &src.keys[src_start], &mut check_step)?;
            let mut dry = Vec::new();
            dry.try_reserve(16).map_err(|_| Error::NoMemory)?;
            dry.push((Some(under_idx), src_start));
            while let Some((dst_parent, src_parent)) = dry.pop() {
                for &src_child in &src.keys[src_parent].children {
                    let child_key = &src.keys[src_child];
                    let dst_child = dst_parent.and_then(|p| self.child(p, &child_key.name));
                    if dst_child.is_none() {
                        let name_bytes = child_key
                            .name
                            .len()
                            .checked_mul(2)
                            .ok_or(Error::QuotaExceeded)?;
                        check_step(0, name_bytes)?;
                    }
                    check_node(dst_child, child_key, &mut check_step)?;
                    dry.try_reserve(1).map_err(|_| Error::NoMemory)?;
                    dry.push((dst_child, src_child));
                }
            }
        }

        let copy_node = |dst_hive: &mut Hive, dst: KeyId, src_key: &Key| -> Result<(), Error> {
            dst_hive.set_class(dst, &src_key.class)?;
            dst_hive.set_security(dst, &src_key.security)?;
            dst_hive.set_last_write(dst, src_key.last_write)?;
            dst_hive.set_link(dst, src_key.link)?;
            for val in &src_key.values {
                dst_hive.set_value(dst, &val.name, val.kind, &val.data)?;
            }
            dst_hive.raise_longest(dst, src_key.longest)?;
            Ok(())
        };

        copy_node(self, under, &src.keys[src_start])?;
        let mut stack = Vec::new();
        stack.try_reserve(16).map_err(|_| Error::NoMemory)?;
        stack.push((under, src_start));
        while let Some((dst_parent, src_parent)) = stack.pop() {
            for &src_child in &src.keys[src_parent].children {
                let child_key = &src.keys[src_child];
                let dst_child = self.subkey_or_new(dst_parent, &child_key.name)?;
                copy_node(self, dst_child, child_key)?;
                stack.try_reserve(1).map_err(|_| Error::NoMemory)?;
                stack.push((dst_child, src_child));
            }
        }
        Ok(())
    }

    fn child(&self, key: usize, name: &[u16]) -> Option<usize> {
        let children = &self.keys[key].children;
        children
            .binary_search_by(|&child| order(&self.keys[child].name, name))
            .ok()
            .map(|pos| children[pos])
    }

    /// The key `key` leads to: itself, or for a symbolic link the key
    /// its target names, a full path from the root (`\Registry\...`)
    /// kept in the link's [`LINK_VALUE`]. A link whose target is not
    /// there leads nowhere (`NotFound`), as does one with no usable
    /// target and a look-up that has used up its `links`.
    fn target(&self, key: usize, links: &mut u32) -> Result<usize, Error> {
        if !self.keys[key].link {
            return Ok(key);
        }
        let path = self.link_path(key, links)?;
        self.walk(0, components(&path), links)
    }

    /// The path, below the root, that the link `key` names, a use of
    /// `links` spent on it. A link with no usable target, or a look-up
    /// that has used up its `links`, leads nowhere (`NotFound`). One that a
    /// user could have made does not lead to the system's keys: whoever
    /// writes to the user's hive would write there.
    fn link_path(&self, key: usize, links: &mut u32) -> Result<Vec<u16>, Error> {
        *links = links.checked_sub(1).ok_or(Error::NotFound)?;
        let (_, kind, data) = self.value(KeyId(key), LINK_VALUE)?;
        if kind != REG_LINK {
            return Err(Error::NotFound);
        }
        let mut path = Vec::new();
        path.try_reserve_exact(data.len() / 2)
            .map_err(|_| Error::NoMemory)?;
        path.extend(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c)),
        );
        let backslash = u16::from(b'\\');
        let first = path
            .iter()
            .position(|&c| c != backslash)
            .unwrap_or(path.len());
        let end = path[first..]
            .iter()
            .position(|&c| c == backslash)
            .map_or(path.len(), |at| first + at);
        if !same(&path[first..end], ROOT) {
            return Err(Error::NotFound);
        }
        path.drain(..end);
        if self.in_user_hive(key)
            && !components(&path)
                .next()
                .is_some_and(|name| same(name, USERS))
        {
            return Err(Error::LinkLeavesUsers);
        }
        Ok(path)
    }

    /// Whether `key` is in a hive below `\Registry\User`, not the place of
    /// one, which is the system's.
    fn in_user_hive(&self, key: usize) -> bool {
        let (mut top, mut above) = (key, 0);
        while self.keys[top].parent != 0 {
            top = self.keys[top].parent;
            above += 1;
        }
        above >= 2 && same(&self.keys[top].name, USERS)
    }

    /// The key the names `parts` lead to from `key`, one below
    /// another, through every symbolic link on the way and at the end.
    fn walk<'a>(
        &self,
        key: usize,
        mut parts: impl Iterator<Item = &'a [u16]>,
        links: &mut u32,
    ) -> Result<usize, Error> {
        parts.try_fold(key, |key, name| {
            let child = self.child(key, name).ok_or(Error::NotFound)?;
            self.target(child, links)
        })
    }

    /// The key `path` names, starting from `start`. An empty path names
    /// `start` itself. A symbolic link anywhere on the path, its end
    /// included, is followed to the key it names.
    pub fn open(&self, start: KeyId, path: &[u16]) -> Result<KeyId, Error> {
        let mut links = MAX_LINKS;
        self.walk(self.live(start)?, components(path), &mut links)
            .map(KeyId)
    }

    /// [`Hive::open`] for `OBJ_OPENLINK`: a symbolic link at the end of
    /// `path` is the key opened, not followed. Links before the end are
    /// followed.
    pub fn open_link(&self, start: KeyId, path: &[u16]) -> Result<KeyId, Error> {
        let mut links = MAX_LINKS;
        let mut parts = components(path).peekable();
        let mut key = self.live(start)?;
        while let Some(name) = parts.next() {
            let child = self.child(key, name).ok_or(Error::NotFound)?;
            key = if parts.peek().is_some() {
                self.target(child, &mut links)?
            } else {
                child
            };
        }
        Ok(KeyId(key))
    }

    /// Open the key `path` names, creating it if it is not there. Only
    /// the last part of the path is created: the keys above it must
    /// exist. Says whether the key is new. Symbolic links are followed
    /// as [`Hive::open`] follows them, so a key made below a link is
    /// made below the link's target.
    pub fn create(&mut self, start: KeyId, path: &[u16]) -> Result<(KeyId, bool), Error> {
        self.create_with(start, path, false)
    }

    /// [`Hive::create`], making a new key volatile if `volatile` says so
    /// (`REG_OPTION_VOLATILE`). A key that exists is opened as it is. As on
    /// Windows, a key that is not volatile cannot be made under one that
    /// is: [`Error::ChildMustBeVolatile`]. A path that ends at a link whose
    /// target is not there is not gone through ([`Hive::reparse`]).
    pub fn create_with(
        &mut self,
        start: KeyId,
        path: &[u16],
        volatile: bool,
    ) -> Result<(KeyId, bool), Error> {
        let mut links = MAX_LINKS;
        let mut key = self.live(start)?;
        let mut parts = components(path).peekable();
        while let Some(name) = parts.next() {
            key = match self.child(key, name) {
                Some(child) => self.target(child, &mut links)?,
                None if parts.peek().is_some() => return Err(Error::NotFound),
                None if self.keys[key].volatile && !volatile => {
                    return Err(Error::ChildMustBeVolatile);
                }
                None => {
                    let new = self.add_child(key, name)?;
                    self.keys[new].volatile = volatile;
                    return Ok((KeyId(new), true));
                }
            };
        }
        Ok((KeyId(key), false))
    }

    /// Where a create of `path` from `start` is reparsed to: for a path that
    /// ends at a symbolic link whose target is not there, the path below the
    /// root (`\\Registry`) that the link names; otherwise `None`. As Windows
    /// answers such a create with `STATUS_REPARSE`, the caller creates that
    /// path instead, asking again for each link of a chain, so that each
    /// step is checked where it is.
    pub fn reparse(&self, start: KeyId, path: &[u16]) -> Result<Option<Vec<u16>>, Error> {
        let last = match self.open_link(start, path) {
            Ok(last) => last.0,
            Err(Error::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut links = MAX_LINKS;
        if !self.keys[last].link || self.target(last, &mut links).is_ok() {
            return Ok(None);
        }
        let mut links = MAX_LINKS;
        self.link_path(last, &mut links).map(Some)
    }

    /// Make the subkey `name` of `key`, which has none of that name.
    fn add_child(&mut self, key: usize, name: &[u16]) -> Result<usize, Error> {
        // Room in the parent first, so that a failure leaves no key
        // behind that nothing leads to.
        let children = &mut self.keys[key].children;
        if children.len() < 8 {
            children.try_reserve_exact(1).map_err(|_| Error::NoMemory)?;
        } else {
            children.try_reserve(1).map_err(|_| Error::NoMemory)?;
        }
        let new = self.add(name, key)?;
        let at = self.keys[key]
            .children
            .partition_point(|&child| order(&self.keys[child].name, name).is_lt());
        self.keys[key].children.insert(at, new);
        self.keys[key].longest.raise(Longest {
            name: name.len() as u32 * 2,
            ..Longest::default()
        });
        Ok(new)
    }

    /// The subkey `name` of `key` itself, made if it is not there: a
    /// symbolic link is not followed. What copying a hive file needs,
    /// where a link is a key like any other.
    pub(crate) fn subkey_or_new(&mut self, key: KeyId, name: &[u16]) -> Result<KeyId, Error> {
        let key = self.live(key)?;
        match self.child(key, name) {
            Some(child) => Ok(KeyId(child)),
            None => self.add_child(key, name).map(KeyId),
        }
    }

    /// Give `key` a value, replacing one of the same name.
    pub fn set_value(
        &mut self,
        key: KeyId,
        name: &[u16],
        kind: u32,
        data: &[u8],
    ) -> Result<(), Error> {
        let index = self.live(key)?;
        if data.len() > MAX_VALUE_BYTES {
            return Err(Error::QuotaExceeded);
        }
        let existing_pos = self.keys[index]
            .values
            .iter()
            .position(|value| same(&value.name, name));
        let (old_bytes, new_bytes) = if let Some(pos) = existing_pos {
            (self.keys[index].values[pos].data.len(), data.len())
        } else {
            let name_bytes = name.len().checked_mul(2).ok_or(Error::QuotaExceeded)?;
            let added = name_bytes
                .checked_add(data.len())
                .ok_or(Error::QuotaExceeded)?;
            (0, added)
        };
        let after = self.check_quota(old_bytes, new_bytes)?;
        let data = exact(data)?;
        let longest = Longest {
            value_name: name.len() as u32 * 2,
            value_data: data.len() as u32,
            ..Longest::default()
        };
        let values = &mut self.keys[index].values;
        if let Some(pos) = existing_pos {
            values[pos].kind = kind;
            values[pos].data = data;
        } else {
            let name = exact(name)?;
            if values.len() < 8 {
                values.try_reserve_exact(1).map_err(|_| Error::NoMemory)?;
            } else {
                values.try_reserve(1).map_err(|_| Error::NoMemory)?;
            }
            values.push(Value { name, kind, data });
        }
        self.live_bytes = after;
        self.keys[index].longest.raise(longest);
        Ok(())
    }

    /// A value of `key`: its name as it was set, its type and data.
    /// `NotFound` if it has no such value.
    pub fn value(&self, key: KeyId, name: &[u16]) -> Result<(&[u16], u32, &[u8]), Error> {
        self.keys[self.live(key)?]
            .values
            .iter()
            .find(|value| same(&value.name, name))
            .map(|value| (&value.name[..], value.kind, &value.data[..]))
            .ok_or(Error::NotFound)
    }

    /// The memory the tree holds, as `(allocations, bytes)`.
    #[cfg(any(test, feature = "selftest"))]
    pub fn storage(&self) -> (usize, usize) {
        let mut total = (0, 0);
        let mut count = |capacity: usize, each: usize| {
            total.0 += usize::from(capacity != 0);
            total.1 += capacity * each;
        };
        count(self.keys.chunks.capacity(), size_of::<Vec<Key>>());
        for chunk in &self.keys.chunks {
            count(chunk.capacity(), size_of::<Key>());
        }
        for key in self.keys.iter() {
            count(key.name.capacity(), 2);
            count(key.children.capacity(), size_of::<usize>());
            count(key.values.capacity(), size_of::<Value>());
            count(key.class.capacity(), 1);
            count(key.security.capacity(), 1);
            for value in &key.values {
                count(value.name.capacity(), 2);
                count(value.data.capacity(), 1);
            }
        }
        total
    }
}

/// Size of a `KEY_VALUE_PARTIAL_INFORMATION` before its data: title
/// index, type, data length.
pub const PARTIAL_HEADER: usize = 12;

/// How much of a value fitted the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// All of it (`STATUS_SUCCESS`).
    All,
    /// The header and as much data as there was room for
    /// (`STATUS_BUFFER_OVERFLOW`).
    Part,
    /// Not even the header: nothing was written
    /// (`STATUS_BUFFER_TOO_SMALL`).
    Nothing,
}

/// Write a value as a `KEY_VALUE_PARTIAL_INFORMATION` into `out`.
/// Returns how much fitted, and the length that holds all of it.
pub fn partial_information(kind: u32, data: &[u8], out: &mut [u8]) -> (Fit, usize) {
    let needed = PARTIAL_HEADER + data.len();
    if out.len() < PARTIAL_HEADER {
        return (Fit::Nothing, needed);
    }
    out[..4].fill(0);
    out[4..8].copy_from_slice(&kind.to_le_bytes());
    out[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    let room = (out.len() - PARTIAL_HEADER).min(data.len());
    out[PARTIAL_HEADER..PARTIAL_HEADER + room].copy_from_slice(&data[..room]);
    (
        if room == data.len() {
            Fit::All
        } else {
            Fit::Part
        },
        needed,
    )
}

/// Size of a `KEY_VALUE_PARTIAL_INFORMATION_ALIGN64` before its data:
/// type, data length. The data then start at a multiple of eight bytes.
pub const PARTIAL_ALIGN64_HEADER: usize = 8;

/// Write a value as a `KEY_VALUE_PARTIAL_INFORMATION_ALIGN64` into
/// `out`: the partial form without the title index. Returns how much
/// fitted, and the length that holds all of it.
pub fn partial_align64_information(kind: u32, data: &[u8], out: &mut [u8]) -> (Fit, usize) {
    let needed = PARTIAL_ALIGN64_HEADER + data.len();
    let Some((header, room)) = out.split_at_mut_checked(PARTIAL_ALIGN64_HEADER) else {
        return (Fit::Nothing, needed);
    };
    header[..4].copy_from_slice(&kind.to_le_bytes());
    header[4..].copy_from_slice(&(data.len() as u32).to_le_bytes());
    room.iter_mut().zip(data).for_each(|(to, &from)| *to = from);
    (
        if room.len() >= data.len() {
            Fit::All
        } else {
            Fit::Part
        },
        needed,
    )
}

/// Size of a `KEY_VALUE_FULL_INFORMATION` before the name: title
/// index, type, data offset, data length, name length.
pub const FULL_HEADER: usize = 20;

/// The `DataOffset` of a value that has no data.
pub const NO_DATA: u32 = u32::MAX;

/// Write a value as a `KEY_VALUE_FULL_INFORMATION` into `out`: the
/// header, the name, then the data at the next multiple of eight bytes
/// (so Windows 10 x64 places it; `oracle/nkc-reg.txt`), which makes it
/// a `KEY_VALUE_FULL_INFORMATION_ALIGN64` as well. The bytes between
/// name and data are left alone. A value with no data ends with its
/// name and gives [`NO_DATA`] as the offset.
/// Returns how much fitted, and the length that holds all of it.
pub fn full_information(name: &[u16], kind: u32, data: &[u8], out: &mut [u8]) -> (Fit, usize) {
    let name_bytes = name.len() * 2;
    let (data_offset, needed) = if data.is_empty() {
        (NO_DATA, FULL_HEADER + name_bytes)
    } else {
        let offset = (FULL_HEADER + name_bytes + 7) & !7;
        (offset as u32, offset + data.len())
    };
    if out.len() < FULL_HEADER {
        return (Fit::Nothing, needed);
    }
    let header = [0, kind, data_offset, data.len() as u32, name_bytes as u32];
    for (i, field) in header.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&field.to_le_bytes());
    }
    let name = name.iter().flat_map(|unit| unit.to_le_bytes());
    out[FULL_HEADER..]
        .iter_mut()
        .zip(name)
        .for_each(|(to, from)| *to = from);
    if let Some(room) = out.get_mut(data_offset as usize..) {
        room.iter_mut().zip(data).for_each(|(to, &from)| *to = from);
    }
    (
        if out.len() >= needed {
            Fit::All
        } else {
            Fit::Part
        },
        needed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// A hive with `\Registry\Machine\System`.
    fn hive() -> (Hive, KeyId) {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        hive.create(root, &w("Machine")).unwrap();
        let (system, new) = hive.create(root, &w("Machine\\System")).unwrap();
        assert!(new);
        (hive, system)
    }

    #[test]
    fn keys_are_found_whatever_the_letter_case() {
        let (mut hive, system) = hive();
        let root = hive.root().unwrap();
        assert_eq!(hive.open(root, &w("MACHINE\\system")), Ok(system));
        assert_eq!(
            hive.open(root, &w("\\Machine\\System\\")),
            Ok(system),
            "stray backslashes"
        );
        assert_eq!(
            hive.open(system, &[]),
            Ok(system),
            "an empty path is the key itself"
        );
        assert_eq!(
            hive.open(root, &w("Machine\\Software")),
            Err(Error::NotFound)
        );
        assert_eq!(hive.open(root, &w("Machine\\Syste")), Err(Error::NotFound));
        assert_eq!(hive.open(system, &w("System")), Err(Error::NotFound));
        assert_eq!(Hive::default().root(), Ok(KeyId::from_index(0)));
        assert_eq!(system.index(), 2);
    }

    #[test]
    fn a_symbolic_link_leads_to_the_key_it_names() {
        let (mut hive, system) = hive();
        let (set, _) = hive.create(system, &w("ControlSet001")).unwrap();
        let (services, _) = hive.create(set, &w("Services")).unwrap();
        let (link, _) = hive.create(system, &w("CurrentControlSet")).unwrap();
        hive.link_to(link, &w("\\REGISTRY\\machine\\System\\ControlSet001"))
            .unwrap();
        assert_eq!(hive.is_link(link), Ok(true));
        // At the end of a path and in the middle of one.
        assert_eq!(hive.open(system, &w("currentcontrolset")), Ok(set));
        assert_eq!(
            hive.open(system, &w("CurrentControlSet\\Services")),
            Ok(services)
        );
        // A key made below the link is made below its target, and one
        // made where the link is is the target, not new.
        let (null, new) = hive
            .create(system, &w("CurrentControlSet\\Services\\Null"))
            .unwrap();
        assert!(new);
        assert_eq!(hive.open(set, &w("Services\\Null")), Ok(null));
        assert_eq!(
            hive.create(system, &w("CurrentControlSet")),
            Ok((set, false))
        );
        // A link to a link.
        let (second, _) = hive.create(system, &w("Second")).unwrap();
        hive.link_to(
            second,
            &w("\\Registry\\Machine\\System\\CurrentControlSet\\Services"),
        )
        .unwrap();
        assert_eq!(hive.open(system, &w("Second\\Null")), Ok(null));
    }

    #[test]
    fn a_link_that_leads_nowhere_is_not_found() {
        let (mut hive, system) = hive();
        fn link(hive: &mut Hive, system: KeyId, name: &str, target: &str) -> KeyId {
            let (key, _) = hive.create(system, &w(name)).unwrap();
            hive.link_to(key, &w(target)).unwrap();
            key
        }
        // No such key; not a path from the root; itself; a pair that
        // name each other.
        link(
            &mut hive,
            system,
            "Dangling",
            "\\Registry\\Machine\\Nowhere",
        );
        link(&mut hive, system, "Relative", "Machine\\System");
        link(
            &mut hive,
            system,
            "Self",
            "\\Registry\\Machine\\System\\Self",
        );
        link(
            &mut hive,
            system,
            "Ping",
            "\\Registry\\Machine\\System\\Pong",
        );
        let pong = link(
            &mut hive,
            system,
            "Pong",
            "\\Registry\\Machine\\System\\Ping",
        );
        for name in ["Dangling", "Relative", "Self", "Ping", "Pong\\Below"] {
            assert_eq!(hive.open(system, &w(name)), Err(Error::NotFound), "{name}");
            assert_eq!(
                hive.create(system, &w(&format!("{name}\\New"))),
                Err(Error::NotFound),
                "{name}"
            );
        }
        // A key marked as a link whose target value is missing, or of
        // another type.
        let (bare, _) = hive.create(system, &w("Bare")).unwrap();
        hive.set_link(bare, true).unwrap();
        assert_eq!(hive.open(system, &w("Bare")), Err(Error::NotFound));
        hive.set_value(pong, LINK_VALUE, 1, &[b'x', 0]).unwrap();
        assert_eq!(hive.open(system, &w("Pong")), Err(Error::NotFound));
        // The root can be the target.
        let root = hive.root().unwrap();
        link(&mut hive, system, "Top", "\\Registry");
        assert_eq!(
            hive.open(system, &w("Top\\Machine")),
            hive.open(root, &w("Machine"))
        );
    }

    #[test]
    fn names_beyond_latin_1_are_found_whatever_the_letter_case() {
        let (mut hive, system) = hive();
        let (greek, _) = hive.create(system, &w("\u{3b1}\u{3b2}\u{3b3}")).unwrap();
        hive.set_value(greek, &w("\u{43a}\u{43b}\u{44e}\u{447}"), 4, &[1, 0, 0, 0])
            .unwrap();
        assert_eq!(hive.open(system, &w("\u{391}\u{392}\u{393}")), Ok(greek));
        assert!(
            hive.value(greek, &w("\u{41a}\u{41b}\u{42e}\u{427}"))
                .is_ok()
        );
        assert_eq!(
            hive.create(system, &w("\u{391}\u{392}\u{393}")),
            Ok((greek, false))
        );
    }

    #[test]
    fn creating_makes_only_the_last_part() {
        let (mut hive, system) = hive();
        // Its parent is missing: refused, and nothing is made.
        assert_eq!(hive.create(system, &w("A\\B")), Err(Error::NotFound));
        assert_eq!(hive.open(system, &w("A")), Err(Error::NotFound));
        let (a, new) = hive.create(system, &w("A")).unwrap();
        assert!(new);
        let (b, new) = hive.create(system, &w("a\\B")).unwrap();
        assert!(new);
        // Created again, a key is opened.
        assert_eq!(hive.create(system, &w("A\\b")), Ok((b, false)));
        assert_eq!(hive.create(a, &[]), Ok((a, false)));
        assert_eq!(hive.open(system, &w("A\\B")), Ok(b));
        // Two keys of one name under different parents are different.
        let (other, _) = hive.create(b, &w("A")).unwrap();
        assert_ne!(other, a);
    }

    #[test]
    fn values_are_set_replaced_and_read() {
        let (mut hive, system) = hive();
        assert_eq!(hive.value(system, &w("Number")), Err(Error::NotFound));
        hive.set_value(system, &w("Number"), 4, &[0x78, 0x56, 0x34, 0x12])
            .unwrap();
        hive.set_value(system, &w("Text"), 1, &[b'n', 0, 0, 0])
            .unwrap();
        let number = w("Number");
        assert_eq!(
            hive.value(system, &w("NUMBER")),
            Ok((&number[..], 4, &[0x78, 0x56, 0x34, 0x12][..]))
        );
        assert_eq!(
            hive.value(system, &w("text")).map(|v| (v.1, v.2)),
            Ok((1, &[b'n', 0, 0, 0][..]))
        );
        // Set again under another spelling: replaced, type and all; the
        // name stays as it was first set.
        hive.set_value(system, &w("number"), 3, &[9]).unwrap();
        assert_eq!(
            hive.value(system, &w("NUMBER")),
            Ok((&number[..], 3, &[9][..]))
        );
        hive.set_value(system, &w("Empty"), 3, &[]).unwrap();
        assert_eq!(
            hive.value(system, &w("Empty")).map(|v| (v.1, v.2.len())),
            Ok((3, 0))
        );
        // Values belong to their key.
        let root = hive.root().unwrap();
        assert_eq!(hive.value(root, &w("Number")), Err(Error::NotFound));
    }

    #[test]
    fn a_deleted_key_is_gone_at_once_and_its_place_reused_when_closed() {
        let (mut hive, system) = hive();
        let (key, _) = hive.create(system, &w("Gone")).unwrap();
        let (sub, _) = hive.create(key, &w("Sub")).unwrap();
        hive.set_value(key, &w("V"), 4, &[1, 2, 3, 4]).unwrap();
        assert_eq!(hive.handles(key), Ok(0));
        hive.opened(key);
        assert_eq!((hive.handles(key), hive.handles(sub)), (Ok(1), Ok(0)));
        // Not while it has a subkey; nor the root, ever.
        assert_eq!(hive.delete(key), Err(Error::HasSubkeys));
        assert_eq!(hive.delete(sub), Ok(()));
        let before = hive.storage();
        assert_eq!(hive.delete(key), Ok(()));
        let root = hive.root().unwrap();
        assert_eq!(hive.delete(root), Err(Error::HasSubkeys));
        // Gone by name, and its memory with it...
        assert_eq!(hive.open(system, &w("Gone")), Err(Error::NotFound));
        assert!(hive.storage().1 < before.1);
        // ...and through the handle still open, everything is refused.
        assert_eq!(hive.delete(key), Err(Error::Deleted));
        assert_eq!(hive.open(key, &[]), Err(Error::Deleted));
        assert_eq!(hive.handles(key), Err(Error::Deleted));
        assert_eq!(hive.create(key, &w("New")), Err(Error::Deleted));
        assert_eq!(hive.set_value(key, &w("V"), 4, &[]), Err(Error::Deleted));
        assert_eq!(hive.value(key, &w("V")), Err(Error::Deleted));
        // A new key takes the place of the subkey, which nobody had
        // open, not of the key that is still open.
        let (again, new) = hive.create(system, &w("Gone")).unwrap();
        assert!(new);
        assert_eq!(again, sub);
        assert_eq!(hive.value(again, &w("V")), Err(Error::NotFound));
        // Closed, the deleted key's place is free too.
        hive.closed(key);
        let (next, _) = hive.create(system, &w("Next")).unwrap();
        assert_eq!(next, key);
        assert_eq!(hive.open(system, &w("next")), Ok(next));
    }

    #[test]
    fn storage_counts_what_the_tree_holds() {
        let mut hive = Hive::new();
        assert_eq!(hive.storage(), (0, 0));
        let root = hive.root().unwrap();
        // The slab directory, first chunk, and the root's name.
        let (blocks, bytes) = hive.storage();
        assert_eq!(
            (blocks, bytes),
            (3, size_of::<Vec<Key>>() + size_of::<Key>() + 16)
        );
        let (key, _) = hive.create(root, &w("K")).unwrap();
        let with_key = hive.storage();
        // A second table entry, the root's child list, the name.
        assert_eq!(with_key.0, 5);
        assert_eq!(
            with_key.1,
            size_of::<Vec<Key>>() + 2 * size_of::<Key>() + 16 + 8 + 2
        );
        hive.set_value(key, &w("V"), 4, &[1, 2, 3, 4]).unwrap();
        let with_value = hive.storage();
        assert_eq!(with_value.0, with_key.0 + 3);
        assert_eq!(with_value.1, with_key.1 + size_of::<Value>() + 2 + 4);
        // Replacing a value with one of the same size changes nothing.
        hive.set_value(key, &w("v"), 4, &[5, 6, 7, 8]).unwrap();
        assert_eq!(hive.storage(), with_value);
    }

    #[test]
    fn slab_spans_multiple_chunks() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let total = CHUNK_LEN + 25;
        for i in 0..total {
            let name = alloc::format!("K{i:04}");
            let (id, created) = hive.create(root, &w(&name)).unwrap();
            assert!(created);
            hive.set_value(id, &w("Idx"), 4, &(i as u32).to_le_bytes())
                .unwrap();
        }
        assert!(hive.keys.chunks.len() >= 2);
        for i in [0, CHUNK_LEN - 1, CHUNK_LEN, total - 1] {
            let name = alloc::format!("K{i:04}");
            let id = hive.open(root, &w(&name)).unwrap();
            let (_, kind, data) = hive.value(id, &w("Idx")).unwrap();
            assert_eq!(kind, 4);
            assert_eq!(data, &(i as u32).to_le_bytes());
        }
    }

    #[test]
    fn the_full_form_carries_the_name_and_says_where_the_data_is() {
        let data = [1, 2, 3, 4, 5, 6];
        // "Text": 8 bytes of name end at 28; the data starts at 32, as
        // Windows places it.
        let mut out = [0xEEu8; 48];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut out),
            (Fit::All, 38)
        );
        assert_eq!(
            out[..20],
            [0, 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0, 6, 0, 0, 0, 8, 0, 0, 0]
        );
        assert_eq!(out[20..28], [b'T', 0, b'e', 0, b'x', 0, b't', 0]);
        assert_eq!(out[28..32], [0xEE; 4], "the gap is left alone");
        assert_eq!(out[32..38], data);
        assert_eq!(out[38], 0xEE);
        // A name of three letters ends at 26: the data is at 32 again.
        assert_eq!(
            full_information(&w("Odd"), 3, &data[..3], &mut out),
            (Fit::All, 35)
        );
        assert_eq!(out[8], 32);
        // Exactly enough; one short; the header and part of the name;
        // the header alone.
        let mut exact = [0xEEu8; 38];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut exact).0,
            Fit::All
        );
        let mut short = [0xEEu8; 37];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut short),
            (Fit::Part, 38)
        );
        assert_eq!(short[32..37], data[..5]);
        let mut name_cut = [0xEEu8; 23];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut name_cut),
            (Fit::Part, 38)
        );
        assert_eq!(name_cut[16..], [8, 0, 0, 0, b'T', 0, b'e']);
        let mut header = [0xEEu8; 20];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut header),
            (Fit::Part, 38)
        );
        assert_eq!(header[8], 32);
        // Not even the header: untouched.
        let mut nothing = [0xEEu8; 19];
        assert_eq!(
            full_information(&w("Text"), 1, &data, &mut nothing),
            (Fit::Nothing, 38)
        );
        assert_eq!(nothing, [0xEE; 19]);
        // No data: the value ends with its name, and says so.
        assert_eq!(
            full_information(&w("Empty"), 3, &[], &mut out),
            (Fit::All, 30)
        );
        assert_eq!(out[8..16], [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    }

    #[test]
    fn a_value_is_reported_as_far_as_the_buffer_reaches() {
        let data = [b'n', 0, b'k', 0, 0, 0];
        let mut out = [0xEEu8; 24];
        assert_eq!(partial_information(1, &data, &mut out), (Fit::All, 18));
        assert_eq!(out[..12], [0, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0]);
        assert_eq!(out[12..18], data);
        assert_eq!(out[18], 0xEE, "nothing past the value");
        // Exactly enough.
        let mut exact = [0xEEu8; 18];
        assert_eq!(partial_information(1, &data, &mut exact).0, Fit::All);
        // The header and some of the data.
        let mut part = [0xEEu8; 14];
        assert_eq!(partial_information(1, &data, &mut part), (Fit::Part, 18));
        assert_eq!(part, [0, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0, b'n', 0]);
        let mut header = [0xEEu8; 12];
        assert_eq!(partial_information(1, &data, &mut header), (Fit::Part, 18));
        assert_eq!(header[8], 6);
        // Not even the header: untouched.
        let mut short = [0xEEu8; 11];
        assert_eq!(
            partial_information(1, &data, &mut short),
            (Fit::Nothing, 18)
        );
        assert_eq!(short, [0xEE; 11]);
        assert_eq!(partial_information(1, &data, &mut []), (Fit::Nothing, 18));
        // A value without data fits its header.
        assert_eq!(partial_information(3, &[], &mut header), (Fit::All, 12));
    }

    #[test]
    fn the_aligned_partial_form_has_no_title_index() {
        let data = [b'n', 0, b'k', 0, 0, 0];
        let mut out = [0xEEu8; 16];
        let form = |out: &mut [u8]| partial_align64_information(1, &data, out);
        assert_eq!(form(&mut out), (Fit::All, 14));
        assert_eq!(out[..8], [1, 0, 0, 0, 6, 0, 0, 0]);
        assert_eq!(out[8..14], data);
        assert_eq!(out[14..], [0xEE; 2], "nothing past the value");
        assert_eq!(form(&mut out[..14]).0, Fit::All, "exactly enough");
        // The header and some of the data; the header alone.
        let mut part = [0xEEu8; 11];
        assert_eq!(form(&mut part), (Fit::Part, 14));
        assert_eq!(part, [1, 0, 0, 0, 6, 0, 0, 0, b'n', 0, b'k']);
        assert_eq!(form(&mut part[..8]), (Fit::Part, 14));
        // Not even the header: untouched.
        let mut short = [0xEEu8; 7];
        assert_eq!(form(&mut short), (Fit::Nothing, 14));
        assert_eq!(short, [0xEE; 7]);
        // A value without data is its header.
        assert_eq!(
            partial_align64_information(3, &[], &mut out[..8]),
            (Fit::All, 8)
        );
    }

    #[test]
    fn descendant_check_walks_parents_and_rejects_deleted_keys() {
        let (mut hive, system) = hive();
        let root = hive.root().unwrap();
        let machine = hive.open(root, &w("Machine")).unwrap();
        let (services, _) = hive.create(system, &w("Services")).unwrap();
        let (software, _) = hive.create(root, &w("Software")).unwrap();

        assert!(hive.is_descendant(root, root));
        assert!(hive.is_descendant(root, services));
        assert!(hive.is_descendant(machine, services));
        assert!(hive.is_descendant(services, services));
        assert!(!hive.is_descendant(services, root));
        assert!(!hive.is_descendant(machine, software));
        assert!(!hive.is_descendant(software, services));

        hive.delete(software).unwrap();
        assert!(!hive.is_descendant(software, root));
        assert!(!hive.is_descendant(root, software));
    }

    #[test]
    fn subtree_open_handles_and_remove_subtree() {
        let (mut hive, system) = hive();
        let root = hive.root().unwrap();
        let (branch, _) = hive.create(system, &w("Branch")).unwrap();
        let (child, _) = hive.create(branch, &w("Child")).unwrap();
        let (leaf, _) = hive.create(child, &w("Leaf")).unwrap();
        hive.set_value(leaf, &w("V"), 4, &1u32.to_le_bytes())
            .unwrap();

        assert_eq!(hive.subtree_has_open_handles(branch), Ok(false));
        hive.opened(leaf);
        assert_eq!(hive.subtree_has_open_handles(branch), Ok(true));

        // Root cannot be removed; open handles block non-forced removal.
        assert_eq!(hive.remove_subtree(root, true), Err(Error::HasSubkeys));
        assert_eq!(hive.remove_subtree(branch, false), Err(Error::HasSubkeys));
        assert_eq!(hive.open(system, &w("Branch\\Child\\Leaf")), Ok(leaf));

        // Forced removal detaches and deletes the entire subtree even with open handles.
        assert_eq!(hive.remove_subtree(branch, true), Ok(()));
        assert_eq!(hive.open(system, &w("Branch")), Err(Error::NotFound));
        assert_eq!(hive.open(leaf, &[]), Err(Error::Deleted));
        assert_eq!(hive.subtree_has_open_handles(branch), Err(Error::Deleted));
        assert_eq!(hive.remove_subtree(branch, false), Err(Error::Deleted));
        // Parent's longest subkey lengths reset when its last child is removed.
        let sys_info = hive.info(system).unwrap();
        assert_eq!(sys_info.subkeys, 0);
        assert_eq!(sys_info.max_name_len, 0);
        assert_eq!(sys_info.max_class_len, 0);

        // Non-forced removal succeeds when no handles are open and preserves siblings.
        let (keep, _) = hive.create(system, &w("Keep")).unwrap();
        let (drop_me, _) = hive.create(system, &w("DropMe")).unwrap();
        let (nested, _) = hive.create(drop_me, &w("Nested")).unwrap();
        assert_eq!(hive.remove_subtree(drop_me, false), Ok(()));
        assert_eq!(hive.open(system, &w("Keep")), Ok(keep));
        assert_eq!(hive.open(nested, &[]), Err(Error::Deleted));
    }

    #[test]
    fn key_slab_reuses_deleted_slots_and_preserves_stable_ids() {
        let (mut hive, system) = hive();
        let mut keys = Vec::new();
        for i in 0..32u32 {
            let name = alloc::format!("Sub{i}");
            let (k, created) = hive.create(system, &w(&name)).unwrap();
            assert!(created);
            keys.push(k);
        }
        // Delete half of them and re-create; deleted IDs never alias live keys.
        for &k in &keys[..16] {
            hive.delete(k).unwrap();
        }
        for i in 0..16u32 {
            let name = alloc::format!("Reborn{i}");
            let (k, created) = hive.create(system, &w(&name)).unwrap();
            assert!(created);
            assert!(hive.open(k, &[]).is_ok());
            assert!(!keys[16..].contains(&k));
        }
        for &k in &keys[16..] {
            assert_eq!(hive.open(k, &[]), Ok(k));
        }
        // Deferred free: a deleted key with open > 0 is reused once closed.
        let held = keys[16];
        hive.opened(held);
        hive.delete(held).unwrap();
        assert_eq!(hive.open(held, &[]), Err(Error::Deleted));
        let (other, _) = hive.create(system, &w("Other")).unwrap();
        assert_ne!(other, held, "slot with open handle must not be reused");
        hive.closed(held);
        let (reused, _) = hive.create(system, &w("Reused")).unwrap();
        assert_eq!(reused, held, "closed deleted slot reused in O(1)");
        // Out-of-bounds KeyId fails cleanly instead of panicking.
        assert_eq!(
            hive.open(KeyId::from_index(999_999), &[]),
            Err(Error::Deleted)
        );
        hive.closed(KeyId::from_index(999_999));
    }

    #[test]
    fn live_hive_and_value_quotas_enforce_and_reclaim() {
        // Root ("REGISTRY" = 16 bytes) + subkey ("Sub" = 6 bytes) = 22 bytes.
        let mut hive = Hive::with_quota(100);
        let root = hive.root().unwrap();
        let base_root = hive.live_bytes();
        assert_eq!(base_root, ROOT.len() * 2);

        let (sub, _) = hive.create(root, &w("Sub")).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6);

        // Value name "V" (2 bytes) + 70 bytes data -> total 94 <= 100.
        hive.set_value(sub, &w("V"), 3, &[0xAB; 70]).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6 + 2 + 70);

        // Second value pushing total past 100 fails without changing live_bytes or state.
        assert_eq!(
            hive.set_value(sub, &w("W"), 3, &[1; 10]),
            Err(Error::QuotaExceeded)
        );
        assert_eq!(hive.live_bytes(), base_root + 6 + 2 + 70);
        assert_eq!(hive.value(sub, &w("W")), Err(Error::NotFound));

        // Overwriting "V" with same/smaller data succeeds and reclaims delta.
        hive.set_value(sub, &w("V"), 3, &[0xCD; 20]).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6 + 2 + 20);

        // Class and security writes are also accounted and capped.
        hive.set_class(sub, &[1; 30]).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6 + 2 + 20 + 30);
        assert_eq!(hive.set_security(sub, &[2; 40]), Err(Error::QuotaExceeded));
        hive.set_security(sub, &[2; 10]).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6 + 2 + 20 + 30 + 10);

        // Deleting a value reclaims its name + data.
        hive.delete_value(sub, &w("V")).unwrap();
        assert_eq!(hive.live_bytes(), base_root + 6 + 30 + 10);

        // Deleting the key reclaims its name, class, and security descriptor.
        hive.delete(sub).unwrap();
        assert_eq!(hive.live_bytes(), base_root);

        // Subtree removal reclaims every descendant's payload bytes.
        let (branch, _) = hive.create(root, &w("Branch")).unwrap();
        let (leaf, _) = hive.create(branch, &w("Leaf")).unwrap();
        hive.set_value(leaf, &w("X"), 3, &[9; 12]).unwrap();
        assert!(hive.live_bytes() > base_root);
        hive.remove_subtree(branch, true).unwrap();
        assert_eq!(hive.live_bytes(), base_root);

        // Single value above MAX_VALUE_BYTES fails regardless of hive quota.
        let mut big = Hive::new();
        let r = big.root().unwrap();
        let oversized = alloc::vec![0u8; MAX_VALUE_BYTES + 1];
        assert_eq!(
            big.set_value(r, &w("Huge"), 3, &oversized),
            Err(Error::QuotaExceeded)
        );
    }

    #[test]
    fn graft_quota_failure_leaves_destination_untouched() {
        let mut dst = Hive::with_quota(80);
        let dst_root = dst.root().unwrap();
        let (target, _) = dst.create(dst_root, &w("Target")).unwrap();
        let before_bytes = dst.live_bytes();

        let mut src = Hive::new();
        let src_root = src.root().unwrap();
        let (child_a, _) = src.create(src_root, &w("A")).unwrap();
        src.set_value(child_a, &w("Small"), 3, &[1u8; 4]).unwrap();
        let (child_b, _) = src.create(src_root, &w("B")).unwrap();
        src.set_value(child_b, &w("TooBig"), 3, &[2u8; 64]).unwrap();

        assert_eq!(dst.graft(target, &src, src_root), Err(Error::QuotaExceeded));
        assert_eq!(dst.live_bytes(), before_bytes);
        assert_eq!(dst.open(target, &w("A")), Err(Error::NotFound));
        assert_eq!(dst.open(target, &w("B")), Err(Error::NotFound));
    }

    #[test]
    fn a_volatile_key_takes_only_volatile_children() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let (stable, _) = hive.create(root, &w("Stable")).unwrap();
        let (fleeting, new) = hive.create_with(stable, &w("Fleeting"), true).unwrap();
        assert!(new);
        assert_eq!(hive.is_volatile(stable), Ok(false));
        assert_eq!(hive.is_volatile(fleeting), Ok(true));
        assert_eq!(
            hive.create(fleeting, &w("Stays")),
            Err(Error::ChildMustBeVolatile)
        );
        assert_eq!(hive.open(fleeting, &w("Stays")), Err(Error::NotFound));
        let (child, _) = hive.create_with(fleeting, &w("Also"), true).unwrap();
        assert_eq!(hive.is_volatile(child), Ok(true));
        // An existing key is opened as it is, whatever is asked.
        assert_eq!(
            hive.create_with(root, &w("Stable"), true),
            Ok((stable, false))
        );
        assert_eq!(hive.create(stable, &w("Fleeting")), Ok((fleeting, false)));
        assert_eq!(hive.is_volatile(stable), Ok(false));
    }

    #[test]
    fn a_link_in_a_users_hive_does_not_lead_to_the_systems_keys() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        for path in ["Machine", "Machine\\Target", "User", "User\\A", "User\\B"] {
            hive.create(root, &w(path)).unwrap();
        }
        let mut link = |from: &str, to: &str| {
            let (link, _) = hive.create_with(root, &w(from), true).unwrap();
            hive.link_to(link, &w(to)).unwrap();
            let open = hive.open(root, &w(from)).map(|_| ());
            let reparse = hive.reparse(root, &w(from)).map(|to| to.is_some());
            (open, reparse)
        };
        let refused = Error::LinkLeavesUsers;
        for (from, to) in [("Existing", "Machine\\Target"), ("None", "Machine\\None")] {
            assert_eq!(
                link(&format!("User\\A\\{from}"), &format!("\\Registry\\{to}")),
                (Err(refused), Err(refused))
            );
        }
        // Within the users' hives, and from the places of hives and the
        // system's keys, links lead on.
        for (from, to) in [
            ("User\\A\\Classes", "User\\B"),
            ("User\\C", "Machine\\Target"),
            ("Machine\\D", "Machine\\Target"),
        ] {
            assert_eq!(
                link(from, &format!("\\Registry\\{to}")),
                (Ok(()), Ok(false))
            );
        }
    }

    #[test]
    fn open_link_stops_at_a_final_link() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let (target, _) = hive.create(root, &w("Target")).unwrap();
        let (via, _) = hive.create(root, &w("Via")).unwrap();
        hive.link_to(via, &w("\\Registry\\Target")).unwrap();
        let (link, _) = hive.create(target, &w("Link")).unwrap();
        hive.link_to(link, &w("\\Registry\\Target")).unwrap();
        assert_eq!(hive.open(root, &w("Target\\Link")), Ok(target));
        assert_eq!(hive.open_link(root, &w("Target\\Link")), Ok(link));
        // A link before the end is followed.
        assert_eq!(hive.open_link(root, &w("Via\\Link")), Ok(link));
        // A key that is not a link opens as it is.
        assert_eq!(hive.open_link(root, &w("Target")), Ok(target));
        assert_eq!(hive.open_link(root, &w("")), Ok(root));
        assert_eq!(hive.open_link(root, &w("None")), Err(Error::NotFound));
    }

    #[test]
    fn a_create_ending_at_a_link_to_nothing_is_reparsed_not_made() {
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let (sam, _) = hive.create(root, &w("SAM")).unwrap();
        let (security, _) = hive.create(root, &w("Security")).unwrap();
        let (link, _) = hive.create_with(security, &w("SAM"), true).unwrap();
        hive.link_to(link, &w("\\Registry\\SAM\\SAM")).unwrap();
        // The hive makes nothing through the link: whoever creates
        // reparses, and checks and makes the target where it is.
        assert_eq!(hive.create(root, &w("Security\\SAM")), Err(Error::NotFound));
        assert_eq!(hive.open(sam, &w("SAM")), Err(Error::NotFound));
        assert_eq!(
            hive.reparse(root, &w("Security\\SAM")),
            Ok(Some(w("\\SAM\\SAM")))
        );
        // A chain is reparsed one link at a time.
        let (first, _) = hive.create_with(security, &w("First"), true).unwrap();
        hive.link_to(first, &w("\\Registry\\Security\\SAM"))
            .unwrap();
        assert_eq!(
            hive.reparse(root, &w("Security\\First")),
            Ok(Some(w("\\Security\\SAM")))
        );
        let (made, new) = hive.create(root, &w("SAM\\SAM")).unwrap();
        assert!(new);
        assert_eq!(hive.open(root, &w("Security\\First")), Ok(made));
        assert_eq!(hive.reparse(root, &w("Security\\First")), Ok(None));
        assert_eq!(hive.reparse(root, &w("SAM")), Ok(None));
        assert_eq!(hive.reparse(root, &w("None")), Ok(None));
    }
}
