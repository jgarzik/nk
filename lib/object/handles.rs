//! The slots of a handle table that remembers what each handle may do:
//! the access granted when it was opened, and its attributes.
//!
//! A handle is its slot's index, closed slots are reused in FIFO order
//! (delaying reuse so stale handles are caught quickly while keeping
//! indices bounded), and the table never looks inside what it holds. The
//! kernel turns generic rights and `MAXIMUM_ALLOWED` into the type's
//! specific rights before a mask gets here.

use alloc::vec::Vec;

/// On whose behalf a handle is used (`KPROCESSOR_MODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Kernel,
    User,
}

impl Mode {
    /// Convert a boolean `is_kernel` flag into the corresponding handle-table mode.
    #[inline(always)]
    pub const fn from_kernel(is_kernel: bool) -> Self {
        if is_kernel { Self::Kernel } else { Self::User }
    }
}

/// What a handle is, besides its access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Attributes {
    /// Child processes get a copy (`OBJ_INHERIT`).
    pub inherit: bool,
    /// The handle cannot be closed (`OBJ_PROTECT_CLOSE`).
    pub protect_from_close: bool,
    /// Closing the handle is to be audited: its opening was, or the
    /// `ACCESS_STATE` it was opened with asked for it
    /// (`GenerateOnClose`). A handle keeps this for life and gives it to
    /// every copy made of it; no caller can set or clear it.
    pub audit_on_close: bool,
}

impl Attributes {
    /// [`bits`](Self::bits) of `protect_from_close` (`OBJ_PROTECT_CLOSE`).
    pub const PROTECT_CLOSE: u32 = 0x1;
    /// [`bits`](Self::bits) of `inherit` (`OBJ_INHERIT`).
    pub const INHERIT: u32 = 0x2;
    /// [`bits`](Self::bits) of `audit_on_close`.
    pub const AUDIT_ON_CLOSE: u32 = 0x4;

    /// What a handle opened with these `OBJ_*` attributes is. The other
    /// bits are about the open or the object, not the handle.
    pub const fn requested(object_attributes: u32) -> Self {
        Self {
            inherit: object_attributes & Self::INHERIT != 0,
            protect_from_close: object_attributes & Self::PROTECT_CLOSE != 0,
            audit_on_close: false,
        }
    }

    /// A handle that children inherit or not, and nothing else.
    pub const fn inheritable(inherit: bool) -> Self {
        Self {
            inherit,
            protect_from_close: false,
            audit_on_close: false,
        }
    }

    /// The same, audited on close or not.
    pub const fn with_audit_on_close(self, audit_on_close: bool) -> Self {
        Self {
            audit_on_close,
            ..self
        }
    }

    /// `HandleAttributes` as `OBJECT_HANDLE_INFORMATION`,
    /// `OBJECT_BASIC_INFORMATION` and the system handle lists give it.
    pub const fn bits(self) -> u32 {
        (if self.protect_from_close {
            Self::PROTECT_CLOSE
        } else {
            0
        }) | (if self.inherit { Self::INHERIT } else { 0 })
            | (if self.audit_on_close {
                Self::AUDIT_ON_CLOSE
            } else {
                0
            })
    }
}

/// Why a handle could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    /// No such handle (`STATUS_INVALID_HANDLE`).
    Invalid,
    /// The handle was not granted the access asked for
    /// (`STATUS_ACCESS_DENIED`).
    Denied,
    /// The handle is protected from close
    /// (`STATUS_HANDLE_NOT_CLOSABLE`).
    Protected,
    /// No memory for the slot; nothing was changed
    /// (`STATUS_INSUFFICIENT_RESOURCES`).
    NoMemory,
}

/// An open handle: what `OBJECT_HANDLE_INFORMATION` reports, and the
/// object.
#[derive(Debug, PartialEq, Eq)]
pub struct Handle<'a, T> {
    pub object: &'a T,
    pub granted: u32,
    pub attributes: Attributes,
}

#[derive(Debug)]
struct Slot<T> {
    object: T,
    granted: u32,
    attributes: Attributes,
}

/// Sentinel index marking the end of the intrusive FIFO free list.
const NONE: usize = usize::MAX;

#[derive(Debug)]
enum Entry<T> {
    Occupied(Slot<T>),
    /// Reserved slot owned by an in-flight `PendingHandle`: removed from the
    /// free list so no concurrent open can claim this index, but invisible to
    /// lookup, close, attribute updates, iteration, and teardown until commit.
    Reserved,
    /// Free slot linked into the table's intrusive FIFO free list (`next == NONE` at tail).
    Free {
        next: usize,
    },
}

/// A handle table's slots, each with its granted access and attributes.
///
/// Closed slots are recycled through an intrusive FIFO free list stored inside
/// `slots` itself: recently closed handles are delayed-reused in FIFO
/// order, `insert`, `close`, and `count` run in O(1), and `close` never allocates.
#[derive(Debug)]
pub struct Handles<T> {
    slots: Vec<Entry<T>>,
    free_head: usize,
    free_tail: usize,
    open_count: usize,
}

impl<T> Handles<T> {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_head: NONE,
            free_tail: NONE,
            open_count: 0,
        }
    }

    fn push_free(&mut self, index: usize) {
        self.slots[index] = Entry::Free { next: NONE };
        if self.free_tail == NONE {
            self.free_head = index;
            self.free_tail = index;
        } else {
            self.slots[self.free_tail] = Entry::Free { next: index };
            self.free_tail = index;
        }
    }

    fn unlink_free(&mut self, target: usize) {
        let mut prev = NONE;
        let mut cur = self.free_head;
        while cur != NONE {
            let next = match self.slots[cur] {
                Entry::Free { next } => next,
                Entry::Occupied(_) | Entry::Reserved => break,
            };
            if cur == target {
                if prev == NONE {
                    self.free_head = next;
                } else {
                    self.slots[prev] = Entry::Free { next };
                }
                if self.free_tail == target {
                    self.free_tail = prev;
                }
                return;
            }
            prev = cur;
            cur = next;
        }
    }

    /// Reserve the oldest free slot (FIFO delayed reuse) or a fresh slot
    /// without publishing an object in it yet.
    ///
    /// A reserved slot is invisible to `get`, `reference`, `close`,
    /// `set_attributes`, `count`, and `iter` until [`Self::commit`] publishes
    /// it, or [`Self::cancel`] returns it to the free list.
    pub fn reserve(&mut self) -> Result<usize, HandleError> {
        let index = if self.free_head != NONE {
            let idx = self.free_head;
            let next = match self.slots[idx] {
                Entry::Free { next } => next,
                Entry::Occupied(_) | Entry::Reserved => NONE,
            };
            self.free_head = next;
            if next == NONE {
                self.free_tail = NONE;
            }
            idx
        } else {
            self.slots
                .try_reserve(1)
                .map_err(|_| HandleError::NoMemory)?;
            let idx = self.slots.len();
            self.slots.push(Entry::Reserved);
            return Ok(idx);
        };
        self.slots[index] = Entry::Reserved;
        Ok(index)
    }

    /// Publish `(object, granted, attributes)` into a previously [`Self::reserve`]d
    /// slot `index`. Returns `HandleError::Invalid` if `index` is not reserved.
    pub fn commit(
        &mut self,
        index: usize,
        object: T,
        granted: u32,
        attributes: Attributes,
    ) -> Result<(), HandleError> {
        let Some(slot) = self.slots.get_mut(index) else {
            return Err(HandleError::Invalid);
        };
        if !matches!(slot, Entry::Reserved) {
            return Err(HandleError::Invalid);
        }
        *slot = Entry::Occupied(Slot {
            object,
            granted,
            attributes,
        });
        self.open_count += 1;
        Ok(())
    }

    /// Atomically publish two previously [`Self::reserve`]d slots in the same
    /// table so either both become live or neither is modified.
    pub fn commit_pair(
        &mut self,
        first: (usize, T, u32, Attributes),
        second: (usize, T, u32, Attributes),
    ) -> Result<(), HandleError> {
        let (i1, o1, g1, a1) = first;
        let (i2, o2, g2, a2) = second;
        if i1 == i2
            || !matches!(self.slots.get(i1), Some(Entry::Reserved))
            || !matches!(self.slots.get(i2), Some(Entry::Reserved))
        {
            return Err(HandleError::Invalid);
        }
        self.slots[i1] = Entry::Occupied(Slot {
            object: o1,
            granted: g1,
            attributes: a1,
        });
        self.slots[i2] = Entry::Occupied(Slot {
            object: o2,
            granted: g2,
            attributes: a2,
        });
        self.open_count += 2;
        Ok(())
    }

    /// Release a previously [`Self::reserve`]d slot back to the free list
    /// without touching any live handle. Returns `true` if `index` was
    /// reserved and freed, or `false` if the table was already drained/cleared.
    pub fn cancel(&mut self, index: usize) -> bool {
        if matches!(self.slots.get(index), Some(Entry::Reserved)) {
            self.push_free(index);
            true
        } else {
            false
        }
    }

    /// Open a handle to `object` in the oldest free slot (FIFO delayed reuse)
    /// or a fresh slot and return its index.
    pub fn insert(
        &mut self,
        object: T,
        granted: u32,
        attributes: Attributes,
    ) -> Result<usize, HandleError> {
        let index = self.reserve()?;
        self.commit(index, object, granted, attributes)?;
        Ok(index)
    }

    /// Open a handle to `object` at the exact slot `index` (growing the table
    /// with empty slots as needed). Used by handle inheritance so inherited
    /// handles keep the exact numeric handle values they had in the parent.
    /// Returns `HandleError::Invalid` if `index` is already occupied or reserved.
    pub fn insert_at(
        &mut self,
        index: usize,
        object: T,
        granted: u32,
        attributes: Attributes,
    ) -> Result<(), HandleError> {
        if index < self.slots.len() {
            if !matches!(self.slots[index], Entry::Free { .. }) {
                return Err(HandleError::Invalid);
            }
            self.unlink_free(index);
        } else {
            let old_len = self.slots.len();
            let extra = index
                .checked_add(1)
                .ok_or(HandleError::NoMemory)?
                .saturating_sub(old_len);
            self.slots
                .try_reserve(extra)
                .map_err(|_| HandleError::NoMemory)?;
            self.slots
                .resize_with(index + 1, || Entry::Free { next: NONE });
            for gap in old_len..index {
                self.push_free(gap);
            }
        }
        self.slots[index] = Entry::Occupied(Slot {
            object,
            granted,
            attributes,
        });
        self.open_count += 1;
        Ok(())
    }

    /// Handle `index`, if it is open.
    pub fn get(&self, index: usize) -> Option<Handle<'_, T>> {
        let Entry::Occupied(slot) = self.slots.get(index)? else {
            return None;
        };
        Some(Handle {
            object: &slot.object,
            granted: slot.granted,
            attributes: slot.attributes,
        })
    }

    /// The object handle `index` names, for a caller that wants
    /// `desired` access to it. User mode gets it only if the handle was
    /// granted every right asked for; kernel mode is not checked
    /// ([`ObReferenceObjectByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle)).
    pub fn reference(&self, index: usize, desired: u32, mode: Mode) -> Result<&T, HandleError> {
        let handle = self.get(index).ok_or(HandleError::Invalid)?;
        if mode == Mode::User && desired & !handle.granted != 0 {
            return Err(HandleError::Denied);
        }
        Ok(handle.object)
    }

    /// Close handle `index` and return what it named. A handle
    /// protected from close stays open, whoever asks: what follows (a
    /// status for user mode, a bug check for a kernel handle) is the
    /// kernel's to decide.
    pub fn close(&mut self, index: usize) -> Result<T, HandleError> {
        match self.slots.get(index) {
            None | Some(Entry::Free { .. } | Entry::Reserved) => return Err(HandleError::Invalid),
            Some(Entry::Occupied(open)) if open.attributes.protect_from_close => {
                return Err(HandleError::Protected);
            }
            Some(Entry::Occupied(_)) => {}
        }
        let prev = core::mem::replace(&mut self.slots[index], Entry::Free { next: NONE });
        let Entry::Occupied(slot) = prev else {
            return Err(HandleError::Invalid);
        };
        self.open_count -= 1;
        self.push_free(index);
        Ok(slot.object)
    }

    /// Update `index`'s `inherit` and `protect_from_close` attributes.
    /// `audit_on_close` stays what it was.
    pub fn set_attributes(
        &mut self,
        index: usize,
        attributes: Attributes,
    ) -> Result<(), HandleError> {
        let Some(Entry::Occupied(slot)) = self.slots.get_mut(index) else {
            return Err(HandleError::Invalid);
        };
        slot.attributes = attributes.with_audit_on_close(slot.attributes.audit_on_close);
        Ok(())
    }

    /// Open handles (O(1)).
    pub fn count(&self) -> usize {
        self.open_count
    }

    /// Iterate over every open `(index, Handle)` in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (usize, Handle<'_, T>)> {
        self.slots.iter().enumerate().filter_map(|(i, entry)| {
            let Entry::Occupied(slot) = entry else {
                return None;
            };
            Some((
                i,
                Handle {
                    object: &slot.object,
                    granted: slot.granted,
                    attributes: slot.attributes,
                },
            ))
        })
    }

    /// Take every open entry out of the table, ignoring `protect_from_close`,
    /// for process handle-table teardown.
    pub fn drain_all(&mut self) -> Vec<T> {
        let mut out = Vec::new();
        self.free_head = NONE;
        self.free_tail = NONE;
        let len = self.slots.len();
        for i in 0..len {
            let prev = core::mem::replace(&mut self.slots[i], Entry::Free { next: NONE });
            if let Entry::Occupied(open) = prev {
                out.push(open.object);
            }
            self.push_free(i);
        }
        self.open_count = 0;
        out
    }

    /// The memory the table itself occupies, in bytes. It grows with the
    /// most handles ever open at once and is kept.
    pub fn storage(&self) -> usize {
        self.slots.capacity() * size_of::<Entry<T>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Attributes = Attributes::inheritable(false);
    const INHERIT: Attributes = Attributes::inheritable(true);
    const PROTECTED: Attributes = Attributes::requested(Attributes::PROTECT_CLOSE);

    const READ: u32 = 0x1;
    const WRITE: u32 = 0x2;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    /// The bits are Windows' (`NtQueryObject` of an audited event: 4; then
    /// 6 made inheritable, 5 made protected), and nothing done to the
    /// handle clears the audit.
    #[test]
    fn audit_on_close_is_for_the_life_of_the_handle() {
        let audited = INHERIT.with_audit_on_close(true);
        assert_eq!((PLAIN.bits(), INHERIT.bits(), PROTECTED.bits()), (0, 2, 1));
        assert_eq!(audited.bits(), 6);
        assert_eq!(Attributes::requested(!0).bits(), 3);
        let mut handles = Handles::new();
        let h = handles.insert('a', READ, audited).unwrap();
        for (given, seen) in [(PROTECTED, 5), (PLAIN, 4), (INHERIT, 6)] {
            handles.set_attributes(h, given).unwrap();
            assert_eq!(handles.get(h).unwrap().attributes.bits(), seen);
        }
        let plain = handles.insert('b', READ, PLAIN).unwrap();
        handles.set_attributes(plain, audited).unwrap();
        assert_eq!(handles.get(plain).unwrap().attributes.bits(), 2);
    }

    #[test]
    fn handle_slots_reuse_in_fifo_order() {
        let mut handles = Handles::new();
        assert_eq!(handles.count(), 0);
        assert_eq!(handles.storage(), 0);
        assert_eq!(handles.insert('a', READ, PLAIN), Ok(0));
        assert_eq!(handles.insert('b', WRITE, INHERIT), Ok(1));
        assert_eq!(handles.insert('c', READ | WRITE, PLAIN), Ok(2));
        assert_eq!(handles.count(), 3);
        // Closed slots are recycled in FIFO order (delayed reuse):
        // closing 1 then 0 recycles 1 first, then 0, then allocates fresh slot 3.
        assert_eq!(handles.close(1), Ok('b'));
        assert_eq!(handles.close(0), Ok('a'));
        assert_eq!(handles.count(), 1);
        assert_eq!(handles.insert('d', 0, PLAIN), Ok(1));
        assert_eq!(handles.insert('e', 0, PLAIN), Ok(0));
        assert_eq!(handles.insert('f', 0, PLAIN), Ok(3));
        assert_eq!(handles.get(1).map(|h| *h.object), Some('d'));
        assert_eq!(handles.get(0).map(|h| *h.object), Some('e'));
        assert_eq!(handles.get(2).map(|h| *h.object), Some('c'));
        assert_eq!(handles.count(), 4);
    }

    #[test]
    fn insert_at_preserves_exact_slot_indices() {
        let mut parent = Handles::new();
        let i0 = parent.insert('a', READ, PLAIN).unwrap();
        let i1 = parent.insert('b', WRITE, INHERIT).unwrap();
        let i2 = parent.insert('c', READ, PLAIN).unwrap();
        let i3 = parent.insert('d', READ | WRITE, INHERIT).unwrap();
        assert_eq!((i0, i1, i2, i3), (0, 1, 2, 3));

        let mut child = Handles::new();
        for (idx, h) in parent.iter() {
            if h.attributes.inherit {
                child
                    .insert_at(idx, *h.object, h.granted, h.attributes)
                    .unwrap();
            }
        }
        assert_eq!(child.count(), 2);
        assert_eq!(child.get(0), None);
        assert_eq!(
            child.get(1).map(|h| (*h.object, h.granted)),
            Some(('b', WRITE))
        );
        assert_eq!(child.get(2), None);
        assert_eq!(
            child.get(3).map(|h| (*h.object, h.granted)),
            Some(('d', READ | WRITE))
        );
        // Occupied slot is refused; normal insert reuses lowest gap (slot 0).
        assert_eq!(
            child.insert_at(1, 'x', READ, PLAIN),
            Err(HandleError::Invalid)
        );
        assert_eq!(child.insert('e', READ, PLAIN), Ok(0));
    }

    #[test]
    fn a_handle_keeps_its_access_and_attributes() {
        let mut handles = Handles::new();
        let index = handles.insert(7u8, READ | SYNCHRONIZE, INHERIT).unwrap();
        let expected = Handle {
            object: &7,
            granted: READ | SYNCHRONIZE,
            attributes: INHERIT,
        };
        assert_eq!(handles.get(index), Some(expected));
        // A slot used again starts afresh.
        assert_eq!(handles.close(index), Ok(7));
        assert_eq!(handles.insert(8, WRITE, PLAIN), Ok(index));
        let expected = Handle {
            object: &8,
            granted: WRITE,
            attributes: PLAIN,
        };
        assert_eq!(handles.get(index), Some(expected));
        assert_eq!(Attributes::default(), PLAIN);
    }

    #[test]
    fn a_closed_or_unknown_handle_names_nothing() {
        let mut handles = Handles::new();
        assert_eq!(handles.get(0), None);
        assert_eq!(handles.close(0), Err(HandleError::Invalid));
        let index = handles.insert(5u8, READ, PLAIN).unwrap();
        assert_eq!(handles.get(index + 1), None);
        assert_eq!(handles.close(usize::MAX), Err(HandleError::Invalid));
        for mode in [Mode::Kernel, Mode::User] {
            let unknown = handles.reference(index + 1, 0, mode);
            assert_eq!(unknown, Err(HandleError::Invalid));
        }
        assert_eq!(handles.close(index), Ok(5));
        // Closed: it is gone, and closing it again fails.
        assert_eq!(handles.get(index), None);
        assert_eq!(handles.close(index), Err(HandleError::Invalid));
        let closed = handles.reference(index, 0, Mode::Kernel);
        assert_eq!(closed, Err(HandleError::Invalid));
        assert_eq!(handles.count(), 0);
    }

    #[test]
    fn user_mode_gets_only_the_access_the_handle_was_granted() {
        let mut handles = Handles::new();
        let index = handles.insert('o', READ | SYNCHRONIZE, PLAIN).unwrap();
        let none = handles.insert('n', 0, PLAIN).unwrap();
        let cases = [
            (index, 0, Ok(&'o')),
            (index, READ, Ok(&'o')),
            (index, SYNCHRONIZE, Ok(&'o')),
            (index, READ | SYNCHRONIZE, Ok(&'o')),
            (index, WRITE, Err(HandleError::Denied)),
            // One right too many spoils the rest.
            (index, READ | WRITE, Err(HandleError::Denied)),
            (index, u32::MAX, Err(HandleError::Denied)),
            (none, 0, Ok(&'n')),
            (none, READ, Err(HandleError::Denied)),
        ];
        for (handle, desired, expected) in cases {
            let user = handles.reference(handle, desired, Mode::User);
            assert_eq!(user, expected, "{handle} {desired:#x}");
            // Kernel mode is not held to the mask.
            let kernel = handles.reference(handle, desired, Mode::Kernel);
            assert_eq!(kernel.ok(), handles.get(handle).map(|h| h.object));
        }
    }

    #[test]
    fn a_protected_handle_is_not_closed() {
        let mut handles = Handles::new();
        let index = handles.insert('p', READ, PROTECTED).unwrap();
        assert_eq!(handles.close(index), Err(HandleError::Protected));
        assert_eq!(handles.count(), 1);
        assert_eq!(handles.reference(index, READ, Mode::User), Ok(&'p'));
        let other = handles.insert('q', READ, INHERIT).unwrap();
        assert_eq!(handles.close(other), Ok('q'));
    }

    #[test]
    fn the_table_keeps_the_room_of_its_fullest_moment() {
        let mut handles = Handles::new();
        for n in 0..10u64 {
            handles.insert(n, 0, PLAIN).unwrap();
        }
        let storage = handles.storage();
        assert!(storage >= 10 * size_of::<u64>());
        for n in 0..10 {
            handles.close(n).unwrap();
        }
        assert_eq!(handles.count(), 0);
        assert_eq!(handles.storage(), storage);
        // And fills up again without growing.
        for n in 0..10u64 {
            handles.insert(n, 0, PLAIN).unwrap();
        }
        assert_eq!(handles.storage(), storage);
    }

    #[test]
    fn iter_and_drain_all_cover_every_open_slot() {
        let mut handles = Handles::new();
        let a = handles.insert('a', READ, INHERIT).unwrap();
        let b = handles.insert('b', WRITE, PROTECTED).unwrap();
        let c = handles.insert('c', READ | WRITE, PLAIN).unwrap();
        assert_eq!(handles.close(c), Ok('c'));
        let listed: Vec<(usize, char, bool)> = handles
            .iter()
            .map(|(i, h)| (i, *h.object, h.attributes.inherit))
            .collect();
        assert_eq!(listed, alloc::vec![(a, 'a', true), (b, 'b', false)]);
        let drained = handles.drain_all();
        assert_eq!(drained, alloc::vec!['a', 'b']);
        assert_eq!(handles.count(), 0);
    }

    #[test]
    fn set_attributes_toggles_inherit_and_protect() {
        let mut handles = Handles::new();
        let h = handles.insert('x', READ, PLAIN).unwrap();
        assert_eq!(handles.set_attributes(h, PROTECTED), Ok(()));
        assert_eq!(handles.close(h), Err(HandleError::Protected));
        assert_eq!(handles.set_attributes(h, INHERIT), Ok(()));
        assert!(handles.get(h).unwrap().attributes.inherit);
        assert_eq!(handles.close(h), Ok('x'));
        assert_eq!(handles.set_attributes(h, PLAIN), Err(HandleError::Invalid));
    }

    #[test]
    fn reserved_slot_is_invisible_until_committed() {
        let mut handles = Handles::new();
        let r = handles.reserve().unwrap();
        assert_eq!(r, 0);
        // Reserved slot cannot be named, referenced, closed, or mutated.
        assert_eq!(handles.count(), 0);
        assert_eq!(handles.get(r), None);
        assert_eq!(
            handles.reference(r, 0, Mode::Kernel),
            Err(HandleError::Invalid)
        );
        assert_eq!(handles.close(r), Err(HandleError::Invalid));
        assert_eq!(
            handles.set_attributes(r, PROTECTED),
            Err(HandleError::Invalid)
        );
        assert_eq!(handles.iter().count(), 0);
        assert_eq!(
            handles.insert_at(r, 'x', READ, PLAIN),
            Err(HandleError::Invalid)
        );
        // Another concurrent open gets the next slot, not the reserved one.
        let other = handles.insert('b', READ, PLAIN).unwrap();
        assert_eq!(other, 1);
        assert_eq!(handles.count(), 1);
        // Committing publishes the reserved slot atomically.
        assert_eq!(handles.commit(r, 'a', WRITE, PROTECTED), Ok(()));
        assert_eq!(handles.count(), 2);
        assert_eq!(handles.reference(r, WRITE, Mode::User), Ok(&'a'));
        assert_eq!(handles.close(r), Err(HandleError::Protected));
        // Double commit fails.
        assert_eq!(
            handles.commit(r, 'z', READ, PLAIN),
            Err(HandleError::Invalid)
        );
    }

    #[test]
    fn cancel_returns_reserved_slot_and_drain_ignores_reserved() {
        let mut handles = Handles::new();
        let r0 = handles.reserve().unwrap();
        let r1 = handles.reserve().unwrap();
        assert_eq!((r0, r1), (0, 1));
        assert!(handles.cancel(r0));
        // Canceling twice is a safe no-op.
        assert!(!handles.cancel(r0));
        // Freed reserved slot is recycled on next reserve/insert.
        let reused = handles.insert('a', READ, PLAIN).unwrap();
        assert_eq!(reused, r0);
        // `drain_all` drains only occupied entries and leaves `cancel(r1)` a no-op.
        let drained = handles.drain_all();
        assert_eq!(drained, alloc::vec!['a']);
        assert_eq!(handles.count(), 0);
        assert!(!handles.cancel(r1));
        assert_eq!(
            handles.commit(r1, 'b', READ, PLAIN),
            Err(HandleError::Invalid)
        );
    }

    #[test]
    fn commit_pair_is_atomic_even_with_protect_from_close() {
        let mut handles = Handles::new();
        let r0 = handles.reserve().unwrap();
        let r1 = handles.reserve().unwrap();
        // Same-slot pair is rejected without mutating `r0`.
        assert_eq!(
            handles.commit_pair((r0, 'a', READ, PROTECTED), (r0, 'b', WRITE, PLAIN)),
            Err(HandleError::Invalid)
        );
        assert_eq!(handles.count(), 0);
        assert_eq!(handles.get(r0), None);
        // Invalid second slot leaves `r0` (even with `PROTECTED`) uncommitted.
        assert_eq!(
            handles.commit_pair((r0, 'a', READ, PROTECTED), (99, 'b', WRITE, PLAIN)),
            Err(HandleError::Invalid)
        );
        assert_eq!(handles.count(), 0);
        assert_eq!(handles.get(r0), None);
        // Valid pair commits both slots together.
        assert_eq!(
            handles.commit_pair((r0, 'a', READ, PROTECTED), (r1, 'b', WRITE, INHERIT)),
            Ok(())
        );
        assert_eq!(handles.count(), 2);
        assert_eq!(handles.reference(r0, READ, Mode::User), Ok(&'a'));
        assert_eq!(handles.reference(r1, WRITE, Mode::User), Ok(&'b'));
        assert_eq!(handles.close(r0), Err(HandleError::Protected));
    }

    #[test]
    fn mode_attributes_and_insert_at_unlink_free_positions() {
        assert_eq!(Mode::from_kernel(true), Mode::Kernel);
        assert_eq!(Mode::from_kernel(false), Mode::User);
        assert!(Attributes::inheritable(true).inherit);
        assert!(!Attributes::inheritable(false).inherit);
        assert!(!Attributes::inheritable(true).protect_from_close);

        // Create 4 free slots in the FIFO free list [0 -> 1 -> 2 -> 3], then
        // insert_at into middle (2), tail (3), head (0), and single remaining (1).
        let mut handles = Handles::new();
        handles.insert_at(4, 'e', READ, PLAIN).unwrap();
        assert_eq!(handles.count(), 1);
        // Occupied slot rejected.
        assert_eq!(
            handles.insert_at(4, 'x', READ, PLAIN),
            Err(HandleError::Invalid)
        );
        // Unlink middle, tail, head, and sole remaining free slot.
        handles.insert_at(2, 'c', READ, PLAIN).unwrap();
        handles.insert_at(3, 'd', READ, PLAIN).unwrap();
        handles.insert_at(0, 'a', READ, PLAIN).unwrap();
        handles.insert_at(1, 'b', READ, PLAIN).unwrap();
        assert_eq!(handles.count(), 5);
        // Next reserve grows table cleanly since free list is now empty.
        let r5 = handles.reserve().unwrap();
        assert_eq!(r5, 5);
        assert_eq!(
            handles.insert_at(r5, 'y', READ, PLAIN),
            Err(HandleError::Invalid)
        );
        assert_eq!(handles.close(r5), Err(HandleError::Invalid));
        assert_eq!(
            handles.commit(99, 'z', READ, PLAIN),
            Err(HandleError::Invalid)
        );
    }
}
