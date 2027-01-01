//! The page-frame-number database: one entry per physical frame, and the
//! lists of frames that hold a file's data but are mapped nowhere.
//!
//! The states are Windows' (`_MMLISTS`): zeroed, free, standby,
//! modified, modified-no-write, bad, active and transition. The free
//! and zeroed frames are the frame bitmap's (`frames`), which also
//! hands out the contiguous runs the pool and drivers need; NK zeroes a
//! frame when it hands it out, so "zeroed" is never a separate list.
//! Standby, modified, modified-no-write and bad are linked lists through
//! the entries themselves, as in Windows.
//!
//! An entry's counts follow Windows' rule: `share_count` is the number of
//! valid page-table entries that map the frame; `ref_count` is one for
//! "some valid entry maps it" plus one per I/O or lock in progress. A
//! frame goes onto a list only when `ref_count` reaches zero, and onto
//! the one its `MODIFIED` flag and its section's no-write setting name.
//!
//! The database is memory, reached through a slice, so the host tests
//! drive every transition.

use crate::lib::memory::addr::{PageCount, Pfn, ProtoPte};

/// No entry: the end of a list.
pub const NONE: u32 = u32::MAX;

/// Where a frame is: Windows' `_MMLISTS` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Location {
    Zeroed = 0,
    Free = 1,
    Standby = 2,
    Modified = 3,
    ModifiedNoWrite = 4,
    Bad = 5,
    Active = 6,
    Transition = 7,
}

impl Location {
    const ALL: [Self; 8] = [
        Self::Zeroed,
        Self::Free,
        Self::Standby,
        Self::Modified,
        Self::ModifiedNoWrite,
        Self::Bad,
        Self::Active,
        Self::Transition,
    ];

    /// The index of the linked list a frame in this state is on.
    fn list(self) -> Option<usize> {
        match self {
            Self::Standby => Some(0),
            Self::Modified => Some(1),
            Self::ModifiedNoWrite => Some(2),
            Self::Bad => Some(3),
            _ => None,
        }
    }
}

/// What became of a frame whose mapping was removed ([`PfnDb::unshare`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unshared {
    /// Other mappings still point at the frame; it stays active.
    StillMapped,
    /// The last mapping left, while a reference (I/O or lock) still holds
    /// the frame in transition.
    Transition,
    /// The last mapping and last reference left; the frame is now on this
    /// list.
    Listed(Location),
}

/// `Pfn.flags`.
pub mod flag {
    /// The frame's contents differ from the file's.
    pub const MODIFIED: u8 = 0x01;
    /// A read into the frame is in flight; collided faults wait for it.
    pub const READ_IN_PROGRESS: u8 = 0x02;
    /// A write of the frame is in flight.
    pub const WRITE_IN_PROGRESS: u8 = 0x04;
    /// The read into the frame failed.
    pub const IN_PAGE_ERROR: u8 = 0x08;
    /// The frame holds a page of a section, owned by a prototype PTE
    /// (`Pfn.pte`); else it is the kernel's (pool, stacks, tables).
    pub const PROTOTYPE: u8 = 0x10;
    /// The frame holds a private, COW, or relocated-image user page owned by
    /// one address space (`Pfn.pte` holds the `(root_pfn, page_vpn)` owner id).
    pub const PRIVATE_USER: u8 = 0x20;
    /// A [`PRIVATE_USER`] frame that retains a clean backing paging-file slot
    /// in `Pfn.original_pte` (`(pf_index << 32) | page_offset`) so clean
    /// re-eviction skips disk writes.
    pub const HAS_SWAP_SLOT: u8 = 0x40;
}

/// Pack a `(pf_index, page_offset)` paging-file slot into a `ProtoPte`.
#[inline]
const fn encode_swap_slot(pf_index: u8, page_offset: u32) -> ProtoPte {
    ProtoPte::from_raw(((pf_index as u64) << 32) | (page_offset as u64))
}

/// Unpack a `(pf_index, page_offset)` paging-file slot from `original_pte`.
#[inline]
const fn decode_swap_slot(raw: ProtoPte) -> (u8, u32) {
    let bits = raw.raw();
    (((bits >> 32) & 0xFF) as u8, bits as u32)
}

/// Validated prototype-PTE identity stored in a prototype [`PfnEntry`] entry.
///
/// # Invariants
/// `pte` is the valid kernel address of a live `Subsection` prototype PTE
/// slot, and `original_pte` encodes the subsection descriptor matching that
/// slot so `locate_proto(original_pte, pte)` resolves to a live `Subsection`
/// and `ControlArea` for as long as the frame remains a prototype frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoBacking {
    pte: u64,
    original_pte: ProtoPte,
}

impl ProtoBacking {
    /// Construct a validated prototype backing descriptor.
    ///
    /// # Safety
    /// `pte` must point to a live prototype PTE inside a `Subsection` that
    /// outlives this PFN entry, and `original_pte` must encode that subsection.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "unsafe constructor gates prototype PTE address and descriptor validity"
    )]
    pub const unsafe fn new(pte: u64, original_pte: ProtoPte) -> Self {
        Self { pte, original_pte }
    }

    /// Address of the owning prototype PTE slot.
    #[inline]
    pub const fn pte(self) -> u64 {
        self.pte
    }

    /// Encoded original prototype PTE value restored when the frame leaves.
    #[inline]
    pub const fn original_pte(self) -> ProtoPte {
        self.original_pte
    }
}

/// One frame's database entry.
///
/// All fields are private so every state transition goes through [`PfnDb`]
/// methods that preserve list-membership, refcount, and `ProtoBacking`
/// invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PfnEntry {
    /// List links, while the frame is on a list.
    flink: u32,
    blink: u32,
    /// The address of the prototype PTE that owns the frame, for a page
    /// of a section; 0 for the kernel's frames.
    pte: u64,
    /// What the prototype PTE holds again once the frame leaves.
    original_pte: ProtoPte,
    /// The in-page or write block of the I/O in flight, while a flag
    /// says one is.
    io: u64,
    share_count: u32,
    ref_count: u16,
    location: u8,
    flags: u8,
}

impl PfnEntry {
    /// A frame the allocator holds.
    pub const FREE: Self = Self::at(Location::Free);
    /// A frame that is in use outside the database's knowledge: the
    /// kernel's, firmware's, the loader's.
    pub const IN_USE: Self = Self {
        ref_count: 1,
        ..Self::at(Location::Active)
    };

    const fn at(location: Location) -> Self {
        Self {
            flink: NONE,
            blink: NONE,
            pte: 0,
            original_pte: ProtoPte::ZERO,
            io: 0,
            share_count: 0,
            ref_count: 0,
            location: location as u8,
            flags: 0,
        }
    }

    pub fn location(&self) -> Location {
        Location::ALL[usize::from(self.location & 7)]
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// The validated [`ProtoBacking`] for this frame if it is a prototype
    /// section page (`flag::PROTOTYPE`), else `None`.
    #[inline]
    pub fn proto_backing(&self) -> Option<ProtoBacking> {
        self.has(flag::PROTOTYPE).then_some(ProtoBacking {
            pte: self.pte,
            original_pte: self.original_pte,
        })
    }

    #[inline]
    pub const fn io(&self) -> u64 {
        self.io
    }

    #[inline]
    pub const fn share_count(&self) -> u32 {
        self.share_count
    }

    #[inline]
    pub const fn ref_count(&self) -> u16 {
        self.ref_count
    }

    /// Owner identity `(root_pfn, page_vpn)` if this is a [`flag::PRIVATE_USER`]
    /// frame, else `None`.
    #[inline]
    pub fn private_owner(&self) -> Option<u64> {
        self.has(flag::PRIVATE_USER).then_some(self.pte)
    }

    /// Retained clean paging-file slot `(pf_index, page_offset)` if this is a
    /// [`flag::PRIVATE_USER`] frame with [`flag::HAS_SWAP_SLOT`], else `None`.
    #[inline]
    pub fn private_swap_slot(&self) -> Option<(u8, u32)> {
        (self.has(flag::PRIVATE_USER) && self.has(flag::HAS_SWAP_SLOT))
            .then(|| decode_swap_slot(self.original_pte))
    }
}

#[derive(Debug, Clone, Copy)]
struct ListHead {
    first: u32,
    last: u32,
    count: u64,
}

const EMPTY: ListHead = ListHead {
    first: NONE,
    last: NONE,
    count: 0,
};

/// A transition the state of a frame does not allow: a kernel bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Illegal(pub &'static str);

/// The database: its entries, and the heads of its lists.
pub struct PfnDb<'a> {
    entries: &'a mut [PfnEntry],
    lists: [ListHead; 4],
}

impl<'a> PfnDb<'a> {
    /// The database over `entries`, each already holding [`PfnEntry::FREE`] or
    /// [`PfnEntry::IN_USE`]. Every list starts empty.
    pub fn new(entries: &'a mut [PfnEntry]) -> Self {
        Self {
            entries,
            lists: [EMPTY; 4],
        }
    }

    /// Frames the database covers.
    pub fn len(&self) -> PageCount {
        PageCount::from_usize(self.entries.len())
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, pfn: Pfn) -> &PfnEntry {
        &self.entries[pfn.as_usize()]
    }

    fn get_mut(&mut self, pfn: Pfn) -> &mut PfnEntry {
        &mut self.entries[pfn.as_usize()]
    }

    /// How many frames are on the list of `location` (standby, modified,
    /// modified-no-write, bad); 0 for the other states.
    pub fn count(&self, location: Location) -> PageCount {
        PageCount::new(location.list().map_or(0, |l| self.lists[l].count))
    }

    /// The first frame on the list of `location`.
    pub fn first(&self, location: Location) -> Option<Pfn> {
        let list = self.lists[location.list()?];
        (list.first != NONE).then_some(Pfn::new(u64::from(list.first)))
    }

    /// The frame after `pfn` on its list.
    #[cfg(test)]
    pub fn next(&self, pfn: Pfn) -> Option<Pfn> {
        let next = self.get(pfn).flink;
        (next != NONE).then_some(Pfn::new(u64::from(next)))
    }

    fn insert(&mut self, location: Location, pfn: Pfn, front: bool) {
        let l = location.list().expect("a list");
        let index = pfn.raw() as u32;
        let head = self.lists[l];
        {
            let e = self.get_mut(pfn);
            e.location = location as u8;
            (e.flink, e.blink) = if front {
                (head.first, NONE)
            } else {
                (NONE, head.last)
            };
        }
        let neighbour = if front { head.first } else { head.last };
        if neighbour == NONE {
            self.lists[l].first = index;
            self.lists[l].last = index;
        } else if front {
            self.get_mut(Pfn::new(u64::from(neighbour))).blink = index;
            self.lists[l].first = index;
        } else {
            self.get_mut(Pfn::new(u64::from(neighbour))).flink = index;
            self.lists[l].last = index;
        }
        self.lists[l].count += 1;
    }

    /// Take `pfn` off the list it is on, leaving it in transition.
    fn unlink(&mut self, pfn: Pfn) {
        let e = *self.get(pfn);
        let l = e.location().list().expect("a frame on a list");
        if e.blink == NONE {
            self.lists[l].first = e.flink;
        } else {
            self.get_mut(Pfn::new(u64::from(e.blink))).flink = e.flink;
        }
        if e.flink == NONE {
            self.lists[l].last = e.blink;
        } else {
            self.get_mut(Pfn::new(u64::from(e.flink))).blink = e.blink;
        }
        self.lists[l].count -= 1;
        let e = self.get_mut(pfn);
        (e.flink, e.blink) = (NONE, NONE);
        e.location = Location::Transition as u8;
    }

    /// A frame the allocator handed to the kernel: active, referenced,
    /// owned by no section.
    pub fn kernel_allocate(&mut self, pfn: Pfn) {
        *self.get_mut(pfn) = PfnEntry::IN_USE;
    }

    /// A frame the kernel (or a user private/pagefile/image mapping) gave back
    /// to the allocator. Returns `Ok(true)` if the last reference is gone and
    /// the frame is now `Free` (ready to return to the frame bitmap), or
    /// `Ok(false)` if an external pin (e.g. an active MDL) still holds a
    /// reference — moving the frame to `Transition` until [`Self::unpin_kernel`]
    /// drops the final reference.
    pub fn kernel_free(&mut self, pfn: Pfn) -> Result<bool, Illegal> {
        let e = self.get_mut(pfn);
        if e.has(flag::PROTOTYPE) || e.location() != Location::Active || e.ref_count == 0 {
            return Err(Illegal("a frame freed as the kernel's is not the kernel's"));
        }
        e.ref_count -= 1;
        if e.ref_count == 0 {
            *e = PfnEntry::FREE;
            Ok(true)
        } else {
            e.location = Location::Transition as u8;
            Ok(false)
        }
    }

    /// Pin an active non-prototype frame (e.g. for an MDL or cross-process VM
    /// copy) so concurrent unmap/free defers returning it to the frame bitmap
    /// until [`Self::unpin_kernel`].
    pub fn pin_kernel(&mut self, pfn: Pfn) -> Result<(), Illegal> {
        let e = self.get_mut(pfn);
        if e.has(flag::PROTOTYPE) || e.location() != Location::Active || e.ref_count == 0 {
            return Err(Illegal("a non-active frame cannot be pinned"));
        }
        e.ref_count = e
            .ref_count
            .checked_add(1)
            .ok_or(Illegal("a frame's reference count overflows"))?;
        Ok(())
    }

    /// Undo [`Self::pin_kernel`]. Returns `Ok(true)` if the frame had already
    /// been freed by its owner (in `Transition`) and this unpin dropped the
    /// last reference — marking it `Free` for the caller to return to the
    /// bitmap.
    pub fn unpin_kernel(&mut self, pfn: Pfn) -> Result<bool, Illegal> {
        let e = self.get_mut(pfn);
        if e.has(flag::PROTOTYPE)
            || !matches!(e.location(), Location::Active | Location::Transition)
            || e.ref_count == 0
        {
            return Err(Illegal("unpinning a frame that is not pinned"));
        }
        e.ref_count -= 1;
        if e.ref_count == 0 {
            if e.location() != Location::Transition {
                return Err(Illegal("an active frame lost its last reference via unpin"));
            }
            *e = PfnEntry::FREE;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// True if `pfn` has an external pin (MDL / I/O reference beyond its active
    /// mappings or owner reference).
    pub fn is_pinned(&self, pfn: Pfn) -> bool {
        let e = self.get(pfn);
        if e.has(flag::PROTOTYPE) {
            let map_ref = u16::from(e.share_count != 0);
            e.ref_count > map_ref
        } else {
            e.ref_count > u16::from(e.location() == Location::Active)
        }
    }

    /// A free frame becomes a page of a section, owned by `backing`.
    /// With `reading`, a read into it starts: it is in transition,
    /// referenced by the I/O. Else it is mapped at once: active, with
    /// one valid mapping.
    pub fn allocate(&mut self, pfn: Pfn, backing: ProtoBacking, reading: bool) {
        let e = self.get_mut(pfn);
        *e = PfnEntry {
            pte: backing.pte,
            original_pte: backing.original_pte,
            ref_count: 1,
            flags: flag::PROTOTYPE,
            ..PfnEntry::at(Location::Active)
        };
        if reading {
            e.location = Location::Transition as u8;
            e.flags |= flag::READ_IN_PROGRESS;
        } else {
            e.share_count = 1;
        }
    }

    /// Mark an active or transition frame `MODIFIED`.
    ///
    /// Callers whose frame may be on `Location::Standby` must use
    /// [`Self::mark_modified_relist`] so list invariants stay valid.
    pub fn mark_modified(&mut self, pfn: Pfn) {
        let e = self.get_mut(pfn);
        debug_assert!(
            e.location() != Location::Standby,
            "mark_modified called on Standby frame without relist"
        );
        e.flags |= flag::MODIFIED;
    }

    /// Mark `pfn` `MODIFIED` and, if it currently resides on `Location::Standby`,
    /// relist it onto `Modified` or `ModifiedNoWrite` per `no_write`. Returns
    /// `true` if the frame was moved onto `Location::Modified`.
    pub fn mark_modified_relist(&mut self, pfn: Pfn, no_write: bool) -> bool {
        let was_standby = self.get(pfn).location() == Location::Standby;
        self.get_mut(pfn).flags |= flag::MODIFIED;
        if was_standby {
            self.relist(pfn, no_write);
            !no_write
        } else {
            false
        }
    }

    /// Pin `pfn` for a write-back I/O and mark `WRITE_IN_PROGRESS` (optionally
    /// clearing `MODIFIED` before the write begins).
    pub fn begin_write(&mut self, pfn: Pfn, clear_modified: bool) -> Result<(), Illegal> {
        self.reference(pfn)?;
        let e = self.get_mut(pfn);
        if clear_modified {
            e.flags &= !flag::MODIFIED;
        }
        e.flags |= flag::WRITE_IN_PROGRESS;
        Ok(())
    }

    /// Clear `WRITE_IN_PROGRESS` after write-back completes, restoring
    /// `MODIFIED` if `restore_modified` is true (e.g. write failure).
    pub fn finish_write(&mut self, pfn: Pfn, restore_modified: bool) {
        let e = self.get_mut(pfn);
        e.flags &= !flag::WRITE_IN_PROGRESS;
        if restore_modified {
            e.flags |= flag::MODIFIED;
        }
    }

    /// Record the in-flight read block `io` on a `READ_IN_PROGRESS` frame.
    pub fn set_read_io(&mut self, pfn: Pfn, io: u64) {
        let e = self.get_mut(pfn);
        debug_assert!(e.has(flag::READ_IN_PROGRESS));
        e.io = io;
    }

    /// Record `IN_PAGE_ERROR` on a frame whose read failed so [`Self::release`]
    /// may reclaim it.
    pub fn mark_in_page_error(&mut self, pfn: Pfn) {
        self.get_mut(pfn).flags |= flag::IN_PAGE_ERROR;
    }

    /// One more valid mapping of a section's frame. A frame on a list
    /// leaves it (a soft fault); one held only by I/O becomes active.
    /// Returns whether it came off a list.
    pub fn share(&mut self, pfn: Pfn) -> Result<bool, Illegal> {
        let e = *self.get(pfn);
        if !e.has(flag::PROTOTYPE) {
            return Err(Illegal("a kernel frame is not shared"));
        }
        if e.has(flag::READ_IN_PROGRESS) {
            return Err(Illegal("a frame being read is mapped"));
        }
        let next_share = e
            .share_count
            .checked_add(1)
            .ok_or(Illegal("a frame's share count overflows"))?;
        let next_ref = if e.share_count == 0 {
            e.ref_count
                .checked_add(1)
                .ok_or(Illegal("a frame's reference count overflows"))?
        } else {
            e.ref_count
        };
        let listed = e.location().list().is_some();
        if listed {
            self.unlink(pfn);
        }
        let e = self.get_mut(pfn);
        e.ref_count = next_ref;
        e.share_count = next_share;
        e.location = Location::Active as u8;
        Ok(listed)
    }

    /// One valid mapping fewer. The last one drops the mapping's
    /// reference ([`Self::dereference`]) and moves the frame out of
    /// `Active`, into `Transition` if a lock or I/O still holds a
    /// reference, or onto standby / modified otherwise.
    pub fn unshare(&mut self, pfn: Pfn, no_write: bool, front: bool) -> Result<Unshared, Illegal> {
        let e = self.get_mut(pfn);
        if e.share_count == 0 {
            return Err(Illegal("a frame no valid entry maps is unshared"));
        }
        e.share_count -= 1;
        if e.share_count != 0 {
            return Ok(Unshared::StillMapped);
        }
        match self.dereference(pfn, no_write, front)? {
            Some(location) => Ok(Unshared::Listed(location)),
            None => {
                self.get_mut(pfn).location = Location::Transition as u8;
                Ok(Unshared::Transition)
            }
        }
    }

    /// Hold a section's frame for I/O or a lock: it leaves any list.
    pub fn reference(&mut self, pfn: Pfn) -> Result<(), Illegal> {
        let e = *self.get(pfn);
        if !e.has(flag::PROTOTYPE) {
            return Err(Illegal("a kernel frame is not referenced"));
        }
        if e.location().list().is_some() {
            self.unlink(pfn);
        }
        let e = self.get_mut(pfn);
        e.ref_count = e
            .ref_count
            .checked_add(1)
            .ok_or(Illegal("a frame's reference count overflows"))?;
        Ok(())
    }

    /// Let go of a reference. When none is left and nothing maps the
    /// frame, it goes onto standby if clean, else onto modified, or
    /// modified-no-write when its section is written only by the cache
    /// manager (`no_write`); at the head with `front`. Returns the list.
    pub fn dereference(
        &mut self,
        pfn: Pfn,
        no_write: bool,
        front: bool,
    ) -> Result<Option<Location>, Illegal> {
        let e = self.get_mut(pfn);
        if e.ref_count == 0 {
            return Err(Illegal("an unreferenced frame is dereferenced"));
        }
        e.ref_count -= 1;
        if e.ref_count != 0 {
            return Ok(None);
        }
        if e.share_count != 0 {
            return Err(Illegal("a mapped frame lost its last reference"));
        }
        let to = match (e.has(flag::MODIFIED), no_write) {
            (false, _) => Location::Standby,
            (true, false) => Location::Modified,
            (true, true) => Location::ModifiedNoWrite,
        };
        self.insert(to, pfn, front);
        Ok(Some(to))
    }

    /// Move an unreferenced frame between standby, modified and
    /// modified-no-write as its flag and its section now say: after a
    /// write, or when the section stops being written by the writers.
    pub fn relist(&mut self, pfn: Pfn, no_write: bool) {
        let e = *self.get(pfn);
        if e.location().list().is_none() || e.location() == Location::Bad {
            return;
        }
        self.unlink(pfn);
        self.get_mut(pfn).ref_count = 1;
        self.dereference(pfn, no_write, false).ok();
    }

    /// The read into `pfn` is over.
    pub fn read_done(&mut self, pfn: Pfn) {
        self.get_mut(pfn).flags &= !(flag::READ_IN_PROGRESS);
        self.get_mut(pfn).io = 0;
    }

    /// Take a section's frame away from it: it is on a list, or held
    /// only by the reference of a read that failed. Returns the
    /// prototype PTE's address and what it held before, for the caller
    /// to restore; the frame is free.
    pub fn release(&mut self, pfn: Pfn) -> Result<(u64, ProtoPte), Illegal> {
        let e = *self.get(pfn);
        if !e.has(flag::PROTOTYPE) {
            return Err(Illegal("a kernel frame is released from a section"));
        }
        if e.location().list().is_some() {
            self.unlink(pfn);
        } else if e.share_count != 0 || e.ref_count > 1 || !e.has(flag::IN_PAGE_ERROR) {
            return Err(Illegal("a frame in use is released"));
        }
        *self.get_mut(pfn) = PfnEntry::FREE;
        Ok((e.pte, e.original_pte))
    }

    /// Peek the oldest frame on the `Modified` list without removing it:
    /// returns `(pfn, backing)` for the mapped-page writer.
    pub fn first_modified(&self) -> Option<(Pfn, ProtoBacking)> {
        let pfn = self.first(Location::Modified)?;
        let backing = self.get(pfn).proto_backing()?;
        Some((pfn, backing))
    }

    /// Peek the oldest frame on the `ModifiedNoWrite` list without removing it:
    /// returns `(pfn, backing)` for the pagefile-section swap writer.
    pub fn first_modified_no_write(&self) -> Option<(Pfn, ProtoBacking)> {
        let pfn = self.first(Location::ModifiedNoWrite)?;
        let backing = self.get(pfn).proto_backing()?;
        Some((pfn, backing))
    }

    /// Move `pfn` from its current position on `Location::Modified` to the tail
    /// of `Location::Modified` so an unwriteable or busy head frame does not
    /// starve other modified frames. Returns `false` if `pfn` is not currently
    /// on `Location::Modified`.
    pub fn rotate_modified(&mut self, pfn: Pfn) -> bool {
        if self.get(pfn).location() != Location::Modified {
            return false;
        }
        self.unlink(pfn);
        self.insert(Location::Modified, pfn, false);
        true
    }

    /// Move `pfn` from `Location::ModifiedNoWrite` to the tail of that list.
    pub fn rotate_modified_no_write(&mut self, pfn: Pfn) -> bool {
        if self.get(pfn).location() != Location::ModifiedNoWrite {
            return false;
        }
        self.unlink(pfn);
        self.insert(Location::ModifiedNoWrite, pfn, false);
        true
    }

    /// Tag an active kernel-allocated frame as a [`flag::PRIVATE_USER`] page
    /// owned by `owner` (encoding `(root_pfn, page_vpn)`), optionally recording
    /// a retained clean paging-file `swap_slot`.
    pub fn tag_private_user(
        &mut self,
        pfn: Pfn,
        owner: u64,
        swap_slot: Option<(u8, u32)>,
    ) -> Result<(), Illegal> {
        let e = self.get_mut(pfn);
        if e.has(flag::PROTOTYPE) {
            return Err(Illegal("cannot tag a prototype frame as private user"));
        }
        if e.location() != Location::Active {
            return Err(Illegal("cannot tag a non-active frame as private user"));
        }
        e.pte = owner;
        e.flags |= flag::PRIVATE_USER;
        if let Some((pf_index, page_offset)) = swap_slot {
            e.original_pte = encode_swap_slot(pf_index, page_offset);
            e.flags |= flag::HAS_SWAP_SLOT;
        } else {
            e.original_pte = ProtoPte::ZERO;
            e.flags &= !flag::HAS_SWAP_SLOT;
        }
        Ok(())
    }

    /// Detach and return any retained clean paging-file slot on a
    /// [`flag::PRIVATE_USER`] frame (called before modifying or dirty-evicting).
    pub fn take_private_swap_slot(&mut self, pfn: Pfn) -> Option<(u8, u32)> {
        let e = self.get_mut(pfn);
        if !e.has(flag::PRIVATE_USER) || !e.has(flag::HAS_SWAP_SLOT) {
            return None;
        }
        let slot = decode_swap_slot(e.original_pte);
        e.original_pte = ProtoPte::ZERO;
        e.flags &= !flag::HAS_SWAP_SLOT;
        Some(slot)
    }

    /// Clear [`flag::PRIVATE_USER`] identity on `pfn` before freeing it,
    /// returning any retained clean paging-file slot to release.
    pub fn clear_private_user(&mut self, pfn: Pfn) -> Option<(u8, u32)> {
        let e = self.get_mut(pfn);
        if !e.has(flag::PRIVATE_USER) {
            return None;
        }
        let slot = e
            .has(flag::HAS_SWAP_SLOT)
            .then(|| decode_swap_slot(e.original_pte));
        e.pte = 0;
        e.original_pte = ProtoPte::ZERO;
        e.flags &= !(flag::PRIVATE_USER | flag::HAS_SWAP_SLOT);
        slot
    }

    /// The oldest standby frame, off its list, as [`Self::release`]
    /// gives it: the frame to reuse when the allocator has none free.
    pub fn reclaim(&mut self) -> Option<(Pfn, ProtoBacking)> {
        let pfn = self.first(Location::Standby)?;
        let backing = self.get(pfn).proto_backing()?;
        self.release(pfn).ok()?;
        Some((pfn, backing))
    }

    /// Check every invariant: each list's links and count, and that a
    /// listed frame is unreferenced and in its list's state; that a
    /// mapped frame is active; that a frame being read is in
    /// transition; that no clean frame is on modified nor dirty one on
    /// standby.
    #[cfg(any(test, feature = "selftest"))]
    pub fn check(&self) -> Result<(), Illegal> {
        for (l, location) in [
            Location::Standby,
            Location::Modified,
            Location::ModifiedNoWrite,
            Location::Bad,
        ]
        .into_iter()
        .enumerate()
        {
            let head = self.lists[l];
            let (mut at, mut previous, mut count) = (head.first, NONE, 0);
            while at != NONE {
                let e = self.get(Pfn::new(u64::from(at)));
                if e.location() != location || e.blink != previous {
                    return Err(Illegal("a list's links or states are wrong"));
                }
                if e.ref_count != 0 || e.share_count != 0 {
                    return Err(Illegal("a listed frame is in use"));
                }
                let dirty = e.has(flag::MODIFIED);
                if dirty == (location == Location::Standby) && location != Location::Bad {
                    return Err(Illegal(
                        "a frame is on the wrong list for its modified flag",
                    ));
                }
                count += 1;
                if count > head.count {
                    return Err(Illegal("a list is longer than its count"));
                }
                (previous, at) = (at, e.flink);
            }
            if previous != head.last || count != head.count {
                return Err(Illegal("a list's tail or count is wrong"));
            }
        }
        for e in self.entries.iter() {
            if e.share_count != 0 && e.location() != Location::Active {
                return Err(Illegal("a mapped frame is not active"));
            }
            if e.has(flag::READ_IN_PROGRESS) && e.location() != Location::Transition {
                return Err(Illegal("a frame being read is not in transition"));
            }
            if e.location().list().is_none() && (e.flink != NONE || e.blink != NONE) {
                return Err(Illegal("a frame on no list has links"));
            }
            if e.has(flag::PROTOTYPE) && e.has(flag::PRIVATE_USER) {
                return Err(Illegal("a frame is both prototype and private user"));
            }
            if e.has(flag::HAS_SWAP_SLOT) && !e.has(flag::PRIVATE_USER) {
                return Err(Illegal("a non-private frame carries a private swap slot"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u64) -> Pfn {
        Pfn::new(n)
    }

    #[expect(
        unsafe_code,
        reason = "host tests use synthetic non-dereferenced addresses"
    )]
    fn backing(pte: u64, original_pte: u64) -> ProtoBacking {
        // SAFETY: host unit tests never dereference `pte` or `original_pte`.
        unsafe { ProtoBacking::new(pte, ProtoPte::from_raw(original_pte)) }
    }

    fn db(entries: &mut [PfnEntry]) -> PfnDb<'_> {
        entries.fill(PfnEntry::FREE);
        PfnDb::new(entries)
    }

    fn order(db: &PfnDb<'_>, location: Location) -> Vec<u64> {
        let mut v = Vec::new();
        let mut at = db.first(location);
        while let Some(pfn) = at {
            v.push(pfn.raw());
            at = db.next(pfn);
        }
        v
    }

    #[test]
    fn a_mapped_page_goes_to_standby_when_its_last_mapping_goes() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.allocate(p(3), backing(0x1000, 0x400), false);
        assert_eq!(d.get(p(3)).location(), Location::Active);
        assert_eq!((d.get(p(3)).share_count(), d.get(p(3)).ref_count()), (1, 1));
        assert_eq!(d.share(p(3)), Ok(false));
        assert_eq!(d.unshare(p(3), false, false), Ok(Unshared::StillMapped));
        assert_eq!(
            d.unshare(p(3), false, false),
            Ok(Unshared::Listed(Location::Standby))
        );
        assert_eq!(d.count(Location::Standby), PageCount::ONE);
        d.check().unwrap();
        // A soft fault takes it back.
        assert_eq!(d.share(p(3)), Ok(true));
        assert_eq!(d.count(Location::Standby), PageCount::ZERO);
        assert_eq!(d.get(p(3)).location(), Location::Active);
        d.check().unwrap();
    }

    #[test]
    fn an_unmapped_locked_page_enters_transition_until_unlocked() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.allocate(p(2), backing(0x1000, 0x400), false);
        // Simulate an MDL lock while mapped, then view eviction.
        d.reference(p(2)).unwrap();
        assert_eq!((d.get(p(2)).share_count(), d.get(p(2)).ref_count()), (1, 2));
        assert_eq!(d.unshare(p(2), false, false), Ok(Unshared::Transition));
        assert_eq!(d.get(p(2)).location(), Location::Transition);
        assert_eq!((d.get(p(2)).share_count(), d.get(p(2)).ref_count()), (0, 1));
        assert_eq!(d.count(Location::Standby), PageCount::ZERO);
        d.check().unwrap();
        // Re-mapping while still locked brings it back to Active.
        assert_eq!(d.share(p(2)), Ok(false));
        assert_eq!(d.get(p(2)).location(), Location::Active);
        assert_eq!((d.get(p(2)).share_count(), d.get(p(2)).ref_count()), (1, 2));
        // Evicting again returns to Transition; unlocking lists it on Standby.
        assert_eq!(d.unshare(p(2), false, false), Ok(Unshared::Transition));
        assert_eq!(
            d.dereference(p(2), false, false),
            Ok(Some(Location::Standby))
        );
        assert_eq!(d.count(Location::Standby), PageCount::ONE);
        d.check().unwrap();
    }

    #[test]
    fn a_dirty_page_goes_to_modified_or_modified_no_write() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.allocate(p(1), backing(0x1000, 0x400), false);
        d.allocate(p(2), backing(0x1008, 0x400), false);
        d.mark_modified(p(1));
        d.mark_modified(p(2));
        assert_eq!(
            d.unshare(p(1), false, false),
            Ok(Unshared::Listed(Location::Modified))
        );
        assert_eq!(
            d.unshare(p(2), true, false),
            Ok(Unshared::Listed(Location::ModifiedNoWrite))
        );
        d.check().unwrap();
        // Written: clean, and standby.
        d.begin_write(p(1), true).unwrap();
        d.finish_write(p(1), false);
        assert_eq!(
            d.dereference(p(1), false, false),
            Ok(Some(Location::Standby))
        );
        assert_eq!(d.get(p(1)).location(), Location::Standby);
        d.check().unwrap();
        // Marking a standby page dirty via `mark_modified_relist` moves it to Modified.
        assert!(d.mark_modified_relist(p(1), false));
        assert_eq!(d.get(p(1)).location(), Location::Modified);
        d.check().unwrap();
    }

    #[test]
    fn a_page_under_io_stays_off_the_lists_until_released() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.allocate(p(4), backing(0x2000, 0x400), true);
        d.set_read_io(p(4), 0xDEAD_BEEF);
        assert_eq!(d.get(p(4)).io(), 0xDEAD_BEEF);
        assert_eq!(d.get(p(4)).location(), Location::Transition);
        assert!(d.get(p(4)).has(flag::READ_IN_PROGRESS));
        assert_eq!(d.share(p(4)), Err(Illegal("a frame being read is mapped")));
        d.check().unwrap();
        d.read_done(p(4));
        assert_eq!(d.get(p(4)).io(), 0);
        // Read ahead of need: nothing maps it, so standby.
        assert_eq!(
            d.dereference(p(4), false, false),
            Ok(Some(Location::Standby))
        );
        // Locked while unmapped: off standby, and back when unlocked.
        d.reference(p(4)).unwrap();
        assert_eq!(d.count(Location::Standby), PageCount::ZERO);
        assert_eq!(
            d.dereference(p(4), false, false),
            Ok(Some(Location::Standby))
        );
        d.check().unwrap();
    }

    #[test]
    fn standby_is_reused_oldest_first_and_front_goes_first() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        for pfn in 1..=3 {
            d.allocate(p(pfn), backing(0x1000 + pfn * 8, 0x400 + pfn), false);
            d.unshare(p(pfn), false, false).unwrap();
        }
        d.allocate(p(5), backing(0x5000, 0x405), false);
        d.unshare(p(5), false, true).unwrap();
        assert_eq!(order(&d, Location::Standby), [5, 1, 2, 3]);
        assert_eq!(d.reclaim(), Some((p(5), backing(0x5000, 0x405))));
        assert_eq!(d.reclaim(), Some((p(1), backing(0x1008, 0x401))));
        assert_eq!(*d.get(p(1)), PfnEntry::FREE);
        // From the middle.
        assert_eq!(d.release(p(3)), Ok((0x1018, ProtoPte::from_raw(0x403))));
        assert_eq!(order(&d, Location::Standby), [2]);
        d.check().unwrap();
        assert_eq!(d.reclaim(), Some((p(2), backing(0x1010, 0x402))));
        assert_eq!(d.reclaim(), None);
        d.check().unwrap();
    }

    #[test]
    fn illegal_transitions_are_refused() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.kernel_allocate(p(6));
        assert!(d.share(p(6)).is_err());
        assert!(d.reference(p(6)).is_err());
        assert!(d.release(p(6)).is_err());
        d.kernel_free(p(6)).unwrap();
        d.allocate(p(2), backing(0x1000, 0x400), false);
        assert!(d.kernel_free(p(2)).is_err());
        assert!(d.release(p(2)).is_err(), "a mapped frame is in use");
        d.unshare(p(2), false, false).unwrap();
        assert!(d.unshare(p(2), false, false).is_err());
        assert!(d.dereference(p(2), false, false).is_err());
        d.check().unwrap();
    }

    #[test]
    fn pinned_kernel_frame_defers_free_until_unpinned() {
        let mut e = [PfnEntry::FREE; 6];
        let mut d = db(&mut e);
        d.kernel_allocate(p(3));
        assert!(!d.is_pinned(p(3)));
        d.pin_kernel(p(3)).unwrap();
        assert!(d.is_pinned(p(3)));
        assert_eq!(d.get(p(3)).ref_count(), 2);
        // Owner frees while still pinned -> enters Transition, not Free.
        assert_eq!(d.kernel_free(p(3)), Ok(false));
        assert_eq!(d.get(p(3)).location(), Location::Transition);
        assert_eq!(d.get(p(3)).ref_count(), 1);
        assert!(d.is_pinned(p(3)));
        // Double-free by owner is still caught!
        assert!(d.kernel_free(p(3)).is_err());
        d.check().unwrap();
        // Final unpin transitions to Free and signals bitmap dealloc.
        assert_eq!(d.unpin_kernel(p(3)), Ok(true));
        assert_eq!(*d.get(p(3)), PfnEntry::FREE);
        d.check().unwrap();
    }

    #[test]
    fn unpin_before_owner_free_keeps_frame_active() {
        let mut e = [PfnEntry::FREE; 4];
        let mut d = db(&mut e);
        d.kernel_allocate(p(1));
        d.pin_kernel(p(1)).unwrap();
        assert_eq!(d.unpin_kernel(p(1)), Ok(false));
        assert_eq!(d.get(p(1)).location(), Location::Active);
        assert_eq!(d.get(p(1)).ref_count(), 1);
        assert!(!d.is_pinned(p(1)));
        assert_eq!(d.kernel_free(p(1)), Ok(true));
        assert_eq!(*d.get(p(1)), PfnEntry::FREE);
        d.check().unwrap();
    }

    #[test]
    fn a_failed_read_releases_its_frame() {
        let mut e = [PfnEntry::FREE; 4];
        let mut d = db(&mut e);
        d.allocate(p(1), backing(0x1000, 0x400), true);
        assert!(d.release(p(1)).is_err(), "a read in flight is not released");
        d.mark_in_page_error(p(1));
        assert_eq!(d.release(p(1)), Ok((0x1000, ProtoPte::from_raw(0x400))));
        d.check().unwrap();
    }

    #[test]
    fn check_finds_a_broken_list() {
        let mut e = [PfnEntry::FREE; 4];
        let mut d = db(&mut e);
        d.allocate(p(1), backing(0x1000, 0x400), false);
        d.unshare(p(1), false, false).unwrap();
        d.get_mut(p(1)).flags |= flag::MODIFIED;
        assert!(d.check().is_err());
        d.get_mut(p(1)).flags &= !flag::MODIFIED;
        d.get_mut(p(1)).ref_count = 1;
        assert!(d.check().is_err());
    }

    #[test]
    fn first_modified_peeks_oldest_dirty_frame() {
        let mut e = [PfnEntry::FREE; 6];
        let mut d = db(&mut e);
        assert_eq!(d.first_modified(), None);
        d.allocate(p(2), backing(0x2000, 0x402), false);
        d.allocate(p(4), backing(0x4000, 0x404), false);
        d.mark_modified(p(2));
        d.mark_modified(p(4));
        d.unshare(p(2), false, false).unwrap();
        d.unshare(p(4), false, false).unwrap();
        assert_eq!(d.first_modified(), Some((p(2), backing(0x2000, 0x402))));
        d.begin_write(p(2), true).unwrap();
        assert_eq!(d.first_modified(), Some((p(4), backing(0x4000, 0x404))));
        d.finish_write(p(2), false);
        assert_eq!(
            d.dereference(p(2), false, false),
            Ok(Some(Location::Standby))
        );
        d.check().unwrap();
    }

    #[test]
    fn share_refuses_u32_max_overflow() {
        let mut e = [PfnEntry::FREE; 4];
        let mut d = db(&mut e);
        d.allocate(p(1), backing(0x1000, 0x400), false);
        d.get_mut(p(1)).share_count = u32::MAX;
        assert_eq!(
            d.share(p(1)),
            Err(Illegal("a frame's share count overflows"))
        );
        assert_eq!(d.get(p(1)).share_count(), u32::MAX);
        d.check().unwrap();
    }

    #[test]
    fn rotate_modified_moves_head_to_tail() {
        let mut e = [PfnEntry::FREE; 6];
        let mut d = db(&mut e);
        for pfn in [1u64, 2, 3] {
            d.allocate(p(pfn), backing(0x1000 + pfn * 8, 0x400 + pfn), false);
            d.mark_modified(p(pfn));
            d.unshare(p(pfn), false, false).unwrap();
        }
        assert_eq!(order(&d, Location::Modified), [1, 2, 3]);
        assert!(d.rotate_modified(p(1)));
        assert_eq!(order(&d, Location::Modified), [2, 3, 1]);
        assert_eq!(d.first_modified(), Some((p(2), backing(0x1010, 0x402))));
        // Rotating a non-modified frame is a no-op returning false.
        assert!(!d.rotate_modified(p(0)));
        d.check().unwrap();
    }

    #[test]
    fn modified_no_write_rotation_write_retry_and_error_guards() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        assert_eq!(d.len(), PageCount::new(8));
        assert!(!d.is_empty());
        assert!(PfnDb::new(&mut []).is_empty());
        assert_eq!(d.first_modified_no_write(), None);

        let b1 = backing(0x1000, 0x401);
        assert_eq!(b1.pte(), 0x1000);
        assert_eq!(b1.original_pte(), ProtoPte::from_raw(0x401));
        for pfn in [1u64, 2] {
            d.allocate(p(pfn), backing(0x1000 * pfn, 0x400 + pfn), false);
            assert!(!d.is_pinned(p(pfn)));
            d.reference(p(pfn)).unwrap();
            assert!(d.is_pinned(p(pfn)));
            d.dereference(p(pfn), true, false).unwrap();
            assert!(!d.mark_modified_relist(p(pfn), true));
            d.unshare(p(pfn), true, false).unwrap();
        }
        assert_eq!(d.first_modified_no_write(), Some((p(1), b1)));
        assert!(d.rotate_modified_no_write(p(1)));
        assert!(!d.rotate_modified_no_write(p(0)));
        assert_eq!(order(&d, Location::ModifiedNoWrite), [2, 1]);

        // begin_write with clear_modified=false and finish_write with restore_modified=true.
        d.begin_write(p(2), false).unwrap();
        assert!(d.get(p(2)).has(flag::MODIFIED | flag::WRITE_IN_PROGRESS));
        d.finish_write(p(2), true);
        assert!(d.get(p(2)).has(flag::MODIFIED));
        assert!(!d.get(p(2)).has(flag::WRITE_IN_PROGRESS));
        // relist on non-listed (Transition) frame is a no-op.
        d.relist(p(2), true);
        assert_eq!(
            d.dereference(p(2), true, false),
            Ok(Some(Location::ModifiedNoWrite))
        );
        d.check().unwrap();

        // Kernel pin/unpin error guards.
        assert!(d.pin_kernel(p(0)).is_err());
        assert!(d.unpin_kernel(p(0)).is_err());
        d.kernel_allocate(p(5));
        assert!(d.unpin_kernel(p(5)).is_err());

        // check() detects every structural violation.
        d.allocate(p(6), backing(0x6000, 0x406), false);
        d.get_mut(p(6)).location = Location::Transition as u8;
        assert!(d.check().is_err());
        d.get_mut(p(6)).location = Location::Active as u8;
        d.get_mut(p(6)).flags |= flag::READ_IN_PROGRESS;
        assert!(d.check().is_err());
        d.get_mut(p(6)).flags &= !flag::READ_IN_PROGRESS;
        d.get_mut(p(6)).flink = 1;
        assert!(d.check().is_err());
        d.get_mut(p(6)).flink = NONE;
        d.get_mut(p(1)).blink = 99;
        assert!(d.check().is_err());
        d.get_mut(p(1)).blink = NONE;
        d.lists[Location::ModifiedNoWrite.list().unwrap()].count = 0;
        assert!(d.check().is_err());
    }

    #[test]
    fn private_user_frames_track_owner_and_retained_swap_slots() {
        let mut e = [PfnEntry::FREE; 8];
        let mut d = db(&mut e);
        d.kernel_allocate(p(2));
        assert_eq!(d.get(p(2)).private_owner(), None);
        assert_eq!(d.get(p(2)).private_swap_slot(), None);

        // Tag with owner id and a retained clean swap slot.
        d.tag_private_user(p(2), 0x1234_5678, Some((3, 42)))
            .unwrap();
        assert_eq!(d.get(p(2)).private_owner(), Some(0x1234_5678));
        assert_eq!(d.get(p(2)).private_swap_slot(), Some((3, 42)));
        d.check().unwrap();

        // Taking swap slot preserves owner identity but clears HAS_SWAP_SLOT.
        assert_eq!(d.take_private_swap_slot(p(2)), Some((3, 42)));
        assert_eq!(d.get(p(2)).private_owner(), Some(0x1234_5678));
        assert_eq!(d.get(p(2)).private_swap_slot(), None);
        assert_eq!(d.take_private_swap_slot(p(2)), None);
        d.check().unwrap();

        // Re-tag with a new swap slot and clear_private_user before freeing.
        d.tag_private_user(p(2), 0x1234_5678, Some((1, 99)))
            .unwrap();
        assert_eq!(d.clear_private_user(p(2)), Some((1, 99)));
        assert_eq!(d.get(p(2)).private_owner(), None);
        assert_eq!(d.get(p(2)).private_swap_slot(), None);
        assert_eq!(d.clear_private_user(p(2)), None);
        d.check().unwrap();

        // Cannot tag a prototype or free frame as private user.
        d.allocate(p(5), backing(0x4000, 0x100), false);
        assert!(d.tag_private_user(p(5), 0x1, None).is_err());
        assert!(d.tag_private_user(p(6), 0x1, None).is_err());
        d.check().unwrap();
    }
}
