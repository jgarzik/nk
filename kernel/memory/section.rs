//! Data sections: a file's control area, its subsections and their
//! prototype PTEs, and the section objects that reference them.
//!
//! One control area per file, found through
//! `FileObject->SectionObjectPointer->DataSectionObject`, which is
//! non-null exactly while the control area lives, as on Windows. Its
//! counts and flags are Windows' (`_CONTROL_AREA`); its layout is NK's,
//! since no driver reads it.
//!
//! A subsection here covers 256 KiB of the file, one system-cache view,
//! and holds that range's 64 prototype PTEs. It is made when a view or
//! a read-ahead first needs it and freed when nothing maps it and none
//! of its pages is in memory, as Windows makes and frees the prototype
//! PTEs of a mapped file per subsection range (`MiManageSubsectionView`).
//! A prototype PTE of a page that is only in the file is in subsection
//! format, so a fault finds the file and the offset from it.
//!
//! The PFN lock (`pfn::PFN`, `Rank::Pfn`, 120) guards every count, flag and
//! prototype PTE here, and `SectionObjectPointer->DataSectionObject`.
//! Memory is allocated before the lock is taken and freed after it is
//! dropped; what becomes unused under the lock is put on a list and
//! freed by [`reap`].

use super::pfn::{self, Guard, PfnLock};
use super::pool::PoolArc;
use super::{PAGE_SIZE, Pfn, ProtoPte, pool};
use crate::lib::kcore::{LockedCell, PeekPtr, PeekU64};
use crate::lib::memory::pte::Proto;
use crate::lib::memory::section::{self as rule, SUBSECTION_PAGES, flag};
use crate::object::object::{self, ObRef, SECTION_TYPE};
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use nk_ntabi::io::{FILE_OBJECT, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// Validated non-null pointer to a file system's `SECTION_OBJECT_POINTERS`.
///
/// # Invariants
/// Points to a live `SECTION_OBJECT_POINTERS` block whose lifetime covers any
/// operation performed through this handle (e.g. an active FFI call, an open
/// `FILE_OBJECT`, or a live `ControlArea` / `ImageControlArea` / `Scm`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sop(NonNull<SECTION_OBJECT_POINTERS>);

impl Sop {
    /// Validate a driver- or FFI-supplied `SECTION_OBJECT_POINTERS` pointer.
    ///
    /// # Safety
    /// `ptr` must be null or point to a live `SECTION_OBJECT_POINTERS` whose
    /// lifetime covers all uses of the returned `Sop`.
    #[inline]
    pub(crate) unsafe fn from_driver(ptr: *mut SECTION_OBJECT_POINTERS) -> Option<Self> {
        NonNull::new(ptr).map(Self)
    }

    /// Raw pointer to the underlying `SECTION_OBJECT_POINTERS`.
    #[inline]
    pub(crate) fn as_ptr(self) -> *mut SECTION_OBJECT_POINTERS {
        self.0.as_ptr()
    }
}

impl core::fmt::Pointer for Sop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Pointer::fmt(&self.0.as_ptr(), f)
    }
}

/// Owned pool-allocated subsection directory (`TAG_DIRECTORY`).
///
/// # Invariants
/// `block` points to a live pool allocation of `len` `*mut Subsection` slots.
struct SubDir {
    block: pool::PoolBlock,
    len: usize,
}

impl SubDir {
    fn new(len: usize) -> Option<Self> {
        let bytes = len.checked_mul(size_of::<usize>())?;
        let block = pool::PoolBlock::try_alloc_zeroed(bytes, TAG_DIRECTORY).ok()?;
        Some(Self { block, len })
    }

    fn for_size(size: u64) -> Option<Self> {
        Self::new(rule::subsections(size).max(1))
    }

    fn as_ptr(&mut self) -> *mut *mut Subsection {
        self.block.as_mut_ptr().cast()
    }

    fn into_raw(self) -> (*mut *mut Subsection, usize) {
        (self.block.into_raw().cast(), self.len)
    }
}

/// Owned zeroed spare [`Subsection`] block allocated outside `pfn::lock()`.
///
/// Frees the pool block automatically on [`Drop`] if [`subsection_or`] did not
/// consume it.
///
/// # Invariants
/// When `Some`, `0` points to a uniquely owned zeroed `TAG_SUBSECTION` block
/// not yet published into any subsection directory.
pub(crate) struct SpareSubsection(Option<pool::PoolBlock>);

impl SpareSubsection {
    /// Allocate a fresh zeroed spare subsection block, or an empty holder on OOM.
    pub(crate) fn alloc() -> Self {
        Self(pool::PoolBlock::try_alloc_zeroed(size_of::<Subsection>(), TAG_SUBSECTION).ok())
    }

    /// Empty holder with no allocated block.
    pub(crate) const fn empty() -> Self {
        Self(None)
    }

    /// True if a spare block is currently held.
    pub(crate) fn is_some(&self) -> bool {
        self.0.is_some()
    }

    fn take(&mut self) -> Option<*mut Subsection> {
        self.0.take().map(|b| b.into_raw().cast())
    }
}

/// Internal trait implemented by section control-area records (`ControlArea`,
/// `ImageControlArea`) whose lifetime is tracked by `section_refs` under
/// `PfnLock`.
pub(crate) trait SectionArea: Sized {
    fn release_section_ref(&self, g: &mut Guard);
}

impl SectionArea for ControlArea {
    fn release_section_ref(&self, g: &mut Guard) {
        self.section_refs.update(g, |r| r.saturating_sub(1));
        let _ = check(g, self);
    }
}

impl SectionArea for ImageControlArea {
    fn release_section_ref(&self, g: &mut Guard) {
        self.section_refs.update(g, |r| r.saturating_sub(1));
        let _ = check_image(g, self);
    }
}

/// Counted ownership handle for one `section_refs` reference on `A`.
///
/// # Invariants
/// `0` points to a live `A` whose `section_refs >= 1` for the lifetime of this
/// handle. Dropping decrements `section_refs`, queues teardown if idle, and
/// runs [`reap`] outside `pfn::lock()`.
pub(crate) struct AreaRef<A: SectionArea>(NonNull<A>);

// SAFETY: `ControlArea` and `ImageControlArea` fields are immutable after
// publication or synchronized by `PfnLock`; `AreaRef` keeps the allocation
// alive via `section_refs`.
unsafe impl<A: SectionArea> Send for AreaRef<A> {}
// SAFETY: as above.
unsafe impl<A: SectionArea> Sync for AreaRef<A> {}

impl<A: SectionArea> AreaRef<A> {
    /// Borrow the live control area.
    #[inline]
    pub(crate) fn as_ref(&self) -> &A {
        // SAFETY: `self` owns a live `section_refs` count keeping `self.0` valid.
        unsafe { self.0.as_ref() }
    }

    /// Raw pointer for identity comparison.
    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut A {
        self.0.as_ptr()
    }
}

impl<A: SectionArea> Drop for AreaRef<A> {
    fn drop(&mut self) {
        {
            let mut g = pfn::lock();
            // SAFETY: `self` owns one `section_refs` count until decremented here.
            let area = unsafe { self.0.as_ref() };
            area.release_section_ref(&mut g);
        }
        reap();
    }
}

/// Counted ownership handle for one `ControlArea::section_refs` reference.
pub(crate) type CaRef = AreaRef<ControlArea>;

/// Counted ownership handle for one `ImageControlArea::section_refs` reference.
pub(crate) type IcaRef = AreaRef<ImageControlArea>;

/// Scoped pin owning one `ControlArea::flushes` increment across paging I/O.
///
/// # Invariants
/// `0` points to a live [`ControlArea`] whose `flushes >= 1` for the lifetime
/// of this hold.
pub(crate) struct FlushHold(NonNull<ControlArea>);

impl FlushHold {
    /// Pin `ca` by incrementing `ca.flushes` under `pfn::lock()`.
    pub(crate) fn acquire_locked(ca: &ControlArea, g: &mut Guard) -> Self {
        ca.flushes.update(g, |f| f + 1);
        Self(NonNull::from(ca))
    }

    /// Borrow the pinned `ControlArea`.
    #[inline]
    pub(crate) fn as_ref(&self) -> &ControlArea {
        // SAFETY: `self` owns one `flushes` count keeping `self.0` valid.
        unsafe { self.0.as_ref() }
    }

    /// Release the hold under an already-held `pfn::lock()`. Caller must call
    /// [`reap`] after releasing `g`.
    pub(crate) fn release_locked(self, g: &mut Guard) {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this` owns one `flushes` count.
        let ca = unsafe { this.0.as_ref() };
        ca.flushes.update(g, |f| f.saturating_sub(1));
        let _ = check(g, ca);
    }
}

impl Drop for FlushHold {
    fn drop(&mut self) {
        {
            let mut g = pfn::lock();
            // SAFETY: `self` owns one `flushes` count until decremented here.
            let ca = unsafe { self.0.as_ref() };
            ca.flushes.update(&mut g, |f| f.saturating_sub(1));
            let _ = check(&mut g, ca);
        }
        reap();
    }
}

/// Scoped pin owning one `Subsection::views` increment across faults, flushes,
/// or prefetch I/O.
///
/// # Invariants
/// `0` points to a live [`Subsection`] whose `views >= 1` for the lifetime of
/// this hold.
pub(crate) struct SubsectionHold(NonNull<Subsection>);

impl SubsectionHold {
    /// Pin an existing subsection `ss` by incrementing `ss.views` under `pfn::lock()`.
    pub(crate) fn from_locked(ss: &Subsection, g: &mut Guard) -> Self {
        ss.views.update(g, |v| v + 1);
        Self(NonNull::from(ss))
    }

    /// Pin existing subsection `index` of `ca` under `pfn::lock()`, if present.
    pub(crate) fn acquire_existing(ca: &ControlArea, g: &mut Guard, index: usize) -> Option<Self> {
        let ss_ptr = ca.subsection(g, index);
        // SAFETY: a non-null subsection in `ca`'s directory is live under `g`.
        let ss = unsafe { ss_ptr.as_ref() }?;
        Some(Self::from_locked(ss, g))
    }

    /// Materialize (if needed) and pin subsection `index` of `ca` with a
    /// temporary `ss.views` hold, allocating any spare outside `pfn::lock()`.
    pub(crate) fn acquire(ca: &CaRef, index: usize) -> Result<Self, NtError> {
        let mut spare = SpareSubsection::empty();
        loop {
            {
                let mut g = pfn::lock();
                if let Some(ss) = subsection_or(&mut g, ca.as_ref(), index, &mut spare) {
                    return Ok(Self::from_locked(ss, &mut g));
                }
            }
            if spare.is_some() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            spare = SpareSubsection::alloc();
            if !spare.is_some() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
        }
    }

    /// Borrow the pinned `Subsection`.
    #[inline]
    pub(crate) fn as_ref(&self) -> &Subsection {
        // SAFETY: `self` owns one `views` count keeping `self.0` valid.
        unsafe { self.0.as_ref() }
    }

    /// Raw pointer for diagnostics.
    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut Subsection {
        self.0.as_ptr()
    }

    /// Release the hold under an already-held `pfn::lock()`. Caller must call
    /// [`reap`] after releasing `g`.
    pub(crate) fn release_locked(self, g: &mut Guard) {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this` owns one `views` count.
        let ss = unsafe { this.0.as_ref() };
        ss.views.update(g, |v| v.saturating_sub(1));
        unused_subsection(g, ss);
    }
}

impl Drop for SubsectionHold {
    fn drop(&mut self) {
        {
            let mut g = pfn::lock();
            // SAFETY: `self` owns one `views` count until decremented here.
            let ss = unsafe { self.0.as_ref() };
            ss.views.update(&mut g, |v| v.saturating_sub(1));
            unused_subsection(&mut g, ss);
        }
        reap();
    }
}

/// Windows' pool tags: control area, segment (NK's subsection
/// directory), subsection, image control area.
const TAG_CONTROL_AREA: u32 = u32::from_le_bytes(*b"MmCa");
const TAG_IMAGE_CA: u32 = u32::from_le_bytes(*b"MmCi");
const TAG_DIRECTORY: u32 = u32::from_le_bytes(*b"MmSm");
const TAG_SUBSECTION: u32 = u32::from_le_bytes(*b"MmSc");

/// A run of 256 KiB of a file and its prototype PTEs.
#[repr(C)]
pub(crate) struct Subsection {
    pub ca: *mut ControlArea,
    /// The file page its first prototype PTE describes.
    pub first_page: u64,
    /// Views mapping it, and read-aheads using it.
    pub views: LockedCell<u32, PfnLock>,
    /// Its pages that are in memory.
    pub resident: LockedCell<u32, PfnLock>,
    /// Its pages currently swapped out to a disk paging file (`Proto::Pagefile`).
    pub swapped: LockedCell<u32, PfnLock>,
    /// The system-cache view that maps it, or 0.
    pub view_va: LockedCell<u64, PfnLock>,
    next: LockedCell<*mut Subsection, PfnLock>,
    pub protos: [LockedCell<ProtoPte, PfnLock>; SUBSECTION_PAGES],
}

/// A file's data control area.
#[repr(C)]
pub(crate) struct ControlArea {
    pub sop: Option<Sop>,
    /// Owned OB reference to the backing file object while the control area
    /// lives (`None` for standalone pagefile/image backing control areas).
    file: Option<ObRef<FILE_OBJECT>>,
    /// Bytes the section covers.
    pub size: LockedCell<u64, PfnLock>,
    /// One subsection pointer per 256 KiB, null where none is made.
    dir: LockedCell<*mut *mut Subsection, PfnLock>,
    dir_len: LockedCell<usize, PfnLock>,
    pub section_refs: LockedCell<u64, PfnLock>,
    /// Frames holding the file's pages.
    pub pfn_refs: LockedCell<u64, PfnLock>,
    pub mapped_views: LockedCell<u64, PfnLock>,
    pub user_refs: LockedCell<u64, PfnLock>,
    pub cache_views: LockedCell<u64, PfnLock>,
    pub writable_user_refs: LockedCell<u64, PfnLock>,
    /// Starts at 1, as Windows' does; one more per locked page.
    pub locked_pages: LockedCell<u64, PfnLock>,
    pub flushes: LockedCell<u64, PfnLock>,
    pub flags: LockedCell<u32, PfnLock>,
    /// Owning `ImageControlArea` when this standalone control area backs a
    /// file-backed `SEC_IMAGE`, cleared under `PfnLock` before reaping the ICA.
    image_ca: LockedCell<*mut ImageControlArea, PfnLock>,
    next: LockedCell<*mut ControlArea, PfnLock>,
}

/// A file's image control area (`SECTION_OBJECT_POINTERS->ImageSectionObject`),
/// linking a `SEC_IMAGE` PE backing into the file's section pointers so
/// `MmFlushImageSection`, `MmCanFileBeTruncated`, `MmForceSectionClosed`, and
/// `MmPrefetchPages` observe live executable image mappings.
#[repr(C)]
pub(crate) struct ImageControlArea {
    pub sop: Sop,
    /// Owned OB reference to the backing file object (dropped in [`reap`]).
    file: ObRef<FILE_OBJECT>,
    /// Live `SECTION_TYPE` objects referencing this image control area.
    pub section_refs: LockedCell<u64, PfnLock>,
    /// Active mapped user views of this image section.
    pub mapped_views: LockedCell<u64, PfnLock>,
    /// Shared `ImageBacking` kept alive while this image control area lives.
    backing: PoolArc<super::view::ImageBacking>,
    pub flags: LockedCell<u32, PfnLock>,
    next: LockedCell<*mut ImageControlArea, PfnLock>,
}

/// The body of a section object (`_SECTION`'s place).
#[repr(C)]
pub(crate) struct Section {
    ca: Option<CaRef>,
    ica: Option<IcaRef>,
    size: PeekU64<PfnLock>,
    ext: Option<alloc::boxed::Box<super::view::UserSection>>,
}

// SAFETY: `SECTION_TYPE` bodies are `Section`.
unsafe impl object::TypedBody for Section {
    const TYPE: &'static object::ObjectType = &SECTION_TYPE;
}

crate::define_right!(Section =>
    pub(crate) struct SectionQuery = 0x0001;
    pub(crate) struct SectionMapWrite = 0x0002;
    pub(crate) struct SectionMapRead = 0x0004;
    pub(crate) struct SectionMapExecute = 0x0008;
    pub(crate) struct SectionExtendSize = 0x0010;
    pub(crate) struct SectionMapReadWrite = 0x0004 | 0x0002;
);

// SAFETY: `Section` is `Sync` and all fields are immutable after publication
// except atomic `size`, so `&Section` is sound across all live references.
unsafe impl object::SafeBody for Section {}

impl Section {
    /// Access the [`super::view::UserSection`] inside this section, if any.
    pub(super) fn user_section(&self) -> Option<&super::view::UserSection> {
        self.ext.as_deref()
    }

    /// Borrow the data [`CaRef`] of this section (`None` for pagefile/image sections).
    pub(super) fn ca(&self) -> Option<&CaRef> {
        self.ca.as_ref()
    }

    /// Borrow the [`IcaRef`] of this section (`Some` for image sections).
    pub(super) fn ica(&self) -> Option<&IcaRef> {
        self.ica.as_ref()
    }

    /// Current byte size of this section.
    pub(super) fn size(&self) -> u64 {
        self.size.peek_acquire()
    }

    /// Grow this section's recorded byte size under `pfn::lock()`.
    pub(super) fn grow_size(&self, new_size: u64) -> u64 {
        let mut g = pfn::lock();
        let next = self.size.get(&g).max(new_size);
        self.size.set_release(&mut g, next);
        next
    }
}

/// A counted reference to a section object.
pub(crate) struct SectionRef(ObRef<Section>);

impl SectionRef {
    /// The section's size in bytes.
    pub(crate) fn size(&self) -> u64 {
        self.0.size.peek_acquire()
    }

    pub(super) fn ca(&self) -> &CaRef {
        self.0
            .ca
            .as_ref()
            .expect("cache manager section always owns a ControlArea")
    }
}

impl Clone for SectionRef {
    /// Another reference to the same section, as the cache manager
    /// takes one for each view it maps.
    fn clone(&self) -> Self {
        Self(self.0.clone_ref())
    }
}

impl ControlArea {
    /// Borrow the owned file reference backing this control area, if any.
    #[inline]
    pub(crate) fn file_ref(&self) -> Option<&ObRef<FILE_OBJECT>> {
        self.file.as_ref()
    }

    /// The subsection for 256 KiB index `index`, if made.
    pub(crate) fn subsection(&self, g: &Guard, index: usize) -> *mut Subsection {
        if index >= self.dir_len.read(g) {
            return core::ptr::null_mut();
        }
        // SAFETY: `index < dir_len` and the directory is guarded by `pfn::lock()`.
        unsafe { self.dir.read(g).wrapping_add(index).read() }
    }

    fn set_subsection(&self, g: &mut Guard, index: usize, ss: Option<&Subsection>) {
        let ptr = ss.map_or(core::ptr::null_mut(), |s| core::ptr::from_ref(s).cast_mut());
        // SAFETY: `index < dir_len` and the directory is guarded by `pfn::lock()`.
        unsafe { self.dir.read(g).wrapping_add(index).write(ptr) };
    }

    /// Whether the cache manager alone writes its pages.
    pub(crate) fn no_write(&self, g: &Guard) -> bool {
        self.flags.read(g) & flag::NO_MODIFIED_WRITING != 0
    }

    /// True if this control area backs an anonymous pagefile section
    /// (neither a data-file nor an image section).
    pub(crate) fn is_pagefile(&self, g: &Guard) -> bool {
        (self.flags.read(g) & (flag::FILE | flag::IMAGE)) == 0
    }

    /// The counts the truncate and purge rules read.
    pub(crate) fn counts(&self, g: &Guard) -> rule::Counts {
        rule::Counts {
            flags: self.flags.read(g),
            locked_pages: self.locked_pages.read(g),
            user_references: self.user_refs.read(g),
            mapped_views: self.mapped_views.read(g),
            size: self.size.read(g),
        }
    }
}

/// Grow `ca` to `size` bytes with the directory `dir` made beforehand.
/// Returns the directory now unused, to drop outside `pfn::lock()`.
fn grow(g: &mut Guard, ca: &ControlArea, size: u64, dir: SubDir) -> Option<pool::PoolBlock> {
    if size <= ca.size.read(g) {
        return Some(dir.block);
    }
    let old = ca.dir.read(g);
    let old_len = ca.dir_len.read(g);
    if dir.len > old_len {
        let (new_ptr, new_len) = dir.into_raw();
        for i in 0..old_len {
            // SAFETY: `i < old_len < new_len` inside the newly allocated directory.
            unsafe { new_ptr.wrapping_add(i).write(ca.subsection(g, i)) };
        }
        ca.dir.set(g, new_ptr);
        ca.dir_len.set(g, new_len);
        ca.size.set(g, size);
        // SAFETY: `old` was a live `TAG_DIRECTORY` allocation of `old_len` entries.
        return unsafe { pool::PoolBlock::adopt(old.cast()) };
    }
    ca.size.set(g, size);
    Some(dir.block)
}

/// Create a standalone backing `ControlArea` (no `FILE_OBJECT` / `SOP`) for
/// `ImageBacking` (`flag::IMAGE`) or `PagefileBacking` (`0`). When `sparse_dir`
/// is true, starts with a 1-slot subsection directory that grows lazily via
/// [`ensure_dir_capacity`] so multi-GiB `SEC_RESERVE` sections allocate O(1)
/// metadata upfront (`M-10`).
pub(super) fn create_backing_control_area(
    size: u64,
    flags: u32,
    sparse_dir: bool,
) -> Result<CaRef, NtError> {
    let size = size
        .next_multiple_of(PAGE_SIZE as u64)
        .max(PAGE_SIZE as u64);
    let dir_len = if sparse_dir {
        1
    } else {
        rule::subsections(size).max(1)
    };
    let mut dir = SubDir::new(dir_len).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let dir_ptr = dir.as_ptr();
    let len = dir.len;
    let fresh = pool::PoolBox::try_new(
        TAG_CONTROL_AREA,
        ControlArea {
            sop: None,
            file: None,
            size: LockedCell::new(size),
            dir: LockedCell::new(dir_ptr),
            dir_len: LockedCell::new(len),
            section_refs: LockedCell::new(1),
            user_refs: LockedCell::new(0),
            writable_user_refs: LockedCell::new(0),
            mapped_views: LockedCell::new(0),
            cache_views: LockedCell::new(0),
            pfn_refs: LockedCell::new(0),
            flushes: LockedCell::new(0),
            locked_pages: LockedCell::new(1),
            flags: LockedCell::new(flags | flag::NO_MODIFIED_WRITING),
            image_ca: LockedCell::new(core::ptr::null_mut()),
            next: LockedCell::new(core::ptr::null_mut()),
        },
    )?;
    let _ = dir.into_raw();
    // SAFETY: `PoolBox::into_raw` on non-ZST `ControlArea` is non-null.
    Ok(AreaRef(unsafe { NonNull::new_unchecked(fresh.into_raw()) }))
}

/// Ensure a backing `ControlArea`'s subsection directory has at least `needed`
/// entries, allocating outside `pfn::lock()` and swapping atomically under it.
pub(super) fn ensure_dir_capacity(ca: &CaRef, needed: usize) -> Result<(), NtError> {
    {
        let g = pfn::lock();
        if ca.as_ref().dir_len.read(&g) >= needed {
            return Ok(());
        }
    }
    let new_len = needed.next_power_of_two().max(1);
    let new_dir = SubDir::new(new_len).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let unused = {
        let mut g = pfn::lock();
        let ca_ref = ca.as_ref();
        let old_len = ca_ref.dir_len.read(&g);
        if new_dir.len > old_len {
            let (new_ptr, len) = new_dir.into_raw();
            let old = ca_ref.dir.read(&g);
            for i in 0..old_len {
                // SAFETY: `i < old_len < new_dir.len` inside the newly allocated directory.
                unsafe { new_ptr.wrapping_add(i).write(ca_ref.subsection(&g, i)) };
            }
            ca_ref.dir.set(&mut g, new_ptr);
            ca_ref.dir_len.set(&mut g, len);
            // SAFETY: `old` was a live `TAG_DIRECTORY` allocation of `old_len` entries.
            unsafe { pool::PoolBlock::adopt(old.cast()) }
        } else {
            Some(new_dir.block)
        }
    };
    drop(unused);
    Ok(())
}

/// Record a larger logical byte size on a backing `ControlArea` in O(1)
/// (subsection directory slots grow lazily on fault via [`ensure_dir_capacity`]).
pub(super) fn grow_backing_size(ca: &CaRef, new_size: u64) {
    let mut g = pfn::lock();
    let ca_ref = ca.as_ref();
    if new_size > ca_ref.size.read(&g) {
        ca_ref.size.set(&mut g, new_size);
    }
}

/// Purge all unmapped resident (`Standby` / `ModifiedNoWrite`) frames and
/// disk swap slots (`Proto::Pagefile`) owned by a standalone backing
/// `ControlArea`, release its owning `section_refs`, and reap it.
pub(super) fn purge_backing_control_area(ca: CaRef) {
    // Drain swapped `Proto::Pagefile` slots in fixed stack batches so we never
    // allocate from the kernel pool (rank 100) while holding `pfn::lock()` (rank 120).
    let mut resume_ss = 0usize;
    loop {
        let mut batch = [(0u8, 0u32); 64];
        let mut nbatch = 0usize;
        let done = {
            let mut g = pfn::lock();
            let ca_ref = ca.as_ref();
            let dir_len = ca_ref.dir_len.read(&g);
            let start_ss = resume_ss;
            let mut finished = true;
            'outer: for idx in start_ss..dir_len {
                let ss_ptr = ca_ref.subsection(&g, idx);
                if ss_ptr.is_null() {
                    continue;
                }
                // SAFETY: valid subsection under `pfn::lock()`.
                let ss = unsafe { &*ss_ptr };
                // Pin `ss` across the `protos` scan so `page_left` cannot
                // unlink or enqueue `ss` for reaping while we still iterate it.
                ss.views.update(&mut g, |v| v + 1);
                let ss_original = Proto::Subsection(ss_ptr.addr() as u64).encode();
                let mut hit_batch_limit = false;
                for proto in &ss.protos {
                    match Proto::decode(proto.read(&g)) {
                        Proto::Transition(frame) => {
                            let loc = pfn::frames(&mut g).db.get(frame).location();
                            let listed = matches!(
                                loc,
                                crate::lib::memory::pfn::Location::Standby
                                    | crate::lib::memory::pfn::Location::Modified
                                    | crate::lib::memory::pfn::Location::ModifiedNoWrite
                                    | crate::lib::memory::pfn::Location::Bad
                            );
                            if listed && let Ok((_, orig)) = pfn::frames(&mut g).db.release(frame) {
                                pfn::give_back_released(&mut g, frame);
                                proto.set(&mut g, orig);
                                page_left(&mut g, ss);
                            }
                        }
                        Proto::Pagefile {
                            pf_index,
                            page_offset,
                        } => {
                            if nbatch == batch.len() {
                                resume_ss = idx;
                                finished = false;
                                hit_batch_limit = true;
                                break;
                            }
                            proto.set(&mut g, ss_original);
                            ss.swapped.update(&mut g, |s| s.saturating_sub(1));
                            batch[nbatch] = (pf_index, page_offset);
                            nbatch += 1;
                        }
                        _ => {}
                    }
                }
                ss.views.update(&mut g, |v| v - 1);
                unused_subsection(&mut g, ss);
                if hit_batch_limit {
                    break 'outer;
                }
            }
            finished
        };
        for &(pf_index, page_offset) in &batch[..nbatch] {
            super::pagefile::free_slot(pf_index, page_offset);
        }
        if done {
            break;
        }
    }
    // Dropping `ca` decrements `section_refs`, calls `check`, and reaps.
    drop(ca);
}

/// Attach or create the data [`ControlArea`] on `file`'s
/// `SECTION_OBJECT_POINTERS`, returning a counted [`CaRef`] and growing the
/// subsection directory to at least `max_size` rounded up to pages.
pub(crate) fn attach_data_section(
    file: &ObRef<FILE_OBJECT>,
    max_size: u64,
) -> Result<CaRef, NtError> {
    // SAFETY: `file` owns a live `FILE_OBJECT` whose `SectionObjectPointer`
    // stays live as long as the file object.
    let sop_ptr =
        unsafe { (*file.as_ptr()).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    // SAFETY: `file` keeps `sop_ptr` alive across this call and inside `ControlArea`.
    let Some(sop) = (unsafe { Sop::from_driver(sop_ptr) }) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if max_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let size = max_size.next_multiple_of(PAGE_SIZE as u64);
    let dir = SubDir::for_size(size).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let fresh_block =
        pool::PoolBlock::try_alloc_zeroed(size_of::<ControlArea>(), TAG_CONTROL_AREA)?;
    let file_clone = file.clone();
    let (ca, unused_fresh, unused_dir, unused_file) = {
        let mut g = pfn::lock();
        // SAFETY: the lock guards `DataSectionObject`; `sop` is live via `file`.
        let existing = unsafe { (*sop.as_ptr()).DataSectionObject }.cast::<ControlArea>();
        if existing.is_null() {
            let fresh = fresh_block.into_raw().cast::<ControlArea>();
            // SAFETY: `PoolBlock::into_raw` is non-null.
            let fresh_nn = unsafe { NonNull::new_unchecked(fresh) };
            let (dir_ptr, len) = dir.into_raw();
            let sop_slot = fresh
                .wrapping_byte_add(core::mem::offset_of!(ControlArea, sop))
                .cast::<Option<Sop>>();
            // SAFETY: `sop_slot` is uninitialized inline field storage of `fresh`.
            unsafe { sop_slot.write(Some(sop)) };
            let file_slot = fresh
                .wrapping_byte_add(core::mem::offset_of!(ControlArea, file))
                .cast::<Option<ObRef<FILE_OBJECT>>>();
            // SAFETY: `file_slot` is uninitialized inline field storage of `fresh`.
            unsafe { file_slot.write(Some(file_clone)) };
            // SAFETY: all fields of `fresh` are now initialized (scalars zeroed by `try_alloc_zeroed`).
            let ca = unsafe { &*fresh };
            ca.size.set(&mut g, size);
            ca.dir.set(&mut g, dir_ptr);
            ca.dir_len.set(&mut g, len);
            ca.section_refs.set(&mut g, 1);
            ca.locked_pages.set(&mut g, 1);
            ca.flags.set(&mut g, flag::FILE);
            // SAFETY: `sop` is live and `DataSectionObject` is guarded by `pfn::PFN`.
            unsafe { (*sop.as_ptr()).DataSectionObject = fresh.cast() };
            (AreaRef(fresh_nn), None, None, None)
        } else {
            // SAFETY: a live control area; cleared under `pfn::PFN` before reaping.
            let ca = unsafe { &*existing };
            ca.section_refs.update(&mut g, |r| r + 1);
            let old_dir = grow(&mut g, ca, size, dir);
            (
                // SAFETY: `existing` was checked non-null above.
                AreaRef(unsafe { NonNull::new_unchecked(existing) }),
                Some(fresh_block),
                old_dir,
                Some(file_clone),
            )
        }
    };
    drop(unused_dir);
    drop(unused_file);
    drop(unused_fresh);
    Ok(ca)
}

/// `MmCreateSection` for the cache manager (`cc`): attach `file`'s data
/// [`ControlArea`] and wrap it in a `SECTION_TYPE` object.
pub(crate) fn create_cache_manager_section(
    file: &ObRef<FILE_OBJECT>,
    max_size: u64,
) -> Result<SectionRef, NtError> {
    let ca = attach_data_section(file, max_size)?;
    let ca_ptr = ca.as_ptr();
    let size = max_size.next_multiple_of(PAGE_SIZE as u64);
    let Some(section) = object::create_in_place(object::InitValue(Section {
        ca: Some(ca),
        ica: None,
        size: PeekU64::new(size),
        ext: None,
    })) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    trace(format_args!(
        "create section {:p} size {size:#x} control area {ca_ptr:p}",
        file.as_ptr()
    ));
    Ok(SectionRef(section))
}

/// A reference to the data section `file` already has, as Windows'
/// prefetcher takes one: `None` if it has none; the section is never
/// made here.
pub(crate) fn existing_section(file: &ObRef<FILE_OBJECT>) -> Option<Result<SectionRef, NtError>> {
    // SAFETY: `file` owns a live `FILE_OBJECT`.
    let sop_ptr =
        unsafe { (*file.as_ptr()).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    // SAFETY: `file` keeps `sop_ptr` alive for this call.
    let sop = unsafe { Sop::from_driver(sop_ptr) }?;
    let (ca, size) = {
        let mut g = pfn::lock();
        with_control_area(&mut g, sop, |g, live| {
            live.section_refs.update(g, |r| r + 1);
            (AreaRef(NonNull::from(live)), live.size.read(g))
        })?
    };
    let Some(section) = object::create_in_place(object::InitValue(Section {
        ca: Some(ca),
        ica: None,
        size: PeekU64::new(size),
        ext: None,
    })) else {
        return Some(Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)));
    };
    Some(Ok(SectionRef(section)))
}

/// Create a `SECTION_TYPE` object carrying a user-mode [`super::view::UserSection`]
/// and optional owned [`CaRef`] / [`IcaRef`] handles.
pub(super) fn create_user_section(
    size: u64,
    ca: Option<CaRef>,
    ica: Option<IcaRef>,
    ext: super::view::UserSection,
    leaf_name: Option<&[u16]>,
) -> Result<ObRef<Section>, NtError> {
    let val = object::InitValue(Section {
        ca,
        ica,
        size: PeekU64::new(size),
        ext: Some(alloc::boxed::Box::new(ext)),
    });
    match leaf_name {
        Some(name) if !name.is_empty() => object::create_named_in_place(name, val),
        _ => object::create_in_place(val),
    }
    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))
}

/// Access the [`super::view::UserSection`] inside a live `Section` object.
///
/// # Safety
/// `body` points to a live `SECTION_TYPE` object that outlives `'a`.
pub(super) unsafe fn user_section<'a>(
    body: *const Section,
) -> Option<&'a super::view::UserSection> {
    // SAFETY: per the contract; `ext` is immutable for the life of the section.
    unsafe { (*body).ext.as_deref() }
}

/// Return the existing live `ImageControlArea` for `file` (incrementing its
/// `section_refs` and cloning its `PoolArc<ImageBacking>`), or `None` if the file
/// has no attached `ImageSectionObject`.
pub(super) fn reuse_image_section(
    file: &ObRef<FILE_OBJECT>,
) -> Option<(IcaRef, PoolArc<super::view::ImageBacking>)> {
    // SAFETY: `file` owns a live `FILE_OBJECT`.
    let sop_ptr =
        unsafe { (*file.as_ptr()).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    // SAFETY: `file` keeps `sop_ptr` alive for this call.
    let sop = unsafe { Sop::from_driver(sop_ptr) }?;
    let mut g = pfn::lock();
    with_image_control_area(&mut g, sop, |g, ica| {
        if ica.flags.read(g) & flag::BEING_DELETED != 0 {
            return None;
        }
        ica.section_refs.update(g, |r| r + 1);
        Some((AreaRef(NonNull::from(ica)), ica.backing.clone()))
    })?
}

/// Attach `backing` to `file`'s `SectionObjectPointer->ImageSectionObject` (or
/// reuse an `ImageControlArea` installed concurrently), returning the live
/// `(ica, backing)` with `ica.section_refs` incremented by 1 for the new section.
pub(super) fn attach_image_section(
    file: &ObRef<FILE_OBJECT>,
    backing: PoolArc<super::view::ImageBacking>,
) -> Result<(Option<IcaRef>, PoolArc<super::view::ImageBacking>), NtError> {
    // SAFETY: `file` owns a live `FILE_OBJECT`.
    let sop_ptr =
        unsafe { (*file.as_ptr()).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    // SAFETY: `file` keeps `sop_ptr` alive across this call and inside `ImageControlArea`.
    let Some(sop) = (unsafe { Sop::from_driver(sop_ptr) }) else {
        return Ok((None, backing));
    };
    let fresh_block =
        pool::PoolBlock::try_alloc_zeroed(size_of::<ImageControlArea>(), TAG_IMAGE_CA)?;
    let file_clone = file.clone();
    let (ica_ref, chosen_backing, unused_fresh, unused_file) = {
        let mut g = pfn::lock();
        // SAFETY: guarded by `pfn::PFN`.
        let existing = unsafe { (*sop.as_ptr()).ImageSectionObject }.cast::<ImageControlArea>();
        if existing.is_null() {
            let fresh = fresh_block.into_raw().cast::<ImageControlArea>();
            // SAFETY: `PoolBlock::into_raw` is non-null.
            let fresh_nn = unsafe { NonNull::new_unchecked(fresh) };
            let stored_backing = backing.clone();
            let sop_slot = fresh
                .wrapping_byte_add(core::mem::offset_of!(ImageControlArea, sop))
                .cast::<Sop>();
            // SAFETY: `sop_slot` is uninitialized inline field storage of `fresh`.
            unsafe { sop_slot.write(sop) };
            let file_slot = fresh
                .wrapping_byte_add(core::mem::offset_of!(ImageControlArea, file))
                .cast::<ObRef<FILE_OBJECT>>();
            // SAFETY: `file_slot` is uninitialized inline field storage of `fresh`.
            unsafe { file_slot.write(file_clone) };
            let backing_slot = fresh
                .wrapping_byte_add(core::mem::offset_of!(ImageControlArea, backing))
                .cast::<PoolArc<super::view::ImageBacking>>();
            // SAFETY: `backing_slot` is uninitialized inline field storage of `fresh`.
            unsafe { backing_slot.write(stored_backing) };
            // SAFETY: all fields of `fresh` are now initialized (others zeroed by try_alloc_zeroed).
            let ica = unsafe { &*fresh };
            ica.section_refs.set(&mut g, 1);
            ica.mapped_views.set(&mut g, 0);
            ica.flags.set(&mut g, flag::IMAGE);
            ica.backing.ca().as_ref().image_ca.set(&mut g, fresh);
            // SAFETY: `sop` is live and `ImageSectionObject` is guarded by `pfn::PFN`.
            unsafe { (*sop.as_ptr()).ImageSectionObject = fresh.cast() };
            (AreaRef(fresh_nn), backing, None, None)
        } else {
            // SAFETY: live under `pfn::PFN`.
            let ica = unsafe { &*existing };
            ica.section_refs.update(&mut g, |r| r + 1);
            let arc = ica.backing.clone();
            (
                // SAFETY: `existing` was checked non-null above.
                AreaRef(unsafe { NonNull::new_unchecked(existing) }),
                arc,
                Some(fresh_block),
                Some(file_clone),
            )
        }
    };
    drop(unused_file);
    drop(unused_fresh);
    Ok((Some(ica_ref), chosen_backing))
}

/// Clone the `PoolArc<ImageBacking>` attached to `file`'s `ImageSectionObject`
/// without altering `section_refs` (for `MmPrefetchPages` on image sections).
pub(super) fn clone_image_backing(
    file: &ObRef<FILE_OBJECT>,
) -> Option<PoolArc<super::view::ImageBacking>> {
    // SAFETY: `file` owns a live `FILE_OBJECT`.
    let sop_ptr =
        unsafe { (*file.as_ptr()).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    // SAFETY: `file` keeps `sop_ptr` alive for this call.
    let sop = unsafe { Sop::from_driver(sop_ptr) }?;
    let g = pfn::lock();
    let ica = image_control_area(&g, sop)?;
    if ica.flags.read(&g) & flag::BEING_DELETED != 0 {
        return None;
    }
    Some(ica.backing.clone())
}

/// Increment or decrement `mapped_views` on an `ImageControlArea`.
pub(super) fn adjust_image_view_counts(ica: &IcaRef, mapping: bool) {
    {
        let mut g = pfn::lock();
        let ica_ref = ica.as_ref();
        if mapping {
            ica_ref.mapped_views.update(&mut g, |v| v + 1);
        } else {
            ica_ref.mapped_views.update(&mut g, |v| v.saturating_sub(1));
            check_image(&mut g, ica_ref);
        }
    }
    if !mapping {
        reap();
    }
}

/// Run `f` with the image control area `sop` names while holding `g` mutably.
pub(crate) fn with_image_control_area<R>(
    g: &mut Guard,
    sop: Sop,
    f: impl FnOnce(&mut Guard, &ImageControlArea) -> R,
) -> Option<R> {
    // SAFETY: `sop` is live and `ImageSectionObject` is guarded by `pfn::PFN`.
    let ica_ptr = unsafe { (*sop.as_ptr()).ImageSectionObject }.cast::<ImageControlArea>();
    // SAFETY: `pfn::PFN` keeps any non-null `ImageControlArea` live for `g`.
    let ica = unsafe { ica_ptr.as_ref() }?;
    Some(f(g, ica))
}

/// The image control area `sop` names, under the PFN lock.
pub(crate) fn image_control_area(_: &Guard, sop: Sop) -> Option<&ImageControlArea> {
    // SAFETY: `sop` is live and `ImageSectionObject` is guarded by `pfn::PFN`.
    let ica_ptr = unsafe { (*sop.as_ptr()).ImageSectionObject }.cast::<ImageControlArea>();
    // SAFETY: `pfn::PFN` keeps any non-null `ImageControlArea` live for `Guard`.
    unsafe { ica_ptr.as_ref() }
}

/// Check if an `ImageControlArea` is idle (`section_refs == 0 &&
/// mapped_views == 0 && backing.ca().pfn_refs == 0`) and schedule it for
/// reaping. Keeping an idle ICA alive while `pfn_refs > 0` retains `SEC_IMAGE`
/// prototype frames on `Location::Standby` across last unmap so subsequent
/// launches soft-fault from RAM. Returns `true` if `BEING_DELETED` is set.
pub(crate) fn check_image(g: &mut Guard, ica: &ImageControlArea) -> bool {
    if ica.flags.read(g) & flag::BEING_DELETED != 0 {
        return true;
    }
    let backing_ca = ica.backing.ca().as_ref();
    let idle = ica.section_refs.read(g) == 0
        && ica.mapped_views.read(g) == 0
        && backing_ca.pfn_refs.read(g) == 0;
    if !idle {
        return false;
    }
    ica.flags.update(g, |f| f | flag::BEING_DELETED);
    backing_ca.image_ca.set(g, core::ptr::null_mut());
    let me = core::ptr::from_ref(ica).cast_mut();
    let sop = ica.sop.as_ptr();
    // SAFETY: `ica.sop` lives as long as `ica.file`; `ImageSectionObject` is guarded by `pfn::PFN`.
    if unsafe { (*sop).ImageSectionObject } == me.cast() {
        // SAFETY: `ImageSectionObject` is guarded by `pfn::PFN`; never borrow `SharedCacheMap`.
        unsafe { (*sop).ImageSectionObject = core::ptr::null_mut() };
    }
    push(g, &REAP_IMAGE_CONTROL_AREAS, ica);
    true
}

/// Purge all unmapped `Standby` prototype pages of an idle `ImageControlArea`
/// and schedule it for reaping (`MmFlushImageSection` / `MmForceSectionClosed`).
/// Returns `false` without mutating state if the image has active views,
/// section references, or in-flight/pinned prototype pages.
pub(crate) fn purge_idle_image(g: &mut Guard, ica: &ImageControlArea) -> bool {
    use crate::lib::memory::pfn::{Location, flag as pfn_flag};
    if ica.flags.read(g) & flag::BEING_DELETED != 0 {
        return true;
    }
    if ica.mapped_views.read(g) != 0 || ica.section_refs.read(g) != 0 {
        return false;
    }
    let ca = ica.backing.ca().as_ref();
    let dir_len = ca.dir_len.read(g);
    // Refuse before mutating anything if a concurrent prefetcher holds a frame.
    for idx in 0..dir_len {
        let ss_ptr = ca.subsection(g, idx);
        // SAFETY: a subsection in `ca`'s directory is live under `g`.
        let Some(ss) = (unsafe { ss_ptr.as_ref() }) else {
            continue;
        };
        for proto in &ss.protos {
            match Proto::decode(proto.read(g)) {
                Proto::Valid(_) => return false,
                Proto::Transition(frame) => {
                    let e = pfn::frames(g).db.get(frame);
                    if e.has(pfn_flag::READ_IN_PROGRESS | pfn_flag::WRITE_IN_PROGRESS)
                        || e.ref_count() != 0
                        || e.share_count() != 0
                    {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    ca.flushes.update(g, |f| f + 1);
    for idx in 0..dir_len {
        let ss_ptr = ca.subsection(g, idx);
        // SAFETY: a subsection in `ca`'s directory is live under `g`.
        let Some(ss) = (unsafe { ss_ptr.as_ref() }) else {
            continue;
        };
        ss.views.update(g, |v| v + 1);
        for proto in &ss.protos {
            let Proto::Transition(frame) = Proto::decode(proto.read(g)) else {
                continue;
            };
            let loc = pfn::frames(g).db.get(frame).location();
            let listed = matches!(
                loc,
                Location::Standby | Location::Modified | Location::ModifiedNoWrite | Location::Bad
            );
            if listed && let Ok((_, orig)) = pfn::frames(g).db.release(frame) {
                proto.set(g, orig);
                pfn::give_back_released(g, frame);
                page_left(g, ss);
            }
        }
        ss.views.update(g, |v| v - 1);
        unused_subsection(g, ss);
    }
    ca.flushes.update(g, |f| f - 1);
    let _ = check(g, ca);
    check_image(g, ica)
}

/// Current byte size of a live `Section` object.
pub(super) fn section_size(body: &Section) -> u64 {
    body.size.peek_acquire()
}

/// Grow `ca`'s subsection directory and size to at least `new_size` rounded up
/// to a page boundary.
pub(crate) fn extend_control_area(ca: &CaRef, new_size: u64) -> Result<u64, NtError> {
    let size = new_size.next_multiple_of(PAGE_SIZE as u64);
    let dir = SubDir::for_size(size).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let (final_size, unused) = {
        let mut g = pfn::lock();
        let ca_ref = ca.as_ref();
        let unused = grow(&mut g, ca_ref, size, dir);
        (ca_ref.size.read(&g), unused)
    };
    drop(unused);
    trace(format_args!(
        "extend control area {:p} to {final_size:#x}",
        ca.as_ptr()
    ));
    Ok(final_size)
}

pub(crate) fn extend_section(s: &SectionRef, new_size: u64) -> Result<u64, NtError> {
    let size = new_size.next_multiple_of(PAGE_SIZE as u64);
    if size <= s.size() {
        return Ok(s.size());
    }
    let _ = extend_control_area(s.ca(), size)?;
    Ok(s.0.grow_size(size))
}

/// `MmDisableModifiedWriteOfSection`: the page writers never write the
/// data section's pages; only the cache manager's flushes do. False if
/// the file has no data section.
pub(crate) fn disable_modified_write(sop: Sop) -> bool {
    let mut g = pfn::lock();
    with_control_area(&mut g, sop, |g, ca| {
        ca.flags.update(g, |f| f | flag::NO_MODIFIED_WRITING);
    })
    .is_some()
}

/// Run `f` with the control area `sop` names while holding `g` mutably.
pub(crate) fn with_control_area<R>(
    g: &mut Guard,
    sop: Sop,
    f: impl FnOnce(&mut Guard, &ControlArea) -> R,
) -> Option<R> {
    // SAFETY: `sop` is live and `DataSectionObject` is guarded by `pfn::PFN`.
    let ca_ptr = unsafe { (*sop.as_ptr()).DataSectionObject }.cast::<ControlArea>();
    // SAFETY: `pfn::PFN` keeps any non-null `ControlArea` live for `g`.
    let ca = unsafe { ca_ptr.as_ref() }?;
    Some(f(g, ca))
}

/// The control area `sop` names, tied to the PFN lock lifetime `'g`.
pub(crate) fn control_area(_: &Guard, sop: Sop) -> Option<&ControlArea> {
    // SAFETY: `sop` is live and `DataSectionObject` is guarded by `pfn::PFN`.
    let ca_ptr = unsafe { (*sop.as_ptr()).DataSectionObject }.cast::<ControlArea>();
    // SAFETY: `pfn::PFN` keeps any non-null `ControlArea` live for `Guard`.
    unsafe { ca_ptr.as_ref() }
}

/// Register `SECTION_TYPE`'s delete procedure with the object manager.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent section creation.
    unsafe {
        object::Kind::<Section>::new().register(object::TypeProcedures {
            delete: Some(deleted),
            ..Default::default()
        });
    }
}

/// The section object's delete procedure.
///
/// # Safety
/// `body` is a section object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    // SAFETY: per the contract; exclusive access during object deletion.
    // Dropping `Section` drops `ext`, `ca: Option<CaRef>`, and `ica: Option<IcaRef>`
    // outside `pfn::lock()`, which decrements `section_refs` and reaps if idle.
    unsafe {
        core::ptr::drop_in_place(body.cast::<Section>());
    }
}

/// The subsection for 256 KiB index `index` of `ca`, made from `spare`
/// if there is none (the caller allocated `spare` before taking the
/// lock; any unused spare frees on `Drop` outside the lock).
pub(crate) fn subsection_or<'g>(
    g: &mut Guard,
    ca: &'g ControlArea,
    index: usize,
    spare: &mut SpareSubsection,
) -> Option<&'g Subsection> {
    let ss = ca.subsection(g, index);
    if !ss.is_null() {
        // SAFETY: non-null entry in `ca`'s directory is live under `g`.
        return Some(unsafe { &*ss });
    }
    if index >= ca.dir_len.read(g) {
        return None;
    }
    let ss = spare.take()?;
    let first_page = (index * SUBSECTION_PAGES) as u64;
    // SAFETY: `ss` is a zeroed `Subsection` block exclusively owned by us until published.
    let ss_mut = unsafe { &mut *ss };
    ss_mut.ca = core::ptr::from_ref(ca).cast_mut();
    ss_mut.first_page = first_page;
    let raw_proto = Proto::Subsection(ss.addr() as u64).encode();
    for proto in &mut ss_mut.protos {
        *proto.get_mut_unshared() = raw_proto;
    }
    let ss_ref: &Subsection = ss_mut;
    ca.set_subsection(g, index, Some(ss_ref));
    Some(ss_ref)
}

/// The subsection whose prototype PTE array holds `backing`, and the
/// index in it.
pub(super) fn locate_proto(
    backing: crate::lib::memory::pfn::ProtoBacking,
) -> (*mut Subsection, usize) {
    let original = backing.original_pte();
    let proto = backing.pte();
    let Proto::Subsection(ss) = Proto::decode(original) else {
        crate::debug::bugcheck(format_args!(
            "mm: a page's original PTE {original:?} is not in subsection format"
        ));
    };
    let base = core::mem::offset_of!(Subsection, protos) as u64 + ss;
    (ss as *mut Subsection, ((proto - base) / 8) as usize)
}

/// Note that a page of `ss` left memory, and free what that leaves
/// unused.
pub(crate) fn page_left(g: &mut Guard, ss: &Subsection) {
    ss.resident.update(g, |r| r - 1);
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    ca.pfn_refs.update(g, |r| r - 1);
    unused_subsection(g, ss);
    let ica_ptr = ca.image_ca.read(g);
    check(g, ca);
    if !ica_ptr.is_null() {
        // SAFETY: `ca.image_ca` is cleared under `pfn::lock()` before `ica` is
        // queued for reaping, so any non-null pointer is live under `g`.
        let _ = check_image(g, unsafe { &*ica_ptr });
    }
}

/// Put `ss` on the list to free if nothing maps it, none of its pages is in
/// memory, and none of its pages is swapped out to a paging file.
pub(crate) fn unused_subsection(g: &mut Guard, ss: &Subsection) {
    if ss.views.read(g) != 0 || ss.resident.read(g) != 0 || ss.swapped.read(g) != 0 {
        return;
    }
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    let index = crate::rt::usize_from_u64(ss.first_page / SUBSECTION_PAGES as u64);
    let me = core::ptr::from_ref(ss).cast_mut();
    if ca.subsection(g, index) == me {
        ca.set_subsection(g, index, None);
        push(g, &REAP_SUBSECTIONS, ss);
    }
}

/// `MiCheckControlArea`: once no section, view, page or flush holds
/// `ca`, the file's `DataSectionObject` is cleared and the control
/// area goes on the list to free, which drops its reference to the
/// file (and may so send the file system its close request). Returns `true`
/// if `BEING_DELETED` is set.
pub(crate) fn check(g: &mut Guard, ca: &ControlArea) -> bool {
    let idle = ca.section_refs.read(g) == 0
        && ca.mapped_views.read(g) == 0
        && ca.pfn_refs.read(g) == 0
        && ca.flushes.read(g) == 0;
    if ca.flags.read(g) & flag::BEING_DELETED != 0 {
        return true;
    }
    if !idle {
        return false;
    }
    ca.flags.update(g, |f| f | flag::BEING_DELETED);
    let me = core::ptr::from_ref(ca).cast_mut();
    if let Some(sop) = ca.sop {
        let sop = sop.as_ptr();
        // SAFETY: `sop` lives as long as `ca.file`; `DataSectionObject` is guarded by `pfn::PFN`.
        if unsafe { (*sop).DataSectionObject } == me.cast() {
            // SAFETY: `DataSectionObject` is guarded by `pfn::PFN`; never borrow `SharedCacheMap`.
            unsafe { (*sop).DataSectionObject = core::ptr::null_mut() };
        }
    }
    push(g, &REAP_CONTROL_AREAS, ca);
    true
}

static REAP_SUBSECTIONS: PeekPtr<Subsection, PfnLock> = PeekPtr::new(core::ptr::null_mut());
static REAP_CONTROL_AREAS: PeekPtr<ControlArea, PfnLock> = PeekPtr::new(core::ptr::null_mut());
static REAP_IMAGE_CONTROL_AREAS: PeekPtr<ImageControlArea, PfnLock> =
    PeekPtr::new(core::ptr::null_mut());

trait ReapNode: Sized {
    fn next_link(&self) -> &LockedCell<*mut Self, PfnLock>;
}

impl ReapNode for Subsection {
    fn next_link(&self) -> &LockedCell<*mut Self, PfnLock> {
        &self.next
    }
}

impl ReapNode for ControlArea {
    fn next_link(&self) -> &LockedCell<*mut Self, PfnLock> {
        &self.next
    }
}

impl ReapNode for ImageControlArea {
    fn next_link(&self) -> &LockedCell<*mut Self, PfnLock> {
        &self.next
    }
}

fn push<T: ReapNode>(g: &mut Guard, list: &PeekPtr<T, PfnLock>, item: &T) {
    let head = list.get(g);
    item.next_link().set(g, head);
    list.set(g, core::ptr::from_ref(item).cast_mut());
}

/// Free the subsections and control areas that became unused under the
/// PFN lock. Called with no Mm lock held, at or below `DISPATCH_LEVEL`.
///
/// Detaches the reap lists under `pfn::lock()` so another CPU can never reap a
/// `Subsection`, `ControlArea`, or `ImageControlArea` while a `pfn::lock()`
/// critical section is still borrowing it, then frees everything outside the
/// PFN lock.
pub(crate) fn reap() {
    if REAP_SUBSECTIONS.peek().is_null()
        && REAP_CONTROL_AREAS.peek().is_null()
        && REAP_IMAGE_CONTROL_AREAS.peek().is_null()
    {
        return;
    }
    let (mut ss, mut ca, mut ica) = {
        let mut g = pfn::lock();
        (
            REAP_SUBSECTIONS.replace(&mut g, core::ptr::null_mut()),
            REAP_CONTROL_AREAS.replace(&mut g, core::ptr::null_mut()),
            REAP_IMAGE_CONTROL_AREAS.replace(&mut g, core::ptr::null_mut()),
        )
    };
    while !ss.is_null() {
        // SAFETY: unused subsection detached from every list; exclusively owned here.
        let next = *unsafe { &mut *ss }.next.get_mut_unshared();
        // SAFETY: `ss` was allocated by this module and has no remaining references.
        drop(unsafe { pool::PoolBlock::adopt(ss.cast()) });
        ss = next;
    }
    while !ca.is_null() {
        let (next, dir_ptr) = {
            // SAFETY: idle control area detached from every list; exclusively owned here.
            let ca_mut = unsafe { &mut *ca };
            let next = *ca_mut.next.get_mut_unshared();
            trace(format_args!(
                "delete control area {ca:p} of {:p}",
                ca_mut
                    .file
                    .as_ref()
                    .map_or(core::ptr::null_mut(), ObRef::as_ptr)
            ));
            let dir_ptr = (*ca_mut.dir.get_mut_unshared()).cast::<u8>();
            (next, dir_ptr)
        };
        // SAFETY: `dir_ptr` was owned exclusively by this control area.
        drop(unsafe { pool::PoolBlock::adopt(dir_ptr) });
        // SAFETY: `ca` is exclusively owned; obtain pointer to inline `file` field.
        let file_slot = unsafe { &raw mut (*ca).file };
        // SAFETY: drops the control area's `Option<ObRef<FILE_OBJECT>>` once.
        unsafe { core::ptr::drop_in_place(file_slot) };
        // SAFETY: `ca` was allocated by this module and all owned fields are dropped.
        drop(unsafe { pool::PoolBlock::adopt(ca.cast()) });
        ca = next;
    }
    while !ica.is_null() {
        let next = {
            // SAFETY: idle image control area detached from every list; exclusively owned here.
            let ica_mut = unsafe { &mut *ica };
            trace(format_args!(
                "delete image control area {ica:p} of {:p}",
                ica_mut.file.as_ptr()
            ));
            *ica_mut.next.get_mut_unshared()
        };
        // SAFETY: `ica` is exclusively owned; obtain pointer to inline `backing` field.
        let backing_slot = unsafe { &raw mut (*ica).backing };
        // SAFETY: drops the image control area's `PoolArc<ImageBacking>` once.
        unsafe { core::ptr::drop_in_place(backing_slot) };
        // SAFETY: `ica` is exclusively owned; obtain pointer to inline `file` field.
        let file_slot = unsafe { &raw mut (*ica).file };
        // SAFETY: drops the image control area's `ObRef<FILE_OBJECT>` once.
        unsafe { core::ptr::drop_in_place(file_slot) };
        // SAFETY: `ica` was allocated by this module and all owned fields are dropped.
        drop(unsafe { pool::PoolBlock::adopt(ica.cast()) });
        ica = next;
    }
}

/// Pop the oldest standby page from its file, restore its prototype PTE, and
/// return its PFN directly (leaving its bitmap bit allocated) so single-frame
/// allocation (`pfn::take(1)`) finishes in O(1) without re-scanning the bitmap.
pub(crate) fn reclaim_one(g: &mut Guard) -> Option<Pfn> {
    let f = pfn::frames(g);
    let (frame, backing) = f.db.reclaim()?;
    let (ss, index) = locate_proto(backing);
    // SAFETY: a page in memory keeps its subsection alive.
    let ss = unsafe { &*ss };
    ss.protos[index].set(g, backing.original_pte());
    page_left(g, ss);
    Some(frame)
}

/// Take a standby page from its file for the allocator: the oldest.
/// False if standby is empty.
pub(crate) fn reclaim(g: &mut Guard) -> bool {
    let Some(frame) = reclaim_one(g) else {
        return false;
    };
    pfn::give_back_released(g, frame);
    true
}

/// A line of `trace=mm`.
pub(crate) fn trace(what: core::fmt::Arguments<'_>) {
    if crate::debug::trace_mm() {
        kprintln!("NK-MM {what}");
    }
}

/// Whether the current thread's paging I/O is the cache manager's own
/// flush, or clustering is off for it (`MmIsRecursiveIoFault`).
pub(crate) fn is_recursive_io_fault() -> bool {
    use nk_ntabi::thread::{CACHE_MANAGER_ACTIVE, DISABLE_PAGE_FAULT_CLUSTERING};
    let thread = crate::kcore::pcr::current_thread();
    // SAFETY: reads only the current thread's own `DisablePageFaultClustering` byte.
    if unsafe { thread.wrapping_add(DISABLE_PAGE_FAULT_CLUSTERING).read() } != 0 {
        return true;
    }
    // SAFETY: reads only the current thread's own `CacheManagerActive` byte.
    let active = unsafe { thread.wrapping_add(CACHE_MANAGER_ACTIVE).read() };
    active == 1
}
