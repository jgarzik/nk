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
use super::{PAGE_SIZE, pool};
use crate::ob::object::{self, ObRef, SECTION_TYPE};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ke::{LockedCell, PeekPtr};
use nk_mm::pte::Proto;
use nk_mm::section::{self as rule, SUBSECTION_PAGES, flag};
use nk_ntabi::io::{FILE_OBJECT, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// Windows' pool tags: control area, segment (NK's subsection
/// directory), subsection, image control area.
const TAG_CONTROL_AREA: u32 = u32::from_le_bytes(*b"MmCa");
const TAG_IMAGE_CA: u32 = u32::from_le_bytes(*b"MmCi");
const TAG_DIRECTORY: u32 = u32::from_le_bytes(*b"MmSm");
const TAG_SUBSECTION: u32 = u32::from_le_bytes(*b"MmSc");

/// A run of 256 KiB of a file and its prototype PTEs.
#[repr(C)]
pub struct Subsection {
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
    pub protos: [LockedCell<u64, PfnLock>; SUBSECTION_PAGES],
}

/// A file's data control area.
#[repr(C)]
pub struct ControlArea {
    pub sop: *mut SECTION_OBJECT_POINTERS,
    /// Referenced while the control area lives.
    pub file: *mut FILE_OBJECT,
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
    next: LockedCell<*mut ControlArea, PfnLock>,
}

/// A file's image control area (`SECTION_OBJECT_POINTERS->ImageSectionObject`),
/// linking a `SEC_IMAGE` PE backing into the file's section pointers so
/// `MmFlushImageSection`, `MmCanFileBeTruncated`, `MmForceSectionClosed`, and
/// `MmPrefetchPages` observe live executable image mappings.
#[repr(C)]
pub struct ImageControlArea {
    pub sop: *mut SECTION_OBJECT_POINTERS,
    /// Referenced while the image control area lives (dereferenced in [`reap`]).
    pub file: *mut FILE_OBJECT,
    /// Live `SECTION_TYPE` objects referencing this image control area.
    pub section_refs: LockedCell<u64, PfnLock>,
    /// Active mapped user views of this image section.
    pub mapped_views: LockedCell<u64, PfnLock>,
    /// Shared `ImageBacking` pointer from `Arc::into_raw` (owned by this block).
    backing: *const super::view::ImageBacking,
    pub flags: LockedCell<u32, PfnLock>,
    next: LockedCell<*mut ImageControlArea, PfnLock>,
}

/// The body of a section object (`_SECTION`'s place).
#[repr(C)]
pub struct Section {
    ca: *mut ControlArea,
    ica: *mut ImageControlArea,
    // ATOMIC(debt(Rank::Pfn)): section byte size duplicated beside ControlArea/Section
    size: AtomicU64,
    ext: Option<alloc::boxed::Box<super::view::UserSection>>,
}

// SAFETY: `ca`, `ica`, and `ext` are written once before publication and never
// mutated until deletion; `size` is atomic.
unsafe impl Send for Section {}
// SAFETY: all shared access to `Section` fields is immutable or atomic.
unsafe impl Sync for Section {}

// SAFETY: `SECTION_TYPE` bodies are `Section`.
unsafe impl object::TypedBody for Section {
    const TYPE: &'static object::ObjectType = &SECTION_TYPE;
}

crate::define_right!(Section =>
    pub struct SectionQuery = 0x0001;
    pub struct SectionMapWrite = 0x0002;
    pub struct SectionMapRead = 0x0004;
    pub struct SectionMapExecute = 0x0008;
    pub struct SectionExtendSize = 0x0010;
    pub struct SectionMapReadWrite = 0x0004 | 0x0002;
);

// SAFETY: `Section` is `Sync` and all fields are immutable after publication
// except atomic `size`, so `&Section` is sound across all live references.
unsafe impl object::SafeBody for Section {}

impl Section {
    /// Access the [`super::view::UserSection`] inside this section, if any.
    pub(super) fn user_section(&self) -> Option<&super::view::UserSection> {
        self.ext.as_deref()
    }

    /// Raw `ControlArea` of this section (null for pagefile/image sections).
    pub(super) fn ca(&self) -> *mut ControlArea {
        self.ca
    }

    /// Raw `ImageControlArea` of this section (non-null for image sections).
    pub(super) fn ica(&self) -> *mut ImageControlArea {
        self.ica
    }

    /// Current byte size of this section.
    pub(super) fn size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    /// Grow this section's recorded byte size.
    pub(super) fn grow_size(&self, new_size: u64) -> u64 {
        self.size
            .fetch_max(new_size, Ordering::AcqRel)
            .max(new_size)
    }
}

/// A counted reference to a section object.
pub struct SectionRef(ObRef<Section>);

impl SectionRef {
    /// The section's size in bytes.
    pub fn size(&self) -> u64 {
        self.0.size.load(Ordering::Relaxed)
    }

    pub(super) fn ca(&self) -> *mut ControlArea {
        self.0.ca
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
    /// The subsection for 256 KiB index `index`, if made.
    pub fn subsection(&self, g: &Guard, index: usize) -> *mut Subsection {
        if index >= self.dir_len.read(g) {
            return core::ptr::null_mut();
        }
        // SAFETY: the directory holds `dir_len` entries; the lock guards
        // them.
        unsafe { self.dir.read(g).add(index).read() }
    }

    fn set_subsection(&self, g: &mut Guard, index: usize, ss: *mut Subsection) {
        // SAFETY: as in `subsection`; callers pass an index below the length.
        unsafe { self.dir.read(g).add(index).write(ss) };
    }

    /// Whether the cache manager alone writes its pages.
    pub fn no_write(&self, g: &Guard) -> bool {
        self.flags.read(g) & flag::NO_MODIFIED_WRITING != 0
    }

    /// True if this control area backs an anonymous pagefile section
    /// (neither a data-file nor an image section).
    pub fn is_pagefile(&self, g: &Guard) -> bool {
        (self.flags.read(g) & (flag::FILE | flag::IMAGE)) == 0
    }

    /// The counts the truncate and purge rules read.
    pub fn counts(&self, g: &Guard) -> rule::Counts {
        rule::Counts {
            flags: self.flags.read(g),
            locked_pages: self.locked_pages.read(g),
            user_references: self.user_refs.read(g),
            mapped_views: self.mapped_views.read(g),
            size: self.size.read(g),
        }
    }
}

/// A subsection directory for a section of `size` bytes, or null if
/// the pool has none.
fn new_directory(size: u64) -> (*mut *mut Subsection, usize) {
    let len = rule::subsections(size).max(1);
    let dir = pool::alloc_zeroed(len * size_of::<usize>(), TAG_DIRECTORY);
    (dir.cast(), if dir.is_null() { 0 } else { len })
}

/// Free memory the pool gave, as this module's own.
fn free(block: *mut u8) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    if let Err(e) = unsafe { pool::free(block) } {
        crate::kd::bugcheck(format_args!("mm: freeing a section block {block:p}: {e:?}"));
    }
}

/// Grow `ca` to `size` bytes with the directory `dir` (of `len`
/// entries) made beforehand. Returns the directory now unused, to free.
fn grow(
    g: &mut Guard,
    ca: &ControlArea,
    size: u64,
    dir: *mut *mut Subsection,
    len: usize,
) -> *mut u8 {
    if size <= ca.size.read(g) {
        return dir.cast();
    }
    let old = ca.dir.read(g);
    let old_len = ca.dir_len.read(g);
    if len > old_len {
        for i in 0..old_len {
            // SAFETY: both directories hold the entries indexed; the new
            // one is the caller's, not yet shared.
            unsafe { dir.add(i).write(ca.subsection(g, i)) };
        }
        ca.dir.set(g, dir);
        ca.dir_len.set(g, len);
        ca.size.set(g, size);
        return old.cast();
    }
    ca.size.set(g, size);
    dir.cast()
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
) -> Result<*mut ControlArea, NTSTATUS> {
    let size = size
        .next_multiple_of(PAGE_SIZE as u64)
        .max(PAGE_SIZE as u64);
    let fresh =
        pool::alloc_zeroed(size_of::<ControlArea>(), TAG_CONTROL_AREA).cast::<ControlArea>();
    let len = if sparse_dir {
        1
    } else {
        rule::subsections(size).max(1)
    };
    let dir = pool::alloc_zeroed(len * size_of::<usize>(), TAG_DIRECTORY).cast::<*mut Subsection>();
    if fresh.is_null() || dir.is_null() {
        for block in [fresh.cast::<u8>(), dir.cast::<u8>()] {
            if !block.is_null() {
                free(block);
            }
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    // SAFETY: `fresh` is newly allocated and exclusively owned here.
    unsafe {
        (&raw mut (*fresh).sop).write(core::ptr::null_mut());
        (&raw mut (*fresh).file).write(core::ptr::null_mut());
        let ca = &mut *fresh;
        *ca.size.get_mut_unshared() = size;
        *ca.dir.get_mut_unshared() = dir;
        *ca.dir_len.get_mut_unshared() = len;
        *ca.section_refs.get_mut_unshared() = 1;
        *ca.locked_pages.get_mut_unshared() = 1;
        *ca.flags.get_mut_unshared() = flags | flag::NO_MODIFIED_WRITING;
    }
    Ok(fresh)
}

/// Ensure a backing `ControlArea`'s subsection directory has at least `needed`
/// entries, allocating outside `pfn::lock()` and swapping atomically under it.
pub(super) fn ensure_dir_capacity(ca_ptr: *mut ControlArea, needed: usize) -> Result<(), NTSTATUS> {
    {
        let g = pfn::lock();
        // SAFETY: caller owns a live reference to `ca_ptr`.
        let ca = unsafe { &*ca_ptr };
        if ca.dir_len.read(&g) >= needed {
            return Ok(());
        }
    }
    let new_len = needed.next_power_of_two().max(1);
    let Some(bytes) = new_len.checked_mul(size_of::<usize>()) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let new_dir = pool::alloc_zeroed(bytes, TAG_DIRECTORY).cast::<*mut Subsection>();
    if new_dir.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let unused = {
        let mut g = pfn::lock();
        // SAFETY: caller owns a live reference to `ca_ptr`.
        let ca = unsafe { &*ca_ptr };
        let old_len = ca.dir_len.read(&g);
        if new_len > old_len {
            let old = ca.dir.read(&g);
            for i in 0..old_len {
                // SAFETY: both directories cover `0..ca.dir_len`.
                unsafe { new_dir.add(i).write(ca.subsection(&g, i)) };
            }
            ca.dir.set(&mut g, new_dir);
            ca.dir_len.set(&mut g, new_len);
            old.cast::<u8>()
        } else {
            new_dir.cast::<u8>()
        }
    };
    free(unused);
    Ok(())
}

/// Record a larger logical byte size on a backing `ControlArea` in O(1)
/// (subsection directory slots grow lazily on fault via [`ensure_dir_capacity`]).
pub(super) fn grow_backing_size(ca_ptr: *mut ControlArea, new_size: u64) {
    let mut g = pfn::lock();
    // SAFETY: caller owns a live reference to `ca_ptr`.
    let ca = unsafe { &*ca_ptr };
    if new_size > ca.size.read(&g) {
        ca.size.set(&mut g, new_size);
    }
}

/// Purge all unmapped resident (`Standby` / `ModifiedNoWrite`) frames and
/// disk swap slots (`Proto::Pagefile`) owned by a standalone backing
/// `ControlArea`, release its owning `section_refs`, and reap it.
pub(super) fn purge_backing_control_area(ca_ptr: *mut ControlArea) {
    if ca_ptr.is_null() {
        return;
    }
    // Drain swapped `Proto::Pagefile` slots in fixed stack batches so we never
    // allocate from the kernel pool (rank 100) while holding `pfn::lock()` (rank 120).
    let mut resume_ss = 0usize;
    loop {
        let mut batch = [(0u8, 0u32); 64];
        let mut nbatch = 0usize;
        let done = {
            let mut g = pfn::lock();
            // SAFETY: caller owns the final backing reference to `ca_ptr`.
            let ca = unsafe { &*ca_ptr };
            let dir_len = ca.dir_len.read(&g);
            let start_ss = resume_ss;
            let mut finished = true;
            'outer: for idx in start_ss..dir_len {
                let ss_ptr = ca.subsection(&g, idx);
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
                                nk_mm::pfn::Location::Standby
                                    | nk_mm::pfn::Location::Modified
                                    | nk_mm::pfn::Location::ModifiedNoWrite
                                    | nk_mm::pfn::Location::Bad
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
            if finished {
                ca.section_refs.update(&mut g, |r| r.saturating_sub(1));
                check(&mut g, ca);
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
    reap();
}

/// `MmCreateCacheManagerSection`: the data section of `file`, sized
/// `max_size` bytes (the cache manager passes the allocation size
/// rounded up to 1 MiB, unchecked against the file's size). The file's
/// control area is made, or referenced if it exists, and
/// `SectionObjectPointer->DataSectionObject` names it.
///
/// Called at `PASSIVE_LEVEL` with no spin lock held; the file system
/// holds the file's resource.
/// Attach or create the data [`ControlArea`] on `file`'s
/// `SECTION_OBJECT_POINTERS`, incrementing `ca.section_refs` by 1 and growing
/// the subsection directory to at least `max_size` rounded up to pages
/// (`ARCH-C3`: avoids allocating a redundant inner `SECTION_TYPE` object when
/// creating a user data-file section).
pub fn attach_data_section(
    file: *mut FILE_OBJECT,
    max_size: u64,
) -> Result<*mut ControlArea, NTSTATUS> {
    // SAFETY: the caller's file object is live.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    if sop.is_null() || max_size == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size = max_size.next_multiple_of(PAGE_SIZE as u64);
    let fresh =
        pool::alloc_zeroed(size_of::<ControlArea>(), TAG_CONTROL_AREA).cast::<ControlArea>();
    let (dir, len) = new_directory(size);
    if fresh.is_null() || dir.is_null() {
        for block in [fresh.cast::<u8>(), dir.cast::<u8>()] {
            if !block.is_null() {
                free(block);
            }
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let (ca, unused) = {
        let mut g = pfn::lock();
        // SAFETY: the lock guards the pointer; the file system's block
        // lives as long as the file object.
        let existing = unsafe { (*sop).DataSectionObject }.cast::<ControlArea>();
        if existing.is_null() {
            // SAFETY: the fresh block is ours, zeroed, of the right size;
            // every field is valid zeroed.
            let ca = unsafe {
                (&raw mut (*fresh).sop).write(sop);
                (&raw mut (*fresh).file).write(file);
                object::reference(file.cast());
                &*fresh
            };
            ca.size.set(&mut g, size);
            ca.dir.set(&mut g, dir);
            ca.dir_len.set(&mut g, len);
            ca.section_refs.set(&mut g, 1);
            ca.locked_pages.set(&mut g, 1);
            ca.flags.set(&mut g, flag::FILE);
            // SAFETY: `sop` is live and `DataSectionObject` is guarded by `pfn::PFN`.
            unsafe { (*sop).DataSectionObject = fresh.cast() };
            (fresh, [core::ptr::null_mut(), core::ptr::null_mut()])
        } else {
            // SAFETY: a live control area: the pointer is cleared under
            // this lock before one is freed.
            let ca = unsafe { &*existing };
            ca.section_refs.update(&mut g, |r| r + 1);
            let dir = grow(&mut g, ca, size, dir, len);
            (existing, [fresh.cast(), dir])
        }
    };
    for block in unused.into_iter().filter(|b| !b.is_null()) {
        free(block);
    }
    Ok(ca)
}

/// `MmCreateSection` for the cache manager (`cc`): attach `file`'s data
/// [`ControlArea`] and wrap it in a `SECTION_TYPE` object.
pub fn create_cache_manager_section(
    file: *mut FILE_OBJECT,
    max_size: u64,
) -> Result<SectionRef, NTSTATUS> {
    let ca = attach_data_section(file, max_size)?;
    let size = max_size.next_multiple_of(PAGE_SIZE as u64);
    let Some(section) = object::create_typed(Section {
        ca,
        ica: core::ptr::null_mut(),
        size: AtomicU64::new(size),
        ext: None,
    }) else {
        {
            let mut g = pfn::lock();
            // SAFETY: `ca.section_refs` was incremented by `attach_data_section`.
            let ca_ref = unsafe { &*ca };
            ca_ref.section_refs.update(&mut g, |r| r.saturating_sub(1));
            let _ = check(&mut g, ca_ref);
        }
        reap();
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    trace(format_args!(
        "create section {file:p} size {size:#x} control area {ca:p}"
    ));
    Ok(SectionRef(section))
}

/// A reference to the data section `file` already has, as Windows'
/// prefetcher takes one: `None` if it has none; the section is never
/// made here.
pub fn existing_section(file: *mut FILE_OBJECT) -> Option<Result<SectionRef, NTSTATUS>> {
    // SAFETY: the caller's file object is live.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    if sop.is_null() {
        return None;
    }
    let (ca, size) = {
        let mut g = pfn::lock();
        // SAFETY: the lock guards the pointer; a control area it names
        // is live under the lock.
        let ca = unsafe { (*sop).DataSectionObject }.cast::<ControlArea>();
        // SAFETY: as above.
        let live = unsafe { ca.as_ref() }?;
        live.section_refs.update(&mut g, |r| r + 1);
        (ca, live.size.read(&g))
    };
    let Some(section) = object::create_typed(Section {
        ca,
        ica: core::ptr::null_mut(),
        size: AtomicU64::new(size),
        ext: None,
    }) else {
        let mut g = pfn::lock();
        // SAFETY: `ca` is pinned by the `section_refs` increment taken above.
        unsafe {
            let live = &*ca;
            live.section_refs.update(&mut g, |r| r - 1);
        }
        return Some(Err(STATUS_INSUFFICIENT_RESOURCES));
    };
    Some(Ok(SectionRef(section)))
}

/// Create a `SECTION_TYPE` object carrying a user-mode [`super::view::UserSection`]
/// (and optional `ControlArea` / `ImageControlArea` pointers).
///
/// # Safety
/// If `ca` or `ica` is non-null, the caller has already incremented its
/// `section_refs` for this section object.
pub(super) unsafe fn create_user_section(
    size: u64,
    ca: *mut ControlArea,
    ica: *mut ImageControlArea,
    ext: super::view::UserSection,
    leaf_name: Option<&[u16]>,
) -> Result<ObRef<Section>, NTSTATUS> {
    let val = Section {
        ca,
        ica,
        size: AtomicU64::new(size),
        ext: Some(alloc::boxed::Box::new(ext)),
    };
    match leaf_name {
        Some(name) if !name.is_empty() => object::create_named_typed(name, val),
        _ => object::create_typed(val),
    }
    .ok_or(STATUS_INSUFFICIENT_RESOURCES)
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

/// Raw `ControlArea` of a live `Section` object (null for pagefile/image sections).
///
/// # Safety
/// `body` points to a live `SECTION_TYPE` object.
pub(super) unsafe fn section_ca(body: *const Section) -> *mut ControlArea {
    // SAFETY: per the contract.
    unsafe { (*body).ca }
}

/// Return the existing live `ImageControlArea` for `file` (incrementing its
/// `section_refs` and cloning its `Arc<ImageBacking>`), or `None` if the file
/// has no attached `ImageSectionObject`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub(super) unsafe fn reuse_image_section(
    file: *mut FILE_OBJECT,
) -> Option<(
    *mut ImageControlArea,
    alloc::sync::Arc<super::view::ImageBacking>,
)> {
    // SAFETY: per the contract.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    if sop.is_null() {
        return None;
    }
    let mut g = pfn::lock();
    // SAFETY: guarded by `pfn::PFN`.
    let existing = unsafe { (*sop).ImageSectionObject }.cast::<ImageControlArea>();
    if existing.is_null() {
        return None;
    }
    // SAFETY: live under `pfn::PFN`.
    let ica = unsafe { &*existing };
    if ica.flags.read(&g) & flag::BEING_DELETED != 0 {
        return None;
    }
    ica.section_refs.update(&mut g, |r| r + 1);
    // SAFETY: `ica.backing` holds a live `Arc` count while `ica` is live.
    let arc = unsafe {
        alloc::sync::Arc::increment_strong_count(ica.backing);
        alloc::sync::Arc::from_raw(ica.backing)
    };
    Some((existing, arc))
}

/// Attach `backing` to `file`'s `SectionObjectPointer->ImageSectionObject` (or
/// reuse an `ImageControlArea` installed concurrently), returning the live
/// `(ica, backing)` with `ica.section_refs` incremented by 1 for the new section.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub(super) unsafe fn attach_image_section(
    file: *mut FILE_OBJECT,
    backing: alloc::sync::Arc<super::view::ImageBacking>,
) -> Result<
    (
        *mut ImageControlArea,
        alloc::sync::Arc<super::view::ImageBacking>,
    ),
    NTSTATUS,
> {
    // SAFETY: per the contract.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    if sop.is_null() {
        return Ok((core::ptr::null_mut(), backing));
    }
    let fresh =
        pool::alloc_zeroed(size_of::<ImageControlArea>(), TAG_IMAGE_CA).cast::<ImageControlArea>();
    if fresh.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let mut unused_block: *mut u8 = core::ptr::null_mut();
    let result = {
        let mut g = pfn::lock();
        // SAFETY: guarded by `pfn::PFN`.
        let existing = unsafe { (*sop).ImageSectionObject }.cast::<ImageControlArea>();
        if existing.is_null() {
            let raw_backing = alloc::sync::Arc::into_raw(alloc::sync::Arc::clone(&backing));
            // SAFETY: `fresh` is exclusively ours until published in `sop`.
            let ica = unsafe {
                (&raw mut (*fresh).sop).write(sop);
                (&raw mut (*fresh).file).write(file);
                object::reference(file.cast());
                (&raw mut (*fresh).backing).write(raw_backing);
                &*fresh
            };
            ica.section_refs.set(&mut g, 1);
            ica.mapped_views.set(&mut g, 0);
            ica.flags.set(&mut g, flag::IMAGE);
            // SAFETY: `sop` is live and `ImageSectionObject` is guarded by `pfn::PFN`.
            unsafe { (*sop).ImageSectionObject = fresh.cast() };
            (fresh, backing)
        } else {
            unused_block = fresh.cast();
            // SAFETY: live under `pfn::PFN`.
            let ica = unsafe { &*existing };
            ica.section_refs.update(&mut g, |r| r + 1);
            // SAFETY: `ica.backing` holds an `Arc` count while `ica` is live.
            let arc = unsafe {
                alloc::sync::Arc::increment_strong_count(ica.backing);
                alloc::sync::Arc::from_raw(ica.backing)
            };
            (existing, arc)
        }
    };
    if !unused_block.is_null() {
        free(unused_block);
    }
    Ok(result)
}

/// Clone the `Arc<ImageBacking>` attached to `file`'s `ImageSectionObject`
/// without altering `section_refs` (for `MmPrefetchPages` on image sections).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub(super) unsafe fn clone_image_backing(
    file: *mut FILE_OBJECT,
) -> Option<alloc::sync::Arc<super::view::ImageBacking>> {
    // SAFETY: per the contract.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    if sop.is_null() {
        return None;
    }
    let g = pfn::lock();
    // SAFETY: guarded by `pfn::PFN`.
    let ica = unsafe {
        (*sop)
            .ImageSectionObject
            .cast::<ImageControlArea>()
            .as_ref()
    }?;
    if ica.flags.read(&g) & flag::BEING_DELETED != 0 {
        return None;
    }
    // SAFETY: `ica.backing` holds an `Arc` count while `ica` is live.
    Some(unsafe {
        alloc::sync::Arc::increment_strong_count(ica.backing);
        alloc::sync::Arc::from_raw(ica.backing)
    })
}

/// Increment or decrement `mapped_views` on an `ImageControlArea`.
pub(super) fn adjust_image_view_counts(ica: *mut ImageControlArea, mapping: bool) {
    if ica.is_null() {
        return;
    }
    {
        let mut g = pfn::lock();
        // SAFETY: the VAD's section reference keeps `ica` alive until unmap finishes.
        let ica_ref = unsafe { &*ica };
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

/// The image control area `sop` names, under the PFN lock.
pub fn image_control_area(
    _: &Guard,
    sop: *mut SECTION_OBJECT_POINTERS,
) -> Option<&ImageControlArea> {
    if sop.is_null() {
        return None;
    }
    // SAFETY: guarded by `pfn::PFN` for lifetime `'g`.
    unsafe {
        (*sop)
            .ImageSectionObject
            .cast::<ImageControlArea>()
            .as_ref()
    }
}

/// Check if an `ImageControlArea` is idle (`section_refs == 0 && mapped_views == 0`)
/// and schedule it for reaping. Returns `true` if `BEING_DELETED` is set.
pub fn check_image(g: &mut Guard, ica: &ImageControlArea) -> bool {
    let idle = ica.section_refs.read(g) == 0 && ica.mapped_views.read(g) == 0;
    if ica.flags.read(g) & flag::BEING_DELETED != 0 {
        return true;
    }
    if !idle {
        return false;
    }
    ica.flags.update(g, |f| f | flag::BEING_DELETED);
    let me = core::ptr::from_ref(ica).cast_mut();
    // SAFETY: `ica.sop` lives as long as the referenced `ica.file`.
    unsafe {
        if (*ica.sop).ImageSectionObject == me.cast() {
            (*ica.sop).ImageSectionObject = core::ptr::null_mut();
        }
    }
    push(g, &REAP_IMAGE_CONTROL_AREAS, me, |c| &c.next);
    true
}

/// Current byte size of a live `Section` object.
///
/// # Safety
/// `body` points to a live `SECTION_TYPE` object.
pub(super) unsafe fn section_size(body: *const Section) -> u64 {
    // SAFETY: per the contract.
    unsafe { (*body).size.load(Ordering::Acquire) }
}

/// `MmExtendSection` as the cache manager calls it
/// (`IgnoreFileSizeChecking`): grow the section to `new_size` bytes if
/// it is smaller. Returns the section's size.
/// Grow `ca`'s subsection directory and size to at least `new_size` rounded up
/// to a page boundary (`ARCH-C3`).
///
/// # Safety
/// `ca` must be a live pinned [`ControlArea`].
pub unsafe fn extend_control_area(ca: *mut ControlArea, new_size: u64) -> Result<u64, NTSTATUS> {
    let size = new_size.next_multiple_of(PAGE_SIZE as u64);
    let (dir, len) = new_directory(size);
    if dir.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let (final_size, unused) = {
        let mut g = pfn::lock();
        // SAFETY: per the contract.
        let ca_ref = unsafe { &*ca };
        let unused = grow(&mut g, ca_ref, size, dir, len);
        (ca_ref.size.read(&g), unused)
    };
    free(unused);
    trace(format_args!(
        "extend control area {ca:p} to {final_size:#x}"
    ));
    Ok(final_size)
}

pub fn extend_section(s: &SectionRef, new_size: u64) -> Result<u64, NTSTATUS> {
    let size = new_size.next_multiple_of(PAGE_SIZE as u64);
    if size <= s.size() {
        return Ok(s.size());
    }
    // SAFETY: `s` pins `s.ca()`.
    let _ = unsafe { extend_control_area(s.ca(), size)? };
    // SAFETY: the reference keeps the body; the size only grows.
    unsafe { (*s.0.as_ptr()).size.fetch_max(size, Ordering::Relaxed) };
    Ok(s.size())
}

/// `MmDisableModifiedWriteOfSection`: the page writers never write the
/// data section's pages; only the cache manager's flushes do. False if
/// the file has no data section.
pub fn disable_modified_write(sop: *mut SECTION_OBJECT_POINTERS) -> bool {
    let mut g = pfn::lock();
    // SAFETY: the file system's block; the lock guards the pointer.
    let ca = unsafe { (*sop).DataSectionObject }.cast::<ControlArea>();
    if ca.is_null() {
        return false;
    }
    // SAFETY: live while the pointer names it, under the lock.
    let ca = unsafe { &*ca };
    ca.flags.update(&mut g, |f| f | flag::NO_MODIFIED_WRITING);
    true
}

/// The control area `sop` names, tied to the PFN lock lifetime `'g`.
pub fn control_area(_: &Guard, sop: *mut SECTION_OBJECT_POINTERS) -> Option<&ControlArea> {
    // SAFETY: the file system's block; the lock guards the pointer and
    // keeps what it names alive while `'g` is held.
    unsafe { (*sop).DataSectionObject.cast::<ControlArea>().as_ref() }
}

/// Register `SECTION_TYPE`'s delete procedure with the object manager.
pub fn register_object_types() {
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
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    // SAFETY: per the contract; exclusive access during object deletion.
    let (ca, ica) = unsafe {
        let s = body.cast::<Section>();
        core::ptr::drop_in_place(&raw mut (*s).ext);
        ((*s).ca, (*s).ica)
    };
    if ca.is_null() && ica.is_null() {
        return; // creation failed or anonymous/in-memory section
    }
    {
        let mut g = pfn::lock();
        if !ca.is_null() {
            // SAFETY: the section's count kept the control area alive.
            let ca = unsafe { &*ca };
            ca.section_refs.update(&mut g, |r| r - 1);
            check(&mut g, ca);
        }
        if !ica.is_null() {
            // SAFETY: the section's count kept the image control area alive.
            let ica = unsafe { &*ica };
            ica.section_refs.update(&mut g, |r| r - 1);
            check_image(&mut g, ica);
        }
    }
    reap();
}

/// The subsection for 256 KiB index `index` of `ca`, made from `spare`
/// if there is none (the caller allocated `spare` before taking the
/// lock, and frees it if it is still there afterwards).
pub fn subsection_or(
    g: &mut Guard,
    ca: &ControlArea,
    index: usize,
    spare: &mut *mut Subsection,
) -> Option<*mut Subsection> {
    let ss = ca.subsection(g, index);
    if !ss.is_null() {
        return Some(ss);
    }
    if spare.is_null() || index >= ca.dir_len.read(g) {
        return None;
    }
    let ss = core::mem::replace(spare, core::ptr::null_mut());
    let first_page = (index * SUBSECTION_PAGES) as u64;
    // SAFETY: the spare is a zeroed block of the right size, ours until
    // it is entered in the directory.
    unsafe {
        (&raw mut (*ss).ca).write(core::ptr::from_ref(ca).cast_mut());
        (&raw mut (*ss).first_page).write(first_page);
        let raw_proto = Proto::Subsection(ss.addr() as u64).encode();
        for proto in &mut (*ss).protos {
            *proto.get_mut_unshared() = raw_proto;
        }
    }
    ca.set_subsection(g, index, ss);
    Some(ss)
}

/// A zeroed block for a subsection, or null.
pub fn spare_subsection() -> *mut Subsection {
    pool::alloc_zeroed(size_of::<Subsection>(), TAG_SUBSECTION).cast()
}

/// Free a spare subsection [`subsection_or`] did not use.
pub fn drop_spare(spare: *mut Subsection) {
    if !spare.is_null() {
        free(spare.cast());
    }
}

/// The subsection whose prototype PTE array holds `proto`, and the
/// index in it, given the subsection `original` (the value the PTE
/// holds when its page is in the file only) names.
pub fn locate_proto(original: u64, proto: u64) -> (*mut Subsection, usize) {
    let Proto::Subsection(ss) = Proto::decode(original) else {
        crate::kd::bugcheck(format_args!(
            "mm: a page's original PTE {original:#x} is not in subsection format"
        ));
    };
    let base = core::mem::offset_of!(Subsection, protos) as u64 + ss;
    (ss as *mut Subsection, ((proto - base) / 8) as usize)
}

/// Note that a page of `ss` left memory, and free what that leaves
/// unused.
pub fn page_left(g: &mut Guard, ss: &Subsection) {
    ss.resident.update(g, |r| r - 1);
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    ca.pfn_refs.update(g, |r| r - 1);
    unused_subsection(g, ss);
    check(g, ca);
}

/// Put `ss` on the list to free if nothing maps it, none of its pages is in
/// memory, and none of its pages is swapped out to a paging file.
pub fn unused_subsection(g: &mut Guard, ss: &Subsection) {
    if ss.views.read(g) != 0 || ss.resident.read(g) != 0 || ss.swapped.read(g) != 0 {
        return;
    }
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    let index = (ss.first_page / SUBSECTION_PAGES as u64) as usize;
    let me = core::ptr::from_ref(ss).cast_mut();
    if ca.subsection(g, index) == me {
        ca.set_subsection(g, index, core::ptr::null_mut());
        push(g, &REAP_SUBSECTIONS, me, |s| &s.next);
    }
}

/// `MiCheckControlArea`: once no section, view, page or flush holds
/// `ca`, the file's `DataSectionObject` is cleared and the control
/// area goes on the list to free, which drops its reference to the
/// file (and may so send the file system its close request). Returns `true`
/// if `BEING_DELETED` is set.
pub fn check(g: &mut Guard, ca: &ControlArea) -> bool {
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
    if !ca.sop.is_null() {
        // SAFETY: the file system's block lives as long as the file object
        // the control area references.
        unsafe {
            if (*ca.sop).DataSectionObject == me.cast() {
                (*ca.sop).DataSectionObject = core::ptr::null_mut();
            }
        }
    }
    push(g, &REAP_CONTROL_AREAS, me, |c| &c.next);
    true
}

static REAP_SUBSECTIONS: PeekPtr<Subsection, PfnLock> = PeekPtr::new(core::ptr::null_mut());
static REAP_CONTROL_AREAS: PeekPtr<ControlArea, PfnLock> = PeekPtr::new(core::ptr::null_mut());
static REAP_IMAGE_CONTROL_AREAS: PeekPtr<ImageControlArea, PfnLock> =
    PeekPtr::new(core::ptr::null_mut());

fn push<T>(
    g: &mut Guard,
    list: &PeekPtr<T, PfnLock>,
    item: *mut T,
    link: impl Fn(&T) -> &LockedCell<*mut T, PfnLock>,
) {
    // SAFETY: the item is unreachable from anything else now; its link
    // is its own under `PfnLock`.
    let next = unsafe { link(&*item) };
    let head = list.get(g);
    next.set(g, head);
    list.set(g, item);
}

/// Free the subsections and control areas that became unused under the
/// PFN lock. Called with no Mm lock held, at or below `DISPATCH_LEVEL`.
///
/// Detaches the reap lists under `pfn::lock()` so another CPU can never reap a
/// `Subsection`, `ControlArea`, or `ImageControlArea` while a `pfn::lock()`
/// critical section is still borrowing it, then frees everything outside the
/// PFN lock.
pub fn reap() {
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
        // SAFETY: an unused subsection off every list but this one.
        let next = unsafe { *(*ss).next.get_mut_unshared() };
        free(ss.cast());
        ss = next;
    }
    while !ca.is_null() {
        // SAFETY: a control area nothing names any more: every page and
        // view is gone, so every subsection was reaped above or earlier.
        unsafe {
            let next = *(*ca).next.get_mut_unshared();
            trace(format_args!(
                "delete control area {ca:p} of {:p}",
                (*ca).file
            ));
            free((*(*ca).dir.get_mut_unshared()).cast());
            if !(*ca).file.is_null() {
                object::dereference((*ca).file.cast());
            }
            free(ca.cast());
            ca = next;
        }
    }
    while !ica.is_null() {
        // SAFETY: an idle image control area nothing names anymore.
        unsafe {
            let next = *(*ica).next.get_mut_unshared();
            trace(format_args!(
                "delete image control area {ica:p} of {:p}",
                (*ica).file
            ));
            let backing = (*ica).backing;
            if !backing.is_null() {
                drop(alloc::sync::Arc::from_raw(backing));
            }
            object::dereference((*ica).file.cast());
            free(ica.cast());
            ica = next;
        }
    }
}

/// Pop the oldest standby page from its file, restore its prototype PTE, and
/// return its PFN directly (leaving its bitmap bit allocated) so single-frame
/// allocation (`pfn::take(1)`) finishes in O(1) without re-scanning the bitmap.
pub fn reclaim_one(g: &mut Guard) -> Option<u64> {
    let f = pfn::frames(g);
    let (frame, pte, original) = f.db.reclaim()?;
    let (ss, index) = locate_proto(original, pte);
    // SAFETY: a page in memory keeps its subsection alive.
    let ss = unsafe { &*ss };
    ss.protos[index].set(g, original);
    page_left(g, ss);
    Some(frame)
}

/// Take a standby page from its file for the allocator: the oldest.
/// False if standby is empty.
pub fn reclaim(g: &mut Guard) -> bool {
    let Some(frame) = reclaim_one(g) else {
        return false;
    };
    pfn::give_back_released(g, frame);
    true
}

/// A line of `trace=mm`.
pub fn trace(what: core::fmt::Arguments<'_>) {
    if crate::kd::trace_mm() {
        kprintln!("NK-MM {what}");
    }
}

/// Whether the current thread's paging I/O is the cache manager's own
/// flush, or clustering is off for it (`MmIsRecursiveIoFault`).
pub fn is_recursive_io_fault() -> bool {
    use nk_ntabi::thread::{CACHE_MANAGER_ACTIVE, DISABLE_PAGE_FAULT_CLUSTERING};
    let thread = crate::ke::pcr::current_thread();
    // SAFETY: the current thread's ETHREAD; the fields are its own bytes.
    unsafe {
        thread.add(DISABLE_PAGE_FAULT_CLUSTERING).read() != 0
            || thread.add(CACHE_MANAGER_ACTIVE).read() == 1
    }
}
