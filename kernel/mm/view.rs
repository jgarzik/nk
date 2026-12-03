//! User-mode section objects and views: pagefile sections, file-backed data
//! sections (coherent with the cache manager via `ControlArea`), and PE32+
//! image sections (`SEC_IMAGE`) with deterministic base mapping and on-demand
//! relocation (`STATUS_IMAGE_NOT_AT_BASE`).

#![allow(non_snake_case)]

use super::fault;
use super::pfn;
use super::section::{self, ControlArea};
use super::space::{AddressSpace, valid_user_pte};
use super::vm::{UserFault, resolve_target_process};
use super::{PAGE_SIZE, alloc_frames, free_frames, phys_to_virt};
use crate::arch;
use crate::io::file;
use crate::ob::{self, handle, object};
use crate::svc::capture;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_mm::protect::{
    MEM_LARGE_PAGES, MEM_TOP_DOWN, MM_PROT_EXECUTE_READ, MM_PROT_EXECUTE_WRITECOPY,
    MM_PROT_NOACCESS, MM_PROT_READONLY, MM_PROT_READWRITE, MM_PROT_WRITECOPY, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, mm_break_cow, mm_is_cow, mm_to_user_hw,
    mm_to_win32, win32_to_mm,
};
use nk_mm::pt::Arch;
use nk_mm::pte::{Access, Proto, UserSwPte};
use nk_mm::reloc::apply_page_relocs;
use nk_mm::section::SUBSECTION_PAGES;
use nk_mm::vad::{ALLOC_GRANULARITY, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::mm::{
    SEC_BASED, SEC_COMMIT, SEC_FILE, SEC_IMAGE, SEC_IMAGE_NO_EXECUTE, SEC_LARGE_PAGES,
    SEC_NO_CHANGE, SEC_NOCACHE, SEC_PROTECTED_IMAGE, SEC_RESERVE, SEC_WRITECOMBINE,
    SECTION_BASIC_INFORMATION, SECTION_BASIC_INFORMATION_CLASS, SECTION_EXTEND_SIZE,
    SECTION_IMAGE_INFORMATION, SECTION_IMAGE_INFORMATION_CLASS, SECTION_MAP_EXECUTE,
    SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_QUERY, VIEW_SHARE, VIEW_UNMAP,
};
use nk_ntabi::ob::{
    OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES,
};
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;
use nk_pe::{DIR_BASERELOC, MACHINE_NATIVE, Pe, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE};

const PAGE_MASK: u64 = PAGE_SIZE as u64 - 1;
const PROCESS_VM_OPERATION: u32 = 0x0008;
const SUBSECTION_BYTES: u64 = (SUBSECTION_PAGES * PAGE_SIZE) as u64;

/// Backing storage for an anonymous pagefile-backed section (`ARCH-6` / `M-10`).
///
/// Backed by a standalone [`ControlArea`] with sparse 256 KiB prototype-PTE
/// subsections so pagefile section frames live in `PfnDb` as `flag::PROTOTYPE`
/// entries, participate in working-set trimming, MDL pinning, and disk paging-file
/// swap-out (`Proto::Pagefile`), and allocate O(1) metadata for large `SEC_RESERVE`
/// sections.
pub(super) struct PagefileBacking {
    /// Standalone backing `ControlArea` (`flags = NO_MODIFIED_WRITING`,
    /// `file == null`, `sop == null`).
    ca: *mut ControlArea,
    max_size: AtomicU64,
    /// Global commit pages charged by this section (`0` for `SEC_RESERVE`).
    committed_charge: AtomicU64,
    protect: u32,
    alloc_attrs: u32,
}

// SAFETY: `ca` is exclusively synchronized by `pfn::PFN` and kept alive until `Drop`.
unsafe impl Send for PagefileBacking {}
// SAFETY: as above.
unsafe impl Sync for PagefileBacking {}

impl PagefileBacking {
    /// Share physical frame for 4 KiB page `page_idx` (taking a PFN share count
    /// and returning its physical address). When `alloc_if_missing` is `false`,
    /// returns `Ok(None)` if the page has not been committed yet; pages swapped
    /// to disk (`Proto::Pagefile`) are transparently paged back in.
    fn share_page(&self, page_idx: u64, alloc_if_missing: bool) -> Result<Option<u64>, NTSTATUS> {
        if page_idx.saturating_mul(PAGE_SIZE as u64) >= self.max_size.load(Ordering::Acquire) {
            return Err(STATUS_INVALID_VIEW_SIZE);
        }
        let ss_idx = (page_idx / SUBSECTION_PAGES as u64) as usize;
        let pg_idx = (page_idx % SUBSECTION_PAGES as u64) as usize;

        if !alloc_if_missing {
            let mut g = pfn::lock();
            // SAFETY: `self.ca` is live while `self` is borrowed.
            let ca_ref = unsafe { &*self.ca };
            let ss_ptr = ca_ref.subsection(&g, ss_idx);
            if ss_ptr.is_null() {
                return Ok(None);
            }
            // SAFETY: valid under `pfn::lock()`.
            let proto = unsafe { &(*ss_ptr).protos[pg_idx] };
            match Proto::decode(proto.load(Ordering::Relaxed)) {
                Proto::Valid(frame) | Proto::Transition(frame) => {
                    if pfn::frames(&mut g).db.share(frame).is_ok() {
                        proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                        return Ok(Some(frame * PAGE_SIZE as u64));
                    }
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                Proto::Subsection(_) | Proto::Zero => return Ok(None),
                Proto::Pagefile { .. } => {
                    // Fall through to the full page-in path below.
                }
            }
        }

        section::ensure_dir_capacity(self.ca, ss_idx + 1)?;
        let ss_ptr = hold_subsection(self.ca, ss_idx)?;
        let result = (|| -> Result<Option<u64>, NTSTATUS> {
            loop {
                enum Action {
                    Shared(u64),
                    Missing,
                    AllocZero,
                    SwapIn {
                        raw: u64,
                        pf_index: u8,
                        page_offset: u32,
                    },
                }
                let action = {
                    let mut g = pfn::lock();
                    // SAFETY: `ss_ptr` is pinned by `hold_subsection`.
                    let proto = unsafe { &(*ss_ptr).protos[pg_idx] };
                    let raw = proto.load(Ordering::Relaxed);
                    match Proto::decode(raw) {
                        Proto::Valid(frame) | Proto::Transition(frame) => {
                            if pfn::frames(&mut g).db.share(frame).is_ok() {
                                proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                                Action::Shared(frame * PAGE_SIZE as u64)
                            } else {
                                return Err(STATUS_INSUFFICIENT_RESOURCES);
                            }
                        }
                        Proto::Subsection(_) | Proto::Zero => {
                            if alloc_if_missing {
                                Action::AllocZero
                            } else {
                                Action::Missing
                            }
                        }
                        Proto::Pagefile {
                            pf_index,
                            page_offset,
                        } => Action::SwapIn {
                            raw,
                            pf_index,
                            page_offset,
                        },
                    }
                };
                match action {
                    Action::Shared(pa) => return Ok(Some(pa)),
                    Action::Missing => return Ok(None),
                    Action::AllocZero => {
                        let charge_on_commit = (self.alloc_attrs & SEC_RESERVE) != 0;
                        if charge_on_commit && !super::try_charge_commit(1) {
                            return Err(STATUS_COMMITMENT_LIMIT);
                        }
                        let Some(pa) = alloc_frames(1) else {
                            if charge_on_commit {
                                super::uncharge_commit(1);
                            }
                            return Err(STATUS_INSUFFICIENT_RESOURCES);
                        };
                        let frame = pa / PAGE_SIZE as u64;
                        let won = {
                            let mut g = pfn::lock();
                            // SAFETY: `ss_ptr` and `self.ca` are live.
                            let ss = unsafe { &*ss_ptr };
                            // SAFETY: as above.
                            let ca = unsafe { &*self.ca };
                            let proto = &ss.protos[pg_idx];
                            let cur = proto.load(Ordering::Relaxed);
                            if matches!(Proto::decode(cur), Proto::Subsection(_) | Proto::Zero) {
                                let proto_addr = core::ptr::from_ref(proto).addr() as u64;
                                let original = Proto::Subsection(ss_ptr.addr() as u64).encode();
                                let db = &mut pfn::frames(&mut g).db;
                                db.allocate(frame, proto_addr, original, false);
                                db.get_mut(frame).flags |= nk_mm::pfn::flag::MODIFIED;
                                proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                                ss.resident.set(ss.resident.get() + 1);
                                ca.pfn_refs.set(ca.pfn_refs.get() + 1);
                                true
                            } else {
                                false
                            }
                        };
                        if won {
                            if charge_on_commit {
                                self.committed_charge.fetch_add(1, Ordering::AcqRel);
                            }
                            return Ok(Some(pa));
                        }
                        if charge_on_commit {
                            super::uncharge_commit(1);
                        }
                        // SAFETY: physical frames are unmapped and no longer referenced.
                        unsafe { free_frames(pa, 1) };
                    }
                    Action::SwapIn {
                        raw,
                        pf_index,
                        page_offset,
                    } => {
                        if !super::pagefile::pin_slot(pf_index, page_offset) {
                            continue;
                        }
                        struct SlotPin(u8, u32);
                        impl Drop for SlotPin {
                            fn drop(&mut self) {
                                super::pagefile::unpin_slot(self.0, self.1);
                            }
                        }
                        let _pin = SlotPin(pf_index, page_offset);
                        // Re-verify `proto == raw` after pinning to prevent ABA.
                        let still_same = {
                            let _g = pfn::lock();
                            // SAFETY: `ss_ptr` is pinned by `hold_subsection`.
                            unsafe { (*ss_ptr).protos[pg_idx].load(Ordering::Relaxed) == raw }
                        };
                        if !still_same {
                            continue;
                        }
                        let Some(pa) = alloc_frames(1) else {
                            return Err(STATUS_INSUFFICIENT_RESOURCES);
                        };
                        let st = super::pagefile::read_page(pf_index, page_offset, pa);
                        if nt_error(st) {
                            // SAFETY: physical frames are unmapped and no longer referenced.
                            unsafe { free_frames(pa, 1) };
                            return Err(st);
                        }
                        let frame = pa / PAGE_SIZE as u64;
                        let won = {
                            let mut g = pfn::lock();
                            // SAFETY: `ss_ptr` and `self.ca` are live.
                            let ss = unsafe { &*ss_ptr };
                            // SAFETY: as above.
                            let ca = unsafe { &*self.ca };
                            let proto = &ss.protos[pg_idx];
                            if proto.load(Ordering::Relaxed) == raw {
                                let proto_addr = core::ptr::from_ref(proto).addr() as u64;
                                let original = Proto::Subsection(ss_ptr.addr() as u64).encode();
                                let db = &mut pfn::frames(&mut g).db;
                                db.allocate(frame, proto_addr, original, false);
                                db.get_mut(frame).flags |= nk_mm::pfn::flag::MODIFIED;
                                proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                                ss.resident.set(ss.resident.get() + 1);
                                ss.swapped.set(ss.swapped.get().saturating_sub(1));
                                ca.pfn_refs.set(ca.pfn_refs.get() + 1);
                                true
                            } else {
                                false
                            }
                        };
                        if won {
                            super::pagefile::free_slot(pf_index, page_offset);
                            return Ok(Some(pa));
                        }
                        // SAFETY: physical frames are unmapped and no longer referenced.
                        unsafe { free_frames(pa, 1) };
                    }
                }
            }
        })();
        release_subsection_hold(ss_ptr);
        result
    }
}

impl Drop for PagefileBacking {
    fn drop(&mut self) {
        section::purge_backing_control_area(self.ca);
        let charge = self.committed_charge.swap(0, Ordering::Relaxed);
        super::uncharge_commit(charge);
    }
}

/// Ensure subsection `ss_idx` exists in `ca` and pin it with a temporary
/// `ss.views += 1` reference (balanced by [`release_subsection_hold`]).
fn hold_subsection(
    ca: *mut ControlArea,
    ss_idx: usize,
) -> Result<*mut section::Subsection, NTSTATUS> {
    let mut spare = section::spare_subsection();
    let found = {
        let g = pfn::lock();
        // SAFETY: caller guarantees `ca` is live.
        let found = section::subsection_or(&g, unsafe { &*ca }, ss_idx, &mut spare);
        if let Some(ss) = found {
            // SAFETY: valid under `pfn::lock()`.
            let ss_ref = unsafe { &*ss };
            ss_ref.views.set(ss_ref.views.get() + 1);
        }
        found
    };
    section::drop_spare(spare);
    found.ok_or(STATUS_INSUFFICIENT_RESOURCES)
}

/// Release a temporary `ss.views` reference taken by [`hold_subsection`].
fn release_subsection_hold(ss: *mut section::Subsection) {
    {
        let g = pfn::lock();
        // SAFETY: held by our temporary view reference until here.
        let ss_ref = unsafe { &*ss };
        ss_ref.views.set(ss_ref.views.get().saturating_sub(1));
        section::unused_subsection(&g, ss_ref);
    }
    section::reap();
}

/// Backing metadata for a file-backed data section (the actual `ControlArea`
/// lives in `Section.ca`, shared with `Cc`).
/// Section and view protection validation (`MEM-5`): Windows rejects
/// `PAGE_GUARD` on both `NtCreateSection` and `NtMapViewOfSection` with
/// `STATUS_INVALID_PAGE_PROTECTION` (guard pages are set later via
/// `NtProtectVirtualMemory`).
#[inline]
fn valid_section_protect(protect: u32) -> bool {
    const PAGE_GUARD: u32 = 0x100;
    (protect & PAGE_GUARD) == 0 && win32_to_mm(protect).is_some()
}

pub(super) struct DataFileBacking {
    file_name: Vec<u16>,
    protect: u32,
    alloc_attrs: u32,
}

/// How one 4 KiB page of a `SEC_IMAGE` PE image is populated from `file_data`.
#[derive(Clone, Copy)]
struct ImagePageDesc {
    /// Source offset in `ImageBacking::file_data` (valid when `copy_len > 0`).
    file_off: u32,
    /// Number of bytes to copy from `file_off` (rest of the 4 KiB page is zero).
    copy_len: u16,
    /// Internal 5-bit `MM_PROT_*` protection for this page.
    mm_prot: u8,
}

/// Source bytes for a `SEC_IMAGE` section: either an in-memory buffer (boot
/// modules / self-test fixtures) or on-demand paging I/O from a live
/// `FILE_OBJECT`.
enum ImageSource {
    Memory(Vec<u8>),
    File {
        /// Owns one `FILE_OBJECT` reference for on-demand paging reads.
        file: object::ObRef,
        file_size: u64,
    },
}

// SAFETY: `ImageSource::File` holds an owned `ObRef` to a kernel `FILE_OBJECT`
// whose paging reads (`io::paging::page_read`) are safe from any thread.
unsafe impl Send for ImageSource {}
// SAFETY: as above; `ImageSource` is read-only after creation.
unsafe impl Sync for ImageSource {}

/// Issue a synchronous 4 KiB-aligned paging read of `[offset, offset + dst.len())`
/// from `file_obj` into `dst` without buffering the whole image in pool.
///
/// # Safety
/// `file_obj` is a live `FILE_OBJECT` at `PASSIVE_LEVEL`.
unsafe fn paging_read_file_range(
    file_obj: *mut FILE_OBJECT,
    offset: u64,
    dst: &mut [u8],
) -> Result<(), NTSTATUS> {
    use nk_ntabi::io::{MDL, MDL_IO_PAGE_READ, MDL_PAGES_LOCKED};
    use nk_ntabi::ke::KEVENT;

    if dst.is_empty() {
        return Ok(());
    }
    let Some(scratch_pa) = alloc_frames(1) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    #[repr(C)]
    struct SinglePageMdl {
        mdl: MDL,
        page: u64,
    }
    let mut done = 0usize;
    let res = (|| -> Result<(), NTSTATUS> {
        while done < dst.len() {
            let cur_off = offset + done as u64;
            let page_off = cur_off & !(PAGE_SIZE as u64 - 1);
            let in_page = (cur_off - page_off) as usize;
            let chunk = (dst.len() - done).min(PAGE_SIZE - in_page);

            // SAFETY: fresh frame in the direct map.
            unsafe { core::ptr::write_bytes(phys_to_virt(scratch_pa), 0, PAGE_SIZE) };
            // SAFETY: POD kernel structs initialized immediately below.
            let mut io_event: KEVENT = unsafe { core::mem::zeroed() };
            // SAFETY: fresh local event.
            unsafe { crate::ke::wait::KeInitializeEvent(&raw mut io_event, 0, 0) };
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: POD struct initialized immediately below.
            let mut sp: SinglePageMdl = unsafe { core::mem::zeroed() };
            sp.mdl.Size = size_of::<SinglePageMdl>() as i16;
            sp.mdl.MdlFlags = MDL_PAGES_LOCKED | MDL_IO_PAGE_READ;
            sp.mdl.StartVa = phys_to_virt(scratch_pa).cast();
            sp.mdl.ByteCount = PAGE_SIZE as u32;
            sp.page = scratch_pa / PAGE_SIZE as u64;

            // SAFETY: `file_obj` is live, `sp.mdl` describes `scratch_pa`, and
            // `io_event`/`iosb` live until completion.
            let status = unsafe {
                let sent = crate::io::paging::page_read(
                    file_obj,
                    &raw mut sp.mdl,
                    page_off as i64,
                    &raw mut io_event,
                    &raw mut iosb,
                );
                if sent == STATUS_PENDING {
                    crate::ke::wait::KeWaitForSingleObject(
                        (&raw mut io_event).cast(),
                        0,
                        0,
                        0,
                        core::ptr::null(),
                    );
                }
                fault::unmap_system(&raw mut sp.mdl);
                iosb.Status
            };
            if nt_error(status) && status != STATUS_END_OF_FILE {
                return Err(status);
            }
            let valid_bytes = if status == STATUS_END_OF_FILE {
                0
            } else {
                iosb.Information.min(PAGE_SIZE)
            };
            // SAFETY: `scratch_pa` is a live 4 KiB frame in the direct map.
            let src = unsafe { core::slice::from_raw_parts(phys_to_virt(scratch_pa), PAGE_SIZE) };
            for i in 0..chunk {
                let idx = in_page + i;
                dst[done + i] = if idx < valid_bytes { src[idx] } else { 0 };
            }
            done += chunk;
        }
        Ok(())
    })();
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { free_frames(scratch_pa, 1) };
    res
}

impl ImageSource {
    fn read_at(&self, file_off: u64, dst: &mut [u8]) -> Result<(), NTSTATUS> {
        dst.fill(0);
        match self {
            Self::Memory(data) => {
                let start = file_off as usize;
                if start < data.len() {
                    let avail = (data.len() - start).min(dst.len());
                    dst[..avail].copy_from_slice(&data[start..start + avail]);
                }
                Ok(())
            }
            Self::File { file, file_size } => {
                if file_off >= *file_size {
                    return Ok(());
                }
                let avail = ((*file_size - file_off) as usize).min(dst.len());
                // SAFETY: `file` holds a live `FILE_OBJECT` reference.
                unsafe { paging_read_file_range(file.body().cast(), file_off, &mut dst[..avail]) }
            }
        }
    }
}

/// Backing storage for a `SEC_IMAGE` PE32+ section (`ARCH-6` / `M-10`).
///
/// Preferred-base shared prototype frames live in `PfnDb` under `ca`'s
/// 256 KiB subsections so image code/rodata frames participate uniformly in
/// working-set trimming, `Location::Standby` caching/reclaim, and MDL pinning.
pub(super) struct ImageBacking {
    info: SECTION_IMAGE_INFORMATION,
    preferred_base: u64,
    image_size: u64,
    alloc_attrs: u32,
    file_name: Vec<u16>,
    /// Source of raw PE bytes (on-demand paging I/O from `FILE_OBJECT` for file
    /// sections, or in-memory buffer for boot/fixture images).
    source: ImageSource,
    /// `.reloc` directory bytes (copied out of laid-out image range or raw section).
    relocs: Vec<u8>,
    /// Per-page descriptors (`image_size / PAGE_SIZE` entries).
    pages: Vec<ImagePageDesc>,
    /// Standalone backing `ControlArea` (`flag::IMAGE | flag::NO_MODIFIED_WRITING`)
    /// owning preferred-base prototype-PTE subsections in `PfnDb`.
    ca: *mut ControlArea,
}

// SAFETY: `ca` is exclusively synchronized by `pfn::PFN` and kept alive until `Drop`.
unsafe impl Send for ImageBacking {}
// SAFETY: as above.
unsafe impl Sync for ImageBacking {}

impl ImageBacking {
    /// Materialize prototype page `idx` onto `Location::Standby` (used by
    /// `MmPrefetchPages` on image sections), performing paging I/O outside
    /// `pfn::lock()`.
    pub(super) fn prefetch_page(&self, idx: usize) {
        if let Ok(pa) = self.share_proto_frame(idx) {
            release_proto_page(self.ca, idx as u64, pa, false);
        }
    }

    /// Return the shared preferred-base prototype frame for image page `idx`
    /// with a PFN share count held (balanced by [`release_proto_page`]),
    /// paging it in outside `pfn::lock()` on first access or after standby reclaim.
    fn share_proto_frame(&self, idx: usize) -> Result<u64, NTSTATUS> {
        if idx >= self.pages.len() {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let ss_idx = idx / SUBSECTION_PAGES;
        let pg_idx = idx % SUBSECTION_PAGES;
        let ss_ptr = hold_subsection(self.ca, ss_idx)?;
        let result = (|| -> Result<u64, NTSTATUS> {
            loop {
                {
                    let mut g = pfn::lock();
                    // SAFETY: `ss_ptr` is pinned by `hold_subsection`.
                    let proto = unsafe { &(*ss_ptr).protos[pg_idx] };
                    match Proto::decode(proto.load(Ordering::Relaxed)) {
                        Proto::Valid(frame) | Proto::Transition(frame) => {
                            if pfn::frames(&mut g).db.share(frame).is_ok() {
                                proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                                return Ok(frame * PAGE_SIZE as u64);
                            }
                            return Err(STATUS_INSUFFICIENT_RESOURCES);
                        }
                        Proto::Subsection(_) | Proto::Zero => {}
                        Proto::Pagefile { .. } => return Err(STATUS_IN_PAGE_ERROR),
                    }
                }
                let Some(pa) = alloc_frames(1) else {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                };
                // SAFETY: fresh 4 KiB frame in the direct map.
                let page_buf = unsafe { &mut *phys_to_virt(pa).cast::<[u8; PAGE_SIZE]>() };
                if let Err(st) = self.fill_page(idx, page_buf) {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(pa, 1) };
                    return Err(st);
                }
                let frame = pa / PAGE_SIZE as u64;
                let won = {
                    let mut g = pfn::lock();
                    // SAFETY: `ss_ptr` and `self.ca` are live.
                    let ss = unsafe { &*ss_ptr };
                    // SAFETY: as above.
                    let ca = unsafe { &*self.ca };
                    let proto = &ss.protos[pg_idx];
                    if matches!(
                        Proto::decode(proto.load(Ordering::Relaxed)),
                        Proto::Subsection(_) | Proto::Zero
                    ) {
                        let proto_addr = core::ptr::from_ref(proto).addr() as u64;
                        let original = Proto::Subsection(ss_ptr.addr() as u64).encode();
                        pfn::frames(&mut g)
                            .db
                            .allocate(frame, proto_addr, original, false);
                        proto.store(Proto::Valid(frame).encode(), Ordering::Relaxed);
                        ss.resident.set(ss.resident.get() + 1);
                        ca.pfn_refs.set(ca.pfn_refs.get() + 1);
                        true
                    } else {
                        false
                    }
                };
                if won {
                    return Ok(pa);
                }
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
            }
        })();
        release_subsection_hold(ss_ptr);
        result
    }

    /// Fill `dst` (4096 bytes) with the un-relocated contents of image page `idx`.
    fn fill_page(&self, idx: usize, dst: &mut [u8; PAGE_SIZE]) -> Result<(), NTSTATUS> {
        dst.fill(0);
        if let Some(desc) = self.pages.get(idx)
            && desc.copy_len > 0
        {
            let len = usize::from(desc.copy_len).min(PAGE_SIZE);
            self.source
                .read_at(u64::from(desc.file_off), &mut dst[..len])?;
        }
        Ok(())
    }

    /// Read un-relocated image bytes at arbitrary `rva` (used for cross-page relocs).
    fn read_unrelocated(&self, rva: u32, out: &mut [u8]) -> bool {
        read_unrelocated_source(&self.pages, &self.source, rva, out).is_ok()
    }
}

/// Read un-relocated image bytes at arbitrary `rva` from raw page descriptors
/// and an [`ImageSource`].
fn read_unrelocated_source(
    pages: &[ImagePageDesc],
    source: &ImageSource,
    rva: u32,
    out: &mut [u8],
) -> Result<(), NTSTATUS> {
    let mut rem = out.len();
    let mut cur_rva = rva as usize;
    let mut dst_off = 0usize;
    while rem > 0 {
        let pg = cur_rva / PAGE_SIZE;
        let off = cur_rva % PAGE_SIZE;
        let chunk = rem.min(PAGE_SIZE - off);
        let Some(desc) = pages.get(pg) else {
            return Err(STATUS_INVALID_IMAGE_FORMAT);
        };
        let copy_len = usize::from(desc.copy_len);
        let slice = &mut out[dst_off..dst_off + chunk];
        if off >= copy_len {
            slice.fill(0);
        } else {
            let from_file = chunk.min(copy_len - off);
            source.read_at(
                u64::from(desc.file_off) + off as u64,
                &mut slice[..from_file],
            )?;
            if from_file < chunk {
                slice[from_file..].fill(0);
            }
        }
        rem -= chunk;
        cur_rva += chunk;
        dst_off += chunk;
    }
    Ok(())
}

impl Drop for ImageBacking {
    fn drop(&mut self) {
        section::purge_backing_control_area(self.ca);
    }
}

/// Extended section payload stored on `SECTION_TYPE` objects created for user mode.
pub(super) enum UserSection {
    Pagefile(Arc<PagefileBacking>),
    DataFile(DataFileBacking),
    /// `(backing, no_exec)`: `no_exec` is per-section (`SEC_IMAGE_NO_EXECUTE`)
    /// so sharing the underlying `ImageSectionObject` across a resource-only
    /// `SEC_IMAGE_NO_EXECUTE` section and an executable `SEC_IMAGE` section
    /// never strips execute rights from executable mappings.
    Image(Arc<ImageBacking>, bool),
    /// Direct physical-address section (`\Device\PhysicalMemory`).
    PhysicalMemory,
}

fn strip_exec_prot(mm_prot: u8) -> u8 {
    match mm_prot {
        MM_PROT_EXECUTE_READ => MM_PROT_READONLY,
        MM_PROT_EXECUTE_WRITECOPY => MM_PROT_WRITECOPY,
        other => other,
    }
}

impl UserSection {
    fn alloc_attrs(&self) -> u32 {
        match self {
            Self::Pagefile(p) => p.alloc_attrs,
            Self::DataFile(d) => d.alloc_attrs,
            Self::Image(_, true) => SEC_IMAGE_NO_EXECUTE,
            Self::Image(i, false) => i.alloc_attrs & !SEC_NOCACHE,
            Self::PhysicalMemory => SEC_COMMIT,
        }
    }

    fn section_protect(&self) -> u32 {
        match self {
            Self::Pagefile(p) => p.protect,
            Self::DataFile(d) => d.protect,
            Self::Image(_, true) => PAGE_WRITECOPY,
            Self::Image(_, false) => PAGE_EXECUTE_WRITECOPY,
            Self::PhysicalMemory => PAGE_READWRITE,
        }
    }

    fn is_image(&self) -> bool {
        matches!(self, Self::Image(..))
    }

    fn filename(&self) -> Option<&[u16]> {
        match self {
            Self::Pagefile(_) | Self::PhysicalMemory => None,
            Self::DataFile(d) if !d.file_name.is_empty() => Some(&d.file_name),
            Self::Image(i, _) if !i.file_name.is_empty() => Some(&i.file_name),
            _ => None,
        }
    }
}

/// Translate PE section characteristics (`SCN_MEM_*`) into NK's 5-bit `MM_PROT_*`.
/// Writable image sections start as copy-on-write (`WRITECOPY` / `EXECUTE_WRITECOPY`).
fn pe_chars_to_mm_prot(chars: u32, no_exec: bool) -> u8 {
    let w = (chars & SCN_MEM_WRITE) != 0;
    let x = !no_exec && (chars & SCN_MEM_EXECUTE) != 0;
    let r = (chars & SCN_MEM_READ) != 0;
    match (w, x, r) {
        (true, true, _) => MM_PROT_EXECUTE_WRITECOPY,
        (true, false, _) => MM_PROT_WRITECOPY,
        (false, true, _) => MM_PROT_EXECUTE_READ,
        (false, false, true) => MM_PROT_READONLY,
        (false, false, false) => MM_PROT_NOACCESS,
    }
}

/// Parse PE32+ headers + section table into an [`ImageBacking`] backed by `source`.
fn parse_image_backing_from_source(
    name: &[u16],
    header_bytes: &[u8],
    file_size: u64,
    source: ImageSource,
    alloc_attrs: u32,
) -> Result<Arc<ImageBacking>, NTSTATUS> {
    let pe =
        Pe::parse_header_view(header_bytes, file_size).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
    pe.check_machine(MACHINE_NATIVE)
        .map_err(|_| STATUS_IMAGE_MACHINE_TYPE_MISMATCH)?;
    let h = pe.headers();
    let image_size = u64::from(h.size_of_image).next_multiple_of(PAGE_SIZE as u64);
    let npages = (image_size / PAGE_SIZE as u64) as usize;
    if npages == 0 || npages > 0x4_0000 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    // The shared `ImageSectionObject` always retains true PE section
    // protections; `SEC_IMAGE_NO_EXECUTE` is enforced per `SECTION_TYPE` object
    // via `UserSection::Image(_, no_exec)`.
    let no_exec = false;

    let mut pages = Vec::new();
    if pages.try_reserve_exact(npages).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    pages.resize(
        npages,
        ImagePageDesc {
            file_off: 0,
            copy_len: 0,
            mm_prot: MM_PROT_NOACCESS,
        },
    );

    // Headers occupy `[0, size_of_headers)` as read-only.
    let hdr_bytes = (u64::from(h.size_of_headers).min(file_size)) as usize;
    let hdr_pages = hdr_bytes.div_ceil(PAGE_SIZE).min(npages);
    for (p, desc) in pages.iter_mut().enumerate().take(hdr_pages) {
        let off = p * PAGE_SIZE;
        let len = (hdr_bytes - off).min(PAGE_SIZE);
        desc.file_off = off as u32;
        desc.copy_len = len as u16;
        desc.mm_prot = MM_PROT_READONLY;
    }

    // Each PE section maps `[s.rva, s.rva + s.mem_size())`.
    for s in pe.sections() {
        let rva = s.rva as usize;
        let mem_sz = s.mem_size() as usize;
        let raw_sz = (s.raw_size as usize).min(mem_sz);
        let prot = pe_chars_to_mm_prot(s.characteristics, no_exec);
        let first_pg = rva / PAGE_SIZE;
        let end_pg = (rva + mem_sz).div_ceil(PAGE_SIZE).min(npages);
        for (pg, slot) in pages.iter_mut().enumerate().take(end_pg).skip(first_pg) {
            let pg_rva = pg * PAGE_SIZE;
            let rel = pg_rva.saturating_sub(rva);
            let copy_len = if rel < raw_sz {
                (raw_sz - rel).min(PAGE_SIZE)
            } else {
                0
            };
            let file_off = if copy_len > 0 {
                s.raw_off.saturating_add(rel as u32)
            } else {
                0
            };
            *slot = ImagePageDesc {
                file_off,
                copy_len: copy_len as u16,
                mm_prot: prot,
            };
        }
    }

    // Copy out `.reloc` directory bytes if present and within `image_size`.
    let reloc_dir = h.dir(DIR_BASERELOC);
    let mut relocs = Vec::new();
    if reloc_dir.rva != 0 && reloc_dir.size != 0 {
        let reloc_end = u64::from(reloc_dir.rva).checked_add(u64::from(reloc_dir.size));
        if reloc_end.is_none_or(|end| end > image_size) {
            return Err(STATUS_INVALID_IMAGE_FORMAT);
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(reloc_dir.size as usize).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        buf.resize(reloc_dir.size as usize, 0);
        if read_unrelocated_source(&pages, &source, reloc_dir.rva, &mut buf).is_ok() {
            relocs = buf;
        }
    }

    let ca = section::create_backing_control_area(image_size, nk_mm::section::flag::IMAGE, false)?;

    let mut file_name = Vec::new();
    if file_name.try_reserve_exact(name.len()).is_err() {
        section::purge_backing_control_area(ca);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    file_name.extend_from_slice(name);

    let info = build_image_info(&h, file_size.min(u64::from(u32::MAX)) as u32);
    Ok(Arc::new(ImageBacking {
        info,
        preferred_base: h.image_base,
        image_size,
        alloc_attrs,
        file_name,
        source,
        relocs,
        pages,
        ca,
    }))
}

/// Parse PE32+ image bytes into an in-memory [`ImageBacking`].
fn parse_image_backing(
    name: &[u16],
    file_data: Vec<u8>,
    alloc_attrs: u32,
) -> Result<Arc<ImageBacking>, NTSTATUS> {
    let file_size = file_data.len() as u64;
    let hdr_len = file_data.len().min(64 * 1024);
    let hdr_copy = file_data[..hdr_len].to_vec();
    parse_image_backing_from_source(
        name,
        &hdr_copy,
        file_size,
        ImageSource::Memory(file_data),
        alloc_attrs,
    )
}

fn build_image_info(h: &nk_pe::Headers, file_size: u32) -> SECTION_IMAGE_INFORMATION {
    SECTION_IMAGE_INFORMATION {
        TransferAddress: h.image_base.wrapping_add(u64::from(h.entry_rva)),
        ZeroBits: 0,
        _pad0: 0,
        MaximumStackSize: if h.size_of_stack_reserve != 0 {
            h.size_of_stack_reserve
        } else {
            0x10_0000
        },
        CommittedStackSize: if h.size_of_stack_commit != 0 {
            h.size_of_stack_commit
        } else {
            0x1_0000
        },
        SubSystemType: u32::from(h.subsystem),
        SubSystemMinorVersion: h.minor_subsystem_version,
        SubSystemMajorVersion: h.major_subsystem_version,
        MajorOperatingSystemVersion: h.major_os_version,
        MinorOperatingSystemVersion: h.minor_os_version,
        ImageCharacteristics: h.characteristics,
        DllCharacteristics: h.dll_characteristics,
        Machine: h.machine,
        ImageContainsCode: 1,
        ImageFlags: 0,
        LoaderFlags: h.loader_flags,
        ImageFileSize: file_size,
        CheckSum: h.checksum,
    }
}

/// Create a pagefile-backed `SECTION_TYPE` object for kernel helpers (NLS, API-set, etc.).
#[allow(dead_code)]
pub fn create_pagefile_section(
    max_size: u64,
    protect: u32,
    committed: bool,
) -> Result<object::ObRef<section::Section>, NTSTATUS> {
    create_pagefile_section_named(max_size, protect, committed, None)
}

/// Create a committed pagefile-backed `SECTION_TYPE` object pre-populated with
/// `bytes` (zero-padded to a page boundary). Used for shared read-only NLS and
/// API-set sections mapped into every user process.
#[allow(dead_code)]
pub fn create_pagefile_section_from_bytes(
    bytes: &[u8],
    protect: u32,
) -> Result<object::ObRef<section::Section>, NTSTATUS> {
    if bytes.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !valid_section_protect(protect) {
        return Err(STATUS_INVALID_PAGE_PROTECTION);
    }
    let Some(size) = (bytes.len() as u64).checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(STATUS_SECTION_TOO_BIG);
    };
    if size > USER_PROBE_VA {
        return Err(STATUS_SECTION_TOO_BIG);
    }
    let npages = size / PAGE_SIZE as u64;
    if !super::try_charge_commit(npages) {
        return Err(STATUS_COMMITMENT_LIMIT);
    }
    let ca = match section::create_backing_control_area(size, 0, false) {
        Ok(ca) => ca,
        Err(st) => {
            super::uncharge_commit(npages);
            return Err(st);
        }
    };
    let backing = Arc::new(PagefileBacking {
        ca,
        max_size: AtomicU64::new(size),
        committed_charge: AtomicU64::new(npages),
        protect,
        alloc_attrs: SEC_COMMIT,
    });
    for idx in 0..npages {
        let pa = match backing.share_page(idx, true) {
            Ok(Some(pa)) => pa,
            Ok(None) => return Err(STATUS_NO_MEMORY),
            Err(st) => return Err(st),
        };
        let off = (idx as usize) * PAGE_SIZE;
        let len = bytes.len().saturating_sub(off).min(PAGE_SIZE);
        // SAFETY: `pa` is a shared prototype frame accessible via the direct map.
        unsafe {
            let dst = phys_to_virt(pa);
            if len > 0 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), dst, len);
            }
        }
        // Release the initialization share count so the frame rests cleanly on
        // `Location::ModifiedNoWrite` until mapped into a process.
        release_proto_page(backing.ca, idx, pa, true);
    }
    // SAFETY: `ca` and `ica` are null (pagefile section owns its backing `ControlArea`).
    unsafe {
        section::create_user_section(
            size,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            UserSection::Pagefile(backing),
            None,
        )
    }
}

fn create_pagefile_section_named(
    max_size: u64,
    protect: u32,
    committed: bool,
    leaf_name: Option<&[u16]>,
) -> Result<object::ObRef<section::Section>, NTSTATUS> {
    if max_size == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !valid_section_protect(protect) {
        return Err(STATUS_INVALID_PAGE_PROTECTION);
    }
    let Some(size) = max_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(STATUS_SECTION_TOO_BIG);
    };
    if size > USER_PROBE_VA {
        return Err(STATUS_SECTION_TOO_BIG);
    }
    let charge = if committed {
        let pages = size / PAGE_SIZE as u64;
        if !super::try_charge_commit(pages) {
            return Err(STATUS_COMMITMENT_LIMIT);
        }
        pages
    } else {
        0
    };
    let ca = match section::create_backing_control_area(size, 0, true) {
        Ok(ca) => ca,
        Err(st) => {
            super::uncharge_commit(charge);
            return Err(st);
        }
    };
    let alloc_attrs = if committed { SEC_COMMIT } else { SEC_RESERVE };
    let backing = Arc::new(PagefileBacking {
        ca,
        max_size: AtomicU64::new(size),
        committed_charge: AtomicU64::new(charge),
        protect,
        alloc_attrs,
    });
    // SAFETY: `ca` and `ica` are null (pagefile section).
    unsafe {
        section::create_user_section(
            size,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            UserSection::Pagefile(backing),
            leaf_name,
        )
    }
}

/// Create a `SEC_IMAGE` section directly from in-memory PE32+ bytes (e.g. boot
/// modules like `ntdll.dll` or self-test fixtures).
#[allow(dead_code)]
pub fn create_image_section_from_bytes(
    name: &[u16],
    bytes: &[u8],
) -> Result<object::ObRef<section::Section>, NTSTATUS> {
    let backing = parse_image_backing(name, bytes.to_vec(), SEC_IMAGE)?;
    let size = backing.image_size;
    // SAFETY: `ca` and `ica` are null (in-memory image section owns its `ImageBacking`).
    unsafe {
        section::create_user_section(
            size,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            UserSection::Image(backing, false),
            None,
        )
    }
}

/// Return the `SECTION_IMAGE_INFORMATION` of a `SEC_IMAGE` section object.
///
/// # Safety
/// `section_body` points to a live `SECTION_TYPE` object.
#[allow(dead_code)]
pub unsafe fn image_info(
    section_body: *const section::Section,
) -> Option<SECTION_IMAGE_INFORMATION> {
    // SAFETY: per the contract.
    match unsafe { section::user_section(section_body)? } {
        UserSection::Image(img, _) => Some(img.info),
        _ => None,
    }
}

/// Read the UTF-16 `FileName` stored inside a `FILE_OBJECT`, if any.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
unsafe fn read_file_name(file: *const FILE_OBJECT) -> Vec<u16> {
    // SAFETY: per the contract; `rtl::copy_unicode` reads driver-owned
    // `UNICODE_STRING` via raw unaligned loads without forming `&[u16]`.
    unsafe { crate::rtl::copy_unicode(&raw const (*file).FileName) }
}

fn io_err_status(e: file::IoError) -> NTSTATUS {
    match e {
        file::IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        file::IoError::Handle(s) | file::IoError::Refused(s) => s,
        file::IoError::NotCompleted { dispatch_status }
        | file::IoError::StatusMismatch {
            dispatch_status, ..
        } => {
            if nt_error(dispatch_status) {
                dispatch_status
            } else {
                STATUS_UNSUCCESSFUL
            }
        }
    }
}

/// Read only the PE header prefix of `file_obj` via paging I/O so file-backed
/// `SEC_IMAGE` sections do not copy the entire binary into kernel pool.
///
/// # Safety
/// `file_obj` is a live `FILE_OBJECT` at `PASSIVE_LEVEL`.
unsafe fn read_image_headers_object(
    file_obj: *mut FILE_OBJECT,
) -> Result<(Vec<u8>, u64), NTSTATUS> {
    // SAFETY: per the contract.
    let file_size = unsafe { query_file_size_object(file_obj) }?;
    if file_size == 0 || file_size > 256 * 1024 * 1024 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let init_len = (file_size as usize).min(PAGE_SIZE);
    let mut hdr_buf = Vec::new();
    if hdr_buf.try_reserve_exact(init_len).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    hdr_buf.resize(init_len, 0);
    // SAFETY: per the contract.
    unsafe { paging_read_file_range(file_obj, 0, &mut hdr_buf) }?;
    if let Ok(h) = nk_pe::image_headers(&hdr_buf) {
        let want = (u64::from(h.size_of_headers).min(file_size) as usize).min(64 * 1024);
        if want > hdr_buf.len() {
            let old_len = hdr_buf.len();
            if hdr_buf.try_reserve_exact(want - old_len).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            hdr_buf.resize(want, 0);
            // SAFETY: per the contract.
            unsafe { paging_read_file_range(file_obj, old_len as u64, &mut hdr_buf[old_len..]) }?;
        }
    }
    Ok((hdr_buf, file_size))
}

/// Read a file's `EndOfFile` size directly from a live `FILE_OBJECT`.
///
/// # Safety
/// `file_obj` is a live `FILE_OBJECT`.
unsafe fn query_file_size_object(file_obj: *mut FILE_OBJECT) -> Result<u64, NTSTATUS> {
    let mut std_info = [0u8; 24];
    // SAFETY: per the contract.
    unsafe { file::query_information_object(file_obj, 5, &mut std_info) }.map_err(io_err_status)?;
    let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
    Ok(eof.max(0) as u64)
}

/// Create a file-backed `SECTION_TYPE` object (data or `SEC_IMAGE`) directly
/// from a live `FILE_OBJECT`, acquiring the file via
/// `FsRtlAcquireFileForNtCreateSection` around section attachment.
///
/// # Safety
/// `file_obj` is a live `FILE_OBJECT`.
unsafe fn create_file_section_from_object(
    file_obj: *mut FILE_OBJECT,
    max_size_opt: Option<u64>,
    section_page_protection: u32,
    allocation_attributes: u32,
    is_image: bool,
    leaf_name: Option<&[u16]>,
) -> Result<object::ObRef<section::Section>, NTSTATUS> {
    // SAFETY: per the contract.
    let fname = unsafe { read_file_name(file_obj) };
    if is_image {
        let no_exec = (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
        // Reuse an already-attached `ImageSectionObject` if present.
        // SAFETY: per the contract.
        if let Some((ica, backing)) = unsafe { section::reuse_image_section(file_obj) } {
            let size = backing.image_size;
            // SAFETY: `ica.section_refs` was incremented by `reuse_image_section`.
            let res = unsafe {
                section::create_user_section(
                    size,
                    core::ptr::null_mut(),
                    ica,
                    UserSection::Image(backing, no_exec),
                    leaf_name,
                )
            };
            if res.is_err() {
                {
                    let g = pfn::lock();
                    // SAFETY: `ica.section_refs` was incremented for us above.
                    let ica_ref = unsafe { &*ica };
                    ica_ref
                        .section_refs
                        .set(ica_ref.section_refs.get().saturating_sub(1));
                    let _ = section::check_image(&g, ica_ref);
                }
                section::reap();
            }
            return res;
        }
        // SAFETY: per the contract; read only the PE headers via paging I/O and
        // back subsequent page faults directly from `file_obj`.
        let (hdr_buf, file_size) = unsafe { read_image_headers_object(file_obj) }?;
        // SAFETY: `file_obj` is a live `FILE_OBJECT`.
        let file_ref = unsafe { object::ObRef::new(file_obj.cast()) };
        let parsed = parse_image_backing_from_source(
            &fname,
            &hdr_buf,
            file_size,
            ImageSource::File {
                file: file_ref,
                file_size,
            },
            allocation_attributes,
        )?;
        // SAFETY: per the contract; acquire for section sync around attachment.
        let has_dev = unsafe { !(*file_obj).DeviceObject.is_null() };
        if has_dev {
            let acq = crate::fsrtl::acquire::acquire_for_nt_create_section(
                file_obj,
                section_page_protection,
            );
            if nt_error(acq) {
                return Err(acq);
            }
        }
        // SAFETY: per the contract.
        let attached = unsafe { section::attach_image_section(file_obj, parsed) };
        if has_dev {
            crate::fsrtl::acquire::release_file(file_obj);
        }
        let (ica, backing) = attached?;
        let size = backing.image_size;
        // SAFETY: `ica.section_refs` was incremented by `attach_image_section`.
        let res = unsafe {
            section::create_user_section(
                size,
                core::ptr::null_mut(),
                ica,
                UserSection::Image(backing, no_exec),
                leaf_name,
            )
        };
        if res.is_err() && !ica.is_null() {
            {
                let g = pfn::lock();
                // SAFETY: `ica.section_refs` was incremented for us above.
                let ica_ref = unsafe { &*ica };
                ica_ref
                    .section_refs
                    .set(ica_ref.section_refs.get().saturating_sub(1));
                let _ = section::check_image(&g, ica_ref);
            }
            section::reap();
        }
        res
    } else {
        if !valid_section_protect(section_page_protection) {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        // SAFETY: per the contract.
        let file_size = unsafe { query_file_size_object(file_obj) }?;
        let req_size = max_size_opt.unwrap_or(0);
        let eff_size = if req_size > 0 { req_size } else { file_size };
        if eff_size == 0 {
            return Err(STATUS_MAPPED_FILE_SIZE_ZERO);
        }
        // Per Windows `NtCreateSection` contract: creating a writable data-file
        // section with `MaximumSize > FileSize` extends the backing file's EOF
        // so subsequent paging reads and writes inside `[FileSize, MaximumSize)`
        // succeed instead of hitting `STATUS_END_OF_FILE` (`STATUS_IN_PAGE_ERROR`).
        let writable = matches!(
            section_page_protection & 0xFF,
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE
        );
        if writable && req_size > file_size {
            let eof_bytes = (req_size as i64).to_le_bytes();
            // SAFETY: `file_obj` is a live `FILE_OBJECT`; `FileEndOfFileInformation` = 20.
            let res = unsafe { file::set_information_object(file_obj, 20, &eof_bytes) }
                .map_err(io_err_status)?;
            if nt_error(res.status) {
                return Err(res.status);
            }
        }
        // SAFETY: per the contract.
        let has_dev = unsafe { !(*file_obj).DeviceObject.is_null() };
        if has_dev {
            let acq = crate::fsrtl::acquire::acquire_for_nt_create_section(
                file_obj,
                section_page_protection,
            );
            if nt_error(acq) {
                return Err(acq);
            }
        }
        let ca_res = section::attach_data_section(file_obj, eff_size);
        if has_dev {
            crate::fsrtl::acquire::release_file(file_obj);
        }
        let ca = ca_res?;
        let backing = DataFileBacking {
            file_name: fname,
            protect: section_page_protection,
            alloc_attrs: allocation_attributes | SEC_FILE,
        };
        // SAFETY: `ca.section_refs` was incremented by `attach_data_section` for this object.
        let res = unsafe {
            section::create_user_section(
                eff_size.next_multiple_of(PAGE_SIZE as u64),
                ca,
                core::ptr::null_mut(),
                UserSection::DataFile(backing),
                leaf_name,
            )
        };
        if res.is_err() {
            {
                let g = pfn::lock();
                // SAFETY: `ca.section_refs` was incremented for us above.
                let ca_ref = unsafe { &*ca };
                ca_ref
                    .section_refs
                    .set(ca_ref.section_refs.get().saturating_sub(1));
                let _ = section::check(&g, ca_ref);
            }
            section::reap();
        }
        res
    }
}

/// Adjust `ControlArea` view counts and subsection view counts when a user
/// data-file view is mapped (`mapping = true`, fallible with rollback on OOM,
/// `MEM-3`) or unmapped (`mapping = false`).
fn adjust_data_view_counts(
    ca: *mut ControlArea,
    offset: u64,
    len: u64,
    writable: bool,
    mapping: bool,
) -> Result<(), NTSTATUS> {
    if ca.is_null() || len == 0 {
        return Ok(());
    }
    let first_ss = (offset / SUBSECTION_BYTES) as usize;
    let last_ss = ((offset + len - 1) / SUBSECTION_BYTES) as usize;
    if mapping {
        for idx in first_ss..=last_ss {
            let mut spare = section::spare_subsection();
            let attached = {
                let g = pfn::lock();
                // SAFETY: `ca` is kept alive by the section object.
                let ca_ref = unsafe { &*ca };
                if let Some(ss) = section::subsection_or(&g, ca_ref, idx, &mut spare) {
                    // SAFETY: `ss` is valid under the PFN lock.
                    let ss_ref = unsafe { &*ss };
                    ss_ref.views.set(ss_ref.views.get() + 1);
                    true
                } else {
                    false
                }
            };
            section::drop_spare(spare);
            if !attached {
                // Roll back subsections already incremented in `first_ss..idx` (`MEM-3`).
                {
                    let g = pfn::lock();
                    // SAFETY: `ca` is kept alive by the section object.
                    let ca_ref = unsafe { &*ca };
                    for rb in first_ss..idx {
                        let ss = ca_ref.subsection(&g, rb);
                        if !ss.is_null() {
                            // SAFETY: valid under PFN lock.
                            let ss_ref = unsafe { &*ss };
                            ss_ref.views.set(ss_ref.views.get().saturating_sub(1));
                            section::unused_subsection(&g, ss_ref);
                        }
                    }
                    section::check(&g, ca_ref);
                }
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        let _g = pfn::lock();
        // SAFETY: `ca` is alive via the section object.
        let ca_ref = unsafe { &*ca };
        ca_ref.mapped_views.set(ca_ref.mapped_views.get() + 1);
        ca_ref.user_refs.set(ca_ref.user_refs.get() + 1);
        if writable {
            ca_ref
                .writable_user_refs
                .set(ca_ref.writable_user_refs.get() + 1);
        }
        Ok(())
    } else {
        {
            let g = pfn::lock();
            // SAFETY: `ca` is kept alive by the view's reference to the section.
            let ca_ref = unsafe { &*ca };
            for idx in first_ss..=last_ss {
                let ss = ca_ref.subsection(&g, idx);
                if !ss.is_null() {
                    // SAFETY: valid under PFN lock.
                    let ss_ref = unsafe { &*ss };
                    ss_ref.views.set(ss_ref.views.get().saturating_sub(1));
                    section::unused_subsection(&g, ss_ref);
                }
            }
            ca_ref
                .mapped_views
                .set(ca_ref.mapped_views.get().saturating_sub(1));
            ca_ref
                .user_refs
                .set(ca_ref.user_refs.get().saturating_sub(1));
            if writable {
                ca_ref
                    .writable_user_refs
                    .set(ca_ref.writable_user_refs.get().saturating_sub(1));
            }
            section::check(&g, ca_ref);
        }
        section::reap();
        Ok(())
    }
}

/// Check whether `view_protect` is allowed by `section_protect`.
fn view_protect_compatible(section_protect: u32, view_protect: u32) -> bool {
    let sec_exec = matches!(
        section_protect & 0xFF,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    );
    let sec_write = matches!(
        section_protect & 0xFF,
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE
    );
    match view_protect & 0xFF {
        PAGE_NOACCESS | PAGE_READONLY | PAGE_WRITECOPY => true,
        PAGE_READWRITE => sec_write,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY => sec_exec,
        PAGE_EXECUTE_READWRITE => sec_exec && sec_write,
        _ => false,
    }
}

/// Map `section_body` into `space`, creating a `VadKind::Mapped` VAD and
/// populating `UserSwPte::Prototype` entries. Returns `(base, view_size, status)`
/// where `status` is `STATUS_IMAGE_NOT_AT_BASE` when a `SEC_IMAGE` view was
/// relocated away from its preferred `ImageBase`, else `STATUS_SUCCESS`.
///
/// # Safety
/// `section_body` is a live `SECTION_TYPE` object.
#[allow(clippy::too_many_arguments)]
pub unsafe fn map_view_in_space(
    section_body: *mut section::Section,
    space: &AddressSpace,
    req_base: u64,
    section_offset: u64,
    req_view_size: u64,
    alloc_type: u32,
    win32_protect: u32,
    max_va: u64,
) -> Result<(u64, u64, NTSTATUS), NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        map_view_in_space_commit(
            section_body,
            space,
            req_base,
            section_offset,
            req_view_size,
            0,
            alloc_type,
            win32_protect,
            max_va,
        )
    }
}

/// As [`map_view_in_space`], additionally pre-committing `commit_size` bytes
/// from `section_offset` when mapping a `SEC_RESERVE` pagefile section.
///
/// # Safety
/// `section_body` is a live `SECTION_TYPE` object.
#[allow(clippy::too_many_arguments)]
pub unsafe fn map_view_in_space_commit(
    section_body: *mut section::Section,
    space: &AddressSpace,
    req_base: u64,
    section_offset: u64,
    req_view_size: u64,
    commit_size: u64,
    alloc_type: u32,
    win32_protect: u32,
    max_va: u64,
) -> Result<(u64, u64, NTSTATUS), NTSTATUS> {
    // SAFETY: per the contract.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return Err(STATUS_INVALID_HANDLE);
    };
    // SAFETY: per the contract.
    let sec_size = unsafe { section::section_size(section_body) };
    let is_image = user_sec.is_image();

    let (section_offset, req_view_size) = if !is_image {
        if !valid_section_protect(win32_protect) {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        if !view_protect_compatible(user_sec.section_protect(), win32_protect) {
            return Err(STATUS_SECTION_PROTECTION);
        }
        if req_base != 0 && !req_base.is_multiple_of(ALLOC_GRANULARITY) {
            return Err(STATUS_MAPPED_ALIGNMENT);
        }
        // Windows rounds non-image `SectionOffset` down to 64 KiB allocation
        // granularity and grows a non-zero `ViewSize` by the rounding delta
        // (`win32k` maps shared-section views at sub-64 KiB offsets).
        let aligned = section_offset & !(ALLOC_GRANULARITY - 1);
        let delta = section_offset - aligned;
        let adj_size = if req_view_size == 0 {
            0
        } else {
            req_view_size
                .checked_add(delta)
                .ok_or(STATUS_INVALID_VIEW_SIZE)?
        };
        (aligned, adj_size)
    } else {
        if section_offset != 0 {
            return Err(STATUS_INVALID_PARAMETER_6);
        }
        (0, req_view_size)
    };

    if section_offset >= sec_size {
        return Err(STATUS_INVALID_VIEW_SIZE);
    }
    let max_view = sec_size - section_offset;
    let Some(max_view_aligned) = max_view.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(STATUS_INVALID_VIEW_SIZE);
    };
    let view_size = if req_view_size == 0 {
        max_view_aligned
    } else {
        let Some(rounded) = req_view_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
            return Err(STATUS_INVALID_VIEW_SIZE);
        };
        if rounded > max_view_aligned {
            return Err(STATUS_INVALID_VIEW_SIZE);
        }
        rounded
    };

    let share_write = !is_image
        && matches!(
            win32_protect & 0xFF,
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE
        );

    let is_reserve_pf =
        matches!(user_sec, UserSection::Pagefile(pf) if (pf.alloc_attrs & SEC_RESERVE) != 0);
    if is_reserve_pf && commit_size > 0 {
        let to_commit = commit_size.min(view_size).div_ceil(PAGE_SIZE as u64);
        let first_pg = section_offset / PAGE_SIZE as u64;
        for i in 0..to_commit {
            // SAFETY: `section_body` is a live `SECTION_TYPE` object.
            unsafe { section_commit_page(section_body, first_pg + i)? };
        }
    }

    let mut inner = space.lock();
    if inner.is_closing() {
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    if inner.vads.len() >= super::vm::MAX_VADS_PER_PROCESS {
        return Err(STATUS_COMMITMENT_LIMIT);
    }
    let (base, status) = if is_image {
        let UserSection::Image(img, _) = user_sec else {
            unreachable!();
        };
        const MEM_DIFFERENT_IMAGE_BASE_OK: u32 = 0x0080_0000;
        let relocated_status = if (alloc_type & MEM_DIFFERENT_IMAGE_BASE_OK) != 0 {
            // `fault_image_page` relocates pages on demand in the kernel; tell
            // `ntdll!LdrpCompleteMapModule` not to double-relocate in user mode.
            STATUS_SUCCESS
        } else {
            STATUS_IMAGE_NOT_AT_BASE
        };
        if req_base != 0 {
            let aligned = req_base & !(ALLOC_GRANULARITY - 1);
            if aligned < MIN_USER_VA
                || aligned
                    .checked_add(view_size)
                    .is_none_or(|e| e > USER_PROBE_VA)
                || inner.vads.overlaps(aligned, aligned + view_size)
            {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            let st = if aligned == img.preferred_base {
                STATUS_SUCCESS
            } else {
                relocated_status
            };
            (aligned, st)
        } else if img.preferred_base >= MIN_USER_VA
            && img
                .preferred_base
                .checked_add(view_size)
                .is_some_and(|e| e <= max_va && !inner.vads.overlaps(img.preferred_base, e))
        {
            // Deterministic base: prefer the PE image's own `ImageBase` when free!
            (img.preferred_base, STATUS_SUCCESS)
        } else {
            let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
            let pref_min = if max_va > 0x0001_8000_0000u64 {
                0x0001_8000_0000u64
            } else {
                MIN_USER_VA
            };
            let found = inner
                .vads
                .find_gap(view_size, ALLOC_GRANULARITY, top_down, pref_min, max_va)
                .or_else(|| {
                    inner
                        .vads
                        .find_gap(view_size, ALLOC_GRANULARITY, top_down, MIN_USER_VA, max_va)
                });
            let Some(found) = found else {
                return Err(STATUS_NO_MEMORY);
            };
            (found, relocated_status)
        }
    } else if req_base != 0 {
        let aligned = req_base & !(ALLOC_GRANULARITY - 1);
        if aligned < MIN_USER_VA
            || aligned
                .checked_add(view_size)
                .is_none_or(|e| e > USER_PROBE_VA)
            || inner.vads.overlaps(aligned, aligned + view_size)
        {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        (aligned, STATUS_SUCCESS)
    } else {
        let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
        let Some(found) =
            inner
                .vads
                .find_gap(view_size, ALLOC_GRANULARITY, top_down, MIN_USER_VA, max_va)
        else {
            return Err(STATUS_NO_MEMORY);
        };
        (found, STATUS_SUCCESS)
    };

    let end = base + view_size;

    // Take an object reference on the section owned by this VAD (released in `unmap_vad`).
    // SAFETY: `section_body` is a live `SECTION_TYPE` object.
    unsafe { object::reference(section_body.cast()) };

    // Increment `ControlArea` / `ImageControlArea` view counts BEFORE inserting
    // the VAD into `inner.vads` so a concurrent `MmPurgeSection` cannot observe
    // a published user view while `user_refs == 0`.
    // SAFETY: `section_body` is kept alive by the reference taken above.
    let ca = unsafe { section::section_ca(section_body) };
    if !ca.is_null()
        && let Err(st) = adjust_data_view_counts(ca, section_offset, view_size, share_write, true)
    {
        drop(inner);
        section::reap();
        // SAFETY: dropping the reference we just took.
        unsafe { object::dereference(section_body.cast()) };
        return Err(st);
    }
    // SAFETY: `section_body` is kept alive by the reference taken above.
    let ica = unsafe { section::section_ica(section_body) };
    if !ica.is_null() {
        section::adjust_image_view_counts(ica, true);
    }

    // Untouched (`0`) leaf PTEs inside a mapped VAD lazily behave as
    // `UserSwPte::Prototype { proto_va: 0, mm_prot: 0 }`, avoiding eager
    // page-table allocation across large mapped views (`M-01`).
    // `SEC_RESERVE` pagefile sections default to uncommitted (`default_committed: false`);
    // pages must be explicitly committed via `MEM_COMMIT`, `CommitSize`, or
    // `MmCommitSessionMappedView` (paying global commit charge) before faulting in.
    let vad = Vad {
        start: base,
        end,
        protect: if is_image {
            PAGE_EXECUTE_WRITECOPY
        } else {
            win32_protect
        },
        kind: VadKind::Mapped {
            section: section_body.addr(),
            offset: section_offset,
            is_image,
            share_write,
        },
        committed_pages: if is_reserve_pf {
            commit_size.min(view_size).div_ceil(PAGE_SIZE as u64)
        } else {
            view_size / PAGE_SIZE as u64
        },
        write_watch: false,
        default_committed: !is_reserve_pf,
    };
    if inner.vads.insert(vad).is_err() {
        drop(inner);
        if !ca.is_null() {
            let _ = adjust_data_view_counts(ca, section_offset, view_size, share_write, false);
        }
        if !ica.is_null() {
            section::adjust_image_view_counts(ica, false);
        }
        // SAFETY: dropping the reference we just took.
        unsafe { object::dereference(section_body.cast()) };
        return Err(STATUS_CONFLICTING_ADDRESSES);
    }
    drop(inner);

    Ok((base, view_size, status))
}

/// Return the `ControlArea` owning PFN prototype subsections for `section_body`
/// (DataFile's shared `ControlArea`, PagefileBacking's standalone `ControlArea`,
/// or ImageBacking's standalone `ControlArea`; null for `PhysicalMemory`).
///
/// # Safety
/// `section_body` points to a live `SECTION_TYPE` object.
pub(super) unsafe fn section_backing_ca(section_body: *const section::Section) -> *mut ControlArea {
    // SAFETY: per the contract.
    match unsafe { section::user_section(section_body) } {
        Some(UserSection::DataFile(_)) => {
            // SAFETY: per the contract.
            unsafe { section::section_ca(section_body) }
        }
        Some(UserSection::Pagefile(pf)) => pf.ca,
        Some(UserSection::Image(img, _)) => img.ca,
        Some(UserSection::PhysicalMemory) | None => core::ptr::null_mut(),
    }
}

/// Clear all PTEs belonging to a `VadKind::Mapped` VAD, shoot down TLBs across
/// CPUs (when `flush_tlb` is true), and THEN release shared prototype PFN share
/// counts and free private CoW / relocated frames uniformly across `DataFile`,
/// `Pagefile`, and `Image` sections (`ARCH-6` / `M-10`).
///
/// Caller MUST hold `space.lock()` (or be inside `AddressSpace::destroy()` where
/// no other thread accesses `space`) and MUST follow with [`unmap_vad_finish`]
/// after dropping `space.lock()`.
pub fn unmap_vad_ptes(space: &AddressSpace, vad: Vad, flush_tlb: bool) {
    let VadKind::Mapped {
        section: sec_addr,
        offset,
        is_image: _,
        share_write,
    } = vad.kind
    else {
        return;
    };
    let section_body = core::ptr::with_exposed_provenance_mut::<section::Section>(sec_addr);
    // SAFETY: the VAD holds a reference to `section_body` until `unmap_vad_finish`.
    let user_sec = unsafe { section::user_section(section_body) };
    let arch_pt = arch::pt_arch();
    let do_flush = flush_tlb && space.root() != 0;

    if matches!(user_sec, Some(UserSection::PhysicalMemory)) {
        let mut flush_lo = u64::MAX;
        let mut flush_hi = 0u64;
        space.clear_range(vad.start, vad.end, |va, old| {
            if arch_pt.present(old) {
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
            }
        });
        if do_flush && flush_hi > flush_lo {
            arch::flush_tlb_range(
                flush_lo,
                ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
            );
        }
        return;
    }

    // Relocated `SEC_IMAGE` views own every mapped frame privately (none share `img.ca`).
    let ca = match user_sec {
        Some(UserSection::Image(img, _)) if vad.start != img.preferred_base => {
            core::ptr::null_mut()
        }
        Some(_) => {
            // SAFETY: the VAD holds a reference to `section_body`.
            unsafe { section_backing_ca(section_body) }
        }
        None => return,
    };

    let mut batch = [(0u64, 0u64, false); 64];
    let mut batch_len = 0usize;
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;

    let flush_and_release =
        |batch: &[(u64, u64, bool)], len: &mut usize, lo: &mut u64, hi: &mut u64| {
            if do_flush && *hi > *lo {
                arch::flush_tlb_range(*lo, ((*hi - *lo) / PAGE_SIZE as u64) as usize);
                *lo = u64::MAX;
                *hi = 0;
            }
            for &(page_idx, pa, dirty) in &batch[..*len] {
                release_proto_page(ca, page_idx, pa, dirty);
            }
            *len = 0;
        };

    space.clear_range(vad.start, vad.end, |va, old| {
        let entry = if arch_pt.present(old) {
            flush_lo = flush_lo.min(va);
            flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
            Some((
                (offset + (va - vad.start)) / PAGE_SIZE as u64,
                arch_pt.addr(old),
                share_write && arch_pt.dirty(old),
            ))
        } else if let UserSwPte::Transition { pfn, .. } = UserSwPte::decode(old) {
            Some((
                (offset + (va - vad.start)) / PAGE_SIZE as u64,
                pfn * PAGE_SIZE as u64,
                false,
            ))
        } else {
            None
        };
        if let Some(item) = entry {
            batch[batch_len] = item;
            batch_len += 1;
            if batch_len == batch.len() {
                flush_and_release(&batch, &mut batch_len, &mut flush_lo, &mut flush_hi);
            }
        }
    });
    flush_and_release(&batch, &mut batch_len, &mut flush_lo, &mut flush_hi);
}

/// Complete teardown of a `VadKind::Mapped` VAD after `space.lock()` has been
/// dropped: decrement `ControlArea` view counts and release the VAD's `Section`
/// object reference.
pub fn unmap_vad_finish(vad: Vad) {
    let VadKind::Mapped {
        section: sec_addr,
        offset,
        is_image: _,
        share_write,
    } = vad.kind
    else {
        return;
    };
    let section_body = core::ptr::with_exposed_provenance_mut::<section::Section>(sec_addr);
    // SAFETY: the VAD held a reference to `section_body` until the end of this function.
    let ca = unsafe { section::section_ca(section_body) };
    if !ca.is_null() {
        let _ = adjust_data_view_counts(ca, offset, vad.len(), share_write, false);
    }
    // SAFETY: as above.
    let ica = unsafe { section::section_ica(section_body) };
    if !ica.is_null() {
        section::adjust_image_view_counts(ica, false);
    }

    // Drop the VAD's reference on the section object.
    // SAFETY: balanced against `object::reference(section_body)` in `map_view_in_space`.
    unsafe { object::dereference(section_body.cast()) };
}

/// Demote a shared prototype frame (`DataFile`, `Pagefile`, or `Image`) evicted
/// by the working-set trimmer: drop its PFN share count, propagate `dirty` into
/// `flag::MODIFIED`, and return `true` if the frame landed on `Location::Modified`
/// (so the trimmer wakes the mapped-page writer).
pub(super) fn trim_proto_page(ca: *mut ControlArea, page_idx: u64, pa: u64, dirty: bool) -> bool {
    if ca.is_null() {
        return false;
    }
    let frame = pa / PAGE_SIZE as u64;
    let ss_idx = (page_idx / SUBSECTION_PAGES as u64) as usize;
    let pg_idx = (page_idx % SUBSECTION_PAGES as u64) as usize;
    let mut g = pfn::lock();
    // SAFETY: caller holds `space.lock()` and `vad` pins the section + `ca`.
    let ca_ref = unsafe { &*ca };
    let ss = ca_ref.subsection(&g, ss_idx);
    if ss.is_null() {
        return false;
    }
    // SAFETY: valid under PFN lock.
    let proto_slot = unsafe { &(*ss).protos[pg_idx] };
    if !matches!(Proto::decode(proto_slot.load(Ordering::Relaxed)), Proto::Valid(f) if f == frame) {
        return false;
    }
    let db = &mut pfn::frames(&mut g).db;
    if dirty {
        db.get_mut(frame).flags |= nk_mm::pfn::flag::MODIFIED;
    }
    let no_write = ca_ref.no_write();
    match db.unshare(frame, no_write, false) {
        Ok(nk_mm::pfn::Unshared::Listed(loc)) => {
            proto_slot.store(Proto::Transition(frame).encode(), Ordering::Relaxed);
            loc == nk_mm::pfn::Location::Modified
        }
        Ok(nk_mm::pfn::Unshared::Transition) => {
            proto_slot.store(Proto::Transition(frame).encode(), Ordering::Relaxed);
            false
        }
        Ok(nk_mm::pfn::Unshared::StillMapped) => false,
        Err(e) => crate::kd::bugcheck(format_args!("mm: trimming user section page: {}", e.0)),
    }
}

/// Release a frame referenced by a mapped view (`DataFile`, `Pagefile`, or
/// `Image`): if it matches the section's prototype frame in `ca`, drop its PFN
/// share count (and propagate `dirty`); otherwise it was a private CoW or
/// relocated image copy so free it directly.
fn release_proto_page(ca: *mut ControlArea, page_idx: u64, pa: u64, dirty: bool) {
    if ca.is_null() {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { free_frames(pa, 1) };
        return;
    }
    let frame = pa / PAGE_SIZE as u64;
    let ss_idx = (page_idx / SUBSECTION_PAGES as u64) as usize;
    let pg_idx = (page_idx % SUBSECTION_PAGES as u64) as usize;
    let (is_shared, kick_writer) = {
        let mut g = pfn::lock();
        // SAFETY: `ca` is alive via the VAD's section reference.
        let ca_ref = unsafe { &*ca };
        let ss = ca_ref.subsection(&g, ss_idx);
        let shared = if !ss.is_null() {
            // SAFETY: valid under PFN lock.
            let proto = unsafe { (*ss).protos[pg_idx].load(Ordering::Relaxed) };
            matches!(Proto::decode(proto), Proto::Valid(f) if f == frame)
        } else {
            false
        };
        let mut kick = false;
        if shared {
            let db = &mut pfn::frames(&mut g).db;
            if dirty {
                db.get_mut(frame).flags |= nk_mm::pfn::flag::MODIFIED;
            }
            let no_write = ca_ref.no_write();
            match db.unshare(frame, no_write, false) {
                Ok(nk_mm::pfn::Unshared::Listed(loc)) => {
                    // SAFETY: `ss` is non-null and valid under PFN lock.
                    unsafe {
                        (*ss).protos[pg_idx]
                            .store(Proto::Transition(frame).encode(), Ordering::Relaxed);
                    }
                    kick = loc == nk_mm::pfn::Location::Modified;
                }
                Ok(nk_mm::pfn::Unshared::Transition) => {
                    // SAFETY: `ss` is non-null and valid under PFN lock.
                    unsafe {
                        (*ss).protos[pg_idx]
                            .store(Proto::Transition(frame).encode(), Ordering::Relaxed);
                    }
                }
                Ok(nk_mm::pfn::Unshared::StillMapped) => {}
                Err(e) => {
                    crate::kd::bugcheck(format_args!("mm: unmapping user section page: {}", e.0));
                }
            }
        }
        (shared, kick)
    };
    if kick_writer {
        super::writer::kick();
    }
    if !is_shared {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { free_frames(pa, 1) };
    }
}

/// Called from `mm::vm` when a CoW write replaces `old_pa` inside a mapped VAD.
pub fn cow_released_frame(vad: Vad, page: u64, old_pa: u64) {
    let VadKind::Mapped {
        section: sec_addr,
        offset,
        ..
    } = vad.kind
    else {
        return;
    };
    let section_body = core::ptr::with_exposed_provenance_mut::<section::Section>(sec_addr);
    // SAFETY: `vad` holds a live reference to `section_body`.
    let user_sec = unsafe { section::user_section(section_body) };
    if matches!(user_sec, Some(UserSection::PhysicalMemory)) {
        return;
    }
    let ca = match user_sec {
        Some(UserSection::Image(img, _)) if vad.start != img.preferred_base => {
            core::ptr::null_mut()
        }
        Some(_) => {
            // SAFETY: `vad` holds a live reference to `section_body`.
            unsafe { section_backing_ca(section_body) }
        }
        None => core::ptr::null_mut(),
    };
    let page_idx = (offset + (page - vad.start)) / PAGE_SIZE as u64;
    release_proto_page(ca, page_idx, old_pa, false);
}

/// True if `pa` is currently a section-owned shared prototype frame for `(vad, page)`
/// (as opposed to a private CoW copy or relocated image frame owned exclusively by
/// this process's PTE).
pub fn is_shared_frame(vad: Vad, page: u64, pa: u64) -> bool {
    let VadKind::Mapped {
        section: sec_addr,
        offset,
        ..
    } = vad.kind
    else {
        return false;
    };
    let section_body = core::ptr::with_exposed_provenance::<section::Section>(sec_addr);
    // SAFETY: `vad` keeps `section_body` alive under `space.lock()`.
    let ca = match unsafe { section::user_section(section_body) } {
        Some(UserSection::PhysicalMemory) => return true,
        Some(UserSection::Image(img, _)) if vad.start != img.preferred_base => return false,
        Some(_) => {
            // SAFETY: `vad` keeps `section_body` alive.
            unsafe { section_backing_ca(section_body) }
        }
        None => return false,
    };
    if ca.is_null() {
        return false;
    }
    let page_idx = (offset + (page - vad.start)) / PAGE_SIZE as u64;
    let ss_idx = (page_idx / SUBSECTION_PAGES as u64) as usize;
    let pg_idx = (page_idx % SUBSECTION_PAGES as u64) as usize;
    let frame = pa / PAGE_SIZE as u64;
    let g = pfn::lock();
    // SAFETY: `ca` is live via `vad`.
    let ss = unsafe { (*ca).subsection(&g, ss_idx) };
    if ss.is_null() {
        return false;
    }
    // SAFETY: valid under PFN lock.
    let proto = unsafe { (*ss).protos[pg_idx].load(Ordering::Relaxed) };
    matches!(Proto::decode(proto), Proto::Valid(f) if f == frame)
}

/// True if `section_body` is a `SEC_RESERVE` pagefile section whose view ranges
/// may be committed via `NtAllocateVirtualMemory(MEM_COMMIT)` (`M-14`).
///
/// # Safety
/// `section_body` points to a live `SECTION_TYPE` object.
pub unsafe fn is_reserve_section(section_body: *const section::Section) -> bool {
    // SAFETY: per the contract.
    let sec = unsafe { section::user_section(section_body) };
    matches!(
        sec,
        Some(UserSection::Pagefile(pf)) if (pf.alloc_attrs & SEC_RESERVE) != 0
    )
}

/// True if `new_protect` is compatible with the maximum protection of the
/// section backing `vad` (for `NtProtectVirtualMemory`, `M-14`).
pub fn section_protect_allows(vad: Vad, new_protect: u32) -> bool {
    let VadKind::Mapped {
        section: sec_addr,
        is_image,
        ..
    } = vad.kind
    else {
        return true;
    };
    if is_image {
        // Image views allow any valid protection (writes break CoW).
        return true;
    }
    let section_body = core::ptr::with_exposed_provenance::<section::Section>(sec_addr);
    // SAFETY: `vad` keeps `section_body` alive under `space.lock()`.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return false;
    };
    view_protect_compatible(user_sec.section_protect(), new_protect)
}

/// Return the Win32 protection of a not-yet-faulted `UserSwPte::Prototype` page
/// inside a mapped VAD (for `NtQueryVirtualMemory`).
pub fn prototype_page_protect(vad: Vad, page: u64) -> u32 {
    let VadKind::Mapped {
        section: sec_addr, ..
    } = vad.kind
    else {
        return vad.protect;
    };
    let section_body = core::ptr::with_exposed_provenance::<section::Section>(sec_addr);
    // SAFETY: `vad` keeps `section_body` alive.
    match unsafe { section::user_section(section_body) } {
        Some(UserSection::Image(img, no_exec)) => {
            let idx = ((page - vad.start) / PAGE_SIZE as u64) as usize;
            img.pages.get(idx).map_or(PAGE_NOACCESS, |d| {
                let p = if *no_exec {
                    strip_exec_prot(d.mm_prot)
                } else {
                    d.mm_prot
                };
                mm_to_win32(p)
            })
        }
        _ => vad.protect,
    }
}

/// Return the UTF-16 mapped filename for a `VadKind::Mapped` VAD (for
/// `NtQueryVirtualMemory(MemoryMappedFilenameInformation)`).
pub fn mapped_filename(vad: Vad) -> Option<Vec<u16>> {
    let VadKind::Mapped {
        section: sec_addr, ..
    } = vad.kind
    else {
        return None;
    };
    let section_body = core::ptr::with_exposed_provenance::<section::Section>(sec_addr);
    // SAFETY: `vad` keeps `section_body` alive while caller holds `space.read()`.
    unsafe { section::user_section(section_body) }
        .and_then(|u| u.filename())
        .map(|s| s.to_vec())
}

/// Check if `access` is permitted by `mm_prot`.
fn access_ok(mm_prot: u8, access: Access) -> bool {
    match mm_prot {
        MM_PROT_READONLY => access == Access::Read,
        MM_PROT_READWRITE | MM_PROT_WRITECOPY => matches!(access, Access::Read | Access::Write),
        MM_PROT_EXECUTE_READ => matches!(access, Access::Read | Access::Execute),
        MM_PROT_EXECUTE_WRITECOPY | nk_mm::protect::MM_PROT_EXECUTE_READWRITE => true,
        _ => false,
    }
}

/// Verify while holding `space.lock()` that `page` still belongs to the exact
/// same mapped `vad`, the space has not been torn down, AND its PTE still
/// equals `expected_raw` (preventing races with concurrent `NtProtectVirtualMemory`
/// or `NtUnmapViewOfSection`).
fn vad_still_expected(
    space: &AddressSpace,
    inner: &super::space::AddressSpaceInner,
    vad: Vad,
    page: u64,
    expected_raw: u64,
) -> bool {
    if inner.torn_down {
        return false;
    }
    let same_vad = inner
        .vads
        .find_containing(page)
        .is_some_and(|v| v.start == vad.start && v.end == vad.end && v.kind == vad.kind);
    same_vad && space.read_pte(page) == expected_raw
}

/// Resolve a page fault on a `UserSwPte::Prototype` (or lazy `0`) entry inside
/// a mapped VAD. Called WITHOUT holding `space.lock()` so data-file paging I/O
/// can block freely at `PASSIVE_LEVEL`, then re-acquires `space.lock()` and
/// re-validates both the VAD and `expected_raw` before installing the mapping.
///
/// `override_mm_prot` is the 5-bit `mm_prot` preserved in `UserSwPte::Prototype`
/// (`0` = inherit default VAD / image-page protection; `1..=31` = explicit
/// per-page protection from `NtProtectVirtualMemory`, `M-06`).
///
/// `section_ref` MUST have been acquired while holding `space`'s lock before
/// dropping it so concurrent unmap cannot free the section object.
pub fn fault_mapped_page(
    space: &AddressSpace,
    vad: Vad,
    section_ref: &object::ObRef<section::Section>,
    page: u64,
    access: Access,
    override_mm_prot: u8,
    expected_raw: u64,
) -> UserFault {
    let VadKind::Mapped {
        section: sec_addr,
        offset,
        is_image: _,
        share_write: _,
    } = vad.kind
    else {
        return UserFault::AccessViolation;
    };
    let section_body = section_ref.as_ptr();
    debug_assert_eq!(section_body.addr(), sec_addr);
    // SAFETY: `section_ref` keeps `section_body` alive for the whole fault.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return UserFault::AccessViolation;
    };

    // Handle one-shot `PAGE_GUARD` stored on a prototype PTE before performing
    // any backing I/O.
    if override_mm_prot != 0 && nk_mm::protect::mm_is_guard(override_mm_prot) {
        let base_prot = override_mm_prot & !nk_mm::protect::MM_PROT_GUARD;
        let inner = space.lock();
        if !vad_still_expected(space, &inner, vad, page, expected_raw) {
            return UserFault::Resolved;
        }
        let next = UserSwPte::Prototype {
            proto_va: 0,
            mm_prot: base_prot,
        }
        .encode();
        if space.write_pte(page, next).is_err() {
            return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
        }
        return UserFault::GuardViolation;
    }

    let resolve_non_image_prot = || -> Option<u8> {
        if override_mm_prot != 0 {
            Some(override_mm_prot)
        } else {
            win32_to_mm(vad.protect)
        }
    };

    match user_sec {
        UserSection::Pagefile(pf) => {
            let Some(mm_prot) = resolve_non_image_prot() else {
                return UserFault::AccessViolation;
            };
            if !access_ok(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            let file_off = offset + (page - vad.start);
            if file_off >= pf.max_size.load(Ordering::Acquire) {
                return UserFault::AccessViolation;
            }
            let idx = file_off / PAGE_SIZE as u64;
            let initial_commit = (pf.alloc_attrs & SEC_RESERVE) == 0;
            let shared_pa = match pf.share_page(idx, initial_commit) {
                Ok(Some(pa)) => pa,
                Ok(None) => return UserFault::AccessViolation,
                Err(st) => return UserFault::InPageError(st),
            };
            let (install_pa, eff_prot, used_shared) =
                if access == Access::Write && mm_is_cow(mm_prot) {
                    let Some(priv_pa) = alloc_frames(1) else {
                        release_proto_page(pf.ca, idx, shared_pa, false);
                        return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    // SAFETY: both frames are valid 4 KiB pages in the direct map.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            phys_to_virt(shared_pa),
                            phys_to_virt(priv_pa),
                            PAGE_SIZE,
                        );
                    }
                    release_proto_page(pf.ca, idx, shared_pa, false);
                    (priv_pa, mm_break_cow(mm_prot), false)
                } else {
                    (shared_pa, mm_prot, true)
                };
            let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                if used_shared {
                    release_proto_page(pf.ca, idx, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::AccessViolation;
            };
            let inner = space.lock();
            if !vad_still_expected(space, &inner, vad, page, expected_raw) {
                if used_shared {
                    release_proto_page(pf.ca, idx, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::Resolved;
            }
            if space
                .write_pte(page, valid_user_pte(install_pa, hw_prot, cow))
                .is_err()
            {
                if used_shared {
                    release_proto_page(pf.ca, idx, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            arch::mapping_sync();
            UserFault::Resolved
        }
        UserSection::PhysicalMemory => {
            let Some(mm_prot) = resolve_non_image_prot() else {
                return UserFault::AccessViolation;
            };
            if !access_ok(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            let Some((hw_prot, _)) = mm_to_user_hw(mm_prot) else {
                return UserFault::AccessViolation;
            };
            let pa = (offset + (page - vad.start)) & !(PAGE_SIZE as u64 - 1);
            let inner = space.lock();
            if !vad_still_expected(space, &inner, vad, page, expected_raw) {
                return UserFault::Resolved;
            }
            if space
                .write_pte(page, valid_user_pte(pa, hw_prot, false))
                .is_err()
            {
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            arch::mapping_sync();
            UserFault::Resolved
        }
        UserSection::Image(img, no_exec) => {
            let idx = ((page - vad.start) / PAGE_SIZE as u64) as usize;
            let Some(&desc) = img.pages.get(idx) else {
                return UserFault::AccessViolation;
            };
            let mm_prot = if override_mm_prot != 0 {
                override_mm_prot
            } else if *no_exec {
                strip_exec_prot(desc.mm_prot)
            } else {
                desc.mm_prot
            };
            if !access_ok(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            let delta = vad.start.wrapping_sub(img.preferred_base);
            let is_relocated = delta != 0;

            let (install_pa, owned_priv, eff_prot) = if is_relocated {
                let Some(pa) = alloc_frames(1) else {
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                };
                // SAFETY: `pa` is our fresh 4 KiB frame in the direct map.
                let page_buf = unsafe { &mut *phys_to_virt(pa).cast::<[u8; PAGE_SIZE]>() };
                if let Err(st) = img.fill_page(idx, page_buf) {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(pa, 1) };
                    return UserFault::InPageError(st);
                }
                let page_rva = (idx * PAGE_SIZE) as u32;
                if apply_page_relocs(&img.relocs, page_rva, delta, page_buf, |rva, dst| {
                    img.read_unrelocated(rva, dst)
                })
                .is_err()
                {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(pa, 1) };
                    return UserFault::InPageError(STATUS_INVALID_IMAGE_FORMAT);
                }
                let eff = if access == Access::Write && mm_is_cow(mm_prot) {
                    mm_break_cow(mm_prot)
                } else {
                    mm_prot
                };
                (pa, true, eff)
            } else {
                // Preferred base: share PFN prototype frames across processes!
                let proto_pa = match img.share_proto_frame(idx) {
                    Ok(pa) => pa,
                    Err(st) => return UserFault::InPageError(st),
                };
                if access == Access::Write && mm_is_cow(mm_prot) {
                    let Some(priv_pa) = alloc_frames(1) else {
                        release_proto_page(img.ca, idx as u64, proto_pa, false);
                        return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    // SAFETY: both frames are valid 4 KiB pages in the direct map.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            phys_to_virt(proto_pa),
                            phys_to_virt(priv_pa),
                            PAGE_SIZE,
                        );
                    }
                    release_proto_page(img.ca, idx as u64, proto_pa, false);
                    (priv_pa, true, mm_break_cow(mm_prot))
                } else {
                    (proto_pa, false, mm_prot)
                }
            };

            let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                if owned_priv {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                } else {
                    release_proto_page(img.ca, idx as u64, install_pa, false);
                }
                return UserFault::AccessViolation;
            };
            if hw_prot.exec {
                // Ensure freshly loaded/relocated image code pages are visible
                // to the instruction cache on weakly-ordered architectures (arm64).
                arch::sync_icache(phys_to_virt(install_pa), PAGE_SIZE);
            }
            let inner = space.lock();
            if !vad_still_expected(space, &inner, vad, page, expected_raw) {
                if owned_priv {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                } else {
                    release_proto_page(img.ca, idx as u64, install_pa, false);
                }
                return UserFault::Resolved;
            }
            if space
                .write_pte(page, valid_user_pte(install_pa, hw_prot, cow))
                .is_err()
            {
                if owned_priv {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                } else {
                    release_proto_page(img.ca, idx as u64, install_pa, false);
                }
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            arch::mapping_sync();
            UserFault::Resolved
        }
        UserSection::DataFile(_) => {
            let Some(mm_prot) = resolve_non_image_prot() else {
                return UserFault::AccessViolation;
            };
            if !access_ok(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            // SAFETY: `section_ref` keeps `section_body` (and its `ControlArea`) alive.
            let ca = unsafe { section::section_ca(section_body) };
            if ca.is_null() {
                return UserFault::AccessViolation;
            }
            let file_offset = offset + (page - vad.start);
            let ss_idx = (file_offset / SUBSECTION_BYTES) as usize;
            let pg_idx = ((file_offset % SUBSECTION_BYTES) / PAGE_SIZE as u64) as usize;

            // Hold a temporary subsection view ref across `fault::resolve_and_share`
            // so a concurrent `NtUnmapViewOfSection` cannot reap `ss` mid-I/O.
            let ss = {
                let mut spare = section::spare_subsection();
                let found = {
                    let g = pfn::lock();
                    // SAFETY: `ca` is live via `section_ref`.
                    let found = section::subsection_or(&g, unsafe { &*ca }, ss_idx, &mut spare);
                    if let Some(ss) = found {
                        // SAFETY: `ss` is valid under PFN lock.
                        let ss_ref = unsafe { &*ss };
                        ss_ref.views.set(ss_ref.views.get() + 1);
                    }
                    found
                };
                section::drop_spare(spare);
                let Some(ss) = found else {
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                };
                ss
            };
            let release_ss_hold = || {
                {
                    let g = pfn::lock();
                    // SAFETY: held by our temporary view ref until here.
                    let ss_ref = unsafe { &*ss };
                    ss_ref.views.set(ss_ref.views.get().saturating_sub(1));
                    section::unused_subsection(&g, ss_ref);
                }
                section::reap();
            };

            // Bring the file page into memory and atomically take its PFN share
            // count under the PFN lock (`M-05`), closing the standby-reclaim window.
            let frame = match fault::resolve_and_share(ss, pg_idx) {
                Ok(f) => f,
                Err(st) => {
                    release_ss_hold();
                    return UserFault::InPageError(st);
                }
            };
            release_ss_hold();
            let shared_pa = frame * PAGE_SIZE as u64;

            let file_page = file_offset / PAGE_SIZE as u64;
            let (install_pa, eff_prot, used_shared) =
                if access == Access::Write && mm_is_cow(mm_prot) {
                    let Some(priv_pa) = alloc_frames(1) else {
                        release_proto_page(ca, file_page, shared_pa, false);
                        return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    // SAFETY: both frames are valid 4 KiB pages in the direct map.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            phys_to_virt(shared_pa),
                            phys_to_virt(priv_pa),
                            PAGE_SIZE,
                        );
                    }
                    release_proto_page(ca, file_page, shared_pa, false);
                    (priv_pa, mm_break_cow(mm_prot), false)
                } else {
                    (shared_pa, mm_prot, true)
                };

            let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                if used_shared {
                    release_proto_page(ca, file_page, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::AccessViolation;
            };

            let inner = space.lock();
            if !vad_still_expected(space, &inner, vad, page, expected_raw) {
                if used_shared {
                    release_proto_page(ca, file_page, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::Resolved;
            }
            if space
                .write_pte(page, valid_user_pte(install_pa, hw_prot, cow))
                .is_err()
            {
                if used_shared {
                    release_proto_page(ca, file_page, shared_pa, false);
                } else {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(install_pa, 1) };
                }
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            arch::mapping_sync();
            UserFault::Resolved
        }
    }
}

/// [`NtCreateSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatesection).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateSection(
    section_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
) -> NTSTATUS {
    let mode = capture::mode();
    let max_size_opt = if maximum_size.is_null() {
        None
    } else {
        // SAFETY: per the contract; `capture::read` probes user pointers.
        match unsafe { capture::read(maximum_size, mode) } {
            Ok(v) if v < 0 => return STATUS_INVALID_PARAMETER_4,
            Ok(v) => Some(v as u64),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract; `capture_object_attributes` probes user pointers.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };

    const SEC_PARTITION_OWNER_HANDLE: u32 = 0x0004_0000;
    const SEC_64K_PAGES: u32 = 0x0008_0000;
    let valid_alloc = SEC_BASED
        | SEC_NO_CHANGE
        | SEC_COMMIT
        | SEC_RESERVE
        | SEC_IMAGE
        | SEC_NOCACHE
        | SEC_FILE
        | SEC_PROTECTED_IMAGE
        | SEC_WRITECOMBINE
        | SEC_LARGE_PAGES
        | SEC_PARTITION_OWNER_HANDLE
        | SEC_64K_PAGES
        | MEM_LARGE_PAGES;
    if (allocation_attributes & !valid_alloc) != 0 {
        return STATUS_INVALID_PARAMETER_6;
    }
    let is_image = (allocation_attributes & SEC_IMAGE) != 0
        || (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
    let is_partition_owner = (allocation_attributes & SEC_PARTITION_OWNER_HANDLE) != 0;

    let (root, name, attrs, sd_ptr) = match oa {
        Some(oa) => (
            oa.root,
            oa.name.unwrap_or_default(),
            oa.attributes,
            oa.security_descriptor,
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0, core::ptr::null_mut()),
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let assigned_sd = unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::SECTION_TYPE.generic_mapping(), mode)
    };
    let assigned_sd = match assigned_sd {
        Ok(sd) => sd,
        Err(sd_err) if attrs & OBJ_OPENIF != 0 && !name.is_empty() => {
            // SAFETY: no parse context needed for section opens.
            match unsafe {
                ob::open_by_name(
                    root,
                    &name,
                    attrs,
                    Some(&object::SECTION_TYPE),
                    desired_access,
                    mode,
                    core::ptr::null_mut(),
                )
            } {
                Ok((found, granted)) => {
                    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
                    // SAFETY: `found` keeps the section alive while opening the handle.
                    let h = match unsafe {
                        handle::open_with(
                            found.body(),
                            granted,
                            Attributes {
                                inherit: attrs & OBJ_INHERIT != 0,
                                protect_from_close: false,
                            },
                            kernel_handle,
                        )
                    } {
                        Ok(h) => h,
                        Err(st) => return st,
                    };
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let written = unsafe {
                        capture::write(section_handle, nk_ntabi::ob::Handle::from_u64(h), mode)
                    };
                    if let Err(st) = written {
                        let _ = handle::close_for(h, capture::handle_mode(mode));
                        return st;
                    }
                    return STATUS_OBJECT_NAME_EXISTS;
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => return sd_err,
                Err(st) => return st,
            }
        }
        Err(st) => return st,
    };

    // Resolve optional namespace root directory before allocating the section.
    let ns_root = if !name.is_empty() {
        match ob::resolve_namespace_root(root, false, mode) {
            Ok(r) => r,
            Err(st) => return st,
        }
    } else {
        None
    };

    let leaf_name = (!name.is_empty()).then(|| ob::leaf(&name));
    let sec_ref: object::ObRef = if file_handle.is_null() || is_partition_owner {
        if is_image {
            return STATUS_INVALID_FILE_FOR_SECTION;
        }
        let Some(sz) = max_size_opt.filter(|&s| s > 0) else {
            return STATUS_INVALID_PARAMETER_4;
        };
        let committed = (allocation_attributes & SEC_RESERVE) == 0;
        match create_pagefile_section_named(sz, section_page_protection, committed, leaf_name) {
            Ok(r) => r.into_untyped(),
            Err(st) => return st,
        }
    } else {
        const FILE_READ_DATA: u32 = 0x0001;
        const FILE_WRITE_DATA: u32 = 0x0002;
        const FILE_EXECUTE: u32 = 0x0020;
        let is_image_no_execute =
            (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
        // Per Windows `NtCreateSection` contract: `SEC_IMAGE` requires only
        // `FILE_EXECUTE` on `FileHandle` (e.g. `smss.exe` opens KnownDLLs with
        // `FILE_EXECUTE | SYNCHRONIZE` without `FILE_READ_DATA`);
        // `SEC_IMAGE_NO_EXECUTE` requires `FILE_READ_DATA`.
        let mut req_file_access = if is_image {
            if is_image_no_execute {
                FILE_READ_DATA
            } else {
                FILE_EXECUTE
            }
        } else {
            FILE_READ_DATA
        };
        if !is_image
            && matches!(
                section_page_protection & 0xFF,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
        {
            req_file_access |= FILE_EXECUTE;
        }
        if !is_image
            && matches!(
                section_page_protection & 0xFF,
                PAGE_READWRITE | PAGE_EXECUTE_READWRITE
            )
        {
            req_file_access |= FILE_WRITE_DATA;
        }
        let (file_ob, _) = match handle::reference_typed::<FILE_OBJECT>(
            file_handle,
            req_file_access,
            capture::handle_mode(mode),
        ) {
            Ok(v) => v,
            Err(st) => return st,
        };
        let file_obj = file_ob.as_ptr();
        // SAFETY: `file_ob` keeps `file_obj` alive across section creation.
        match unsafe {
            create_file_section_from_object(
                file_obj,
                max_size_opt,
                section_page_protection,
                allocation_attributes,
                is_image,
                leaf_name,
            )
        } {
            Ok(r) => r.into_untyped(),
            Err(st) => return st,
        }
    };

    // Attach any explicit creation security descriptor before inserting into
    // the namespace so concurrent opens never observe the new section without
    // its DACL.
    if let Some(ref bytes) = assigned_sd {
        // SAFETY: `sec_ref` is a freshly created section not yet in the namespace.
        if !unsafe { ob::security::set(sec_ref.body(), bytes) } {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    // Enter into OB namespace if named.
    let (final_ob, existed) = if !name.is_empty() {
        let dir = ns_root.as_ref().map(object::ObRef::body);
        // SAFETY: `sec_ref` is a live `SECTION_TYPE` object created with `leaf_name`.
        match unsafe {
            ob::insert_named_as(
                dir,
                &name,
                sec_ref.body(),
                &object::SECTION_TYPE,
                attrs & OBJ_PERMANENT != 0,
                attrs & OBJ_OPENIF != 0,
                mode,
            )
        } {
            Ok((existing, true)) => {
                // SAFETY: `existing` has a new reference returned by `insert_named`.
                (unsafe { object::ObRef::adopt(existing) }, true)
            }
            Ok((_, false)) => (sec_ref, false),
            Err(st) => return st,
        }
    } else {
        (sec_ref, false)
    };
    drop(ns_root);

    let granted_access = if existed {
        // SAFETY: `final_ob` holds a live reference to the existing section.
        match unsafe {
            ob::check_access(
                final_ob.body(),
                desired_access,
                mode,
                attrs & OBJ_FORCE_ACCESS_CHECK != 0,
            )
        } {
            Ok(g) => g,
            Err(st) => return st,
        }
    } else {
        object::SECTION_TYPE.resolve_access(desired_access)
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    // SAFETY: `final_ob` keeps the section alive while opening the handle.
    let opened = unsafe {
        handle::open_with(
            final_ob.body(),
            granted_access,
            Attributes {
                inherit: attrs & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    };
    let h = match opened {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `capture::write` probes user pointers.
    let wr = unsafe { capture::write(section_handle, nk_ntabi::ob::Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// [`NtOpenSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensection).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenSection(
    section_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture_object_attributes` probes user pointers.
    let Some(oa) = (match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    // SAFETY: `parse_context` is null for section opens.
    let (found, granted) = match unsafe {
        ob::open_by_name(
            oa.root,
            &name,
            oa.attributes,
            Some(&object::SECTION_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(res) => res,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `found` keeps the section alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            found.body(),
            granted,
            Attributes {
                inherit: oa.attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `capture::write` probes user pointers.
    let wr = unsafe { capture::write(section_handle, nk_ntabi::ob::Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtQuerySection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerysection).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQuerySection(
    section_handle: nk_ntabi::ob::Handle,
    section_information_class: u32,
    section_information: *mut c_void,
    section_information_length: usize,
    return_length: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let (sec_ob, _) = match handle::reference_typed::<section::Section>(
        section_handle,
        SECTION_QUERY,
        capture::handle_mode(mode),
    ) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let body = sec_ob.as_ptr();
    // SAFETY: `sec_ob` keeps `body` alive.
    let Some(user_sec) = (unsafe { section::user_section(body) }) else {
        return STATUS_INVALID_HANDLE;
    };

    match section_information_class {
        SECTION_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<SECTION_BASIC_INFORMATION>();
            if section_information_length < needed {
                if !return_length.is_null() {
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let _ = unsafe { capture::write(return_length, needed, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `sec_ob` keeps `body` alive.
            let size = unsafe { section::section_size(body) };
            let info = SECTION_BASIC_INFORMATION {
                BaseAddress: match user_sec {
                    UserSection::Image(img, _) => img.preferred_base,
                    _ => 0,
                },
                AllocationAttributes: user_sec.alloc_attrs(),
                _pad0: 0,
                MaximumSize: size as i64,
            };
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe {
                capture::write(
                    section_information.cast::<SECTION_BASIC_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        SECTION_IMAGE_INFORMATION_CLASS => {
            let UserSection::Image(img, _) = user_sec else {
                return STATUS_SECTION_NOT_IMAGE;
            };
            let needed = size_of::<SECTION_IMAGE_INFORMATION>();
            if section_information_length < needed {
                if !return_length.is_null() {
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let _ = unsafe { capture::write(return_length, needed, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe {
                capture::write(
                    section_information.cast::<SECTION_IMAGE_INFORMATION>(),
                    img.info,
                    mode,
                )
            } {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// [`NtMapViewOfSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
/// Shared pointer-level view mapping core used by both [`NtMapViewOfSection`]
/// (after handle resolution) and [`MmMapViewOfSection`] (directly on live
/// `SECTION_TYPE` / `PROCESS_TYPE` object bodies without temporary handles).
///
/// # Safety
/// `section_body` is a live `SECTION_TYPE` object; `base_address`, `view_size`,
/// and (when non-null) `section_offset` satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn map_view_objects(
    section_body: *mut section::Section,
    space: &AddressSpace,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
    mode: i8,
) -> NTSTATUS {
    if inherit_disposition != VIEW_SHARE && inherit_disposition != VIEW_UNMAP {
        return STATUS_INVALID_PARAMETER_8;
    }
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_view_size = match unsafe { capture::read(view_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    let req_offset = if section_offset.is_null() {
        0u64
    } else {
        // SAFETY: as above.
        match unsafe { capture::read(section_offset, mode) } {
            Ok(v) if v < 0 => return STATUS_INVALID_PARAMETER_6,
            Ok(v) => v as u64,
            Err(st) => return st,
        }
    };
    let max_va = match super::vm::zero_bits_ceiling(zero_bits) {
        Ok(v) => v,
        Err(st) => return st,
    };

    // SAFETY: caller guarantees `section_body` is a live `SECTION_TYPE`.
    let (out_base, out_size, status) = match unsafe {
        map_view_in_space_commit(
            section_body,
            space,
            req_base,
            req_offset,
            req_view_size,
            commit_size as u64,
            allocation_type,
            win32_protect,
            max_va,
        )
    } {
        Ok(v) => v,
        Err(st) => return st,
    };

    // SAFETY: per the contract; `capture::write` probes user pointers.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(out_base as usize),
            mode,
        )
    } {
        let _ = unmap_view_in_space(space, out_base);
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(view_size, out_size as usize, mode) } {
        let _ = unmap_view_in_space(space, out_base);
        return st;
    }
    if !section_offset.is_null() {
        let aligned_off = req_offset & !(ALLOC_GRANULARITY - 1);
        // SAFETY: as above; write back the 64 KiB-aligned offset mapped.
        if let Err(st) = unsafe { capture::write(section_offset, aligned_off as i64, mode) } {
            let _ = unmap_view_in_space(space, out_base);
            return st;
        }
    }
    status
}

/// [`NtMapViewOfSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection):
/// map a view of `section_handle` into `process_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtMapViewOfSection(
    section_handle: nk_ntabi::ob::Handle,
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if inherit_disposition != VIEW_SHARE && inherit_disposition != VIEW_UNMAP {
        return STATUS_INVALID_PARAMETER_8;
    }
    let req_access = match win32_protect & 0xFF {
        PAGE_READWRITE => SECTION_MAP_READ | SECTION_MAP_WRITE,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY => {
            SECTION_MAP_READ | SECTION_MAP_EXECUTE
        }
        PAGE_EXECUTE_READWRITE => SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE,
        _ => SECTION_MAP_READ,
    };
    let (sec_ob, _) = match handle::reference_typed::<section::Section>(
        section_handle,
        req_access,
        capture::handle_mode(mode),
    ) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let target = match resolve_target_process(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: `sec_ob` keeps the section alive and `target` keeps `space` alive.
    unsafe {
        map_view_objects(
            sec_ob.as_ptr(),
            space,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition,
            allocation_type,
            win32_protect,
            mode,
        )
    }
}

/// Unmap the mapped view containing `base_va` from `space`.
pub fn unmap_view_in_space(space: &AddressSpace, base_va: u64) -> NTSTATUS {
    let va = base_va & !PAGE_MASK;
    let vad = {
        let mut inner = space.lock();
        if inner.torn_down {
            return STATUS_PROCESS_IS_TERMINATING;
        }
        let Some(found) = inner.vads.find_containing(va).copied() else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        if !matches!(found.kind, VadKind::Mapped { .. }) {
            return STATUS_NOT_MAPPED_VIEW;
        }
        if inner.is_secured(found.start, found.end) {
            return STATUS_CONFLICTING_ADDRESSES;
        }
        // Clear all PTEs, flush TLBs, and prune emptied page tables BEFORE
        // removing the VAD and dropping `space.lock()`, preventing any
        // concurrent map/allocate from reusing this VA range while old PTEs
        // are still being torn down.
        unmap_vad_ptes(space, found, true);
        space.prune_empty_tables(found.start, found.end, true);
        inner.clear_locks_in(found.start, found.end);
        inner.vads.remove(found.start);
        found
    };
    unmap_vad_finish(vad);
    STATUS_SUCCESS
}

/// [`NtUnmapViewOfSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection).
pub extern "C" fn NtUnmapViewOfSection(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut c_void,
) -> NTSTATUS {
    NtUnmapViewOfSectionEx(process_handle, base_address, 0)
}

/// [`NtUnmapViewOfSectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection).
pub extern "C" fn NtUnmapViewOfSectionEx(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let target = match resolve_target_process(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
    unmap_view_in_space(space, base_address.addr() as u64)
}

/// [`NtAreMappedFilesTheSame`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// compare whether two mapped user addresses in the current process refer to
/// the same backing file (`STATUS_SUCCESS`), different files
/// (`STATUS_NOT_SAME_DEVICE`), or are not both file-backed mapped views
/// (`STATUS_INVALID_ADDRESS`).
pub extern "C" fn NtAreMappedFilesTheSame(
    file1_mapped_as_an_image: *mut c_void,
    file2_mapped_as_file: *mut c_void,
) -> NTSTATUS {
    let va1 = (file1_mapped_as_an_image.addr() as u64) & !PAGE_MASK;
    let va2 = (file2_mapped_as_file.addr() as u64) & !PAGE_MASK;
    if !(MIN_USER_VA..USER_PROBE_VA).contains(&va1) || !(MIN_USER_VA..USER_PROBE_VA).contains(&va2)
    {
        return STATUS_INVALID_ADDRESS;
    }
    let proc = crate::ps::process::PsGetCurrentProcess();
    if proc.is_null() {
        return STATUS_INVALID_ADDRESS;
    }
    // SAFETY: current process is live.
    let Some(space) = (unsafe { crate::ps::process::address_space(proc) }) else {
        return STATUS_INVALID_ADDRESS;
    };
    let inner = space.read();
    let (Some(v1), Some(v2)) = (
        inner.vads.find_containing(va1),
        inner.vads.find_containing(va2),
    ) else {
        return STATUS_INVALID_ADDRESS;
    };
    let (VadKind::Mapped { section: s1, .. }, VadKind::Mapped { section: s2, .. }) =
        (v1.kind, v2.kind)
    else {
        return STATUS_INVALID_ADDRESS;
    };
    let b1 = core::ptr::with_exposed_provenance::<section::Section>(s1);
    let b2 = core::ptr::with_exposed_provenance::<section::Section>(s2);

    // Extract `(Option<sop_addr>, Option<&[u16]>)` for each file-backed section.
    let file_identity = |body: *const section::Section| -> Option<(usize, Option<&[u16]>)> {
        // SAFETY: VAD keeps `body` alive while `space.read()` is held.
        let usec = unsafe { section::user_section(body) }?;
        match usec {
            UserSection::DataFile(d) => {
                // SAFETY: `body` is live.
                let ca = unsafe { section::section_ca(body) };
                let sop = if !ca.is_null() {
                    // SAFETY: `ca` is live while `body` holds a ref.
                    unsafe { (*ca).sop.addr() }
                } else {
                    0
                };
                Some((
                    sop,
                    (!d.file_name.is_empty()).then_some(d.file_name.as_slice()),
                ))
            }
            UserSection::Image(img, _) => {
                // SAFETY: `body` is live.
                let ica = unsafe { section::section_ica(body) };
                let sop = if !ica.is_null() {
                    // SAFETY: `ica` is live while `body` holds a ref.
                    unsafe { (*ica).sop.addr() }
                } else {
                    0
                };
                Some((
                    sop,
                    (!img.file_name.is_empty()).then_some(img.file_name.as_slice()),
                ))
            }
            UserSection::Pagefile(_) | UserSection::PhysicalMemory => None,
        }
    };

    let (Some((sop1, name1)), Some((sop2, name2))) = (file_identity(b1), file_identity(b2)) else {
        return STATUS_INVALID_ADDRESS;
    };
    if sop1 != 0 && sop2 != 0 {
        if sop1 == sop2 {
            STATUS_SUCCESS
        } else {
            STATUS_NOT_SAME_DEVICE
        }
    } else if s1 == s2 || (name1.is_some() && name1 == name2) {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_SAME_DEVICE
    }
}

/// [`NtFlushVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushvirtualmemory):
/// propagate hardware dirty bits from user PTEs into the PFN database and flush
/// mapped file ranges through `mm::flush`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtFlushVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    io_status: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    let target = match resolve_target_process(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
    let start = req_base & !PAGE_MASK;
    let (flush_start, flush_len, ca_and_off) = {
        let inner = space.lock();
        if inner.torn_down {
            return STATUS_PROCESS_IS_TERMINATING;
        }
        let Some(vad) = inner.vads.find_containing(start).copied() else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        let end = if req_size == 0 {
            vad.end
        } else {
            req_base
                .checked_add(req_size)
                .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
                .map_or(vad.end, |e| e.min(vad.end))
        };
        let ca_info = if let VadKind::Mapped {
            section: sec_addr,
            offset,
            share_write: true,
            ..
        } = vad.kind
        {
            let sec_body = core::ptr::with_exposed_provenance_mut::<section::Section>(sec_addr);
            // SAFETY: `vad` keeps `sec_body` alive under `space.lock()`.
            let ca = unsafe { section::section_ca(sec_body) };
            (!ca.is_null()).then(|| {
                // Transfer hardware dirty bits to PFN database and atomically clear
                // the hardware dirty bit without racing against Accessed updates.
                let arch_pt = arch::pt_arch();
                let mut flush_lo = u64::MAX;
                let mut flush_hi = 0u64;
                space.walk_ptes(start, end, |va, slot| {
                    let pte = slot.load(Ordering::Relaxed);
                    if arch_pt.present(pte) && arch_pt.dirty(pte) {
                        let clear_bits = pte ^ arch_pt.clean(pte);
                        let observed = if clear_bits != 0 {
                            slot.fetch_and(!clear_bits, Ordering::AcqRel)
                        } else {
                            pte
                        };
                        if arch_pt.present(observed) && arch_pt.dirty(observed) {
                            let frame = arch_pt.addr(observed) / PAGE_SIZE as u64;
                            let mut g = pfn::lock();
                            pfn::frames(&mut g).db.get_mut(frame).flags |=
                                nk_mm::pfn::flag::MODIFIED;
                            flush_lo = flush_lo.min(va);
                            flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                        }
                    }
                    true
                });
                if flush_hi > flush_lo {
                    arch::flush_tlb_range(
                        flush_lo,
                        ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
                    );
                }
                // Hold an object reference on the section across the flush so a
                // concurrent `NtUnmapViewOfSection` cannot tear down `ca`/`sop`
                // while `flush_section` runs outside `space.lock()`.
                // SAFETY: `sec_body` is live while `vad` exists under `space.lock()`.
                unsafe { object::reference(sec_body.cast()) };
                // SAFETY: `ca` is live while `sec_body` is referenced.
                let sop = unsafe { (*ca).sop };
                (sec_body, sop, offset + (start - vad.start))
            })
        } else {
            None
        };
        (start, end - start, ca_info)
    };

    let iosb = if let Some((sec_body, sop, file_off)) = ca_and_off {
        // Chunk lengths > 16 MiB so `flush_section`'s `u32` byte-length
        // parameter never truncates large views.
        const FLUSH_CHUNK: u64 = 16 * 1024 * 1024;
        let mut done = 0u64;
        let mut last = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        while done < flush_len {
            let part = (flush_len - done).min(FLUSH_CHUNK) as u32;
            let chunk_iosb = super::flush::flush_section(
                sop,
                Some((file_off + done, part)),
                Some(crate::fsrtl::acquire::CC_FLUSH),
            );
            last.Information = last.Information.saturating_add(chunk_iosb.Information);
            if nt_error(chunk_iosb.Status) {
                last.Status = chunk_iosb.Status;
                break;
            }
            done += u64::from(part);
        }
        // SAFETY: balances `object::reference(sec_body)` taken under `space.lock()`.
        unsafe { object::dereference(sec_body.cast()) };
        last
    } else {
        IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: flush_len as usize,
        }
    };

    // SAFETY: per the contract; `capture::write` probes user pointers.
    let _ = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(flush_start as usize),
            mode,
        )
    };
    // SAFETY: as above.
    let _ = unsafe { capture::write(region_size, flush_len as usize, mode) };
    if !io_status.is_null() {
        // SAFETY: as above.
        let _ = unsafe { capture::write_iosb(io_status, iosb, mode) };
    }
    iosb.Status
}

/// [`NtExtendSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntextendsection).
///
/// # Safety
/// `new_section_size` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtExtendSection(
    section_handle: nk_ntabi::ob::Handle,
    new_section_size: *mut i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let req = match unsafe { capture::read(new_section_size, mode) } {
        Ok(v) if v < 0 => return STATUS_INVALID_PARAMETER_2,
        Ok(v) => v as u64,
        Err(st) => return st,
    };
    let (sec_ob, _) = match handle::reference_typed::<section::Section>(
        section_handle,
        SECTION_EXTEND_SIZE,
        capture::handle_mode(mode),
    ) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let body = sec_ob.as_ptr();
    // SAFETY: `sec_ob` keeps `body` alive.
    let Some(user_sec) = (unsafe { section::user_section(body) }) else {
        return STATUS_INVALID_HANDLE;
    };
    let final_size = match user_sec {
        UserSection::Pagefile(pf) => {
            let Some(new_aligned) = req.checked_next_multiple_of(PAGE_SIZE as u64) else {
                return STATUS_SECTION_TOO_BIG;
            };
            if new_aligned > USER_PROBE_VA {
                return STATUS_SECTION_TOO_BIG;
            }
            let mut cur = pf.max_size.load(Ordering::Acquire);
            loop {
                if new_aligned <= cur {
                    break cur;
                }
                let delta_pages = if (pf.alloc_attrs & SEC_RESERVE) == 0 {
                    let dp = (new_aligned - cur) / PAGE_SIZE as u64;
                    if !super::try_charge_commit(dp) {
                        return STATUS_COMMITMENT_LIMIT;
                    }
                    dp
                } else {
                    0
                };
                match pf.max_size.compare_exchange_weak(
                    cur,
                    new_aligned,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        if delta_pages != 0 {
                            pf.committed_charge.fetch_add(delta_pages, Ordering::AcqRel);
                        }
                        section::grow_backing_size(pf.ca, new_aligned);
                        // SAFETY: `sec_ob` keeps `body` alive.
                        break unsafe { section::grow_section_size(body, new_aligned) };
                    }
                    Err(actual) => {
                        super::uncharge_commit(delta_pages);
                        cur = actual;
                    }
                }
            }
        }
        UserSection::DataFile(df) => {
            // Only writable data-file sections may extend the backing file EOF.
            if !matches!(df.protect & 0xFF, PAGE_READWRITE | PAGE_EXECUTE_READWRITE) {
                return STATUS_ACCESS_DENIED;
            }
            // SAFETY: `sec_ob` keeps `body` and its `ControlArea` alive.
            let ca = unsafe { section::section_ca(body) };
            if !ca.is_null() {
                // SAFETY: `ca` holds a reference to its backing `FILE_OBJECT`.
                let fobj = unsafe { (*ca).file };
                if !fobj.is_null() {
                    // SAFETY: `fobj` is kept alive by `ca`.
                    if let Ok(cur_eof) = unsafe { query_file_size_object(fobj) }
                        && req > cur_eof
                    {
                        let eof_bytes = (req as i64).to_le_bytes();
                        // SAFETY: `fobj` is live; `FileEndOfFileInformation` = 20.
                        let res = unsafe { file::set_information_object(fobj, 20, &eof_bytes) }
                            .map_err(io_err_status);
                        match res {
                            Ok(r) if nt_error(r.status) => return r.status,
                            Err(st) => return st,
                            Ok(_) => {}
                        }
                    }
                }
                // SAFETY: `sec_ob` pins `ca`.
                let grown = match unsafe { section::extend_control_area(ca, req) } {
                    Ok(sz) => sz,
                    Err(st) => return st,
                };
                // SAFETY: `sec_ob` keeps `body` alive.
                unsafe { section::grow_section_size(body, grown) }
            } else {
                // SAFETY: `sec_ob` keeps `body` alive.
                unsafe { section::section_size(body) }
            }
        }
        UserSection::Image(..) | UserSection::PhysicalMemory => return STATUS_SECTION_NOT_EXTENDED,
    };
    // SAFETY: per the contract; `capture::write` probes user pointers.
    if let Err(st) = unsafe { capture::write(new_section_size, final_size as i64, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// Create the permanent `\Device\PhysicalMemory` section object (opened by
/// `dxgmms2.sys` and other kernel drivers via `ZwOpenSection`).
pub fn init_physical_memory_section() {
    let leaf: alloc::vec::Vec<u16> = "PhysicalMemory".encode_utf16().collect();
    let full: alloc::vec::Vec<u16> = "\\Device\\PhysicalMemory".encode_utf16().collect();
    // SAFETY: `ca` and `ica` are null (physical-memory section).
    let Ok(sec_ref) = (unsafe {
        section::create_user_section(
            0x0000_FFFF_FFFF_F000,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            UserSection::PhysicalMemory,
            Some(&leaf),
        )
    }) else {
        return;
    };
    let body = sec_ref.as_ptr().cast::<u8>();
    // Restrict `\Device\PhysicalMemory` to `LOCAL_SYSTEM` only (matches
    // Windows' default kernel-only SD; denies unprivileged Ring 3 opens).
    if let Ok(sd) = nk_se::sddl::parse("O:SYG:SYD:P(A;;0x000F001F;;;SY)") {
        // SAFETY: `sec_ref` holds a live reference to `body`.
        let _ = unsafe { ob::security::set(body, &sd) };
    }
    // SAFETY: `sec_ref` was created with leaf name `PhysicalMemory`; mark it
    // permanent so closing a driver handle (e.g. `mssmbios.sys`) never removes
    // `\Device\PhysicalMemory` from the namespace.
    unsafe { crate::ob::object::set_permanent(body, true) };
    // SAFETY: `body` is a live `SECTION_TYPE` object kept alive by `sec_ref`.
    if unsafe { crate::ob::insert(&full, body) } == STATUS_SUCCESS {
        core::mem::forget(sec_ref);
    }
}

/// Return `(max_size, initially_committed)` for a live `Section` object body.
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body.
pub(super) unsafe fn section_info(section_body: *const section::Section) -> Option<(u64, bool)> {
    // SAFETY: per the contract.
    let user_sec = unsafe { section::user_section(section_body) }?;
    match user_sec {
        UserSection::Pagefile(pf) => Some((
            pf.max_size.load(Ordering::Acquire),
            (pf.alloc_attrs & SEC_RESERVE) == 0,
        )),
        UserSection::DataFile(df) => Some((
            // SAFETY: per caller contract, `section_body` is a live `Section`.
            unsafe { section::section_size(section_body) },
            (df.alloc_attrs & SEC_RESERVE) == 0,
        )),
        UserSection::Image(im, _) => Some((im.image_size, true)),
        UserSection::PhysicalMemory => Some((0x0000_FFFF_FFFF_F000, true)),
    }
}

/// True if 4 KiB page `page_index` of `section_body` is committed (always true
/// for non-`SEC_RESERVE` sections; checks the prototype PTE for `SEC_RESERVE`
/// pagefile sections).
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body.
pub(super) unsafe fn section_is_page_committed(
    section_body: *const section::Section,
    page_index: u64,
) -> bool {
    // SAFETY: per the contract.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return false;
    };
    let UserSection::Pagefile(pf) = user_sec else {
        return true;
    };
    if (pf.alloc_attrs & SEC_RESERVE) == 0 {
        return true;
    }
    if page_index.saturating_mul(PAGE_SIZE as u64) >= pf.max_size.load(Ordering::Acquire) {
        return false;
    }
    let ss_idx = (page_index / SUBSECTION_PAGES as u64) as usize;
    let pg_idx = (page_index % SUBSECTION_PAGES as u64) as usize;
    let g = pfn::lock();
    // SAFETY: `pf.ca` is live while `section_body` is alive.
    let ss_ptr = unsafe { (*pf.ca).subsection(&g, ss_idx) };
    if ss_ptr.is_null() {
        return false;
    }
    // SAFETY: valid under `pfn::lock()`.
    let raw = unsafe { (*ss_ptr).protos[pg_idx].load(Ordering::Relaxed) };
    !matches!(Proto::decode(raw), Proto::Subsection(_) | Proto::Zero)
}

/// Ensure page `page_index` of a `SEC_RESERVE` pagefile section is backed by
/// a committed prototype frame (without retaining an extra PFN share count).
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body.
pub(super) unsafe fn section_commit_page(
    section_body: *const section::Section,
    page_index: u64,
) -> Result<(), NTSTATUS> {
    // SAFETY: per the contract.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    match user_sec {
        UserSection::Pagefile(pf) => {
            let pa = pf
                .share_page(page_index, true)?
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            release_proto_page(pf.ca, page_index, pa, true);
            Ok(())
        }
        UserSection::PhysicalMemory => Ok(()),
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

/// If 4 KiB page `page_index` of `section_body` is already committed (resident
/// or swapped out), take a PFN share count on it (paging it back in if needed)
/// and return its physical address. Balanced by [`section_unshare_frame`].
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body.
pub(super) unsafe fn section_share_if_committed(
    section_body: *const section::Section,
    page_index: u64,
) -> Option<u64> {
    // SAFETY: per the contract.
    let user_sec = unsafe { section::user_section(section_body) }?;
    match user_sec {
        UserSection::Pagefile(pf) => pf.share_page(page_index, false).ok().flatten(),
        _ => None,
    }
}

/// Ensure physical backing frame for 4 KiB page `page_index` of `section_body`,
/// taking a PFN share count and returning its physical address. Balanced by
/// [`section_unshare_frame`].
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body.
pub(crate) unsafe fn section_share_frame(
    section_body: *const section::Section,
    page_index: u64,
) -> Result<u64, NTSTATUS> {
    // SAFETY: per the contract.
    let Some(user_sec) = (unsafe { section::user_section(section_body) }) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    match user_sec {
        UserSection::Pagefile(pf) => pf
            .share_page(page_index, true)?
            .ok_or(STATUS_INSUFFICIENT_RESOURCES),
        UserSection::PhysicalMemory => Ok(page_index.saturating_mul(PAGE_SIZE as u64)),
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

/// Release a PFN share count previously acquired by [`section_share_frame`] or
/// [`section_share_if_committed`] (e.g. when unmapping a session or system view).
///
/// # Safety
/// `section_body` must point to a live `SECTION_TYPE` object body and `pa` must
/// have been obtained from [`section_share_frame`] / [`section_share_if_committed`]
/// for `page_index` after shooting down all TLBs referencing it.
pub(crate) unsafe fn section_unshare_frame(
    section_body: *const section::Section,
    page_index: u64,
    pa: u64,
) {
    // SAFETY: per the contract.
    if let Some(UserSection::Pagefile(pf)) = unsafe { section::user_section(section_body) } {
        release_proto_page(pf.ca, page_index, pa, true);
    }
}

/// [`MmCreateSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmcreatesection):
/// kernel-mode section object creation returning a referenced `SECTION` pointer.
///
/// # Safety
/// `section_object` is writable; `maximum_size` and `object_attributes` are valid
/// kernel pointers when non-null.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn MmCreateSection(
    section_object: *mut *mut section::Section,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
    file_object: *mut FILE_OBJECT,
) -> NTSTATUS {
    if section_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !file_object.is_null() && file_handle.is_null() {
        let max_size_opt = if maximum_size.is_null() {
            None
        } else {
            // SAFETY: kernel-mode call per contract.
            let v = unsafe { maximum_size.read() };
            if v < 0 {
                return STATUS_INVALID_PARAMETER_4;
            }
            Some(v as u64)
        };
        let is_image = (allocation_attributes & SEC_IMAGE) != 0
            || (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
        // SAFETY: `file_object` is a live kernel `FILE_OBJECT` per contract.
        let sec_ref = match unsafe {
            create_file_section_from_object(
                file_object,
                max_size_opt,
                section_page_protection,
                allocation_attributes,
                is_image,
                None,
            )
        } {
            Ok(r) => r,
            Err(st) => return st,
        };
        let raw = sec_ref.into_typed_raw();
        // SAFETY: per the contract.
        unsafe { section_object.write(raw) };
        return STATUS_SUCCESS;
    }
    let mut handle_out = nk_ntabi::ob::Handle::NULL;
    let st = crate::ke::thread::with_kernel_previous_mode(|| {
        // SAFETY: kernel-mode call with valid pointers per contract.
        unsafe {
            NtCreateSection(
                &raw mut handle_out,
                desired_access,
                object_attributes,
                maximum_size,
                section_page_protection,
                allocation_attributes,
                file_handle,
            )
        }
    });
    if !nt_success(st) {
        if crate::kd::trace_miss() {
            kprintln!(
                "mm-miss: MmCreateSection(prot={section_page_protection:#x} attr={allocation_attributes:#x}) -> {st:#x}"
            );
        }
        return st;
    }
    let obj = match handle::reference_typed::<section::Section>(
        handle_out,
        0,
        nk_ob::handles::Mode::Kernel,
    ) {
        Ok((r, _)) => r,
        Err(e) => {
            let _ = handle::close_for(handle_out.as_u64(), nk_ob::handles::Mode::Kernel);
            return e;
        }
    };
    let _ = handle::close_for(handle_out.as_u64(), nk_ob::handles::Mode::Kernel);
    // Transfer the single ObRef ownership to the caller (released via ObDereferenceObject).
    let raw = obj.into_typed_raw();
    // SAFETY: per the contract.
    unsafe { section_object.write(raw) };
    STATUS_SUCCESS
}

/// `MmMapViewOfSection`: map a section object pointer directly into a target
/// `EPROCESS`'s user address space (used by `win32k` to map shared desktop/info
/// heaps into GUI client processes).
///
/// # Safety
/// `section_object` and `process` are live kernel objects; pointer outputs are
/// valid kernel pointers.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn MmMapViewOfSection(
    section_object: *mut section::Section,
    process: *mut crate::ps::process::Process,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NTSTATUS {
    if section_object.is_null()
        || process.is_null()
        || base_address.is_null()
        || view_size.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `section_object` and `process` are live kernel objects per contract.
    let (sec_ty, proc_ty) = unsafe {
        (
            object::type_of(section_object.cast()),
            object::type_of(process.cast()),
        )
    };
    if !core::ptr::eq(sec_ty, &raw const object::SECTION_TYPE)
        || !core::ptr::eq(proc_ty, &raw const object::PROCESS_TYPE)
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: `process` is a live `PROCESS_TYPE` object per contract.
    let Some(space) = (unsafe { crate::ps::process::address_space(process) }) else {
        return STATUS_INVALID_HANDLE;
    };
    // SAFETY: live section & process objects with kernel-mode pointer parameters.
    let st = unsafe {
        map_view_objects(
            section_object,
            space,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition,
            allocation_type,
            win32_protect,
            nk_ntabi::io::KERNEL_MODE,
        )
    };
    if !nt_success(st) && crate::kd::trace_miss() {
        let is_sys = process == crate::ps::process::system();
        // SAFETY: `process` is a live `EPROCESS`.
        let pid = unsafe {
            process
                .cast::<u8>()
                .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                .cast::<u64>()
                .read()
        };
        kprintln!(
            "mm-miss: MmMapViewOfSection(proc={process:p} pid={pid} is_sys={is_sys} sec={section_object:p} alloc={allocation_type:#x} prot={win32_protect:#x}) -> {st:#x}"
        );
    }
    st
}

/// `MmUnmapViewOfSection`: unmap a user-space view from `process`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub unsafe extern "C" fn MmUnmapViewOfSection(
    process: *mut crate::ps::process::Process,
    base_address: *mut c_void,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `process` is a live kernel object per contract.
    let proc_ty = unsafe { object::type_of(process.cast()) };
    if !core::ptr::eq(proc_ty, &raw const object::PROCESS_TYPE) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: `process` is a live `PROCESS_TYPE` object per contract.
    let Some(space) = (unsafe { crate::ps::process::address_space(process) }) else {
        return STATUS_INVALID_HANDLE;
    };
    unmap_view_in_space(space, base_address.addr() as u64)
}

/// `NtCreateSectionEx`: extended section creation (delegates to [`NtCreateSection`]).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateSectionEx(
    section_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
    _extended_parameters: *mut c_void,
    _extended_parameter_count: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtCreateSection(
            section_handle,
            desired_access,
            object_attributes,
            maximum_size,
            section_page_protection,
            allocation_attributes,
            file_handle,
        )
    }
}

/// `NtMapViewOfSectionEx`: extended view mapping (delegates to [`NtMapViewOfSection`]).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtMapViewOfSectionEx(
    section_handle: nk_ntabi::ob::Handle,
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    section_offset: *mut i64,
    view_size: *mut usize,
    allocation_type: u32,
    page_protection: u32,
    _extended_parameters: *mut c_void,
    _extended_parameter_count: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtMapViewOfSection(
            section_handle,
            process_handle,
            base_address,
            0,
            0,
            section_offset,
            view_size,
            VIEW_SHARE,
            allocation_type,
            page_protection,
        )
    }
}
