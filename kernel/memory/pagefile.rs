//! Disk-backed paging files (`NtCreatePagingFile`): manages up to 16 OS
//! paging files, coordinates swap slot allocation via
//! [`crate::lib::memory::pagefile`], and performs synchronous cluster writes
//! (`MiModifiedPageWriter`) and demand single-page reads (`mm::vm`) via
//! `IRP_PAGING_IO | IRP_NOCACHE`.

use super::fault::PagingMdl;
use super::{PAGE_SIZE, Pa, Pfn};
use crate::executive::pushlock::PushLock;
use crate::io::{file, paging};
use crate::kcore::EventKind;
use crate::kcore::wait::StaticEvent;
use crate::lib::memory::pagefile::{
    MAX_PAGEFILES, PagefileError, PagefilePool, PagefileStats, halve_growth_target,
};
use crate::object::object::ObRef;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// `SL_OPEN_PAGING_FILE`: stack-location flag telling file systems (`fastfat`,
/// `ntfs`) that this `IRP_MJ_CREATE` opens an OS paging file.
const SL_OPEN_PAGING_FILE: u8 = 0x02;
/// `FSRTL_FLAG2_IS_PAGING_FILE`: FCB header `Flags2` mark for paging files.
const FSRTL_FLAG2_IS_PAGING_FILE: u8 = 0x04;
/// Maximum contiguous pages written per paging-file cluster IRP.
pub(crate) const SWAP_WRITE_CLUSTER: usize = 16;

const FILE_OVERWRITE_IF: u32 = 5;
const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;

struct ActivePagefile {
    /// Referenced `FILE_OBJECT` for direct paging-I/O IRPs; declared before
    /// `_handle` so the extra pointer reference drops before the private
    /// kernel handle closes.
    file: ObRef<FILE_OBJECT>,
    /// Kernel handle keeping `ShareAccess = 0` and EOF live until closed.
    _handle: file::KernelFile,
    /// NT path passed to `NtCreatePagingFile` (for `SystemPageFileInformation`).
    name: alloc::vec::Vec<u16>,
}

/// Snapshot of one active paging file for `SystemPageFileInformation` (class 18).
pub(crate) struct PagefileInfo {
    pub total_pages: u32,
    pub used_pages: u32,
    pub peak_used_pages: u32,
    pub name: alloc::vec::Vec<u16>,
}

struct PagefileState {
    pool: PagefilePool,
    files: [Option<ActivePagefile>; MAX_PAGEFILES],
    /// Thread ID currently performing lock-free EOF expansion, if any.
    extending_tid: Option<usize>,
}

static PAGEFILES: PushLock<PagefileState> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::Pagefiles,
    PagefileState {
        pool: PagefilePool::new(),
        files: [const { None }; MAX_PAGEFILES],
        extending_tid: None,
    },
);

/// Signaled whenever an in-flight paging-file EOF expansion finishes so
/// concurrent non-recursive callers wait and retry instead of failing early.
static EXTEND_DONE: StaticEvent = StaticEvent::new();

// ATOMIC(stat): total configured pagefile page count for commit limit
static TOTAL_PAGEFILE_PAGES: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): cumulative swapped-out page counter
static PAGES_SWAPPED_OUT: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): cumulative swapped-in page counter
static PAGES_SWAPPED_IN: AtomicU64 = AtomicU64::new(0);

struct ExtendGuard;

impl Drop for ExtendGuard {
    fn drop(&mut self) {
        let mut state = PAGEFILES.lock();
        state.extending_tid = None;
        EXTEND_DONE.get_or_init(EventKind::Notification, true).set();
    }
}

/// Fast lock-free check whether at least one paging file is active.
pub(crate) fn has_pagefile() -> bool {
    TOTAL_PAGEFILE_PAGES.load(Ordering::Acquire) != 0
}

/// Lock-free total page capacity across all active OS paging files (in 4 KiB pages).
pub(crate) fn total_pages() -> u64 {
    TOTAL_PAGEFILE_PAGES.load(Ordering::Acquire)
}

/// Swap counters for tests and diagnostics: `(pages_swapped_out, pages_swapped_in)`.
#[allow(dead_code)]
pub(crate) fn swap_counts() -> (u64, u64) {
    (
        PAGES_SWAPPED_OUT.load(Ordering::Acquire),
        PAGES_SWAPPED_IN.load(Ordering::Acquire),
    )
}

/// Current slot-pool statistics across all active paging files.
#[allow(dead_code)]
pub(crate) fn stats() -> PagefileStats {
    PAGEFILES.read().pool.stats()
}

/// Per-file usage statistics and NT paths for all active paging files
/// (`NtQuerySystemInformation(SystemPageFileInformation)`).
pub(crate) fn query_info() -> alloc::vec::Vec<PagefileInfo> {
    let state = PAGEFILES.read();
    let mut out = alloc::vec::Vec::new();
    for (idx, slot) in state.files.iter().enumerate() {
        let Ok(pf_idx) = u8::try_from(idx) else {
            continue;
        };
        if let (Some(pf), Some(st)) = (slot.as_ref(), state.pool.entry_stats(pf_idx)) {
            out.push(PagefileInfo {
                total_pages: st.total_pages,
                used_pages: st.used_pages,
                peak_used_pages: st.peak_used_pages,
                name: pf.name.clone(),
            });
        }
    }
    out
}

/// True if `file_obj` is one of the active OS paging files (for
/// `FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile`).
///
/// # Safety
/// `file_obj` is null or a live `FILE_OBJECT`.
pub(crate) unsafe fn is_paging_file(file_obj: *mut FILE_OBJECT) -> bool {
    if file_obj.is_null() || !has_pagefile() {
        return false;
    }
    // Check `FsContext` flag first (lock-free, safe at any IRQL), then confirm
    // against registered paging file objects when at <= APC_LEVEL.
    // SAFETY: `file_obj` is a live `FILE_OBJECT` per caller contract.
    let fsc = unsafe { (*file_obj).FsContext }.cast::<FSRTL_COMMON_FCB_HEADER>();
    if !fsc.is_null() {
        // SAFETY: `FsContext` points to a file system's common FCB header.
        let flags2_ptr = unsafe { &raw const (*fsc).Flags2 };
        // SAFETY: `flags2_ptr` points to a readable `Flags2` field in the common FCB header.
        let flags2 = unsafe { flags2_ptr.read_unaligned() };
        if (flags2 & FSRTL_FLAG2_IS_PAGING_FILE) != 0 {
            return true;
        }
    }
    if crate::kcore::irql::current() >= crate::kcore::irql::DISPATCH_LEVEL {
        return false;
    }
    let state = PAGEFILES.read();
    state
        .files
        .iter()
        .flatten()
        .any(|pf| pf.file.as_ptr() == file_obj)
}

/// Create and activate a disk-backed paging file at NT path `name` with size
/// `[min_bytes, max_bytes]` (rounded up to 4 KiB pages).
pub(crate) fn create_paging_file(
    name: &[u16],
    min_bytes: u64,
    max_bytes: u64,
    priority: u32,
) -> NTSTATUS {
    if name.is_empty() || min_bytes < (2 * PAGE_SIZE as u64) || max_bytes < min_bytes {
        return STATUS_INVALID_PARAMETER;
    }
    let min_aligned = min_bytes.next_multiple_of(PAGE_SIZE as u64);
    let max_aligned = max_bytes.next_multiple_of(PAGE_SIZE as u64);
    let Ok(min_pages) = u32::try_from(min_aligned / PAGE_SIZE as u64) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(max_pages) = u32::try_from(max_aligned / PAGE_SIZE as u64) else {
        return STATUS_INVALID_PARAMETER;
    };

    let req = file::OpenRequest {
        name: "",
        root: None,
        desired_access: FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        share_access: 0,
        create_options: FILE_NO_INTERMEDIATE_BUFFERING
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_NON_DIRECTORY_FILE,
        disposition: FILE_OVERWRITE_IF,
        kind: file::Kind::File,
    };
    let extra = file::Extra {
        file_attributes: 0x0006, // FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
        allocation_size: min_aligned as i64,
        location_flags: SL_OPEN_PAGING_FILE,
        ..file::Extra::default()
    };

    let (kf, _res) = match file::KernelFile::open_kernel_wide(&req, name, extra) {
        Ok(pair) => pair,
        Err(st) => return st.as_raw(),
    };

    // Set explicit EndOfFile so paging writes across [0, min_aligned) succeed.
    let eof_bytes = (min_aligned as i64).to_le_bytes();
    match kf.set_information(FILE_END_OF_FILE_INFORMATION, &eof_bytes) {
        Ok(res) if !nt_error(res.status) => {}
        Ok(res) => return res.status,
        Err(err) => {
            return match err {
                file::IoError::Refused(st) | file::IoError::Handle(st) => st.as_raw(),
                file::IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_UNSUCCESSFUL,
            };
        }
    }

    let file_ob = match kf.reference_file_object() {
        Ok(v) => v,
        Err(st) => return st.as_raw(),
    };
    let Ok(name_vec) = crate::rt::try_clone_slice(name) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let mut state = PAGEFILES.lock();
    let pf_index = match state.pool.add_pagefile(min_pages, max_pages, priority) {
        Ok(idx) => idx,
        Err(e) => {
            drop(state);
            drop(file_ob);
            return match e {
                PagefileError::TooManyFiles => STATUS_TOO_MANY_PAGING_FILES,
                _ => STATUS_INVALID_PARAMETER,
            };
        }
    };
    state.files[pf_index as usize] = Some(ActivePagefile {
        file: file_ob,
        _handle: kf,
        name: name_vec,
    });
    TOTAL_PAGEFILE_PAGES.store(state.pool.stats().total_pages, Ordering::Release);
    STATUS_SUCCESS
}

/// Allocate a contiguous run of `1..=max_count` swap slots:
/// `(pf_index, first_page_offset, count)`.
///
/// When every active paging file is full and at least one sits below its
/// configured `max_pages` limit, extends that file's EOF on disk with no
/// pagefile lock held, updates the slot bitmap and `TOTAL_PAGEFILE_PAGES`,
/// and retries the allocation.
pub(crate) fn alloc_cluster(max_count: usize) -> Option<(u8, u32, usize)> {
    if !has_pagefile() || max_count == 0 {
        return None;
    }
    if let Some(hit) = PAGEFILES.lock().pool.alloc_cluster(max_count) {
        return Some(hit);
    }
    // Extending EOF sends a synchronous `IRP_MJ_SET_INFORMATION` to the file
    // system, which requires `PASSIVE_LEVEL` and must not re-enter recursively
    // if the file system triggers a trim during expansion. Non-recursive
    // threads wait for the active expansion to finish and then retry.
    if crate::kcore::irql::current() != crate::kcore::irql::PASSIVE_LEVEL {
        return None;
    }
    let my_tid = crate::kcore::thread::current_id();
    let done_event = EXTEND_DONE.get_or_init(EventKind::Notification, true);
    loop {
        let wait_needed = {
            let mut state = PAGEFILES.lock();
            if let Some(hit) = state.pool.alloc_cluster(max_count) {
                return Some(hit);
            }
            match state.extending_tid {
                Some(tid) if tid == my_tid => return None,
                Some(_) => true,
                None => {
                    state.extending_tid = Some(my_tid);
                    done_event.reset();
                    false
                }
            }
        };
        if wait_needed {
            let _ = done_event.wait(None);
            continue;
        }
        break;
    }
    let _extending = ExtendGuard;
    let needed = u32::try_from(max_count).unwrap_or(u32::MAX);
    let mut failed_mask = 0u16;

    loop {
        let (pf_idx, current_pages, mut target_pages, file_ref) = {
            let mut state = PAGEFILES.lock();
            if let Some(hit) = state.pool.alloc_cluster(max_count) {
                return Some(hit);
            }
            let (pf_idx, current_pages, target_pages) =
                state.pool.plan_extend(needed, failed_mask)?;
            let file_ref = state.files[pf_idx as usize].as_ref()?.file.clone();
            (pf_idx, current_pages, target_pages, file_ref)
        };

        // If a large growth chunk fails (e.g., volume has less free space than
        // 25% of the current file size), halve the step down to `needed`
        // before masking this file out and trying the next paging file.
        let mut extended_to = None;
        loop {
            let io_ok = u64::from(target_pages)
                .checked_mul(PAGE_SIZE as u64)
                .is_some_and(|new_eof| {
                    let eof_bytes = (new_eof as i64).to_le_bytes();
                    let res =
                        // SAFETY: `file_ref` holds a live `FILE_OBJECT` reference and `PAGEFILES` lock is dropped.
                        unsafe {
                            file::set_information_object(
                                file_ref.as_ptr(),
                                FILE_END_OF_FILE_INFORMATION,
                                &eof_bytes,
                            )
                        };
                    matches!(res, Ok(r) if !nt_error(r.status))
                });
            if io_ok {
                extended_to = Some(target_pages);
                break;
            }
            let Some(smaller) = halve_growth_target(current_pages, target_pages, needed) else {
                break;
            };
            target_pages = smaller;
        }
        let Some(new_pages) = extended_to else {
            failed_mask |= 1u16 << pf_idx;
            continue;
        };

        let result = {
            let mut state = PAGEFILES.lock();
            let still_same = state.files[pf_idx as usize]
                .as_ref()
                .is_some_and(|pf| pf.file.as_ptr() == file_ref.as_ptr());
            if still_same && state.pool.extend_pagefile(pf_idx, new_pages).is_ok() {
                TOTAL_PAGEFILE_PAGES.store(state.pool.stats().total_pages, Ordering::Release);
            }
            state.pool.alloc_cluster(max_count)
        };
        return result;
    }
}

/// Pin a swap slot for the duration of an in-flight disk page-in read so
/// concurrent decommit or swap-out cannot recycle it before PTE validation.
pub(crate) fn pin_slot(pf_index: u8, page_offset: u32) -> bool {
    if !has_pagefile() {
        return false;
    }
    PAGEFILES.lock().pool.pin_slot(pf_index, page_offset)
}

/// Release an in-flight pin acquired via [`pin_slot`].
pub(crate) fn unpin_slot(pf_index: u8, page_offset: u32) {
    if !has_pagefile() {
        return;
    }
    PAGEFILES.lock().pool.unpin_slot(pf_index, page_offset);
}

/// Free one swap slot previously allocated by [`alloc_cluster`].
pub(crate) fn free_slot(pf_index: u8, page_offset: u32) {
    if !has_pagefile() {
        return;
    }
    let _ = PAGEFILES.lock().pool.free_slot(pf_index, page_offset);
}

/// Obtain a counted `ObRef<FILE_OBJECT>` for `pf_index`.
pub(crate) fn ref_pagefile_object(pf_index: u8) -> Option<ObRef<FILE_OBJECT>> {
    let state = PAGEFILES.read();
    let pf = state.files.get(pf_index as usize)?.as_ref()?;
    Some(pf.file.clone())
}

/// Write a contiguous cluster of physical frames (`pfns`, length `1..=SWAP_WRITE_CLUSTER`)
/// to paging file `pf_index` starting at 4 KiB page `start_page` via synchronous
/// `IRP_PAGING_IO | IRP_NOCACHE`.
pub(crate) fn write_cluster(pf_index: u8, start_page: u32, pfns: &[Pfn]) -> NTSTATUS {
    if pfns.is_empty() || pfns.len() > SWAP_WRITE_CLUSTER || start_page == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(file_ref) = ref_pagefile_object(pf_index) else {
        return STATUS_INVALID_PARAMETER;
    };
    let file_ptr = file_ref.as_ptr();
    let mut mdl = PagingMdl::<SWAP_WRITE_CLUSTER>::new_write(0, pfns);
    let mut event = MaybeUninit::<KEVENT>::zeroed();
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let offset = u64::from(start_page) * PAGE_SIZE as u64;
    // SAFETY: `event` lives on this stack until the synchronous write completes.
    unsafe {
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    // SAFETY: stack-owned `PagingMdl` with pinned PFN slots, stack-owned KEVENT/IOSB,
    // and `file_ref` held live until completion.
    let sent = unsafe {
        paging::synchronous_page_write(
            file_ptr,
            mdl.as_mdl_ptr(),
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
            0,
        )
    };
    if sent == STATUS_PENDING {
        // SAFETY: `event` was initialized above and will be signalled on IRP completion.
        unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
    }
    let status = if nt_error(sent) && sent != STATUS_PENDING {
        sent
    } else if !nt_error(iosb.Status) && iosb.Information < pfns.len() * PAGE_SIZE {
        STATUS_IO_DEVICE_ERROR
    } else {
        iosb.Status
    };
    drop(mdl);
    if !nt_error(status) {
        PAGES_SWAPPED_OUT.fetch_add(pfns.len() as u64, Ordering::Relaxed);
    }
    status
}

/// Demand-read a single 4 KiB page from paging file `pf_index` at `page_offset`
/// into physical frame `pa` via synchronous `IRP_PAGING_IO | IRP_NOCACHE`.
pub(crate) fn read_page(pf_index: u8, page_offset: u32, pa: Pa) -> NTSTATUS {
    if page_offset == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(file_ref) = ref_pagefile_object(pf_index) else {
        return STATUS_INVALID_PARAMETER;
    };
    let file_ptr = file_ref.as_ptr();
    let mut mdl = PagingMdl::<1>::new_read(0, &[pa.pfn()]);
    let mut event = MaybeUninit::<KEVENT>::zeroed();
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let offset = u64::from(page_offset) * PAGE_SIZE as u64;
    // SAFETY: `event` lives on this stack until the synchronous read completes.
    unsafe {
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    // SAFETY: stack-owned `PagingMdl` describing `pa`, `file_ref` held live until completion.
    let sent = unsafe {
        paging::page_read(
            file_ptr,
            mdl.as_mdl_ptr(),
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
        )
    };
    if sent == STATUS_PENDING {
        // SAFETY: `event` was initialized above and will be signalled on IRP completion.
        unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
    }
    let status = if nt_error(sent) && sent != STATUS_PENDING {
        sent
    } else if !nt_error(iosb.Status) && iosb.Information < PAGE_SIZE {
        STATUS_IO_DEVICE_ERROR
    } else {
        iosb.Status
    };
    drop(mdl);
    if !nt_error(status) {
        PAGES_SWAPPED_IN.fetch_add(1, Ordering::Relaxed);
    }
    status
}

/// Close all idle paging files (for clean shutdown / test teardown).
#[allow(dead_code)]
pub(crate) fn close_idle_pagefiles() {
    let mut to_close = alloc::vec::Vec::new();
    {
        let mut state = PAGEFILES.lock();
        for idx in 0..MAX_PAGEFILES {
            let Ok(pf_idx) = u8::try_from(idx) else {
                continue;
            };
            if state.files[idx].is_some()
                && state.pool.remove_pagefile(pf_idx).is_ok()
                && let Some(pf) = state.files[idx].take()
            {
                to_close.push(pf);
            }
        }
        TOTAL_PAGEFILE_PAGES.store(state.pool.stats().total_pages, Ordering::Release);
    }
    drop(to_close);
}
