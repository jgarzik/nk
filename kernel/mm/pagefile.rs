//! Disk-backed paging files (`NtCreatePagingFile`): manages up to 16 OS
//! paging files, coordinates swap slot allocation via [`nk_mm::pagefile`], and
//! performs synchronous cluster writes (`MiModifiedPageWriter`) and demand
//! single-page reads (`mm::vm`) via `IRP_PAGING_IO | IRP_NOCACHE`.

use super::PAGE_SIZE;
use crate::ex::pushlock::PushLock;
use crate::io::{file, paging};
use crate::ob::{handle, object};
use crate::svc::capture::Requestor;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nk_mm::pagefile::{MAX_PAGEFILES, PagefileError, PagefilePool, PagefileStats};
use nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL, MDL_IO_PAGE_READ, MDL_PAGES_LOCKED};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// `SL_OPEN_PAGING_FILE`: stack-location flag telling file systems (`fastfat`,
/// `ntfs`) that this `IRP_MJ_CREATE` opens an OS paging file.
const SL_OPEN_PAGING_FILE: u8 = 0x02;
/// `FSRTL_FLAG2_IS_PAGING_FILE`: FCB header `Flags2` mark for paging files.
const FSRTL_FLAG2_IS_PAGING_FILE: u8 = 0x04;
/// Maximum contiguous pages written per paging-file cluster IRP.
pub const SWAP_WRITE_CLUSTER: usize = 16;

const FILE_OVERWRITE_IF: u32 = 5;
const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;

/// Stack-backed MDL holding up to `SWAP_WRITE_CLUSTER` PFN slots.
#[repr(C)]
struct SwapMdl {
    mdl: MDL,
    pages: [u64; SWAP_WRITE_CLUSTER],
}

struct ActivePagefile {
    /// Kernel handle keeping `ShareAccess = 0` and EOF live until closed.
    handle: u64,
    /// Referenced `FILE_OBJECT` for direct paging-I/O IRPs.
    file: *mut FILE_OBJECT,
    /// NT path passed to `NtCreatePagingFile` (for `SystemPageFileInformation`).
    name: alloc::vec::Vec<u16>,
}

/// Snapshot of one active paging file for `SystemPageFileInformation` (class 18).
pub struct PagefileInfo {
    pub total_pages: u32,
    pub used_pages: u32,
    pub peak_used_pages: u32,
    pub name: alloc::vec::Vec<u16>,
}

// SAFETY: `FILE_OBJECT` pointers are reference-counted kernel objects shared
// across threads and guarded by `PAGEFILES`.
unsafe impl Send for ActivePagefile {}
// SAFETY: as above.
unsafe impl Sync for ActivePagefile {}

struct PagefileState {
    pool: PagefilePool,
    files: [Option<ActivePagefile>; MAX_PAGEFILES],
}

static PAGEFILES: PushLock<PagefileState> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::Pagefiles,
    PagefileState {
        pool: PagefilePool::new(),
        files: [const { None }; MAX_PAGEFILES],
    },
);

static HAS_PAGEFILE: AtomicBool = AtomicBool::new(false);
static TOTAL_PAGEFILE_PAGES: AtomicU64 = AtomicU64::new(0);
static PAGES_SWAPPED_OUT: AtomicU64 = AtomicU64::new(0);
static PAGES_SWAPPED_IN: AtomicU64 = AtomicU64::new(0);

/// Fast lock-free check whether at least one paging file is active.
pub fn has_pagefile() -> bool {
    HAS_PAGEFILE.load(Ordering::Acquire)
}

/// Lock-free total page capacity across all active OS paging files (in 4 KiB pages).
pub fn total_pages() -> u64 {
    TOTAL_PAGEFILE_PAGES.load(Ordering::Acquire)
}

/// Swap counters for tests and diagnostics: `(pages_swapped_out, pages_swapped_in)`.
#[allow(dead_code)]
pub fn swap_counts() -> (u64, u64) {
    (
        PAGES_SWAPPED_OUT.load(Ordering::Acquire),
        PAGES_SWAPPED_IN.load(Ordering::Acquire),
    )
}

/// Current slot-pool statistics across all active paging files.
#[allow(dead_code)]
pub fn stats() -> PagefileStats {
    PAGEFILES.read().pool.stats()
}

/// Per-file usage statistics and NT paths for all active paging files
/// (`NtQuerySystemInformation(SystemPageFileInformation)`).
pub fn query_info() -> alloc::vec::Vec<PagefileInfo> {
    let state = PAGEFILES.read();
    let mut out = alloc::vec::Vec::new();
    for (idx, slot) in state.files.iter().enumerate() {
        if let (Some(pf), Some(st)) = (slot.as_ref(), state.pool.entry_stats(idx as u8)) {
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

/// Verify `FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile` both recognize the
/// first active paging file's `FILE_OBJECT` (used by `fat.pagefile` selftest).
#[allow(dead_code)]
pub fn verify_fsrtl_recognized() -> bool {
    let Some(file_ptr) = ref_pagefile_object(0) else {
        return false;
    };
    // SAFETY: `file_ptr` is a referenced `FILE_OBJECT`.
    let (a, b) = unsafe {
        let r1 = crate::fsrtl::FsRtlIsPagingFile(file_ptr.cast());
        let r2 = crate::fsrtl::FsRtlIsSystemPagingFile(file_ptr.cast());
        object::dereference(file_ptr.cast());
        (r1, r2)
    };
    a != 0 && b != 0
}

/// True if `file_obj` is one of the active OS paging files (for
/// `FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile`).
///
/// # Safety
/// `file_obj` is null or a live `FILE_OBJECT`.
pub unsafe fn is_paging_file(file_obj: *mut FILE_OBJECT) -> bool {
    if file_obj.is_null() || !has_pagefile() {
        return false;
    }
    // Check `FsContext` flag first (lock-free, safe at any IRQL), then confirm
    // against registered paging file objects when at <= APC_LEVEL.
    // SAFETY: `file_obj` is a live `FILE_OBJECT` per caller contract.
    let fsc = unsafe { (*file_obj).FsContext }.cast::<FSRTL_COMMON_FCB_HEADER>();
    if !fsc.is_null() {
        // SAFETY: `FsContext` points to a file system's common FCB header.
        let flags2 = unsafe { (&raw const (*fsc).Flags2).read_unaligned() };
        if (flags2 & FSRTL_FLAG2_IS_PAGING_FILE) != 0 {
            return true;
        }
    }
    if crate::ke::irql::current() >= crate::ke::irql::DISPATCH_LEVEL {
        return false;
    }
    let state = PAGEFILES.read();
    state.files.iter().flatten().any(|pf| pf.file == file_obj)
}

/// Create and activate a disk-backed paging file at NT path `name` with size
/// `[min_bytes, max_bytes]` (rounded up to 4 KiB pages).
pub fn create_paging_file(name: &[u16], min_bytes: u64, max_bytes: u64, priority: u32) -> NTSTATUS {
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
        requestor_mode: crate::svc::capture::PreviousMode::Kernel,
        kind: file::Kind::File,
    };
    let extra = file::Extra {
        file_attributes: 0x0006, // FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
        allocation_size: min_aligned as i64,
        location_flags: SL_OPEN_PAGING_FILE,
        ..file::Extra::default()
    };

    let (h, _res) = match file::open_as(&req, name, &extra) {
        Ok(pair) => pair,
        Err(st) => return st,
    };

    // SAFETY: `h` is a kernel handle opened above with `KERNEL_MODE`.
    let rq = unsafe { Requestor::kernel() };
    // Set explicit EndOfFile so paging writes across [0, min_aligned) succeed.
    let eof_bytes = (min_aligned as i64).to_le_bytes();
    match file::set_information(h, FILE_END_OF_FILE_INFORMATION, &eof_bytes) {
        Ok(res) if !nt_error(res.status) => {}
        Ok(res) => {
            let _ = handle::close_for(h, &rq);
            return res.status;
        }
        Err(err) => {
            let _ = handle::close_for(h, &rq);
            return match err {
                file::IoError::Refused(st) | file::IoError::Handle(st) => st,
                file::IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_UNSUCCESSFUL,
            };
        }
    }

    let (file_ob, _) =
        match handle::reference_typed::<FILE_OBJECT>(nk_ntabi::ob::Handle::from_u64(h), 0, &rq) {
            Ok(v) => v,
            Err(st) => {
                let _ = handle::close_for(h, &rq);
                return st;
            }
        };
    let mut state = PAGEFILES.lock();
    let pf_index = match state.pool.add_pagefile(min_pages, max_pages, priority) {
        Ok(idx) => idx,
        Err(e) => {
            drop(state);
            drop(file_ob);
            let _ = handle::close_for(h, &rq);
            return match e {
                PagefileError::TooManyFiles => STATUS_TOO_MANY_PAGING_FILES,
                _ => STATUS_INVALID_PARAMETER,
            };
        }
    };
    let file_ptr = file_ob.into_typed_raw();
    state.files[pf_index as usize] = Some(ActivePagefile {
        handle: h,
        file: file_ptr,
        name: name.to_vec(),
    });
    TOTAL_PAGEFILE_PAGES.store(state.pool.stats().total_pages, Ordering::Release);
    HAS_PAGEFILE.store(true, Ordering::Release);
    STATUS_SUCCESS
}

/// Allocate a contiguous run of `1..=max_count` swap slots:
/// `(pf_index, first_page_offset, count)`.
pub fn alloc_cluster(max_count: usize) -> Option<(u8, u32, usize)> {
    if !has_pagefile() {
        return None;
    }
    PAGEFILES.lock().pool.alloc_cluster(max_count)
}

/// Pin a swap slot for the duration of an in-flight disk page-in read so
/// concurrent decommit or swap-out cannot recycle it before PTE validation.
pub fn pin_slot(pf_index: u8, page_offset: u32) -> bool {
    if !has_pagefile() {
        return false;
    }
    PAGEFILES.lock().pool.pin_slot(pf_index, page_offset)
}

/// Release an in-flight pin acquired via [`pin_slot`].
pub fn unpin_slot(pf_index: u8, page_offset: u32) {
    if !has_pagefile() {
        return;
    }
    PAGEFILES.lock().pool.unpin_slot(pf_index, page_offset);
}

/// Free one swap slot previously allocated by [`alloc_cluster`].
pub fn free_slot(pf_index: u8, page_offset: u32) {
    if !has_pagefile() {
        return;
    }
    let _ = PAGEFILES.lock().pool.free_slot(pf_index, page_offset);
}

/// Obtain a referenced `FILE_OBJECT` pointer for `pf_index` (released by caller).
fn ref_pagefile_object(pf_index: u8) -> Option<*mut FILE_OBJECT> {
    let state = PAGEFILES.read();
    let pf = state.files.get(pf_index as usize)?.as_ref()?;
    // SAFETY: `pf.file` is kept alive while inside `PAGEFILES`.
    unsafe { object::reference(pf.file.cast()) };
    Some(pf.file)
}

/// Write a contiguous cluster of physical frames (`pfns`, length `1..=SWAP_WRITE_CLUSTER`)
/// to paging file `pf_index` starting at 4 KiB page `start_page` via synchronous
/// `IRP_PAGING_IO | IRP_NOCACHE`.
pub fn write_cluster(pf_index: u8, start_page: u32, pfns: &[u64]) -> NTSTATUS {
    if pfns.is_empty() || pfns.len() > SWAP_WRITE_CLUSTER || start_page == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(file_ptr) = ref_pagefile_object(pf_index) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut storage = MaybeUninit::<SwapMdl>::zeroed();
    let mdl = storage.as_mut_ptr().cast::<MDL>();
    let mut event = MaybeUninit::<KEVENT>::zeroed();
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let offset = u64::from(start_page) * PAGE_SIZE as u64;
    // SAFETY: stack-owned MDL with pinned PFN slots, stack-owned KEVENT/IOSB,
    // and referenced `file_ptr` held until completion.
    let status = unsafe {
        (*mdl).Size = (size_of::<MDL>() + pfns.len() * 8) as i16;
        (*mdl).MdlFlags = MDL_PAGES_LOCKED;
        (*mdl).StartVa = core::ptr::null_mut();
        (*mdl).ByteCount = (pfns.len() * PAGE_SIZE) as u32;
        let pages = mdl.add(1).cast::<u64>();
        for (i, &pfn) in pfns.iter().enumerate() {
            pages.add(i).write(pfn);
        }
        crate::ke::wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0);
        let sent = paging::synchronous_page_write(
            file_ptr,
            mdl,
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
            0,
        );
        if sent == STATUS_PENDING {
            crate::ke::wait::KeWaitForSingleObject(
                event.as_mut_ptr().cast(),
                0,
                0,
                0,
                core::ptr::null(),
            );
        }
        super::fault::unmap_system(mdl);
        object::dereference(file_ptr.cast());
        if nt_error(sent) && sent != STATUS_PENDING {
            sent
        } else if !nt_error(iosb.Status) && iosb.Information < pfns.len() * PAGE_SIZE {
            STATUS_IO_DEVICE_ERROR
        } else {
            iosb.Status
        }
    };
    if !nt_error(status) {
        PAGES_SWAPPED_OUT.fetch_add(pfns.len() as u64, Ordering::Relaxed);
    }
    status
}

/// Demand-read a single 4 KiB page from paging file `pf_index` at `page_offset`
/// into physical frame `pa` via synchronous `IRP_PAGING_IO | IRP_NOCACHE`.
pub fn read_page(pf_index: u8, page_offset: u32, pa: u64) -> NTSTATUS {
    if page_offset == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(file_ptr) = ref_pagefile_object(pf_index) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut storage = MaybeUninit::<SwapMdl>::zeroed();
    let mdl = storage.as_mut_ptr().cast::<MDL>();
    let mut event = MaybeUninit::<KEVENT>::zeroed();
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    let offset = u64::from(page_offset) * PAGE_SIZE as u64;
    // SAFETY: stack-owned MDL describing `pa`, referenced `file_ptr` held until completion.
    let status = unsafe {
        (*mdl).Size = (size_of::<MDL>() + 8) as i16;
        (*mdl).MdlFlags = MDL_PAGES_LOCKED | MDL_IO_PAGE_READ;
        (*mdl).StartVa = core::ptr::null_mut();
        (*mdl).ByteCount = PAGE_SIZE as u32;
        mdl.add(1).cast::<u64>().write(pa / PAGE_SIZE as u64);
        crate::ke::wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0);
        let sent = paging::page_read(
            file_ptr,
            mdl,
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
        );
        if sent == STATUS_PENDING {
            crate::ke::wait::KeWaitForSingleObject(
                event.as_mut_ptr().cast(),
                0,
                0,
                0,
                core::ptr::null(),
            );
        }
        super::fault::unmap_system(mdl);
        object::dereference(file_ptr.cast());
        if nt_error(sent) && sent != STATUS_PENDING {
            sent
        } else if !nt_error(iosb.Status) && iosb.Information < PAGE_SIZE {
            STATUS_IO_DEVICE_ERROR
        } else {
            iosb.Status
        }
    };
    if !nt_error(status) {
        PAGES_SWAPPED_IN.fetch_add(1, Ordering::Relaxed);
    }
    status
}

/// Close all idle paging files (for clean shutdown / test teardown).
#[allow(dead_code)]
pub fn close_idle_pagefiles() {
    let mut to_close = alloc::vec::Vec::new();
    {
        let mut state = PAGEFILES.lock();
        for idx in 0..MAX_PAGEFILES {
            if state.files[idx].is_some()
                && state.pool.remove_pagefile(idx as u8).is_ok()
                && let Some(pf) = state.files[idx].take()
            {
                to_close.push(pf);
            }
        }
        TOTAL_PAGEFILE_PAGES.store(state.pool.stats().total_pages, Ordering::Release);
        HAS_PAGEFILE.store(state.pool.has_pagefile(), Ordering::Release);
    }
    for pf in to_close {
        // SAFETY: `pf.file` and `pf.handle` are kernel-owned after removal.
        unsafe {
            let _ = (
                object::dereference(pf.file.cast()),
                handle::close_for(pf.handle, &Requestor::kernel()),
            );
        }
    }
}
