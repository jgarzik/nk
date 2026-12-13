//! WDK driver DDI exports extracted from `kernel/cache/mod.rs`.

#![allow(non_snake_case)]

use super::super::*;
use crate::kcore::seh::{self, Guard};
use nk_ntabi::io::{FILE_OBJECT, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// [`CcSetLogHandleForFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetloghandleforfileex):
/// associate a volume log handle and WAL `FlushToLsn` callback with a cached stream.
///
/// # Safety
/// `file` is a cached `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn CcSetLogHandleForFileEx(
    file: *mut FILE_OBJECT,
    log_handle: *mut core::ffi::c_void,
    flush_to_lsn: Option<FlushToLsnCallback>,
    query_log_flags: u32,
    _flags: u32,
) {
    if file.is_null() {
        return;
    }
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcSetLogHandleForFileEx`.
    let scm_ptr = unsafe { scm_of(file) };
    // SAFETY: the caller keeps `file` cached for the duration of `CcSetLogHandleForFileEx`.
    let Some(scm) = (unsafe { scm_ptr.as_ref() }) else {
        return;
    };
    let mut m = MASTER.lock();
    scm.log_handle.set(&mut m, log_handle);
    scm.flush_to_lsn.set(&mut m, flush_to_lsn);
    scm.query_log_flags.set(&mut m, query_log_flags);
}

/// [`CcGetDirtyPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccgetdirtypages):
/// enumerate every dirty BCB belonging to streams bound to `log_handle`,
/// invoking `callback` for each and returning the minimum oldest LSN (or 0).
///
/// # Safety
/// `callback` is callable with the 7 `PDIRTY_PAGE_ROUTINE` arguments.
pub(crate) unsafe extern "C" fn CcGetDirtyPages(
    log_handle: *mut core::ffi::c_void,
    callback: Option<DirtyPageRoutine>,
    context1: *mut core::ffi::c_void,
    context2: *mut core::ffi::c_void,
) -> i64 {
    // Snapshot referenced `Scm`s matching `log_handle` under `MASTER` without
    // allocating from the pool (`Rank::Pool`) while holding `MASTER` (`Rank::CcMaster`).
    let mut matching: alloc::vec::Vec<ScmRef> = alloc::vec::Vec::new();
    loop {
        let needed = {
            let mut m = MASTER.lock();
            let mut count = 0usize;
            let mut cur = m.head;
            while !cur.is_null() {
                // SAFETY: all maps on `MASTER`'s list are live under `MASTER`.
                let scm = unsafe { &*cur };
                if (scm.flags.get(&m) & flag::BEING_DELETED) == 0
                    && scm.log_handle.read(&m) == log_handle
                {
                    count += 1;
                }
                cur = scm.next.read(&m);
            }
            if count <= matching.capacity() {
                let mut cur = m.head;
                while !cur.is_null() {
                    // SAFETY: all maps on `MASTER`'s list are live under `MASTER`.
                    let scm = unsafe { &*cur };
                    if (scm.flags.get(&m) & flag::BEING_DELETED) == 0
                        && scm.log_handle.read(&m) == log_handle
                    {
                        matching.push(ScmRef::from_locked(scm, &mut m));
                    }
                    cur = scm.next.read(&m);
                }
                0
            } else {
                count
            }
        };
        if needed == 0 {
            break;
        }
        matching.reserve(needed - matching.len());
    }

    struct DirtyPageCall {
        cb: DirtyPageRoutine,
        fo: *mut FILE_OBJECT,
        off: i64,
        len: u32,
        old_lsn: i64,
        new_lsn: i64,
        context1: *mut core::ffi::c_void,
        context2: *mut core::ffi::c_void,
    }

    /// # Safety
    /// `call` points to a live `DirtyPageCall` on `CcGetDirtyPages`'s stack.
    unsafe extern "C" fn invoke_dirty_page(call: *const DirtyPageCall) {
        // SAFETY: `call` points to a live `DirtyPageCall` on `CcGetDirtyPages`'s stack.
        let c = unsafe { &*call };
        // SAFETY: caller-supplied 7-argument `PDIRTY_PAGE_ROUTINE` invoked under `seh::call`.
        unsafe {
            (c.cb)(
                c.fo,
                &raw const c.off,
                c.len,
                &raw const c.old_lsn,
                &raw const c.new_lsn,
                c.context1,
                c.context2,
            );
        }
    }

    seh::drop_on_unwind(
        (
            matching,
            core::cell::RefCell::new(alloc::vec::Vec::<(i64, u32, i64, i64)>::new()),
        ),
        |(list, entries)| {
            let mut oldest_overall: i64 = 0;
            for scm_ref in list.iter() {
                let scm = scm_ref.as_ref();
                let fo = scm.file_object.peek_acquire();
                {
                    let mut entries = entries.borrow_mut();
                    entries.clear();
                    scm.with_bcbs(|bcbs, _| {
                        for &slot in bcbs.iter() {
                            // SAFETY: BCBs on list are live under `bcb_lock`.
                            let b = unsafe { &*slot.as_ptr() };
                            let d = DIRTY.lock();
                            if b.dirty.get(&d) {
                                let old = b.oldest_lsn.read(&d);
                                let new = b.newest_lsn.read(&d);
                                drop(d);
                                entries.push((b.file_offset().as_i64(), b.byte_length(), old, new));
                            }
                        }
                    });
                }
                let count = entries.borrow().len();
                for idx in 0..count {
                    let (off, len, old_lsn, new_lsn) = entries.borrow()[idx];
                    if old_lsn != 0 && (oldest_overall == 0 || old_lsn < oldest_overall) {
                        oldest_overall = old_lsn;
                    }
                    if let Some(cb) = callback {
                        let call = DirtyPageCall {
                            cb,
                            fo,
                            off,
                            len,
                            old_lsn,
                            new_lsn,
                            context1,
                            context2,
                        };
                        // SAFETY: `invoke_dirty_page` calls the 7-arg `PDIRTY_PAGE_ROUTINE`
                        // outside locks through `seh::call`.
                        unsafe {
                            seh::call(
                                invoke_dirty_page as *const () as usize,
                                [(&raw const call).addr(), 0, 0, 0],
                                &Guard::Nothing,
                            );
                        }
                    }
                }
            }
            oldest_overall
        },
    )
}

/// [`CcIsThereDirtyLoggedPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccistheredirtyloggedpages):
/// report whether any cached stream bound to `log_handle` has dirty pages,
/// optionally writing the total count to `*number_of_dirty_pages`.
///
/// # Safety
/// `number_of_dirty_pages` is null or writable.
pub(crate) unsafe extern "C" fn CcIsThereDirtyLoggedPages(
    log_handle: *mut core::ffi::c_void,
    number_of_dirty_pages: *mut u32,
) -> u8 {
    let total = dirty_logged_pages(log_handle.addr());
    if !number_of_dirty_pages.is_null() {
        let count = u32::try_from(total).unwrap_or(u32::MAX);
        // SAFETY: per caller contract.
        unsafe { number_of_dirty_pages.write_unaligned(count) };
    }
    u8::from(total > 0)
}

/// `CcSetLoggedDataThreshold`: set dirty-page threshold for `log_handle` and
/// schedule a lazy-writer scan if logged dirty pages already exceed it.
///
/// # Safety
/// `log_handle` is null or a valid cache-manager log handle per the WDK contract.
pub(crate) unsafe extern "C" fn CcSetLoggedDataThreshold(
    log_handle: *mut core::ffi::c_void,
    dirty_page_threshold: u32,
) {
    let dirty_now = u32::try_from(dirty_logged_pages(log_handle.addr())).unwrap_or(u32::MAX);
    if dirty_page_threshold != 0 && dirty_now >= dirty_page_threshold {
        lazy::schedule_scan();
    }
}

/// `CcGetCachedDirtyPageCountForFile`: return dirty page count for `sop`, or
/// `u32::MAX` (`-1`) if not cached (matches Win10 `ntoskrnl.exe`).
///
/// # Safety
/// `sop` is null or a valid `SECTION_OBJECT_POINTERS`.
pub(crate) unsafe extern "C" fn CcGetCachedDirtyPageCountForFile(
    sop: *const SECTION_OBJECT_POINTERS,
) -> u32 {
    if sop.is_null() {
        return u32::MAX;
    }
    let _m = MASTER.lock();
    // SAFETY: per caller contract.
    let scm_ptr = unsafe { (*sop).SharedCacheMap }.cast::<Scm>();
    if scm_ptr.is_null() {
        return u32::MAX;
    }
    let d = DIRTY.lock();
    // SAFETY: `SharedCacheMap` is live under `MASTER`.
    let dirty = unsafe { (*scm_ptr).dirty_pages.get(&d) };
    u32::try_from(dirty).unwrap_or(u32::MAX)
}

/// `CcSetParallelFlushFile`: opt a cached stream in or out of parallel flushing.
/// NK flushes streams serially.
///
/// # Safety
/// `file` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn CcSetParallelFlushFile(_file: *mut FILE_OBJECT, _enable: u8) {}

/// `CcIsCacheManagerCallbackNeeded`: true iff `status == STATUS_CACHE_MANAGER_CALLBACK_NEEDED`
/// (`0xC000A008`), matching Win10 `ntoskrnl.exe`.
pub(crate) extern "C" fn CcIsCacheManagerCallbackNeeded(status: NTSTATUS) -> u8 {
    u8::from(status == STATUS_CACHE_MANAGER_CALLBACK_NEEDED)
}

/// `CcErrorCallbackRoutine`: cache manager error callback entry (`STATUS_SUCCESS`).
pub(crate) extern "C" fn CcErrorCallbackRoutine(
    _error_context: *mut core::ffi::c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}
