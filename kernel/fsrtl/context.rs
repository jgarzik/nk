//! Per-stream, per-file, and per-file-object filter contexts and the Filter
//! Manager call table (`FsRtl*Per*Context*`, `FsRtlRegisterFltMgrCalls`).

#![allow(non_snake_case)]

use super::free_pool;
pub(super) use crate::executive::pushlock::{PassiveRank, PushLock};
pub(super) use crate::memory::pool;
pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::fsrtl::{
    FSRTL_ADVANCED_FCB_HEADER, FSRTL_FLAG_ADVANCED_HEADER, FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS,
};
use nk_ntabi::ke::LIST_ENTRY;

const TAG_PFCTX: u32 = u32::from_le_bytes(*b"FsFc");

/// True when `header` is an advanced FCB header that supports filter contexts.
///
/// # Safety
/// `header` is null or a live `FSRTL_ADVANCED_FCB_HEADER`.
pub(super) unsafe fn stream_supported(header: *mut FSRTL_ADVANCED_FCB_HEADER) -> bool {
    if header.is_null() {
        return false;
    }
    // SAFETY: `header` is a non-null live `FSRTL_ADVANCED_FCB_HEADER`.
    let flags = unsafe { (*header).Common.Flags };
    // SAFETY: `header` is a non-null live `FSRTL_ADVANCED_FCB_HEADER`.
    let flags2 = unsafe { (*header).Common.Flags2 };
    flags & FSRTL_FLAG_ADVANCED_HEADER != 0 && flags2 & FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS != 0
}

pub(super) fn matches(ctx_owner: usize, ctx_inst: usize, owner: usize, inst: usize) -> bool {
    let owner_ok = owner == 0 || ctx_owner == owner;
    let inst_ok = inst == 0 || ctx_inst == inst;
    owner_ok && inst_ok
}

/// Intrusive `LIST_ENTRY` head wrapper protected by [`PerFileControl::state`].
#[repr(transparent)]
pub(super) struct PerFileList(pub(super) LIST_ENTRY);

// SAFETY: `PerFileList` is only accessed while holding `PerFileControl::state`.
unsafe impl Send for PerFileList {}
// SAFETY: shared readers (`FsRtlLookupPerFileContext`) only traverse links while
// holding `PerFileControl::state.read()`.
unsafe impl Sync for PerFileList {}

/// Internal per-file context list head hung on `FileContextSupportPointer`.
pub(super) struct PerFileControl {
    pub(super) state: PushLock<PerFileList>,
}

/// Lazily initialize the per-file context list head stored at `slot`.
///
/// # Safety
/// `slot` is a pointer-aligned `FileContextSupportPointer` slot.
pub(super) unsafe fn get_or_init_per_file(slot: *mut *mut c_void) -> Option<*mut PerFileControl> {
    // SAFETY: `slot` is a pointer-aligned `FileContextSupportPointer`.
    let atomic = unsafe { AtomicPtr::from_ptr(slot) };
    let existing = atomic.load(Ordering::Acquire);
    if !existing.is_null() {
        return Some(existing.cast());
    }
    let fresh = pool::PoolBlock::try_alloc_zeroed(size_of::<PerFileControl>(), TAG_PFCTX)
        .ok()?
        .into_raw()
        .cast::<PerFileControl>();
    // SAFETY: `fresh` is a newly allocated, aligned `PerFileControl`, uniquely owned until published.
    unsafe {
        fresh.write(PerFileControl {
            state: PushLock::ranked(
                PassiveRank::FsRtlContext,
                PerFileList(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                }),
            ),
        })
    };
    // SAFETY: `fresh` was just initialized and is uniquely owned before atomic publication.
    let state = unsafe { &mut (*fresh).state };
    let head = core::ptr::from_mut(&mut state.get_mut().0);
    // SAFETY: `head` points to the uniquely owned `LIST_ENTRY` inside `fresh`.
    unsafe {
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        })
    };
    match atomic.compare_exchange(
        core::ptr::null_mut(),
        fresh.cast(),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Some(fresh),
        Err(winner) => {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { free_pool(fresh.cast()) };
            Some(winner.cast())
        }
    }
}
