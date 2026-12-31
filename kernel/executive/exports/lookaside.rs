//! WDK driver DDI exports extracted from `kernel/executive/lookaside.rs`.

#![allow(non_snake_case)]

use super::super::lookaside::*;
use super::super::slist;
use crate::kcore::seh::{self, DriverFn, Guard};
use crate::lib::executive::lookaside::{self};
use core::ffi::c_void;
use nk_ntabi::ex::{
    ALLOCATE_FUNCTION, FREE_FUNCTION, GENERAL_LOOKASIDE, GENERAL_LOOKASIDE_POOL, LOOKASIDE_LIST_EX,
    NPAGED_LOOKASIDE_LIST, PAGED_LOOKASIDE_LIST,
};

/// [`ExInitializePagedLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializepagedlookasidelist).
/// `flags` are pool flag bits, which join the pool type; `depth` is
/// reserved and ignored.
///
/// # Safety
/// `list` points to writable storage for the list; `allocate` and
/// `free`, where given, are callable as their types say.
pub(crate) unsafe extern "C" fn ExInitializePagedLookasideList(
    list: *mut PAGED_LOOKASIDE_LIST,
    allocate: Option<ALLOCATE_FUNCTION>,
    free: Option<FREE_FUNCTION>,
    flags: u32,
    size: usize,
    tag: u32,
    _depth: u16,
) {
    let inner = list
        .wrapping_byte_add(core::mem::offset_of!(PAGED_LOOKASIDE_LIST, L))
        .cast::<GENERAL_LOOKASIDE>();
    // SAFETY: caller guarantees `list` points to writable `PAGED_LOOKASIDE_LIST` storage.
    unsafe {
        initialize(inner, allocate, free, lookaside::paged(flags, size, tag));
    }
}

/// [`ExInitializeNPagedLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializenpagedlookasidelist).
///
/// # Safety
/// As `ExInitializePagedLookasideList`.
pub(crate) unsafe extern "C" fn ExInitializeNPagedLookasideList(
    list: *mut NPAGED_LOOKASIDE_LIST,
    allocate: Option<ALLOCATE_FUNCTION>,
    free: Option<FREE_FUNCTION>,
    flags: u32,
    size: usize,
    tag: u32,
    _depth: u16,
) {
    let inner = list
        .wrapping_byte_add(core::mem::offset_of!(NPAGED_LOOKASIDE_LIST, L))
        .cast::<GENERAL_LOOKASIDE>();
    // SAFETY: caller guarantees `list` points to writable `NPAGED_LOOKASIDE_LIST` storage.
    unsafe {
        initialize(inner, allocate, free, lookaside::npaged(flags, size, tag));
    }
}

/// [`ExDeletePagedLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletepagedlookasidelist).
///
/// # Safety
/// `list` was initialised by `ExInitializePagedLookasideList` and no
/// thread uses it any more.
pub(crate) unsafe extern "C" fn ExDeletePagedLookasideList(list: *mut PAGED_LOOKASIDE_LIST) {
    let inner = list
        .wrapping_byte_add(core::mem::offset_of!(PAGED_LOOKASIDE_LIST, L))
        .cast::<GENERAL_LOOKASIDE>();
    // SAFETY: caller guarantees `list` is an initialized `PAGED_LOOKASIDE_LIST` with no concurrent users.
    unsafe { delete(inner) }
}

/// [`ExDeleteNPagedLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletenpagedlookasidelist).
///
/// # Safety
/// `list` was initialised by `ExInitializeNPagedLookasideList` and no
/// thread uses it any more.
pub(crate) unsafe extern "C" fn ExDeleteNPagedLookasideList(list: *mut NPAGED_LOOKASIDE_LIST) {
    let inner = list
        .wrapping_byte_add(core::mem::offset_of!(NPAGED_LOOKASIDE_LIST, L))
        .cast::<GENERAL_LOOKASIDE>();
    // SAFETY: caller guarantees `list` is an initialized `NPAGED_LOOKASIDE_LIST` with no concurrent users.
    unsafe { delete(inner) }
}

/// [`ExInitializeLookasideListEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializelookasidelistex):
/// as the paged and non-paged forms, with the pool type given, flags
/// that join it, an optional maximum depth, and routines that take the
/// list too. Argument validation follows WDK rules
/// (`crate::lib::executive::lookaside::ex`): `STATUS_INVALID_PARAMETER_4`,
/// `_5`, or `_8` for the parameter that is wrong (exact parameter-index
/// statuses inferred; see `doc/BUGS.md`). The default routines are
/// the pool's, which ignore the list.
///
/// # Safety
/// As `ExInitializePagedLookasideList`; the routines, where given, take
/// the arguments above.
pub(crate) unsafe extern "C" fn ExInitializeLookasideListEx(
    list: *mut LOOKASIDE_LIST_EX,
    allocate: *const c_void,
    free: *const c_void,
    pool_type: u32,
    flags: u32,
    size: usize,
    tag: u32,
    depth: u16,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    let fields = match lookaside::ex(pool_type, flags, size, tag, depth) {
        Ok(fields) => fields,
        Err(lookaside::BadParameter(4)) => return STATUS_INVALID_PARAMETER_4,
        Err(lookaside::BadParameter(5)) => return STATUS_INVALID_PARAMETER_5,
        Err(_) => return STATUS_INVALID_PARAMETER_8,
    };
    let pool_list = list
        .wrapping_byte_add(core::mem::offset_of!(LOOKASIDE_LIST_EX, L))
        .cast::<GENERAL_LOOKASIDE_POOL>();
    // SAFETY: caller guarantees `list` points to writable `LOOKASIDE_LIST_EX` storage;
    // only the 0x60-byte `L` member is written.
    unsafe { initialize_pool(pool_list, None, None, fields) };
    if !allocate.is_null() {
        let alloc_slot = pool_list
            .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Allocate))
            .cast::<*const c_void>();
        // SAFETY: `pool_list` is writable and caller guarantees `allocate` is a valid `ALLOCATE_FUNCTION_EX`.
        unsafe { alloc_slot.write(allocate) };
    }
    if !free.is_null() {
        let free_slot = pool_list
            .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Free))
            .cast::<*const c_void>();
        // SAFETY: `pool_list` is writable and caller guarantees `free` is a valid `FREE_FUNCTION_EX`.
        unsafe { free_slot.write(free) };
    }
    STATUS_SUCCESS
}

/// [`ExDeleteLookasideListEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletelookasidelistex):
/// hand every block the list keeps to its `FreeEx` routine.
///
/// # Safety
/// `list` was initialised by `ExInitializeLookasideListEx` and no thread
/// uses it any more.
pub(crate) unsafe extern "C" fn ExDeleteLookasideListEx(list: *mut LOOKASIDE_LIST_EX) {
    use seh::DriverCall;
    type FreeEx = unsafe extern "C" fn(*mut c_void, *mut LOOKASIDE_LIST_EX);
    let free_slot = list
        .wrapping_byte_add(
            core::mem::offset_of!(LOOKASIDE_LIST_EX, L)
                + core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Free),
        )
        .cast::<DriverFn<FREE_FUNCTION>>();
    // SAFETY: caller guarantees `list` was initialized by `ExInitializeLookasideListEx`.
    let free_addr = unsafe { free_slot.read() }.addr().unwrap_or(0);
    // SAFETY: `LOOKASIDE_LIST_EX::L.Free` holds a 2-argument `FREE_FUNCTION_EX`.
    let free = unsafe { seh::driver_fn_from_addr::<FreeEx>(free_addr) };
    let head_ptr = list
        .wrapping_byte_add(
            core::mem::offset_of!(LOOKASIDE_LIST_EX, L)
                + core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, ListHead),
        )
        .cast::<nk_ntabi::ex::SLIST_HEADER>();
    // SAFETY: caller guarantees `list` is an initialized `LOOKASIDE_LIST_EX` with no concurrent users.
    let mut entry = slist::flush(unsafe { &*head_ptr });
    while !entry.is_null() {
        // SAFETY: `entry` was popped exclusively from `list`'s flushed SList.
        let next = unsafe { (*entry).Next.load(core::sync::atomic::Ordering::Relaxed) };
        // SAFETY: `free` is the list's registered `FREE_FUNCTION_EX`.
        let _ = unsafe { free.call((entry.cast(), list), &Guard::Nothing) };
        entry = next;
    }
}
