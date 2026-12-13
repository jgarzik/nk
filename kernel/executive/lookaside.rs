//! Lookaside lists: caches of freed blocks of one size.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-lookaside-lists>
//!
//! Allocating from a list and freeing to it are code from the WDK's
//! headers, compiled into the driver: it pops and pushes `ListHead`,
//! counts in the structure, and on a miss calls the structure's
//! `Allocate` or `Free` routine itself. The kernel's part is to fill
//! the structure in (`nk_executive::lookaside` says with what) and, when the
//! list is deleted, to hand every block it still keeps to `Free`.
//!
//! `Allocate` and `Free` are therefore always callable: the driver's
//! own routines, or the pool's (`ExAllocatePoolWithTag`, `ExFreePool`).
//!
//! Windows links every list into one of two system-wide lists through
//! `ListEntry` and a periodic scan adjusts `Depth` from the miss counts.
//! NK has no scan: `ListEntry` is a list of the one entry, and `Depth`
//! stays as initialised.

#![allow(non_snake_case)]

use super::slist;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
#[cfg(feature = "selftest")]
use crate::memory::pool;
use core::ffi::c_void;
use nk_executive::lookaside::{self, Fields};
use nk_ntabi::ex::{
    ALLOCATE_FUNCTION, FREE_FUNCTION, GENERAL_LOOKASIDE, GENERAL_LOOKASIDE_POOL, LOOKASIDE_LIST_EX,
    NPAGED_LOOKASIDE_LIST, PAGED_LOOKASIDE_LIST,
};
use nk_ntabi::ke::LIST_ENTRY;

/// Fill in a lookaside pool block (`0x60` bytes) that keeps nothing yet.
///
/// # Safety
/// `list` points to writable storage for a `GENERAL_LOOKASIDE_POOL` nothing
/// else is using; the routines, where given, are callable as their types say.
unsafe fn initialize_pool(
    list: *mut GENERAL_LOOKASIDE_POOL,
    allocate: Option<ALLOCATE_FUNCTION>,
    free: Option<FREE_FUNCTION>,
    fields: Fields,
) {
    // SAFETY: caller guarantees `list` is writable `GENERAL_LOOKASIDE_POOL` storage.
    // Only the `0x60`-byte prefix is zeroed so callers embedding context fields
    // immediately after `LOOKASIDE_LIST_EX` (at `+0x60`) are never clobbered.
    unsafe {
        list.cast::<u8>()
            .write_bytes(0, size_of::<GENERAL_LOOKASIDE_POOL>());
    }
    let depth_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Depth))
        .cast::<u16>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { depth_slot.write(fields.depth) };
    let max_depth_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, MaximumDepth))
        .cast::<u16>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { max_depth_slot.write(fields.maximum_depth) };
    let type_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Type))
        .cast::<u32>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { type_slot.write(fields.pool_type) };
    let tag_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Tag))
        .cast::<u32>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { tag_slot.write(fields.tag) };
    let size_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Size))
        .cast::<u32>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { size_slot.write(fields.size) };
    let alloc_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Allocate))
        .cast::<DriverFn<ALLOCATE_FUNCTION>>();
    #[allow(deprecated)]
    let alloc_fn =
        DriverFn::some(allocate.unwrap_or(crate::memory::exports::ExAllocatePoolWithTag));
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { alloc_slot.write(alloc_fn) };
    let free_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, Free))
        .cast::<DriverFn<FREE_FUNCTION>>();
    #[allow(deprecated)]
    let free_fn = DriverFn::some(free.unwrap_or(crate::memory::exports::ExFreePool));
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe { free_slot.write(free_fn) };
    let entry = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE_POOL, ListEntry))
        .cast::<LIST_ENTRY>();
    // SAFETY: `list` is exclusively owned writable `GENERAL_LOOKASIDE_POOL` storage.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: entry,
            Blink: entry,
        });
    }
}

/// Fill in a `GENERAL_LOOKASIDE` (`0x80` bytes) that keeps nothing yet.
///
/// # Safety
/// `list` points to writable storage for a `GENERAL_LOOKASIDE` nothing
/// else is using; the routines, where given, are callable as their
/// types say.
pub(crate) unsafe fn initialize(
    list: *mut GENERAL_LOOKASIDE,
    allocate: Option<ALLOCATE_FUNCTION>,
    free: Option<FREE_FUNCTION>,
    fields: Fields,
) {
    // SAFETY: caller guarantees `list` is writable `GENERAL_LOOKASIDE` storage.
    unsafe {
        list.cast::<u8>()
            .write_bytes(0, size_of::<GENERAL_LOOKASIDE>());
    }
    // SAFETY: `GENERAL_LOOKASIDE` has identical fields in its first `0x60`
    // bytes to `GENERAL_LOOKASIDE_POOL`, followed by 32 bytes of alignment padding.
    unsafe {
        initialize_pool(
            list.cast::<GENERAL_LOOKASIDE_POOL>(),
            allocate,
            free,
            fields,
        );
    }
}

/// Hand every block the list keeps to its `Free` routine.
///
/// # Safety
/// `list` points to an initialised `GENERAL_LOOKASIDE` that no thread
/// allocates from or frees to any more.
pub(crate) unsafe fn delete(list: *mut GENERAL_LOOKASIDE) {
    // Use field-offset pointers rather than `(*list)` because drivers may pass
    // 16-byte-aligned pool blocks for `#[repr(C, align(64))] GENERAL_LOOKASIDE`.
    let free_slot = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, Free))
        .cast::<DriverFn<FREE_FUNCTION>>();
    // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE` with no concurrent users.
    let free = unsafe { free_slot.read() };
    if free.is_none() {
        crate::debug::bugcheck(format_args!(
            "a lookaside list at {list:p} was deleted with no Free routine: \
             it was never initialised"
        ));
    }
    let head_ptr = list
        .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, ListHead))
        .cast::<nk_ntabi::ex::SLIST_HEADER>();
    // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE` with no concurrent users.
    let mut entry = slist::flush(unsafe { &*head_ptr });
    // A routine of the driver's that raises is unwound through this
    // frame, which then owes nothing: the blocks not yet handed
    // over stay with nobody, as the driver chose.
    while !entry.is_null() {
        // SAFETY: `entry` was popped exclusively from `list`'s flushed SList.
        let next = unsafe { (*entry).Next.load(core::sync::atomic::Ordering::Relaxed) };
        // SAFETY: `free` is the list's registered `FREE_FUNCTION` and `entry` came from it.
        let _ = unsafe { free.call((entry.cast(),), &Guard::Nothing) };
        entry = next;
    }
}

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
/// list too. Arguments are checked as the pinned kernel checks them
/// (`nk_executive::lookaside::ex`): `STATUS_INVALID_PARAMETER_4`, `_5` or `_8`
/// for the one that is wrong. The default routines are the pool's,
/// which ignore the list.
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

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    use crate::test::Slot;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    const TAG: u32 = u32::from_le_bytes(*b"NNkl");

    static PAGED: Slot<PAGED_LOOKASIDE_LIST> = Slot::new();
    static NPAGED: Slot<NPAGED_LOOKASIDE_LIST> = Slot::new();

    /// What the header's `ExAllocateFrom...LookasideList` compiles to.
    ///
    /// # Safety
    /// `list` points to an initialised list.
    unsafe fn allocate_from(list: *mut GENERAL_LOOKASIDE) -> *mut c_void {
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        unsafe { (*list).TotalAllocates += 1 };
        let head = list
            .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, ListHead))
            .cast();
        // SAFETY: `head` is the initialized `SLIST_HEADER` inside `list`.
        let entry = unsafe { slist::ExpInterlockedPopEntrySList(head) };
        if !entry.is_null() {
            return entry.cast();
        }
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        unsafe { (*list).AllocateMisses += 1 };
        use seh::DriverCall;
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let allocate = unsafe { (*list).Allocate };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let pool_type = unsafe { (*list).Type };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let size = unsafe { (*list).Size } as usize;
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let tag = unsafe { (*list).Tag };
        // SAFETY: `allocate` is the list's registered `ALLOCATE_FUNCTION`.
        unsafe { allocate.call((pool_type, size, tag), &Guard::Nothing) }
            .unwrap_or(core::ptr::null_mut())
    }

    /// What the header's `ExFreeTo...LookasideList` compiles to.
    ///
    /// # Safety
    /// `list` points to an initialised list and `block` came from it.
    unsafe fn free_to(list: *mut GENERAL_LOOKASIDE, block: *mut c_void) {
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        unsafe { (*list).TotalFrees += 1 };
        let head = list
            .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, ListHead))
            .cast();
        // SAFETY: `head` is the initialized `SLIST_HEADER` inside `list`.
        let cur_depth = unsafe { slist::ExQueryDepthSList(head) };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let max_depth = unsafe { (*list).Depth };
        if cur_depth >= max_depth {
            // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
            unsafe { (*list).FreeMisses += 1 };
            use seh::DriverCall;
            // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
            let free = unsafe { (*list).Free };
            // SAFETY: `free` is the list's registered `FREE_FUNCTION` and `block` came from it.
            let _ = unsafe { free.call((block,), &Guard::Nothing) };
        } else {
            // SAFETY: `head` is a live `SLIST_HEADER` and `block` is a 16-byte aligned unlinked block.
            unsafe { slist::ExpInterlockedPushEntrySList(head, block.cast()) };
        }
    }

    /// `Size`, `Tag`, `Type`, `Depth`, `MaximumDepth`.
    ///
    /// # Safety
    /// `list` points to an initialised list.
    unsafe fn fields_of(list: *mut GENERAL_LOOKASIDE) -> (u32, u32, u32, u16, u16) {
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let size = unsafe { (*list).Size };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let tag = unsafe { (*list).Tag };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let pool_type = unsafe { (*list).Type };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let depth = unsafe { (*list).Depth };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let max_depth = unsafe { (*list).MaximumDepth };
        (size, tag, pool_type, depth, max_depth)
    }

    /// `TotalAllocates`, `AllocateMisses`, `TotalFrees`, `FreeMisses`, and
    /// how many blocks the list keeps.
    ///
    /// # Safety
    /// `list` points to an initialised list.
    unsafe fn counts_of(list: *mut GENERAL_LOOKASIDE) -> (u32, u32, u32, u32, u16) {
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let total_allocs = unsafe { (*list).TotalAllocates };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let alloc_misses = unsafe { (*list).AllocateMisses };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let total_frees = unsafe { (*list).TotalFrees };
        // SAFETY: caller guarantees `list` is an initialized `GENERAL_LOOKASIDE`.
        let free_misses = unsafe { (*list).FreeMisses };
        let head = list
            .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, ListHead))
            .cast();
        // SAFETY: `head` is the initialized `SLIST_HEADER` inside `list`.
        let depth = unsafe { slist::ExQueryDepthSList(head) };
        (total_allocs, alloc_misses, total_frees, free_misses, depth)
    }

    /// Storage full of something that is not zero: what initialising must
    /// overwrite.
    fn dirty<T>(slot: &Slot<T>) -> *mut T {
        // SAFETY: static storage nobody else is using.
        unsafe { slot.ptr().cast::<u8>().write_bytes(0xEE, size_of::<T>()) };
        slot.ptr()
    }

    /// Initialising writes the fields the driver's in-line code reads, from
    /// the arguments, and routines to call even where the driver gave none.
    pub(crate) fn fields_test() -> Result<(), &'static str> {
        let paged = dirty(&PAGED);
        // SAFETY: `PAGED` is static test storage exclusively used by this thread.
        unsafe { ExInitializePagedLookasideList(paged, None, None, 0, 64, TAG, 0) };
        let list = paged
            .wrapping_byte_add(core::mem::offset_of!(PAGED_LOOKASIDE_LIST, L))
            .cast::<GENERAL_LOOKASIDE>();
        // SAFETY: `list` was just initialized by `ExInitializePagedLookasideList`.
        if unsafe { fields_of(list) } != (64, TAG, 1, 4, 256) {
            return Err("a paged list's size, tag, type or depths are not as initialised");
        }
        // SAFETY: `list` is initialized and uncontended.
        if unsafe { counts_of(list) } != (0, 0, 0, 0, 0) {
            return Err("a new list's counters are not zero, or it is not empty");
        }
        // SAFETY: `list` is initialized and uncontended.
        let alloc_none = unsafe { (*list).Allocate }.is_none();
        // SAFETY: `list` is initialized and uncontended.
        let free_none = unsafe { (*list).Free }.is_none();
        if alloc_none || free_none {
            return Err("a list initialised without routines has none to call");
        }
        // SAFETY: `paged` was initialized above and has no concurrent users.
        unsafe { ExDeletePagedLookasideList(paged) };

        // A pool flag joins the type; the size is kept as given; the
        // depth argument is ignored.
        let paged = dirty(&PAGED);
        // SAFETY: `PAGED` is static test storage exclusively used by this thread.
        unsafe { ExInitializePagedLookasideList(paged, None, None, 16, 24, TAG, 100) };
        let paged_l = paged
            .wrapping_byte_add(core::mem::offset_of!(PAGED_LOOKASIDE_LIST, L))
            .cast::<GENERAL_LOOKASIDE>();
        // SAFETY: `paged_l` was just initialized above.
        if unsafe { fields_of(paged_l) } != (24, TAG, 0x11, 4, 256) {
            return Err("a pool flag, an odd size or a depth argument was not handled");
        }
        // SAFETY: `paged` was initialized above and has no concurrent users.
        unsafe { ExDeletePagedLookasideList(paged) };

        let npaged = dirty(&NPAGED);
        // SAFETY: `NPAGED` is static test storage exclusively used by this thread.
        unsafe { ExInitializeNPagedLookasideList(npaged, None, None, 0x200, 48, TAG, 0) };
        let npaged_l = npaged
            .wrapping_byte_add(core::mem::offset_of!(NPAGED_LOOKASIDE_LIST, L))
            .cast::<GENERAL_LOOKASIDE>();
        // SAFETY: `npaged_l` was just initialized above.
        if unsafe { fields_of(npaged_l) } != (48, TAG, 0x200, 4, 256) {
            return Err("a non-paged list's fields are not as initialised");
        }
        // SAFETY: `npaged` was initialized above and has no concurrent users.
        unsafe { ExDeleteNPagedLookasideList(npaged) };
        Ok(())
    }

    /// A driver's in-line allocate and free against a list with the pool's
    /// routines: a freed block is kept and handed out again, up to `Depth`
    /// blocks, and deleting the list gives the pool every block back.
    /// Returns the blocks the list kept at its fullest.
    pub(crate) fn cache_test() -> Result<u16, &'static str> {
        let before = pool::usage();
        let kept = {
            let paged = dirty(&PAGED);
            // SAFETY: `PAGED` is static test storage exclusively used by this thread.
            unsafe { ExInitializePagedLookasideList(paged, None, None, 0, 64, TAG, 0) };
            let list = paged
                .wrapping_byte_add(core::mem::offset_of!(PAGED_LOOKASIDE_LIST, L))
                .cast::<GENERAL_LOOKASIDE>();
            // SAFETY: `list` was initialized above.
            let block = unsafe { allocate_from(list) };
            // SAFETY: `list` is initialized and uncontended.
            if block.is_null() || unsafe { counts_of(list) } != (1, 1, 0, 0, 0) {
                return Err("the first allocation did not miss and allocate");
            }
            // SAFETY: `block` is a freshly allocated 64-byte pool block.
            unsafe { block.cast::<u8>().write_bytes(0x5A, 64) };
            // SAFETY: `block` came from `list`.
            unsafe { free_to(list, block) };
            // SAFETY: `list` is initialized and uncontended.
            if unsafe { counts_of(list) } != (1, 1, 1, 0, 1) {
                return Err("a freed block was not kept");
            }
            // SAFETY: `list` is initialized and uncontended.
            let again = unsafe { allocate_from(list) };
            // SAFETY: `list` is initialized and uncontended.
            if again != block || unsafe { counts_of(list) } != (2, 1, 1, 0, 0) {
                return Err("the kept block was not handed out again");
            }
            // SAFETY: `again` came from `list`.
            unsafe { free_to(list, again) };
            let mut blocks = [core::ptr::null_mut(); 6];
            for slot in &mut blocks {
                // SAFETY: `list` is initialized and uncontended.
                *slot = unsafe { allocate_from(list) };
                if slot.is_null() {
                    return Err("an allocation failed");
                }
            }
            for block in blocks {
                // SAFETY: each `block` came from `list`.
                unsafe { free_to(list, block) };
            }
            // SAFETY: `list` is initialized and uncontended.
            let counts = unsafe { counts_of(list) };
            if counts != (8, 6, 8, 2, 4) {
                return Err("six blocks in and out did not leave four kept and two freed");
            }
            // SAFETY: `paged` was initialized above and has no concurrent users.
            unsafe { ExDeletePagedLookasideList(paged) };
            let head = list
                .wrapping_byte_add(core::mem::offset_of!(GENERAL_LOOKASIDE, ListHead))
                .cast();
            // SAFETY: `head` is the `SLIST_HEADER` of `list`.
            if unsafe { slist::ExQueryDepthSList(head) } != 0 {
                return Err("a deleted list still keeps blocks");
            }
            counts.4
        };
        if pool::usage() != before {
            return Err("deleting the list did not give its blocks back to the pool");
        }
        Ok(kept)
    }

    static ALLOCATED: AtomicU32 = AtomicU32::new(0);
    static FREED: AtomicU32 = AtomicU32::new(0);
    /// The arguments of the last call of the list's own allocate routine.
    static ASKED_TYPE: AtomicU32 = AtomicU32::new(0);
    static ASKED_SIZE: AtomicUsize = AtomicUsize::new(0);
    static ASKED_TAG: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// Called as a list's allocate routine.
    unsafe extern "C" fn own_allocate(pool_type: u32, size: usize, tag: u32) -> *mut c_void {
        ALLOCATED.fetch_add(1, Ordering::AcqRel);
        ASKED_TYPE.store(pool_type, Ordering::Release);
        ASKED_SIZE.store(size, Ordering::Release);
        ASKED_TAG.store(tag, Ordering::Release);
        pool::PoolBlock::try_alloc_with_tag(pool_type, size, tag)
            .map_or(core::ptr::null_mut(), |b| b.into_raw().cast())
    }

    /// # Safety
    /// Called as a list's free routine, with a block `own_allocate` made.
    unsafe extern "C" fn own_free(block: *mut c_void) {
        FREED.fetch_add(1, Ordering::AcqRel);
        // SAFETY: per the contract.
        drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
    }

    /// A list with routines of the driver's own: a miss calls its allocate
    /// routine with the list's type, size and tag, and deleting the list
    /// calls its free routine for each block kept. Returns the calls made.
    pub(crate) fn routines_test() -> Result<u32, &'static str> {
        let before = pool::usage();
        ALLOCATED.store(0, Ordering::Release);
        FREED.store(0, Ordering::Release);
        let npaged = dirty(&NPAGED);
        // SAFETY: `NPAGED` is static test storage and `own_allocate`/`own_free` match the ABI.
        unsafe {
            ExInitializeNPagedLookasideList(
                npaged,
                Some(own_allocate),
                Some(own_free),
                0,
                48,
                TAG,
                0,
            );
        }
        let list = npaged
            .wrapping_byte_add(core::mem::offset_of!(NPAGED_LOOKASIDE_LIST, L))
            .cast::<GENERAL_LOOKASIDE>();
        // SAFETY: `list` was just initialized above.
        let block = unsafe { allocate_from(list) };
        let asked = (
            ALLOCATED.load(Ordering::Acquire),
            ASKED_TYPE.load(Ordering::Acquire),
            ASKED_SIZE.load(Ordering::Acquire),
            ASKED_TAG.load(Ordering::Acquire),
        );
        if block.is_null() || asked != (1, 0, 48, TAG) {
            return Err("a miss did not call the list's allocate routine with its type, size, tag");
        }
        // SAFETY: `block` came from `list`.
        unsafe { free_to(list, block) };
        // SAFETY: `list` is initialized and uncontended.
        if FREED.load(Ordering::Acquire) != 0 || unsafe { counts_of(list) } != (1, 1, 1, 0, 1) {
            return Err("a block the list had room for went to the free routine");
        }
        // SAFETY: `npaged` was initialized above and has no concurrent users.
        unsafe { ExDeleteNPagedLookasideList(npaged) };
        if FREED.load(Ordering::Acquire) != 1 {
            return Err("deleting the list did not call its free routine for the block kept");
        }
        if pool::usage() != before {
            return Err("the list's block was not given back");
        }
        Ok(ALLOCATED.load(Ordering::Acquire) + FREED.load(Ordering::Acquire))
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
