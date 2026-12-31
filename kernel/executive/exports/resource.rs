//! WDK driver DDI exports extracted from `kernel/executive/resource.rs`.

#![allow(non_snake_case)]

use super::super::resource::*;
use crate::kcore::thread;
use crate::lib::executive::resource::Shared;
use core::mem::MaybeUninit;
use nk_ntabi::ex::ERESOURCE;
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

/// [`ExInitializeResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeresourcelite).
///
/// # Safety
/// `resource` points to writable storage for an `ERESOURCE` that nothing
/// else is using.
#[deprecated(note = "NT export shim; interior code must call `executive::resource::init`")]
pub(crate) unsafe extern "C" fn ExInitializeResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    init(unsafe { &mut *resource.cast::<MaybeUninit<ERESOURCE>>() })
}

/// [`ExReinitializeResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializeresourcelite):
/// back to a resource nobody owns, keeping its owner table.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that no thread owns
/// or waits for.
pub(crate) unsafe extern "C" fn ExReinitializeResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    let mut lock = unsafe { Locked::take(resource) };
    let mut state = lock.read();
    state.reinitialize(lock.owners());
    lock.write(&state);
    STATUS_SUCCESS
}

/// [`ExDeleteResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeleteresourcelite):
/// free what the kernel allocated for the resource.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that no thread owns,
/// waits for or will use again.
#[deprecated(note = "NT export shim; interior code must call `executive::resource::delete`")]
pub(crate) unsafe extern "C" fn ExDeleteResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { delete(resource) }
}

/// [`ExAcquireResourceExclusiveLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourceexclusivelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that stays valid
/// until this returns; with `wait` the caller is below `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn ExAcquireResourceExclusiveLite(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, None) })
}

/// [`ExAcquireResourceSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourcesharedlite).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireResourceSharedLite(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::Plain)) })
}

/// [`ExEnterCriticalRegionAndAcquireResourceExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceexclusive):
/// enter a critical region, acquire `resource` exclusively (waiting), and
/// return the calling thread's Win32 thread pointer (`KTHREAD.Win32Thread`).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireResourceExclusive(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, None) };
    crate::process::process::current_win32_thread()
}

/// [`ExEnterCriticalRegionAndAcquireResourceShared`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceshared):
/// enter a critical region, acquire `resource` shared (waiting), and return
/// the calling thread's Win32 thread pointer (`KTHREAD.Win32Thread`).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireResourceShared(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, Some(Shared::Plain)) };
    crate::process::process::current_win32_thread()
}

/// `ExEnterPriorityRegionAndAcquireResourceShared`: enter a priority/critical
/// region, acquire `resource` shared (waiting), and return `KTHREAD.Win32Thread`.
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterPriorityRegionAndAcquireResourceShared(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, Some(Shared::Plain)) };
    crate::process::process::current_win32_thread()
}

/// [`ExReleaseResourceAndLeaveCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceandleavecriticalregion):
/// release `resource` and leave the critical region entered with it.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` owned by the caller.
pub(crate) unsafe extern "C" fn ExReleaseResourceAndLeaveCriticalRegion(resource: *mut ERESOURCE) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
    crate::kcore::mutex::leave_critical_region();
}

/// [`ExAcquireSharedStarveExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedstarveexclusive).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireSharedStarveExclusive(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::StarveExclusive)) })
}

/// [`ExAcquireSharedWaitForExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedwaitforexclusive).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireSharedWaitForExclusive(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::WaitForExclusive)) })
}

/// [`ExReleaseResourceForThreadLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceforthreadlite):
/// give up one acquisition by `thread`, which is what
/// `ExGetCurrentResourceThread` returned to the thread that acquired.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
#[deprecated(note = "NT export shim; interior code must use `ResourceGuard`")]
pub(crate) unsafe extern "C" fn ExReleaseResourceForThreadLite(
    resource: *mut ERESOURCE,
    thread: usize,
) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread) });
}

/// [`ExSetResourceOwnerPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointer):
/// the calling thread's ownership passes to `owner`, which another
/// thread later names to `ExReleaseResourceForThreadLite`. A resource
/// not owned by the caller is `RESOURCE_NOT_OWNED`; one with the "fast"
/// flag (bit 0 of `Flag`) is Windows' bugcheck 0x1C6.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
#[deprecated(
    note = "NT export shim; interior code must call `executive::resource::set_owner_pointer`"
)]
pub(crate) unsafe extern "C" fn ExSetResourceOwnerPointer(resource: *mut ERESOURCE, owner: usize) {
    // SAFETY: per the contract.
    unsafe { set_owner_pointer(resource, owner) };
}

/// [`ExSetResourceOwnerPointerEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointerex):
/// transfer the calling thread's ownership of `resource` to `owner`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExSetResourceOwnerPointerEx(
    resource: *mut ERESOURCE,
    owner: usize,
    _flags: u32,
) {
    // SAFETY: per the contract.
    unsafe { set_owner_pointer(resource, owner) };
}

/// [`ExReleaseResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourcelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExReleaseResourceLite(resource: *mut ERESOURCE) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
}

/// [`ExConvertExclusiveToSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exconvertexclusivetosharedlite):
/// the caller's exclusive access becomes shared, and the threads
/// waiting for shared access join it.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExConvertExclusiveToSharedLite(resource: *mut ERESOURCE) {
    let me = thread::current_id();
    let waiters = {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let mut lock = unsafe { Locked::take(resource) };
        let mut state = lock.read();
        let Ok(then) = state.convert_exclusive_to_shared(me) else {
            not_owned(resource.addr(), me);
        };
        let waiters = lock.grant(&mut state, then);
        lock.write(&state);
        waiters
    };
    // SAFETY: `waiters` came from `grant` and `lock` has been dropped.
    unsafe { wake(waiters) };
}

/// [`ExIsResourceAcquiredExclusiveLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredexclusivelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExIsResourceAcquiredExclusiveLite(resource: *mut ERESOURCE) -> u8 {
    // SAFETY: per the contract.
    let lock = unsafe { Locked::take(resource) };
    u8::from(lock.read().is_acquired_exclusive(thread::current_id()))
}

/// [`ExIsResourceAcquiredSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredsharedlite):
/// how many times the caller has acquired the resource, either way.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExIsResourceAcquiredSharedLite(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: per the contract.
    unsafe { is_acquired_shared(resource) }
}

/// [`ExGetExclusiveWaiterCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetexclusivewaitercount).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExGetExclusiveWaiterCount(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let _lock = unsafe { Locked::take(resource) };
    // SAFETY: `_lock` holds `resource`'s spin lock.
    unsafe { (*resource).NumberOfExclusiveWaiters }
}

/// [`ExGetSharedWaiterCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetsharedwaitercount).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExGetSharedWaiterCount(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let _lock = unsafe { Locked::take(resource) };
    // SAFETY: `_lock` holds `resource`'s spin lock.
    unsafe { (*resource).NumberOfSharedWaiters }
}

/// `ExInitializeFastResource`: initialize an `ERESOURCE` as a fast executive
/// resource (`Flag |= 1`; `flags & 1` also sets `Flag |= 0x40`).
///
/// # Safety
/// `resource` points to uninitialized or deleted `ERESOURCE` storage.
pub(crate) unsafe extern "C" fn ExInitializeFastResource(
    resource: *mut ERESOURCE,
    flags: u32,
) -> NTSTATUS {
    if flags & !1 != 0 {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let st = init(unsafe { &mut *resource.cast::<MaybeUninit<ERESOURCE>>() });
    if st == STATUS_SUCCESS {
        let extra = if flags & 1 != 0 { 0x40 } else { 0 };
        // SAFETY: `resource` was just initialized above and is exclusively owned.
        unsafe { (*resource).Flag |= 1 | extra };
    }
    st
}

/// `ExInitializeFastOwnerEntry`: initialize a 72-byte `_FAST_OWNER_ENTRY`.
///
/// # Safety
/// `owner_entry` points to 72 writable bytes.
pub(crate) unsafe extern "C" fn ExInitializeFastOwnerEntry(owner_entry: *mut u8) {
    if !owner_entry.is_null() {
        // SAFETY: per the contract (`sizeof(_FAST_OWNER_ENTRY) == 72`).
        unsafe { core::ptr::write_bytes(owner_entry, 0, 72) };
    }
}

/// `ExAcquireFastResourceExclusive`: acquire a fast executive resource exclusively.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE`; `owner_entry` points
/// to a caller-supplied `_FAST_OWNER_ENTRY`.
pub(crate) unsafe extern "C" fn ExAcquireFastResourceExclusive(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, None) })
}

/// `ExAcquireFastResourceShared`: acquire a fast executive resource shared.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE`; `owner_entry` points
/// to a caller-supplied `_FAST_OWNER_ENTRY`.
pub(crate) unsafe extern "C" fn ExAcquireFastResourceShared(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::Plain)) })
}

/// `ExReleaseFastResource`: release a fast executive resource.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE` held by the caller.
pub(crate) unsafe extern "C" fn ExReleaseFastResource(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
}
