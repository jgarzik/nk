//! WDK driver DDI exports for absent power features (`Po*`, `Ttm*`).

#![allow(non_snake_case)]

use crate::kcore::bugcheck;
use core::ffi::c_void;

/// `INTERNAL_POWER_ERROR`.
const INTERNAL_POWER_ERROR: u32 = 0xA0;

const TAG_PO_SLEEP: u32 = u32::from_le_bytes(*b"PoSd");
const TAG_PO_REQ: u32 = u32::from_le_bytes(*b"PoRq");
const MAX_POWER_REQUEST_TYPES: usize = 6;

/// Pool-allocated power request object tracking active reference counts per
/// `POWER_REQUEST_TYPE`. NK stays in S0/D0, so requests never block sleep.
#[repr(C)]
struct PowerRequestObj {
    // ATOMIC(stat): per-type active power-request counters
    counts: [core::sync::atomic::AtomicU32; MAX_POWER_REQUEST_TYPES],
}

/// Shared idle counter returned by [`PoRegisterDeviceForIdleDetection`].
/// NK keeps devices in D0 without idle power-down (`doc/design/absent.md`).
// ATOMIC(stat): shared idle counter returned by PoRegisterDeviceForIdleDetection
static IDLE_COUNTER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `PoSetHiberRange` (declared in the WDK's headers, not documented):
/// say which memory a hibernation file must hold, or need not. A
/// driver calls it from the routines Windows calls while it hibernates
/// the system, passing no memory map: the one of the hibernation in
/// progress is meant.
///
/// NK never hibernates, so no hibernation is in progress, and the
/// pinned kernel's answer to that is NK's: the system stops with
/// `INTERNAL_POWER_ERROR` (0x10B, 0xA). While the system is already
/// stopping the call does nothing, as on Windows. A memory map of the
/// caller's own can only be the pinned kernel's private one, which no
/// driver has: that stops the system too, saying so.
pub(crate) extern "C" fn PoSetHiberRange(
    memory_map: *mut c_void,
    _flags: u32,
    _address: *mut c_void,
    _length: usize,
    _tag: u32,
) {
    if crate::debug::stopping() {
        return;
    }
    if !memory_map.is_null() {
        crate::debug::bugcheck(format_args!(
            "PoSetHiberRange: called with a memory map ({memory_map:p}); NK has no hibernation \
             for one to belong to"
        ));
    }
    bugcheck::stop(INTERNAL_POWER_ERROR, [0x10B, 0xA, 0, 0])
}

/// `PoShutdownBugCheck` (exported, not documented): stop the system with a bugcheck after
/// shutting it down in order. Windows asks for a critical shutdown
/// (`ZwInitiatePowerAction`), which flushes what the file systems hold,
/// and then calls `KeBugCheckEx` with the code and parameters given.
/// NK has nothing to flush: it stops with them at once.
pub(crate) extern "C" fn PoShutdownBugCheck(
    _allow_crash_dump: u8,
    code: u32,
    p1: usize,
    p2: usize,
    p3: usize,
    p4: usize,
) -> ! {
    bugcheck::stop(code, [p1, p2, p3, p4])
}

/// [`PoSetSystemState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetsystemstate):
/// notify the power manager that system/display activity is occurring
/// (`ES_SYSTEM_REQUIRED` / `ES_DISPLAY_REQUIRED` / `ES_USER_PRESENT`).
/// NK stays in S0 with the display active (`monitor.sys`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn PoSetSystemState(_flags: u32) {}

/// `PoEnergyEstimationEnabled` (undocumented): whether the kernel
/// estimates each component's energy use, for which drivers then count
/// their work (`partmgr.sys` counts its writes). NK estimates nothing.
pub(crate) extern "C" fn PoEnergyEstimationEnabled() -> u8 {
    0
}

/// `PoDisableSleepStates`: disable system sleep states and return a handle to
/// release via [`PoReenableSleepStates`]. NK never enters S1–S4.
///
/// # Safety
/// `handle_out` is a writable kernel pointer.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoDisableSleepStates(
    _flags: u32,
    _reason: u32,
    handle_out: *mut *mut c_void,
) -> nk_ntabi::status::NTSTATUS {
    if handle_out.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let Ok(block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(24, TAG_PO_SLEEP) else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per the contract.
    unsafe { handle_out.write(block.into_raw().cast()) };
    nk_ntabi::status::STATUS_SUCCESS
}

/// `PoReenableSleepStates`: release a handle from [`PoDisableSleepStates`].
///
/// # Safety
/// `handle` is null or a pointer previously returned by `PoDisableSleepStates`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoReenableSleepStates(handle: *mut c_void) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(handle.cast()) });
}

/// `PoNotifyVSyncChange`: display VSync power-policy hint (no-op on NK).
#[allow(non_snake_case)]
pub(crate) extern "C" fn PoNotifyVSyncChange(_enabled: u8) {}

/// `TtmNotifyDeviceArrival`: Terminal Timeout Manager device arrival (no-op).
#[allow(non_snake_case)]
pub(crate) extern "C" fn TtmNotifyDeviceArrival(
    _device_type: u32,
    _device_name: *const c_void,
    _session_id: *const c_void,
    _flags: u32,
    _info: *const c_void,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}

/// `TtmNotifyDeviceDeparture`: Terminal Timeout Manager device departure (no-op).
#[allow(non_snake_case)]
pub(crate) extern "C" fn TtmNotifyDeviceDeparture(
    _device_type: u32,
    _device_name: *const c_void,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}

/// `TtmNotifyDeviceInput`: Terminal Timeout Manager user-input notification (no-op).
#[allow(non_snake_case)]
pub(crate) extern "C" fn TtmNotifyDeviceInput(
    _device_type: u32,
    _device_handle: *const c_void,
    _flags: u32,
) {
}

/// `PoLatencySensitivityHint`: scheduler latency-sensitivity hint (no-op).
#[allow(non_snake_case)]
pub(crate) extern "C" fn PoLatencySensitivityHint(_hint: u32) {}

/// `PoRequestShutdownEvent`: obtain a notification event signaled on system shutdown.
///
/// # Safety
/// `event` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoRequestShutdownEvent(
    event: *mut *mut c_void,
) -> nk_ntabi::status::NTSTATUS {
    if !event.is_null() {
        let Some(body) = crate::object::object::create(
            &crate::object::object::EVENT_TYPE,
            size_of::<nk_ntabi::ke::KEVENT>(),
        ) else {
            return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
        };
        // SAFETY: freshly created `KEVENT` body initialized before publication.
        unsafe {
            crate::kcore::wait::init_event_raw(
                body.cast(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        // SAFETY: `event` is a non-null caller-supplied writable output pointer.
        unsafe { event.write_unaligned(body.cast()) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `PoSetUserPresent`: notify power manager of interactive user presence (no-op).
#[allow(non_snake_case)]
pub(crate) extern "C" fn PoSetUserPresent(_session_id: u32) {}

/// [`PoCreatePowerRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pocreatepowerrequest):
/// create a power request object. NK remains in S0/D0, so `_device_object` and
/// `_context` are unused after validating `power_request`.
///
/// # Safety
/// `power_request` is a writable pointer.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoCreatePowerRequest(
    power_request: *mut *mut c_void,
    _device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    _context: *const c_void,
) -> nk_ntabi::status::NTSTATUS {
    if power_request.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let Ok(block) =
        crate::memory::pool::PoolBlock::try_alloc_zeroed(size_of::<PowerRequestObj>(), TAG_PO_REQ)
    else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per caller contract.
    unsafe { power_request.write_unaligned(block.into_raw().cast()) };
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`PoSetPowerRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetpowerrequest):
/// increment the reference count for `request_type` on `power_request`.
///
/// # Safety
/// `power_request` was returned by [`PoCreatePowerRequest`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoSetPowerRequest(
    power_request: *mut c_void,
    request_type: u32,
) -> nk_ntabi::status::NTSTATUS {
    if power_request.is_null() || (request_type as usize) >= MAX_POWER_REQUEST_TYPES {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: live `PowerRequestObj` allocated by `PoCreatePowerRequest`.
    let obj = unsafe { &*power_request.cast::<PowerRequestObj>() };
    obj.counts[request_type as usize].fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`PoClearPowerRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-poclearpowerrequest):
/// decrement the reference count for `request_type` on `power_request`.
///
/// # Safety
/// `power_request` was returned by [`PoCreatePowerRequest`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoClearPowerRequest(
    power_request: *mut c_void,
    request_type: u32,
) -> nk_ntabi::status::NTSTATUS {
    if power_request.is_null() || (request_type as usize) >= MAX_POWER_REQUEST_TYPES {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: live `PowerRequestObj` allocated by `PoCreatePowerRequest`.
    let obj = unsafe { &*power_request.cast::<PowerRequestObj>() };
    let slot = &obj.counts[request_type as usize];
    slot.try_update(
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
        |v| v.checked_sub(1),
    )
    .ok();
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`PoDeletePowerRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-podeletepowerrequest):
/// free a power request created by [`PoCreatePowerRequest`].
///
/// # Safety
/// `power_request` is null or was returned by [`PoCreatePowerRequest`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoDeletePowerRequest(power_request: *mut c_void) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(power_request.cast()) });
}

/// [`PoRegisterDeviceForIdleDetection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-poregisterdeviceforidledetection):
/// register `device_object` for idle detection; returns a writable idle counter
/// pointer (`PoSetDeviceBusy` zeroes it). Parameters are ignored because NK
/// keeps all devices in D0 without idle power-down.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PoRegisterDeviceForIdleDetection(
    device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    _conservation_idle_time: u32,
    _performance_idle_time: u32,
    _state: u32,
) -> *mut u32 {
    if device_object.is_null() {
        return core::ptr::null_mut();
    }
    IDLE_COUNTER.as_ptr()
}

/// [`PoSetDeviceBusyEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetdevicebusyex):
/// reset the device idle counter pointed to by `idle_pointer` (`ataport.sys`).
///
/// # Safety
/// `idle_pointer` is null or a valid 4-byte-aligned `u32` counter pointer from
/// [`PoRegisterDeviceForIdleDetection`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PoSetDeviceBusyEx(idle_pointer: *mut u32) {
    if !idle_pointer.is_null() {
        // SAFETY: per caller contract.
        unsafe {
            core::sync::atomic::AtomicU32::from_ptr(idle_pointer)
                .store(0, core::sync::atomic::Ordering::Relaxed);
        }
    }
}
