//! WDK driver DDI exports extracted from `kernel/power/fx.rs`.

#![allow(non_snake_case)]

use super::super::fx::*;
use super::super::{POWER, dope, has_device_node};
use crate::io::device;
use crate::kcore::irql;
use crate::kcore::seh::{self, Guard};
use crate::lib::power::fx::FLAG_BLOCKING;
use crate::memory::pool::PoolBox;
use core::ffi::c_void;
use core::ptr::NonNull;
use nk_ntabi::ex::GUID;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::po::*;
use nk_ntabi::status::*;

/// [`PoFxRegisterDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxregisterdevice):
/// register a device, described as a set of components, with the
/// framework. Each component starts active, with one activation that
/// `PoFxStartDevicePowerManagement` gives up.
///
/// Parameter validation (per WDK `PoFxRegisterDevice` documentation and
/// `crate::lib::power::fx::registration`): `STATUS_INVALID_PARAMETER` for
/// no device, a version other than 1, 2 or 3, one directed callback without
/// the other, a stack whose bottom device has no device node,
/// or components the kernel does not accept
/// (`crate::lib::power::fx::registration`); `STATUS_DEVICE_NOT_READY` for a
/// device the Plug and Play manager has not begun to start. A second
/// registration of one device stops the system, as on Windows.
///
/// Partial: a component that names providers stops the system: NK
/// does not implement dependencies between components.
///
/// # Safety
/// `pdo` is null or a live device object; `described` is a
/// `PO_FX_DEVICE`; `handle` is writable.
pub(crate) unsafe extern "C" fn PoFxRegisterDevice(
    pdo: *mut DEVICE_OBJECT,
    described: *const c_void,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    irql::expect_passive("registering a device with the power framework");
    if pdo.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `described` points to a driver-supplied `PO_FX_DEVICE`.
    let read = match unsafe { read(described) } {
        Ok(read) => read,
        Err(status) => return status,
    };
    // Given up automatically on refusal; moved into `Fx` once allocated.
    // SAFETY: `pdo` is a non-null live `DEVICE_OBJECT` supplied by the caller.
    let pdo_dev = unsafe { device::DevPtr::from_raw(pdo) };
    let held = device::attachment_base_ref(&pdo_dev);
    let base = held.as_ptr();
    if !has_device_node(&device::DevPtr::from_ref(&held)) {
        return STATUS_INVALID_PARAMETER;
    }
    let prepared = {
        let mut power = POWER.lock();
        let block = dope(&mut power, &device::DevPtr::from_ref(&held));
        // SAFETY: `block` is owned by `base`'s DOPE under `POWER`.
        !block.is_null() && unsafe { (*block).fx_prepared }
    };
    if !prepared {
        return STATUS_DEVICE_NOT_READY;
    }
    match accepted(&read) {
        Ok(true) => {}
        Ok(false) => return STATUS_INVALID_PARAMETER,
        Err(status) => return status,
    }
    if !read.providers.is_empty() {
        crate::debug::bugcheck(format_args!(
            "PoFxRegisterDevice: a component names the components it depends on; NK does \
             not implement dependencies between components"
        ));
    }
    let parts = match allocate_parts(read.components.len()) {
        Ok(parts) => parts,
        Err(status) => return status,
    };
    let Ok(mut fx_box) = PoolBox::try_new(
        TAG_FX,
        Fx {
            base: held,
            callbacks: read.callbacks,
            directed: read.directed,
            context: read.context,
            flags: read.flags,
            directed_timeout: read.directed_timeout,
            parts,
            started: false,
            idle_timeout: 0,
            watchdog: None,
            reported_on: false,
            queued: false,
            serving: 0,
            leaving: core::ptr::null_mut(),
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let reg_status = {
        let mut power = POWER.lock();
        let block = dope(&mut power, &device::DevPtr::from_ref(&fx_box.base));
        if block.is_null() {
            STATUS_DEVICE_NOT_READY
        } else {
            // SAFETY: `block` is owned by `base`'s DOPE under `POWER`.
            let dope_ref = unsafe { &mut *block };
            // Re-check `fx_prepared` under `POWER` in case `abandon_device`
            // ran while `Fx` was being allocated.
            if !dope_ref.fx_prepared {
                STATUS_DEVICE_NOT_READY
            } else {
                if dope_ref.fx != 0 {
                    misuse(FX_ALREADY_REGISTERED, base.addr(), 0, 0);
                }
                // Room on the worker's list for every registered device.
                let devices = power.fx.len() + 1;
                let room =
                    power.fx.try_reserve(1).is_ok() && power.fx_work.try_reserve(devices).is_ok();
                if room {
                    let fx_ptr = FxPtr::from_nonnull(
                        NonNull::new(fx_box.as_mut_ptr()).expect("PoolBox is non-null"),
                    );
                    power.fx.push(fx_ptr);
                    dope_ref.fx = fx_ptr.addr();
                    STATUS_SUCCESS
                } else {
                    STATUS_INSUFFICIENT_RESOURCES
                }
            }
        }
    };
    if reg_status != STATUS_SUCCESS {
        // `fx_box` drops outside `POWER`, releasing `base` and freeing its pool block.
        return reg_status;
    }
    let fx_raw = fx_box.into_raw();
    // SAFETY: `handle` is a caller-supplied writable output pointer.
    unsafe { handle.write(fx_raw.cast()) };
    STATUS_SUCCESS
}

/// `PoFxEnableDStateReporting` (exported, undocumented): enable D-state
/// reporting for a PoFx device. NK keeps every device in D0, so validation
/// passes and no transition is ever reported.
pub(crate) extern "C" fn PoFxEnableDStateReporting(
    device: *mut c_void,
    _flags: u32,
    state_info: *mut c_void,
) -> NTSTATUS {
    if device.is_null() || state_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// [`PoFxUnregisterDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxunregisterdevice):
/// take a device's registration back. Waits for the callbacks a worker
/// is making for it.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`, and no other thread of the
/// driver is using it.
pub(crate) unsafe extern "C" fn PoFxUnregisterDevice(handle: *mut c_void) {
    irql::expect_passive("taking a device back from the power framework");
    // SAFETY: per the contract.
    unsafe { unregister(handle) };
}

/// [`PoFxActivateComponent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxactivatecomponent):
/// the driver is about to use component `index`. If the component was
/// idle the driver's `ComponentActiveConditionCallback` is called: in
/// this thread, before the call returns, unless `PO_FX_FLAG_ASYNC_ONLY`
/// asks for another thread; after an idle transition still under way
/// has finished. `PO_FX_FLAG_BLOCKING` waits until the component is
/// active.
///
/// Bugchecks (`INTERNAL_POWER_ERROR`, per WDK `PoFxActivateComponent`
/// rules) for both flags at once, a blocking call at `DISPATCH_LEVEL`, or a
/// component index out of range.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxActivateComponent(handle: *mut c_void, index: u32, flags: u32) {
    let handle_addr = handle.addr();
    if flags & FLAG_BLOCKING != 0 && irql::current() >= irql::DISPATCH_LEVEL {
        misuse(FX_BAD_ARGUMENT, handle_addr, index as usize, 0);
    }
    let (blocking, other_thread) = checked_flags(handle_addr, index, flags);
    let (fx_ptr, transition) = with("PoFxActivateComponent", handle_addr, |power, fx_ptr, fx| {
        part(fx, handle_addr, index).state.activate();
        (
            fx_ptr,
            prepare_transition(power, fx, fx_ptr, index, other_thread),
        )
    });
    seh::drop_on_unwind(ServingPin(fx_ptr), |_| {
        // SAFETY: pinned by `ServingPin` (including across SEH unwind).
        unsafe { settle(fx_ptr, index, blocking, transition) };
    });
}

/// [`PoFxIdleComponent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxidlecomponent):
/// release an activation reference from `PoFxActivateComponent`.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxIdleComponent(handle: *mut c_void, index: u32, flags: u32) {
    idle_component(handle.addr(), index, flags);
}

/// [`PoFxCompleteIdleCondition`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxcompleteidlecondition):
/// the driver has finished what its idle-condition callback began for
/// component `index`. If the component has been activated meanwhile,
/// a worker tells the driver it is active again. Called when no idle
/// transition waits for it, it stops the system, as on Windows.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxCompleteIdleCondition(handle: *mut c_void, index: u32) {
    let handle_addr = handle.addr();
    let (fx_ptr, start, rest_ev) = with(
        "PoFxCompleteIdleCondition",
        handle_addr,
        |power, fx_ptr, fx| {
            let part = part(fx, handle_addr, index);
            if part.state.idle_completed().is_err() {
                misuse(FX_NOTHING_TO_COMPLETE, handle_addr, index as usize, 2);
            }
            let rest_ev = rest_event_if_ready(part);
            // The transition is over (the callback had returned) and
            // something is owed: not from inside the driver's own call.
            let owed = part.state.settled().is_some() && !part.state.at_rest();
            fx.serving += 1;
            (fx_ptr, owed && enqueue(power, fx, fx_ptr), rest_ev)
        },
    );
    let _pin = ServingPin(fx_ptr);
    signal_rest(rest_ev);
    drop(_pin);
    if start {
        start_worker();
    }
}

/// [`PoFxStartDevicePowerManagement`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxstartdevicepowermanagement):
/// registration is complete. Per WDK documentation, this gives up the
/// initial activation each component was registered with, waiting for each:
/// a component the driver has not activated becomes idle, and
/// the driver is told.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxStartDevicePowerManagement(handle: *mut c_void) {
    let parts = with(
        "PoFxStartDevicePowerManagement",
        handle.addr(),
        |_, _, fx| {
            fx.started = true;
            u32::try_from(fx.parts.len()).unwrap_or(u32::MAX)
        },
    );
    for index in 0..parts {
        idle_component(handle.addr(), index, FLAG_BLOCKING);
    }
}

/// [`PoFxCompleteIdleState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxcompleteidlestate):
/// the driver has finished a change of F-state. NK never asks for one
/// (`ComponentIdleStateCallback` is never called), so there is nothing
/// to finish; this is a no-op when none is pending (per WDK
/// `PoFxCompleteIdleState` contract).
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxCompleteIdleState(handle: *mut c_void, index: u32) {
    let handle_addr = handle.addr();
    with("PoFxCompleteIdleState", handle_addr, |_, _, fx| {
        part(fx, handle_addr, index);
    });
}

/// [`PoFxCompleteDevicePowerNotRequired`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxcompletedevicepowernotrequired):
/// the driver has answered `DevicePowerNotRequiredCallback`. NK never
/// makes that callback: a device's power is always required. A call
/// with none to answer stops the system, as on Windows.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxCompleteDevicePowerNotRequired(handle: *mut c_void) {
    let handle_addr = handle.addr();
    with(
        "PoFxCompleteDevicePowerNotRequired",
        handle_addr,
        |_, _, _| (),
    );
    misuse(FX_NOTHING_TO_COMPLETE, handle_addr, 0, 0)
}

/// [`PoFxReportDevicePoweredOn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxreportdevicepoweredon):
/// the device is in D0. Recorded. On Windows this releases what waited
/// for a device the framework had asked to be powered up; NK never
/// asks, so nothing waits.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxReportDevicePoweredOn(handle: *mut c_void) {
    with("PoFxReportDevicePoweredOn", handle.addr(), |_, _, fx| {
        fx.reported_on = true;
    });
}

/// [`PoFxSetComponentLatency`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxsetcomponentlatency):
/// how long a wake from a low-power state the driver tolerates for a
/// component. Recorded and never acted on.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxSetComponentLatency(
    handle: *mut c_void,
    index: u32,
    latency: u64,
) {
    let handle_addr = handle.addr();
    with("PoFxSetComponentLatency", handle_addr, |_, _, fx| {
        part(fx, handle_addr, index).latency = latency;
    });
}

/// [`PoFxSetComponentResidency`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxsetcomponentresidency):
/// how long the driver expects a component to stay idle. Recorded and
/// never acted on.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxSetComponentResidency(
    handle: *mut c_void,
    index: u32,
    residency: u64,
) {
    let handle_addr = handle.addr();
    with("PoFxSetComponentResidency", handle_addr, |_, _, fx| {
        part(fx, handle_addr, index).residency = residency;
    });
}

/// [`PoFxSetDeviceIdleTimeout`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxsetdeviceidletimeout):
/// how long all of a device's components are idle before Windows says
/// its power is not required. Recorded, capped as by the pinned
/// kernel, and never acted on: NK never says so.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxSetDeviceIdleTimeout(handle: *mut c_void, timeout: u64) {
    with("PoFxSetDeviceIdleTimeout", handle.addr(), |_, _, fx| {
        fx.idle_timeout = timeout.min(LONGEST_IDLE_TIMEOUT);
    });
}

/// [`PoFxPowerControl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxpowercontrol):
/// send a request to the platform extension. NK has no PEP, so per WDK
/// documentation the call returns `STATUS_NOT_SUPPORTED` with nothing written.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`; `returned` is null or
/// writable.
pub(crate) unsafe extern "C" fn PoFxPowerControl(
    handle: *mut c_void,
    _code: *const GUID,
    _input: *mut c_void,
    _input_size: usize,
    _output: *mut c_void,
    _output_size: usize,
    returned: *mut usize,
) -> NTSTATUS {
    with("PoFxPowerControl", handle.addr(), |_, _, _| ());
    if !returned.is_null() {
        // SAFETY: per the contract.
        unsafe { returned.write(0) };
    }
    STATUS_NOT_SUPPORTED
}

/// [`PoFxRegisterComponentPerfStates`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxregistercomponentperfstates):
/// register a component's performance states. With no platform extension,
/// returns `STATUS_NOT_IMPLEMENTED` when the extension is asked for the
/// states (no `input`) or must handle them (no
/// `PO_FX_FLAG_PERF_PEP_OPTIONAL`, WDK `wdm.h`), and
/// `STATUS_INVALID_PARAMETER` for both or neither of `input` and
/// `output`, or states that are no sets at all.
///
/// With `PO_FX_FLAG_PERF_PEP_OPTIONAL`, the driver's self-managed
/// performance state set count and callback are recorded on the
/// component and `STATUS_SUCCESS` is returned (matching Windows without
/// a PEP). A second registration for the same component returns
/// `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`; `input` is null or a
/// `PO_FX_COMPONENT_PERF_INFO`.
pub(crate) unsafe extern "C" fn PoFxRegisterComponentPerfStates(
    handle: *mut c_void,
    index: u32,
    flags: u64,
    callback: *mut c_void,
    input: *const c_void,
    output: *mut *mut c_void,
) -> NTSTATUS {
    let handle_addr = handle.addr();
    if input.is_null() {
        with(
            "PoFxRegisterComponentPerfStates",
            handle_addr,
            |_, _, fx| {
                part(fx, handle_addr, index);
            },
        );
        return if output.is_null() {
            STATUS_INVALID_PARAMETER
        } else {
            STATUS_NOT_IMPLEMENTED
        };
    }
    if !output.is_null() {
        with(
            "PoFxRegisterComponentPerfStates",
            handle_addr,
            |_, _, fx| {
                part(fx, handle_addr, index);
            },
        );
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract: the structure begins with
    // `PerfStateSetsCount`.
    let sets = unsafe { input.cast::<u32>().read_unaligned() };
    if sets == 0 {
        with(
            "PoFxRegisterComponentPerfStates",
            handle_addr,
            |_, _, fx| {
                part(fx, handle_addr, index);
            },
        );
        return STATUS_INVALID_PARAMETER;
    }
    if flags & PERF_PEP_OPTIONAL == 0 {
        with(
            "PoFxRegisterComponentPerfStates",
            handle_addr,
            |_, _, fx| {
                part(fx, handle_addr, index);
            },
        );
        return STATUS_NOT_IMPLEMENTED;
    }
    with(
        "PoFxRegisterComponentPerfStates",
        handle_addr,
        |_, _, fx| {
            let p = part(fx, handle_addr, index);
            if p.perf_states.is_some() {
                return STATUS_INVALID_PARAMETER;
            }
            p.perf_states = Some((sets, callback.addr()));
            STATUS_SUCCESS
        },
    )
}

/// [`PoFxIssueComponentPerfStateChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxissuecomponentperfstatechange):
/// request a performance-state transition on a component whose performance
/// states were registered with [`PoFxRegisterComponentPerfStates`].
///
/// Validates the registered device handle, component index, and performance
/// set index. When the driver registered a `ComponentPerfStateCallback`, it is
/// invoked with `(DeviceContext, Component, Succeeded, RequestContext)` outside
/// the PoFx spinlock (matching Windows' self-managed perf-state path without a
/// PEP).
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`; `perf_change` points to a readable
/// `PO_FX_PERF_STATE_CHANGE`.
pub(crate) unsafe extern "C" fn PoFxIssueComponentPerfStateChange(
    handle: *mut c_void,
    _flags: u32,
    component: u32,
    perf_change: *const PO_FX_PERF_STATE_CHANGE,
    context: *mut c_void,
) {
    let handle_addr = handle.addr();
    let (dev_ctx, callback, succeeded) = with(
        "PoFxIssueComponentPerfStateChange",
        handle_addr,
        |_, _, fx| {
            let p = part(fx, handle_addr, component);
            let Some((sets, cb)) = p.perf_states else {
                return (fx.context, 0usize, false);
            };
            let valid = if perf_change.is_null() {
                false
            } else {
                // SAFETY: `perf_change` is a non-null driver-supplied `PO_FX_PERF_STATE_CHANGE`.
                let change = unsafe { perf_change.read_unaligned() };
                change.Set < sets
            };
            (fx.context, cb, valid)
        },
    );
    if callback != 0 {
        let args = [
            dev_ctx,
            component as usize,
            usize::from(succeeded),
            context.addr(),
        ];
        // SAFETY: the `PO_FX_COMPONENT_PERF_STATE_CALLBACK` the driver
        // registered via `PoFxRegisterComponentPerfStates`. No lock is held.
        unsafe { seh::call(callback, args, &Guard::Nothing) };
    }
}

/// [`PoFxRegisterCrashdumpDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxregistercrashdumpdevice):
/// ask that the platform extension can power the device up for a crash
/// dump. With no platform extension for the device, returns
/// `STATUS_NOT_SUPPORTED`; with no handle, `STATUS_INVALID_PARAMETER` (per
/// WDK documentation).
///
/// # Safety
/// `handle` is null or came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxRegisterCrashdumpDevice(handle: *mut c_void) -> NTSTATUS {
    if handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    with("PoFxRegisterCrashdumpDevice", handle.addr(), |_, _, _| ());
    STATUS_NOT_SUPPORTED
}

/// [`PoFxPowerOnCrashdumpDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxpoweroncrashdumpdevice):
/// have the platform extension power the device up for a crash dump.
/// No device is registered for that on NK
/// (`PoFxRegisterCrashdumpDevice` never succeeds), and the pinned
/// kernel's answer for such a device is `STATUS_UNSUCCESSFUL`; with no
/// handle, `STATUS_INVALID_PARAMETER`. Callable as the system stops:
/// nothing is locked.
pub(crate) extern "C" fn PoFxPowerOnCrashdumpDevice(
    handle: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    if handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_UNSUCCESSFUL
}

/// [`PoFxNotifySurprisePowerOn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxnotifysurprisepoweron):
/// a device was powered on as a side effect of powering another.
/// Windows tells the platform extension; NK has none to tell.
pub(crate) extern "C" fn PoFxNotifySurprisePowerOn(_pdo: *mut DEVICE_OBJECT) {}

/// [`PoFxRegisterDripsWatchdogCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxregisterdripswatchdogcallback):
/// have a routine called when the device keeps the platform out of its
/// low-power idle state for too long. Recorded and never called: NK
/// has no such state. A second registration for one device stops the
/// system, as on Windows.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxRegisterDripsWatchdogCallback(
    handle: *mut c_void,
    callback: *mut c_void,
    include_children: u8,
    driver: *mut c_void,
) {
    let handle_addr = handle.addr();
    with(
        "PoFxRegisterDripsWatchdogCallback",
        handle_addr,
        |_, _, fx| {
            if fx.watchdog.is_some() {
                misuse(FX_WATCHDOG_REGISTERED, handle_addr, 0, 0);
            }
            fx.watchdog = Some((callback.addr(), include_children != 0, driver.addr()));
        },
    );
}

/// [`PoFxCompleteDirectedPowerDown`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxcompletedirectedpowerdown):
/// the driver has finished a power-down the framework directed. NK
/// directs none (`DirectedPowerDownCallback` is never called), and a
/// call with none in progress stops the system, as on Windows.
///
/// # Safety
/// `handle` came from `PoFxRegisterDevice`.
pub(crate) unsafe extern "C" fn PoFxCompleteDirectedPowerDown(handle: *mut c_void) {
    let handle_addr = handle.addr();
    with("PoFxCompleteDirectedPowerDown", handle_addr, |_, _, _| ());
    misuse(FX_NO_DIRECTED_TRANSITION, 1, handle_addr, 0)
}
