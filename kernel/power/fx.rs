//! The runtime power framework (PoFx): a driver's devices as sets of
//! components, each active or idle.
//!
//! The counting and the order of what a driver is told are
//! `crate::lib::power::fx`'s. NK never puts a component in a low-power F-state
//! and never powers a device down for being idle, so the callbacks that ask a
//! driver for either (`ComponentIdleStateCallback`,
//! `DevicePowerNotRequiredCallback`, `DevicePowerRequiredCallback`, the
//! directed ones) are recorded and never called, and there is no platform
//! extension (PEP) behind any of it (`doc/design/power.md`).

use super::{POWER, Power, dope, existing_dope};
pub(super) use crate::executive::work;
pub(super) use crate::io::device;
pub(super) use crate::kcore::bugcheck;
pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{self, irql};
pub(super) use crate::lib::power::fx::{
    Component, Described, FLAG_ASYNC_ONLY, FLAG_BLOCKING, Tell, registration,
};
pub(super) use crate::memory::pool::PoolBox;
pub(super) use crate::object::object::{ObRef, Opaque};
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
pub(super) use core::ptr::NonNull;
use nk_ntabi::ex::{DELAYED_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::ke::{KEVENT, LIST_ENTRY};
use nk_ntabi::po::*;
use nk_ntabi::status::*;

/// Pool tag of a registered device.
pub(super) const TAG_FX: u32 = u32::from_le_bytes(*b"PoFx");

/// `INTERNAL_POWER_ERROR`, and the first parameters the pinned kernel
/// gives it for a driver's misuse of the framework (`PopFxBugCheck`).
const INTERNAL_POWER_ERROR: u32 = 0xA0;
pub(super) const FX_ALREADY_REGISTERED: usize = 0x600;
const FX_NOT_ACTIVATED: usize = 0x608;
pub(super) const FX_NOTHING_TO_COMPLETE: usize = 0x613;
pub(super) const FX_BAD_ARGUMENT: usize = 0x614;
pub(super) const FX_WATCHDOG_REGISTERED: usize = 0x622;
pub(super) const FX_NO_DIRECTED_TRANSITION: usize = 0x910;

/// The longest idle timeout the pinned kernel records.
pub(super) const LONGEST_IDLE_TIMEOUT: u64 = 0x3FFF_FFFF_FFFF_FFFF;

/// Heap-pinned notification [`ke::Event`] for a component's at-rest waiter.
/// Kept outside `&mut Part` via `Arc<RestEvent>` so dispatcher wait-list writes
/// never alias a live `&mut Fx` / `&mut Part` under [`POWER`].
pub(super) struct RestEvent(core::pin::Pin<alloc::boxed::Box<kcore::Event>>);

impl RestEvent {
    pub(super) fn try_new_signaled() -> Result<alloc::sync::Arc<Self>, NTSTATUS> {
        let ev = kcore::Event::try_boxed(kcore::EventKind::Notification, true)?;
        Ok(alloc::sync::Arc::new(Self(ev)))
    }

    fn event(&self) -> core::pin::Pin<&kcore::Event> {
        self.0.as_ref()
    }
}

pub(super) fn allocate_parts(count: usize) -> Result<Vec<Part>, NTSTATUS> {
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(count)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for _ in 0..count {
        parts.push(Part {
            state: Component::new(),
            rest: RestEvent::try_new_signaled()?,
            latency: 0,
            residency: 0,
            perf_states: None,
        });
    }
    Ok(parts)
}

/// One component of a registered device.
pub(super) struct Part {
    pub(super) state: Component,
    /// Set while the component is at rest (`Component::at_rest`):
    /// what a blocking call waits on.
    pub(super) rest: alloc::sync::Arc<RestEvent>,
    /// What the driver has said it can tolerate, recorded and never
    /// acted on (`PoFxSetComponentLatency`,
    /// `PoFxSetComponentResidency`).
    pub(super) latency: u64,
    pub(super) residency: u64,
    /// Performance states registered with `PO_FX_FLAG_PERF_PEP_OPTIONAL`:
    /// `(set_count, callback)`.
    pub(super) perf_states: Option<(u32, usize)>,
}

/// Non-null pointer to a pool-allocated [`Fx`] tracked in [`Power::fx`].
///
/// # Invariants
/// Points to a live pool-allocated `Fx` while present in `POWER.fx` or
/// `POWER.fx_work`, or while pinned by a non-zero `Fx::serving` count.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FxPtr(NonNull<Fx>);

// SAFETY: `Fx` lives in non-paged pool and is accessed only under `POWER`
// (or exclusively during `finish_unregister` after `serving` drains to zero).
unsafe impl Send for FxPtr {}

impl FxPtr {
    #[inline]
    pub(super) const fn from_nonnull(ptr: NonNull<Fx>) -> Self {
        Self(ptr)
    }

    #[inline]
    pub(super) fn as_ptr(self) -> *mut Fx {
        self.0.as_ptr()
    }

    #[inline]
    pub(super) fn addr(self) -> usize {
        self.0.as_ptr().addr()
    }
}

/// A registered device. Its address is the driver's handle. Read and
/// written under [`POWER`].
pub(super) struct Fx {
    /// The bottom of the device's stack, held by an owned OB reference.
    pub(super) base: ObRef<DEVICE_OBJECT>,
    pub(super) callbacks: PO_FX_CALLBACKS,
    /// `DirectedPowerUpCallback` and `DirectedPowerDownCallback`.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) directed: [usize; 2],
    pub(super) context: usize,
    /// `Flags` and `DirectedFxTimeoutInSeconds`, as given.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) flags: u64,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) directed_timeout: u32,
    pub(super) parts: Vec<Part>,
    /// Whether `PoFxStartDevicePowerManagement` has been called.
    pub(super) started: bool,
    /// `PoFxSetDeviceIdleTimeout`, recorded and never acted on.
    pub(super) idle_timeout: u64,
    /// `PoFxRegisterDripsWatchdogCallback`: the routine, whether the
    /// device's children are included, the driver object to match.
    pub(super) watchdog: Option<(usize, bool, usize)>,
    /// Whether `PoFxReportDevicePoweredOn` has been called.
    pub(super) reported_on: bool,
    /// Whether the device is on the worker's list.
    pub(super) queued: bool,
    /// How many workers are making this device's callbacks.
    pub(super) serving: u32,
    /// The event a thread waits on, in `PoFxUnregisterDevice`, for
    /// those workers to finish; null if none waits.
    pub(super) leaving: *mut KEVENT,
}

/// The one work item that makes the callbacks owed to drivers that
/// asked for them from another thread: queued when a device comes to
/// be on the list and no worker is serving it (`Power::fx_working`).
static WORKER: Opaque<WORK_QUEUE_ITEM> = Opaque::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: crate::kcore::seh::DriverFn::some(serve),
    Parameter: core::ptr::null_mut(),
});

/// Stop the system as the pinned kernel does for a driver's misuse of
/// the framework.
pub(super) fn misuse(code: usize, p2: usize, p3: usize, p4: usize) -> ! {
    bugcheck::stop(INTERNAL_POWER_ERROR, [code, p2, p3, p4])
}

/// Run `f` on the device `handle_addr` names, under the lock. A handle that
/// names no registered device is a driver's error that Windows does
/// not check for; NK stops, naming `routine`.
pub(super) fn with<R>(
    routine: &str,
    handle_addr: usize,
    f: impl FnOnce(&mut Power, FxPtr, &mut Fx) -> R,
) -> R {
    let mut power = POWER.lock();
    let Some(ptr) = power.fx.iter().copied().find(|p| p.addr() == handle_addr) else {
        crate::debug::bugcheck(format_args!(
            "{routine}: {handle_addr:#x} is not a device registered with PoFxRegisterDevice"
        ));
    };
    // SAFETY: `ptr` was found in `power.fx`, so it points to a live `Fx` in
    // NK's pool accessed exclusively under `POWER`.
    f(&mut power, ptr, unsafe { &mut *ptr.as_ptr() })
}

/// Run `f` on a device that is known to be live: one a worker is
/// serving, or one the calling driver has just been found to have
/// registered.
///
/// # Safety
/// `fx_ptr` is a registered device, or one whose `serving` count the
/// caller holds.
pub(super) unsafe fn locked<R>(fx_ptr: FxPtr, f: impl FnOnce(&mut Power, &mut Fx) -> R) -> R {
    let mut power = POWER.lock();
    // SAFETY: per the contract; touched under the lock only.
    f(&mut power, unsafe { &mut *fx_ptr.as_ptr() })
}

/// The component `index` of `fx`; an index past the last stops the
/// system, as on Windows.
pub(super) fn part(fx: &mut Fx, handle_addr: usize, index: u32) -> &mut Part {
    match fx.parts.get_mut(index as usize) {
        Some(part) => part,
        None => misuse(FX_BAD_ARGUMENT, handle_addr, index as usize, 2),
    }
}

/// Clone `part.rest` when `part` is at rest so the caller can signal it
/// **after** releasing [`POWER`] (`DispatcherObject` precedes `TableLeaf`).
pub(super) fn rest_event_if_ready(part: &Part) -> Option<alloc::sync::Arc<RestEvent>> {
    part.state
        .at_rest()
        .then(|| alloc::sync::Arc::clone(&part.rest))
}

/// Signal a component's rest event outside [`POWER`].
pub(super) fn signal_rest(event: Option<alloc::sync::Arc<RestEvent>>) {
    if let Some(ev) = event {
        ev.event().set();
    }
}

/// Put `fx` on the worker's list. Returns whether a worker is to be
/// started ([`start_worker`], once the lock is released). The list was
/// given room for every registered device when each was registered.
pub(super) fn enqueue(power: &mut Power, fx: &mut Fx, fx_ptr: FxPtr) -> bool {
    // Never re-enqueue a device that is unregistering (`!fx.leaving.is_null()`):
    // `unlink_locked` already detached it from `power.fx` and is waiting for
    // active `ServingPin`s to drain before freeing `Fx`.
    if fx.queued || !fx.leaving.is_null() {
        return false;
    }
    fx.queued = true;
    power.fx_work.push(fx_ptr);
    !core::mem::replace(&mut power.fx_working, true)
}

pub(super) fn start_worker() {
    // SAFETY: the item is on no queue: a worker is started only when
    // none is at work or queued.
    unsafe { work::queue_raw(WORKER.as_ptr(), DELAYED_WORK_QUEUE) };
}

/// Tell the driver what is owed about component `index`, one thing
/// after another, until nothing is: the active-condition callback at
/// the IRQL of this thread, the idle-condition callback at
/// `DISPATCH_LEVEL`, where the pinned kernel makes it (under the
/// component's spin lock, `PopFxIdleWorker`). A device with no
/// idle-condition callback is taken to have completed at once, as by
/// the pinned kernel.
///
/// When `step` is `Some`, it was already claimed atomically under
/// [`POWER`] by the caller; follow-up transitions are claimed under the
/// same [`POWER`] acquisition that records `told_active` / `told_idle`.
///
/// # Safety
/// As [`locked`]; any `step` was just claimed from `part.state.owed()` on
/// this device and component, and the device's callbacks may be called.
unsafe fn drive(fx_ptr: FxPtr, index: u32, mut step: Option<(Tell, usize, PO_FX_CALLBACKS)>) {
    loop {
        let Some((tell, context, callbacks)) = step.take().or_else(|| {
            // SAFETY: `fx_ptr` is pinned by the caller's `serving` count.
            let (first, rest_ev) = unsafe {
                locked(fx_ptr, |_, fx| {
                    let (context, callbacks) = (fx.context, fx.callbacks);
                    let part = &mut fx.parts[index as usize];
                    let first = part.state.owed().map(|t| (t, context, callbacks));
                    let rest_ev = rest_event_if_ready(part);
                    (first, rest_ev)
                })
            };
            signal_rest(rest_ev);
            first
        }) else {
            return;
        };
        let arguments = [context, index as usize, 0, 0];
        let (next, rest_ev) = match tell {
            Tell::Active => {
                let routine = callbacks.ComponentActiveConditionCallback;
                if !routine.is_null() {
                    // SAFETY: the routine the driver registered.
                    // Nothing is held: if it is unwound the component
                    // stays as it is, its transition never finished.
                    unsafe { seh::call(routine.addr(), arguments, &Guard::Nothing) };
                }
                // SAFETY: `fx_ptr` is pinned by the caller's `serving` count.
                unsafe {
                    locked(fx_ptr, |_, fx| {
                        let (context, callbacks) = (fx.context, fx.callbacks);
                        let part = &mut fx.parts[index as usize];
                        part.state.told_active();
                        let next = part.state.owed().map(|t| (t, context, callbacks));
                        let rest_ev = rest_event_if_ready(part);
                        (next, rest_ev)
                    })
                }
            }
            Tell::Idle => {
                let routine = callbacks.ComponentIdleConditionCallback;
                if !routine.is_null() {
                    let raised = irql::raise_to(irql::DISPATCH_LEVEL);
                    seh::drop_on_unwind(raised, |_| {
                        // SAFETY: the routine the driver registered. If it
                        // unwinds, `drop_on_unwind` drops `raised` and restores IRQL.
                        unsafe { seh::call(routine.addr(), arguments, &Guard::Nothing) };
                    });
                }
                // SAFETY: `fx_ptr` is pinned by the caller's `serving` count.
                unsafe {
                    locked(fx_ptr, |_, fx| {
                        let (context, callbacks) = (fx.context, fx.callbacks);
                        let part = &mut fx.parts[index as usize];
                        if routine.is_null() {
                            part.state.idle_completed().ok();
                        }
                        part.state.told_idle();
                        let next = part.state.owed().map(|t| (t, context, callbacks));
                        let rest_ev = rest_event_if_ready(part);
                        (next, rest_ev)
                    })
                }
            }
        };
        signal_rest(rest_ev);
        if next.is_none() {
            return;
        }
        step = next;
    }
}

/// Wait until component `index` is at rest.
///
/// # Safety
/// `fx_ptr` is a registered device and stays one; the caller is below
/// `DISPATCH_LEVEL`.
unsafe fn await_rest(fx_ptr: FxPtr, index: u32) {
    loop {
        // SAFETY: per the contract.
        let (at_rest, rest) = unsafe {
            locked(fx_ptr, |_, fx| {
                let part = &fx.parts[index as usize];
                (part.state.at_rest(), alloc::sync::Arc::clone(&part.rest))
            })
        };
        if at_rest {
            return;
        }
        // Clear `rest` outside `POWER` (`DispatcherObject` precedes `TableLeaf`),
        // then re-check `at_rest` under `POWER` so a concurrent signal is never lost.
        rest.event().clear();
        // SAFETY: per the contract.
        let now_at_rest =
            unsafe { locked(fx_ptr, |_, fx| fx.parts[index as usize].state.at_rest()) };
        if now_at_rest {
            // Re-signal in case another waiter is sleeping on `rest`.
            rest.event().set();
            return;
        }
        rest.event().wait(None);
    }
}

/// The worker's routine: for each device on the list, tell its driver
/// what is owed about each of its components.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn serve(_: *mut c_void) {
    loop {
        let next = {
            let mut power = POWER.lock();
            if power.fx_work.is_empty() {
                power.fx_working = false;
                None
            } else {
                let fx_ptr = power.fx_work.remove(0);
                // SAFETY: a device on the list is live; under the
                // lock.
                let fx = unsafe { &mut *fx_ptr.as_ptr() };
                fx.queued = false;
                fx.serving += 1;
                Some((fx_ptr, u32::try_from(fx.parts.len()).unwrap_or(u32::MAX)))
            }
        };
        let Some((fx_ptr, parts)) = next else {
            return;
        };
        seh::drop_on_unwind(ServingPin(fx_ptr), |_| {
            for index in 0..parts {
                // SAFETY: `fx_ptr` is pinned by `ServingPin` across the loop.
                unsafe { drive(fx_ptr, index, None) };
            }
        });
    }
}

/// What a driver described, read out of its memory.
pub(super) struct Read {
    pub(super) flags: u64,
    pub(super) callbacks: PO_FX_CALLBACKS,
    pub(super) directed: [usize; 2],
    pub(super) directed_timeout: u32,
    pub(super) context: usize,
    /// Each component's `IdleStateCount`, `DeepestWakeableIdleState`
    /// and how many providers it names.
    pub(super) components: Vec<(u32, u32, u32)>,
    /// The providers named, component after component.
    pub(super) providers: Vec<u32>,
}

/// Read a `PO_FX_DEVICE` of any of its three versions. `Err` is the
/// status to refuse it with.
///
/// # Safety
/// `described` is a `PO_FX_DEVICE` as the driver's version lays it
/// out, with the components and provider lists it names.
pub(super) unsafe fn read(described: *const c_void) -> Result<Read, NTSTATUS> {
    // SAFETY: `described` points to a readable `PO_FX_DEVICE` header starting with `Version`.
    let version = unsafe { described.cast::<u32>().read_unaligned() };
    let (head, count, first, v1) = match version {
        PO_FX_VERSION_V1 => {
            // SAFETY: `version == PO_FX_VERSION_V1`, so `described` holds a `PO_FX_DEVICE_V1`.
            let device = unsafe { described.cast::<PO_FX_DEVICE_V1>().read_unaligned() };
            (
                (0, device.Callbacks, [0; 2], 0, device.DeviceContext.addr()),
                device.ComponentCount,
                PO_FX_DEVICE_V1_COMPONENTS,
                true,
            )
        }
        PO_FX_VERSION_V2 => {
            // SAFETY: `version == PO_FX_VERSION_V2`, so `described` holds a `PO_FX_DEVICE_V2`.
            let device = unsafe { described.cast::<PO_FX_DEVICE_V2>().read_unaligned() };
            (
                (
                    device.Flags,
                    device.Callbacks,
                    [0; 2],
                    0,
                    device.DeviceContext.addr(),
                ),
                device.ComponentCount,
                PO_FX_DEVICE_V2_COMPONENTS,
                false,
            )
        }
        PO_FX_VERSION_V3 => {
            // SAFETY: `version == PO_FX_VERSION_V3`, so `described` holds a `PO_FX_DEVICE_V3`.
            let device = unsafe { described.cast::<PO_FX_DEVICE_V3>().read_unaligned() };
            let up = device.DirectedPowerUpCallback;
            let down = device.DirectedPowerDownCallback;
            // Both or neither.
            if up.is_null() != down.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            (
                (
                    device.Flags,
                    device.Callbacks,
                    [up.addr(), down.addr()],
                    device.DirectedFxTimeoutInSeconds,
                    device.DeviceContext.addr(),
                ),
                device.ComponentCount,
                PO_FX_DEVICE_V3_COMPONENTS,
                false,
            )
        }
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    if count == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut components = Vec::new();
    components
        .try_reserve_exact(count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut providers = Vec::new();
    let first = described.cast::<u8>().wrapping_add(first);
    for index in 0..count as usize {
        if v1 {
            // SAFETY: `index < count` lies within the driver-supplied V1 component array.
            let component = unsafe {
                first
                    .cast::<PO_FX_COMPONENT_V1>()
                    .wrapping_add(index)
                    .read_unaligned()
            };
            components.push((
                component.IdleStateCount,
                component.DeepestWakeableIdleState,
                0,
            ));
            continue;
        }
        // SAFETY: `index < count` lies within the driver-supplied V2/V3 component array.
        let component = unsafe {
            first
                .cast::<PO_FX_COMPONENT_V2>()
                .wrapping_add(index)
                .read_unaligned()
        };
        let named = component.ProviderCount;
        components.push((
            component.IdleStateCount,
            component.DeepestWakeableIdleState,
            named,
        ));
        // A count the device cannot have is refused before the
        // list it would describe is read.
        if named >= count {
            return Err(STATUS_INVALID_PARAMETER);
        }
        providers
            .try_reserve(named as usize)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let list = component.Providers;
        for at in 0..named as usize {
            // SAFETY: `at < named` lies within the component's provider index array.
            providers.push(unsafe { list.wrapping_add(at).read_unaligned() });
        }
    }
    let (flags, callbacks, directed, directed_timeout, context) = head;
    Ok(Read {
        flags,
        callbacks,
        directed,
        directed_timeout,
        context,
        components,
        providers,
    })
}

/// Whether the pinned kernel accepts what was read
/// (`crate::lib::power::fx::registration`).
pub(super) fn accepted(read: &Read) -> Result<bool, NTSTATUS> {
    let mut described = Vec::new();
    described
        .try_reserve_exact(read.components.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut rest = read.providers.as_slice();
    for &(idle_states, deepest_wakeable, named) in &read.components {
        let (providers, after) = rest.split_at(named as usize);
        rest = after;
        described.push(Described {
            idle_states,
            deepest_wakeable,
            providers,
        });
    }
    let callbacks = &read.callbacks;
    let three = !callbacks.ComponentActiveConditionCallback.is_null()
        && !callbacks.ComponentIdleConditionCallback.is_null()
        && !callbacks.ComponentIdleStateCallback.is_null();
    Ok(registration(&described, three))
}

/// The Plug and Play manager is about to start the device whose stack
/// has `pdo` at the bottom: from now on its drivers may register it
/// with the framework. Windows' `PnpStartDevice` calls
/// `PoFxPrepareDevice` here, and `PoFxRegisterDevice` refuses a device
/// that was not prepared.
///
/// # Safety
/// `pdo` is a live device object, the bottom of its stack.
pub(crate) unsafe fn prepare_device(pdo: *mut DEVICE_OBJECT) {
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` supplied by the PnP manager.
    let dev = unsafe { device::DevPtr::from_raw(pdo) };
    let mut power = POWER.lock();
    let block = dope(&mut power, &dev);
    // With no memory for the block the device is not prepared, and
    // its drivers' registration is refused.
    if !block.is_null() {
        // SAFETY: `block` is owned by `pdo`'s DOPE under `POWER`.
        unsafe { (*block).fx_prepared = true };
    }
}

/// Unlink a live PoFx registration under `POWER`, returning `(wait, drained_vecs)`.
///
/// # Safety
/// Caller holds `POWER`, `fx_ptr` is present in `power.fx`, and `quiet` is a
/// live, initialized `KEVENT` that remains alive until any `wait` finishes.
unsafe fn unlink_locked(
    power: &mut super::Power,
    fx_ptr: FxPtr,
    fx: &mut Fx,
    quiet: *mut KEVENT,
) -> (bool, Vec<FxPtr>, Vec<FxPtr>) {
    power.fx.retain(|&live| live != fx_ptr);
    power.fx_work.retain(|&queued| queued != fx_ptr);
    let (old_fx, old_work) = if power.fx.is_empty() {
        // Empty lists hold no memory; drop buffers outside the lock.
        (
            core::mem::take(&mut power.fx),
            core::mem::take(&mut power.fx_work),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let block = existing_dope(power, &device::DevPtr::from_ref(&fx.base));
    if !block.is_null() {
        // SAFETY: `block` is owned by `fx.base`'s DOPE under `POWER`.
        let dope_ref = unsafe { &mut *block };
        if dope_ref.fx == fx_ptr.addr() {
            dope_ref.fx = 0;
        }
    }
    let wait = fx.serving != 0;
    if wait {
        fx.leaving = quiet;
    }
    (wait, old_fx, old_work)
}

/// Complete teardown of an unlinked PoFx registration outside `POWER`.
///
/// # Safety
/// `fx_ptr` has been unlinked from `POWER` and `quiet` was registered as its
/// `leaving` event if `wait` is true.
unsafe fn finish_unregister(fx_ptr: FxPtr, wait: bool, quiet: *mut KEVENT) {
    if wait {
        // SAFETY: `quiet` is the live stack `EventSlot` registered as `fx.leaving`.
        unsafe { kcore::wait::wait(Some(quiet.cast()), None) };
    }
    // SAFETY: `fx_ptr` came from `PoolBox::<Fx>::into_raw`, is off every list,
    // and all `serving` workers have finished; dropping `PoolBox<Fx>` runs `Fx`'s
    // destructor (releasing `Fx::base` outside `POWER`) and frees its pool block.
    drop(unsafe { PoolBox::<Fx>::from_raw(fx_ptr.as_ptr()) });
}

/// The Plug and Play manager is removing the device whose stack has
/// `pdo` at the bottom: it is no longer prepared, and a registration
/// its drivers left behind is taken away atomically under `POWER`, as
/// Windows' `IopRemoveDevice` does (`PoFxAbandonDevice`).
///
/// # Safety
/// `pdo` is a live device object, the bottom of its stack. Called at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe fn abandon_device(pdo: *mut DEVICE_OBJECT) {
    let quiet_slot = core::pin::pin!(kcore::EventSlot::new());
    let quiet = quiet_slot.init(kcore::EventKind::Notification, false);
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` supplied by the PnP manager.
    let dev = unsafe { device::DevPtr::from_raw(pdo) };
    let (claimed, old_fx, old_work) = {
        let mut power = POWER.lock();
        let block = existing_dope(&power, &dev);
        if block.is_null() {
            (None, Vec::new(), Vec::new())
        } else {
            let left = {
                // SAFETY: `block` is owned by `pdo`'s DOPE under `POWER`.
                let dope_ref = unsafe { &mut *block };
                dope_ref.fx_prepared = false;
                core::mem::replace(&mut dope_ref.fx, 0)
            };
            if let Some(fx_ptr) = (left != 0)
                .then(|| power.fx.iter().copied().find(|p| p.addr() == left))
                .flatten()
            {
                // SAFETY: `fx_ptr` was found in `power.fx` under `POWER`, so no other `&mut Fx` exists.
                let fx = unsafe { &mut *fx_ptr.as_ptr() };
                // SAFETY: `POWER` is held, `fx_ptr` is live in `power.fx`, and `quiet` outlives `finish_unregister`.
                let (wait, old_fx, old_work) =
                    unsafe { unlink_locked(&mut power, fx_ptr, fx, quiet.as_kevent_ptr()) };
                (Some((fx_ptr, wait)), old_fx, old_work)
            } else {
                (None, Vec::new(), Vec::new())
            }
        }
    };
    drop((old_fx, old_work));
    if let Some((fx_ptr, wait)) = claimed {
        // SAFETY: `fx_ptr` was atomically claimed and unlinked under `POWER`.
        unsafe { finish_unregister(fx_ptr, wait, quiet.as_kevent_ptr()) };
    }
}

/// Take the registration `handle` names away: off the lists, once no
/// worker is making its callbacks, and free it.
///
/// # Safety
/// `handle` is a registered device no thread of its driver is using.
/// Called at `PASSIVE_LEVEL`.
pub(super) unsafe fn unregister(handle: *mut c_void) {
    let quiet_slot = core::pin::pin!(kcore::EventSlot::new());
    let quiet = quiet_slot.init(kcore::EventKind::Notification, false);
    let (fx_ptr, wait, old_fx, old_work) = with(
        "PoFxUnregisterDevice",
        handle.addr(),
        |power, fx_ptr, fx| {
            // SAFETY: `with` holds `POWER` and verified `fx_ptr` is live in `power.fx`.
            let (wait, old_fx, old_work) =
                unsafe { unlink_locked(power, fx_ptr, fx, quiet.as_kevent_ptr()) };
            (fx_ptr, wait, old_fx, old_work)
        },
    );
    drop((old_fx, old_work));
    // SAFETY: `fx_ptr` was unlinked under `POWER` above.
    unsafe { finish_unregister(fx_ptr, wait, quiet.as_kevent_ptr()) };
}

/// The flags of an activation or an idling, checked as the pinned
/// kernel checks them: both at once is no request at all.
pub(super) fn checked_flags(handle_addr: usize, index: u32, flags: u32) -> (bool, bool) {
    let blocking = flags & FLAG_BLOCKING != 0;
    let other_thread = flags & FLAG_ASYNC_ONLY != 0;
    if blocking && other_thread {
        misuse(FX_BAD_ARGUMENT, handle_addr, index as usize, 1);
    }
    (blocking, other_thread)
}

/// What a `PoFxActivateComponent` / `PoFxIdleComponent` transition must do
/// after releasing [`POWER`], having already claimed any synchronous callback
/// or queued async work atomically under [`POWER`].
pub(super) struct Transition {
    first: Option<(Tell, usize, PO_FX_CALLBACKS)>,
    rest_ev: Option<alloc::sync::Arc<RestEvent>>,
    start_worker: bool,
}

/// Claim a synchronous transition or enqueue async work under [`POWER`],
/// immediately after updating `part.state`, so a concurrent worker sweeping
/// the device for another component can never hijack a synchronous transition
/// of an at-rest component.
pub(super) fn prepare_transition(
    power: &mut Power,
    fx: &mut Fx,
    fx_ptr: FxPtr,
    index: u32,
    other_thread: bool,
) -> Transition {
    let (context, callbacks) = (fx.context, fx.callbacks);
    let (first, rest_ev, need_async) = {
        let part = &mut fx.parts[index as usize];
        if other_thread {
            (None, rest_event_if_ready(part), !part.state.at_rest())
        } else {
            let first = part.state.owed().map(|t| (t, context, callbacks));
            let rest_ev = rest_event_if_ready(part);
            (first, rest_ev, false)
        }
    };
    let start_worker = need_async && enqueue(power, fx, fx_ptr);
    fx.serving += 1;
    Transition {
        first,
        rest_ev,
        start_worker,
    }
}

/// After a component's count changed: signal any at-rest waiter, run the
/// claimed synchronous transition or wake the worker, and wait for the
/// component to be at rest if the caller asked to.
///
/// # Safety
/// `fx_ptr` is a registered device pinned by a live [`ServingPin`] and `index`
/// is one of its components.
pub(super) unsafe fn settle(fx_ptr: FxPtr, index: u32, blocking: bool, transition: Transition) {
    signal_rest(transition.rest_ev);
    if transition.start_worker {
        start_worker();
    } else if let Some(first) = transition.first {
        // SAFETY: `fx_ptr` is pinned by the caller's `ServingPin` and `first` was claimed under `POWER`.
        unsafe { drive(fx_ptr, index, Some(first)) };
    }
    if blocking {
        // SAFETY: `fx_ptr` is pinned by the caller's `ServingPin` and blocking callers are below `DISPATCH_LEVEL`.
        unsafe { await_rest(fx_ptr, index) };
    }
}

/// RAII pin holding an increment on `Fx::serving` so concurrent
/// `PoFxUnregisterDevice` / `abandon_device` waits until post-lock
/// `signal_rest` / `settle` operations finish touching `Fx` and `Part::rest`.
pub(super) struct ServingPin(pub(super) FxPtr);

impl Drop for ServingPin {
    fn drop(&mut self) {
        // SAFETY: `self.0` was pinned by incrementing `fx.serving` under `POWER`.
        let leaving = unsafe {
            locked(self.0, |_, fx| {
                fx.serving -= 1;
                if fx.serving == 0 {
                    fx.leaving
                } else {
                    core::ptr::null_mut()
                }
            })
        };
        if !leaving.is_null() {
            // SAFETY: stack `EventSlot` of thread waiting in `finish_unregister`.
            unsafe { kcore::wait::set_event_raw(leaving, 0) };
        }
    }
}

/// [`PoFxIdleComponent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pofxidlecomponent):
/// the driver has stopped using component `index`. When the last
/// activation goes, the driver's `ComponentIdleConditionCallback` is
/// called, at `DISPATCH_LEVEL`, and the component is idle once the
/// driver has answered with `PoFxCompleteIdleCondition`. The flags are
/// Release one component activation reference on `handle_addr`.
pub(super) fn idle_component(handle_addr: usize, index: u32, flags: u32) {
    let (blocking, other_thread) = checked_flags(handle_addr, index, flags);
    if blocking {
        irql::expect_passive("idling a component and waiting for it");
    }
    let (fx_ptr, transition) = with("PoFxIdleComponent", handle_addr, |power, fx_ptr, fx| {
        if part(fx, handle_addr, index).state.idle().is_err() {
            misuse(FX_NOT_ACTIVATED, handle_addr, 0, 0);
        }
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

/// `PO_FX_FLAG_PERF_PEP_OPTIONAL`: register the states even if the
/// platform extension does not handle them.
pub(super) const PERF_PEP_OPTIONAL: u64 = 1;

#[cfg(feature = "selftest")]
/// What the self-tests look at.
pub(crate) struct TestState {
    /// How many devices are registered.
    pub devices: usize,
    /// The device's components: activations outstanding, whether at
    /// rest, latency, residency.
    pub parts: Vec<(u32, bool, u64, u64)>,
    pub started: bool,
    pub idle_timeout: u64,
    pub flags: u64,
    pub directed: [usize; 2],
    pub directed_timeout: u32,
    pub watchdog: Option<(usize, bool, usize)>,
    pub reported_on: bool,
    pub serving: u32,
    pub queued: bool,
    pub other_callbacks: [usize; 4],
}

#[cfg(feature = "selftest")]
/// For the self-tests: the state of the device `handle` names.
pub(crate) fn test_state(handle: *mut c_void) -> TestState {
    with(
        "the power framework's test",
        handle.addr(),
        |power, _, fx| TestState {
            devices: power.fx.len(),
            parts: fx
                .parts
                .iter()
                .map(|part| {
                    (
                        part.state.count(),
                        part.state.at_rest(),
                        part.latency,
                        part.residency,
                    )
                })
                .collect(),
            started: fx.started,
            idle_timeout: fx.idle_timeout,
            flags: fx.flags,
            directed: fx.directed,
            directed_timeout: fx.directed_timeout,
            watchdog: fx.watchdog,
            reported_on: fx.reported_on,
            serving: fx.serving,
            queued: fx.queued,
            other_callbacks: [
                fx.callbacks.ComponentIdleStateCallback.addr(),
                fx.callbacks.DevicePowerRequiredCallback.addr(),
                fx.callbacks.DevicePowerNotRequiredCallback.addr(),
                fx.callbacks.PowerControlCallback.addr(),
            ],
        },
    )
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many devices are registered.
pub(crate) fn test_devices() -> usize {
    POWER.lock().fx.len()
}
