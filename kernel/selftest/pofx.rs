//! The runtime power framework, driven as a driver drives it: a device
//! registered as components, activated and idled, its callbacks
//! watched.

use super::po::Pair;
use crate::kcore::{self, Rank, SpinLock, irql, wait};
use crate::lib::bootinfo::BootInfo;
use crate::lib::power::fx::{FLAG_ASYNC_ONLY, FLAG_BLOCKING};
use crate::memory::pool;
use crate::power::{exports as po_exp, fx};
use crate::test::{Group, Report, Slot};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use nk_ntabi::ex::GUID;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::po::*;
use nk_ntabi::status::*;

pub(super) static GROUP: Group = Group {
    names: &["po.fx-register", "po.fx-active-idle", "po.fx-no-extension"],
    run,
    manual: false,
};

fn run(r: &mut Report, _: &BootInfo) {
    let mut numbered = |name: &str, result: Result<u32, &'static str>| match result {
        Ok(n) => r.ok_with(name, format_args!("{n} checked")),
        Err(why) => r.fail(name, format_args!("{why}")),
    };
    numbered("po.fx-register", register());
    numbered("po.fx-active-idle", active_idle());
    numbered("po.fx-no-extension", no_extension());
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];

/// The context the test's device registers with.
const CONTEXT: usize = 0x00C0_FFEE;

/// What a callback was: `KIND << 16 | component << 8 | IRQL`, with
/// `ELSEWHERE` if it ran in a thread other than the test's.
const ACTIVE: u32 = 1;
const IDLE: u32 = 2;
const ELSEWHERE: u32 = 1 << 31;
static LOG: SpinLock<([u32; 16], usize)> = SpinLock::new(Rank::TableLeaf, ([0; 16], 0));
/// The test's thread.
static TEST_THREAD: AtomicUsize = AtomicUsize::new(0);
/// Whether the idle-condition callback completes the transition
/// itself, as `storport.sys` and `pci.sys` do.
static COMPLETES: AtomicU32 = AtomicU32::new(1);
/// How often a callback NK never makes was made, or one was handed a
/// context that is not the device's.
static WRONG: AtomicU32 = AtomicU32::new(0);
/// The device's handle, for the idle-condition callback.
static HANDLE: AtomicUsize = AtomicUsize::new(0);
/// Set when a callback has been made.
static TOLD: Slot<KEVENT> = Slot::new();
/// When non-zero, `active_condition` raises an SEH exception to exercise
/// `ServingPin` release across driver unwinds.
static RAISE_ACTIVE: AtomicU32 = AtomicU32::new(0);
/// Handle used by `activate_component_0` inside `except::raises`.
static UNWIND_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

const fn event(kind: u32, component: u32, level: u8) -> u32 {
    kind << 16 | component << 8 | level as u32
}

fn log(kind: u32, context: *mut c_void, component: u32) {
    if context.addr() != CONTEXT {
        WRONG.fetch_add(1, Ordering::AcqRel);
    }
    let mut what = event(kind, component, irql::current());
    if kcore::pcr::current_thread().addr() != TEST_THREAD.load(Ordering::Acquire) {
        what |= ELSEWHERE;
    }
    let mut guard = LOG.lock();
    let (buf, n) = &mut *guard;
    if *n < buf.len() {
        buf[*n] = what;
    }
    *n += 1;
}

/// What has been logged since the last call.
fn logged() -> Vec<u32> {
    let (snapshot, n) = {
        let mut guard = LOG.lock();
        let (buf, n) = &mut *guard;
        let count = (*n).min(buf.len());
        let snapshot = *buf;
        *n = 0;
        (snapshot, count)
    };
    snapshot[..n].to_vec()
}

/// Wait until `count` callbacks have been logged.
fn await_logged(count: usize) {
    while LOG.lock().1 < count {
        // SAFETY: the event the callbacks set, initialised by the test.
        unsafe {
            wait::wait(Some(TOLD.ptr().cast()), None);
            wait::clear_event_raw(TOLD.ptr());
        }
    }
}

/// The driver's `ComponentActiveConditionCallback`.
///
/// # Safety
/// Called as one.
unsafe extern "C" fn active_condition(context: *mut c_void, component: u32) {
    log(ACTIVE, context, component);
    if RAISE_ACTIVE.swap(0, Ordering::AcqRel) != 0 {
        super::except::raise(super::except::CODE as usize);
    }
    // SAFETY: the test's event.
    unsafe { wait::set_event_raw(TOLD.ptr(), 0) };
}

extern "C" fn activate_component_0(_: usize) {
    let handle = UNWIND_HANDLE.load(Ordering::Acquire);
    // SAFETY: `UNWIND_HANDLE` holds the live test registration during `raises`.
    unsafe { po_exp::PoFxActivateComponent(handle, 0, 0) };
}

/// The driver's `ComponentIdleConditionCallback`.
///
/// # Safety
/// Called as one.
unsafe extern "C" fn idle_condition(context: *mut c_void, component: u32) {
    log(IDLE, context, component);
    // SAFETY: the test's device and event.
    unsafe {
        if COMPLETES.load(Ordering::Acquire) != 0 {
            let handle = core::ptr::without_provenance_mut(HANDLE.load(Ordering::Acquire));
            po_exp::PoFxCompleteIdleCondition(handle, component);
        }
        wait::set_event_raw(TOLD.ptr(), 0);
    }
}

/// A callback NK never makes: a change of F-state, the device's power
/// required or not, a request of the platform extension's, a directed
/// transition.
///
/// # Safety
/// Never called.
unsafe extern "C" fn never() {
    WRONG.fetch_add(1, Ordering::AcqRel);
}

fn callbacks() -> PO_FX_CALLBACKS {
    PO_FX_CALLBACKS {
        ComponentActiveConditionCallback: active_condition as *mut c_void,
        ComponentIdleConditionCallback: idle_condition as *mut c_void,
        ComponentIdleStateCallback: never as *mut c_void,
        DevicePowerRequiredCallback: never as *mut c_void,
        DevicePowerNotRequiredCallback: never as *mut c_void,
        PowerControlCallback: never as *mut c_void,
    }
}

const NO_CALLBACKS: PO_FX_CALLBACKS = PO_FX_CALLBACKS {
    ComponentActiveConditionCallback: core::ptr::null_mut(),
    ComponentIdleConditionCallback: core::ptr::null_mut(),
    ComponentIdleStateCallback: core::ptr::null_mut(),
    DevicePowerRequiredCallback: core::ptr::null_mut(),
    DevicePowerNotRequiredCallback: core::ptr::null_mut(),
    PowerControlCallback: core::ptr::null_mut(),
};

const ID: GUID = GUID {
    Data1: 0x4E4B_0001,
    Data2: 0,
    Data3: 0,
    Data4: [0; 8],
};

/// A version 1 device with one component.
#[repr(C)]
struct DeviceV1 {
    head: PO_FX_DEVICE_V1,
    components: [PO_FX_COMPONENT_V1; 1],
}

/// A version 2 device with two components.
#[repr(C)]
struct DeviceV2 {
    head: PO_FX_DEVICE_V2,
    components: [PO_FX_COMPONENT_V2; 2],
}

/// A version 3 device with two components.
#[repr(C)]
struct DeviceV3 {
    head: PO_FX_DEVICE_V3,
    components: [PO_FX_COMPONENT_V2; 2],
}

fn component_v2(idle_states: u32, deepest_wakeable: u32) -> PO_FX_COMPONENT_V2 {
    PO_FX_COMPONENT_V2 {
        Id: ID,
        Flags: 0,
        DeepestWakeableIdleState: deepest_wakeable,
        IdleStateCount: idle_states,
        // Never read: NK asks for no F-state.
        IdleStates: core::ptr::null_mut(),
        ProviderCount: 0,
        Providers: core::ptr::null_mut(),
    }
}

fn device_v1(callbacks: PO_FX_CALLBACKS, components: u32, idle_states: u32) -> DeviceV1 {
    DeviceV1 {
        head: PO_FX_DEVICE_V1 {
            Version: PO_FX_VERSION_V1,
            ComponentCount: components,
            Callbacks: callbacks,
            DeviceContext: core::ptr::without_provenance_mut(CONTEXT),
        },
        components: [PO_FX_COMPONENT_V1 {
            Id: ID,
            IdleStateCount: idle_states,
            DeepestWakeableIdleState: 0,
            IdleStates: core::ptr::null_mut(),
        }],
    }
}

fn device_v2(callbacks: PO_FX_CALLBACKS, idle_states: [u32; 2]) -> DeviceV2 {
    DeviceV2 {
        head: PO_FX_DEVICE_V2 {
            Version: PO_FX_VERSION_V2,
            Flags: 0,
            Callbacks: callbacks,
            DeviceContext: core::ptr::without_provenance_mut(CONTEXT),
            ComponentCount: 2,
        },
        components: [
            component_v2(idle_states[0], 0),
            component_v2(idle_states[1], 0),
        ],
    }
}

fn device_v3(up: usize, down: usize) -> DeviceV3 {
    DeviceV3 {
        head: PO_FX_DEVICE_V3 {
            Version: PO_FX_VERSION_V3,
            Flags: 0x6,
            Callbacks: callbacks(),
            DirectedPowerUpCallback: core::ptr::without_provenance_mut(up),
            DirectedPowerDownCallback: core::ptr::without_provenance_mut(down),
            DirectedFxTimeoutInSeconds: 77,
            DeviceContext: core::ptr::without_provenance_mut(CONTEXT),
            ComponentCount: 2,
        },
        components: [component_v2(3, 2), component_v2(1, 0)],
    }
}

/// Register what `described` describes for the pair's function device.
///
/// # Safety
/// `described` is a `PO_FX_DEVICE`.
unsafe fn try_register<T>(pair: &Pair, described: &T) -> (NTSTATUS, *mut c_void) {
    let mut handle = core::ptr::null_mut();
    // SAFETY: per the contract; a device of the test's.
    let status = unsafe {
        po_exp::PoFxRegisterDevice(
            pair.fdo,
            core::ptr::from_ref(described).cast(),
            &raw mut handle,
        )
    };
    (status, handle)
}

fn start_test() {
    TEST_THREAD.store(kcore::pcr::current_thread().addr(), Ordering::Release);
    WRONG.store(0, Ordering::Release);
    COMPLETES.store(1, Ordering::Release);
    logged();
    // SAFETY: static storage for an event nothing waits on.
    unsafe { wait::init_event_raw(TOLD.ptr(), crate::kcore::EventKind::Notification, false) };
}

/// A device is registered only once the Plug and Play manager has
/// begun to start it, and only with valid `PO_FX_DEVICE` component
/// descriptions (`crate::lib::power::fx::registration`); each version of
/// the description is read; a registration left behind goes when the
/// device is removed. Returns the facts
/// checked.
fn register() -> Result<u32, &'static str> {
    start_test();
    let blocks = pool::usage().blocks;
    let devices = fx::test_devices();
    let checked = (|| {
        let pair = Pair::build()?;
        let good = device_v1(NO_CALLBACKS, 1, 1);
        // SAFETY: descriptions in locals, laid out as their versions.
        unsafe {
            let mut handle = core::ptr::null_mut();
            if po_exp::PoFxRegisterDevice(
                core::ptr::null_mut(),
                (&raw const good).cast(),
                &raw mut handle,
            ) != STATUS_INVALID_PARAMETER
            {
                return Err("a registration for no device was not refused");
            }
            if try_register(&pair, &good).0 != STATUS_INVALID_PARAMETER {
                return Err("a device with no device node was registered");
            }
            pair.enumerated(true);
            if try_register(&pair, &good).0 != STATUS_DEVICE_NOT_READY {
                return Err("a device that is not being started was registered");
            }
            fx::prepare_device(pair.pdo);

            let mut unknown = device_v1(NO_CALLBACKS, 1, 1);
            unknown.head.Version = 4;
            let refused: [(NTSTATUS, &str); 6] = [
                (
                    try_register(&pair, &unknown).0,
                    "a version Windows does not define was registered",
                ),
                (
                    try_register(&pair, &device_v1(NO_CALLBACKS, 0, 1)).0,
                    "a device with no component was registered",
                ),
                (
                    try_register(&pair, &device_v1(callbacks(), 1, 0)).0,
                    "a component with no F-state was registered",
                ),
                (
                    try_register(&pair, &device_v2(NO_CALLBACKS, [1, 2])).0,
                    "a component with low-power states and no callbacks was registered",
                ),
                (
                    try_register(&pair, &device_v3(0x1000, 0)).0,
                    "one directed callback without the other was registered",
                ),
                (
                    try_register(&pair, &device_v3(0, 0x2000)).0,
                    "one directed callback without the other was registered",
                ),
            ];
            for (status, why) in refused {
                if status != STATUS_INVALID_PARAMETER {
                    return Err(why);
                }
            }
            if fx::test_devices() != devices {
                return Err("a refused registration left a device behind");
            }

            // Version 1.
            let (status, handle) = try_register(&pair, &good);
            if status != STATUS_SUCCESS || handle.is_null() {
                return Err("a version 1 device was not registered");
            }
            let state = fx::test_state(handle);
            if state.devices != devices + 1
                || state.parts != [(1, true, 0, 0)]
                || state.started
                || state.other_callbacks != [0; 4]
            {
                return Err("a version 1 device was not registered as it was described");
            }
            po_exp::PoFxUnregisterDevice(handle);

            // Version 3, as `storport.sys` registers.
            let (status, handle) = try_register(&pair, &device_v3(0x1000, 0x2000));
            if status != STATUS_SUCCESS {
                return Err("a version 3 device was not registered");
            }
            let state = fx::test_state(handle);
            let never = never as *const () as usize;
            if state.parts != [(1, true, 0, 0), (1, true, 0, 0)]
                || state.flags != 0x6
                || state.directed != [0x1000, 0x2000]
                || state.directed_timeout != 77
                || state.other_callbacks != [never; 4]
            {
                return Err("a version 3 device was not registered as it was described");
            }

            // Left behind by its driver: it goes when the device is
            // removed, and the device is no longer prepared. A second
            // abandon must be an atomic no-op.
            fx::abandon_device(pair.pdo);
            fx::abandon_device(pair.pdo);
            if fx::test_devices() != devices {
                return Err("a registration was not taken away when its device was removed");
            }
            if try_register(&pair, &good).0 != STATUS_DEVICE_NOT_READY {
                return Err("a removed device could still be registered");
            }
        }
        Ok(13)
    })();
    if checked.is_ok() && pool::usage().blocks != blocks {
        return Err("a registration was not freed");
    }
    checked
}

/// The registered device of the two tests below.
struct Registered {
    pair: Pair,
    handle: *mut c_void,
}

impl Registered {
    fn new() -> Result<Self, &'static str> {
        start_test();
        let pair = Pair::build()?;
        pair.enumerated(true);
        // SAFETY: a device of the test's, described in a local.
        let (status, handle) = unsafe {
            fx::prepare_device(pair.pdo);
            try_register(&pair, &device_v2(callbacks(), [1, 2]))
        };
        if status != STATUS_SUCCESS {
            return Err("the test's device was not registered");
        }
        HANDLE.store(handle.addr(), Ordering::Release);
        Ok(Self { pair, handle })
    }

    /// Each component's activations outstanding, and whether it is at
    /// rest.
    fn parts(&self) -> Vec<(u32, bool)> {
        fx::test_state(self.handle)
            .parts
            .iter()
            .map(|&(count, at_rest, ..)| (count, at_rest))
            .collect()
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        // SAFETY: the registration made above, which no thread uses.
        unsafe {
            po_exp::PoFxUnregisterDevice(self.handle);
            fx::abandon_device(self.pair.pdo);
        }
    }
}

/// Components are counted and their driver told, in order: nothing
/// while a component the driver holds stays active; the idle condition
/// at `DISPATCH_LEVEL` when the last activation goes, finished by the
/// driver's completion; the active condition in the caller's thread, or
/// from a worker when asked for or when it follows a completion.
/// Returns the facts checked.
fn active_idle() -> Result<u32, &'static str> {
    let devices = fx::test_devices();
    let blocks = pool::usage().blocks;
    let checked = (|| {
        let device = Registered::new()?;
        let handle = device.handle;
        let passive = irql::PASSIVE_LEVEL;
        let dispatch = irql::DISPATCH_LEVEL;
        // The driver holds component 0 before power management
        // starts; starting gives up registration's activation of
        // each: 0 stays active, untold, and 1 becomes idle.
        let activate = |c, f| {
            // SAFETY: `handle` is this test's live PoFx registration.
            unsafe { po_exp::PoFxActivateComponent(handle, c, f) };
        };
        let idle = |c, f| {
            // SAFETY: `handle` is this test's live PoFx registration.
            unsafe { po_exp::PoFxIdleComponent(handle, c, f) };
        };
        activate(0, 0);
        if !logged().is_empty() || device.parts() != [(2, true), (1, true)] {
            return Err("activating an active component told the driver something");
        }
        // SAFETY: `handle` is live.
        unsafe { po_exp::PoFxStartDevicePowerManagement(handle) };
        if logged() != [event(IDLE, 1, dispatch)] {
            return Err("starting power management did not idle the unused component alone");
        }
        if device.parts() != [(1, true), (0, true)] || !fx::test_state(handle).started {
            return Err("starting power management did not give up each activation");
        }

        // The first activation of an idle component: told here,
        // before the call returns.
        activate(1, 0);
        if logged() != [event(ACTIVE, 1, passive)] {
            return Err("activating an idle component did not tell the driver at once");
        }
        // A second activation, and giving it up: nothing.
        activate(1, 0);
        idle(1, 0);
        if !logged().is_empty() || device.parts()[1] != (1, true) {
            return Err("a component that stayed active was reported");
        }

        // The last activation goes, and the driver takes its time
        // to complete: the component is not idle yet, and an
        // activation meanwhile waits.
        COMPLETES.store(0, Ordering::Release);
        idle(1, 0);
        if logged() != [event(IDLE, 1, dispatch)] || device.parts()[1] != (0, false) {
            return Err("idling a component did not leave it waiting for its driver");
        }
        activate(1, 0);
        if !logged().is_empty() || device.parts()[1] != (1, false) {
            return Err("a component was told active while it was still becoming idle");
        }
        // The driver completes: a worker tells it the component is
        // active again.
        // SAFETY: `handle` is live.
        unsafe { po_exp::PoFxCompleteIdleCondition(handle, 1) };
        await_logged(1);
        if logged() != [event(ACTIVE, 1, passive) | ELSEWHERE] {
            return Err("completing the idle condition did not activate the component");
        }
        COMPLETES.store(1, Ordering::Release);

        // From another thread, when asked for.
        idle(1, FLAG_ASYNC_ONLY);
        await_logged(1);
        if logged() != [event(IDLE, 1, dispatch) | ELSEWHERE] {
            return Err("an idling asked for from another thread was not made from one");
        }
        // A blocking activation returns when the driver has been
        // told. The idle transition above may still be finishing
        // in the worker: the activation waits for that too.
        activate(1, FLAG_BLOCKING);
        let told = logged();
        if told.len() != 1 || told[0] & !ELSEWHERE != event(ACTIVE, 1, passive) {
            return Err("a blocking activation returned before the driver was told");
        }
        if device.parts() != [(1, true), (1, true)] {
            return Err("the components are not active and at rest");
        }
        // Component 0 at last: the driver's own activation goes.
        idle(0, FLAG_BLOCKING);
        if logged() != [event(IDLE, 0, dispatch)] || device.parts()[0] != (0, true) {
            return Err("a blocking idling returned before the component was idle");
        }
        // Concurrent async work on component 1 must never hijack a
        // synchronous idle/activate of an at-rest component 0.
        activate(0, FLAG_BLOCKING);
        let _ = logged();
        for _ in 0..64 {
            idle(1, FLAG_ASYNC_ONLY);
            for _ in 0..8 {
                idle(0, FLAG_BLOCKING);
                if device.parts()[0] != (0, true) {
                    return Err("concurrent async idle broke blocking idle of component 0");
                }
                activate(0, FLAG_BLOCKING);
                let batch = logged();
                if batch.iter().any(|&e| {
                    e == (event(IDLE, 0, dispatch) | ELSEWHERE)
                        || e == (event(ACTIVE, 0, passive) | ELSEWHERE)
                }) {
                    return Err("worker hijacked synchronous transition of at-rest component 0");
                }
            }
            activate(1, FLAG_BLOCKING);
            let batch = logged();
            if batch.iter().any(|&e| {
                e == (event(IDLE, 0, dispatch) | ELSEWHERE)
                    || e == (event(ACTIVE, 0, passive) | ELSEWHERE)
            }) {
                return Err("worker hijacked synchronous transition of at-rest component 0");
            }
            if device.parts() != [(1, true), (1, true)] {
                return Err("concurrent async/sync transitions did not settle both components");
            }
            // Wait for the async worker from the previous subtest to drop
            // its own `ServingPin` before the synchronous SEH-unwind check
            // inspects `fx.serving == 0`.
            let delay: i64 = -10_000; // 1 ms relative
            for _ in 0..500 {
                if matches!(
                    fx::test_state(handle),
                    fx::TestState {
                        queued: false,
                        serving: 0,
                        ..
                    }
                ) {
                    break;
                }
                // SAFETY: `delay` is a valid relative 100 ns interval.
                let _ = unsafe {
                    crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw const delay)
                };
            }
        }
        // Raising out of `ComponentActiveConditionCallback` must still drop
        // `ServingPin` on SEH unwind so `fx.serving` returns to 0 and
        // `PoFxUnregisterDevice` does not deadlock waiting for a dead frame.
        {
            idle(0, FLAG_BLOCKING);
            UNWIND_HANDLE.store(handle, Ordering::Release);
            RAISE_ACTIVE.store(1, Ordering::Release);
            let raised = super::except::raises(activate_component_0, 0, super::except::CODE);
            RAISE_ACTIVE.store(0, Ordering::Release);
            UNWIND_HANDLE.store(core::ptr::null_mut(), Ordering::Release);
            raised?;
            if fx::test_state(handle).serving != 0 {
                // Suppress `Drop` on failure so `PoFxUnregisterDevice` does
                // not deadlock instead of reporting FAIL.
                let _leaked = core::mem::ManuallyDrop::new(device);
                return Err("ServingPin leaked across SEH unwind in PoFxActivateComponent");
            }
        }
        if WRONG.load(Ordering::Acquire) != 0 {
            return Err("a callback NK never makes was made, or one was handed the wrong context");
        }
        Ok(15)
    })();
    if checked.is_ok() && (fx::test_devices() != devices || pool::usage().blocks != blocks) {
        return Err("the test's registration was not freed");
    }
    checked
}

/// What a driver tells the framework is recorded, and what it asks of
/// a platform extension is answered as Windows answers with none.
/// Returns the facts checked.
fn no_extension() -> Result<u32, &'static str> {
    let device = Registered::new()?;
    let handle = device.handle;
    // SAFETY: the test's registration; locals for what is written.
    unsafe {
        po_exp::PoFxSetComponentLatency(handle, 1, 5_000);
        po_exp::PoFxSetComponentResidency(handle, 0, 9_000);
        po_exp::PoFxSetDeviceIdleTimeout(handle, u64::MAX);
        po_exp::PoFxReportDevicePoweredOn(handle);
        po_exp::PoFxRegisterDripsWatchdogCallback(
            handle,
            core::ptr::without_provenance_mut(0x3000),
            1,
            core::ptr::without_provenance_mut(0x4000),
        );
        po_exp::PoFxCompleteIdleState(handle, 1);
        po_exp::PoFxNotifySurprisePowerOn(device.pair.pdo);
        po_exp::PoFxNotifySurprisePowerOn(core::ptr::null_mut());
    }
    let state = fx::test_state(handle);
    if state.parts != [(1, true, 0, 9_000), (1, true, 5_000, 0)] {
        return Err("a component's latency or residency was not recorded");
    }
    if state.idle_timeout != 0x3FFF_FFFF_FFFF_FFFF {
        return Err("the idle timeout was not recorded, capped as Windows caps it");
    }
    if !state.reported_on || state.watchdog != Some((0x3000, true, 0x4000)) {
        return Err("what the driver reported or registered was not recorded");
    }

    let mut returned = 0xAAAAusize;
    // SAFETY: `handle` is live and `returned` is a writable local.
    let status = unsafe {
        po_exp::PoFxPowerControl(
            handle,
            &ID,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
            &raw mut returned,
        )
    };
    if status != STATUS_NOT_SUPPORTED || returned != 0 {
        return Err("a power control request was not refused as with no extension");
    }
    // SAFETY: `handle` is live; null checks test documented invalid arguments.
    let crash_bad = unsafe {
        po_exp::PoFxRegisterCrashdumpDevice(handle) != STATUS_NOT_SUPPORTED
            || po_exp::PoFxRegisterCrashdumpDevice(core::ptr::null_mut())
                != STATUS_INVALID_PARAMETER
            || po_exp::PoFxPowerOnCrashdumpDevice(handle, core::ptr::null_mut())
                != STATUS_UNSUCCESSFUL
            || po_exp::PoFxPowerOnCrashdumpDevice(core::ptr::null_mut(), core::ptr::null_mut())
                != STATUS_INVALID_PARAMETER
    };
    if crash_bad {
        return Err("a crash dump device was not answered as with no extension");
    }

    // Performance states: one set, or none.
    let sets = |count: u32| [count, 0, 0, 0];
    let (one, none) = (sets(1), sets(0));
    let mut out = core::ptr::null_mut();
    let perf = |flags, input: *const [u32; 4], output| {
        // SAFETY: `handle` is live; `input`/`output` are null or valid locals.
        unsafe {
            po_exp::PoFxRegisterComponentPerfStates(
                handle,
                0,
                flags,
                core::ptr::null_mut(),
                input.cast(),
                output,
            )
        }
    };
    if perf(0, &raw const one, core::ptr::null_mut()) != STATUS_NOT_IMPLEMENTED
        || perf(0, core::ptr::null(), &raw mut out) != STATUS_NOT_IMPLEMENTED
        || perf(0, core::ptr::null(), core::ptr::null_mut()) != STATUS_INVALID_PARAMETER
        || perf(0, &raw const one, &raw mut out) != STATUS_INVALID_PARAMETER
        || perf(1, &raw const none, core::ptr::null_mut()) != STATUS_INVALID_PARAMETER
        || perf(1, &raw const one, core::ptr::null_mut()) != STATUS_SUCCESS
        || perf(1, &raw const one, core::ptr::null_mut()) != STATUS_INVALID_PARAMETER
        || !out.is_null()
    {
        return Err("performance states were not answered as with no extension");
    }
    // Issue performance state changes on component 1 with a callback.
    static PERF_SEEN: AtomicU32 = AtomicU32::new(0);
    static PERF_LAST_OK: AtomicU32 = AtomicU32::new(0xFF);
    static PERF_LAST_REQ: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn perf_cb(dev_ctx: *mut c_void, comp: u32, succeeded: u8, req_ctx: *mut c_void) {
        if dev_ctx.addr() != CONTEXT || comp != 1 {
            WRONG.fetch_add(1, Ordering::AcqRel);
        }
        PERF_LAST_OK.store(u32::from(succeeded), Ordering::Release);
        PERF_LAST_REQ.store(req_ctx.addr(), Ordering::Release);
        PERF_SEEN.fetch_add(1, Ordering::AcqRel);
    }
    let two = sets(2);
    PERF_SEEN.store(0, Ordering::Release);
    // SAFETY: `handle` is live and `two`/`perf_cb` are valid.
    let reg_st = unsafe {
        po_exp::PoFxRegisterComponentPerfStates(
            handle,
            1,
            1,
            perf_cb as *const () as *mut c_void,
            (&raw const two).cast(),
            core::ptr::null_mut(),
        )
    };
    if reg_st != STATUS_SUCCESS {
        return Err("component 1 perf states failed to register");
    }
    let req_ok = PO_FX_PERF_STATE_CHANGE {
        Set: 1,
        _pad: 0,
        StateValue: 0,
    };
    // SAFETY: `handle` is live and `req_ok` is a valid local descriptor.
    unsafe {
        po_exp::PoFxIssueComponentPerfStateChange(
            handle,
            0,
            1,
            &raw const req_ok,
            core::ptr::without_provenance_mut(0xBEEF),
        );
    }
    if PERF_SEEN.load(Ordering::Acquire) != 1
        || PERF_LAST_OK.load(Ordering::Acquire) != 1
        || PERF_LAST_REQ.load(Ordering::Acquire) != 0xBEEF
    {
        return Err("valid PoFxIssueComponentPerfStateChange did not complete via callback");
    }
    let req_bad = PO_FX_PERF_STATE_CHANGE {
        Set: 5,
        _pad: 0,
        StateValue: 0,
    };
    // SAFETY: `handle` is live and `req_bad` is a valid local descriptor.
    unsafe {
        po_exp::PoFxIssueComponentPerfStateChange(
            handle,
            0,
            1,
            &raw const req_bad,
            core::ptr::without_provenance_mut(0xCAFE),
        );
    }
    if PERF_SEEN.load(Ordering::Acquire) != 2
        || PERF_LAST_OK.load(Ordering::Acquire) != 0
        || PERF_LAST_REQ.load(Ordering::Acquire) != 0xCAFE
    {
        return Err("out-of-range PoFxIssueComponentPerfStateChange did not report failure");
    }
    if WRONG.load(Ordering::Acquire) != 0 || !logged().is_empty() {
        return Err("a callback was made for what is only recorded");
    }
    // Thermal request lifecycle on a device without a cooling interface.
    let mut treq = core::ptr::null_mut();
    // SAFETY: `device.pair.pdo` is live and `treq` is writable.
    let therm_st = unsafe {
        crate::power::exports::PoCreateThermalRequest(
            &raw mut treq,
            device.pair.pdo,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    };
    if therm_st != STATUS_SUCCESS || treq.is_null() {
        return Err("PoCreateThermalRequest failed on a live device");
    }
    // SAFETY: `treq` is the live thermal request created above.
    let (supported, active_st, passive_st) = unsafe {
        let s = crate::power::exports::PoGetThermalRequestSupport(treq, 0)
            | crate::power::exports::PoGetThermalRequestSupport(treq, 1);
        let a = crate::power::exports::PoSetThermalActiveCooling(treq, 1);
        let p = crate::power::exports::PoSetThermalPassiveCooling(treq, 50);
        crate::power::exports::PoDeleteThermalRequest(treq);
        (s, a, p)
    };
    if supported != 0 || active_st != STATUS_NOT_SUPPORTED || passive_st != STATUS_NOT_SUPPORTED {
        return Err("thermal request reported unsupported cooling interface inaccurately");
    }
    // Validate null-argument checks on IoRequestDeviceEjectEx/RemovalForReset
    // and IoReadPartitionTableEx/IoWMIExecuteMethod.
    // SAFETY: null pointers test documented invalid-parameter paths.
    let null_bad = unsafe {
        crate::pnp::exports::IoRequestDeviceEjectEx(
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ) != STATUS_INVALID_PARAMETER
            || crate::pnp::exports::IoRequestDeviceRemovalForReset(core::ptr::null_mut(), 0)
                != STATUS_INVALID_PARAMETER
            || crate::io::exports::IoReadPartitionTableEx(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ) != STATUS_INVALID_PARAMETER
            || crate::io::exports::IoWMIExecuteMethod(
                core::ptr::null_mut(),
                core::ptr::null(),
                0,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ) != STATUS_INVALID_PARAMETER
    };
    if null_bad {
        return Err("Io* eject/partition/WMI method null checks failed");
    }
    verify_eject_sequence()?;
    Ok(10)
}

/// Verify `IoRequestDeviceEjectEx` PnP IRP sequence (query-remove -> veto/cancel
/// or query-remove -> eject) and `IO_DEVICE_EJECT_CALLBACK(NTSTATUS, Context)`.
fn verify_eject_sequence() -> Result<(), &'static str> {
    use nk_ntabi::io::{DEVICE_OBJECT, IRP, IRP_MJ_PNP};
    use nk_ntabi::pnp::{IRP_MN_CANCEL_REMOVE_DEVICE, IRP_MN_EJECT, IRP_MN_QUERY_REMOVE_DEVICE};

    static VETO: AtomicU32 = AtomicU32::new(0);
    static MINORS: [AtomicU32; 4] = [const { AtomicU32::new(0xFF) }; 4];
    static MINOR_N: AtomicUsize = AtomicUsize::new(0);
    static CB_DONE: AtomicU32 = AtomicU32::new(0);
    static CB_STATUS: AtomicU32 = AtomicU32::new(0);
    static CB_CTX: AtomicUsize = AtomicUsize::new(0);

    /// # Safety
    /// Dispatch routine for the synthetic eject test device.
    unsafe extern "C" fn eject_dispatch(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
        // SAFETY: valid IRP delivered by `IoCallDriver`.
        unsafe {
            let sp = (*irp).CurrentStackLocation;
            let status = if (*sp).MajorFunction == IRP_MJ_PNP {
                let minor = (*sp).MinorFunction;
                let idx = MINOR_N.fetch_add(1, Ordering::AcqRel);
                if idx < MINORS.len() {
                    MINORS[idx].store(u32::from(minor), Ordering::Release);
                }
                if minor == IRP_MN_QUERY_REMOVE_DEVICE && VETO.load(Ordering::Acquire) != 0 {
                    STATUS_UNSUCCESSFUL
                } else {
                    STATUS_SUCCESS
                }
            } else {
                STATUS_NOT_SUPPORTED
            };
            (*irp).IoStatus.Status = status;
            (*irp).IoStatus.Information = 0;
            crate::io::exports::IofCompleteRequest(irp, 0);
            status
        }
    }

    /// # Safety
    /// `IO_DEVICE_EJECT_CALLBACK(NTSTATUS Status, PVOID Context)`.
    unsafe extern "C" fn eject_cb(status: NTSTATUS, context: *mut c_void) {
        CB_STATUS.store(status as u32, Ordering::Release);
        CB_CTX.store(context.addr(), Ordering::Release);
        CB_DONE.store(1, Ordering::Release);
    }

    let drv = super::stack::make_driver(eject_dispatch)?;
    // SAFETY: balances `make_driver` via `ObRef` RAII.
    let _drv_ref = unsafe { crate::object::object::ObRef::adopt(drv.cast()) };
    let pdo = super::stack::make_device(drv, super::stack::PDO, None)?;

    let wait_cb = || -> bool {
        let deadline = crate::kcore::time::interrupt_time() + 20_000_000; // 2 s
        while CB_DONE.load(Ordering::Acquire) == 0
            && crate::kcore::time::interrupt_time() < deadline
        {
            crate::kcore::thread::yield_now();
            crate::kcore::time::stall(2_000);
        }
        CB_DONE.load(Ordering::Acquire) != 0
    };

    let run_case = |veto: bool, ctx_val: usize| -> Result<(), &'static str> {
        VETO.store(u32::from(veto), Ordering::Release);
        MINOR_N.store(0, Ordering::Release);
        for m in &MINORS {
            m.store(0xFF, Ordering::Release);
        }
        CB_DONE.store(0, Ordering::Release);
        CB_STATUS.store(0xFFFF_FFFF, Ordering::Release);
        CB_CTX.store(0, Ordering::Release);

        // SAFETY: `pdo` is live and `eject_cb` matches `PIO_DEVICE_EJECT_CALLBACK`.
        let st = unsafe {
            crate::pnp::exports::IoRequestDeviceEjectEx(
                pdo,
                eject_cb as *const () as *mut c_void,
                core::ptr::without_provenance_mut(ctx_val),
                core::ptr::null_mut(),
            )
        };
        if st != STATUS_SUCCESS {
            return Err("IoRequestDeviceEjectEx failed to queue work");
        }
        if !wait_cb() {
            return Err("IoRequestDeviceEjectEx callback did not run");
        }
        if CB_CTX.load(Ordering::Acquire) != ctx_val {
            return Err("IoRequestDeviceEjectEx callback received wrong context");
        }
        if veto {
            if CB_STATUS.load(Ordering::Acquire) != STATUS_UNSUCCESSFUL as u32 {
                return Err("IoRequestDeviceEjectEx veto did not pass veto NTSTATUS to callback");
            }
            if MINOR_N.load(Ordering::Acquire) != 2
                || MINORS[0].load(Ordering::Acquire) != u32::from(IRP_MN_QUERY_REMOVE_DEVICE)
                || MINORS[1].load(Ordering::Acquire) != u32::from(IRP_MN_CANCEL_REMOVE_DEVICE)
            {
                return Err(
                    "IoRequestDeviceEjectEx veto did not send query-remove then cancel-remove",
                );
            }
        } else {
            if CB_STATUS.load(Ordering::Acquire) != STATUS_SUCCESS as u32 {
                return Err(
                    "IoRequestDeviceEjectEx success did not pass STATUS_SUCCESS to callback",
                );
            }
            if MINOR_N.load(Ordering::Acquire) != 2
                || MINORS[0].load(Ordering::Acquire) != u32::from(IRP_MN_QUERY_REMOVE_DEVICE)
                || MINORS[1].load(Ordering::Acquire) != u32::from(IRP_MN_EJECT)
            {
                return Err("IoRequestDeviceEjectEx did not send query-remove before eject");
            }
        }
        Ok(())
    };

    let res = run_case(true, 0x1111_2222).and_then(|()| run_case(false, 0x3333_4444));
    // SAFETY: `pdo` is our temporary test device; `_drv_ref` releases `drv`.
    unsafe { crate::io::exports::IoDeleteDevice(pdo) };
    res
}
