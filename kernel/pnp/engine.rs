//! What the Plug and Play manager does to a device: identify it, add
//! its drivers, give it resources, start it, ask it for its children,
//! and take it down again.
//!
//! One thread at a time does any of this: whoever holds the engine's
//! mutex ([`serialised`]). Requests that arrive from drivers
//! (`IoInvalidateDeviceRelations`) are queued and carried out by the
//! engine's own thread, which takes the mutex like anyone else; the
//! boot and the tests call [`settle`] and have everything done when it
//! returns. The engine's thread is not one of the system's worker
//! threads, as Windows' device-action worker is not: the engine waits
//! for drivers with its mutex held, and drivers complete what it waits
//! for from work items, so a work queue's threads must never be found
//! waiting for the engine.
//! The mutex is held across requests to device stacks and calls of
//! `AddDevice`, which may wait; no spin lock is.
//!
//! The order of what a device is asked follows WDK PnP enumeration rules
//! (`PiProcessNewDeviceNode`, `PipCallDriverAddDevice`, `PnpStartDevice`
//! symbols in `ntkrnlmp.pdb`): `doc/design/pnp.md`.

use super::node::{self, Event, Node, Pdo, State};
use super::{query, registry};
use crate::executive::pushlock::{PassiveRank, RankedMutex};
use crate::io::{self, device, service};
use crate::kcore::seh::{self, Guard, Unhandled};
use crate::kcore::{Rank, SpinLock};
use crate::lib::pnp::assign::{self, Claims};
use crate::lib::pnp::connection::{Delivery, Source, connection_data};
use crate::lib::pnp::resources::{
    INTERRUPT_MESSAGE, Partial, Requirements, ResourceList, TYPE_INTERRUPT,
};
use crate::lib::pnp::{database, ids, relations};
#[cfg(feature = "selftest")]
use crate::object::object::ObRef;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};
use nk_ntabi::io::*;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;

/// `DO_BUS_ENUMERATED_DEVICE`: the device was reported by a bus driver.
const DO_BUS_ENUMERATED_DEVICE: u32 = 0x1000;

/// The engine's mutex, the event its thread waits for, and what only
/// the mutex's holder touches: which resources every device holds.
/// Exclusively-borrowed wrapper for `ENGINE.claims`: enforces via an
/// atomic busy flag that neither concurrent threads nor recursive re-entry can
/// ever materialize two live `&mut Claims` references, without raising IRQL or
/// colliding with `Rank::TableLeaf` pool/tree locks inside claim closures.
struct ClaimsCell {
    // ATOMIC(lock): re-entrancy guard on PnP device-tree walk under ENGINE
    in_use: AtomicBool,
    inner: UnsafeCell<Claims>,
}

// SAFETY: `&mut Claims` is handed out only while `in_use` transitions `false -> true`
// via `Acquire`/`Release` CAS and released on guard drop.
unsafe impl Sync for ClaimsCell {}

impl ClaimsCell {
    const fn new() -> Self {
        Self {
            in_use: AtomicBool::new(false),
            inner: UnsafeCell::new(Claims::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Claims) -> R) -> R {
        if self
            .in_use
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::debug::bugcheck(format_args!(
                "pnp: concurrent or re-entrant borrow of ENGINE.claims"
            ));
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = Reset(&self.in_use);
        // SAFETY: `in_use` transitioned `false -> true` with `Acquire`, so this
        // call has exclusive access until `_reset` drops with `Release`.
        f(unsafe { &mut *self.inner.get() })
    }
}

/// Zero-sized, `!Send` witness proving the current thread holds
/// `ENGINE.mutex` at `PASSIVE_LEVEL` via [`serialised`].
struct EngineHeld(PhantomData<*mut ()>);

/// The engine's mutex, the event its thread waits for, and what only
/// the mutex's holder touches: which resources every device holds.
struct Engine {
    mutex: RankedMutex,
    /// Set when a request has been queued: a synchronisation event.
    wake: crate::kcore::StaticEvent,
    claims: ClaimsCell,
}

static ENGINE: Engine = Engine {
    mutex: RankedMutex::new_uninit(PassiveRank::PnpEngine),
    wake: crate::kcore::StaticEvent::new(),
    claims: ClaimsCell::new(),
};

/// Set once every boot-start driver has had its turn: from then on a
/// device's driver is loaded when the device needs it.
static BOOT_DRIVERS_LOADED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();

/// Called by `io::device::dereference` when a device's `ReferenceCount` drops
/// to zero: if any deferred-removal device is awaiting final removal, wake the
/// PnP engine thread to complete it. Callable at `<= DISPATCH_LEVEL`.
pub(crate) fn device_unreferenced() {
    if node::has_deferred_removals() {
        request(Action::Look);
    }
}

/// What a driver asked for, to be done by a worker thread.
enum Action {
    /// Ask this device, which the entry holds a reference to, for its
    /// children again.
    Enumerate(Pdo),
    /// Ask this device, which the entry holds a reference to, for its
    /// state again.
    Requery(Pdo),
    /// Eject (`eject = true`) or remove-for-reset (`eject = false`) `pdo` on
    /// the dedicated PnP engine thread under `ENGINE.mutex` (never from
    /// `DELAYED_WORK_QUEUE`, which would deadlock with `ENGINE.mutex`).
    Eject {
        pdo: Pdo,
        eject: bool,
        callback: usize,
        context: usize,
    },
    /// Look at every device again: something a device waited for may
    /// have come.
    Look,
}

struct Requests {
    actions: Vec<Action>,
    /// Boot-start services whose driver failed to initialise: a device
    /// that needs one is not started.
    failed: Vec<String>,
}

static REQUESTS: SpinLock<Requests> = SpinLock::new(
    Rank::TableLeaf,
    Requests {
        actions: Vec::new(),
        failed: Vec::new(),
    },
);

/// The priority of the engine's thread: that of the system's delayed
/// worker threads.
const PRIORITY: u8 = 12;

/// Synthetic claim holder for machine-wide reserved physical ranges (UEFI RAM,
/// ECAM, APIC/IOAPIC/HPET/GIC MMIO) that never matches any real device PDO.
const SYSTEM_CLAIMS_HOLDER: usize = usize::MAX;

/// Make the engine's mutex, seed machine-wide RAM/MMIO resource reservations,
/// and start the PnP engine thread. Once, before anything else here is used.
pub(crate) fn init() -> Result<(), &'static str> {
    ENGINE.mutex.init();
    let _ = ENGINE
        .wake
        .init(crate::kcore::EventKind::Synchronization, false);
    serialised(seed_system_claims);
    crate::kcore::thread::create(thread, 0, PRIORITY, crate::kcore::thread::ANYWHERE).map(|_| ())
}

/// Seed `ENGINE.claims` with UEFI RAM (hard-claimed) and platform firmware/ECAM/
/// interrupt-controller MMIO (kept reservations) so PnP BAR relocation never
/// overlaps host memory or fixed platform hardware.
fn seed_system_claims(eng: &EngineHeld) {
    let reserved = crate::hal::platform::reserved_physical_ranges();
    let to_ranges = |src: Vec<(u64, u64)>| -> Vec<assign::Range> {
        src.into_iter()
            .filter_map(|(start, len)| {
                let end = start.checked_add(len.checked_sub(1)?)?;
                Some(assign::Range {
                    space: assign::Space::Memory,
                    start,
                    end,
                    shared: false,
                })
            })
            .collect()
    };
    let ram_ranges = to_ranges(reserved.ram);
    let mmio_ranges = to_ranges(reserved.mmio);
    with_claims(eng, |claims| {
        if !ram_ranges.is_empty() {
            let _ = claims.claim(SYSTEM_CLAIMS_HOLDER, &ram_ranges);
        }
        if !mmio_ranges.is_empty() {
            let _ = claims.keep(SYSTEM_CLAIMS_HOLDER, &mmio_ranges);
        }
    });
}

/// The engine's thread: whenever a request has been queued, do
/// everything there is to do.
fn thread(_: usize) {
    loop {
        ENGINE.wake.get().wait(None);
        settle();
    }
}

/// Run `f` as the one piece of Plug and Play work in progress. The
/// mutex may be taken again by the thread that holds it.
fn serialised<R>(f: impl FnOnce(&EngineHeld) -> R) -> R {
    crate::kcore::irql::expect_passive("Plug and Play work");
    let held = EngineHeld(PhantomData);
    seh::drop_on_unwind(ENGINE.mutex.lock(), |_| f(&held))
}

/// Run `f` on the table of claims under `ENGINE.claims` exclusion guard so
/// concurrent or recursive callers can never alias `&mut Claims`.
fn with_claims<R>(_eng: &EngineHeld, f: impl FnOnce(&mut Claims) -> R) -> R {
    ENGINE.claims.with(f)
}

/// Queue `action` for the engine's thread and wake it. `false` if there
/// is no memory: the action is then not done. Callable at
/// `DISPATCH_LEVEL`.
fn request(action: Action) -> bool {
    let queued = {
        let mut requests = REQUESTS.lock();
        if requests.actions.try_reserve(1).is_err() {
            Err(action)
        } else {
            requests.actions.push(action);
            Ok(())
        }
    };
    if queued.is_err() {
        return false;
    }
    ENGINE.wake.get().set();
    true
}

/// Have the device `pdo` asked for its children again, by the engine's
/// thread: what `IoInvalidateDeviceRelations` asks for.
///
/// # Safety
/// `pdo` is a live device object.
pub(crate) unsafe fn enumerate_later(pdo: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract; `Pdo` holds the queued action's reference.
    let held = unsafe { Pdo::reference(pdo) };
    let _ = request(Action::Enumerate(held));
}

/// Have the device `pdo` asked for its state again, by the engine's
/// thread: what `IoInvalidateDeviceState` asks for.
///
/// # Safety
/// `pdo` is a live device object.
pub(crate) unsafe fn requery_later(pdo: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract; `Pdo` holds the queued action's reference.
    let held = unsafe { Pdo::reference(pdo) };
    let _ = request(Action::Requery(held));
}

/// Queue an asynchronous eject (`eject = true`) or reset-removal
/// (`eject = false`) on the dedicated PnP engine thread.
///
/// # Safety
/// `pdo` is a live `DEVICE_OBJECT`.
pub(crate) unsafe fn eject_later(
    pdo: *mut DEVICE_OBJECT,
    eject: bool,
    callback: usize,
    context: usize,
) -> NTSTATUS {
    // SAFETY: per the contract; the reference is owned by the queued action.
    let held = unsafe { Pdo::reference(pdo) };
    if !request(Action::Eject {
        pdo: held,
        eject,
        callback,
        context,
    }) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

/// Have the engine's thread look at every device again: a dependency
/// was stated or resolved.
pub(crate) fn look_later() {
    request(Action::Look);
}

/// Ask the started device `pdo` for its state: one its drivers now
/// call failed, disabled or removed is taken down as after a start;
/// one reporting `PNP_DEVICE_RESOURCE_REQUIREMENTS_CHANGED` triggers
/// dynamic resource rebalancing (`IRP_MN_QUERY_STOP_DEVICE` ->
/// `IRP_MN_STOP_DEVICE` -> re-assign -> `IRP_MN_START_DEVICE`).
fn requery(eng: &EngineHeld, pdo: &Pdo) {
    let state = query::device_state(pdo);
    if state & (query::PNP_DEVICE_FAILED | query::PNP_DEVICE_DISABLED | query::PNP_DEVICE_REMOVED)
        != 0
    {
        if let Some(found) = node::get(pdo.addr()) {
            for child in found.children {
                if let Some(child_pdo) = node::find_pdo(child) {
                    remove(eng, &child_pdo, false);
                }
            }
        }
        give_up(
            eng,
            pdo,
            node::CM_PROB_FAILED_POST_START,
            format_args!("its drivers report it unusable (device state {state:#x})"),
        );
    } else if state & query::PNP_DEVICE_RESOURCE_REQUIREMENTS_CHANGED != 0
        && let Err(status) = rebalance_self(eng, pdo)
        && let Some(found) = node::get(pdo.addr())
    {
        kprintln!(
            "pnp: {}: resource rebalance declined ({:#010x})",
            found.instance,
            status.cast_unsigned()
        );
    }
}

/// Every boot-start driver has had its turn: from now on a driver is
/// loaded when a device needs it.
pub(crate) fn boot_drivers_loaded() {
    BOOT_DRIVERS_LOADED.try_init(()).ok();
    settle();
}

/// Reset devices that could not install or load their driver before
/// `\SystemRoot` and the `DRIVERS` hive were mounted (`problem 28`/`39`) back
/// to `State::Identified`, then mark boot drivers loaded and settle PnP.
pub(crate) fn retry_deferred_after_sysroot() {
    serialised(|_eng| {
        for pdo in node::all() {
            node::with(pdo, |n| {
                if n.state() == State::Failed
                    && matches!(
                        n.problem,
                        node::CM_PROB_FAILED_INSTALL | node::CM_PROB_DRIVER_FAILED_LOAD
                    )
                    && n.transition(Event::RetryInstall).is_ok()
                {
                    n.problem = node::PROBLEM_NONE;
                }
            });
        }
        REQUESTS.lock().failed.clear();
    });
    boot_drivers_loaded();
}

/// RAII rollback guard for two-phase PnP stop (`IRP_MN_QUERY_STOP_DEVICE`).
///
/// Tracks every device transitioned `Started -> QueryStopped` after
/// `IRP_MN_QUERY_STOP_DEVICE` succeeded. Unless [`commit`](Self::commit) is
/// called to proceed to `IRP_MN_STOP_DEVICE`, dropping this guard automatically
/// sends `IRP_MN_CANCEL_STOP_DEVICE` in reverse order and restores every
/// queried node back to `State::Started`.
#[must_use]
struct QueryStopGuard<'e> {
    _eng: &'e EngineHeld,
    queried: Vec<Pdo>,
    committed: bool,
}

impl<'e> QueryStopGuard<'e> {
    fn new(eng: &'e EngineHeld) -> Self {
        Self {
            _eng: eng,
            queried: Vec::new(),
            committed: false,
        }
    }

    /// Ask `target` whether it can stop for dynamic resource rebalancing.
    fn query(&mut self, target: &Pdo) -> Result<(), NTSTATUS> {
        let Some(found) = node::get(target.addr()) else {
            return Err(STATUS_NO_SUCH_DEVICE);
        };
        if found.state() != State::Started || found.reported || found.parent == 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        if query::device_state(target) & query::PNP_DEVICE_NOT_DISABLEABLE != 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let (qst, _) = query::pnp_simple(target, IRP_MN_QUERY_STOP_DEVICE);
        if !nt_success(qst) {
            query::pnp_simple(target, IRP_MN_CANCEL_STOP_DEVICE);
            return Err(qst);
        }
        let transitioned =
            node::with(target.addr(), |n| n.transition(Event::QueryStop).is_ok()).unwrap_or(false);
        if !transitioned {
            query::pnp_simple(target, IRP_MN_CANCEL_STOP_DEVICE);
            return Err(STATUS_UNSUCCESSFUL);
        }
        self.queried.push(target.clone());
        Ok(())
    }

    /// Commit the query-stop phase and return all `QueryStopped` targets in
    /// bottom-up order for immediate `IRP_MN_STOP_DEVICE` delivery.
    fn commit(mut self) -> Vec<Pdo> {
        self.committed = true;
        core::mem::take(&mut self.queried)
    }
}

impl Drop for QueryStopGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for prev in self.queried.iter().rev() {
            query::pnp_simple(prev, IRP_MN_CANCEL_STOP_DEVICE);
            node::with(prev.addr(), |n| {
                let tr = n.transition(Event::CancelStop);
                debug_assert!(tr.is_ok());
            });
        }
    }
}

/// RAII rollback guard for two-phase orderly PnP removal / eject queries.
///
/// Tracks every target-device notification batch (`GUID_TARGET_DEVICE_QUERY_REMOVE`)
/// and every stack that succeeded `IRP_MN_QUERY_REMOVE_DEVICE`. Unless
/// [`commit`](Self::commit) is called after the entire closure agrees, dropping
/// this guard automatically sends `IRP_MN_CANCEL_REMOVE_DEVICE` in reverse
/// order and `GUID_TARGET_DEVICE_REMOVE_CANCELLED` to all previously notified
/// subscribers.
#[must_use]
struct QueryRemoveGuard<'e> {
    _eng: &'e EngineHeld,
    notified: Vec<Vec<(u64, usize)>>,
    queried: Vec<Pdo>,
    committed: bool,
}

impl<'e> QueryRemoveGuard<'e> {
    fn new(eng: &'e EngineHeld) -> Self {
        Self {
            _eng: eng,
            notified: Vec::new(),
            queried: Vec::new(),
            committed: false,
        }
    }

    /// Query `target` for orderly removal:
    /// 1. Deliver `GUID_TARGET_DEVICE_QUERY_REMOVE` synchronously so subscribers
    ///    can close open handles cleanly or veto.
    /// 2. Check `PNP_DEVICE_NOT_DISABLEABLE` and open device-stack references.
    /// 3. Send `IRP_MN_QUERY_REMOVE_DEVICE` (cancelling the local stack
    ///    immediately if a lower driver in that stack vetoes).
    fn query(&mut self, target: &Pdo) -> Result<(), (NTSTATUS, u32)> {
        match super::notify::query_remove(target.addr()) {
            Ok(batch) => {
                if !batch.is_empty() {
                    self.notified.push(batch);
                }
            }
            Err((st, partial)) => {
                if !partial.is_empty() {
                    self.notified.push(partial);
                }
                // `PNP_VetoDriver = 3`.
                return Err((st, 3));
            }
        }
        if query::device_state(target) & query::PNP_DEVICE_NOT_DISABLEABLE != 0 {
            // `PNP_VetoDevice = 5`.
            return Err((STATUS_UNSUCCESSFUL, 5));
        }
        // SAFETY: `target` owns a live OB reference to the PDO; `_eng` proves
        // `ENGINE.mutex` is held at `PASSIVE_LEVEL`.
        if unsafe { device::stack_has_references(target.as_ptr()) } {
            // `PNP_VetoOutstandingOpen = 6`.
            return Err((STATUS_UNSUCCESSFUL, 6));
        }
        let (qst, _) = query::pnp_simple(target, IRP_MN_QUERY_REMOVE_DEVICE);
        if !nt_success(qst) {
            query::pnp_simple(target, IRP_MN_CANCEL_REMOVE_DEVICE);
            // `PNP_VetoDriver = 3`.
            return Err((qst, 3));
        }
        self.queried.push(target.clone());
        Ok(())
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for QueryRemoveGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for prev in self.queried.iter().rev() {
            query::pnp_simple(prev, IRP_MN_CANCEL_REMOVE_DEVICE);
        }
        for batch in self.notified.iter().rev() {
            super::notify::cancel_remove(batch);
        }
    }
}

/// RAII rollback guard for `IRP_MN_SET_LOCK` hardware-slot unlocks during
/// PnP eject.
///
/// Tracks every unlocked `LockSupported` PDO and automatically re-locks them
/// (`IRP_MN_SET_LOCK(true)`) in reverse order on `Drop` unless
/// [`commit`](Self::commit) is called after eject succeeds.
#[must_use]
struct LockGuard<'e> {
    _eng: &'e EngineHeld,
    unlocked: Vec<Pdo>,
    committed: bool,
}

impl<'e> LockGuard<'e> {
    fn new(eng: &'e EngineHeld) -> Self {
        Self {
            _eng: eng,
            unlocked: Vec::new(),
            committed: false,
        }
    }

    /// Unlock `target` (`IRP_MN_SET_LOCK(false)`), recording it for automatic
    /// re-lock if the eject aborts before [`commit`](Self::commit).
    fn unlock(&mut self, target: &Pdo) -> Result<(), NTSTATUS> {
        let st = query::set_lock(target, false);
        if !nt_success(st) && st != STATUS_NOT_SUPPORTED {
            return Err(st);
        }
        self.unlocked.push(target.clone());
        Ok(())
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for prev in self.unlocked.iter().rev() {
            let _ = query::set_lock(prev, true);
        }
    }
}

/// Resolved transitive removal/eject closure in bottom-up teardown order.
struct ResolvedClosure {
    targets: Vec<(Pdo, bool)>,
    eject_targets: Vec<(Pdo, u32)>,
}

/// Build the transitive bottom-up removal/eject closure for `root_pdo` across
/// bus children, `RemovalRelations`, and (when `include_eject` is true)
/// `EjectionRelations`.
///
/// Refuses with `Err` if any node in the closure is already in a deferred-
/// removal state (`SurpriseRemoved` or `RemovePending`) so pending removals
/// cannot be clobbered or double-counted.
fn collect_removal_closure(
    _eng: &EngineHeld,
    root_pdo: usize,
    include_eject: bool,
) -> Result<ResolvedClosure, (NTSTATUS, u32)> {
    let closure = relations::removal_closure(
        &[root_pdo],
        include_eject,
        |addr| node::get(addr).map(|n| n.children).unwrap_or_default(),
        |addr| {
            let Some(n) = node::get(addr) else {
                return Vec::new();
            };
            if n.state() != State::Started {
                return Vec::new();
            }
            query::relations(n.pdo_ref(), REMOVAL_RELATIONS)
                .ok()
                .flatten()
                .map(|pdos| pdos.into_iter().map(|p| p.addr()).collect())
                .unwrap_or_default()
        },
        |addr| {
            let Some(n) = node::get(addr) else {
                return Vec::new();
            };
            if n.state() != State::Started {
                return Vec::new();
            }
            query::relations(n.pdo_ref(), EJECTION_RELATIONS)
                .ok()
                .flatten()
                .map(|pdos| pdos.into_iter().map(|p| p.addr()).collect())
                .unwrap_or_default()
        },
    );

    let mut targets = Vec::new();
    for addr in &closure.teardown_order {
        let Some(found) = node::get(*addr) else {
            continue;
        };
        if found.state().is_deferred_removal() {
            return Err((STATUS_UNSUCCESSFUL, 0));
        }
        if found.state().needs_query_remove_teardown() {
            targets.push((found.pdo_ref().clone(), found.state() == State::Started));
        }
    }
    let mut eject_targets = Vec::new();
    for addr in &closure.eject_targets {
        if let Some(found) = node::get(*addr) {
            eject_targets.push((found.pdo_ref().clone(), found.capabilities));
        }
    }
    Ok(ResolvedClosure {
        targets,
        eject_targets,
    })
}

/// Recursively query-remove a device subtree and its transitive
/// `RemovalRelations` (`PiCMQueryRemove` / `CM_Query_And_Remove_SubTree`) in
/// two phases bottom-up under RAII [`QueryRemoveGuard`].
fn query_remove_subtree_locked(eng: &EngineHeld, pdo: usize) -> Result<(), (NTSTATUS, u32)> {
    let Some(root) = node::get(pdo) else {
        return Err((STATUS_NO_SUCH_DEVICE, 0));
    };
    if root.parent == 0 || root.state().is_deferred_removal() {
        return Err((STATUS_UNSUCCESSFUL, 0));
    }
    let ResolvedClosure { targets, .. } = collect_removal_closure(eng, pdo, false)?;

    // Phase 1: notify target-device subscribers, check open references, and
    // query every started node bottom-up; `QueryRemoveGuard::drop` rolls back
    // all queried nodes and notifications automatically on any veto.
    let mut guard = QueryRemoveGuard::new(eng);
    for (target, is_started) in &targets {
        if *is_started {
            guard.query(target)?;
        }
    }
    guard.commit();

    // Phase 2: every started/stacked node in the closure agreed — commit
    // removal bottom-up.
    for (target, _) in &targets {
        let Some(found) = node::get(target.addr()) else {
            continue;
        };
        super::interface::device_stopped(target, false);
        super::depend::forget(target.addr());
        if !found.reported {
            query::pnp_simple(target, IRP_MN_REMOVE_DEVICE);
        }
        super::notify::device_removed(target.addr());
        // SAFETY: `target` owns a live OB reference to the PDO.
        unsafe { crate::power::fx::abandon_device(target.as_ptr()) };
        take_back(eng, target);
        for svc in &found.drivers {
            registry::service_stopped_serving(svc, &found.instance);
        }
        registry::clear_allocation(&found.instance);
        node::with(target.addr(), |n| {
            if n.transition(Event::QueryRemoveComplete).is_ok() {
                n.problem = node::CM_PROB_WILL_BE_REMOVED;
                n.enumerated = false;
                n.drivers.clear();
            }
        });
    }
    node::with(pdo, |n| {
        if n.transition(Event::QueryRemoveComplete).is_ok() {
            n.problem = node::CM_PROB_WILL_BE_REMOVED;
            n.enumerated = false;
            n.drivers.clear();
        }
    });
    Ok(())
}

/// Execute orderly PnP eject (`IoRequestDeviceEject` / `IoRequestDeviceEjectEx`).
///
/// For a PnP tree node: expands descendants + `RemovalRelations` +
/// `EjectionRelations` bottom-up, runs synchronous target-device query-remove
/// notifications and `IRP_MN_QUERY_REMOVE_DEVICE` under [`QueryRemoveGuard`],
/// unlocks any `LockSupported` slots under [`LockGuard`], commits removal
/// bottom-up (`IRP_MN_REMOVE_DEVICE`), and delivers `IRP_MN_EJECT` once the
/// closure is cleanly torn down. Any veto or unlock failure automatically
/// rolls back locks, `IRP_MN_CANCEL_REMOVE_DEVICE`, and
/// `GUID_TARGET_DEVICE_REMOVE_CANCELLED` in reverse order.
///
/// For a standalone non-tree PDO (not registered in `node::TREE`), sends
/// `IRP_MN_QUERY_REMOVE_DEVICE` followed by `IRP_MN_CANCEL_REMOVE_DEVICE` on
/// veto or `IRP_MN_EJECT` on success.
fn eject_device_locked(eng: &EngineHeld, pdo: &Pdo) -> NTSTATUS {
    let Some(root) = node::get(pdo.addr()) else {
        let (qr_st, _) = query::pnp_simple(pdo, IRP_MN_QUERY_REMOVE_DEVICE);
        if !nt_success(qr_st) && qr_st != STATUS_NOT_SUPPORTED {
            let _ = query::pnp_simple(pdo, IRP_MN_CANCEL_REMOVE_DEVICE);
            return qr_st;
        }
        let (ej_st, _) = query::pnp_simple(pdo, IRP_MN_EJECT);
        return if ej_st == STATUS_NOT_SUPPORTED {
            STATUS_SUCCESS
        } else {
            ej_st
        };
    };
    if root.parent == 0 {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if root.state().is_deferred_removal() {
        return STATUS_UNSUCCESSFUL;
    }

    let ResolvedClosure {
        targets,
        eject_targets,
    } = match collect_removal_closure(eng, pdo.addr(), true) {
        Ok(c) => c,
        Err((st, _)) => return st,
    };

    // Phase 1: query-remove every started node bottom-up, then unlock any
    // lockable eject targets. Drop order (`lock_guard` before `rm_guard`)
    // guarantees slots are re-locked before `IRP_MN_CANCEL_REMOVE_DEVICE` and
    // `GUID_TARGET_DEVICE_REMOVE_CANCELLED` run on any failure.
    let mut rm_guard = QueryRemoveGuard::new(eng);
    for (target, is_started) in &targets {
        if *is_started && let Err((st, _)) = rm_guard.query(target) {
            return st;
        }
    }
    let mut lock_guard = LockGuard::new(eng);
    for (ej, caps) in &eject_targets {
        if caps & DEVICE_CAPABILITY_LOCK_SUPPORTED != 0
            && let Err(st) = lock_guard.unlock(ej)
        {
            return st;
        }
    }

    // Phase 2: every node agreed and slots unlocked — commit removal bottom-up.
    rm_guard.commit();
    for (target, _) in &targets {
        remove(eng, target, false);
    }

    // Refuse to eject hardware if any target was deferred (a concurrent open
    // raced in after Phase 1); `lock_guard` re-locks on drop.
    for (ej, _) in &eject_targets {
        if node::get(ej.addr()).is_some() {
            return STATUS_UNSUCCESSFUL;
        }
    }

    // Phase 3: send `IRP_MN_EJECT` to each ejectable target in bottom-up order.
    let mut final_status = STATUS_SUCCESS;
    for (ej, caps) in &eject_targets {
        let should_eject = ej.addr() == pdo.addr()
            || (caps
                & (DEVICE_CAPABILITY_EJECT_SUPPORTED | DEVICE_CAPABILITY_WARM_EJECT_SUPPORTED)
                != 0);
        if !should_eject {
            continue;
        }
        let (ej_st, _) = query::pnp_simple(ej, IRP_MN_EJECT);
        if !nt_success(ej_st) && ej_st != STATUS_NOT_SUPPORTED && nt_success(final_status) {
            final_status = ej_st;
        }
    }
    if nt_success(final_status) {
        lock_guard.commit();
    }
    final_status
}

/// Orderly query-remove and tear down a device stack (`PiCMQueryRemove` /
/// `CM_Query_And_Remove_SubTree`), leaving the PDO registered with
/// `CM_PROB_WILL_BE_REMOVED` so a subsequent restart can re-stack and start it.
pub(crate) fn query_remove_device(pdo: usize) -> Result<(), (NTSTATUS, u32)> {
    serialised(|eng| query_remove_subtree_locked(eng, pdo))
}

/// Re-evaluate and start (or re-enumerate if already started) a device node
/// after user-mode installation updates its `Enum` key (`PiCMDeviceAction`).
pub(crate) fn restart_device(pdo: usize) {
    let was_started = serialised(|eng| {
        let state = node::with(pdo, |n| {
            if n.state() == State::Started {
                true
            } else {
                if n.transition(Event::RetryInstall).is_ok() {
                    n.problem = node::PROBLEM_NONE;
                    n.service = None;
                    n.class = None;
                }
                false
            }
        });
        if state == Some(true) {
            if let Some(held) = node::find_pdo(pdo) {
                enumerate(eng, &held);
            }
        } else if state == Some(false) {
            REQUESTS.lock().failed.clear();
        }
        state
    });
    if was_started.is_some() {
        settle();
    }
}

/// The boot-start service `name` failed to initialise.
pub(crate) fn driver_failed(name: &str) {
    let mut requests = REQUESTS.lock();
    if requests.failed.try_reserve(1).is_ok() {
        requests.failed.push(name.into());
    }
}

fn has_failed(name: &str) -> bool {
    REQUESTS
        .lock()
        .failed
        .iter()
        .any(|failed| failed.eq_ignore_ascii_case(name))
}

/// Do everything there is to do: what drivers asked for, and then
/// whatever any device is waiting for that can now be done, until
/// nothing moves.
pub(crate) fn settle() {
    loop {
        let pending_callback = serialised(|eng| {
            loop {
                let next = {
                    let mut requests = REQUESTS.lock();
                    if requests.actions.is_empty() {
                        requests.actions = Vec::new();
                        None
                    } else {
                        Some(requests.actions.remove(0))
                    }
                };
                match next {
                    Some(Action::Enumerate(pdo)) => {
                        if node::with(pdo.addr(), |node| node.state() == State::Started)
                            == Some(true)
                        {
                            enumerate(eng, &pdo);
                        }
                    }
                    Some(Action::Requery(pdo)) => {
                        if node::with(pdo.addr(), |node| node.state() == State::Started)
                            == Some(true)
                        {
                            requery(eng, &pdo);
                        }
                    }
                    Some(Action::Eject {
                        pdo,
                        eject,
                        callback,
                        context,
                    }) => {
                        let eject_status = if eject {
                            eject_device_locked(eng, &pdo)
                        } else {
                            remove(eng, &pdo, true);
                            STATUS_SUCCESS
                        };
                        if callback != 0 {
                            // Invoke the driver's eject callback outside `ENGINE.mutex`
                            // with `Guard::Nothing` (and `pdo` covered by
                            // `drop_on_unwind`), so an exception can unwind cleanly
                            // without leaking `ENGINE.mutex` or `pdo`.
                            return Some((pdo, callback, eject_status, context));
                        }
                    }
                    Some(Action::Look) => {}
                    None => {
                        let mut moved = false;
                        for pdo in node::all_pdos() {
                            moved |= advance(eng, &pdo);
                        }
                        if !moved {
                            return None;
                        }
                    }
                }
            }
        });
        let Some((pdo, callback, eject_status, context)) = pending_callback else {
            break;
        };
        crate::kcore::seh::drop_on_unwind(pdo, |_| {
            // SAFETY: caller-supplied `PIO_DEVICE_EJECT_CALLBACK(NTSTATUS, PVOID)`
            // invoked outside `ENGINE.mutex` with `pdo` covered by `drop_on_unwind`.
            unsafe {
                crate::kcore::seh::call(
                    callback,
                    [eject_status.cast_unsigned() as usize, context, 0, 0],
                    &Guard::Nothing,
                );
            }
        });
    }
    super::notify::wait_idle();
}

/// Take the device `pdo` one step further, if a step can be taken.
fn advance(eng: &EngineHeld, pdo: &Pdo) -> bool {
    let Some((state, enumerated)) = node::with(pdo.addr(), |node| (node.state(), node.enumerated))
    else {
        return false;
    };
    match state {
        State::New => {
            identify(eng, pdo);
            true
        }
        State::Identified => add_drivers(eng, pdo),
        State::Stacked => {
            start(eng, pdo);
            true
        }
        State::Started if !enumerated => {
            enumerate(eng, pdo);
            true
        }
        State::SurpriseRemoved | State::RemovePending => finish_remove_subtree(eng, pdo),
        State::Started | State::QueryStopped | State::Stopped | State::Failed => false,
    }
}

/// The device will not be started: say why, in the node and the log.
fn fail(pdo: usize, problem: u32, why: core::fmt::Arguments<'_>) {
    let instance = node::with(pdo, |node| {
        if node.transition(Event::Fail).is_ok() {
            node.problem = problem;
        }
        node.instance.clone()
    })
    .unwrap_or_default();
    kprintln!("pnp: {instance}: not started, problem {problem}: {why}");
    super::devquery::notify_device_changed(&instance);
}

/// Ask a newly reported device who it is, and make its key.
fn identify(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let Some(mut found) = node::get(pdo_addr) else {
        return;
    };
    if !found.reported {
        // An enumerator and a device, one backslash between.
        let id = query::id(pdo, BUS_QUERY_DEVICE_ID)
            .ok()
            .and_then(|mut ids| ids.pop())
            .and_then(|id| ids::fixed_up(&id, ids::MAX_ID, ids::Separators::Exactly(1)))
            .filter(|id| id.split('\\').all(|part| !part.is_empty()));
        match id {
            Some(id) => found.device_id = id,
            None => {
                return fail(
                    pdo_addr,
                    node::CM_PROB_INVALID_DATA,
                    format_args!("its bus driver gave no valid device identifier"),
                );
            }
        }
    }
    match query::capabilities(pdo) {
        Ok((flags, address, number)) => {
            found.capabilities = flags;
            found.address = address;
            found.ui_number = number;
        }
        Err(status) => {
            return fail(
                pdo_addr,
                node::CM_PROB_INVALID_DATA,
                format_args!(
                    "the query for its capabilities failed ({:#010x})",
                    status.cast_unsigned()
                ),
            );
        }
    }
    found.description = query::text(pdo, DEVICE_TEXT_DESCRIPTION);
    found.location = query::text(pdo, DEVICE_TEXT_LOCATION_INFORMATION);
    if !found.reported {
        // No backslash: the identifier is one key's name. A bus
        // driver that answers none, or fails the query for any
        // reason but want of memory, has a device without one, as
        // on Windows (`PnpQueryID`): ACPI's devices without `_UID`.
        let instance = match query::id(pdo, BUS_QUERY_INSTANCE_ID).as_deref() {
            Ok([id]) => {
                let fixed = ids::fixed_up(id, ids::MAX_ID, ids::Separators::Exactly(0))
                    .filter(|id| !id.is_empty());
                let Some(fixed) = fixed else {
                    node::with(pdo_addr, |node| node.instance = found.device_id.clone());
                    return fail(
                        pdo_addr,
                        node::CM_PROB_INVALID_DATA,
                        format_args!("its bus driver gave an invalid instance identifier"),
                    );
                };
                Some(fixed)
            }
            Err(&STATUS_INSUFFICIENT_RESOURCES) => {
                node::with(pdo_addr, |node| node.instance = found.device_id.clone());
                return fail(
                    pdo_addr,
                    node::CM_PROB_OUT_OF_MEMORY,
                    format_args!("no memory for its instance identifier"),
                );
            }
            _ => None,
        };
        let unique = found.capabilities & DEVICE_CAPABILITY_UNIQUE_ID != 0;
        let prefix = if unique && instance.is_some() {
            String::new()
        } else {
            let parent = node::with(found.parent, |above| (above.instance.clone(), above.level));
            let Some((path, level)) = parent else {
                return;
            };
            match registry::parent_prefix(&path, level) {
                Ok(prefix) => {
                    node::with(found.parent, |above| {
                        above.child_prefix = Some(prefix.clone());
                    });
                    prefix
                }
                Err(_) => {
                    return fail(
                        pdo_addr,
                        node::CM_PROB_OUT_OF_MEMORY,
                        format_args!("no memory for its parent's prefix"),
                    );
                }
            }
        };
        found.instance = ids::instance_path(&found.device_id, instance.as_deref(), unique, &prefix);
        if node::by_instance(&found.instance).is_some_and(|other| other != pdo_addr) {
            // Windows stops for this (`PNP_DETECTED_FATAL_ERROR`);
            // NK leaves the second device unstarted.
            node::with(pdo_addr, |node| node.instance = found.instance.clone());
            return fail(
                pdo_addr,
                node::CM_PROB_DUPLICATE_DEVICE,
                format_args!("another device has the same instance path"),
            );
        }
        // The device has its name from here on, and its key: a bus
        // driver that is asked for the device's requirements next
        // may look in the key for what an earlier installation left
        // there, as it can on Windows, where the instance key is
        // made before those queries.
        let named = (found.instance.clone(), found.device_id.clone());
        node::with(pdo_addr, |node| (node.instance, node.device_id) = named);
        if crate::registry::write_path(&registry::enum_key(&found.instance), &[]).is_err() {
            return fail(
                pdo_addr,
                node::CM_PROB_OUT_OF_MEMORY,
                format_args!("its key could not be made"),
            );
        }
    }
    // A list with an invalid identifier in it is no list.
    let list = |kind| {
        query::id(pdo, kind)
            .ok()
            .and_then(|list| ids::fixed_up_list(&list))
            .unwrap_or_default()
    };
    found.hardware_ids = list(BUS_QUERY_HARDWARE_IDS);
    found.compatible_ids = list(BUS_QUERY_COMPATIBLE_IDS);
    if found.reported {
        // What the report itself stated comes behind what the
        // device's driver answers.
        let stated = node::with(pdo_addr, |node| node.compatible_ids.clone()).unwrap_or_default();
        for id in stated {
            if !found.compatible_ids.contains(&id) {
                found.compatible_ids.push(id);
            }
        }
    }
    found.bus = query::bus_information(pdo);
    found.requirements = query::requirements(pdo);
    found.boot = query::resources(pdo);
    if registry::write_identity(&found).is_err() {
        node::with(pdo_addr, |node| node.instance = found.instance.clone());
        return fail(
            pdo_addr,
            node::CM_PROB_OUT_OF_MEMORY,
            format_args!("its key could not be written"),
        );
    }
    // What firmware configured is kept for the device until it is
    // given its resources: nobody else is put there meanwhile.
    if let Some((list, _)) = ResourceList::parse(&found.boot) {
        let ranges: Option<Vec<Option<assign::Range>>> =
            list.partials().map(assign::held_by).collect();
        let Some(ranges) = ranges else {
            node::with(pdo_addr, |node| node.instance = found.instance.clone());
            return fail(
                pdo_addr,
                node::CM_PROB_INVALID_DATA,
                format_args!("its boot configuration names a range that does not exist"),
            );
        };
        let ranges: Vec<assign::Range> = ranges.into_iter().flatten().collect();
        with_claims(eng, |claims| claims.keep(pdo_addr, &ranges));
    }
    query::pnp_simple(pdo, IRP_MN_DEVICE_ENUMERATED);
    kprintln!("pnp: {}: found", found.instance);
    let tr = found.transition(Event::Identified);
    debug_assert!(tr.is_ok());
    let _old = node::with(pdo_addr, |node| core::mem::replace(node, found));
}

/// A driver named for a device's stack, and whether it is a filter.
struct Wanted {
    name: String,
    filter: bool,
}

/// Find the device's drivers and call their `AddDevice`, lowest first.
/// Returns whether anything changed: a device whose drivers are not
/// all running yet, while boot-start drivers are still being started,
/// waits as it is.
fn add_drivers(_eng: &EngineHeld, pdo: &Pdo) -> bool {
    let pdo_addr = pdo.addr();
    let Some(found) = node::get(pdo_addr) else {
        return false;
    };
    // A device waits for the devices it depends on to have started.
    if !found.reported && super::depend::blocked(pdo_addr) {
        if !node::with(pdo_addr, |node| {
            node.problem = node::CM_PROB_WAITING_ON_DEPENDENCY;
            core::mem::replace(&mut node.held_back, true)
        })
        .unwrap_or(true)
        {
            kprintln!("pnp: {}: waits for a device it depends on", found.instance);
        }
        return false;
    }
    if found.problem == node::CM_PROB_WAITING_ON_DEPENDENCY {
        node::with(pdo_addr, |node| {
            node.problem = node::PROBLEM_NONE;
            node.held_back = false;
        });
    }
    let key = registry::enum_key(&found.instance);
    // A device seen for the first time is installed from the driver
    // database: NK's stand-in for device installation.
    let installed = registry::string(&key, "ClassGUID").is_some()
        || registry::string(&key, "Driver").is_some()
        || (!found.reported && registry::string(&key, "Service").is_some());
    if !installed
        && let Some(record) = registry::find_driver(&found.hardware_ids, &found.compatible_ids)
    {
        if registry::install(&found, &record).is_err() {
            fail(
                pdo_addr,
                node::CM_PROB_OUT_OF_MEMORY,
                format_args!("its key could not be written"),
            );
            return true;
        }
        kprintln!(
            "pnp: {}: installed from {} [{}], matched on {}",
            found.instance,
            record.inf,
            record.section,
            record.id
        );
        // What the device requires may depend on what installation
        // just put in its key: pci.sys offers a message-signalled
        // interrupt only to a device whose `Device Parameters` say it
        // supports one. On Windows the device was installed before
        // this boot and its bus driver found the settings when first
        // asked; here it is asked again, now that they are there.
        let requirements = query::requirements(pdo);
        if requirements != found.requirements {
            node::with(pdo_addr, |node| node.requirements = requirements);
            if let Some(now) = node::get(pdo_addr) {
                registry::write_identity(&now).ok();
            }
        }
    }
    let class = registry::string(&key, "ClassGUID");
    node::with(pdo_addr, |node| node.class = class.clone());
    if found.reported {
        // The driver that reported the device serves it: its device is
        // on the stack, and the device counts as started.
        node::with(pdo_addr, |node| {
            let tr = node.transition(Event::Started);
            debug_assert!(tr.is_ok());
        });
        // What its driver enabled while it set the device up exists now
        // (`volmgr.sys` enables its manager's interface in its own
        // `AddDevice`, before the device counts as started).
        super::interface::device_started(pdo);
        kprintln!("pnp: {}: started (reported by its driver)", found.instance);
        return true;
    }
    let service =
        registry::string(&key, "Service").map(|value| String::from(database::service_name(&value)));
    let Some(service) = service else {
        if found.capabilities & DEVICE_CAPABILITY_RAW_DEVICE_OK != 0 {
            node::with(pdo_addr, |node| {
                let tr = node.transition(Event::DriversStacked);
                debug_assert!(tr.is_ok());
            });
            return true;
        }
        fail(
            pdo_addr,
            node::CM_PROB_FAILED_INSTALL,
            format_args!("no driver is installed for it"),
        );
        return true;
    };
    // Lower filters of the device, then of its class; the function
    // driver; upper filters of the device, then of its class.
    let class_key = class.as_deref().map(registry::class_key);
    let filters = |name: &str| {
        let mut list = registry::strings(&key, name);
        if let Some(class_key) = &class_key {
            list.extend(registry::strings(class_key, name));
        }
        list.into_iter().map(|name| Wanted { name, filter: true })
    };
    let wanted: Vec<Wanted> = filters("LowerFilters")
        .chain([Wanted {
            name: service.clone(),
            filter: false,
        }])
        .chain(filters("UpperFilters"))
        .collect();
    let mut drivers: Vec<(String, *mut DRIVER_OBJECT)> = Vec::new();
    let mut left_out: Vec<String> = Vec::new();
    for Wanted { name, filter } in wanted {
        let kind = if filter { "filter" } else { "driver" };
        let running = match io::driver::running(&name) {
            Some(driver) => Some(driver),
            None if has_failed(&name) => {
                fail(
                    pdo_addr,
                    node::CM_PROB_FAILED_DRIVER_ENTRY,
                    format_args!("its {kind} {name} failed to initialise"),
                );
                return true;
            }
            None => match service::image(&name) {
                Ok(file)
                    if crate::loader::boot_file(&file).is_some()
                        || (BOOT_DRIVERS_LOADED.is_initialized()
                            && crate::loader::read_driver_image_bytes(&file).is_some()) =>
                {
                    if !BOOT_DRIVERS_LOADED.is_initialized() {
                        // Its turn among the boot-start drivers has
                        // not come: the device waits.
                        return false;
                    }
                    match start_service(&name) {
                        Ok(driver) => Some(driver),
                        Err(problem) => {
                            fail(
                                pdo_addr,
                                problem,
                                format_args!("its {kind} {name} did not start"),
                            );
                            return true;
                        }
                    }
                }
                _ if filter => {
                    // NK's stated difference from Windows, which fails
                    // the device: `doc/design/absent.md`.
                    left_out.push(name.clone());
                    None
                }
                _ => {
                    fail(
                        pdo_addr,
                        node::CM_PROB_DRIVER_FAILED_LOAD,
                        format_args!("its driver {name} has no image"),
                    );
                    return true;
                }
            },
        };
        if let Some(driver) = running {
            drivers.push((name, driver));
        }
    }
    for name in &left_out {
        kprintln!(
            "pnp: {}: filter {name} has no image; the stack is built without it",
            found.instance
        );
    }
    for (at, (name, driver)) in drivers.iter().enumerate() {
        kprintln!("pnp: {}: AddDevice of {name}", found.instance);
        // SAFETY: `driver` is a live driver object whose `DriverExtension` is valid.
        let ext = unsafe { (**driver).DriverExtension };
        // SAFETY: `ext` is the live `DRIVER_EXTENSION` of `driver`.
        let add = unsafe { (*ext).AddDevice };
        let status = if add.is_null() {
            STATUS_NOT_SUPPORTED
        } else {
            // SAFETY: `add` is the driver's `AddDevice` routine, invoked at
            // `PASSIVE_LEVEL` from a system thread with the driver object and PDO.
            let raw = unsafe {
                seh::call_base(
                    add as usize,
                    [driver.addr(), pdo_addr, 0, 0],
                    Unhandled::SystemThread,
                )
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
            )]
            {
                (raw as u32).cast_signed()
            }
        };
        if !nt_success(status) {
            // The devices attached so far go: their drivers are told
            // the device is removed.
            if at != 0 {
                query::pnp_simple(pdo, IRP_MN_REMOVE_DEVICE);
            }
            const STATUS_PNP_DEVICE_CONFIGURATION_PENDING: NTSTATUS = 0xC000_0495u32 as i32;
            let problem = if status == STATUS_PNP_DEVICE_CONFIGURATION_PENDING {
                node::CM_PROB_NEED_CLASS_CONFIG
            } else {
                node::CM_PROB_FAILED_ADD
            };
            fail(
                pdo_addr,
                problem,
                format_args!(
                    "AddDevice of {name} failed ({:#010x})",
                    status.cast_unsigned()
                ),
            );
            return true;
        }
    }
    node::with(pdo_addr, |node| {
        node.service = Some(service);
        node.drivers = drivers.into_iter().map(|(name, _)| name).collect();
        let tr = node.transition(Event::DriversStacked);
        debug_assert!(tr.is_ok());
    });
    true
}

/// Start the service `name` for a device that needs it. The problem
/// code if it does not start.
fn start_service(name: &str) -> Result<*mut DRIVER_OBJECT, u32> {
    /// `SERVICE_DISABLED`.
    const DISABLED: u32 = 4;
    if registry::dword(&registry::service_key(name), "Start") == Some(DISABLED) {
        return Err(node::CM_PROB_DISABLED_SERVICE);
    }
    match service::start(name) {
        Ok(driver) => {
            kprintln!("pnp: service {name} started for a device");
            io::driver::reinitialize_drivers();
            Ok(driver)
        }
        Err(service::ServiceError::Driver(io::driver::DriverError::EntryFailed(status))) => {
            kprintln!(
                "pnp: service {name} failed to initialise ({:#010x})",
                status.cast_unsigned()
            );
            driver_failed(name);
            Err(node::CM_PROB_FAILED_DRIVER_ENTRY)
        }
        Err(error) => {
            kprintln!("pnp: service {name} did not load: {error:?}");
            Err(node::CM_PROB_DRIVER_FAILED_LOAD)
        }
    }
}

/// A resource list for a driver to read: a copy in the pool, freed
/// when this goes. `None` for an empty list.
struct Handed(Option<crate::memory::pool::PoolBlock>);

impl Handed {
    fn new(list: &[u8]) -> Option<Self> {
        if list.is_empty() {
            return Some(Self(None));
        }
        let mut block = crate::memory::pool::PoolBlock::try_alloc(list.len(), super::TAG).ok()?;
        // SAFETY: a fresh block of the list's length.
        unsafe {
            block
                .as_mut_ptr()
                .copy_from_nonoverlapping(list.as_ptr(), list.len());
        }
        Some(Self(Some(block)))
    }

    fn as_addr(&self) -> u64 {
        self.0.as_ref().map_or(0, |b| b.as_ptr().addr() as u64)
    }
}

/// What a device was given, in every form it is kept in.
struct Given {
    raw: Vec<u8>,
    translated: Vec<u8>,
    ranges: Vec<assign::Range>,
    interrupts: Vec<io::interrupt::Resource>,
    vectors: Vec<u32>,
    /// The device's interrupt connection data, the value of the
    /// property a bus driver reads it from; empty for a device without
    /// translated interrupts.
    connection: Vec<u8>,
}

/// Give back the vectors a device's interrupts were translated to.
fn release_vectors(vectors: &[u32]) {
    for vector in vectors {
        crate::hal::interrupt::release(*vector);
    }
}

/// Whether `parent_addr` acts as a PCI/PCIe bridge constraining `child_interface`
/// allocations to its assigned forwarding windows.
fn parent_bridge_windows(
    eng: &EngineHeld,
    parent_addr: usize,
    child_interface: u32,
) -> Vec<assign::Range> {
    if parent_addr == 0 {
        return Vec::new();
    }
    let Some(p) = node::get(parent_addr) else {
        return Vec::new();
    };
    let is_pci_svc = p
        .service
        .as_deref()
        .is_some_and(|svc| svc.eq_ignore_ascii_case("pci"));
    let is_pci_node = p
        .instance
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("PCI\\"));
    let is_root_bridge = p.instance.get(..12).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case("ACPI\\PNP0A08") || prefix.eq_ignore_ascii_case("ACPI\\PNP0A03")
    });
    let is_bridge = (is_pci_svc && (is_pci_node || is_root_bridge))
        || child_interface == crate::lib::pnp::prt::INTERFACE_TYPE_PCI_BUS;
    if !is_bridge {
        return Vec::new();
    }
    with_claims(eng, |claims| claims.assigned_ranges(parent_addr))
}

/// Translate `assignment` into a complete [`Given`] (interrupt vectors,
/// connection data, and serialized raw/translated `CM_RESOURCE_LIST`s).
fn finalize_given(
    found: &Node,
    requirements: &Requirements,
    assignment: assign::Assignment,
    pci_routed_irq: Option<crate::lib::pnp::prt::PrtIrq>,
) -> Result<Given, (u32, &'static str)> {
    let nothing = Given {
        raw: Vec::new(),
        translated: Vec::new(),
        ranges: Vec::new(),
        interrupts: Vec::new(),
        vectors: Vec::new(),
        connection: Vec::new(),
    };
    if assignment.partials.is_empty() {
        return Ok(nothing);
    }
    let mut given = Given {
        ranges: assignment.ranges,
        ..nothing
    };
    // A child of the HAL's own device states vectors, not lines: they
    // are what they are.
    let as_stated = crate::hal::bus::is_hal_device(found.parent);
    let mut translated = Vec::new();
    for (idx, partial) in assignment.partials.iter().enumerate() {
        if partial.kind != TYPE_INTERRUPT || as_stated {
            translated.push(partial.clone());
            continue;
        }
        let pci_irq = if !partial.is_message() {
            pci_routed_irq.filter(|irq| {
                partial
                    .as_interrupt()
                    .is_some_and(|(_, _, vector, _)| vector == irq.gsi)
            })
        } else {
            None
        };
        let spread = assignment.spread_interrupts.contains(&idx);
        let pci_bdf = node::pci_bdf_for_pdo(found.pdo());
        match translate_interrupt(partial, pci_irq, spread, pci_bdf) {
            Ok((resources, partials, vector)) => {
                given.interrupts.extend(resources);
                given.vectors.push(vector);
                translated.extend(partials);
            }
            Err(_) => {
                release_vectors(&given.vectors);
                return Err((
                    node::CM_PROB_NORMAL_CONFLICT,
                    "an interrupt it requires could not be given a vector",
                ));
            }
        }
    }
    if !given.interrupts.is_empty() {
        let deliveries: Vec<Delivery> = given.interrupts.iter().filter_map(delivery).collect();
        if deliveries.len() != given.interrupts.len() {
            release_vectors(&given.vectors);
            return Err((
                node::CM_PROB_NORMAL_CONFLICT,
                "the hardware layer does not say how an interrupt it gave out is delivered",
            ));
        }
        given.connection = connection_data(&deliveries);
    }
    given.raw = ResourceList::of(
        requirements.interface,
        requirements.bus,
        assignment.partials,
    )
    .to_bytes();
    given.translated =
        ResourceList::of(requirements.interface, requirements.bus, translated).to_bytes();
    Ok(given)
}

/// Resolve PCI `_PRT` routing for `found` if `requirements` asks for a line
/// interrupt on a PCI bus.
fn pci_irq_for(found: &Node, requirements: &Requirements) -> Option<crate::lib::pnp::prt::PrtIrq> {
    let wants_line_interrupt = requirements.lists.iter().any(|list| {
        list.descriptors
            .iter()
            .any(|d| d.kind == TYPE_INTERRUPT && d.flags & INTERRUPT_MESSAGE == 0)
    });
    if requirements.interface == crate::lib::pnp::prt::INTERFACE_TYPE_PCI_BUS
        && wants_line_interrupt
    {
        route_pci_interrupt(found)
    } else {
        None
    }
}

/// Choose the device's resources out of its requirements (as its
/// drivers filtered them) and translate them. The problem code and the
/// reason if that cannot be done.
fn give(eng: &EngineHeld, found: &Node, filtered: &[u8]) -> Result<Given, (u32, &'static str)> {
    let nothing = Given {
        raw: Vec::new(),
        translated: Vec::new(),
        ranges: Vec::new(),
        interrupts: Vec::new(),
        vectors: Vec::new(),
        connection: Vec::new(),
    };
    if filtered.is_empty() {
        return Ok(nothing);
    }
    let invalid = (
        node::CM_PROB_INVALID_DATA,
        "its resource requirements are malformed",
    );
    let requirements = Requirements::parse(filtered).ok_or(invalid)?;
    let mut boot: Vec<Partial> = ResourceList::parse(&found.boot)
        .map(|(list, _)| list.partials().cloned().collect())
        .unwrap_or_default();
    let pci_routed_irq = pci_irq_for(found, &requirements);
    if let Some(irq) = pci_routed_irq {
        crate::lib::pnp::prt::apply_routed_gsi(&mut boot, irq.gsi);
    }
    // Its ancestors do not stand in its way, nor what was kept for it.
    // When the immediate parent is a PCIe/PCI bridge with assigned forwarding
    // windows, constrain child Memory/Port/BusNumber allocations to lie inside
    // those windows.
    let pdo = found.pdo();
    let exempt = |holder: usize| node::is_at_or_above(holder, pdo);
    let parent_windows = parent_bridge_windows(eng, found.parent, requirements.interface);
    let assignment = with_claims(eng, |claims| {
        requirements.lists.iter().find_map(|list| {
            assign::assign_in_windows(list, &boot, claims, &exempt, &parent_windows).ok()
        })
    })
    .ok_or((
        node::CM_PROB_NORMAL_CONFLICT,
        "the resources it requires are not free",
    ))?;
    finalize_given(found, &requirements, assignment, pci_routed_irq)
}

/// How a translated interrupt is delivered, for the device's
/// connection data: a message's address and data, a line's number and
/// signalling, as the hardware layer set them up.
fn delivery(resource: &io::interrupt::Resource) -> Option<Delivery> {
    use crate::hal::interrupt::{self as hal, Polarity, Trigger};
    let translated = resource.translated;
    let source = if resource.message {
        let message = hal::message(translated.vector)?;
        Source::Message {
            address: message.address,
            data: message.data,
        }
    } else {
        let line = hal::info(translated.vector)?.line?;
        Source::Line {
            gsi: line.gsi,
            edge: line.trigger == Trigger::Edge,
            low: line.polarity == Polarity::Low,
        }
    };
    Some(Delivery {
        vector: translated.vector,
        irql: translated.level,
        affinity: translated.affinity,
        source,
    })
}

/// Resolve a PCI device's INTx interrupt line to an APIC Global System Interrupt
/// (GSI) by reading its PCI configuration `InterruptPin` (`0x3D`) and evaluating
/// ACPI `_PRT` on its parent bridge (swizzling across PCI-to-PCI bridges when
/// needed). Supports both direct-GSI `_PRT` entries (`Source = 0`) and PCI
/// Interrupt Link Device entries (`Source = "<link>"`, evaluated via
/// `IOCTL_ACPI_EVAL_METHOD_EX("<link>._CRS")`).
fn route_pci_interrupt(found: &Node) -> Option<crate::lib::pnp::prt::PrtIrq> {
    use crate::lib::pnp::prt::{PrtIrq, PrtRoute};
    if found.address == u32::MAX {
        return None;
    }
    let mut pin = query::pci_interrupt_pin(found.pdo_ref())?;
    let mut slot = ((found.address >> 16) & 0x1F) as u8;
    let mut parent = found.parent;
    for _ in 0..16 {
        if parent == 0 {
            return None;
        }
        let parent_pdo = node::find_pdo(parent)?;
        let prt = query::acpi_eval_method(&parent_pdo, *b"_PRT");
        if let Some(prt) = prt
            && let Some(route) = crate::lib::pnp::prt::lookup_route(&prt, slot, pin)
        {
            let irq = match route {
                PrtRoute::Direct(gsi) => Some(PrtIrq {
                    gsi,
                    edge: false,
                    active_low: crate::arch::level_line_polarity()
                        == crate::hal::interrupt::Polarity::Low,
                }),
                PrtRoute::Link { source, index } => {
                    let trimmed = source.trim_start_matches('\\');
                    let rel = alloc::format!("{trimmed}._CRS");
                    // Try evaluating relative to `parent` first, then under the parent ACPI
                    // scope (`\` / `\_SB.` / `\_SB.PCI0.`) on the ACPI root stack.
                    let crs = query::acpi_eval_method_ex(&parent_pdo, &rel).or_else(|| {
                        let gp = node::get(parent)?.parent;
                        if gp == 0 {
                            return None;
                        }
                        let gp_pdo = node::find_pdo(gp)?;
                        let candidates = [
                            alloc::format!("\\{trimmed}._CRS"),
                            alloc::format!("\\_SB.{trimmed}._CRS"),
                            alloc::format!("\\_SB.PCI0.{trimmed}._CRS"),
                        ];
                        candidates
                            .iter()
                            .find_map(|p| query::acpi_eval_method_ex(&gp_pdo, p))
                    });
                    crs.and_then(|bytes| crate::lib::pnp::prt::parse_crs_irq(&bytes, index))
                }
            };
            if let Some(irq) = irq {
                kprintln!(
                    "pnp: {}: PCI slot {slot} INT{} -> ACPI _PRT GSI {} ({}, {})",
                    found.instance,
                    (b'A' + pin - 1) as char,
                    irq.gsi,
                    if irq.edge { "edge" } else { "level" },
                    if irq.active_low { "low" } else { "high" },
                );
                return Some(irq);
            }
        }
        let parent_node = node::get(parent)?;
        if parent_node.address == u32::MAX || parent_node.parent == 0 {
            return None;
        }
        pin = crate::lib::pnp::prt::swizzle_pin(pin, slot)?;
        slot = ((parent_node.address >> 16) & 0x1F) as u8;
        parent = parent_node.parent;
    }
    None
}

/// Give a raw interrupt a vector. Returns what `io::interrupt` is told
/// of it, the translated descriptors, and the vector to give back.
fn translate_interrupt(
    partial: &Partial,
    pci_irq: Option<crate::lib::pnp::prt::PrtIrq>,
    spread: bool,
    pci_bdf: Option<crate::lib::hal::iommu::PciBdf>,
) -> Result<(Vec<io::interrupt::Resource>, Vec<Partial>, u32), NTSTATUS> {
    use crate::hal::interrupt::{self as hal, Line, Polarity, Raw, Trigger};
    let (_, count, number, raw_affinity) =
        partial.as_interrupt().ok_or(STATUS_INVALID_PARAMETER)?;
    let message = partial.is_message();
    let shared = partial.share == crate::lib::pnp::resources::SHARE_SHARED;
    let raw = if message {
        if spread {
            Raw::MessagesSpread(u32::from(count))
        } else {
            Raw::Messages(u32::from(count))
        }
    } else if let Some(irq) = pci_irq {
        Raw::Line(Line {
            gsi: irq.gsi,
            trigger: if irq.edge {
                Trigger::Edge
            } else {
                Trigger::Level
            },
            polarity: if irq.active_low {
                Polarity::Low
            } else {
                Polarity::High
            },
        })
    } else {
        // An ISA interrupt signals as firmware says; any other line as
        // its descriptor says, which names the trigger and leaves the
        // polarity to the architecture's convention.
        let isa = u8::try_from(number).ok().and_then(hal::isa);
        Raw::Line(isa.unwrap_or_else(|| {
            let edge = partial.flags & crate::lib::pnp::resources::INTERRUPT_LATCHED != 0;
            Line {
                gsi: number,
                trigger: if edge { Trigger::Edge } else { Trigger::Level },
                polarity: if edge {
                    Polarity::High
                } else {
                    crate::arch::level_line_polarity()
                },
            }
        }))
    };
    let affinity = if raw_affinity != 0 {
        raw_affinity
    } else {
        u64::MAX
    };
    let first = hal::translate_for_device(raw, affinity, pci_bdf)?;
    let messages = if message { u32::from(count) } else { 1 };
    let mut resources = Vec::new();
    let mut partials = Vec::new();
    for at in 0..messages {
        let vec = first.vector + at;
        let one = match hal::info(vec) {
            Some(info) => {
                let in_group = crate::kcore::smp::topology()
                    .number_from_index(u32::from(info.processor))
                    .map_or(0, |(_, idx)| idx);
                hal::Translated {
                    level: info.level,
                    vector: vec,
                    affinity: 1u64 << in_group,
                }
            }
            None => hal::Translated {
                vector: vec,
                ..first
            },
        };
        resources.push(io::interrupt::Resource {
            translated: one,
            message,
            shared,
        });
        partials.push(Partial::interrupt(
            partial.share,
            partial.flags,
            u16::from(one.level),
            0,
            one.vector,
            one.affinity,
        ));
    }
    Ok((resources, partials, first.vector))
}

/// Assigned resource ranges currently claimed by `pdo` in the PnP arbiter
/// (for PCIe bridge-window verification in self-tests).
#[cfg(feature = "selftest")]
pub(crate) fn assigned_ranges(pdo: usize) -> Vec<assign::Range> {
    serialised(|eng| with_claims(eng, |claims| claims.assigned_ranges(pdo)))
}

/// Take from the device everything `start` gave it.
fn take_back(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let vectors = node::with(pdo_addr, |node| {
        node.raw = Vec::new();
        node.translated = Vec::new();
        core::mem::take(&mut node.vectors)
    })
    .unwrap_or_default();
    io::interrupt::withdraw(pdo.as_ptr().addr());
    release_vectors(&vectors);
    if let Some(instance) = node::with(pdo_addr, |node| node.instance.clone()) {
        registry::clear_connection(&instance);
    }
    with_claims(eng, |claims| claims.release(pdo_addr));
}

/// Collect all ancestor PDO addresses of `pdo` (including `pdo` itself).
fn ancestor_holders(pdo: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = pdo;
    while at != 0 {
        out.push(at);
        at = node::get(at).map_or(0, |n| n.parent);
    }
    out
}

/// Build a pure [`assign::RebalancePeer`] description for `found` using
/// `filtered_override` (if given) or its cached filtered requirements.
fn peer_descriptor(
    eng: &EngineHeld,
    found: &Node,
    filtered_override: Option<&[u8]>,
) -> Option<(assign::RebalancePeer, Requirements)> {
    let req_bytes = filtered_override.unwrap_or_else(|| {
        if found.filtered_requirements.is_empty() {
            &found.requirements
        } else {
            &found.filtered_requirements
        }
    });
    if req_bytes.is_empty() {
        return None;
    }
    let requirements = Requirements::parse(req_bytes)?;
    let mut boot: Vec<Partial> = ResourceList::parse(&found.boot)
        .map(|(list, _)| list.partials().cloned().collect())
        .unwrap_or_default();
    if let Some(irq) = pci_irq_for(found, &requirements) {
        crate::lib::pnp::prt::apply_routed_gsi(&mut boot, irq.gsi);
    }
    let parent_windows = parent_bridge_windows(eng, found.parent, requirements.interface);
    let peer = assign::RebalancePeer {
        holder: found.pdo(),
        lists: requirements.lists.clone(),
        boot,
        parent_windows,
        exempt_holders: ancestor_holders(found.pdo()),
    };
    Some((peer, requirements))
}

/// Collect all `State::Started` nodes in `root`'s subtree in strictly
/// bottom-up order (children before parents), deduplicated.
fn collect_started_subtree_bottom_up(root: usize, out: &mut Vec<Pdo>) {
    let Some(found) = node::get(root) else {
        return;
    };
    for child in &found.children {
        collect_started_subtree_bottom_up(*child, out);
    }
    if found.state() == State::Started && !out.iter().any(|p| p.addr() == root) {
        out.push(found.pdo_ref().clone());
    }
}

/// True if `root` and every started node in its subtree is eligible for
/// stop/rebalance (no root devnode, no driver-reported node).
fn subtree_stoppable(root: usize) -> bool {
    let Some(found) = node::get(root) else {
        return false;
    };
    if found.state() == State::Started && (found.reported || found.parent == 0) {
        return false;
    }
    found.children.iter().all(|&c| subtree_stoppable(c))
}

/// Send `IRP_MN_STOP_DEVICE` to a `QueryStopped` node, release its hardware
/// resources/interrupts, clear its `AllocConfig`, and transition it to
/// `State::Stopped`.
fn stop_one(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    query::pnp_simple(pdo, IRP_MN_STOP_DEVICE);
    take_back(eng, pdo);
    if let Some(found) = node::get(pdo_addr) {
        registry::clear_allocation(&found.instance);
    }
    node::with(pdo_addr, |n| {
        let tr = n.transition(Event::Stop);
        debug_assert!(tr.is_ok());
    });
}

/// Claim `given`, write registry allocation/interrupt connection data, send
/// `IRP_MN_START_DEVICE`, and transition the node to `State::Started`.
///
/// When `is_restart` is true, restarts a `State::Stopped` device without
/// re-registering runtime power framework state or re-enabling interfaces.
fn apply_and_start_one(
    eng: &EngineHeld,
    pdo: &Pdo,
    found: &Node,
    filtered: &[u8],
    given: Given,
    is_restart: bool,
) -> Result<(), (u32, &'static str)> {
    let pdo_addr = pdo.addr();
    let recorded = with_claims(eng, |claims| {
        claims.release(pdo_addr);
        claims.claim(pdo_addr, &given.ranges)
    }) && io::interrupt::assign(pdo.as_ptr().addr(), &given.interrupts);
    let lists = (Handed::new(&given.raw), Handed::new(&given.translated));
    node::with(pdo_addr, |node| {
        node.filtered_requirements = filtered.to_vec();
        node.raw = given.raw.clone();
        node.translated = given.translated.clone();
        node.vectors = given.vectors.clone();
    });
    let (true, (Some(raw), Some(translated))) = (recorded, lists) else {
        return Err((node::CM_PROB_OUT_OF_MEMORY, "no memory for its resources"));
    };
    registry::write_allocation(&found.instance, filtered, &given.raw).ok();
    if !given.connection.is_empty()
        && registry::write_connection(&found.instance, &given.connection).is_err()
    {
        return Err((
            node::CM_PROB_OUT_OF_MEMORY,
            "no memory for its interrupt connection data",
        ));
    }
    if is_restart {
        kprintln!("pnp: {}: restarting after rebalance", found.instance);
    } else {
        kprintln!("pnp: {}: starting", found.instance);
    }
    let parameters = start_device_parameters(raw.as_addr(), translated.as_addr());
    if !is_restart {
        // From here the device's drivers may register it with the runtime
        // power framework, as on Windows (`PnpStartDevice`).
        // SAFETY: `pdo` owns a live OB reference to the PDO.
        unsafe { crate::power::fx::prepare_device(pdo.as_ptr()) };
    }
    // SAFETY: `pdo` owns a live OB reference to the PDO; `raw` and `translated`
    // stay alive until `query::pnp` completes.
    let (status, _) = unsafe { query::pnp(pdo, IRP_MN_START_DEVICE, parameters) };
    if !nt_success(status) {
        return Err((node::CM_PROB_FAILED_START, "its drivers failed to start it"));
    }
    let (capabilities, state) = (query::capabilities(pdo), query::device_state(pdo));
    if state & (query::PNP_DEVICE_FAILED | query::PNP_DEVICE_DISABLED | query::PNP_DEVICE_REMOVED)
        != 0
    {
        return Err((
            node::CM_PROB_FAILED_POST_START,
            "its drivers report it unusable",
        ));
    }
    node::with(pdo_addr, |node| {
        if let Ok((flags, address, number)) = capabilities {
            node.capabilities = flags;
            node.address = address;
            node.ui_number = number;
        }
        let ev = if is_restart {
            Event::Restarted
        } else {
            Event::Started
        };
        let tr = node.transition(ev);
        debug_assert!(tr.is_ok());
    });
    if let Some(now) = node::get(pdo_addr) {
        registry::write_identity(&now).ok();
    }
    if !is_restart {
        if let Some(service) = &found.service {
            registry::service_serves(service, &found.instance).ok();
        }
        // Engage the hardware slot lock for lockable ejectable devices on start.
        if node::get(pdo_addr)
            .is_some_and(|n| n.capabilities & DEVICE_CAPABILITY_LOCK_SUPPORTED != 0)
        {
            let _ = query::set_lock(pdo, true);
        }
        // The interfaces its drivers enabled while it started exist now.
        super::interface::device_started(pdo);
        let stack = if found.drivers.is_empty() {
            String::from("no driver: a raw device")
        } else {
            found.drivers.join(", ")
        };
        kprintln!("pnp: {}: started ({stack})", found.instance);
    }
    super::devquery::notify_device_changed(&found.instance);
    Ok(())
}

/// Tear down any `State::Stopped` descendants of `parent_addr` bottom-up when
/// their ancestor fails `IRP_MN_START_DEVICE` after `IRP_MN_STOP_DEVICE`.
fn fail_stopped_descendants(eng: &EngineHeld, parent_addr: usize) {
    let Some(found) = node::get(parent_addr) else {
        return;
    };
    for child in &found.children {
        fail_stopped_descendants(eng, *child);
        if let Some(child_node) = node::get(*child)
            && child_node.state() == State::Stopped
        {
            give_up(
                eng,
                child_node.pdo_ref(),
                node::CM_PROB_FAILED_START,
                format_args!("parent failed to restart during rebalance"),
            );
        }
    }
}

/// Restart a `State::Stopped` device with an explicit precomputed `planned`
/// assignment (or freshly computed via [`give`] when `planned` is `None`).
/// On failure, tears down the device and its stopped descendants via `give_up`.
fn restart_stopped_one(
    eng: &EngineHeld,
    pdo: &Pdo,
    planned: Option<assign::Assignment>,
    filtered_override: Option<&[u8]>,
) -> bool {
    let Some(found) = node::get(pdo.addr()) else {
        return false;
    };
    if found.state() != State::Stopped {
        return found.state() == State::Started;
    }
    let filtered_buf = match filtered_override {
        Some(f) => f.to_vec(),
        None if !found.filtered_requirements.is_empty() => found.filtered_requirements.clone(),
        None => found.requirements.clone(),
    };
    let given_res = match planned {
        Some(assignment) => {
            if filtered_buf.is_empty() {
                give(eng, &found, &[])
            } else if let Some(reqs) = Requirements::parse(&filtered_buf) {
                let pci_irq = pci_irq_for(&found, &reqs);
                finalize_given(&found, &reqs, assignment, pci_irq)
            } else {
                Err((
                    node::CM_PROB_INVALID_DATA,
                    "its resource requirements are malformed",
                ))
            }
        }
        None => give(eng, &found, &filtered_buf),
    };
    let ok = match given_res {
        Ok(given) => apply_and_start_one(eng, pdo, &found, &filtered_buf, given, true),
        Err(err) => Err(err),
    };
    if let Err((problem, why)) = ok {
        fail_stopped_descendants(eng, pdo.addr());
        give_up(eng, pdo, problem, format_args!("{why}"));
        return false;
    }
    true
}

/// Stop and restart a set of `peers` (plus their started subtrees) according to
/// `planned` assignments, strictly bottom-up for stop and top-down for restart.
/// Returns `Err(status)` with zero side effects (via [`QueryStopGuard`]) if any
/// device vetoes `IRP_MN_QUERY_STOP_DEVICE`.
fn execute_stop_and_restart(
    eng: &EngineHeld,
    roots_to_stop: &[usize],
    planned: &[(usize, assign::Assignment)],
    filtered_overrides: &[(usize, Vec<u8>)],
) -> Result<(), NTSTATUS> {
    let mut stop_order = Vec::new();
    for &root in roots_to_stop {
        collect_started_subtree_bottom_up(root, &mut stop_order);
    }
    let mut guard = QueryStopGuard::new(eng);
    for pdo in &stop_order {
        guard.query(pdo)?;
    }
    let stopped = guard.commit();
    for pdo in &stopped {
        stop_one(eng, pdo);
    }
    // Restart strictly top-down (reverse of bottom-up stop order: parents before children).
    for pdo in stopped.iter().rev() {
        let addr = pdo.addr();
        let plan = planned
            .iter()
            .find(|(h, _)| *h == addr)
            .map(|(_, a)| a.clone());
        let filt = filtered_overrides
            .iter()
            .find(|(h, _)| *h == addr)
            .map(|(_, b)| b.as_slice());
        let _ = restart_stopped_one(eng, pdo, plan, filt);
    }
    Ok(())
}

/// Rebalance a started device whose drivers reported
/// `PNP_DEVICE_RESOURCE_REQUIREMENTS_CHANGED`.
fn rebalance_self(eng: &EngineHeld, pdo: &Pdo) -> Result<(), NTSTATUS> {
    let pdo_addr = pdo.addr();
    let Some(mut found) = node::get(pdo_addr) else {
        return Err(STATUS_NO_SUCH_DEVICE);
    };
    if found.state() != State::Started || !subtree_stoppable(pdo_addr) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let new_reqs = query::requirements(pdo);
    let new_filtered = query::filtered(pdo, &new_reqs)?;
    found.requirements = new_reqs.clone();
    found.filtered_requirements = new_filtered.clone();

    // Compute conflict-free assignment(s) before sending any stop IRPs.
    let (roots_to_stop, planned) = if new_filtered.is_empty() {
        (alloc::vec![pdo_addr], Vec::new())
    } else {
        let Some((target_peer, _)) = peer_descriptor(eng, &found, Some(&new_filtered)) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let mut subtree_nodes = Vec::new();
        collect_started_subtree_bottom_up(pdo_addr, &mut subtree_nodes);
        let direct = with_claims(eng, |claims| {
            let mut trial = claims.clone();
            for sub in &subtree_nodes {
                trial.release(sub.addr());
            }
            let exempt =
                |h: usize| h == target_peer.holder || target_peer.exempt_holders.contains(&h);
            target_peer.lists.iter().find_map(|list| {
                assign::assign_in_windows(
                    list,
                    &target_peer.boot,
                    &trial,
                    &exempt,
                    &target_peer.parent_windows,
                )
                .ok()
            })
        });
        if let Some(a) = direct {
            (alloc::vec![pdo_addr], alloc::vec![(pdo_addr, a)])
        } else {
            let peers = collect_relocatable_peers(eng, pdo_addr);
            let Some(plan) = with_claims(eng, |claims| {
                assign::plan_rebalance(&target_peer, claims, &peers)
            }) else {
                return Err(STATUS_UNSUCCESSFUL);
            };
            let mut roots = alloc::vec![pdo_addr];
            let mut assignments = alloc::vec![(pdo_addr, plan.target)];
            for mp in plan.moved_peers {
                roots.push(mp.holder);
                assignments.push((mp.holder, mp.assignment));
            }
            (roots, assignments)
        }
    };

    let mut stop_order = Vec::new();
    for &root in &roots_to_stop {
        collect_started_subtree_bottom_up(root, &mut stop_order);
    }
    let mut guard = QueryStopGuard::new(eng);
    for p in &stop_order {
        guard.query(p)?;
    }
    let stopped = guard.commit();
    node::with(pdo_addr, |n| {
        n.requirements = new_reqs;
        n.filtered_requirements = new_filtered.clone();
    });
    for p in &stopped {
        stop_one(eng, p);
    }
    let overrides = alloc::vec![(pdo_addr, new_filtered)];
    for p in stopped.iter().rev() {
        let addr = p.addr();
        let plan = planned
            .iter()
            .find(|(h, _)| *h == addr)
            .map(|(_, a)| a.clone());
        let filt = overrides
            .iter()
            .find(|(h, _)| *h == addr)
            .map(|(_, b)| b.as_slice());
        let _ = restart_stopped_one(eng, p, plan, filt);
    }
    Ok(())
}

/// Collect all started, stoppable peer devices eligible to relocate for
/// `target_pdo` (excluding `target_pdo`, its ancestors, and its descendants).
fn collect_relocatable_peers(eng: &EngineHeld, target_pdo: usize) -> Vec<assign::RebalancePeer> {
    let mut peers = Vec::new();
    for addr in node::all() {
        if addr == target_pdo
            || node::is_at_or_above(addr, target_pdo)
            || node::is_at_or_above(target_pdo, addr)
        {
            continue;
        }
        let Some(n) = node::get(addr) else {
            continue;
        };
        if n.state() != State::Started || !subtree_stoppable(addr) {
            continue;
        }
        if let Some((peer, _)) = peer_descriptor(eng, &n, None) {
            peers.push(peer);
        }
    }
    peers
}

/// Attempt conflict-driven peer rebalance or parent PCI bridge-window
/// expansion/rebalance when `start()` hits `CM_PROB_NORMAL_CONFLICT`.
fn rebalance_for_start(eng: &EngineHeld, found: &Node, filtered: &[u8]) -> Option<Given> {
    let pdo_addr = found.pdo();
    let (target_peer, requirements) = peer_descriptor(eng, found, Some(filtered))?;
    let pci_irq = pci_irq_for(found, &requirements);

    // 1. Try relocating overlapping peers without resizing parent bridge windows.
    let peers = collect_relocatable_peers(eng, pdo_addr);
    if let Some(plan) = with_claims(eng, |claims| {
        assign::plan_rebalance(&target_peer, claims, &peers)
    }) {
        let roots: Vec<usize> = plan.moved_peers.iter().map(|mp| mp.holder).collect();
        let planned: Vec<(usize, assign::Assignment)> = plan
            .moved_peers
            .into_iter()
            .map(|mp| (mp.holder, mp.assignment))
            .collect();
        if execute_stop_and_restart(eng, &roots, &planned, &[]).is_ok()
            && let Ok(given) = finalize_given(found, &requirements, plan.target, pci_irq)
        {
            return Some(given);
        }
    }

    // 2. If parent is a stoppable PCI bridge constraining this device with
    // forwarding windows, try expanding/relocating its windows and repacking
    // its started children + target.
    if found.parent != 0
        && !target_peer.parent_windows.is_empty()
        && let Some(bridge_node) = node::get(found.parent)
        && bridge_node.state() == State::Started
        && subtree_stoppable(found.parent)
        && let Some((bridge_peer, _)) = peer_descriptor(eng, &bridge_node, None)
    {
        let mut bridge_children = Vec::new();
        for &child_addr in &bridge_node.children {
            if child_addr == pdo_addr {
                continue;
            }
            if let Some(cn) = node::get(child_addr)
                && cn.state() == State::Started
                && let Some((cp, _)) = peer_descriptor(eng, &cn, None)
            {
                bridge_children.push(cp);
            }
        }
        let bridge_siblings = collect_relocatable_peers(eng, found.parent);
        if let Some(bplan) = with_claims(eng, |claims| {
            assign::plan_bridge_rebalance(
                &bridge_peer,
                &bridge_children,
                &target_peer,
                claims,
                &bridge_siblings,
            )
        }) {
            let mut roots = alloc::vec![found.parent];
            let mut planned = alloc::vec![(bplan.bridge.holder, bplan.bridge.assignment)];
            for sib in bplan.moved_siblings {
                roots.push(sib.holder);
                planned.push((sib.holder, sib.assignment));
            }
            for child in bplan.children {
                planned.push((child.holder, child.assignment));
            }
            if execute_stop_and_restart(eng, &roots, &planned, &[]).is_ok()
                && node::with(found.parent, |n| n.state() == State::Started) == Some(true)
                && let Ok(given) = finalize_given(found, &requirements, bplan.target, pci_irq)
            {
                return Some(given);
            }
        }
    }

    None
}

/// Trigger a dynamic resource rebalance on a started device from selftests.
#[cfg(feature = "selftest")]
pub(crate) fn rebalance_now(pdo: usize) -> Result<(), NTSTATUS> {
    serialised(|eng| {
        let Some(held) = node::find_pdo(pdo) else {
            return Err(STATUS_NO_SUCH_DEVICE);
        };
        rebalance_self(eng, &held)
    })
}

/// Give the device its resources and start it.
fn start(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let Some(found) = node::get(pdo_addr) else {
        return;
    };
    let filtered = match query::filtered(pdo, &found.requirements) {
        Ok(filtered) => filtered,
        Err(status) => {
            return give_up(
                eng,
                pdo,
                node::CM_PROB_FAILED_START,
                format_args!(
                    "filtering its resource requirements failed ({:#010x})",
                    status.cast_unsigned()
                ),
            );
        }
    };
    let given = match give(eng, &found, &filtered) {
        Ok(given) => given,
        Err((node::CM_PROB_NORMAL_CONFLICT, why)) => {
            if let Some(rebalanced) = rebalance_for_start(eng, &found, &filtered) {
                rebalanced
            } else {
                return give_up(
                    eng,
                    pdo,
                    node::CM_PROB_NORMAL_CONFLICT,
                    format_args!("{why}"),
                );
            }
        }
        Err((problem, why)) => return give_up(eng, pdo, problem, format_args!("{why}")),
    };
    if let Err((problem, why)) = apply_and_start_one(eng, pdo, &found, &filtered, given, false) {
        give_up(eng, pdo, problem, format_args!("{why}"));
    }
}

/// The device's start failed after its drivers were added: tell them
/// the device is removed, so that they detach and delete what they
/// attached, take back what it was given, and leave it failed.
fn give_up(eng: &EngineHeld, pdo: &Pdo, problem: u32, why: core::fmt::Arguments<'_>) {
    let pdo_addr = pdo.addr();
    super::interface::device_stopped(pdo, false);
    query::pnp_simple(pdo, IRP_MN_REMOVE_DEVICE);
    // SAFETY: `pdo` owns a live OB reference to the PDO.
    unsafe { crate::power::fx::abandon_device(pdo.as_ptr()) };
    take_back(eng, pdo);
    if let Some(found) = node::get(pdo_addr) {
        for svc in &found.drivers {
            registry::service_stopped_serving(svc, &found.instance);
        }
        registry::clear_allocation(&found.instance);
    }
    node::with(pdo_addr, |node| node.drivers = Vec::new());
    fail(pdo_addr, problem, why);
}

/// Ask the started device `pdo` for its children; make nodes for those
/// that are new, and take down those that are gone.
fn enumerate(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let Some((known, level, instance)) = node::with(pdo_addr, |node| {
        node.enumerated = true;
        (node.children.clone(), node.level, node.instance.clone())
    }) else {
        return;
    };
    let reported = match query::relations(pdo, BUS_RELATIONS) {
        Ok(Some(reported)) => reported,
        Ok(None) => return,
        Err(status) => {
            kprintln!(
                "pnp: {instance}: the query for its children failed ({:#010x})",
                status.cast_unsigned()
            );
            return;
        }
    };
    let reported_addrs: Vec<usize> = reported.iter().map(Pdo::addr).collect();
    let change = relations::change(&known, &reported_addrs);
    if !change.repeated.is_empty() {
        crate::debug::verify(format_args!(
            "the bus driver of {instance} reported a child more than once"
        ));
    }
    // The driver referenced each device it reported, for the manager.
    // The tree keeps one `Pdo` reference per newly arrived device; every
    // duplicate or already-known `Pdo` drops here and releases its extra
    // reference automatically.
    let mut arrived_pdos: Vec<Pdo> = Vec::new();
    for child_pdo in reported {
        let addr = child_pdo.addr();
        if change.arrived.contains(&addr)
            && !arrived_pdos.iter().any(|existing| existing.addr() == addr)
        {
            arrived_pdos.push(child_pdo);
        }
    }
    for child_pdo in arrived_pdos {
        let child_ptr = child_pdo.as_ptr();
        // Set `DO_BUS_ENUMERATED_DEVICE` atomically BEFORE inserting into
        // `TREE` so any concurrent observer sees the flag immediately.
        // SAFETY: `child_pdo` owns a live OB reference to the newly reported PDO.
        unsafe {
            crate::io::device::set_device_flags(child_ptr, DO_BUS_ENUMERATED_DEVICE);
        }
        let Some(address) = node::insert(Node::new(child_pdo, pdo_addr, level + 1)) else {
            // No memory: `Node` dropped `child_pdo` outside `TREE`, releasing
            // the bus driver's reference.
            continue;
        };
        // SAFETY: `child_ptr` is a live device object now pinned by the tree.
        unsafe { super::root::set_device_node(child_ptr, address as PVOID) };
    }
    for child in change.gone {
        if let Some(child_pdo) = node::find_pdo(child) {
            remove(eng, &child_pdo, true);
        }
    }
}

/// Phase 1 of surprise removal: recursively disable interfaces and deliver
/// `IRP_MN_SURPRISE_REMOVAL` bottom-up (children before parents), moving each
/// node to `State::SurpriseRemoved`. Already surprise-removed nodes are left
/// untouched so a repeat bus enumeration never delivers `IRP_MN_SURPRISE_REMOVAL`
/// twice.
fn surprise_remove_subtree(eng: &EngineHeld, pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let Some(found) = node::get(pdo_addr) else {
        return;
    };
    for child in &found.children {
        if let Some(child_pdo) = node::find_pdo(*child) {
            surprise_remove_subtree(eng, &child_pdo);
        }
    }
    if found.state() == State::SurpriseRemoved {
        return;
    }
    let Some(Ok(tr)) = node::with(pdo_addr, |node| node.transition(Event::SurpriseRemove)) else {
        return;
    };
    if tr.enter_remove_pending {
        // SAFETY: `pdo` owns a live OB reference to the PDO; block new opens
        // and attaches immediately upon surprise removal.
        unsafe { device::mark_remove_pending(pdo.as_ptr()) };
        super::interface::device_stopped(pdo, true);
        super::depend::forget(pdo_addr);
    }
    if tr.send_surprise_irp {
        query::pnp_simple(pdo, IRP_MN_SURPRISE_REMOVAL);
        // Release assigned BARs, ports, and interrupt vectors immediately after
        // the stack handles `IRP_MN_SURPRISE_REMOVAL` (matching Windows
        // `IopReleaseDeviceResources`) so a re-plugged device can reclaim them
        // even while old file handles defer `IRP_MN_REMOVE_DEVICE`.
        take_back(eng, pdo);
    }
    if tr.enter_remove_pending {
        super::devquery::notify_device_removed(&found.instance);
    }
    // Deliver GUID_TARGET_DEVICE_REMOVE_COMPLETE once at the surprise-removal
    // transition (as Windows does) so target-device subscribers can close their
    // handles and allow deferred IRP_MN_REMOVE_DEVICE to proceed.
    super::notify::device_removed(pdo_addr);
}

/// Phase 2 of removal: recursively deliver `IRP_MN_REMOVE_DEVICE` bottom-up
/// for any node whose children have all been removed and whose device stack
/// has no open references (`ReferenceCount == 0`). If an orderly removal
/// encounters a child still awaiting handle closure, mark the parent
/// `State::RemovePending` so [`advance`] finishes it once its children go.
/// Returns `true` if `pdo` (or any descendant) progressed.
fn finish_remove_subtree(eng: &EngineHeld, pdo: &Pdo) -> bool {
    let pdo_addr = pdo.addr();
    let Some(found) = node::get(pdo_addr) else {
        return false;
    };
    let mut progress = false;
    for child in &found.children {
        if let Some(child_pdo) = node::find_pdo(*child) {
            progress |= finish_remove_subtree(eng, &child_pdo);
        }
    }
    let Some(found) = node::get(pdo_addr) else {
        return progress;
    };
    let device = pdo.as_ptr();
    if !found.children.is_empty() {
        let entered = node::with(pdo_addr, |node| {
            node.transition(Event::DeferRemove)
                .is_ok_and(|tr| tr.enter_remove_pending)
        })
        .unwrap_or(false);
        if entered {
            // SAFETY: `pdo` owns a live OB reference to the PDO.
            unsafe { device::mark_remove_pending(device) };
            super::interface::device_stopped(pdo, true);
            super::depend::forget(pdo_addr);
            return true;
        }
        return progress;
    }
    // Defer removal whenever open file handles/references still exist on the
    // device stack — for both surprise AND orderly removal.
    // SAFETY: `pdo` owns a live OB reference to the PDO.
    if unsafe { device::stack_has_references(device) } {
        let entered = node::with(pdo_addr, |node| {
            node.transition(Event::DeferRemove)
                .is_ok_and(|tr| tr.enter_remove_pending)
        })
        .unwrap_or(false);
        if entered {
            // SAFETY: `pdo` owns a live OB reference to the PDO.
            unsafe { device::mark_remove_pending(device) };
            super::interface::device_stopped(pdo, true);
            super::depend::forget(pdo_addr);
            super::devquery::notify_device_removed(&found.instance);
            return true;
        }
        return progress;
    }
    let was_deferred = found.state().is_deferred_removal();
    if !was_deferred {
        super::interface::device_stopped(pdo, true);
        super::depend::forget(pdo_addr);
        super::devquery::notify_device_removed(&found.instance);
    }
    // Whatever is on the stack hears of it, be that only the bus
    // driver, which deletes a device its bus no longer has. A
    // reported device's stack is its reporter's to take down.
    if !found.reported {
        query::pnp_simple(pdo, IRP_MN_REMOVE_DEVICE);
    }
    if found.state() != State::SurpriseRemoved {
        super::notify::device_removed(pdo_addr);
    }
    // What its drivers left with the power framework goes, as
    // Windows' `IopRemoveDevice` sees to.
    // SAFETY: `pdo` owns a live OB reference to the PDO.
    unsafe { crate::power::fx::abandon_device(device) };
    take_back(eng, pdo);
    if let Some(service) = &found.service {
        registry::service_stopped_serving(service, &found.instance);
    }
    registry::clear_allocation(&found.instance);
    // SAFETY: `pdo` owns a live OB reference; clearing `DeviceNode` before
    // removing the node from `TREE`.
    unsafe { super::root::set_device_node(device, core::ptr::null_mut()) };
    let _removed = node::remove(pdo_addr);
    if found.reported && found.delete_reported {
        // SAFETY: `pdo` is a live reported device object now out of the tree.
        let dev = unsafe { device::DevPtr::from_raw(device) };
        device::delete_device(&dev);
    }
    kprintln!("pnp: {}: removed", found.instance);
    // `_removed` drops here, releasing the tree's `Pdo` reference.
    true
}

/// Take the device `pdo` and everything below it out of the tree,
/// children first: for `surprise` removal, deliver `IRP_MN_SURPRISE_REMOVAL`
/// bottom-up across the subtree first and defer `IRP_MN_REMOVE_DEVICE` for
/// any node whose stack still has open file handles until the last handle
/// closes (matching Windows PnP).
fn remove(eng: &EngineHeld, pdo: &Pdo, surprise: bool) {
    if surprise {
        surprise_remove_subtree(eng, pdo);
    }
    finish_remove_subtree(eng, pdo);
}

/// [`remove`], for a caller that does not hold the engine's mutex.
#[cfg(feature = "selftest")]
pub(crate) fn remove_now(pdo: usize, surprise: bool) {
    serialised(|eng| {
        if let Some(held) = node::find_pdo(pdo) {
            remove(eng, &held, surprise);
        }
    });
}

#[cfg(feature = "selftest")]
/// Remove a reported device and delete its PDO once removal completes
/// (immediately when no descendant is deferred, or from
/// `finish_remove_subtree` once deferred children finish draining).
///
/// # Safety
/// `pdo` was created by `root::report_detected_device` and has nothing
/// attached above it.
pub(crate) unsafe fn remove_reported_now(pdo: *mut DEVICE_OBJECT) {
    let delete_now = serialised(|eng| {
        if let Some(held) = node::find_pdo(pdo.addr()) {
            remove(eng, &held, false);
        }
        node::with(pdo.addr(), |node| node.delete_reported = true).is_none()
    });
    if delete_now {
        // SAFETY: per the contract; the node is out of the tree.
        unsafe { crate::io::exports::IoDeleteDevice(pdo) };
    }
}

#[cfg(feature = "selftest")]
/// The last device a driver's `AddDevice` attached on the way up from
/// `pdo`: the top of its stack.
///
/// # Safety
/// `pdo` is a live device object.
pub(crate) unsafe fn stack_drivers(pdo: *mut DEVICE_OBJECT) -> Vec<String> {
    let mut names = Vec::new();
    // SAFETY: `pdo` is a live `DEVICE_OBJECT`; `IoGetAttachedDeviceReference`
    // returns an owned +1 OB reference to the top of its stack.
    let top_raw = unsafe { crate::io::exports::IoGetAttachedDeviceReference(pdo) };
    // SAFETY: `top_raw` carries the +1 reference returned above.
    let top = unsafe { ObRef::adopt(top_raw.cast()) };
    let mut at = top.cast::<DEVICE_OBJECT>();
    while !at.is_null() {
        // SAFETY: `at` is a live device in the referenced stack.
        let dev = unsafe { device::DevPtr::from_raw(at) };
        let driver = dev.driver_object();
        let name_ptr = driver
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(
                nk_ntabi::io::DRIVER_OBJECT,
                DriverName
            ))
            .cast();
        // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `at`.
        let name = unsafe { crate::rtl::copy_unicode(name_ptr) };
        names.push(String::from_utf16_lossy(&name));
        // SAFETY: `at` is a live `DEVICE_OBJECT` with an initialized extension.
        let ext = unsafe { (*at).DeviceObjectExtension };
        // SAFETY: `ext` is the live `DEVOBJ_EXTENSION` of `at`.
        at = unsafe { (*ext).AttachedTo };
    }
    names
}
