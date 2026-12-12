//! Interrupt objects: a driver's service routine connected to a device
//! interrupt.
//!
//! A `KINTERRUPT` is allocated here, with Windows' layout, and linked
//! into the chain of its vector: several objects share a vector when
//! their devices share a line. When the vector's interrupt arrives
//! ([`service`], at the vector's IRQL, on whichever processor the
//! controller sent it to), each object's routine is called at the
//! object's `SynchronizeIrql` with its spin lock held:
//!
//! - one object on the vector: its routine, once;
//! - several, level triggered: in turn, until one says the interrupt
//!   was its device's;
//! - several, edge triggered: all of them, again and again until a
//!   whole pass finds no device that asked, since one edge may stand
//!   for several devices.
//!
//! An interrupt no routine claims is counted ([`unclaimed`]).
//!
//! **The chain's gate.** A chain is walked without a lock a routine
//! could meet: a count of the processors walking it, and a bit that a
//! processor changing it sets, at `HIGH_LEVEL`, to hold new walkers
//! back and wait for the ones inside to leave (`doc/LOCKING.md`). So a
//! disconnected object is never in use by a service routine when it is
//! freed.

#![allow(non_snake_case)]

use super::seh::{self, DriverCall, DriverFn};
use super::{Rank, SpinLock, interrupt, irql, kspin};
use crate::arch;
use crate::hal;
use crate::memory::pool;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};
use nk_hal::interrupt::{Polarity, Trigger};
use nk_ntabi::interrupt::{
    GROUP_AFFINITY, INTERRUPT_OBJECT, KINTERRUPT, KMESSAGE_SERVICE_ROUTINE, KSERVICE_ROUTINE,
    KSYNCHRONIZE_ROUTINE,
};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::ke::{KIRQL, KSPIN_LOCK, LIST_ENTRY};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

const TAG: u32 = u32::from_le_bytes(*b"Int ");
const VECTORS: usize = 1024;
/// Set in a gate while a processor changes the chain.
const CHANGING: u32 = 1 << 31;

/// The interrupt objects connected to one vector.
struct Chain {
    /// The processors walking the chain, and [`CHANGING`].
    // ATOMIC(lock): ISR vector-chain reader-count / writer-bit lock gate
    gate: AtomicU32,
    /// The first object; the rest are linked to it in a ring through
    /// `InterruptListEntry`. Written only through the gate.
    // ATOMIC(protocol(Lock-Free Interrupt Chain Gate)): head of interrupt ring read under chain gate
    first: AtomicPtr<KINTERRUPT>,
    /// Interrupts no service routine claimed.
    // ATOMIC(stat): unclaimed vector interrupt diagnostic counter
    unclaimed: AtomicU32,
    /// Bitmask of flat logical CPUs (word `cpu / 64`, bit `cpu % 64`) on which
    /// this vector has been serviced by hardware interrupt delivery.
    // ATOMIC(stat): diagnostic bitmask of CPUs that serviced this vector
    delivered_cpus: [AtomicU64; 4],
}

static CHAINS: [Chain; VECTORS] = [const {
    Chain {
        gate: AtomicU32::new(0),
        first: AtomicPtr::new(core::ptr::null_mut()),
        unclaimed: AtomicU32::new(0),
        delivered_cpus: [const { AtomicU64::new(0) }; 4],
    }
}; VECTORS];

/// Witness token held while connecting or disconnecting interrupt chains.
struct ConnectLock;

/// Serialises connecting and disconnecting, so that a vector's first
/// connection and last disconnection turn its interrupt on and off in
/// order.
static CONNECT: SpinLock<ConnectLock> = SpinLock::new(Rank::InterruptConnect, ConnectLock);

/// Head pointer passed into [`Chain::walking`] while the chain's reader gate
/// is held.
struct ChainHead(*mut KINTERRUPT);

impl ChainHead {
    #[inline]
    fn as_ptr(&self) -> *mut KINTERRUPT {
        self.0
    }
}

impl Chain {
    /// Walk the chain: `walk` is given the first object (or null inside [`ChainHead`]).
    fn walking<R>(&self, walk: impl FnOnce(ChainHead) -> R) -> R {
        loop {
            let gate = self.gate.load(Ordering::Relaxed);
            if gate & CHANGING == 0
                && self
                    .gate
                    .compare_exchange_weak(gate, gate + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
            core::hint::spin_loop();
        }
        let result = walk(ChainHead(self.first.load(Ordering::Acquire)));
        self.gate.fetch_sub(1, Ordering::Release);
        result
    }

    /// Change the chain, with no processor walking it: at `HIGH_LEVEL`,
    /// so the vector's interrupt cannot arrive here and wait for itself.
    fn changing<R>(
        &self,
        _connect: &mut ConnectLock,
        change: impl FnOnce(&AtomicPtr<KINTERRUPT>) -> R,
    ) -> R {
        irql::at(irql::HIGH_LEVEL, || {
            while self.gate.fetch_or(CHANGING, Ordering::Acquire) & CHANGING != 0 {
                // Another processor is changing it: wait for the bit to clear.
                while self.gate.load(Ordering::Relaxed) & CHANGING != 0 {
                    core::hint::spin_loop();
                }
            }
            while self.gate.load(Ordering::Acquire) != CHANGING {
                core::hint::spin_loop();
            }
            let result = change(&self.first);
            self.gate.store(0, Ordering::Release);
            result
        })
    }
}

/// The object whose `InterruptListEntry` is `entry`.
macro_rules! object_of {
    ($entry:expr) => {{
        let entry: *mut LIST_ENTRY = $entry;
        entry
            .wrapping_byte_sub(core::mem::offset_of!(KINTERRUPT, InterruptListEntry))
            .cast::<KINTERRUPT>()
    }};
}

/// The object after `interrupt` in its ring.
///
/// # Safety
/// `interrupt` is a linked interrupt object, and the chain is being
/// walked or changed by the caller.
unsafe fn next(interrupt: *mut KINTERRUPT) -> *mut KINTERRUPT {
    let flink_slot = interrupt
        .wrapping_byte_add(
            core::mem::offset_of!(KINTERRUPT, InterruptListEntry)
                + core::mem::offset_of!(LIST_ENTRY, Flink),
        )
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `interrupt` is linked in a chain currently being walked or changed.
    object_of!(unsafe { flink_slot.read() })
}

/// Call one object's service routine: at its `SynchronizeIrql`, with
/// its lock held. Whether the routine claimed the interrupt.
///
/// # Safety
/// `interrupt` is a connected interrupt object and the chain is being
/// walked by the caller, at or below the object's `SynchronizeIrql`.
unsafe fn serve(interrupt: *mut KINTERRUPT) -> bool {
    let sync_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, SynchronizeIrql))
        .cast::<KIRQL>();
    let lock_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ActualLock))
        .cast::<*mut KSPIN_LOCK>();
    let ctx_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ServiceContext))
        .cast::<*mut c_void>();
    // SAFETY: `interrupt` is connected and the chain is being walked.
    let synchronize = unsafe { sync_slot.read() };
    // SAFETY: `interrupt` is connected and the chain is being walked.
    let lock = unsafe { lock_slot.read() };
    // SAFETY: `interrupt` is connected and the chain is being walked.
    let context = unsafe { ctx_slot.read() };
    let old = irql::current();
    if synchronize > old {
        // SAFETY: raising to `SynchronizeIrql` around ISR dispatch; restored below.
        unsafe { arch::set_irql(synchronize) };
    }
    // SAFETY: `lock` is the connected interrupt's initialized `KSPIN_LOCK`.
    unsafe { kspin::acquire(lock) };
    // SAFETY: `interrupt` is connected and `DispatchCount` is atomic.
    unsafe { (*interrupt).DispatchCount.fetch_add(1, Ordering::Relaxed) };
    // No driver's frame lies beneath a service routine.
    let guard = seh::Guard::Base(seh::Unhandled::KernelMode);
    let msg_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, MessageServiceRoutine))
        .cast::<DriverFn<KMESSAGE_SERVICE_ROUTINE>>();
    // SAFETY: `interrupt` is connected and the chain is being walked.
    let msg_routine = unsafe { msg_slot.read() };
    let claimed = if msg_routine.is_some() {
        let msg_idx_slot = interrupt
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, MessageIndex))
            .cast::<u32>();
        // SAFETY: `interrupt` is connected and the chain is being walked.
        let message = unsafe { msg_idx_slot.read() };
        // SAFETY: `msg_routine` is the connected driver's message ISR; lock and IRQL held.
        unsafe { msg_routine.call((interrupt, context, message), &guard) }
    } else {
        let svc_slot = interrupt
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ServiceRoutine))
            .cast::<DriverFn<KSERVICE_ROUTINE>>();
        // SAFETY: `interrupt` is connected and the chain is being walked.
        let svc_routine = unsafe { svc_slot.read() };
        // SAFETY: `svc_routine` is the connected driver's line ISR; lock and IRQL held.
        unsafe { svc_routine.call((interrupt, context), &guard) }
    }
    .is_some_and(|v| v != 0);
    // SAFETY: `lock` was acquired above and remains live while `interrupt` is walked.
    let lock_word = unsafe { kspin::word(lock) };
    lock_word.store(0, Ordering::Release);
    if synchronize > old {
        // SAFETY: restoring ISR entry IRQL after releasing interrupt spinlock.
        unsafe { arch::set_irql(old) };
    }
    if claimed {
        // SAFETY: `interrupt` is connected and `ServiceCount` is atomic.
        unsafe { (*interrupt).ServiceCount.fetch_add(1, Ordering::Relaxed) };
    }
    claimed
}

/// [`service`] for a vector whose line's controller NK tells of the end of
/// each interrupt itself (`hal::interrupt::ended_at_controller`), once
/// every routine on the line has had its turn.
fn service_ending_line(vector: u32) {
    service(vector);
    crate::arch::line_interrupt_ended(vector);
}

/// The interrupt on `vector` arrived: call the service routines
/// connected to it. Runs at the vector's IRQL.
fn service(vector: u32) {
    super::entropy::record();
    let chain = &CHAINS[vector as usize];
    let cpu = super::pcr::current_processor() as usize;
    if let Some(slot) = chain.delivered_cpus.get(cpu / 64) {
        slot.fetch_or(1u64 << (cpu % 64), Ordering::Relaxed);
    }
    let claimed = chain.walking(|head| {
        let first = head.as_ptr();
        if first.is_null() {
            return false;
        }
        // SAFETY: the chain is being walked, so its objects are linked and live.
        if unsafe { next(first) } == first {
            // SAFETY: `first` is connected and the chain is being walked.
            return unsafe { serve(first) };
        }
        let mode_slot = first
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Mode))
            .cast::<u32>();
        // SAFETY: `first` is connected and the chain is being walked; all objects share `Mode`.
        let edge = unsafe { mode_slot.read() } == Trigger::Edge.mode();
        let mut claimed = false;
        loop {
            let mut this_pass = false;
            let mut interrupt = first;
            loop {
                // SAFETY: `interrupt` is connected and the chain is being walked.
                if unsafe { serve(interrupt) } {
                    this_pass = true;
                    if !edge {
                        break;
                    }
                }
                // SAFETY: `interrupt` is linked in the chain being walked.
                interrupt = unsafe { next(interrupt) };
                if interrupt == first {
                    break;
                }
            }
            claimed |= this_pass;
            if !edge || !this_pass {
                return claimed;
            }
        }
    });
    if !claimed {
        chain.unclaimed.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(feature = "selftest")]
/// Bitmask of logical processors in `0..64` (`1 << cpu`) on which `vector` has fired.
pub(crate) fn delivered_cpus(vector: u32) -> u64 {
    CHAINS
        .get(vector as usize)
        .map_or(0, |c| c.delivered_cpus[0].load(Ordering::Relaxed))
}

#[cfg(feature = "selftest")]
/// How many interrupts on `vector` no service routine claimed.
pub(crate) fn unclaimed(vector: u32) -> u32 {
    CHAINS
        .get(vector as usize)
        .map_or(0, |c| c.unclaimed.load(Ordering::Relaxed))
}

#[cfg(feature = "selftest")]
/// How many interrupt objects are connected to `vector`, and how many
/// times their service routines have been called between them
/// (`DispatchCount`).
pub(crate) fn served(vector: u32) -> (u32, u32) {
    let Some(chain) = CHAINS.get(vector as usize) else {
        return (0, 0);
    };
    chain.walking(|head| {
        let first = head.as_ptr();
        let (mut objects, mut calls) = (0, 0u32);
        if first.is_null() {
            return (objects, calls);
        }
        let mut interrupt = first;
        loop {
            objects += 1;
            // SAFETY: the chain is being walked, so `interrupt` is live and `DispatchCount` is atomic.
            let count = unsafe { (*interrupt).DispatchCount.load(Ordering::Relaxed) };
            calls = calls.wrapping_add(count);
            // SAFETY: `interrupt` is linked in the chain being walked.
            interrupt = unsafe { next(interrupt) };
            if interrupt == first {
                return (objects, calls);
            }
        }
    })
}

/// What a connection's service routine is.
#[derive(Clone, Copy)]
pub(crate) enum Routine {
    Line(DriverFn<KSERVICE_ROUTINE>),
    /// A message's routine and the message's number.
    Message(DriverFn<KMESSAGE_SERVICE_ROUTINE>, u32),
}

/// What to connect.
#[derive(Clone, Copy)]
pub(crate) struct Connection {
    pub vector: u32,
    pub irql: KIRQL,
    /// At least `irql`.
    pub synchronize_irql: KIRQL,
    pub trigger: Trigger,
    pub polarity: Polarity,
    /// Whether other objects may be connected to the vector.
    pub share: bool,
    pub routine: Routine,
    pub context: *mut c_void,
    /// The driver's lock, or null for the object's own.
    pub lock: *mut KSPIN_LOCK,
    pub floating_save: bool,
    pub device: *mut DEVICE_OBJECT,
}

/// Allocate an interrupt object for `connection` and connect it.
///
/// `STATUS_INVALID_PARAMETER`: the vector is not one a device's
/// translated resources name, the IRQL is not the vector's, the
/// synchronisation IRQL is below it, or the vector is in use and one
/// side does not share or signals differently.
///
/// # Safety
/// The routine, context and lock are the driver's, valid until the
/// object is disconnected.
pub(crate) unsafe fn connect(connection: &Connection) -> Result<*mut KINTERRUPT, NTSTATUS> {
    let info = hal::interrupt::info(connection.vector).ok_or(STATUS_INVALID_PARAMETER)?;
    if !hal::interrupt::is_device_vector(connection.vector)
        || connection.irql != info.level
        || connection.synchronize_irql < connection.irql
        || connection.synchronize_irql > irql::HIGH_LEVEL
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size = size_of::<KINTERRUPT>();
    let mut interrupt_block = pool::PoolBlock::try_alloc_zeroed(size, TAG)?;
    let interrupt = interrupt_block.as_mut_ptr().cast::<KINTERRUPT>();
    let own_lock = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, SpinLock))
        .cast::<KSPIN_LOCK>();
    let (routine, message_routine, message) = match connection.routine {
        Routine::Line(routine) => (routine, DriverFn::NULL, 0),
        Routine::Message(routine, message) => (DriverFn::NULL, routine, message),
    };
    const { assert!(size_of::<KINTERRUPT>() <= i16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KINTERRUPT size asserted <= i16::MAX"
    )]
    let size_i16 = size as i16;
    // SAFETY: `interrupt` is a fresh, uniquely owned pool block of `size_of::<KINTERRUPT>()` bytes.
    unsafe {
        interrupt.write(KINTERRUPT {
            Type: INTERRUPT_OBJECT,
            Size: size_i16,
            InterruptListEntry: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            ServiceRoutine: routine,
            MessageServiceRoutine: message_routine,
            MessageIndex: message,
            ServiceContext: connection.context,
            SpinLock: KSPIN_LOCK::new(0),
            TickCount: 0,
            ActualLock: if connection.lock.is_null() {
                own_lock
            } else {
                connection.lock
            },
            DispatchAddress: core::ptr::null_mut(),
            Vector: connection.vector,
            Irql: connection.irql,
            SynchronizeIrql: connection.synchronize_irql,
            FloatingSave: u8::from(connection.floating_save),
            Connected: 0,
            Number: u32::from(info.processor),
            ShareVector: u8::from(connection.share),
            EmulateActiveBoth: 0,
            ActiveCount: 0,
            InternalState: 0,
            Mode: connection.trigger.mode(),
            Polarity: connection.polarity.value(),
            ServiceCount: AtomicU32::new(0),
            DispatchCount: AtomicU32::new(0),
            PassiveEvent: core::ptr::null_mut(),
            TrapFrame: core::ptr::null_mut(),
            DisconnectData: core::ptr::null_mut(),
            ServiceThread: core::ptr::null_mut(),
            ConnectionData: core::ptr::null_mut(),
            IntTrackEntry: core::ptr::null_mut(),
            IsrDpcStats: [0; 12],
            RedirectObject: core::ptr::null_mut(),
            PhysicalDeviceObject: connection.device,
        });
    }
    // SAFETY: `interrupt` was just initialized above.
    if unsafe { activate(interrupt) } {
        Ok(interrupt_block.into_raw().cast())
    } else {
        drop(interrupt_block);
        Err(STATUS_INVALID_PARAMETER)
    }
}

/// Free an interrupt object that is not connected.
///
/// # Safety
/// `interrupt` came from [`connect`] and is not in a chain.
unsafe fn free(interrupt: *mut KINTERRUPT) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(interrupt.cast()) });
}

/// Link `interrupt` into its vector's chain, so its routine is called;
/// the vector's first object turns the interrupt on. `false`, and
/// nothing changed, if the vector is in use and either side does not
/// share it, or they signal differently. An object already linked
/// stays linked.
///
/// # Safety
/// `interrupt` is a live interrupt object from [`connect`].
pub(crate) unsafe fn activate(interrupt: *mut KINTERRUPT) -> bool {
    let mut connect = CONNECT.lock();
    let connected_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Connected))
        .cast::<u8>();
    // SAFETY: `interrupt` is a live interrupt object from `connect`; state changes only under `CONNECT`.
    if unsafe { connected_slot.read() } != 0 {
        return true;
    }
    let vector_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Vector))
        .cast::<u32>();
    // SAFETY: `interrupt` is a live interrupt object from `connect`.
    let vector = unsafe { vector_slot.read() };
    let chain = &CHAINS[vector as usize];
    let first = chain.first.load(Ordering::Acquire);
    if !first.is_null() {
        let first_share = first
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ShareVector))
            .cast::<u8>();
        let my_share = interrupt
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ShareVector))
            .cast::<u8>();
        let first_mode = first
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Mode))
            .cast::<u32>();
        let my_mode = interrupt
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Mode))
            .cast::<u32>();
        // SAFETY: `CONNECT` is held so `first` cannot be disconnected.
        let s1 = unsafe { first_share.read() };
        // SAFETY: `interrupt` is live under `CONNECT`.
        let s2 = unsafe { my_share.read() };
        // SAFETY: `CONNECT` is held so `first` cannot be disconnected.
        let m1 = unsafe { first_mode.read() };
        // SAFETY: `interrupt` is live under `CONNECT`.
        let m2 = unsafe { my_mode.read() };
        if s1 == 0 || s2 == 0 || m1 != m2 {
            return false;
        }
    }
    let entry = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, InterruptListEntry))
        .cast::<LIST_ENTRY>();
    chain.changing(&mut connect, |head| {
        if first.is_null() {
            // SAFETY: chain gate is held exclusively; initializing single-element ring.
            unsafe {
                entry.write(LIST_ENTRY {
                    Flink: entry,
                    Blink: entry,
                });
            }
            head.store(interrupt, Ordering::Release);
        } else {
            // Before the first: at the end of the ring.
            let ring = first
                .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, InterruptListEntry))
                .cast::<LIST_ENTRY>();
            let ring_blink = ring
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: chain gate is held exclusively; `first` is linked in the ring.
            let last = unsafe { ring_blink.read() };
            // SAFETY: chain gate is held exclusively; linking `entry` before `ring`.
            unsafe {
                entry.write(LIST_ENTRY {
                    Flink: ring,
                    Blink: last,
                });
            }
            let last_flink = last
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: chain gate is held exclusively; `last` is a live ring node.
            unsafe { last_flink.write(entry) };
            // SAFETY: chain gate is held exclusively; updating `ring.Blink`.
            unsafe { ring_blink.write(entry) };
        }
    });
    // SAFETY: `interrupt` is now linked under `CONNECT`.
    unsafe { connected_slot.write(1) };
    if first.is_null() {
        let irql_slot = interrupt
            .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Irql))
            .cast::<KIRQL>();
        // SAFETY: `interrupt` is live under `CONNECT`.
        let irql = unsafe { irql_slot.read() };
        let routine: interrupt::Handler = if hal::interrupt::ended_at_controller(vector) {
            service_ending_line
        } else {
            service
        };
        interrupt::register(vector, irql, routine);
        hal::interrupt::enable(vector, true);
    }
    true
}

/// Unlink `interrupt` from its vector's chain: once this returns its
/// routine is not running and will not be called. The vector's last
/// object turns the interrupt off. An object not linked stays so.
///
/// # Safety
/// `interrupt` is a live interrupt object from [`connect`].
pub(crate) unsafe fn deactivate(interrupt: *mut KINTERRUPT) {
    let mut connect = CONNECT.lock();
    let connected_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Connected))
        .cast::<u8>();
    // SAFETY: `interrupt` is a live interrupt object from `connect`; state changes only under `CONNECT`.
    if unsafe { connected_slot.read() } == 0 {
        return;
    }
    let vector_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Vector))
        .cast::<u32>();
    // SAFETY: `interrupt` is live under `CONNECT`.
    let vector = unsafe { vector_slot.read() };
    let entry = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, InterruptListEntry))
        .cast::<LIST_ENTRY>();
    let entry_flink = entry
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `interrupt` is connected under `CONNECT`.
    let alone = unsafe { entry_flink.read() } == entry;
    if alone {
        // Nothing is left to serve the interrupt: hold it back first.
        hal::interrupt::enable(vector, false);
    }
    CHAINS[vector as usize].changing(&mut connect, |head| {
        if alone {
            head.store(core::ptr::null_mut(), Ordering::Release);
        } else {
            // SAFETY: chain gate is held exclusively; `entry` is in a multi-node ring.
            let LIST_ENTRY {
                Flink: after,
                Blink: before,
            } = unsafe { entry.read() };
            let before_flink = before
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            let after_blink = after
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: chain gate is held exclusively; `before` is a live ring node.
            unsafe { before_flink.write(after) };
            // SAFETY: chain gate is held exclusively; `after` is a live ring node.
            unsafe { after_blink.write(before) };
            if head.load(Ordering::Relaxed) == interrupt {
                head.store(object_of!(after), Ordering::Release);
            }
        }
    });
    // SAFETY: `interrupt` has been unlinked under `CONNECT`.
    unsafe { connected_slot.write(0) };
}

/// Disconnect `interrupt` and free it.
///
/// # Safety
/// `interrupt` came from [`connect`] and is not used afterwards.
pub(crate) unsafe fn disconnect(interrupt: *mut KINTERRUPT) {
    // SAFETY: caller guarantees `interrupt` is a live interrupt object from `connect`.
    unsafe { deactivate(interrupt) };
    // SAFETY: `interrupt` was just deactivated and is no longer in any chain.
    unsafe { free(interrupt) };
}

/// Raise to `interrupt`'s `SynchronizeIrql` and acquire its spin lock.
///
/// # Safety
/// `interrupt` is a connected interrupt object.
unsafe fn acquire_spin_lock(interrupt: *mut KINTERRUPT) -> KIRQL {
    let sync_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, SynchronizeIrql))
        .cast::<KIRQL>();
    let lock_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ActualLock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: caller guarantees `interrupt` is a connected interrupt object.
    let sync_irql = unsafe { sync_slot.read() };
    let old = kspin::raise_driver_irql(sync_irql);
    // SAFETY: caller guarantees `interrupt` is a connected interrupt object.
    let lock = unsafe { lock_slot.read() };
    // SAFETY: `lock` is the connected interrupt's initialized `KSPIN_LOCK`.
    unsafe { kspin::acquire(lock) };
    old
}

/// Release `interrupt`'s spin lock and restore `old_irql`.
///
/// # Safety
/// Caller holds `interrupt`'s lock from [`acquire_spin_lock`].
unsafe fn release_spin_lock(interrupt: *mut KINTERRUPT, old_irql: KIRQL) {
    let lock_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, ActualLock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: caller holds `interrupt`'s lock from `acquire_spin_lock`.
    let lock = unsafe { lock_slot.read() };
    // SAFETY: `lock` is the held `KSPIN_LOCK` of this connected interrupt.
    let lock_word = unsafe { kspin::word(lock) };
    lock_word.store(0, Ordering::Release);
    kspin::lower_driver_irql(old_irql);
}

/// [`KeAcquireInterruptSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinterruptspinlock):
/// raise to the interrupt's `SynchronizeIrql` and take its lock, which
/// keeps its service routine out on every processor. Returns the IRQL
/// to go back to.
///
/// # Safety
/// `interrupt` is a connected interrupt object.
#[deprecated(note = "NT export shim; interior code must call `kinterrupt::acquire_spin_lock`")]
pub(crate) unsafe extern "C" fn KeAcquireInterruptSpinLock(interrupt: *mut KINTERRUPT) -> KIRQL {
    // SAFETY: per the contract.
    unsafe { acquire_spin_lock(interrupt) }
}

/// [`KeReleaseInterruptSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinterruptspinlock).
///
/// # Safety
/// The caller holds the interrupt's lock, taken with the routine above.
#[deprecated(note = "NT export shim; interior code must call `kinterrupt::release_spin_lock`")]
pub(crate) unsafe extern "C" fn KeReleaseInterruptSpinLock(
    interrupt: *mut KINTERRUPT,
    old_irql: KIRQL,
) {
    // SAFETY: per the contract.
    unsafe { release_spin_lock(interrupt, old_irql) }
}

/// What `KeSynchronizeExecution` holds while the driver's routine runs.
struct Held {
    interrupt: *mut KINTERRUPT,
    old_irql: KIRQL,
}

/// Give up what [`Held`] names: the routine did not return.
///
/// # Safety
/// `held` points to the `Held` of a call in progress.
unsafe fn let_go(held: *mut c_void) {
    let held_ptr = held.cast::<Held>();
    // SAFETY: `held` points to the live `Held` on `KeSynchronizeExecution`'s stack frame.
    let Held {
        interrupt,
        old_irql,
    } = unsafe { held_ptr.read() };
    // SAFETY: `KeSynchronizeExecution` holds `interrupt`'s spin lock and is unwinding.
    unsafe { release_spin_lock(interrupt, old_irql) };
}

/// [`KeSynchronizeExecution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesynchronizeexecution):
/// run the driver's routine as the interrupt's service routine runs, at
/// its `SynchronizeIrql` with its lock held, so the two never run at
/// once. Returns what the routine returns.
///
/// # Safety
/// `interrupt` is a connected interrupt object; the routine may be
/// called with `context`.
pub(crate) unsafe extern "C" fn KeSynchronizeExecution(
    interrupt: *mut KINTERRUPT,
    routine: Option<KSYNCHRONIZE_ROUTINE>,
    context: *mut c_void,
) -> u8 {
    let Some(routine) = routine else {
        return 0;
    };
    // SAFETY: caller guarantees `interrupt` is a connected interrupt object.
    let old_irql = unsafe { acquire_spin_lock(interrupt) };
    let mut held = Held {
        interrupt,
        old_irql,
    };
    let guard = seh::Guard::Undo {
        undo: let_go,
        context: (&raw mut held).cast(),
    };
    // SAFETY: caller guarantees `routine` may be called with `context`; `guard` releases lock on unwind.
    let raw = unsafe {
        seh::call(
            routine as *const () as usize,
            [context as usize, 0, 0, 0],
            &guard,
        )
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KSYNCHRONIZE_ROUTINE returns BOOLEAN in the low byte of the ABI return register"
    )]
    let result = raw as u8;
    // SAFETY: `acquire_spin_lock` succeeded above and `routine` returned normally.
    unsafe { release_spin_lock(interrupt, held.old_irql) };
    result
}

/// [`IoGetAffinityInterrupt`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetaffinityinterrupt):
/// the processors the interrupt may arrive on: the one it is sent to,
/// of group 0.
///
/// # Safety
/// `interrupt` is a connected interrupt object, or null; `affinity` is
/// valid for writes, or null.
pub(crate) unsafe extern "C" fn IoGetAffinityInterrupt(
    interrupt: *mut KINTERRUPT,
    affinity: *mut GROUP_AFFINITY,
) -> NTSTATUS {
    if interrupt.is_null() || affinity.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let number_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Number))
        .cast::<u32>();
    // SAFETY: caller guarantees non-null `interrupt` is a connected interrupt object.
    let number = unsafe { number_slot.read() };
    let Some((group, in_group)) = super::smp::topology().number_from_index(number) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `affinity` is valid for writes.
    unsafe {
        affinity.write(GROUP_AFFINITY {
            Mask: 1usize << in_group,
            Group: group,
            Reserved: [0; 3],
        });
    }
    STATUS_SUCCESS
}
