//! Kernel asynchronous procedure calls.
//!
//! An APC is a routine run in the context of one particular thread. The
//! caller owns the `KAPC`; the kernel links it into the thread's
//! `KAPC_STATE` (at Windows' offsets in the thread block) while it is
//! queued, under the thread's APC lock (`thread::apc_lock`, `Rank::Apc` in
//! `doc/LOCKING.md`), and keeps no reference to it once it has run or
//! been removed.
//!
//! Windows' rules, read in its `KeInsertQueueApc`, `KiInsertQueueApc`,
//! `KiSignalThreadForApc` and `KiDeliverApc` (the decisions themselves
//! are `nk_kcore::apc`, where the host tests them):
//!
//! - A special kernel APC (no normal routine) is queued after the last
//!   special one, ahead of every normal one; a normal APC at the tail.
//! - Kernel APCs run at `APC_LEVEL`: the special ones' kernel routine
//!   unless the thread is in a guarded region, a normal one's kernel
//!   routine and then, at `PASSIVE_LEVEL`, its normal routine, unless
//!   the thread is in a critical region or already delivering one.
//! - They run when the thread's IRQL falls below `APC_LEVEL`: the
//!   APC_LEVEL interrupt (`arch::APC`), which the processor holds back
//!   while the IRQL is at or above it however the IRQL came down, does
//!   it; when the thread leaves the last critical or guarded region;
//!   and when a wait entered at `PASSIVE_LEVEL` is interrupted for them,
//!   which goes on waiting afterwards.
//! - A thread that gets a processor with kernel APCs pending asks for
//!   the interrupt; it arrives once the thread's IRQL allows.
//!
//! User-mode APCs are queued, delivered on alertable user waits and user
//! returns when `UserApcPending` is set, and run down when their thread ends.

#![allow(non_snake_case)]

use super::seh::{DriverCall, DriverFn, Guard, Unhandled};
use super::{irql, thread};
use crate::arch;
use crate::syscall::capture::PreviousMode;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI16, AtomicU8, AtomicU32, Ordering, fence};
use nk_kcore::apc::{self as rules, Disables, Place, Signal, Step};
use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
use nk_ntabi::ke::{
    APC_OBJECT, KAPC, KAPC_STATE, KERNEL_APC_IN_PROGRESS, LIST_ENTRY, PKKERNEL_ROUTINE,
    PKNORMAL_ROUTINE, PKRUNDOWN_ROUTINE, SPECIAL_APC_IN_PROGRESS, apc_environment,
};
use nk_ntabi::pcr::APC_LEVEL;
use nk_ntabi::status::*;
use nk_ntabi::thread::{
    ALERTED, APC_STATE, APC_STATE_INDEX, KERNEL_APC_DISABLE, MISC_FLAG_APC_QUEUEABLE, MISC_FLAGS,
    SAVED_APC_STATE, SPECIAL_APC_DISABLE, STATE, WAIT_IRQL, state,
};

/// Take the APC interrupt. Once, at boot; a processor started later
/// takes it from the start.
pub(crate) fn init() {
    let (vector, level) = arch::APC;
    arch::interrupt_enable(vector, level);
}

/// The thread's `KAPC_STATE`, its current one or (`index` 1) the saved
/// one.
fn apc_state(thread: *mut thread::Thread, index: u8) -> *mut KAPC_STATE {
    thread::object_field(
        thread,
        if index == 0 {
            APC_STATE
        } else {
            SAVED_APC_STATE
        },
    )
}

/// The head of the queue of APCs of processor mode `mode` in `state`.
fn queue(state: *mut KAPC_STATE, mode: PreviousMode) -> *mut LIST_ENTRY {
    state
        .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, ApcListHead))
        .cast::<LIST_ENTRY>()
        .wrapping_add(mode.as_i8() as usize & 1)
}

/// The current state's queue of kernel APCs.
fn kernel_queue(thread: *mut thread::Thread) -> *mut LIST_ENTRY {
    queue(apc_state(thread, 0), PreviousMode::Kernel)
}

/// The current state's queue of user-mode APCs.
fn user_queue(thread: *mut thread::Thread) -> *mut LIST_ENTRY {
    queue(apc_state(thread, 0), PreviousMode::User)
}

fn user_pending_slot(thread: &thread::Thread) -> &AtomicU8 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `UserApcPendingAll` is `AtomicU8`.
    unsafe { &(*apc_state(core::ptr::from_ref(thread).cast_mut(), 0)).UserApcPendingAll }
}

/// Whether the running thread has a user-mode APC marked pending for delivery
/// on return to Ring 3.
pub(crate) fn user_pending() -> bool {
    let me = thread::current();
    if me.is_null() {
        return false;
    }
    // SAFETY: `me` is the live running thread.
    user_pending_slot(unsafe { &*me }).load(Ordering::Acquire) != 0
}

/// Whether the running thread's user-mode APC queue is empty.
pub(crate) fn user_queue_empty() -> bool {
    let me = thread::current();
    if me.is_null() {
        return true;
    }
    // SAFETY: `me` is the live running thread.
    unsafe { empty(user_queue(me)) }
}

/// Under `target`'s `apc_lock` (`Rank::Apc`), verify that `target`'s active
/// user-mode APC queue is non-empty; if so, try to claim `target`'s wait
/// register with `STATUS_USER_APC` and mark `UserApcPendingAll` only if the
/// claim wins before releasing `apc_lock`.
///
/// # Safety
/// `target` is a live `Thread`; caller holds `target`'s `ObjectLock`
/// (`Rank::DispatcherObject` < `Rank::Apc`) and has verified `target` is in an
/// alertable `UserMode` wait.
pub(super) unsafe fn claim_user_apc_wait(
    target: *mut thread::Thread,
) -> Option<nk_kcore::WaitClaim> {
    // SAFETY: per caller contract; `apc_lock` serializes `user_queue(target)`
    // with `KeInsertQueueApc`, `KeRemoveQueueApc`, and `pop_user_apc`.
    unsafe {
        let _apc_lock = (&*target).apc_lock().lock();
        if empty(user_queue(target)) {
            return None;
        }
        let claimed = (&*target)
            .wait_register()
            .claim(nk_ntabi::status::STATUS_USER_APC as u32);
        if claimed.is_some() {
            user_pending_slot(&*target).fetch_or(1, Ordering::Release);
        }
        claimed
    }
}

/// Mark user-mode APC delivery pending on the running thread.
pub(crate) fn set_user_pending() {
    let me = thread::current();
    if !me.is_null() {
        // SAFETY: `me` is the live running thread.
        user_pending_slot(unsafe { &*me }).fetch_or(1, Ordering::Release);
    }
}

/// Pop one pending user-mode APC from the running thread, invoke its
/// `KernelRoutine` at `APC_LEVEL`, and return `(NormalRoutine, NormalContext,
/// SystemArgument1, SystemArgument2)` if a user routine should be dispatched.
pub(crate) fn pop_user_apc() -> Option<(u64, u64, u64, u64)> {
    let me = thread::current();
    loop {
        // SAFETY: `me` is the running thread at `PASSIVE_LEVEL`; lock serializes
        // the user APC queue while popping one entry.
        let popped = unsafe {
            let head = user_queue(me);
            let _lock = (&*me).apc_lock().lock();
            if empty(head) {
                user_pending_slot(&*me).store(0, Ordering::Release);
                None
            } else {
                let entry = (*head).Flink;
                let apc = apc_of(entry);
                let fields = (
                    apc,
                    (*apc).KernelRoutine,
                    (*apc).NormalRoutine,
                    (*apc).NormalContext,
                    (*apc).SystemArgument1,
                    (*apc).SystemArgument2,
                );
                unlink(entry);
                (*apc).Inserted = 0;
                if empty(head) {
                    user_pending_slot(&*me).store(0, Ordering::Release);
                }
                Some(fields)
            }
        };
        let (apc, kernel, mut normal, mut context, mut arg1, mut arg2) = popped?;
        super::seh::drop_on_unwind(irql::raise_to(APC_LEVEL), |_| {
            // SAFETY: `apc` was unlinked exclusively; invoke `KernelRoutine` at
            // `APC_LEVEL` through SEH (`Guard::Base` + `drop_on_unwind` cover IRQL).
            let _ = unsafe {
                kernel.call(
                    (
                        apc,
                        &raw mut normal,
                        &raw mut context,
                        &raw mut arg1,
                        &raw mut arg2,
                    ),
                    &Guard::Base(Unhandled::KernelMode),
                )
            };
        });
        if let Some(normal_addr) = normal.addr() {
            return Some((
                normal_addr as u64,
                context.addr() as u64,
                arg1.addr() as u64,
                arg2.addr() as u64,
            ));
        }
    }
}

fn pending(thread: &thread::Thread) -> &AtomicU8 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `KernelApcPending` is `AtomicU8`.
    unsafe { &(*apc_state(core::ptr::from_ref(thread).cast_mut(), 0)).KernelApcPending }
}

fn in_progress(thread: &thread::Thread) -> &AtomicU8 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `InProgressFlags` is `AtomicU8`.
    unsafe { &(*apc_state(core::ptr::from_ref(thread).cast_mut(), 0)).InProgressFlags }
}

/// `KernelApcDisable`.
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe fn kernel_disable<'a>(thread: *mut thread::Thread) -> &'a AtomicI16 {
    // SAFETY: per the contract: an aligned field of the thread's block.
    unsafe { AtomicI16::from_ptr(thread::object_field(thread, KERNEL_APC_DISABLE)) }
}

fn special_disable(thread: &thread::Thread) -> &AtomicI16 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `SpecialApcDisable` is aligned `i16`.
    unsafe {
        AtomicI16::from_ptr(thread::object_field(
            core::ptr::from_ref(thread).cast_mut(),
            SPECIAL_APC_DISABLE,
        ))
    }
}

/// Whether special kernel APCs are currently blocked on `thread`
/// (`SpecialApcDisable != 0`).
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe fn special_apcs_blocked(thread: *mut thread::Thread) -> bool {
    // SAFETY: per the contract.
    special_disable(unsafe { &*thread }).load(Ordering::Acquire) != 0
}

fn misc_flags(thread: &thread::Thread) -> &AtomicU32 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `MiscFlags` is aligned `u32`.
    unsafe {
        AtomicU32::from_ptr(thread::object_field(
            core::ptr::from_ref(thread).cast_mut(),
            MISC_FLAGS,
        ))
    }
}

fn disables(thread: &thread::Thread) -> Disables {
    // SAFETY: `thread` is a live `SafeBody` `Thread`.
    let kernel =
        unsafe { kernel_disable(core::ptr::from_ref(thread).cast_mut()) }.load(Ordering::Relaxed);
    Disables {
        kernel,
        special: special_disable(thread).load(Ordering::Relaxed),
        in_progress: in_progress(thread).load(Ordering::Relaxed),
    }
}

/// Whether the list at `head` is empty.
///
/// # Safety
/// `head` is a live list head.
unsafe fn empty(head: *mut LIST_ENTRY) -> bool {
    // SAFETY: per the contract; `Flink` is written atomically under the
    // thread's APC lock so lock-free checks are race-free.
    unsafe {
        core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*head).Flink).load(Ordering::Acquire)
            == head
    }
}

/// Link `entry` after `at`.
///
/// # Safety
/// Both are live; `at` is on a list whose lock the caller holds.
unsafe fn link_after(at: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    // SAFETY: per the contract.
    unsafe {
        let next = (*at).Flink;
        entry.write(LIST_ENTRY {
            Flink: next,
            Blink: at,
        });
        (*next).Blink = entry;
        core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*at).Flink)
            .store(entry, Ordering::Release);
    }
}

/// # Safety
/// `entry` is on a list whose lock the caller holds.
unsafe fn unlink(entry: *mut LIST_ENTRY) {
    // SAFETY: per the contract.
    unsafe {
        let LIST_ENTRY { Flink, Blink } = entry.read();
        core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*Blink).Flink)
            .store(Flink, Ordering::Release);
        (*Flink).Blink = Blink;
    }
}

fn apc_of(entry: *mut LIST_ENTRY) -> *mut KAPC {
    entry
        .wrapping_byte_sub(core::mem::offset_of!(KAPC, ApcListEntry))
        .cast()
}

/// Read `thread`'s current `ApcStateIndex` (`0` = original, `1` = attached).
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe fn current_environment(thread: *mut thread::Thread) -> u8 {
    // SAFETY: per the contract.
    unsafe { thread::object_field::<u8>(thread, APC_STATE_INDEX).read() }
}

/// Start a new thread's APC states off empty, and let APCs be queued
/// to it. Once, as the thread is made.
///
/// # Safety
/// `thread` is a thread being created, which nothing else has.
pub(crate) unsafe fn init_thread(thread: *mut thread::Thread) {
    // SAFETY: per the contract.
    unsafe {
        for index in 0..2 {
            for mode in [PreviousMode::Kernel, PreviousMode::User] {
                let head = queue(apc_state(thread, index), mode);
                head.write(LIST_ENTRY {
                    Flink: head,
                    Blink: head,
                });
            }
        }
        misc_flags(&*thread).fetch_or(MISC_FLAG_APC_QUEUEABLE, Ordering::Relaxed);
    }
}

/// Initialize `apc` for `target`. An APC without a normal routine is a special
/// kernel APC regardless of `mode`.
///
/// # Safety
/// `apc` points to writable storage for a `KAPC`; `target` is a live thread.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn initialize_apc(
    apc: *mut KAPC,
    target: *mut thread::Thread,
    environment: u32,
    kernel: Option<PKKERNEL_ROUTINE>,
    rundown: Option<PKRUNDOWN_ROUTINE>,
    normal: Option<PKNORMAL_ROUTINE>,
    mode: PreviousMode,
    context: *mut c_void,
) {
    // SAFETY: caller guarantees `apc` is writable `KAPC` storage and `target` is a live `Thread`.
    unsafe {
        let index = if environment == u32::from(apc_environment::CURRENT) {
            thread::object_field::<u8>(target, APC_STATE_INDEX).read()
        } else {
            environment as u8
        };
        (&raw mut (*apc).Type).write(APC_OBJECT);
        (&raw mut (*apc).Size).write(size_of::<KAPC>() as u8);
        (&raw mut (*apc).ApcStateIndex).write(index);
        (&raw mut (*apc).Thread).write(target.cast());
        (&raw mut (*apc).KernelRoutine).write(DriverFn::new(kernel));
        (&raw mut (*apc).RundownRoutine).write(DriverFn::new(rundown));
        (&raw mut (*apc).NormalRoutine).write(DriverFn::new(normal));
        let special = normal.is_none();
        (&raw mut (*apc).ApcMode).write(if special { KERNEL_MODE } else { mode.as_i8() });
        (&raw mut (*apc).NormalContext).write(if special {
            core::ptr::null_mut()
        } else {
            context
        });
        (&raw mut (*apc).Inserted).write(0);
    }
}

/// `KeInitializeApc`, which no header declares and ntoskrnl exports:
/// fill in `apc` for `thread`. An APC without a normal routine is a
/// special kernel APC, whatever `mode` says.
///
/// # Safety
/// `apc` points to writable storage for a `KAPC`; `thread` is a live
/// thread.
#[allow(clippy::too_many_arguments)]
#[deprecated(note = "NT export shim; interior code must call `kcore::apc::initialize_apc`")]
pub(crate) unsafe extern "C" fn KeInitializeApc(
    apc: *mut KAPC,
    target: *mut thread::Thread,
    environment: u32,
    kernel: Option<PKKERNEL_ROUTINE>,
    rundown: Option<PKRUNDOWN_ROUTINE>,
    normal: Option<PKNORMAL_ROUTINE>,
    mode: i8,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        initialize_apc(
            apc,
            target,
            environment,
            kernel,
            rundown,
            normal,
            PreviousMode::from_raw(mode),
            context,
        )
    };
}

/// Link `apc` into its thread's queue, as `KiInsertQueueApc` does.
///
/// # Safety
/// The thread's APC lock is held; `apc` is initialised and not queued.
unsafe fn insert(apc: *mut KAPC) {
    // SAFETY: per the contract.
    unsafe {
        let target: *mut thread::Thread = (*apc).Thread.cast();
        let current = thread::object_field::<u8>(target, APC_STATE_INDEX).read();
        // The original environment of a thread that is attached is its
        // saved state; any other is the current state.
        let index = if (*apc).ApcStateIndex == apc_environment::ORIGINAL && current != 0 {
            1
        } else {
            (*apc).ApcStateIndex = current;
            0
        };
        let head = queue(
            apc_state(target, index),
            PreviousMode::from_raw((*apc).ApcMode),
        );
        let entry = &raw mut (*apc).ApcListEntry;
        if (*apc).NormalRoutine.is_some() {
            link_after((*head).Blink, entry);
        } else {
            // After the last special APC, ahead of the normal ones.
            let mut at = (*head).Blink;
            while at != head && (*apc_of(at)).NormalRoutine.is_some() {
                at = (*at).Blink;
            }
            link_after(at, entry);
        }
    }
}

/// A byte of `target`'s block that other processors write.
fn byte(target: &thread::Thread, offset: usize) -> u8 {
    // SAFETY: `target` is a live `SafeBody` `Thread`; `offset` is a valid byte field.
    unsafe {
        AtomicU8::from_ptr(thread::object_field(
            core::ptr::from_ref(target).cast_mut(),
            offset,
        ))
        .load(Ordering::Acquire)
    }
}

/// Queue an initialized `KAPC` with `argument1`, `argument2`, and priority
/// boost `increment`. Returns `true` if queued.
///
/// # Safety
/// `apc` was initialized by [`initialize_apc`] for a live thread and stays
/// valid until it has run or been removed. Called at or below `DISPATCH_LEVEL`.
pub(crate) unsafe fn insert_queue_apc(
    apc: *mut KAPC,
    argument1: *mut c_void,
    argument2: *mut c_void,
    increment: i32,
) -> bool {
    // SAFETY: caller guarantees `apc` was initialized by `initialize_apc` for a live thread.
    unsafe {
        let target: *mut thread::Thread = (*apc).Thread.cast();
        let target_ref = &*target;
        let mut is_user_apc = false;
        let (signal, woken) = {
            let _lock = target_ref.apc_lock().lock();
            if misc_flags(target_ref).load(Ordering::Relaxed) & MISC_FLAG_APC_QUEUEABLE == 0
                || (*apc).Inserted != 0
            {
                return false;
            }
            (*apc).Inserted = 1;
            (*apc).SystemArgument1 = argument1;
            (*apc).SystemArgument2 = argument2;
            insert(apc);
            let current = thread::object_field::<u8>(target, APC_STATE_INDEX).read();
            if (*apc).ApcStateIndex != current {
                // Saved for when the thread detaches.
                return true;
            }
            if (*apc).ApcMode != KERNEL_MODE {
                // Defer the `ALERTABLE`/`WAIT_MODE` check and `WaitRegister::claim`
                // until after `apc_lock` (`Rank::Apc` = 217) is released so
                // `wait::interrupt_for_user_apc` can take `target`'s `ObjectLock`
                // (`Rank::DispatcherObject` = 11) atomically with
                // `alertable_wait_begins` / `alertable_wait_over`.
                is_user_apc = true;
                (Signal::Nothing, false)
            } else {
                let special = (*apc).NormalRoutine.is_none();
                if target == thread::current() {
                    let d = disables(target_ref);
                    let signal = rules::signal(d, special, Place::Current);
                    if signal != Signal::Nothing {
                        pending(target_ref).store(1, Ordering::Relaxed);
                    }
                    (signal, false)
                } else {
                    pending(target_ref).store(1, Ordering::Release);
                    // SeqCst: pairs with target's Dekker fences in `interrupts_wait`, `switched_in`, and region-leave.
                    fence(Ordering::SeqCst);
                    let d = disables(target_ref);
                    let place = Place::Waiting(byte(target_ref, WAIT_IRQL));
                    let claimed = if rules::signal(d, special, place) == Signal::Unwait {
                        target_ref
                            .wait_register()
                            .claim(super::wait::STATUS_KERNEL_APC)
                    } else {
                        None
                    };
                    match claimed {
                        Some(claim) => (Signal::Unwait, claim.is_asleep()),
                        None if byte(target_ref, STATE) == state::RUNNING => {
                            (rules::signal(d, special, Place::Running), false)
                        }
                        None => (Signal::Pending, false),
                    }
                }
            }
        };
        let boost = increment.clamp(0, i32::from(i8::MAX)) as i8;
        if is_user_apc {
            // SeqCst: pairs with the `SeqCst` fence in `wait::alertable_wait_begins`.
            fence(Ordering::SeqCst);
            let user_woken = super::wait::interrupt_for_user_apc(target);
            if boost > 0 {
                target_ref.boost_priority(boost);
            }
            if user_woken {
                thread::make_ready(target);
            }
            return true;
        }
        if boost > 0 {
            target_ref.boost_priority(boost);
        }
        match signal {
            Signal::Interrupt => arch::self_interrupt(arch::APC.0),
            Signal::InterruptOther => {
                let processor = target_ref.processor();
                if processor == super::pcr::current_processor() as usize {
                    arch::self_interrupt(arch::APC.0);
                } else {
                    arch::interrupt_processor(processor, arch::APC.0);
                }
            }
            _ if woken => thread::make_ready(target),
            _ => {}
        }
        true
    }
}

/// [`KeInsertQueueApc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/types-of-apcs):
/// queue an initialised APC with its two system arguments, and have its
/// thread run it as soon as the rules allow. `FALSE` if it is queued
/// already or the thread takes no more APCs (it is ending). Applies
/// `increment` as a dynamic priority boost to the target thread.
///
/// # Safety
/// `apc` was initialised by `KeInitializeApc` for a live thread and
/// stays valid until it has run or been removed. At or below
/// `DISPATCH_LEVEL`.
#[deprecated(note = "NT export shim; interior code must call `kcore::apc::insert_queue_apc`")]
pub(crate) unsafe extern "C" fn KeInsertQueueApc(
    apc: *mut KAPC,
    argument1: *mut c_void,
    argument2: *mut c_void,
    increment: i32,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { insert_queue_apc(apc, argument1, argument2, increment) })
}

/// `KeRemoveQueueApc`: take a queued APC off its thread's queue before
/// it runs. `FALSE` if it was not queued.
///
/// # Safety
/// `apc` was initialised by `KeInitializeApc` for a live thread. At or
/// below `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn KeRemoveQueueApc(apc: *mut KAPC) -> u8 {
    // SAFETY: per the contract.
    unsafe {
        let target: *mut thread::Thread = (*apc).Thread.cast();
        let _lock = (&*target).apc_lock().lock();
        if (*apc).Inserted == 0 {
            return 0;
        }
        (*apc).Inserted = 0;
        let entry = &raw mut (*apc).ApcListEntry;
        unlink(entry);
        // The last kernel APC gone: none are pending.
        let mode = PreviousMode::from_raw((*apc).ApcMode);
        let head = queue(apc_state(target, 0), mode);
        if mode.is_kernel() && empty(head) {
            pending(&*target).store(0, Ordering::Relaxed);
        }
        1
    }
}

/// `KiDeliverApc` for kernel mode: run the running thread's kernel APCs
/// that the rules allow now, special before normal. Called at
/// `APC_LEVEL`, and returns there.
pub(crate) fn deliver() {
    let me = thread::current();
    // SAFETY: the running thread, live while it runs this. The APCs
    // queued to it stay valid until they have run.
    unsafe {
        let me_ref = &*me;
        if special_disable(me_ref).load(Ordering::Relaxed) != 0 {
            if pending(me_ref).load(Ordering::Acquire) != 0 {
                let _lock = me_ref.apc_lock().lock();
                pending(me_ref).store(0, Ordering::Relaxed);
            }
            return;
        }
        let head = kernel_queue(me);
        loop {
            if empty(head) && pending(me_ref).load(Ordering::Acquire) == 0 {
                return;
            }
            let lock = me_ref.apc_lock().lock();
            pending(me_ref).store(0, Ordering::Relaxed);
            if empty(head) {
                return;
            }
            let entry = (*head).Flink;
            let apc = apc_of(entry);
            let kernel = (*apc).KernelRoutine;
            let mut normal = (*apc).NormalRoutine;
            let mut context = (*apc).NormalContext;
            let mut argument1 = (*apc).SystemArgument1;
            let mut argument2 = (*apc).SystemArgument2;
            let step = rules::step(disables(me_ref), normal.is_none());
            if step == Step::Stop {
                return;
            }
            unlink(entry);
            (*apc).Inserted = 0;
            drop(lock);
            // From here the APC is the routine's: it may free it.
            let flag = if step == Step::Special {
                SPECIAL_APC_IN_PROGRESS
            } else {
                KERNEL_APC_IN_PROGRESS
            };
            in_progress(me_ref).fetch_or(flag, Ordering::Relaxed);
            // APC delivery is an asynchronous interrupt-like boundary: no
            // driver frame beneath it may unwind across the interrupted code's
            // held locks or IRQL, so unhandled APC exceptions bugcheck cleanly.
            let apc_guard = Guard::Base(Unhandled::KernelMode);
            let _ = kernel.call(
                (
                    apc,
                    &raw mut normal,
                    &raw mut context,
                    &raw mut argument1,
                    &raw mut argument2,
                ),
                &apc_guard,
            );
            if step == Step::Normal && normal.is_some() {
                irql::lower(irql::PASSIVE_LEVEL);
                let _ = normal.call((context, argument1, argument2), &apc_guard);
                irql::raise(APC_LEVEL);
            }
            in_progress(me_ref).fetch_and(!flag, Ordering::Relaxed);
        }
    }
}

/// `KiCheckForKernelApcDelivery`: the thread has left the region that
/// held its kernel APCs back. At `PASSIVE_LEVEL` they run now; above,
/// when the IRQL falls.
fn check_delivery(me: &thread::Thread) {
    if irql::current() == irql::PASSIVE_LEVEL {
        irql::raise(APC_LEVEL);
        deliver();
        irql::lower(irql::PASSIVE_LEVEL);
    } else {
        pending(me).store(1, Ordering::Relaxed);
        arch::self_interrupt(arch::APC.0);
    }
}

/// The running thread's `KernelApcDisable` went up by `by`, as it does
/// when it leaves a critical region or releases a mutex: run what that
/// let through.
pub(crate) fn kernel_disable_raised(by: i16) {
    let me = thread::current();
    // SAFETY: the running thread.
    unsafe {
        let me_ref = &*me;
        let now = kernel_disable(me)
            .fetch_add(by, Ordering::Release)
            .wrapping_add(by);
        if by != 0 && now == 0 {
            // SeqCst: pairs with `insert_queue_apc`'s fence between pending store and disable-count load.
            fence(Ordering::SeqCst);
            if !empty(kernel_queue(me)) && special_disable(me_ref).load(Ordering::Relaxed) == 0 {
                check_delivery(me_ref);
            }
        }
    }
}

/// Enter a kernel guarded region, deferring all kernel APCs on the running thread.
pub(crate) fn enter_guarded_region() {
    // SAFETY: the running thread.
    special_disable(unsafe { &*thread::current() }).fetch_sub(1, Ordering::Relaxed);
}

/// Leave a kernel guarded region, delivering pending kernel APCs once the
/// outermost region exits.
pub(crate) fn leave_guarded_region() {
    let me = thread::current();
    // SAFETY: the running thread.
    unsafe {
        let me_ref = &*me;
        if special_disable(me_ref).fetch_add(1, Ordering::Release) == -1 {
            // SeqCst: pairs with `insert_queue_apc`'s fence between pending store and special-disable load.
            fence(Ordering::SeqCst);
            if !empty(kernel_queue(me)) {
                check_delivery(me_ref);
            }
        }
    }
}

/// [`KeAreAllApcsDisabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keareallapcsdisabled):
/// a guarded region, interrupts off, or an IRQL of `APC_LEVEL` or above.
pub(crate) extern "C" fn KeAreAllApcsDisabled() -> u8 {
    // SAFETY: the running thread.
    let special = special_disable(unsafe { &*thread::current() }).load(Ordering::Relaxed);
    u8::from(rules::all_disabled(
        special,
        arch::interrupts_enabled(),
        irql::current(),
    ))
}

/// The running thread is about to sleep in a wait entered at
/// `PASSIVE_LEVEL`, its wait already begun: whether kernel APCs are
/// pending that it must deliver first (`STATUS_KERNEL_APC`).
pub(crate) fn interrupts_wait() -> bool {
    let me = thread::current();
    // SeqCst: pairs with `insert_queue_apc`'s fence between pending store and wait-register claim.
    fence(Ordering::SeqCst);
    // SAFETY: the running thread.
    let me_ref = unsafe { &*me };
    pending(me_ref).load(Ordering::Relaxed) != 0
        && special_disable(me_ref).load(Ordering::Relaxed) == 0
}

/// The running thread has just been given a processor: if kernel APCs
/// were queued for it meanwhile, interrupt this processor at
/// `APC_LEVEL`; they run once the thread's IRQL is below that.
pub(crate) fn switched_in() {
    // SeqCst: pairs with `insert_queue_apc`'s fence between pending store and state/CPU inspection.
    fence(Ordering::SeqCst);
    // SAFETY: the running thread.
    if pending(unsafe { &*thread::current() }).load(Ordering::Acquire) != 0 {
        arch::self_interrupt(arch::APC.0);
    }
}

/// The running thread is ending, at `PASSIVE_LEVEL`: take no more APCs,
/// run the kernel APCs still queued, and run down the user APCs (their
/// rundown routine, or the pool block freed), as Windows'
/// `KeRundownApcQueues` does. A kernel APC that still cannot run stops
/// the system, as there.
pub(crate) fn rundown() {
    let me = thread::current();
    // SAFETY: the running thread; queued APCs are valid until run down.
    unsafe {
        let me_ref = &*me;
        {
            let _lock = me_ref.apc_lock().lock();
            misc_flags(me_ref).fetch_and(!MISC_FLAG_APC_QUEUEABLE, Ordering::Relaxed);
        }
        if !empty(kernel_queue(me)) {
            irql::raise(APC_LEVEL);
            deliver();
            irql::lower(irql::PASSIVE_LEVEL);
        }
        for index in 0..2 {
            let head = queue(apc_state(me, index), PreviousMode::User);
            loop {
                let apc = {
                    let _lock = (&*me).apc_lock().lock();
                    if empty(head) {
                        break;
                    }
                    let entry = (*head).Flink;
                    unlink(entry);
                    let apc = apc_of(entry);
                    (*apc).Inserted = 0;
                    apc
                };
                let rundown = (*apc).RundownRoutine;
                if rundown.is_some() {
                    let _ = rundown.call((apc,), &Guard::Base(Unhandled::SystemThread));
                } else {
                    crate::memory::pool::free_checked(apc.cast());
                }
            }
        }
        if !empty(kernel_queue(me)) || !empty(queue(apc_state(me, 1), PreviousMode::Kernel)) {
            let disables = kernel_disable(me).load(Ordering::Relaxed);
            crate::debug::bugcheck(format_args!(
                "0x00000020 KERNEL_APC_PENDING_DURING_EXIT: a thread ended with kernel APCs \
                 queued (KernelApcDisable {disables})"
            ));
        }
    }
}

/// Pool kernel routine for `NtQueueApcThread`: frees the pool-allocated `KAPC`.
///
/// # Safety
/// `apc` was allocated by `NtQueueApcThread` from the kernel pool.
unsafe extern "C" fn free_queued_user_apc(
    apc: *mut KAPC,
    _normal: *mut DriverFn<PKNORMAL_ROUTINE>,
    _context: *mut *mut c_void,
    _arg1: *mut *mut c_void,
    _arg2: *mut *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe { crate::memory::pool::free_checked(apc.cast()) };
}

/// Pool rundown routine for `NtQueueApcThread`.
///
/// # Safety
/// `apc` was allocated by `NtQueueApcThread` from the kernel pool.
unsafe extern "C" fn free_queued_user_apc_rundown(apc: *mut KAPC) {
    // SAFETY: per the contract.
    unsafe { crate::memory::pool::free_checked(apc.cast()) };
}

/// `NtTestAlert`: check whether the calling thread is alerted in its
/// `PreviousMode`, clearing the alert flag, and mark user APC delivery pending
/// if the caller is in `UserMode` and has queued user APCs.
pub(crate) fn test_alert(rq: &crate::syscall::capture::Requestor<'_>) -> NtResult {
    let mode_idx = usize::from(rq.is_user());
    let me = thread::current();
    // SAFETY: `me` is the running thread; lock its header for `Alerted`.
    let was_alerted = unsafe {
        let _lock = super::object::ObjectLock::take(me.cast());
        let a_mode = AtomicU8::from_ptr(thread::object_field(me, ALERTED + mode_idx));
        let a_kern = AtomicU8::from_ptr(thread::object_field(me, ALERTED));
        a_mode.swap(0, Ordering::AcqRel) != 0
            || (rq.is_user() && a_kern.swap(0, Ordering::AcqRel) != 0)
    };
    if rq.is_user() && !user_queue_empty() {
        set_user_pending();
    }
    Ok(if was_alerted {
        NtSuccess::ALERTED
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtQueueApcThread`: queue a user-mode APC to the thread named by `thread_handle`.
pub(crate) fn queue_apc_thread(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    apc_routine: crate::syscall::capture::UserVa,
    apc_arg1: crate::syscall::capture::UserVa,
    apc_arg2: crate::syscall::capture::UserVa,
    apc_arg3: crate::syscall::capture::UserVa,
) -> NtResult {
    queue_apc_thread_ex(
        rq,
        thread_handle,
        nk_ntabi::ob::Handle::NULL,
        apc_routine,
        apc_arg1,
        apc_arg2,
        apc_arg3,
    )
}

/// Queue a normal user- or kernel-mode APC directly to a live `ETHREAD`
/// pointer (used by `NtQueueApcThreadEx` and asynchronous I/O completion).
///
/// # Safety
/// `target` must be a live `ETHREAD` pointer; for `PreviousMode::Kernel`,
/// `apc_routine` must be a valid kernel-mode `PKNORMAL_ROUTINE`; for
/// `PreviousMode::User`, `apc_routine` is dispatched only in Ring 3 via
/// `KiUserApcDispatcher`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn queue_normal_apc_to_thread(
    target: *mut thread::Thread,
    apc_routine: *mut c_void,
    apc_arg1: *mut c_void,
    apc_arg2: *mut c_void,
    apc_arg3: *mut c_void,
    mode: crate::syscall::capture::PreviousMode,
    boost: i32,
) -> NTSTATUS {
    if target.is_null() || apc_routine.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let tag = if mode.is_user() {
        u32::from_le_bytes(*b"ApcU")
    } else {
        u32::from_le_bytes(*b"ApcK")
    };
    let apc = crate::memory::pool::alloc_zeroed(size_of::<KAPC>(), tag).cast::<KAPC>();
    if apc.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `apc` is fresh pool storage; `target` is a live `ETHREAD`;
    // `apc_routine` satisfies `mode`'s dispatch contract.
    let inserted = unsafe {
        let normal = super::seh::driver_fn_from_addr(apc_routine.addr());
        initialize_apc(
            apc,
            target,
            u32::from(apc_environment::ORIGINAL),
            Some(free_queued_user_apc),
            Some(free_queued_user_apc_rundown),
            None,
            PreviousMode::Kernel,
            core::ptr::null_mut(),
        );
        (&raw mut (*apc).NormalRoutine).write(normal);
        (&raw mut (*apc).ApcMode).write(if mode.is_user() {
            USER_MODE
        } else {
            KERNEL_MODE
        });
        (&raw mut (*apc).NormalContext).write(apc_arg1);
        insert_queue_apc(apc, apc_arg2, apc_arg3, boost)
    };
    if !inserted {
        // SAFETY: `apc` was never queued.
        unsafe { crate::memory::pool::free_checked(apc.cast()) };
        return STATUS_UNSUCCESSFUL;
    }
    STATUS_SUCCESS
}

/// `NtQueueApcThreadEx`: queue a user-mode APC (special user APCs with
/// `reserve_handle == 1` are also supported as normal user APCs).
pub(crate) fn queue_apc_thread_ex(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    _reserve_handle: nk_ntabi::ob::Handle,
    apc_routine: crate::syscall::capture::UserVa,
    apc_arg1: crate::syscall::capture::UserVa,
    apc_arg2: crate::syscall::capture::UserVa,
    apc_arg3: crate::syscall::capture::UserVa,
) -> NtResult {
    use crate::object::handle;
    if apc_routine.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let target = handle::lookup::<thread::Thread, thread::ThreadSetContext>(thread_handle, rq)?;
    // SAFETY: `target` holds a live `ETHREAD` reference; `apc_routine` checked non-null.
    NtSuccess::from_status(unsafe {
        queue_normal_apc_to_thread(
            target.as_ptr(),
            core::ptr::with_exposed_provenance_mut(apc_routine.addr()),
            core::ptr::with_exposed_provenance_mut(apc_arg1.addr()),
            core::ptr::with_exposed_provenance_mut(apc_arg2.addr()),
            core::ptr::with_exposed_provenance_mut(apc_arg3.addr()),
            crate::syscall::capture::PreviousMode::User,
            0,
        )
    })
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use crate::test::Slot;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64};

    static APCS: [Slot<KAPC>; 4] = [const { Slot::new() }; 4];
    /// What the routines did, four bits an event, the latest lowest.
    static TRACE: AtomicU64 = AtomicU64::new(0);
    /// Routines that ran at the wrong IRQL, or on the wrong thread.
    static WRONG: AtomicU32 = AtomicU32::new(0);
    /// The thread the routines must run on.
    static TARGET: AtomicPtr<thread::Thread> = AtomicPtr::new(core::ptr::null_mut());

    fn note(event: u64) {
        TRACE
            .try_update(Ordering::AcqRel, Ordering::Acquire, |t| {
                Some(t << 4 | event)
            })
            .ok();
    }

    fn expect(level: u8) {
        if irql::current() != level || thread::current() != TARGET.load(Ordering::Acquire) {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A kernel routine: notes the APC's number (its system argument 1)
    /// at `APC_LEVEL`.
    ///
    /// # Safety
    /// Called by delivery, with a test APC and its arguments.
    unsafe extern "C" fn kernel_note(
        apc: *mut KAPC,
        _: *mut DriverFn<PKNORMAL_ROUTINE>,
        _: *mut *mut c_void,
        argument1: *mut *mut c_void,
        _: *mut *mut c_void,
    ) {
        expect(APC_LEVEL);
        // SAFETY: the arguments of a kernel routine.
        unsafe {
            if (*apc).Inserted != 0 {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            note((*argument1).addr() as u64);
        }
    }

    /// A normal routine: notes its context plus 8 at `PASSIVE_LEVEL`.
    ///
    /// # Safety
    /// Called by delivery; touches nothing through its arguments.
    unsafe extern "C" fn normal_note(context: *mut c_void, _: *mut c_void, _: *mut c_void) {
        expect(irql::PASSIVE_LEVEL);
        note(context.addr() as u64 + 8);
    }

    /// Initialise test APC `n` for `target`: special, or normal with
    /// `normal_note`.
    fn prepare(n: usize, target: *mut thread::Thread, special: bool) -> *mut KAPC {
        let apc = APCS[n].ptr();
        // SAFETY: static storage for a KAPC that is not queued.
        unsafe {
            KeInitializeApc(
                apc,
                target,
                u32::from(apc_environment::ORIGINAL),
                Some(kernel_note),
                None,
                (!special).then_some(normal_note as PKNORMAL_ROUTINE),
                KERNEL_MODE,
                core::ptr::without_provenance_mut(n),
            );
        }
        apc
    }

    /// Queue test APC `n` with its number as argument 1.
    fn queue_it(apc: *mut KAPC, n: usize) -> u8 {
        // SAFETY: an initialised APC in static storage.
        unsafe {
            KeInsertQueueApc(
                apc,
                core::ptr::without_provenance_mut(n),
                core::ptr::null_mut(),
                0,
            )
        }
    }

    fn start(target: *mut thread::Thread) {
        TRACE.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        TARGET.store(target, Ordering::Release);
    }

    fn wrong() -> Result<(), &'static str> {
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err(
                "an APC routine ran at the wrong IRQL, on the wrong thread, or still queued",
            );
        }
        Ok(())
    }

    /// Special APCs run before normal ones, whatever the order they were
    /// queued in; each normal one's kernel routine runs at `APC_LEVEL` and
    /// its normal routine after it at `PASSIVE_LEVEL`. Held back by a
    /// guarded region, they run as it is left.
    pub(crate) fn order_test() -> Result<(), &'static str> {
        let me = thread::current();
        start(me);
        enter_guarded_region();
        let queued = [
            queue_it(prepare(0, me, false), 0),
            queue_it(prepare(1, me, true), 1),
            queue_it(prepare(2, me, false), 2),
            queue_it(prepare(3, me, true), 3),
        ];
        let held = TRACE.load(Ordering::Acquire);
        let again = queue_it(APCS[1].ptr(), 1);
        leave_guarded_region();
        if queued != [1; 4] || again != 0 {
            return Err("an APC was not queued, or one queued already was queued again");
        }
        if held != 0 {
            return Err("an APC ran inside a guarded region");
        }
        // Special 1, 3; then normal 0 (kernel 0, normal 8), 2 (2, 10).
        if TRACE.load(Ordering::Acquire) != 0x0013_082A {
            return Err("APCs did not run special first, each normal one's two routines in turn");
        }
        wrong()
    }

    /// A critical region holds back normal APCs but not special ones, which
    /// arrive at once; leaving it runs the normal ones.
    pub(crate) fn critical_test() -> Result<(), &'static str> {
        let me = thread::current();
        start(me);
        super::super::mutex::enter_critical_region();
        queue_it(prepare(0, me, false), 0);
        queue_it(prepare(1, me, true), 1);
        // The interrupt that runs it may lag the request a little.
        for _ in 0..20_000 {
            if TRACE.load(Ordering::Acquire) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let inside = TRACE.load(Ordering::Acquire);
        super::super::mutex::leave_critical_region();
        if inside != 0x1 {
            return Err("inside a critical region a special APC did not run, or a normal one did");
        }
        if TRACE.load(Ordering::Acquire) != 0x108 {
            return Err("leaving a critical region did not run the normal APC");
        }
        wrong()
    }

    /// An APC queued to the running thread while its IRQL is `APC_LEVEL` or
    /// `DISPATCH_LEVEL` waits until the IRQL falls below `APC_LEVEL`, and
    /// runs then, however it came down.
    pub(crate) fn irql_test() -> Result<(), &'static str> {
        let me = thread::current();
        for level in [APC_LEVEL, irql::DISPATCH_LEVEL] {
            start(me);
            let old = irql::raise(level);
            queue_it(prepare(0, me, true), 0xA);
            let early = TRACE.load(Ordering::Acquire);
            // Lowered as WDK-built code lowers it, without a call.
            // SAFETY: selftest restoring saved IRQL after raising to `level`.
            unsafe { arch::set_irql(old) };
            for _ in 0..20_000 {
                if TRACE.load(Ordering::Acquire) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if early != 0 {
                return Err("an APC ran while the IRQL was at APC_LEVEL or above");
            }
            if TRACE.load(Ordering::Acquire) != 0xA {
                return Err("an APC held back by the IRQL did not run when it fell");
            }
        }
        wrong()
    }

    static GO: Slot<nk_ntabi::ke::KEVENT> = Slot::new();
    static WAITED: AtomicU32 = AtomicU32::new(0);
    static READY: AtomicBool = AtomicBool::new(false);

    /// A thread in a wait that is not alertable, entered at
    /// `PASSIVE_LEVEL`, runs a kernel APC queued to it, special or normal,
    /// and goes on waiting: the wait ends when its object is signalled, and
    /// returns what that gives.
    pub(crate) fn wait_test() -> Result<u32, &'static str> {
        fn waiter(_: usize) {
            READY.store(true, Ordering::Release);
            // SAFETY: a static, initialised event.
            let status =
                unsafe { super::super::wait::wait(Some(GO.ptr().cast()), Some(-50_000_000)) };
            WAITED.store(status, Ordering::Release);
        }
        // SAFETY: static storage for an event.
        unsafe {
            super::super::wait::init_event_raw(
                GO.ptr(),
                crate::kcore::EventKind::Notification,
                false,
            )
        };
        WAITED.store(u32::MAX, Ordering::Relaxed);
        READY.store(false, Ordering::Relaxed);
        let before = thread::count();
        let target =
            thread::create_unstarted(waiter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        start(target.as_ptr());
        target.begin();
        let asleep = || {
            let state = target.state();
            READY.load(Ordering::Acquire) && state == state::WAITING
        };
        let mut verdict = Ok(2);
        while !asleep() {
            thread::yield_now();
        }
        let settle = |events: u64| {
            while TRACE.load(Ordering::Acquire) != events {
                thread::yield_now();
            }
        };
        let q0 = queue_it(prepare(0, target.as_ptr(), true), 1);
        settle(0x1);
        let q1 = queue_it(prepare(1, target.as_ptr(), false), 2);
        settle(0x129);
        let ran = TRACE.load(Ordering::Acquire);
        let still = WAITED.load(Ordering::Acquire);
        // SAFETY: a static, initialised event; `target` owns a live thread reference.
        unsafe {
            super::super::wait::set_event_raw(GO.ptr(), 0);
            super::super::wait::wait(Some(target.as_ptr().cast()), None);
        }
        drop(target);
        thread::settle(before);
        if (q0, q1) != (1, 1) {
            verdict = Err("a kernel APC could not be queued to the waiting thread");
        } else if ran != 0x129 {
            verdict = Err("a waiting thread did not run the kernel APCs queued to it");
        } else if still != u32::MAX {
            verdict = Err("a kernel APC ended a wait that is not alertable");
        } else if WAITED.load(Ordering::Acquire) != super::super::wait::STATUS_SUCCESS {
            verdict = Err("the wait a kernel APC interrupted did not end with its object");
        }
        verdict.and_then(|n| wrong().map(|()| n))
    }

    static SPIN: AtomicBool = AtomicBool::new(false);

    /// A kernel APC queued to a thread that is busy elsewhere, running or
    /// ready, at `PASSIVE_LEVEL` runs on that thread. Repeated across many
    /// starts so queuing races with the thread switching in on another
    /// processor.
    pub(crate) fn thread_test() -> Result<(), &'static str> {
        fn busy(_: usize) {
            while SPIN.load(Ordering::Acquire) {
                if TRACE.load(Ordering::Acquire) != 0 {
                    break;
                }
                core::hint::spin_loop();
                thread::yield_now();
            }
        }
        const ROUNDS: usize = 16;
        for _ in 0..ROUNDS {
            SPIN.store(true, Ordering::Release);
            let before = thread::count();
            let target =
                thread::create_unstarted(busy, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
            start(target.as_ptr());
            target.begin();
            let queued = queue_it(prepare(0, target.as_ptr(), false), 5);
            while queued == 1 && TRACE.load(Ordering::Acquire) != 0x58 {
                thread::yield_now();
            }
            let ran = TRACE.load(Ordering::Acquire);
            SPIN.store(false, Ordering::Release);
            // SAFETY: `target` owns a live thread reference.
            unsafe {
                super::super::wait::wait(Some(target.as_ptr().cast()), None);
            }
            drop(target);
            thread::settle(before);
            if queued != 1 {
                return Err("an APC could not be queued to a busy thread");
            }
            if ran != 0x58 {
                return Err("a busy thread did not run the APC queued to it");
            }
            wrong()?;
        }
        Ok(())
    }

    /// A queued APC taken off its queue never runs and can be taken off
    /// only once; an ending thread takes no more APCs.
    pub(crate) fn remove_test() -> Result<(), &'static str> {
        let me = thread::current();
        start(me);
        enter_guarded_region();
        let apc = prepare(0, me, true);
        queue_it(apc, 1);
        // SAFETY: an initialised APC in static storage.
        let (first, second) = unsafe { (KeRemoveQueueApc(apc), KeRemoveQueueApc(apc)) };
        // SAFETY: the running thread.
        let left = pending(unsafe { &*me }).load(Ordering::Relaxed);
        leave_guarded_region();
        if (first, second) != (1, 0) {
            return Err("a queued APC was not removed exactly once");
        }
        if TRACE.load(Ordering::Acquire) != 0 || left != 0 {
            return Err("a removed APC ran, or left APCs pending");
        }
        wrong()
    }

    /// `KeAreAllApcsDisabled` is true in a guarded region, at `APC_LEVEL` or
    /// above and with interrupts off, and only then; a critical region is
    /// not enough.
    pub(crate) fn disabled_test() -> Result<(), &'static str> {
        let free = KeAreAllApcsDisabled();
        super::super::mutex::enter_critical_region();
        let critical = KeAreAllApcsDisabled();
        super::super::mutex::leave_critical_region();
        enter_guarded_region();
        let guarded = KeAreAllApcsDisabled();
        leave_guarded_region();
        let raised = irql::at(APC_LEVEL, || KeAreAllApcsDisabled());
        let off = {
            let _irq = arch::InterruptsOff::new();
            KeAreAllApcsDisabled()
        };
        if (free, critical, guarded, raised, off) != (0, 0, 1, 1, 1) {
            return Err("KeAreAllApcsDisabled's answers are wrong");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
