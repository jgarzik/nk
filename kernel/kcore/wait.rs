//! Waiting: events, semaphores, delays, and `KeWaitForSingleObject`.
//!
//! A wait links one of the thread's built-in wait blocks on the object.
//! A wait with a time limit also sets the thread's own timer and links a
//! second block on that, whose key is `STATUS_TIMEOUT`: a time limit is
//! just another object, and whichever is signalled first ends the wait.
//! The race between the thread going to sleep and its wakers is the wait
//! register's (`nk_kcore::WaitRegister`).
//!
//! The order of a wait:
//!
//! 1. Under the object's lock: take it if signalled, and return. Else
//!    begin the wait and link the block.
//! 2. Set the timer, then, under the timer's lock, link the timer block,
//!    or end the wait at once if the time has already come.
//! 3. Give up the processor, unless a waker got there first.
//! 4. Awake: cancel the timer, wait out any expiry of it already under
//!    way, and unlink whichever blocks are still linked, each under its
//!    object's lock. Only then is the wait over
//!    and the blocks free for the next one.
//!
//! Wakers never wait for the waiter and never touch the object after
//! dropping its lock, so an event on a thread's stack may be freed as
//! soon as that thread's wait returns.
//!
//! An alert is one more waker, of alertable waits only ([`alert`]). A
//! thread says under its own lock that its wait may be alerted, having
//! first looked for an alert left for it; the alerter, under the same
//! lock, either claims such a wait or leaves the alert for the next
//! one. An alert that is waiting is looked at before the objects and
//! before the time limit, as on Windows: the wait returns
//! `STATUS_ALERTED` and takes nothing.

#![allow(non_snake_case)]

use super::object::{self, ObjectLock};
use super::{dpc, irql, thread, time, timer};
use crate::arch;
use crate::syscall::capture::PreviousMode;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use nk_kcore::wait::MAXIMUM_WAIT_OBJECTS;
use nk_ntabi::ke::{
    DISPATCHER_HEADER, EVENT_NOTIFICATION_OBJECT, EVENT_SYNCHRONIZATION_OBJECT, KEVENT, KSEMAPHORE,
    KWAIT_BLOCK, LIST_ENTRY, SEMAPHORE_OBJECT, WAIT_BLOCK_INACTIVE,
};
use nk_ntabi::thread::{ALERTED, MISC_FLAG_ALERTABLE, TIMER_WAIT_BLOCK, WAIT_IRQL, WAIT_MODE};

pub(crate) const STATUS_SUCCESS: u32 = 0;
/// The thread was alerted: an alertable wait returns this.
pub(crate) const STATUS_ALERTED: u32 = 0x101;
/// The wait's time limit passed first.
pub(crate) const STATUS_TIMEOUT: u32 = 0x102;
/// What a wait entered at `PASSIVE_LEVEL` is ended with internally when
/// kernel APCs are queued to its thread: it delivers them and waits
/// again (`ke::apc`). No wait returns it.
pub(crate) const STATUS_KERNEL_APC: u32 = 0x100;

/// `WAIT_TYPE`: `WaitAll` and `WaitAny`.
const WAIT_ALL: u8 = 0;
const WAIT_ANY: u8 = 1;
/// What a waker claims a wait-for-all thread with: not a status the
/// wait returns, but "something changed; look again".
const WAKE_AND_LOOK: u32 = 0x2000;

/// Stop the system if the caller may not block: a wait that has to
/// sleep needs an IRQL below `DISPATCH_LEVEL`.
fn must_be_able_to_block(irql_at_call: u8) {
    if irql_at_call < irql::DISPATCH_LEVEL {
        return;
    }
    if dpc::running() {
        crate::debug::bugcheck(format_args!(
            "0x000000B8 ATTEMPTED_SWITCH_FROM_DPC: a DPC routine waited"
        ));
    }
    crate::debug::bugcheck(format_args!(
        "0x0000000A IRQL_NOT_LESS_OR_EQUAL: a wait that must block at IRQL {irql_at_call}"
    ));
}

/// Fill in a wait block, not yet linked.
///
/// # Safety
/// `block` is one of the running thread's wait blocks, linked nowhere.
unsafe fn prepare(block: *mut KWAIT_BLOCK, object: *mut DISPATCHER_HEADER, key: u32, kind: u8) {
    // Field by field: the spare fields of a thread's built-in blocks hold other things.
    let type_slot = block
        .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitType))
        .cast::<u8>();
    let key_slot = block
        .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitKey))
        .cast::<u16>();
    let thread_slot = block
        .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, Thread))
        .cast::<*mut c_void>();
    let obj_slot = block
        .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, Object))
        .cast::<*mut c_void>();
    // SAFETY: `block` is an unlinked wait block owned by the running thread.
    unsafe { type_slot.write(kind) };
    let key_u16 = u16::try_from(key).unwrap_or(u16::MAX);
    // SAFETY: `block` is an unlinked wait block owned by the running thread.
    unsafe { key_slot.write(key_u16) };
    // SAFETY: `block` is an unlinked wait block owned by the running thread.
    unsafe { thread_slot.write(thread::current().cast()) };
    // SAFETY: `block` is an unlinked wait block owned by the running thread.
    unsafe { obj_slot.write(object.cast()) };
}

/// Unlink a wait block that its object's waker did not.
///
/// # Safety
/// `block` is one of the running thread's wait blocks and `object` is
/// the live object it was linked on, if it still is.
unsafe fn withdraw(object: *mut DISPATCHER_HEADER, block: *mut KWAIT_BLOCK) {
    // SAFETY: caller guarantees `object` is a live dispatcher object.
    let lock = unsafe { ObjectLock::take(object) };
    // SAFETY: `lock` holds `object`'s `ObjectLock` and `block` belongs to the running thread.
    unsafe { lock.unlink(block) };
}

/// Whether an alert in `mode` is waiting for `thread`.
fn alerted(thread: &thread::Thread, mode: PreviousMode) -> &AtomicU8 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `ALERTED + mode` is a
    // valid byte field (`mode` is 0 or 1).
    unsafe {
        AtomicU8::from_ptr(thread::object_field(
            core::ptr::from_ref(thread).cast_mut(),
            ALERTED + usize::from(mode.as_i8().cast_unsigned()),
        ))
    }
}

/// The running thread begins a wait in `mode` that an alert may end.
/// `true` if an alert was waiting for it: the alert is used up, and the
/// wait is to return `STATUS_ALERTED` at once. An alert made in kernel
/// mode ends a wait of either mode, one made in user mode a user-mode
/// wait only, as on Windows. Otherwise the thread is marked as
/// alertable until [`alertable_wait_over`].
fn alertable_wait_begins(me: &thread::Thread, mode: PreviousMode) -> bool {
    let raw = core::ptr::from_ref(me).cast_mut();
    // SAFETY: `me` is a live `Thread`; its own `ObjectLock` covers its alert state.
    let _lock = unsafe { ObjectLock::take(raw.cast()) };
    if alerted(me, mode).swap(0, Ordering::Relaxed) != 0
        || (!mode.is_kernel() && alerted(me, PreviousMode::Kernel).swap(0, Ordering::Relaxed) != 0)
    {
        return true;
    }
    // SAFETY: `WAIT_MODE` is an interior-mutable byte field inside `me`.
    unsafe { AtomicU8::from_ptr(thread::object_field::<u8>(raw, WAIT_MODE)) }
        .store(mode.as_i8().cast_unsigned(), Ordering::Release);
    me.misc_flags()
        .fetch_or(MISC_FLAG_ALERTABLE, Ordering::Release);
    // SeqCst: pairs with `KeInsertQueueApc`'s fence before `interrupt_for_user_apc`.
    core::sync::atomic::fence(Ordering::SeqCst);
    false
}

/// The running thread's alertable wait is over: an alert from now on
/// is kept for its next one.
fn alertable_wait_over(me: &thread::Thread) {
    // SAFETY: `me` is a live `Thread`; its own `ObjectLock` covers its alert state.
    let _lock = unsafe { ObjectLock::take(core::ptr::from_ref(me).cast_mut().cast()) };
    me.misc_flags()
        .fetch_and(!MISC_FLAG_ALERTABLE, Ordering::Relaxed);
}

/// Interrupt `target` for a newly queued user-mode APC if and only if it is
/// currently in an alertable `UserMode` wait AND still has at least one queued
/// user-mode APC.
///
/// Acquires `target`'s `ObjectLock` (`Rank::DispatcherObject` = 11) and then
/// `target`'s `apc_lock` (`Rank::Apc` = 217) in ascending lock-rank order so
/// the `MISC_FLAG_ALERTABLE`/`WAIT_MODE` check, active user-APC queue check,
/// `UserApcPendingAll` store, and `WaitRegister::claim` are serialized with
/// `alertable_wait_begins`, `alertable_wait_over`, `KeRemoveQueueApc`, and
/// `pop_user_apc`. Returns whether `target` was claimed asleep and requires
/// `thread::make_ready`.
///
/// # Safety
/// `target` is a live `Thread`; caller holds no lock of rank `>= 11` (in
/// particular `Rank::Apc` must already be released).
pub(super) unsafe fn interrupt_for_user_apc(target: *mut thread::Thread) -> bool {
    // SAFETY: caller guarantees `target` is a live `Thread` with no higher-ranked lock held.
    let _lock = unsafe { ObjectLock::take(target.cast()) };
    // SAFETY: `target` is a live `Thread` under its `ObjectLock`.
    let target_ref = unsafe { &*target };
    let flags = target_ref.misc_flags().load(Ordering::Acquire);
    // SAFETY: `WAIT_MODE` is an interior-mutable byte field inside live `target`.
    let wait_mode_slot =
        unsafe { AtomicU8::from_ptr(thread::object_field::<u8>(target, WAIT_MODE)) };
    let wait_mode = wait_mode_slot.load(Ordering::Acquire) as i8;
    if (flags & MISC_FLAG_ALERTABLE) != 0 && wait_mode == nk_ntabi::io::USER_MODE {
        // SAFETY: `target`'s `ObjectLock` is held and `target` is in an alertable `UserMode` wait.
        unsafe { super::apc::claim_user_apc_wait(target) }.is_some_and(|c| c.is_asleep())
    } else {
        false
    }
}

/// Alert `thread` in `mode`, as Windows' `KeAlertThread` does. If the
/// thread is in an alertable wait the alert's mode may end (a
/// kernel-mode alert ends any, a user-mode alert a user-mode wait),
/// that wait returns `STATUS_ALERTED`. Otherwise, or if something else
/// ended the wait first, the alert is left for the thread's next
/// alertable wait. An alert already waiting is not doubled. Returns
/// whether one was.
///
/// # Safety
/// `thread` is a live thread the caller holds a reference to; `mode`
/// is a processor mode, 0 or 1.
pub(crate) unsafe fn alert(
    thread: *mut thread::Thread,
    mode: crate::syscall::capture::PreviousMode,
) -> bool {
    let raw = mode.as_i8();
    // The thread's lock covers its alert state; a thread claimed asleep is
    // made ready after the lock is dropped, like any waiter.
    // SAFETY: caller holds a live reference to `thread`.
    let th = unsafe { &*thread };
    let (was, asleep) = {
        // SAFETY: `thread` is a live `Thread`.
        let _lock = unsafe { ObjectLock::take(thread.cast()) };
        let waiting = alerted(th, mode);
        if waiting.load(Ordering::Relaxed) != 0 {
            (true, false)
        } else {
            // SAFETY: `WAIT_MODE` is an interior-mutable byte field inside live `thread`.
            let wait_mode_slot =
                unsafe { AtomicU8::from_ptr(thread::object_field::<u8>(thread, WAIT_MODE)) };
            let alertable = th.misc_flags().load(Ordering::Acquire) & MISC_FLAG_ALERTABLE != 0
                && raw <= wait_mode_slot.load(Ordering::Acquire) as i8;
            let claimed = if alertable {
                th.wait_register().claim(STATUS_ALERTED)
            } else {
                None
            };
            if claimed.is_none() {
                waiting.store(1, Ordering::Relaxed);
            }
            (false, claimed.is_some_and(|c| c.is_asleep()))
        }
    };
    if asleep {
        // SAFETY: `claim.is_asleep()` gives exclusive ownership to ready `thread`.
        unsafe { thread::make_ready(thread) };
    }
    was
}

/// Wait until `object` (if any) is signalled or `timeout` (if any)
/// passes: a negative timeout is that many 100 ns units from now, a
/// positive one a system time. Returns `STATUS_SUCCESS` or
/// `STATUS_TIMEOUT`. Not alertable.
///
/// # Safety
/// `object` is a live dispatcher object that stays valid until this
/// returns.
pub(crate) unsafe fn wait(object: Option<*mut DISPATCHER_HEADER>, timeout: Option<i64>) -> u32 {
    let blocks = thread::CurrentThread::running_any_context().wait_block(0);
    // SAFETY: per the contract; the blocks are the running thread's own.
    unsafe { wait_objects(object.as_slice(), false, timeout, blocks, None) }
}

/// As [`wait`], for a caller that says whether the wait is alertable
/// and in which processor mode: what `KeWaitForSingleObject` is given.
/// An alertable wait may also return `STATUS_ALERTED`.
///
/// # Safety
/// As [`wait`]; `wait_mode` is a processor mode, 0 or 1.
pub(crate) unsafe fn wait_as(
    object: Option<*mut DISPATCHER_HEADER>,
    timeout: Option<i64>,
    wait_mode: crate::syscall::capture::PreviousMode,
    alertable: bool,
) -> u32 {
    let blocks = thread::CurrentThread::running_any_context().wait_block(0);
    // SAFETY: per the contract; the blocks are the running thread's own.
    unsafe {
        wait_objects_as(
            object.as_slice(),
            false,
            timeout,
            blocks,
            wait_mode,
            alertable,
        )
    }
}

/// Wait on several objects: until any one is signalled (returning its
/// index) or, with `all`, until all are at once (returning
/// `STATUS_SUCCESS`); or until `timeout` passes (`STATUS_TIMEOUT`); or,
/// if `alert` gives the processor mode of an alertable wait, until the
/// thread is alerted (`STATUS_ALERTED`).
///
/// # Safety
/// Every object is a live dispatcher object that stays valid until this
/// returns; no object appears twice when `all`; `blocks` has room for
/// one wait block per object and is used by nothing else meanwhile;
/// `alert`, if any, is a processor mode, 0 or 1.
pub(crate) unsafe fn wait_objects(
    objects: &[*mut DISPATCHER_HEADER],
    all: bool,
    timeout: Option<i64>,
    blocks: *mut KWAIT_BLOCK,
    alert: Option<crate::syscall::capture::PreviousMode>,
) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        wait_objects_as(
            objects,
            all,
            timeout,
            blocks,
            alert.unwrap_or(PreviousMode::Kernel),
            alert.is_some(),
        )
    }
}

/// Attempt to satisfy a `WaitAll` under the held sorted object locks.
///
/// Claim the `WaitAll` wait register and consume all locked objects atomically.
///
/// # Safety
/// `me` is the live running thread; every element of `locks` is `Some` and
/// available for `me`.
unsafe fn satisfy_wait_all(
    register: &nk_kcore::WaitRegister,
    locks: &[Option<ObjectLock>],
    me: *mut thread::Thread,
) {
    let abandoned = locks.iter().flatten().any(ObjectLock::is_abandoned_mutant);
    let st = if abandoned {
        nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32
    } else {
        STATUS_SUCCESS
    };
    // Claim the wait register BEFORE consuming any object so a concurrent
    // APC, alert, or termination claim never leaves objects silently taken.
    if let Some(claim) = register.claim(st) {
        for lock in locks.iter().flatten() {
            // SAFETY: `me` is the live running thread and every locked object is available.
            let _ = unsafe { lock.take_object(object::TakeReason::Waiter(me, &claim)) };
        }
    }
}

/// Wait on several objects in explicit `wait_mode` (`KERNEL_MODE` or
/// `USER_MODE`) and `alertable` flag.
///
/// Only `USER_MODE` waits at `PASSIVE_LEVEL` break out early when
/// `thread::is_terminating(me)` is set: `KERNEL_MODE` waits (such as
/// `PushLock`, `ERESOURCE`, rundown, and synchronous IRP completions on
/// stack-allocated events) must run to completion so callers never abandon
/// a stack-resident event that another CPU is about to signal.
///
/// A wait for all takes all the objects or none. Wakers do not take
/// objects for such a waiter: they only wake it, and it looks again for
/// itself, holding every object's lock at once, in address order. That
/// is the one place more than one object lock is held.
///
/// # Safety
/// Every object is a live dispatcher object that stays valid until this
/// returns; no object appears twice when `all`; `blocks` has room for
/// one wait block per object and is used by nothing else meanwhile;
/// `wait_mode` is a processor mode, 0 or 1.
pub(crate) unsafe fn wait_objects_as(
    objects: &[*mut DISPATCHER_HEADER],
    all: bool,
    timeout: Option<i64>,
    blocks: *mut KWAIT_BLOCK,
    wait_mode: PreviousMode,
    alertable: bool,
) -> u32 {
    let alert = alertable.then_some(wait_mode);
    let old = irql::current();
    let user_interruptible = old == irql::PASSIVE_LEVEL && !wait_mode.is_kernel();
    if old > irql::DISPATCH_LEVEL {
        must_be_able_to_block(old);
    }
    // SAFETY: `wait` checked `old <= DISPATCH_LEVEL`; dispatcher wait loop runs at `DISPATCH_LEVEL`.
    unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
    let cur = thread::CurrentThread::running_any_context();
    let me = cur.ptr();
    let register = cur.wait_register();
    let timer_block = cur.wait_block(TIMER_WAIT_BLOCK);
    let my_timer = cur.timer();
    // A time limit is fixed once, as a system time, however often a
    // wait for all has to look again.
    let deadline = timeout.map(|due| nk_kcore::wait::deadline(due, time::system_time()));
    // The order in which a wait for all locks its objects.
    let mut by_address = [0usize; MAXIMUM_WAIT_OBJECTS];
    for (slot, index) in by_address.iter_mut().zip(0..objects.len()) {
        *slot = index;
    }
    let by_address = &mut by_address[..objects.len()];
    by_address.sort_unstable_by_key(|&index| objects[index].addr());

    let status = loop {
        // Nothing is linked yet, so nothing can claim the thread
        // until a block goes on a list below. Only blocks linked
        // here are looked at again afterwards: the rest of the
        // caller's array is whatever the caller left in it.
        set_wait_irql(&cur, old);
        register.begin();
        // Kernel APCs queued before the wait began, which no waker
        // will now interrupt it for, are delivered first.
        if old == irql::PASSIVE_LEVEL && super::apc::interrupts_wait() {
            let _ = register.claim_self(STATUS_KERNEL_APC);
        } else if user_interruptible {
            // SeqCst: pairs with `request_terminate`'s fence between `terminating` store and wait claim.
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
        if user_interruptible && cur.is_terminating() {
            let _ = register.claim_self(nk_ntabi::status::STATUS_USER_APC as u32);
        }
        let mut linked = 0;
        // An alert left for the thread comes before everything
        // else, unless a kernel APC or termination already claimed the
        // wait (so a pending alert is never consumed and lost on retry).
        if let Some(mode) = alert
            && register.status().is_none()
        {
            if alertable_wait_begins(&cur, mode) {
                let _ = register.claim_self(STATUS_ALERTED);
            } else if mode.is_user() && !super::apc::user_queue_empty() {
                super::apc::set_user_pending();
                let _ = register.claim_self(nk_ntabi::status::STATUS_USER_APC as u32);
            }
        }
        if register.status().is_some() {
            // Alerted already.
        } else if all {
            let mut locks: [Option<ObjectLock>; MAXIMUM_WAIT_OBJECTS] =
                [const { None }; MAXIMUM_WAIT_OBJECTS];
            for &index in by_address.iter() {
                // SAFETY: caller guarantees every object stays live until wait returns.
                locks[index] = Some(unsafe { ObjectLock::take_sorted(objects[index]) });
            }
            let active_locks = &locks[..objects.len()];
            if active_locks.iter().flatten().all(|lock| {
                // SAFETY: `me` is the live running thread and every object lock is held.
                unsafe { lock.available(me) }
            }) {
                // SAFETY: `me` is live and all objects in `active_locks` are available.
                unsafe { satisfy_wait_all(register, active_locks, me) };
            } else if deadline != Some(0) {
                for (index, (&object, lock)) in objects.iter().zip(active_locks.iter()).enumerate()
                {
                    let block = blocks.wrapping_add(index);
                    // SAFETY: `blocks` has room for `objects.len()` unlinked wait blocks.
                    unsafe { prepare(block, object, WAKE_AND_LOOK, WAIT_ALL) };
                    if let Some(lock) = lock {
                        // SAFETY: `block` was just prepared and `lock` holds `object`'s `ObjectLock`.
                        unsafe { lock.link(block) };
                    }
                }
                linked = objects.len();
            }
            // Released in the reverse of the order taken.
            for &index in by_address.iter().rev() {
                drop(locks[index].take());
            }
        } else {
            for (index, &object) in objects.iter().enumerate() {
                let index_u32 = u32::try_from(index).unwrap_or(u32::MAX);
                // SAFETY: caller guarantees `object` stays live until wait returns.
                let lock = unsafe { ObjectLock::take(object) };
                // SAFETY: `me` is the live running thread.
                if unsafe { lock.available(me) } {
                    let st = if lock.is_abandoned_mutant() {
                        (nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32).wrapping_add(index_u32)
                    } else {
                        index_u32
                    };
                    // Unless an object earlier in the list was
                    // signalled meanwhile and got in first.
                    if let Some(claim) = register.claim(st) {
                        // SAFETY: `me` is live and `lock` covers an available object.
                        let _ = unsafe { lock.take_object(object::TakeReason::Waiter(me, &claim)) };
                    }
                    break;
                }
                let block = blocks.wrapping_add(index);
                // SAFETY: `blocks` has room for `objects.len()` unlinked wait blocks.
                unsafe { prepare(block, object, index_u32, WAIT_ANY) };
                // SAFETY: `block` was just prepared and `lock` holds `object`'s `ObjectLock`.
                unsafe { lock.link(block) };
                linked = index + 1;
            }
        }
        if register.status().is_none() {
            if deadline == Some(0) {
                let _ = register.claim_self(STATUS_TIMEOUT);
            } else {
                must_be_able_to_block(old);
            }
        }
        let timed = register.status().is_none() && deadline.is_some();
        if let Some(due) = deadline.filter(|_| timed) {
            // Set first, then look: setting clears what an earlier
            // expiry may have left, and a timer that has already
            // gone off by the time its block would be linked ends
            // the wait here instead.
            // SAFETY: `my_timer` belongs to the live running thread.
            let _ = unsafe { timer::set(my_timer, due, 0, core::ptr::null_mut()) };
            let header = my_timer
                .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::ke::KTIMER, Header))
                .cast::<DISPATCHER_HEADER>();
            // SAFETY: `my_timer` belongs to the live running thread.
            let lock = unsafe { ObjectLock::take(header) };
            if lock.signal_state() > 0 {
                let _ = register.claim_self(STATUS_TIMEOUT);
            } else {
                // SAFETY: `timer_block` is the running thread's unlinked timer wait block.
                unsafe { prepare(timer_block, header, STATUS_TIMEOUT, WAIT_ANY) };
                // SAFETY: `lock` holds `my_timer`'s `ObjectLock` and `timer_block` was prepared above.
                unsafe { lock.link(timer_block) };
            }
        }

        thread::sleep();

        let status = register
            .status()
            .expect("a thread woke from a wait that nothing ended");
        if timed {
            // Not just cancelled: an expiry of this timer may be
            // under way on another processor, and once this wait
            // returns the thread, timer and all, may be freed.
            // SAFETY: `my_timer` is this thread's own DPC-less wait timer.
            unsafe { timer::cancel_and_settle(my_timer) };
            let header = my_timer
                .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::ke::KTIMER, Header))
                .cast::<DISPATCHER_HEADER>();
            // SAFETY: `my_timer` and `timer_block` belong to the running thread.
            unsafe { withdraw(header, timer_block) };
        }
        for (index, &object) in objects.iter().enumerate().take(linked) {
            let block = blocks.wrapping_add(index);
            // SAFETY: `object` is live and `block` was linked above.
            unsafe { withdraw(object, block) };
        }
        if alert.is_some() {
            alertable_wait_over(&cur);
        }
        register.finish();
        if status == STATUS_KERNEL_APC {
            // Delivered, and the wait goes on, its time limit as it
            // was. A wait entered above PASSIVE_LEVEL, ended by an
            // APC queued as it began, just waits again.
            if old == irql::PASSIVE_LEVEL {
                // Temporarily drop from `DISPATCH_LEVEL` to `APC_LEVEL` to
                // deliver a kernel APC inside the wait loop, then raise back.
                // SAFETY: `old == PASSIVE_LEVEL`, so dropping to `APC_LEVEL` is valid here.
                unsafe { arch::set_irql(nk_ntabi::pcr::APC_LEVEL) };
                super::apc::deliver();
                // SAFETY: returning to `DISPATCH_LEVEL` for the wait loop.
                unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
                if user_interruptible && cur.is_terminating() {
                    break nk_ntabi::status::STATUS_USER_APC as u32;
                }
            }
            continue;
        }
        if status != WAKE_AND_LOOK {
            break status;
        }
    };
    // SAFETY: `me` is the running thread.
    unsafe { thread::set_wait_status(me, status) };
    // SAFETY: restoring IRQL saved on entry to `wait`.
    unsafe { arch::set_irql(old) };
    status
}

/// Record the IRQL the thread's wait was entered at (`WaitIrql`), which
/// decides whether a kernel APC interrupts it.
fn set_wait_irql(me: &thread::Thread, level: u8) {
    // SAFETY: `me` is a live `Thread`; `WAIT_IRQL` is an interior-mutable byte field.
    unsafe {
        AtomicU8::from_ptr(thread::object_field(
            core::ptr::from_ref(me).cast_mut(),
            WAIT_IRQL,
        ))
    }
    .store(level, Ordering::Relaxed);
}

/// Start the running thread's wait blocks off as unlinked. Once per
/// thread, before its first wait.
pub(crate) fn init_thread(th: &thread::Thread) {
    for index in 0..=TIMER_WAIT_BLOCK {
        let state_slot = th
            .wait_block(index)
            .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, BlockState))
            .cast::<u8>();
        // SAFETY: `th` is a newly created `Thread` before its first wait.
        unsafe { state_slot.write(WAIT_BLOCK_INACTIVE) };
    }
    let timer_ptr = th
        .timer()
        .cast::<core::mem::MaybeUninit<nk_ntabi::ke::KTIMER>>();
    // SAFETY: `th` is a newly created `Thread` exclusively initializing its timer.
    let timer_uninit = unsafe { &mut *timer_ptr };
    timer::initialize(timer_uninit, 0);
}

/// [`NtDelayExecution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread):
/// sleep for `delay_interval` (negative = relative 100ns, positive = absolute).
pub(crate) fn delay_execution(
    rq: &crate::syscall::capture::Requestor<'_>,
    alertable: u8,
    delay_interval: crate::syscall::capture::UserIn<'_, i64>,
) -> nk_ntabi::status::NtResult {
    use nk_ntabi::status::NtSuccess;
    let interval = delay_interval.read()?;
    if interval == 0 {
        if alertable != 0 && rq.is_user() && !super::apc::user_queue_empty() {
            super::apc::set_user_pending();
            return Ok(NtSuccess::USER_APC);
        }
        thread::yield_now();
        return Ok(NtSuccess::SUCCESS);
    }
    let status = delay_as(rq.mode(), alertable != 0, interval);
    nk_ntabi::status::NtSuccess::from_status(status)
}

/// `NtYieldExecution`: yield the current processor timeslice.
pub(crate) fn yield_execution(
    _rq: &crate::syscall::capture::Requestor<'_>,
) -> nk_ntabi::status::NtResult {
    thread::yield_now();
    Ok(nk_ntabi::status::NtSuccess::SUCCESS)
}

/// Kind of kernel dispatcher event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum EventKind {
    /// Manual-reset event (`NotificationEvent`): stays signaled until reset;
    /// wakes all waiting threads.
    Notification = 0,
    /// Auto-reset event (`SynchronizationEvent`): wakes one waiter and resets
    /// automatically.
    Synchronization = 1,
}

/// Verify under `ObjectLock` that no waiter remains linked on `event`'s wait
/// list before its storage is dropped.
///
/// # Safety
/// `event` points to a live, initialized `KEVENT`.
unsafe fn assert_event_no_waiters(event: *mut KEVENT) {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: `event` is a live, initialized `KEVENT`.
    let empty = unsafe { ObjectLock::take(header) }.wait_list_empty();
    if !empty {
        crate::debug::bugcheck(format_args!(
            "ke::Event dropped with active waiters on {event:p}"
        ));
    }
}

/// Pinned, initialized kernel dispatcher event (`KEVENT`).
///
/// # Invariants
/// - `raw` holds an initialized `KEVENT` whose `DISPATCHER_HEADER.WaitListHead`
///   is linked at this pinned address (`!Unpin` via [`Opaque`](crate::object::object::Opaque)).
/// - No safe by-value constructor exists; an `Event` is always constructed in a
///   pinned location ([`Event::boxed`], [`Event::try_boxed`], [`Event::arced`],
///   [`EventSlot::init`], [`StaticEvent::init`], or [`Event::init_at`]).
/// - Dropping an `Event` acquires its dispatcher `ObjectLock` and bugchecks
///   fail-stop if any waiter remains linked on `WaitListHead`.
#[repr(transparent)]
pub(crate) struct Event {
    raw: crate::object::object::Opaque<KEVENT>,
}

impl Event {
    /// Initialize a `KEVENT` in place at `dst`.
    ///
    /// # Safety
    /// `dst` must point to writable, properly aligned storage for `Event` that
    /// is pinned at its final address for the entire lifetime of the event and
    /// has no active waiters linked.
    pub(crate) unsafe fn init_at(dst: *mut Self, kind: EventKind, signaled: bool) {
        // SAFETY: `Event` is `#[repr(transparent)]` over `Opaque<KEVENT>` (which
        // wraps `UnsafeCell<KEVENT>`), so `dst.cast::<KEVENT>()` points directly
        // to the `KEVENT` storage.
        unsafe { init_event_raw(dst.cast::<KEVENT>(), kind, signaled) };
    }

    /// Fallibly allocate and initialize a pinned heap `Event`, returning
    /// `STATUS_INSUFFICIENT_RESOURCES` on pool exhaustion.
    pub(crate) fn try_boxed(
        kind: EventKind,
        signaled: bool,
    ) -> Result<core::pin::Pin<alloc::boxed::Box<Self>>, nk_ntabi::status::NTSTATUS> {
        let slot = crate::rt::try_box(core::mem::MaybeUninit::<Self>::uninit())?;
        let raw = alloc::boxed::Box::into_raw(slot).cast::<Self>();
        // SAFETY: `raw` is a uniquely owned heap allocation at its final address.
        unsafe { Self::init_at(raw, kind, signaled) };
        // SAFETY: `raw` was just initialized in place as a valid `Event`.
        let boxed = unsafe { alloc::boxed::Box::from_raw(raw) };
        Ok(alloc::boxed::Box::into_pin(boxed))
    }

    /// Allocate and initialize a pinned heap `Event`.
    pub(crate) fn boxed(
        kind: EventKind,
        signaled: bool,
    ) -> core::pin::Pin<alloc::boxed::Box<Self>> {
        Self::try_boxed(kind, signaled).expect("out of kernel pool memory for ke::Event")
    }

    /// Signal this event with no priority boost, returning the previous state.
    #[inline]
    pub(crate) fn set(self: core::pin::Pin<&Self>) -> i32 {
        self.set_with_boost(0)
    }

    /// Signal this event with dynamic priority boost `increment`, returning the
    /// previous state.
    #[inline]
    pub(crate) fn set_with_boost(self: core::pin::Pin<&Self>, increment: i32) -> i32 {
        // SAFETY: `self` is a pinned, initialized `Event`.
        unsafe { set_event_raw(self.raw.as_ptr(), increment) }
    }

    /// Reset this event to non-signaled, returning the previous state.
    #[inline]
    pub(crate) fn reset(self: core::pin::Pin<&Self>) -> i32 {
        // SAFETY: `self` is a pinned, initialized `Event`.
        unsafe { reset_event_raw(self.raw.as_ptr()) }
    }

    /// Clear this event to non-signaled.
    #[inline]
    pub(crate) fn clear(self: core::pin::Pin<&Self>) {
        let _ = self.reset();
    }

    /// Wait for this event (non-alertable kernel-mode wait) with optional
    /// relative/absolute NT timeout.
    #[inline]
    pub(crate) fn wait(self: core::pin::Pin<&Self>, timeout: Option<i64>) -> u32 {
        // SAFETY: `self` is a pinned, initialized `Event` that stays live for
        // the duration of this borrow.
        unsafe { wait(Some(self.as_header_ptr()), timeout) }
    }

    /// Wait for this event with explicit processor mode and alertability.
    #[inline]
    pub(crate) fn wait_as(
        self: core::pin::Pin<&Self>,
        timeout: Option<i64>,
        wait_mode: crate::syscall::capture::PreviousMode,
        alertable: bool,
    ) -> u32 {
        // SAFETY: `self` is a pinned, initialized `Event` that stays live for
        // the duration of this borrow.
        unsafe { wait_as(Some(self.as_header_ptr()), timeout, wait_mode, alertable) }
    }

    /// Raw `*mut KEVENT` pointer for passing to NT ABI structures (e.g. `IRP.UserEvent`).
    #[inline(always)]
    pub(crate) fn as_kevent_ptr(self: core::pin::Pin<&Self>) -> *mut KEVENT {
        self.raw.as_ptr()
    }

    /// Raw `*mut DISPATCHER_HEADER` pointer for multi-object waits.
    #[inline(always)]
    pub(crate) fn as_header_ptr(self: core::pin::Pin<&Self>) -> *mut DISPATCHER_HEADER {
        self.raw.as_ptr().cast()
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: `self` is an initialized, pinned `Event`.
        unsafe { assert_event_no_waiters(self.raw.as_ptr()) };
    }
}

/// Uninitialized, `!Unpin` storage for a pinned [`Event`] (typically on the
/// stack via `core::pin::pin!(ke::EventSlot::new())`).
///
/// # Invariants
/// - `raw` holds an initialized `KEVENT` at this pinned address iff
///   `initialized` is `true`.
/// - `Drop` verifies no waiters remain linked when `initialized` is `true`.
pub(crate) struct EventSlot {
    raw: crate::object::object::Opaque<KEVENT>,
    initialized: bool,
}

impl Default for EventSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl EventSlot {
    /// Construct an uninitialized `EventSlot`.
    pub(crate) const fn new() -> Self {
        Self {
            raw: crate::object::object::Opaque::zeroed(),
            initialized: false,
        }
    }

    /// Initialize this pinned slot in place and return a `Pin<&Event>` view.
    /// Panics (bugchecks in kernel) if initialized more than once.
    pub(crate) fn init(
        self: core::pin::Pin<&mut Self>,
        kind: EventKind,
        signaled: bool,
    ) -> core::pin::Pin<&Event> {
        // SAFETY: we never move `self.raw` out of the pinned slot; we only set
        // the `initialized` flag and initialize `self.raw` in place.
        let this = unsafe { self.get_unchecked_mut() };
        assert!(
            !this.initialized,
            "ke::EventSlot initialized more than once"
        );
        // SAFETY: `this.raw` is pinned for the lifetime of `this` and uninitialized.
        unsafe { init_event_raw(this.raw.as_ptr(), kind, signaled) };
        this.initialized = true;
        // SAFETY: `Event` is `#[repr(transparent)]` over `Opaque<KEVENT>`, and
        // `this.raw` is initialized.
        let ev_ref = unsafe { &*(this.raw.as_ptr().cast::<Event>()) };
        // SAFETY: `this.raw` is pinned for the lifetime of `this`.
        unsafe { core::pin::Pin::new_unchecked(ev_ref) }
    }
}

impl Drop for EventSlot {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.raw` was initialized at its pinned address.
            unsafe { assert_event_no_waiters(self.raw.as_ptr()) };
        }
    }
}

/// Static or `SafeBody`-embedded pinned [`Event`] initialized once via
/// [`nk_kcore::BootOnce`].
///
/// # Invariants
/// - `raw` holds an initialized `KEVENT` at this pinned address once `init`
///   reaches `READY` (`BootOnce::get_or_init`).
/// - Because `'static` or `Pin<&Self>` is required for initialization, `raw`
///   can never move after its `WaitListHead` is initialized.
pub(crate) struct StaticEvent {
    raw: crate::object::object::Opaque<KEVENT>,
    init: nk_kcore::BootOnce<()>,
}

impl Default for StaticEvent {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticEvent {
    /// Construct an uninitialized `StaticEvent`.
    pub(crate) const fn new() -> Self {
        Self {
            raw: crate::object::object::Opaque::zeroed(),
            init: nk_kcore::BootOnce::new(),
        }
    }

    /// Initialize a `'static` event exactly once, bugchecking if called twice.
    pub(crate) fn init(
        &'static self,
        kind: EventKind,
        signaled: bool,
    ) -> core::pin::Pin<&'static Event> {
        let mut ran = false;
        self.init.get_or_init(|| {
            ran = true;
            // SAFETY: `'static` storage is permanently pinned; `BootOnce`
            // serializes the single initializing caller.
            unsafe { init_event_raw(self.raw.as_ptr(), kind, signaled) };
        });
        assert!(ran, "ke::StaticEvent initialized more than once");
        self.get()
    }

    /// Lazily initialize a `'static` event on first use and return its
    /// `Pin<&'static Event>` handle (safe under concurrent first callers).
    pub(crate) fn get_or_init(
        &'static self,
        kind: EventKind,
        signaled: bool,
    ) -> core::pin::Pin<&'static Event> {
        self.init.get_or_init(|| {
            // SAFETY: `'static` storage is permanently pinned; `BootOnce`
            // serializes the single initializing caller.
            unsafe { init_event_raw(self.raw.as_ptr(), kind, signaled) };
        });
        self.get()
    }

    /// Borrow an already-initialized `'static` event, or `None` if [`init`](Self::init)
    /// has not yet completed.
    #[inline]
    pub(crate) fn try_get(&'static self) -> Option<core::pin::Pin<&'static Event>> {
        self.init.try_get()?;
        // SAFETY: `BootOnce::try_get()` proved initialization completed with `Acquire` synchronization.
        let ev_ref = unsafe { &*(self.raw.as_ptr().cast::<Event>()) };
        // SAFETY: `'static` storage is permanently pinned.
        Some(unsafe { core::pin::Pin::new_unchecked(ev_ref) })
    }

    /// Borrow an already-initialized `'static` event, bugchecking if called
    /// before [`init`](Self::init).
    #[inline]
    pub(crate) fn get(&'static self) -> core::pin::Pin<&'static Event> {
        self.try_get()
            .expect("ke::StaticEvent::get called before init")
    }
}

impl Drop for StaticEvent {
    fn drop(&mut self) {
        if self.init.try_get().is_some() {
            // SAFETY: `self.raw` was initialized at its pinned address.
            unsafe { assert_event_no_waiters(self.raw.as_ptr()) };
        }
    }
}

/// Initialize a raw driver- or ABI-owned `KEVENT` in place.
///
/// # Safety
/// `event` must point to writable, properly aligned storage for a `KEVENT` with
/// no active waiters linked.
pub(crate) unsafe fn init_event_raw(event: *mut KEVENT, kind: EventKind, signaled: bool) {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `event` points to writable `KEVENT` storage with no active waiters.
    unsafe {
        header
            .cast::<u8>()
            .write_bytes(0, size_of::<DISPATCHER_HEADER>());
    }
    let kind_byte = match kind {
        EventKind::Notification => EVENT_NOTIFICATION_OBJECT,
        EventKind::Synchronization => EVENT_SYNCHRONIZATION_OBJECT,
    };
    // SAFETY: `header` lies within the caller's writable `KEVENT` storage.
    unsafe { (*header).Type.store(kind_byte, Ordering::Relaxed) };
    // SAFETY: `header` lies within the caller's writable `KEVENT` storage.
    unsafe {
        (*header)
            .SignalState
            .store(i32::from(signaled), Ordering::Relaxed);
    }
    // SAFETY: `header` lies within the caller's writable `KEVENT` storage.
    unsafe { object::init_wait_list(header) };
}

/// Signal a raw driver- or ABI-owned `KEVENT` with dynamic priority boost
/// `increment`, returning the previous signal state.
///
/// # Safety
/// `event` must point to a live, initialized `KEVENT`.
pub(crate) unsafe fn set_event_raw(event: *mut KEVENT, increment: i32) -> i32 {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    let (previous, woken) = {
        // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
        let lock = unsafe { ObjectLock::take(header) };
        let previous = lock.set_signal_state(1);
        (previous, lock.satisfy())
    };
    let boost = i8::try_from(increment.clamp(0, i32::from(i8::MAX))).unwrap_or(i8::MAX);
    woken.ready_with_boost(boost);
    previous
}

/// Atomically signal, satisfy waiters, and reset a raw `KEVENT`.
///
/// # Safety
/// `event` must point to a live, initialized `KEVENT`.
pub(crate) unsafe fn pulse_event_raw(event: *mut KEVENT, increment: i32) -> i32 {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    let (previous, woken) = {
        // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
        let lock = unsafe { ObjectLock::take(header) };
        let previous = lock.set_signal_state(1);
        let woken = lock.satisfy();
        lock.set_signal_state(0);
        (previous, woken)
    };
    let boost = i8::try_from(increment.clamp(0, i32::from(i8::MAX))).unwrap_or(i8::MAX);
    woken.ready_with_boost(boost);
    previous
}

/// Reset a raw `KEVENT` to non-signaled, returning the previous state.
///
/// # Safety
/// `event` must point to a live, initialized `KEVENT`.
pub(crate) unsafe fn reset_event_raw(event: *mut KEVENT) -> i32 {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { ObjectLock::take(header) }.set_signal_state(0)
}

/// Clear a raw `KEVENT` to non-signaled.
///
/// # Safety
/// `event` must point to a live, initialized `KEVENT`.
pub(crate) unsafe fn clear_event_raw(event: *mut KEVENT) {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    let _ = unsafe { reset_event_raw(event) };
}

/// Locklessly read the signal state of a raw `KEVENT`.
///
/// # Safety
/// `event` must point to a live, initialized `KEVENT`.
pub(crate) unsafe fn read_state_event_raw(event: *mut KEVENT) -> i32 {
    let header = event
        .wrapping_byte_add(core::mem::offset_of!(KEVENT, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { object::read_signal(header) }
}

/// [`KeInitializeEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeevent).
/// `kind` is 0 for a notification event, 1 for a synchronization event.
///
/// # Safety
/// `event` points to writable storage for a `KEVENT`.
#[deprecated(
    note = "use ke::Event / EventSlot / StaticEvent for NK events or ke::wait::init_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeInitializeEvent(event: *mut KEVENT, kind: u32, state: u8) {
    let kind = if kind == 0 {
        EventKind::Notification
    } else {
        EventKind::Synchronization
    };
    // SAFETY: caller guarantees `event` points to writable `KEVENT` storage.
    unsafe { init_event_raw(event, kind, state != 0) };
}

/// [`KeSetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetevent).
/// Returns the previous signal state. Applies `increment` as a dynamic
/// priority boost to woken threads; `wait` changes nothing.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::set / set_with_boost for NK events or ke::wait::set_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeSetEvent(event: *mut KEVENT, increment: i32, _wait: u8) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { set_event_raw(event, increment) }
}

/// [`KePulseEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kepulseevent):
/// atomically signal `event`, release eligible waiters, and immediately
/// reset the event to non-signalled. Returns the previous signal state.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(note = "use ke::wait::pulse_event_raw for driver/OB KEVENT pointers")]
pub(crate) unsafe extern "C" fn KePulseEvent(event: *mut KEVENT, increment: i32, _wait: u8) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { pulse_event_raw(event, increment) }
}

/// [`KeResetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keresetevent).
/// Returns the previous signal state.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::reset for NK events or ke::wait::reset_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeResetEvent(event: *mut KEVENT) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { reset_event_raw(event) }
}

/// [`KeClearEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keclearevent):
/// make the event not signalled.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::clear for NK events or ke::wait::clear_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeClearEvent(event: *mut KEVENT) {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { clear_event_raw(event) };
}

/// [`KeReadStateEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstateevent).
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::is_signaled for NK events or ke::wait::read_state_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeReadStateEvent(event: *mut KEVENT) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { read_state_event_raw(event) }
}

/// Initialize a `KSEMAPHORE` with initial `count` and maximum `limit`.
pub(crate) fn init_semaphore(
    semaphore: &mut core::mem::MaybeUninit<KSEMAPHORE>,
    count: i32,
    limit: i32,
) {
    let dst = semaphore.write(KSEMAPHORE {
        Header: DISPATCHER_HEADER {
            Type: AtomicU8::new(SEMAPHORE_OBJECT),
            TimerControlFlags: 0,
            Hand: 0,
            TimerMiscFlags: AtomicU8::new(0),
            SignalState: AtomicI32::new(count),
            WaitListHead: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
        },
        Limit: limit,
    });
    let waiters = &raw mut dst.Header.WaitListHead;
    dst.Header.WaitListHead.Flink = waiters;
    dst.Header.WaitListHead.Blink = waiters;
}

/// [`KeInitializeSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializesemaphore).
///
/// # Safety
/// `semaphore` points to writable storage for a `KSEMAPHORE`.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::init_semaphore`")]
pub(crate) unsafe extern "C" fn KeInitializeSemaphore(
    semaphore: *mut KSEMAPHORE,
    count: i32,
    limit: i32,
) {
    // SAFETY: per the contract.
    init_semaphore(
        unsafe { &mut *semaphore.cast::<core::mem::MaybeUninit<KSEMAPHORE>>() },
        count,
        limit,
    );
}

/// [`KeReleaseSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasesemaphore).
/// Returns the previous count. Going past the limit raises
/// `STATUS_SEMAPHORE_LIMIT_EXCEEDED` on Windows; NK has no exceptions to
/// raise yet, and an unhandled one stops Windows too.
///
/// # Safety
/// `semaphore` is a live, initialised `KSEMAPHORE`.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::try_release_semaphore`")]
pub(crate) unsafe extern "C" fn KeReleaseSemaphore(
    semaphore: *mut KSEMAPHORE,
    _increment: i32,
    adjustment: i32,
    _wait: u8,
) -> i32 {
    let header = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Header))
        .cast::<DISPATCHER_HEADER>();
    let limit_slot = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Limit))
        .cast::<i32>();
    let (previous, woken) = {
        // SAFETY: caller guarantees `semaphore` is a live, initialized `KSEMAPHORE`.
        let lock = unsafe { ObjectLock::take(header) };
        let previous = lock.signal_state();
        // SAFETY: `lock` holds `semaphore`'s `ObjectLock`.
        let limit = unsafe { limit_slot.read() };
        match nk_kcore::wait::semaphore_release(previous, adjustment, limit) {
            Some(count) => {
                lock.set_signal_state(count);
            }
            None => crate::debug::bugcheck(format_args!(
                "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_SEMAPHORE_LIMIT_EXCEEDED \
                 (count {previous}, release {adjustment}, limit {limit})"
            )),
        }
        (previous, lock.satisfy())
    };
    woken.ready();
    previous
}

/// Release `semaphore` by `adjustment` without bugchecking on limit overflow
/// (returns `Err(STATUS_SEMAPHORE_LIMIT_EXCEEDED)` for `NtReleaseSemaphore`).
///
/// # Safety
/// `semaphore` is a live, initialized `KSEMAPHORE`.
pub(crate) unsafe fn try_release_semaphore(
    semaphore: *mut KSEMAPHORE,
    adjustment: i32,
) -> Result<i32, nk_ntabi::status::NTSTATUS> {
    if adjustment <= 0 {
        return Err(nk_ntabi::status::STATUS_INVALID_PARAMETER);
    }
    let header = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Header))
        .cast::<DISPATCHER_HEADER>();
    let limit_slot = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Limit))
        .cast::<i32>();
    let (previous, woken) = {
        // SAFETY: caller guarantees `semaphore` is a live, initialized `KSEMAPHORE`.
        let lock = unsafe { ObjectLock::take(header) };
        let previous = lock.signal_state();
        // SAFETY: `lock` holds `semaphore`'s `ObjectLock`.
        let limit = unsafe { limit_slot.read() };
        let Some(count) = nk_kcore::wait::semaphore_release(previous, adjustment, limit) else {
            return Err(nk_ntabi::status::STATUS_SEMAPHORE_LIMIT_EXCEEDED);
        };
        lock.set_signal_state(count);
        (previous, lock.satisfy())
    };
    woken.ready();
    Ok(previous)
}

/// [`KeReadStateSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatesemaphore).
///
/// # Safety
/// `semaphore` is a live, initialised `KSEMAPHORE`.
pub(crate) unsafe extern "C" fn KeReadStateSemaphore(semaphore: *mut KSEMAPHORE) -> i32 {
    let header = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `semaphore` is a live, initialized `KSEMAPHORE`.
    unsafe { object::read_signal(header) }
}

/// [`KeWaitForSingleObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitforsingleobject).
/// An alertable wait returns `STATUS_ALERTED` when the thread is
/// alerted ([`alert`]). A wait entered at `PASSIVE_LEVEL` runs the
/// kernel APCs queued to its thread and goes on waiting.
///
/// # Safety
/// `object` is a live dispatcher object that stays valid until this
/// returns; `timeout` is null or points to a due time.
#[deprecated(
    note = "NT export shim; interior code must call `ke::wait::wait` or `ke::wait::wait_as`"
)]
pub(crate) unsafe extern "C" fn KeWaitForSingleObject(
    object: *mut c_void,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
) -> i32 {
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `i64`.
        unsafe { timeout.read_unaligned() }
    });
    // SAFETY: caller guarantees `object` is a live dispatcher object until return.
    let status = unsafe {
        wait_as(
            Some(object.cast()),
            timeout,
            crate::syscall::capture::PreviousMode::from_raw(wait_mode),
            alertable != 0,
        )
    };
    status as i32
}

/// [`KeWaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitformultipleobjects).
/// `wait_type` is 0 to wait for all, 1 for any. More than three objects
/// need the caller's wait blocks; more than 64, or more than three
/// without, stops the system as on Windows.
///
/// # Safety
/// `object` points to `count` pointers to live dispatcher objects that
/// stay valid until this returns; `timeout` is null or points to a due
/// time; `wait_block_array` is null or has room for `count` wait blocks.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::wait_objects_as`")]
pub(crate) unsafe extern "C" fn KeWaitForMultipleObjects(
    count: u32,
    object: *const *mut c_void,
    wait_type: u32,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
    wait_block_array: *mut KWAIT_BLOCK,
) -> i32 {
    let count = count as usize;
    if !nk_kcore::wait::count_allowed(count, !wait_block_array.is_null()) {
        crate::debug::bugcheck(format_args!(
            "0x0000000C MAXIMUM_WAIT_OBJECTS_EXCEEDED: a wait on {count} objects"
        ));
    }
    let mut objects = [core::ptr::null_mut::<DISPATCHER_HEADER>(); MAXIMUM_WAIT_OBJECTS];
    let all = wait_type == u32::from(WAIT_ALL);
    for (index, slot) in objects.iter_mut().enumerate().take(count) {
        let elem = object.wrapping_add(index);
        // SAFETY: caller guarantees `object` points to `count` readable object pointers.
        *slot = unsafe { elem.read_unaligned() }.cast();
    }
    if all && nk_kcore::wait::repeated(&objects[..count]) {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `i64`.
        unsafe { timeout.read_unaligned() }
    });
    let blocks = if wait_block_array.is_null() {
        thread::CurrentThread::current().wait_block(0)
    } else {
        wait_block_array
    };
    // SAFETY: caller guarantees all `count` objects stay live and `blocks` has room for `count`.
    let status = unsafe {
        wait_objects_as(
            &objects[..count],
            all,
            timeout,
            blocks,
            PreviousMode::from_raw(wait_mode),
            alertable != 0,
        )
    };
    status as i32
}

/// Delay the current thread in `wait_mode` (alertable when `alertable` is true)
/// for `interval` (negative = relative 100 ns units from now, positive =
/// absolute system time). Returns `STATUS_SUCCESS` when the interval elapses,
/// or the alert/APC status if woken early.
pub(crate) fn delay_as(
    wait_mode: crate::syscall::capture::PreviousMode,
    alertable: bool,
    interval: i64,
) -> i32 {
    // SAFETY: no dispatcher object is waited on.
    let status = unsafe { wait_as(None, Some(interval), wait_mode, alertable) };
    if status == STATUS_TIMEOUT {
        STATUS_SUCCESS as i32
    } else {
        status as i32
    }
}

/// Non-alertable kernel-mode delay for `interval_100ns` (negative = relative
/// 100 ns units from now, positive = absolute system time).
#[inline]
pub(crate) fn delay(interval_100ns: i64) {
    let _ = delay_as(
        crate::syscall::capture::PreviousMode::Kernel,
        false,
        interval_100ns,
    );
}

/// [`KeDelayExecutionThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread).
/// An alertable delay ends early, with `STATUS_ALERTED`, when the
/// thread is alerted.
///
/// # Safety
/// `interval` points to a due time.
pub(crate) unsafe extern "C" fn KeDelayExecutionThread(
    wait_mode: i8,
    alertable: u8,
    interval: *const i64,
) -> i32 {
    // SAFETY: caller guarantees `interval` points to a readable `i64`.
    let due = unsafe { interval.read_unaligned() };
    delay_as(
        crate::syscall::capture::PreviousMode::from_raw(wait_mode),
        alertable != 0,
        due,
    )
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)] // Exercises the exported Ke*Event C ABI directly.
mod embedded_tests {
    use super::*;

    use super::super::{pcr, smp};
    use crate::test::Slot;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use nk_kcore::TIME_INCREMENT;

    static EVENT: Slot<KEVENT> = Slot::new();
    static REPLY: Slot<KEVENT> = Slot::new();
    static SEMAPHORE: Slot<KSEMAPHORE> = Slot::new();
    static WOKE: AtomicU32 = AtomicU32::new(0);
    static TAKEN: AtomicU64 = AtomicU64::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    static WRONG: AtomicU32 = AtomicU32::new(0);

    fn init_event(event: &Slot<KEVENT>, synchronization: bool, state: bool) {
        // SAFETY: static storage that nothing is waiting on.
        unsafe { KeInitializeEvent(event.ptr(), u32::from(synchronization), u8::from(state)) };
    }

    fn set(event: &Slot<KEVENT>) -> i32 {
        // SAFETY: a static, initialised event.
        unsafe { KeSetEvent(event.ptr(), 0, 0) }
    }

    /// Wait on a test event, the way a driver would call for it; `ms` is a
    /// time limit in milliseconds.
    fn wait_event(event: &Slot<KEVENT>, ms: Option<i64>) -> u32 {
        let due = ms.map(|ms| -ms * 10_000);
        // SAFETY: a static, initialised event.
        unsafe { wait(Some(event.ptr().cast()), due) }
    }

    fn delay_ms(ms: i64) {
        // SAFETY: no object is involved.
        unsafe { wait(None, Some(-ms * 10_000)) };
    }

    /// As [`thread::settle`], sleeping between looks instead of yielding,
    /// so that threads of any priority get the processor meanwhile.
    fn settle(threads: u32) {
        while thread::count() != threads {
            delay_ms(1);
        }
    }

    fn waiter(_: usize) {
        if wait_event(&EVENT, None) != STATUS_SUCCESS {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
        WOKE.fetch_add(1, Ordering::Release);
    }

    fn spawn(entry: thread::Entry, argument: usize, n: usize) -> Result<(), &'static str> {
        for _ in 0..n {
            thread::create(entry, argument, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        }
        Ok(())
    }

    /// Setting a notification event wakes every waiter and leaves it
    /// signalled until reset. Returns the threads woken.
    pub(crate) fn notification_test() -> Result<u32, &'static str> {
        let before = thread::count();
        init_event(&EVENT, false, false);
        WOKE.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        spawn(waiter, 0, 3)?;
        delay_ms(20);
        if WOKE.load(Ordering::Acquire) != 0 {
            return Err("a wait on an event that is not signalled returned");
        }
        if set(&EVENT) != 0 {
            return Err("setting an event that was not signalled reported it signalled");
        }
        settle(before);
        if WOKE.load(Ordering::Acquire) != 3 {
            return Err("setting a notification event did not wake all three waiters");
        }
        // SAFETY: `EVENT` is a static, initialized notification event.
        let state = unsafe { KeReadStateEvent(EVENT.ptr()) };
        let again = wait_event(&EVENT, None);
        // SAFETY: `EVENT` is a static, initialized notification event.
        let reset = unsafe { KeResetEvent(EVENT.ptr()) };
        if state != 1 || again != STATUS_SUCCESS || reset != 1 {
            return Err("a notification event did not stay signalled until reset");
        }
        if wait_event(&EVENT, Some(0)) != STATUS_TIMEOUT {
            return Err("a reset event is still signalled");
        }
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a wait returned the wrong status");
        }
        Ok(3)
    }

    /// Each setting of a synchronization event lets exactly one waiter
    /// through; with none waiting it stays set for the next. Returns the
    /// settings made.
    pub(crate) fn synchronization_test() -> Result<u32, &'static str> {
        let before = thread::count();
        init_event(&EVENT, true, false);
        WOKE.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        spawn(waiter, 0, 3)?;
        delay_ms(20);
        for expected in 1..=3 {
            if set(&EVENT) != 0 {
                return Err("a synchronization event with waiters was left signalled");
            }
            delay_ms(20);
            if WOKE.load(Ordering::Acquire) != expected {
                return Err(
                    "one setting of a synchronization event did not wake exactly one waiter",
                );
            }
        }
        settle(before);
        // Nobody waiting: it stays set, once, for whoever comes next.
        let (first, second) = (set(&EVENT), set(&EVENT));
        let (taken, gone) = (wait_event(&EVENT, Some(0)), wait_event(&EVENT, Some(0)));
        if (first, second) != (0, 1) || (taken, gone) != (STATUS_SUCCESS, STATUS_TIMEOUT) {
            return Err("a synchronization event set with no waiter was not taken exactly once");
        }
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a wait returned the wrong status");
        }
        Ok(5)
    }

    /// A wait with a time limit returns `STATUS_TIMEOUT`, never early; with
    /// no time at all it does not block, even at DISPATCH_LEVEL; and a wait
    /// that is satisfied in time leaves no timer behind to disturb the
    /// next. Returns the limits tried.
    pub(crate) fn timeout_test() -> Result<u32, &'static str> {
        fn set_soon(_: usize) {
            delay_ms(5);
            set(&EVENT);
        }
        fn wait_long_then_exit(_: usize) {
            // Satisfied at once, with ten seconds of time limit unused: the
            // thread must not take a pending timer to its grave.
            if wait_event(&REPLY, Some(10_000)) != STATUS_SUCCESS {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
        }
        let before = thread::count();
        init_event(&EVENT, true, false);
        let limits = [1, 16, 30];
        for &ms in &limits {
            let asked = time::interrupt_time();
            if wait_event(&EVENT, Some(ms)) != STATUS_TIMEOUT {
                return Err("a wait on an unsignalled event did not time out");
            }
            let waited = time::interrupt_time() - asked;
            let ms_u64 = ms.cast_unsigned();
            if waited < ms_u64 * 10_000 {
                return Err("a wait timed out early");
            }
            if waited > ms_u64 * 10_000 + 20 * TIME_INCREMENT {
                return Err("a wait timed out more than twenty ticks late");
            }
        }
        // A system time as the limit.
        let asked = time::interrupt_time();
        // SAFETY: a static, initialised event.
        let status = unsafe {
            wait(
                Some(EVENT.ptr().cast()),
                Some((time::system_time() + 200_000) as i64),
            )
        };
        if status != STATUS_TIMEOUT || time::interrupt_time() - asked < 200_000 {
            return Err("a wait until a system time did not last until then");
        }
        // No time: an answer at once, which is why it is allowed here.
        let old = irql::raise(irql::DISPATCH_LEVEL);
        let unsignalled = wait_event(&EVENT, Some(0));
        set(&EVENT);
        let signalled = wait_event(&EVENT, Some(0));
        irql::lower(old);
        if (unsignalled, signalled) != (STATUS_TIMEOUT, STATUS_SUCCESS) {
            return Err("a wait with no time did not just report the event's state");
        }
        // Satisfied well inside its limit; then the limit's time comes and
        // goes during another wait, which must run its own full length.
        thread::create(set_soon, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        let asked = time::interrupt_time();
        if wait_event(&EVENT, Some(50)) != STATUS_SUCCESS {
            return Err("an event set within the time limit did not satisfy the wait");
        }
        // Anything short of the limit: how soon the other thread runs is
        // the host's to say when it is busy.
        if time::interrupt_time() - asked >= 500_000 {
            return Err("a satisfied wait waited out its time limit anyway");
        }
        let asked = time::interrupt_time();
        if wait_event(&EVENT, Some(80)) != STATUS_TIMEOUT
            || time::interrupt_time() - asked < 800_000
        {
            return Err("an earlier wait's time limit cut a later wait short");
        }
        init_event(&REPLY, true, false);
        WRONG.store(0, Ordering::Relaxed);
        thread::create(
            wait_long_then_exit,
            0,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        delay_ms(5);
        set(&REPLY);
        settle(before);
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a wait with a long time limit was not satisfied by its event");
        }
        Ok(u32::try_from(limits.len()).unwrap_or(u32::MAX) + 1)
    }

    /// What is released to a semaphore is taken exactly once, by however
    /// many threads, and the count never passes its limit. Returns the
    /// units passed through.
    pub(crate) fn semaphore_test() -> Result<u64, &'static str> {
        fn taker(_: usize) {
            loop {
                // SAFETY: a static, initialised semaphore.
                if unsafe { wait(Some(SEMAPHORE.ptr().cast()), None) } != STATUS_SUCCESS {
                    WRONG.fetch_add(1, Ordering::Relaxed);
                }
                if STOP.load(Ordering::Acquire) {
                    return;
                }
                TAKEN.fetch_add(1, Ordering::AcqRel);
            }
        }
        const UNITS: u64 = 3000;
        const TAKERS: usize = 4;
        let before = thread::count();
        let sem = SEMAPHORE.ptr();
        // SAFETY: static storage, not waited on.
        unsafe { KeInitializeSemaphore(sem, 2, 64) };
        // SAFETY: `sem` is a static, initialized semaphore.
        let s1 = unsafe { wait(Some(sem.cast()), Some(0)) };
        // SAFETY: `sem` is a static, initialized semaphore.
        let s2 = unsafe { wait(Some(sem.cast()), Some(0)) };
        // SAFETY: `sem` is a static, initialized semaphore.
        let s3 = unsafe { wait(Some(sem.cast()), Some(0)) };
        let start = (s1, s2, s3);
        if start != (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_TIMEOUT) {
            return Err("a semaphore's starting count was not taken exactly that many times");
        }
        TAKEN.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        STOP.store(false, Ordering::Release);
        spawn(taker, 0, TAKERS)?;
        let mut released = 0;
        while released < UNITS {
            let n = (released % 3 + 1).min(UNITS - released);
            // Stay well under the limit: the takers may lag.
            // SAFETY: a static, initialised semaphore.
            while unsafe { KeReadStateSemaphore(sem) } > 32 {
                thread::yield_now();
            }
            let n_i32 = i32::try_from(n).unwrap_or(i32::MAX);
            // SAFETY: as above.
            unsafe { KeReleaseSemaphore(sem, 0, n_i32, 0) };
            released += n;
        }
        let deadline = time::interrupt_time() + 50_000_000;
        while TAKEN.load(Ordering::Acquire) < UNITS && time::interrupt_time() < deadline {
            delay_ms(1);
        }
        let taken = TAKEN.load(Ordering::Acquire);
        // SAFETY: as above.
        let left = unsafe { KeReadStateSemaphore(sem) };
        STOP.store(true, Ordering::Release);
        let takers_i32 = i32::try_from(TAKERS).unwrap_or(i32::MAX);
        // SAFETY: as above. One unit each to let the takers see the stop.
        unsafe { KeReleaseSemaphore(sem, 0, takers_i32, 0) };
        settle(before);
        if taken != UNITS || left != 0 {
            return Err("units released to a semaphore were lost or taken twice");
        }
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a wait returned the wrong status");
        }
        Ok(taken)
    }

    /// Two threads on different processors hand a turn back and forth
    /// through two events; every hand-over arrives. Returns the round
    /// trips.
    pub(crate) fn ping_pong_test() -> Result<u64, &'static str> {
        fn partner(_: usize) {
            loop {
                wait_event(&EVENT, None);
                if STOP.load(Ordering::Acquire) {
                    return;
                }
                TAKEN.fetch_add(1, Ordering::AcqRel);
                set(&REPLY);
            }
        }
        const ROUNDS: u64 = 10_000;
        let before = thread::count();
        init_event(&EVENT, true, false);
        init_event(&REPLY, true, false);
        TAKEN.store(0, Ordering::Relaxed);
        STOP.store(false, Ordering::Release);
        let other = smp::online_count() - 1;
        thread::create_on_cpu(partner, 0, thread::NORMAL_PRIORITY, other)?;
        let mut rounds = 0;
        let deadline = time::interrupt_time() + 100_000_000;
        while rounds < ROUNDS && time::interrupt_time() < deadline {
            set(&EVENT);
            if wait_event(&REPLY, Some(2000)) != STATUS_SUCCESS {
                return Err("a hand-over was lost: no reply in two seconds");
            }
            rounds += 1;
        }
        STOP.store(true, Ordering::Release);
        set(&EVENT);
        settle(before);
        if TAKEN.load(Ordering::Acquire) != rounds {
            return Err("the two sides disagree on how many turns were handed over");
        }
        if rounds < 100 {
            return Err("fewer than a hundred round trips in ten seconds");
        }
        Ok(rounds)
    }

    /// An event is set over and over while another thread waits for it over
    /// and over with short time limits, so that settings land before the
    /// wait, in the middle of going to sleep, during sleep, and against the
    /// time limit. Every setting that found the event unsignalled is taken
    /// by exactly one wait, or is still there at the end. Returns those
    /// settings.
    pub(crate) fn race_test() -> Result<u64, &'static str> {
        fn taker(_: usize) {
            while !STOP.load(Ordering::Acquire) {
                if wait_event(&EVENT, Some(1)) == STATUS_SUCCESS {
                    TAKEN.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        let before = thread::count();
        init_event(&EVENT, true, false);
        TAKEN.store(0, Ordering::Relaxed);
        STOP.store(false, Ordering::Release);
        let other = smp::online_count() - 1;
        thread::create_on_cpu(taker, 0, thread::NORMAL_PRIORITY, other)?;
        let mut effective = 0u64;
        let until = time::interrupt_time() + 5_000_000;
        let mut round = 0u64;
        while time::interrupt_time() < until {
            if set(&EVENT) == 0 {
                effective += 1;
            }
            round += 1;
            // Now and then let the time limit win.
            match round % 512 {
                0 => delay_ms(20),
                n if n % 7 == 0 => time::stall(n % 40),
                _ => {}
            }
            if pcr::current_processor() == other.trailing_zeros() {
                thread::yield_now();
            }
        }
        STOP.store(true, Ordering::Release);
        settle(before);
        // SAFETY: a static, initialised event.
        let left = u64::try_from(unsafe { KeReadStateEvent(EVENT.ptr()) }).unwrap_or(0);
        if TAKEN.load(Ordering::Acquire) + left != effective {
            return Err("settings of an event were lost or taken twice");
        }
        Ok(effective)
    }

    static NEVER: Slot<KEVENT> = Slot::new();
    static GO: Slot<KEVENT> = Slot::new();
    /// What the alerted threads' waits returned.
    static SAW: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

    /// An alertable wait on a test event, the way a driver would call for
    /// it; `ms` is a time limit in milliseconds.
    fn wait_alertable(event: &Slot<KEVENT>, mode: i8, ms: Option<i64>) -> u32 {
        let due = ms.map(|ms| -ms * 10_000);
        // SAFETY: a static, initialised event.
        unsafe {
            wait_as(
                Some(event.ptr().cast()),
                due,
                crate::syscall::capture::PreviousMode::from_raw(mode),
                true,
            )
        }
    }

    /// Alerts as drivers make and meet them: a thread in an alertable wait
    /// is woken with `STATUS_ALERTED`, once; a thread that is not keeps
    /// the alert for its next alertable wait, which it ends before the
    /// object or the time is looked at; waits that are not alertable never
    /// see one. Returns the waits made.
    pub(crate) fn alert_test() -> Result<u32, &'static str> {
        use crate::object::{handle, object};
        use crate::syscall::zw::ZwAlertThread;
        use nk_ntabi::status::{STATUS_INVALID_HANDLE, STATUS_OBJECT_TYPE_MISMATCH};
        const UNSEEN: u32 = 0xAAAA_AAAA;
        fn alerted_waiting(_: usize) {
            // Five seconds stand for "for ever": the test must not hang
            // when the alert does not arrive.
            SAW[0].store(wait_alertable(&NEVER, 0, Some(5_000)), Ordering::Release);
            SAW[1].store(wait_alertable(&NEVER, 0, Some(0)), Ordering::Release);
        }
        fn alerted_before(_: usize) {
            wait_event(&GO, Some(5_000));
            SAW[0].store(wait_alertable(&NEVER, 0, Some(0)), Ordering::Release);
        }
        let start = |entry: thread::Entry| -> Result<(*mut thread::Thread, u64), &'static str> {
            for saw in &SAW {
                saw.store(UNSEEN, Ordering::Release);
            }
            let new =
                thread::create_referenced(entry, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
            // SAFETY: a thread this test holds a reference to.
            match unsafe { handle::open(new.cast(), 0x001F_FFFF) } {
                Ok(opened) => Ok((new, opened)),
                Err(_) => Err("no memory for a handle"),
            }
        };
        // Ten seconds for a thread whose own waits end within five: a
        // thread an alert left asleep must fail the test, not hang it.
        let end = |(ended, opened): (*mut thread::Thread, u64)| {
            // SAFETY: `ended` is a thread this test holds a reference to.
            let status = unsafe { wait(Some(ended.cast()), Some(-100_000_000)) };
            // SAFETY: releasing the reference owned by this test.
            unsafe { object::dereference(ended.cast()) };
            handle::close(opened);
            status
        };
        let alert_me = || ZwAlertThread(nk_ntabi::ob::Handle::CURRENT_THREAD);
        let before = thread::count();
        init_event(&NEVER, false, false);
        init_event(&GO, false, false);

        // In an alertable wait: woken, and the alert is used up.
        let waiting = start(alerted_waiting)?;
        delay_ms(20);
        let asked = time::interrupt_time();
        let alerted_it = ZwAlertThread(nk_ntabi::ob::Handle::from_u64(waiting.1));
        let ended = end(waiting);
        let took = time::interrupt_time() - asked;
        let in_wait = [
            SAW[0].load(Ordering::Acquire),
            SAW[1].load(Ordering::Acquire),
        ];

        // In a wait that is not alertable: the wait goes on, and the alert
        // ends the thread's next alertable wait though that has no time.
        let later = start(alerted_before)?;
        delay_ms(20);
        let alerted_later = ZwAlertThread(nk_ntabi::ob::Handle::from_u64(later.1));
        delay_ms(20);
        // SAFETY: a thread this test holds a reference to.
        let still_waiting = unsafe { wait(Some(later.0.cast()), Some(0)) };
        set(&GO);
        let later_ended = end(later);
        let kept = SAW[0].load(Ordering::Acquire);

        // This thread, alerted by itself. A signalled event is not taken
        // by the wait the alert ends.
        init_event(&EVENT, true, true);
        let own = [
            alert_me().cast_unsigned(),
            wait_alertable(&EVENT, 0, Some(0)),
            wait_alertable(&EVENT, 0, Some(0)),
            wait_alertable(&EVENT, 0, Some(0)),
        ];
        // Two alerts are one; a wait that is not alertable sees none; a
        // kernel-mode alert ends a user-mode wait.
        let twice = [
            alert_me().cast_unsigned(),
            alert_me().cast_unsigned(),
            wait_event(&EVENT, Some(0)),
            wait_alertable(&EVENT, 1, Some(0)),
            wait_alertable(&EVENT, 1, Some(0)),
        ];
        // A delay and a wait on several objects are alertable waits too.
        let interval = -300_000i64;
        let objects = [EVENT.ptr().cast::<c_void>(), NEVER.ptr().cast::<c_void>()];
        let none = 0i64;
        let asked = time::interrupt_time();
        let a1 = alert_me().cast_unsigned();
        // SAFETY: `interval` is a live local `i64`.
        let d1 = unsafe { KeDelayExecutionThread(0, 1, &raw const interval) }.cast_unsigned();
        // SAFETY: `interval` is a live local `i64`.
        let d2 = unsafe { KeDelayExecutionThread(0, 1, &raw const interval) }.cast_unsigned();
        let a2 = alert_me().cast_unsigned();
        // SAFETY: `objects` holds two static, initialized events and `none` is a local `i64`.
        let m1 = unsafe {
            KeWaitForMultipleObjects(
                2,
                objects.as_ptr(),
                1,
                0,
                0,
                1,
                &raw const none,
                core::ptr::null_mut(),
            )
        }
        .cast_unsigned();
        let a3 = alert_me().cast_unsigned();
        // SAFETY: `objects` holds two static, initialized events and `none` is a local `i64`.
        let m2 = unsafe {
            KeWaitForMultipleObjects(
                2,
                objects.as_ptr(),
                0,
                0,
                0,
                1,
                &raw const none,
                core::ptr::null_mut(),
            )
        }
        .cast_unsigned();
        let others = [a1, d1, d2, a2, m1, a3, m2];
        let delayed = time::interrupt_time() - asked;
        // What is not a thread cannot be alerted, and user-APC wait interruption
        // must check ALERTABLE + USER_MODE atomically under the thread's ObjectLock.
        let body = object::create(&object::EVENT_TYPE, size_of::<KEVENT>()).ok_or("no memory")?;
        // SAFETY: `body` is a fresh `KEVENT` object owned by this test.
        unsafe { KeInitializeEvent(body.cast(), 0, 0) };
        // SAFETY: `body` is a referenced OB object.
        let opened = unsafe { handle::open(body, 0) };
        // SAFETY: releases our creation reference after `handle::open`.
        unsafe { object::dereference(body) };
        let opened = opened.map_err(|_| "no memory for a handle")?;
        let not_a_thread = ZwAlertThread(nk_ntabi::ob::Handle::from_u64(opened));
        handle::close(opened);

        /// Dummy normal routine so `KeInitializeApc` initializes a real `UserMode` APC.
        ///
        /// # Safety
        /// Never invoked in this test; removed via `KeRemoveQueueApc`.
        unsafe extern "C" fn dummy_user_apc(
            _: *mut core::ffi::c_void,
            _: *mut core::ffi::c_void,
            _: *mut core::ffi::c_void,
        ) {
        }
        let cur = thread::CurrentThread::current();
        let me = cur.ptr();
        let reg = cur.wait_register();
        #[expect(
            clippy::disallowed_methods,
            reason = "selftest initializes stack C ABI KAPC"
        )]
        // SAFETY: zeroed `KAPC` is valid uninitialized C ABI storage on the stack.
        let mut apc: nk_ntabi::ke::KAPC = unsafe { core::mem::zeroed() };
        // SAFETY: `apc` is live stack storage and `me` is the live running thread.
        unsafe {
            crate::kcore::apc::KeInitializeApc(
                &raw mut apc,
                me,
                0, // OriginalApcEnvironment
                None,
                None,
                Some(dummy_user_apc),
                nk_ntabi::io::USER_MODE,
                core::ptr::null_mut(),
            );
        }
        let old = irql::raise_to(irql::DISPATCH_LEVEL);
        // With an empty user APC queue, `interrupt_for_user_apc` must NOT
        // claim an alertable UserMode wait or mark user APCs pending.
        reg.begin();
        let _ = alertable_wait_begins(&cur, PreviousMode::User);
        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let empty_unclaimed = reg.status().is_none() && !crate::kcore::apc::user_pending();
        alertable_wait_over(&cur);
        reg.finish();

        // Queue a user APC while non-alertable, then verify `interrupt_for_user_apc`
        // ignores KernelMode alertable and non-alertable waits, claims a UserMode
        // alertable wait while the APC is queued, and stops claiming once removed.
        // SAFETY: `apc` was initialized above for `me` and is removed before frame exit.
        let inserted = unsafe {
            crate::kcore::apc::KeInsertQueueApc(
                &raw mut apc,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        } != 0;
        reg.begin();
        let _ = alertable_wait_begins(&cur, PreviousMode::Kernel);
        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let kern_alert_unclaimed = reg.status().is_none();
        alertable_wait_over(&cur);

        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let non_alert_unclaimed = reg.status().is_none();

        // If another waker already claimed the wait register before
        // `alertable_wait_over`, `interrupt_for_user_apc` loses the claim
        // race and must NOT spuriously set `UserApcPendingAll`.
        let _ = alertable_wait_begins(&cur, PreviousMode::User);
        let _ = reg.claim_self(0);
        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let lost_race_not_pending = !crate::kcore::apc::user_pending();
        alertable_wait_over(&cur);
        reg.finish();

        reg.begin();
        let _ = alertable_wait_begins(&cur, PreviousMode::User);
        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let user_alert_claimed = reg.status() == Some(nk_ntabi::status::STATUS_USER_APC as u32)
            && crate::kcore::apc::user_pending();
        alertable_wait_over(&cur);
        reg.finish();

        // Remove the queued user APC and clear pending; a subsequent
        // `interrupt_for_user_apc` (e.g. a late handoff after removal) must
        // NOT interrupt a new alertable UserMode wait.
        // SAFETY: `apc` was initialized and queued for `me` above.
        let removed = unsafe { crate::kcore::apc::KeRemoveQueueApc(&raw mut apc) } != 0;
        drop(old);
        let _ = crate::kcore::apc::pop_user_apc();
        let old2 = irql::raise_to(irql::DISPATCH_LEVEL);
        reg.begin();
        let _ = alertable_wait_begins(&cur, PreviousMode::User);
        // SAFETY: `me` is the live running thread with no locks held.
        let _ = unsafe { interrupt_for_user_apc(me) };
        let removed_unclaimed = reg.status().is_none() && !crate::kcore::apc::user_pending();
        alertable_wait_over(&cur);
        reg.finish();
        drop(old2);
        // Clear pending if anything lingered before returning.
        let _ = crate::kcore::apc::pop_user_apc();
        let user_apc_ok = inserted
            && removed
            && empty_unclaimed
            && kern_alert_unclaimed
            && non_alert_unclaimed
            && lost_race_not_pending
            && user_alert_claimed
            && removed_unclaimed;
        let no_handle = ZwAlertThread(nk_ntabi::ob::Handle::NULL);

        // Bounded: a thread an alert should have woken may never end, and
        // the checks below then say why.
        let settled = thread::settle_within(before, 100_000_000);
        if alerted_it != 0 || ended != STATUS_SUCCESS || in_wait[0] != STATUS_ALERTED {
            return Err("an alert did not end an alertable wait with STATUS_ALERTED");
        }
        if took > 20_000_000 {
            return Err("an alerted wait went on to its time limit");
        }
        if in_wait[1] != STATUS_TIMEOUT {
            return Err("an alert was not used up by the wait it ended");
        }
        if alerted_later != 0 || still_waiting != STATUS_TIMEOUT || later_ended != STATUS_SUCCESS {
            return Err("an alert disturbed a wait that is not alertable");
        }
        if kept != STATUS_ALERTED {
            return Err(
                "an alert was not kept for the next alertable wait, ahead of its time limit",
            );
        }
        if own != [0, STATUS_ALERTED, STATUS_SUCCESS, STATUS_TIMEOUT] {
            return Err("an alerted wait took its object, or the alert was not looked at first");
        }
        if twice != [0, 0, STATUS_TIMEOUT, STATUS_ALERTED, STATUS_TIMEOUT] {
            return Err("two alerts were not one, or a wait saw an alert it should not");
        }
        if others != [0, STATUS_ALERTED, 0, 0, STATUS_ALERTED, 0, STATUS_ALERTED]
            || !(300_000..3_000_000).contains(&delayed)
        {
            return Err("a delay or a wait on several objects was not alertable");
        }
        if not_a_thread != STATUS_OBJECT_TYPE_MISMATCH || no_handle != STATUS_INVALID_HANDLE {
            return Err("something that is not a thread was alerted");
        }
        if !settled {
            return Err("a thread the test started did not end");
        }
        if !user_apc_ok {
            return Err("interrupt_for_user_apc did not honor ALERTABLE and USER_MODE");
        }
        Ok(19)
    }

    /// Alerts race with the event a thread waits for and with its time
    /// limit, on every processor: each alert that took ends exactly one
    /// wait, and no setting of the event is lost to one. Returns the
    /// alerts that took.
    pub(crate) fn alert_race_test() -> Result<u64, &'static str> {
        use crate::object::object;
        static ALERTS: AtomicU64 = AtomicU64::new(0);
        static SIGNALS: AtomicU64 = AtomicU64::new(0);
        static SETS: AtomicU64 = AtomicU64::new(0);
        static SETTER_STOP: AtomicBool = AtomicBool::new(false);
        fn count(status: u32) {
            match status {
                STATUS_ALERTED => ALERTS.fetch_add(1, Ordering::Relaxed),
                STATUS_SUCCESS => SIGNALS.fetch_add(1, Ordering::Relaxed),
                STATUS_TIMEOUT => 0,
                _ => u64::from(WRONG.fetch_add(1, Ordering::Relaxed)),
            };
        }
        fn waiter(_: usize) {
            while !STOP.load(Ordering::Acquire) {
                count(wait_alertable(&EVENT, 0, Some(1)));
            }
            // What is still there for it: the last setting, the last alert.
            loop {
                let status = wait_alertable(&EVENT, 0, Some(0));
                count(status);
                if status == STATUS_TIMEOUT {
                    break;
                }
            }
        }
        fn setter(_: usize) {
            while !SETTER_STOP.load(Ordering::Acquire) {
                if set(&EVENT) == 0 {
                    SETS.fetch_add(1, Ordering::Relaxed);
                }
                thread::yield_now();
            }
        }
        let before = thread::count();
        init_event(&EVENT, true, false);
        STOP.store(false, Ordering::Release);
        SETTER_STOP.store(false, Ordering::Release);
        for counter in [&ALERTS, &SIGNALS, &SETS] {
            counter.store(0, Ordering::Relaxed);
        }
        WRONG.store(0, Ordering::Relaxed);
        let target =
            thread::create_referenced(waiter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        let helper =
            thread::create_referenced(setter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        let mut took = 0u64;
        let until = time::interrupt_time() + 8_000_000;
        while time::interrupt_time() < until {
            for _ in 0..50 {
                // SAFETY: a thread this test holds a reference to.
                if !unsafe { alert(target, crate::syscall::capture::PreviousMode::Kernel) } {
                    took += 1;
                }
                core::hint::spin_loop();
            }
            thread::yield_now();
        }
        // Stop `setter` and wait for it to exit BEFORE stopping `waiter`, so
        // `setter` cannot signal `EVENT` after `waiter`'s final non-blocking
        // drain returns `STATUS_TIMEOUT`.
        SETTER_STOP.store(true, Ordering::Release);
        // SAFETY: `helper` is a referenced thread owned by this test.
        unsafe { wait(Some(helper.cast()), None) };
        STOP.store(true, Ordering::Release);
        // SAFETY: `target` is a referenced thread owned by this test.
        unsafe { wait(Some(target.cast()), None) };
        // SAFETY: releasing the test's reference to `helper`.
        unsafe { object::dereference(helper.cast()) };
        // SAFETY: releasing the test's reference to `target`.
        unsafe { object::dereference(target.cast()) };
        settle(before);
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a wait returned a status that is none of its three");
        }
        if ALERTS.load(Ordering::Relaxed) != took {
            return Err("alerts that took and waits they ended do not match");
        }
        if SIGNALS.load(Ordering::Relaxed) != SETS.load(Ordering::Relaxed) {
            return Err("a setting of the event was lost or taken twice among the alerts");
        }
        if took == 0 || SETS.load(Ordering::Relaxed) == 0 {
            return Err("the race was not run");
        }
        Ok(took)
    }

    /// A delay lasts at least as long as asked. Returns the delays tried.
    pub(crate) fn delay_test() -> Result<u32, &'static str> {
        let delays = [1, 20, 33];
        for &ms in &delays {
            let asked = time::interrupt_time();
            let interval = -ms * 10_000i64;
            // SAFETY: the interval is a local.
            let status = unsafe { KeDelayExecutionThread(0, 0, &raw const interval) };
            let waited = time::interrupt_time() - asked;
            let ms_u64 = ms.cast_unsigned();
            if status != 0 || waited < ms_u64 * 10_000 {
                return Err("a delay returned early");
            }
            if waited > ms_u64 * 10_000 + 20 * TIME_INCREMENT {
                return Err("a delay lasted more than twenty ticks too long");
            }
        }
        // No time at all is not a wait.
        delay_ms(0);
        Ok(u32::try_from(delays.len()).unwrap_or(u32::MAX))
    }

    /// A wait that must block, at DISPATCH_LEVEL. The system must stop.
    pub(crate) fn blocked_at_dispatch_test() {
        init_event(&EVENT, true, false);
        let _old = irql::raise(irql::DISPATCH_LEVEL);
        wait_event(&EVENT, None);
    }

    /// A wait that must block, in a DPC routine. The system must stop. With
    /// `lowered` the routine first lowers the IRQL, so the wait is allowed
    /// to begin: then the thread switch itself must stop the system.
    pub(crate) fn blocked_in_dpc_test(lowered: bool) {
        /// # Safety
        /// Called as a DPC routine; it dereferences none of its arguments.
        unsafe extern "C" fn routine(
            _: *mut nk_ntabi::ke::KDPC,
            lowered: *mut c_void,
            _: *mut c_void,
            _: *mut c_void,
        ) {
            if !lowered.is_null() {
                // SAFETY: negative test intentionally drops IRQL inside a DPC to
                // verify the dispatcher still catches blocking in a DPC.
                unsafe { arch::set_irql(irql::PASSIVE_LEVEL) };
            }
            wait_event(&EVENT, None);
        }
        static DPC: Slot<nk_ntabi::ke::KDPC> = Slot::new();
        init_event(&EVENT, true, false);
        // SAFETY: static storage for a `KDPC`, not queued.
        unsafe {
            dpc::KeInitializeDpc(
                DPC.ptr(),
                Some(routine),
                core::ptr::without_provenance_mut(usize::from(lowered)),
            );
        }
        // SAFETY: `DPC` was just initialized above.
        unsafe { dpc::KeInsertQueueDpc(DPC.ptr(), core::ptr::null_mut(), core::ptr::null_mut()) };
    }

    static EVENTS: [Slot<KEVENT>; 4] = [const { Slot::new() }; 4];

    /// The test events' states as bits, event 0 lowest.
    fn states() -> u32 {
        let mut bits = 0;
        for (index, event) in EVENTS.iter().enumerate() {
            // SAFETY: static, initialised events.
            if unsafe { KeReadStateEvent(event.ptr()) } != 0 {
                bits |= 1 << index;
            }
        }
        bits
    }

    fn set_event(index: usize) -> i32 {
        set(&EVENTS[index])
    }

    /// Wait on the first `count` test events, as a driver would call for
    /// it, with wait blocks of the caller's own; `ms` is a time limit.
    fn wait_events(count: usize, all: bool, ms: Option<i64>) -> u32 {
        let objects: [*mut c_void; 4] = core::array::from_fn(|i| EVENTS[i].ptr().cast());
        // A driver's wait blocks are whatever was on its stack. Fill them
        // with the worst case: every byte says "linked", every pointer is
        // wild. The kernel must look only at blocks it linked itself.
        let mut blocks = MaybeUninit::<[KWAIT_BLOCK; 4]>::uninit();
        // SAFETY: plain bytes into local storage.
        unsafe {
            blocks.as_mut_ptr().cast::<u8>().write_bytes(
                nk_ntabi::ke::WAIT_BLOCK_ACTIVE,
                size_of::<[KWAIT_BLOCK; 4]>(),
            );
        }
        let due = ms.map(|ms| -ms * 10_000);
        let timeout = due.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
        let count_u32 = u32::try_from(count).unwrap_or(u32::MAX);
        // SAFETY: static, initialised events; the due time and the blocks
        // are locals that outlive the call.
        unsafe {
            KeWaitForMultipleObjects(
                count_u32,
                objects.as_ptr(),
                u32::from(!all),
                0,
                0,
                0,
                timeout,
                blocks.as_mut_ptr().cast(),
            )
        }
        .cast_unsigned()
    }

    fn init_events() {
        for event in &EVENTS {
            init_event(event, true, false);
        }
    }

    /// A wait for any of several objects reports the first that is
    /// signalled, in the order given, and takes only that one.
    pub(crate) fn any_test() -> Result<(), &'static str> {
        init_events();
        if wait_events(3, false, Some(0)) != STATUS_TIMEOUT {
            return Err("a wait for any of three unsignalled events did not time out");
        }
        set_event(1);
        if (wait_events(3, false, Some(0)), states()) != (1, 0) {
            return Err("a wait for any did not report and take the one signalled event");
        }
        set_event(2);
        set_event(0);
        if (wait_events(3, false, Some(0)), states()) != (0, 0b100) {
            return Err(
                "a wait for any did not take the first signalled event and leave the other",
            );
        }
        // The built-in blocks serve up to three objects.
        let objects: [*mut c_void; 3] = core::array::from_fn(|i| EVENTS[i].ptr().cast());
        let none = 0i64;
        // SAFETY: static, initialised events; the due time is a local.
        let status = unsafe {
            KeWaitForMultipleObjects(
                3,
                objects.as_ptr(),
                1,
                0,
                0,
                0,
                &raw const none,
                core::ptr::null_mut(),
            )
        };
        if (status, states()) != (2, 0) {
            return Err("a wait for any with the thread's own wait blocks went wrong");
        }
        Ok(())
    }

    /// A wait for all of several objects takes all of them or none.
    pub(crate) fn all_test() -> Result<(), &'static str> {
        init_events();
        set_event(2);
        if (wait_events(3, true, Some(0)), states()) != (STATUS_TIMEOUT, 0b100) {
            return Err("a wait for all took an object though not all were signalled");
        }
        if (wait_events(3, true, Some(20)), states()) != (STATUS_TIMEOUT, 0b100) {
            return Err("a wait for all that timed out took an object");
        }
        set_event(0);
        set_event(1);
        if (wait_events(3, true, Some(0)), states()) != (STATUS_SUCCESS, 0) {
            return Err("a wait for all did not take all three signalled events");
        }
        // The same object twice can never be had twice at once.
        let twice: [*mut c_void; 2] = [EVENTS[0].ptr().cast(); 2];
        let none = 0i64;
        // SAFETY: a static, initialised event; the due time is a local.
        let status = unsafe {
            KeWaitForMultipleObjects(
                2,
                twice.as_ptr(),
                0,
                0,
                0,
                0,
                &raw const none,
                core::ptr::null_mut(),
            )
        };
        if status != nk_ntabi::status::STATUS_INVALID_PARAMETER {
            return Err("a wait for all of the same object twice was not refused");
        }
        // If an APC/alert wins the WaitRegister before WaitAll claims it,
        // WaitAll must not consume any of the waited objects.
        init_events();
        set_event(0);
        set_event(1);
        let reg = nk_kcore::WaitRegister::new();
        reg.begin();
        let _ = reg.claim_self(STATUS_KERNEL_APC);
        let objs: [*mut DISPATCHER_HEADER; 2] = [EVENTS[0].ptr().cast(), EVENTS[1].ptr().cast()];
        let mut order = [0usize, 1usize];
        if objs[1].addr() < objs[0].addr() {
            order.swap(0, 1);
        }
        let mut locks = [None, None];
        // SAFETY: static initialized event locked first in ascending address order.
        locks[order[0]] = Some(unsafe { ObjectLock::take_sorted(objs[order[0]]) });
        // SAFETY: static initialized event locked second in ascending address order.
        locks[order[1]] = Some(unsafe { ObjectLock::take_sorted(objs[order[1]]) });
        // SAFETY: both objects are locked and signaled, and `thread::current()` is live.
        unsafe { satisfy_wait_all(&reg, &locks, thread::current()) };
        drop(locks[order[1]].take());
        drop(locks[order[0]].take());
        if states() != 0b11 {
            return Err("wait for all consumed objects after losing the wait register");
        }
        // Exercise pinned `EventSlot` and `Event::try_boxed`.
        let mut slot = core::pin::pin!(super::EventSlot::new());
        let ev = slot.as_mut().init(super::EventKind::Synchronization, false);
        if ev.set() != 0 || ev.wait(Some(0)) != 0 || ev.wait(Some(0)) != STATUS_TIMEOUT {
            return Err("EventSlot synchronization wait failed");
        }
        let boxed = super::Event::try_boxed(super::EventKind::Notification, true)
            .map_err(|_| "Event::try_boxed failed")?;
        if boxed.as_ref().wait(Some(0)) != 0 || boxed.as_ref().set() != 1 {
            return Err("Event::try_boxed notification wait failed");
        }
        Ok(())
    }

    /// Blocking waits on four objects: a wait for any returns when another
    /// thread sets one; a wait for all only when all four have been set,
    /// one after another; and a wait for all that runs out of time leaves
    /// what was set. Returns the waits made.
    pub(crate) fn blocking_many_test() -> Result<u32, &'static str> {
        /// Set `count` events from `first` up, 15 ms apart.
        fn setter(packed: usize) {
            let (first, count) = (packed >> 8, packed & 0xFF);
            for index in first..first + count {
                delay_ms(15);
                set_event(index);
            }
        }
        let before = thread::count();
        init_events();
        thread::create(
            setter,
            3 << 8 | 1,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        if (wait_events(4, false, None), states()) != (3, 0) {
            return Err("a blocking wait for any did not report the event another thread set");
        }
        settle(before);
        let started = time::interrupt_time();
        thread::create(setter, 4, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        if (wait_events(4, true, None), states()) != (STATUS_SUCCESS, 0) {
            return Err("a blocking wait for all did not take all four events");
        }
        if time::interrupt_time() - started < 600_000 {
            return Err("a wait for all returned before the last object was set");
        }
        settle(before);
        // Three of four set, and time runs out.
        thread::create(setter, 3, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        if wait_events(4, true, Some(120)) != STATUS_TIMEOUT {
            return Err("a wait for all succeeded with one object never set");
        }
        settle(before);
        if states() != 0b0111 {
            return Err("a wait for all that timed out took objects");
        }
        Ok(3)
    }

    /// Two threads each wait for both of two events, over and over, while a
    /// third sets the events. A wait for all takes one setting of each or
    /// neither: at the end every setting that found its event unsignalled
    /// is accounted for, per event. Returns the waits that succeeded.
    pub(crate) fn all_race_test() -> Result<u64, &'static str> {
        fn taker(_: usize) {
            while !STOP.load(Ordering::Acquire) {
                if wait_events(2, true, Some(1)) == STATUS_SUCCESS {
                    TAKEN.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        let before = thread::count();
        init_events();
        TAKEN.store(0, Ordering::Relaxed);
        STOP.store(false, Ordering::Release);
        spawn(taker, 0, 2)?;
        let mut effective = [0u64; 2];
        let until = time::interrupt_time() + 5_000_000;
        let mut round = 0usize;
        while time::interrupt_time() < until {
            let which = round % 2;
            if set_event(which) == 0 {
                effective[which] += 1;
            }
            round += 1;
            match round % 512 {
                0 => delay_ms(20),
                n if n % 5 == 0 => time::stall((n % 30) as u64),
                _ => {}
            }
            if round % 64 == 0 {
                thread::yield_now();
            }
        }
        STOP.store(true, Ordering::Release);
        settle(before);
        let taken = TAKEN.load(Ordering::Acquire);
        let left = states();
        for (which, &set) in effective.iter().enumerate() {
            if taken + u64::from(left >> which & 1) != set {
                return Err("a wait for all took one event without the other");
            }
        }
        Ok(taken)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
