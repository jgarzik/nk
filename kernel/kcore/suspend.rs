//! Suspending threads, and reading and changing the registers a thread has
//! in user mode.
//!
//! Both are done by the thread they are done to. A suspended thread waits in
//! a normal kernel APC, so it stops where Windows stops it: at once in user
//! mode and in a wait, and after the critical region it is in. A context is
//! read or changed by a special kernel APC, which a suspended thread still
//! runs, on the frame the thread entered the kernel with.
//!
//! Nothing may touch the user frame while the entry code itself is rewriting
//! it ([`hold_frame`]). A request that arrives then waits until the thread
//! lets the frame go, and a suspension until it is about to return to user
//! mode ([`before_user`]). A thread that holds one of NK's passive locks is
//! in a critical or guarded region, where no normal kernel APC runs.

use super::PreviousMode;
use super::{apc, irql, thread, wait};
use crate::arch;
use crate::arch::seh::Context;
use crate::lib::kcore::OwnerCell;
use crate::memory::pool::PoolBox;
use crate::object::object::Opaque;
use core::cell::Cell;
use core::ffi::c_void;
use nk_ntabi::driver_fn::DriverFn;
use nk_ntabi::ke::{KAPC, KEVENT, PKNORMAL_ROUTINE};
use nk_ntabi::pcr::APC_LEVEL;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use thread::{CurrentThread, Thread};

/// The most often a thread can be suspended (`MAXIMUM_SUSPEND_COUNT`).
pub(super) const MAXIMUM_SUSPEND_COUNT: u32 = 127;

/// Pool tag of a context request.
const TAG_CONTEXT: u32 = u32::from_le_bytes(*b"CtxR");

/// What a thread keeps for being suspended and for its user context, beside
/// its APC and event ([`apc_of`], [`resumed`]).
pub(super) struct Stops {
    /// The thread was suspended where it must not stop.
    deferred: OwnerCell<bool, CurrentThread>,
    /// How many [`FrameHold`]s the thread has.
    held: OwnerCell<u8, CurrentThread>,
    /// The user frame was changed since the entry it is from: a system call
    /// then returns with all of it, not only what a call preserves.
    changed: OwnerCell<bool, CurrentThread>,
    /// The requests that arrived while the frame was held.
    waiting: OwnerCell<*const Request, CurrentThread>,
    /// Where the thread's user-mode registers are ([`UserFrame`]).
    user_frame: OwnerCell<UserFrame, CurrentThread>,
}

/// Where the registers are that a thread has in user mode.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct UserFrame(u64);

/// [`UserFrame`], taken apart.
pub(crate) enum UserFrameKind {
    /// Nowhere: the thread did not come to where it enters user mode
    /// ([`before_first_entry`]), as a system thread never does, or it ended.
    None,
    /// In the frame of its system call (`KTHREAD.TrapFrame`), if any.
    SystemCall,
    /// In the frame of a trap from user mode, at this kernel address.
    Trap(u64),
    /// The thread was not in user mode yet: they are in the context it will
    /// start with, at this user address.
    Start(u64),
}

impl UserFrame {
    /// Until [`before_first_entry`].
    const NOT_YET: Self = Self(0);
    pub(crate) const SYSTEM_CALL: Self = Self(1);
    /// The thread is ending.
    const NO_MORE: Self = Self(2);

    /// The frame of a trap from user mode, on the thread's kernel stack.
    pub(crate) fn trap<T>(frame: *mut T) -> Self {
        Self(frame.expose_provenance() as u64)
    }

    pub(crate) fn kind(self) -> UserFrameKind {
        match self.0 {
            0 | 2 => UserFrameKind::None,
            1 => UserFrameKind::SystemCall,
            // Kernel addresses are the upper half.
            at if at >> 63 != 0 => UserFrameKind::Trap(at),
            at => UserFrameKind::Start(at),
        }
    }
}

impl Stops {
    pub(super) const fn new() -> Self {
        Self {
            deferred: OwnerCell::new(false),
            held: OwnerCell::new(0),
            changed: OwnerCell::new(false),
            waiting: OwnerCell::new(core::ptr::null()),
            user_frame: OwnerCell::new(UserFrame::NOT_YET),
        }
    }
}

/// The APC that stops `thread`, `KTHREAD.SchedulerApc`.
fn apc_of(thread: *mut Thread) -> *mut KAPC {
    thread::object_field!(thread, thread_layout::SCHEDULER_APC, KAPC)
}

/// `KTHREAD.SuspendEvent`. It is set each time the suspend count falls to
/// zero, and when a wait on it is over; the suspended thread, the only one to
/// wait on it, looks at the count again.
fn resumed(thread: &Thread) -> core::pin::Pin<&wait::Event> {
    let event = thread::object_field!(
        core::ptr::from_ref(thread).cast_mut(),
        thread_layout::SUSPEND_EVENT,
        Opaque<KEVENT>
    );
    // SAFETY: a field of the thread, initialized in place with it, and
    // reached only through `Opaque`.
    wait::event_of(unsafe { &*event })
}

/// Make ready what `thread` is suspended with.
///
/// # Safety
/// `thread` is being created and not yet published.
pub(super) unsafe fn init_thread(thread: *mut Thread) {
    // SAFETY: a field of the thread, which nothing else knows yet.
    unsafe {
        wait::init_event_raw(
            thread::object_field!(thread, thread_layout::SUSPEND_EVENT, KEVENT),
            wait::EventKind::Synchronization,
            false,
        );
    }
    // SAFETY: as above.
    unsafe {
        apc::initialize_apc(
            apc_of(thread),
            thread,
            u32::from(nk_ntabi::ke::apc_environment::ORIGINAL),
            Some(suspend_kernel_routine),
            None,
            Some(suspend_normal_routine),
            PreviousMode::Kernel,
            core::ptr::null_mut(),
        );
    }
}

/// Run `f` on the running thread's own record, interrupts off.
fn mine<R>(f: impl FnOnce(&Stops, &arch::InterruptsOff) -> R) -> R {
    let me = CurrentThread::running_any_context();
    let irq = arch::InterruptsOff::new();
    f(me.thread().stops(), &irq)
}

/// Queue the APC that stops `target`, whose suspend count left zero.
pub(super) fn stop(target: &Thread) {
    // SAFETY: the APC was initialized with the thread, whose reference the
    // caller holds. It is queued once however often this is called, and an
    // exiting thread takes it off its queue.
    unsafe {
        apc::insert_queue_apc(
            apc_of(core::ptr::from_ref(target).cast_mut()),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        );
    }
}

/// Have `target` look at its suspend count, which fell to zero.
pub(super) fn go(target: &Thread) {
    resumed(target).set();
}

/// The suspend APC's kernel routine: call off the normal routine, which
/// waits, where the thread must not.
///
/// # Safety
/// Called by APC delivery, with its arguments.
unsafe extern "C" fn suspend_kernel_routine(
    _apc: *mut KAPC,
    normal: *mut DriverFn<PKNORMAL_ROUTINE>,
    _context: *mut *mut c_void,
    _argument1: *mut *mut c_void,
    _argument2: *mut *mut c_void,
) {
    if out_of_reach() {
        mine(|stops, irq| stops.deferred.set(irq, true));
        // SAFETY: `normal` is delivery's own copy of the routine.
        unsafe { normal.write(DriverFn::NULL) };
    }
}

/// The suspend APC's normal routine.
///
/// # Safety
/// Called by APC delivery.
unsafe extern "C" fn suspend_normal_routine(
    _context: *mut c_void,
    _argument1: *mut c_void,
    _argument2: *mut c_void,
) {
    stay_suspended();
}

/// Wait until the running thread's suspend count is zero, or it is to end.
fn stay_suspended() {
    let me = CurrentThread::current();
    assert!(
        thread::passive_ranks_depth() == 0,
        "suspended with a passive lock held"
    );
    while me.thread().suspend_count() != 0 && !me.is_terminating() {
        // A user-mode wait is one that termination ends.
        resumed(me.thread()).wait_as(None, PreviousMode::User, false);
    }
    // The suspend APC may have run this inside the wait of another call, on
    // the way back to user mode, and taken the signal meant for both. Left
    // set, the event has the outer one look at the count again; a later
    // suspension only looks once more than it had to.
    resumed(me.thread()).set();
}

/// Before the thread first enters user mode, with the context at `context`
/// in its user memory: wait out a creation that asked for it suspended.
pub(crate) fn before_first_entry(context: u64) {
    answer_waiting(true, |stops, irq| {
        stops.user_frame.set(irq, UserFrame(context));
        stops.deferred.set(irq, false);
    });
    stay_suspended();
}

/// Whether the running thread's user-mode registers are not to be touched
/// now: it holds them, or it is a user thread still on its way to them.
fn out_of_reach() -> bool {
    let user_thread = !CurrentThread::running_any_context()
        .thread()
        .is_system_thread();
    mine(|stops, irq| {
        stops.held.get(irq) != 0 || (user_thread && stops.user_frame.get(irq) == UserFrame::NOT_YET)
    })
}

/// Whether the running thread has something to do in [`before_user`].
pub(crate) fn wants_stop() -> bool {
    mine(|stops, irq| stops.deferred.get(irq))
}

/// What is left to do before the running thread returns to user mode: to
/// stop, if it was suspended where it could not, and to have `deliver` point
/// the user frame at a user APC. Interrupts are on, and the frame is not
/// held.
pub(crate) fn before_user(deliver: impl FnOnce()) {
    let settle = || {
        while mine(|stops, irq| stops.deferred.replace(irq, false)) {
            stay_suspended();
        }
    };
    settle();
    if !CurrentThread::current().is_terminating() && apc::user_pending() {
        {
            let _frame = hold_frame();
            deliver();
        }
        settle();
    }
}

/// While this lives, the running thread's user frame is its own to change:
/// contexts are not read or set, and the thread does not stop, since a
/// context could then not be read until it is resumed.
#[must_use]
pub(crate) struct FrameHold {
    /// Whether the frame is still a user frame when the hold ends.
    good: bool,
    _not_send: core::marker::PhantomData<*mut ()>,
}

pub(crate) fn hold_frame() -> FrameHold {
    mine(|stops, irq| stops.held.update(irq, |held| held + 1));
    FrameHold {
        good: true,
        _not_send: core::marker::PhantomData,
    }
}

impl FrameHold {
    /// End the hold on a frame that no longer has the user registers: what
    /// waits for them is refused.
    pub(crate) fn abandon(mut self) {
        self.good = false;
    }
}

impl Drop for FrameHold {
    fn drop(&mut self) {
        answer_waiting(self.good, |stops, irq| {
            stops.held.update(irq, |held| held - 1);
        });
    }
}

/// Make the user frame reachable again with `change`, and if it is, do the
/// requests that waited for it, or without a `good` frame refuse them.
fn answer_waiting(good: bool, change: impl FnOnce(&Stops, &arch::InterruptsOff)) {
    // Raise to `APC_LEVEL` BEFORE making the frame reachable and detaching
    // `stops.waiting`, so no suspend or context APC can run in between and
    // freeze this thread while detached requests sit unanswered on our stack.
    let _level = irql::raise_to(APC_LEVEL);
    let (waiting, were_enabled) = {
        let me = CurrentThread::running_any_context();
        let irq = arch::InterruptsOff::new();
        let were_enabled = irq.were_enabled();
        let stops = me.thread().stops();
        change(stops, &irq);
        let waiting = if stops.held.get(&irq) == 0 {
            stops.waiting.replace(&irq, core::ptr::null())
        } else {
            core::ptr::null()
        };
        (waiting, were_enabled)
    };
    if waiting.is_null() {
        return;
    }
    // `answer_all` acquires dispatcher `ObjectLock` and ready-queue spinlocks,
    // which must never spin with hardware interrupts disabled (SMP IPI deadlock).
    // `_level` holds `APC_LEVEL` across `with_interrupts_enabled`, blocking new
    // APCs while keeping `DISPATCH` / `IPI` interrupts serviceable.
    if were_enabled {
        // SAFETY: the list was taken; every request on it is still waited for.
        unsafe { answer_all(waiting, good) };
    } else {
        arch::with_interrupts_enabled(|| {
            // SAFETY: the list was taken; every request on it is still waited for.
            unsafe { answer_all(waiting, good) };
        });
    }
}

/// What was recorded for the entry into the kernel around this one.
#[must_use]
pub(crate) struct Outer {
    frame: UserFrame,
    changed: bool,
}

/// Record where the running thread's user-mode registers are, from its entry
/// into the kernel. Interrupts are off from the entry to this call, and from
/// [`leave_kernel`] to the return.
pub(crate) fn enter_kernel(frame: UserFrame) -> Outer {
    mine(|stops, irq| Outer {
        frame: stops.user_frame.replace(irq, frame),
        changed: stops.changed.replace(irq, false),
    })
}

/// The entry is over: put back what was recorded for the one around it.
/// Returns whether the context was set since: a system call then returns
/// with its whole frame.
pub(crate) fn leave_kernel(outer: Outer) -> bool {
    mine(|stops, irq| {
        stops.user_frame.set(irq, outer.frame);
        stops.changed.replace(irq, outer.changed)
    })
}

/// Where the running thread's user-mode registers are.
pub(crate) fn user_frame() -> UserFrameKind {
    mine(|stops, irq| stops.user_frame.get(irq)).kind()
}

/// The running thread is ending, and has no user frame any more.
pub(super) fn on_thread_exit() {
    CurrentThread::current().thread().clear_suspend_count();
    answer_waiting(false, |stops, irq| {
        stops.user_frame.set(irq, UserFrame::NO_MORE);
        stops.held.set(irq, 0);
    });
}

#[derive(Clone, Copy)]
enum Operation {
    Get,
    Set,
}

/// A context to read or set. The thread that asks owns it, and waits on
/// `done` before it looks at it again; until then it is the thread's that
/// answers.
#[repr(C)]
struct Request {
    apc: Opaque<KAPC>,
    done: Opaque<KEVENT>,
    next: Cell<*const Request>,
    operation: Operation,
    context: Cell<Context>,
    xstate: Cell<Option<arch::ContextXState>>,
    status: Cell<NTSTATUS>,
}

const _: () = assert!(core::mem::offset_of!(Request, apc) == 0);

/// The kernel routine of a request's special APC, on the thread asked about.
///
/// # Safety
/// Called by APC delivery; `apc` is the start of a live [`Request`].
unsafe extern "C" fn context_kernel_routine(
    apc: *mut KAPC,
    _normal: *mut DriverFn<PKNORMAL_ROUTINE>,
    _context: *mut *mut c_void,
    _argument1: *mut *mut c_void,
    _argument2: *mut *mut c_void,
) {
    let raw = apc.cast_const().cast::<Request>();
    // At APC_LEVEL: nothing else of this thread's runs in between.
    if out_of_reach() {
        let next = mine(|stops, irq| stops.waiting.replace(irq, raw));
        // SAFETY: per the contract; it lives until it is answered.
        unsafe { &*raw }.next.set(next);
    } else {
        // SAFETY: per the contract, and it is on no list.
        unsafe { answer(raw, true) };
    }
}

/// Do every request of a list, or with `alive` false refuse it.
///
/// # Safety
/// `request` is null or the first of a list of live requests that no one
/// else has.
unsafe fn answer_all(mut request: *const Request, alive: bool) {
    while !request.is_null() {
        // SAFETY: per the contract. The link is read before the answer,
        // after which the request may be gone.
        let next = unsafe { &*request }.next.get();
        // SAFETY: per the contract.
        unsafe { answer(request, alive) };
        request = next;
    }
}

/// Do `request`, or refuse it, and wake the thread that made it.
///
/// # Safety
/// `raw` is live, initialized, on no list, and about the running thread.
unsafe fn answer(raw: *const Request, alive: bool) {
    // SAFETY: per the contract; the thread that asks does not look until
    // `done` is set.
    let request = unsafe { &*raw };
    let mut context = request.context.get();
    let mut xstate = request.xstate.get();
    let done = alive
        && match request.operation {
            Operation::Get => arch::read_user_context(&mut context, xstate.as_mut()),
            Operation::Set => arch::write_user_context(&context, xstate.as_ref()),
        };
    if done && matches!(request.operation, Operation::Set) {
        mine(|stops, irq| stops.changed.set(irq, true));
    }
    request.context.set(context);
    request.xstate.set(xstate);
    request.status.set(if done {
        STATUS_SUCCESS
    } else {
        STATUS_UNSUCCESSFUL
    });
    let event = request.done.as_ptr();
    // SAFETY: the event is initialized. The request may be freed as soon as
    // it is set, and is not used after.
    unsafe { wait::set_event_raw(event, 0) };
}

/// Have `target` do `operation` with `context` (and optional `xstate`), and
/// wait until it has.
fn ask(
    target: &Thread,
    operation: Operation,
    context: &mut Context,
    xstate: Option<&mut arch::ContextXState>,
) -> NtResult {
    irql::expect_passive("reading or setting a thread's context");
    let mut boxed = PoolBox::try_new(
        TAG_CONTEXT,
        Request {
            apc: Opaque::zeroed(),
            done: Opaque::zeroed(),
            next: Cell::new(core::ptr::null()),
            operation,
            context: Cell::new(*context),
            xstate: Cell::new(xstate.as_deref().copied()),
            status: Cell::new(STATUS_PENDING),
        },
    )?;
    let raw = boxed.as_mut_ptr().cast_const();
    // SAFETY: the box's, which outlives this; what changes is in cells.
    let request = unsafe { &*raw };
    // SAFETY: the event is where it stays, and nothing waits on it.
    unsafe {
        wait::init_event_raw(
            request.done.as_ptr(),
            wait::EventKind::Synchronization,
            false,
        );
    }
    if core::ptr::eq(target, thread::current()) {
        let _level = irql::raise_to(APC_LEVEL);
        // SAFETY: the running thread's own request, on no list.
        unsafe { answer(raw, true) };
    } else {
        // SAFETY: the request lives until it is answered or the APC refused;
        // `target` is kept by the caller's reference.
        unsafe {
            apc::initialize_apc(
                request.apc.as_ptr(),
                core::ptr::from_ref(target).cast_mut(),
                // Its own process's: the context may be in user memory.
                u32::from(nk_ntabi::ke::apc_environment::ORIGINAL),
                Some(context_kernel_routine),
                None,
                None,
                PreviousMode::Kernel,
                core::ptr::null_mut(),
            );
        }
        // SAFETY: as above.
        let queued = unsafe {
            apc::insert_queue_apc(
                request.apc.as_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        if !queued {
            return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
        }
        // Only the answer may end the wait: the target has the request.
        wait::event_of(&request.done).wait(None);
    }
    NtSuccess::from_status(request.status.get())?;
    *context = request.context.get();
    if let (Some(dst), Some(src)) = (xstate, request.xstate.get()) {
        *dst = src;
    }
    Ok(NtSuccess::SUCCESS)
}

/// Read the parts of `target`'s user-mode context that
/// `context.ContextFlags` names into `context` (and `xstate` when
/// `CONTEXT_XSTATE` is requested).
pub(crate) fn get_context(
    target: &Thread,
    context: &mut Context,
    xstate: Option<&mut arch::ContextXState>,
) -> NtResult {
    ask(target, Operation::Get, context, xstate)
}

/// Change the parts of `target`'s user-mode context that
/// `context.ContextFlags` names to those of `context` (and `xstate` when
/// `CONTEXT_XSTATE` is requested).
pub(crate) fn set_context(
    target: &Thread,
    context: &mut Context,
    xstate: Option<&arch::ContextXState>,
) -> NtResult {
    let mut copy = xstate.copied();
    ask(target, Operation::Set, context, copy.as_mut())
}
