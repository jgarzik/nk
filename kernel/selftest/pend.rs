//! Tests of requests a driver does not complete at once: pended and
//! completed later from a DPC, a timer or a worker thread, and
//! cancelled.
//!
//! The driver is here, in Rust, written the way a WDM driver in C is
//! (the in-line macros spelled out), because what is under test is the
//! I/O manager's side. Conformance drivers built with the WDK cover the
//! same ground from the outside once they are listed.

use crate::io::file::{self, IoResult, OpenRequest};
use crate::io::irp;
use crate::kcore::{thread, time, wait};
use crate::lib::bootinfo::BootInfo;
use crate::memory::pool;
use crate::object;
use crate::test::{Group, Report, Slot};
use core::ffi::c_void;
use core::fmt::Display;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use nk_ntabi::ex::WORK_QUEUE_ITEM;
use nk_ntabi::io::*;
use nk_ntabi::ke::{KDPC, KEVENT, KTIMER};
use nk_ntabi::status::*;

pub(super) static GROUP: Group = Group {
    names: &[
        "io.pend-dpc",
        "io.pend-timer",
        "io.pend-work",
        "io.pend-inline",
        "io.cancel",
        "io.cancel-race",
        "io.cancel-async-exit",
        "io.cancel-sync-io",
        "io.file-lock-contention",
    ],
    run,
    manual: false,
};

/// How the driver is asked to complete a request: the control code's
/// function number.
const BY_DPC: u32 = 0x900;
const BY_TIMER: u32 = 0x901;
const BY_WORKER: u32 = 0x902;
/// Marked pending, completed before the dispatch routine returns.
const BEFORE_RETURN: u32 = 0x903;
/// Held until cancelled.
const HOLD: u32 = 0x904;
/// Held, cancellable, and completed by a timer if not cancelled first.
/// The delay in milliseconds is the first input byte.
const HOLD_OR_TIMER: u32 = 0x905;
/// Completed at once, claiming to have returned as many bytes as the
/// input held, whatever room the requestor has for output.
const OVERSTATE: u32 = 0x906;

const fn code(function: u32) -> u32 {
    ctl_code(0x22, function, METHOD_BUFFERED, 0)
}

const STATUS_CANCELLED: NTSTATUS = 0xC000_0120u32 as NTSTATUS;
/// What a completed request carries back.
const ANSWER: [u8; 4] = *b"done";

/// The one request the driver holds.
static HELD: AtomicPtr<IRP> = AtomicPtr::new(core::ptr::null_mut());
static DPC: Slot<KDPC> = Slot::new();
static TIMER: Slot<KTIMER> = Slot::new();
static WORK: Slot<WORK_QUEUE_ITEM> = Slot::new();
/// Requests the driver completed, and how many of them as cancelled.
static COMPLETED: AtomicU32 = AtomicU32::new(0);
static CANCELLED: AtomicU32 = AtomicU32::new(0);

/// Complete `irp` with `status`, and the answer if it succeeded.
///
/// # Safety
/// The driver owns `irp` and has not completed it.
unsafe fn complete(irp: *mut IRP, status: NTSTATUS) {
    // SAFETY: per the contract; a buffered request's system buffer is
    // at least as long as the output the requestor asked for.
    unsafe {
        let wanted = (*(*irp).CurrentStackLocation).Parameters[0] as usize;
        let n = if status == STATUS_SUCCESS {
            wanted.min(ANSWER.len())
        } else {
            0
        };
        core::ptr::copy_nonoverlapping(ANSWER.as_ptr(), (*irp).SystemBuffer.cast::<u8>(), n);
        (*irp).IoStatus.Status = status;
        (*irp).IoStatus.Information = n;
        COMPLETED.fetch_add(1, Ordering::AcqRel);
        if status == STATUS_CANCELLED {
            CANCELLED.fetch_add(1, Ordering::AcqRel);
        }
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
}

/// Complete the held request, unless its cancel routine has it.
fn complete_held() {
    let irp = HELD.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if irp.is_null() {
        return;
    }
    // SAFETY: the driver put `irp` in `HELD` and has not completed it.
    // `IoSetCancelRoutine(Irp, NULL)`: whoever takes the routine out
    // completes the request; if it is gone, the cancel routine will.
    unsafe {
        let had = &(*irp).CancelRoutine;
        let cancellable =
            (*(*irp).CurrentStackLocation).Parameters[2] as u32 == code(HOLD_OR_TIMER);
        if cancellable && had.swap(core::ptr::null_mut(), Ordering::AcqRel).is_null() {
            return;
        }
        complete(irp, STATUS_SUCCESS);
    }
}

/// # Safety
/// Called as a DPC routine; it dereferences none of its arguments.
unsafe extern "C" fn dpc_routine(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
    complete_held();
}

/// # Safety
/// Called as a work routine.
unsafe extern "C" fn work_routine(_: *mut c_void) {
    complete_held();
}

/// The driver's cancel routine.
///
/// # Safety
/// Called by `IoCancelIrp` with the cancel spin lock held.
unsafe extern "C" fn cancel_routine(_: *mut DEVICE_OBJECT, irp: *mut IRP) {
    // SAFETY: per the contract. The lock goes first, at the level the
    // canceller came from; then the request is this routine's.
    unsafe {
        crate::io::exports::IoReleaseCancelSpinLock((*irp).CancelIrql);
        // If the timer's DPC has not taken the request yet, it is not
        // to: this routine owns it now.
        HELD.compare_exchange(
            irp,
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .ok();
        complete(irp, STATUS_CANCELLED);
    }
}

/// # Safety
/// Called as a dispatch routine.
unsafe extern "C" fn create_close(_: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: a live IRP being dispatched.
    unsafe {
        (*irp).IoStatus.Status = STATUS_SUCCESS;
        (*irp).IoStatus.Information = 0;
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
    STATUS_SUCCESS
}

/// # Safety
/// Called as a dispatch routine.
unsafe extern "C" fn control(_: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: a live IRP being dispatched; the statics are the driver's.
    unsafe {
        let location = (*irp).CurrentStackLocation;
        let how = (*location).Parameters[2] as u32;
        let delay = if (*location).Parameters[1] != 0 {
            i64::from((*irp).SystemBuffer.cast::<u8>().read())
        } else {
            20
        };
        // `IoMarkIrpPending`.
        (*location).Control |= SL_PENDING_RETURNED;
        if how == code(BEFORE_RETURN) {
            complete(irp, STATUS_SUCCESS);
            return STATUS_PENDING;
        }
        if how == code(OVERSTATE) {
            (*irp).IoStatus.Status = STATUS_SUCCESS;
            (*irp).IoStatus.Information = (*location).Parameters[1] as usize;
            crate::io::exports::IofCompleteRequest(irp, 0);
            return STATUS_PENDING;
        }
        if how == code(HOLD) || how == code(HOLD_OR_TIMER) {
            // `IoSetCancelRoutine`, then look whether it was cancelled
            // before there was a routine to call.
            (*irp)
                .CancelRoutine
                .store(cancel_routine as *mut c_void, Ordering::Release);
        }
        HELD.store(irp, Ordering::Release);
        if how == code(BY_DPC) {
            crate::kcore::exports::KeInsertQueueDpc(
                DPC.ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
        } else if how == code(BY_TIMER) || how == code(HOLD_OR_TIMER) {
            crate::kcore::exports::KeSetTimer(TIMER.ptr(), -delay * 10_000, DPC.ptr());
        } else if how == code(BY_WORKER) {
            (&raw mut (*WORK.ptr()).List.Flink).write(core::ptr::null_mut());
            (&raw mut (*WORK.ptr()).WorkerRoutine)
                .write(crate::kcore::seh::DriverFn::some(work_routine));
            crate::executive::exports::ExQueueWorkItem(WORK.ptr(), 1);
        } else if how != code(HOLD) {
            HELD.store(core::ptr::null_mut(), Ordering::Release);
            (*location).Control &= !SL_PENDING_RETURNED;
            (*irp).IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
            crate::io::exports::IofCompleteRequest(irp, 0);
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        STATUS_PENDING
    }
}

/// Make the driver and its device, run `test` with the device open, and
/// take everything down again.
fn with_driver(test: impl FnOnce(u64) -> Result<u32, &'static str>) -> Result<u32, &'static str> {
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    let mut name: alloc::vec::Vec<u16> = "\\Device\\NkPend".encode_utf16().collect();
    let name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_mut_ptr(),
    };
    let mut device_object = core::ptr::null_mut();
    // SAFETY: the test's own driver object, set up as `driver::load`
    // sets one up; static storage for the driver's DPC and timer.
    let result = unsafe {
        (*driver).MajorFunction = [crate::kcore::seh::DriverFn::some(irp::invalid_device_request);
            IRP_MJ_MAXIMUM_FUNCTION + 1];
        (*driver).MajorFunction[usize::from(IRP_MJ_CREATE)] =
            crate::kcore::seh::DriverFn::some(create_close);
        (*driver).MajorFunction[usize::from(IRP_MJ_CLOSE)] =
            crate::kcore::seh::DriverFn::some(create_close);
        (*driver).MajorFunction[usize::from(IRP_MJ_CLEANUP)] =
            crate::kcore::seh::DriverFn::some(create_close);
        (*driver).MajorFunction[usize::from(IRP_MJ_DEVICE_CONTROL)] =
            crate::kcore::seh::DriverFn::some(control);
        crate::kcore::exports::KeInitializeDpc(DPC.ptr(), Some(dpc_routine), core::ptr::null_mut());
        crate::kcore::exports::KeInitializeTimer(TIMER.ptr());
        if crate::io::exports::IoCreateDevice(
            driver,
            0,
            &raw const name,
            0x22,
            0,
            0,
            &raw mut device_object,
        ) != 0
        {
            pool::free(driver.cast()).ok();
            return Err("could not create the test device");
        }
        (*device_object)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
        let result = match super::open("\\Device\\NkPend") {
            Ok(opened) => {
                let result = test(opened);
                match file::close(opened) {
                    STATUS_SUCCESS => result,
                    _ => result.and(Err("closing the test device failed")),
                }
            }
            Err(_) => Err("could not open the test device"),
        };
        crate::io::exports::IoDeleteDevice(device_object);
        result
    };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    result
}

/// Send one request and wait for it.
fn request(opened: u64, how: u32) -> Result<(IoResult, [u8; 4]), &'static str> {
    let mut output = [0u8; 4];
    let result = file::device_control(opened, code(how), &[], &mut output)
        .map_err(|_| "the request was not carried out")?;
    Ok((result, output))
}

/// A request pended and completed later, by `how`, comes back whole.
fn pended(opened: u64, how: u32, least: u64) -> Result<u32, &'static str> {
    const ROUNDS: u32 = 20;
    for _ in 0..ROUNDS {
        let before = time::interrupt_time();
        let (result, output) = request(opened, how)?;
        if result.status != STATUS_SUCCESS || result.information != 4 || output != ANSWER {
            return Err("a pended request did not come back with its status and data");
        }
        if time::interrupt_time() - before < least {
            return Err("the requestor did not wait for the request to complete");
        }
    }
    Ok(ROUNDS)
}

/// A held request is cancelled: it completes as cancelled, once, and
/// cancelling again finds nothing to cancel.
fn cancel(opened: u64) -> Result<u32, &'static str> {
    let cancelled = CANCELLED.load(Ordering::Acquire);
    let mut output = [0u8; 4];
    // SAFETY: the output outlives the request, which is waited for
    // below.
    let pending = unsafe { file::device_control_start(opened, code(HOLD), &[], &mut output) }
        .map_err(|_| "the request could not be sent")?;
    // SAFETY: no object is involved.
    unsafe { wait::wait(None, Some(-200_000)) };
    if HELD.load(Ordering::Acquire).is_null() {
        return Err("the driver is not holding the request");
    }
    if !pending.cancel() || pending.cancel() {
        return Err("a held request's cancel routine was not called exactly once");
    }
    let result = pending
        .wait()
        .map_err(|_| "the cancelled request was not completed")?;
    if result.status != STATUS_CANCELLED || result.information != 0 {
        return Err("a cancelled request did not complete as cancelled");
    }
    if CANCELLED.load(Ordering::Acquire) != cancelled + 1 {
        return Err("the driver did not complete the request as cancelled exactly once");
    }
    Ok(1)
}

/// Requests that a timer will complete are cancelled at about the time
/// the timer goes off, so that the two meet in every order. Each
/// request completes exactly once, as done or as cancelled. Returns how
/// many came back cancelled.
fn cancel_race(opened: u64) -> Result<u32, &'static str> {
    const ROUNDS: u32 = 300;
    let (completed, cancelled) = (
        COMPLETED.load(Ordering::Acquire),
        CANCELLED.load(Ordering::Acquire),
    );
    let mut seen_cancelled = 0;
    for round in 0..ROUNDS {
        let mut output = [0u8; 4];
        // The timer goes off at the next clock tick after one
        // millisecond; the cancel comes somewhere around it.
        // SAFETY: the output outlives the request, which is waited for
        // below.
        let pending =
            unsafe { file::device_control_start(opened, code(HOLD_OR_TIMER), &[1], &mut output) }
                .map_err(|_| "the request could not be sent")?;
        time::stall(u64::from(round % 40) * 500);
        pending.cancel();
        let result = pending
            .wait()
            .map_err(|_| "a request was never completed")?;
        match result.status {
            STATUS_SUCCESS if output == ANSWER && result.information == 4 => {}
            STATUS_CANCELLED if result.information == 0 => seen_cancelled += 1,
            _ => return Err("a request completed as neither done nor cancelled"),
        }
    }
    if COMPLETED.load(Ordering::Acquire) != completed + ROUNDS {
        return Err("the driver did not complete each request exactly once");
    }
    if CANCELLED.load(Ordering::Acquire) != cancelled + seen_cancelled {
        return Err("the requestor and the driver disagree on what was cancelled");
    }
    Ok(seen_cancelled)
}

/// A driver that claims to have returned more than the requestor has
/// room for must stop the system: the bytes cannot be delivered, and
/// handing over only some would pass a broken driver off as working.
pub(super) static OVERSTATED: Group = Group {
    names: &["neg.information-overstated"],
    run: overstated,
    manual: true,
};

fn overstated(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.information-overstated");
    with_driver(|opened| {
        let mut output = [0u8; 8];
        file::device_control(opened, code(OVERSTATE), &[0x55; 64], &mut output).ok();
        Ok(0)
    })
    .ok();
    r.fail(
        "neg.information-overstated",
        format_args!(
            "a driver claimed 64 bytes of output for an 8-byte buffer, and nothing happened"
        ),
    );
}

fn counted<N: Display>(r: &mut Report, name: &str, what: &str, result: Result<N, &'static str>) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{what} {n}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

/// An async IRP issued by a thread that exits without cancelling must be
/// cancelled automatically by `cancel_thread_irps` via the thread's intrusive
/// `irp_list`.
fn cancel_async_on_exit(_opened: u64) -> Result<u32, &'static str> {
    struct Ctx {
        handle: u64,
        iosb: IO_STATUS_BLOCK,
        done: KEVENT,
        dispatch_status: AtomicI32,
        worker_exiting: AtomicBool,
    }
    fn worker(arg: usize) {
        let ctx = arg as *mut Ctx;
        // SAFETY: `ctx` lives on the parent stack until `done` signals and
        // `thread::settle` confirms this thread exited.
        unsafe {
            let st = match file::control_async(
                (*ctx).handle,
                IRP_MJ_DEVICE_CONTROL,
                code(HOLD),
                None,
                0,
                0,
                &raw mut (*ctx).iosb,
                file::Buffer::NONE,
                file::Buffer::NONE,
                &crate::syscall::capture::Requestor::kernel(),
            ) {
                Ok(s) => s.as_raw(),
                Err(e) => e.as_raw(),
            };
            (*ctx).dispatch_status.store(st, Ordering::Release);
            (*ctx).worker_exiting.store(true, Ordering::Release);
            // Exit immediately with the async IRP still pending!
        }
    }

    let req = OpenRequest {
        create_options: 0, // asynchronous file (no FO_SYNCHRONOUS_IO)
        ..OpenRequest::new("\\Device\\NkPend")
    };
    let (async_handle, _) = file::open(&req).map_err(|_| "could not open async handle")?;
    let mut ctx = Ctx {
        handle: async_handle,
        iosb: IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0,
        },
        // SAFETY: zeroed KEVENT initialized immediately below.
        done: unsafe { core::mem::zeroed() },
        dispatch_status: AtomicI32::new(-1),
        worker_exiting: AtomicBool::new(false),
    };
    // SAFETY: local KEVENT.
    unsafe {
        wait::init_event_raw(
            &raw mut ctx.done,
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    let before_threads = thread::count();
    let cancelled_before = CANCELLED.load(Ordering::Acquire);
    let spawn = thread::create(
        worker,
        (&raw mut ctx).addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    );
    if spawn.is_err() {
        let _ = file::close(async_handle);
        return Err("could not spawn async-exit worker");
    }
    thread::settle(before_threads);
    // Wait briefly for deferred APC/worker completion after thread exit cancel.
    for _ in 0..200 {
        if CANCELLED.load(Ordering::Acquire) > cancelled_before && ctx.iosb.Status != STATUS_PENDING
        {
            break;
        }
        // SAFETY: relative 1 ms delay at PASSIVE_LEVEL.
        unsafe { wait::wait(None, Some(-10_000)) };
    }
    let _ = file::close(async_handle);
    if ctx.dispatch_status.load(Ordering::Acquire) != STATUS_PENDING {
        return Err("async HOLD did not pend");
    }
    if CANCELLED.load(Ordering::Acquire) <= cancelled_before || ctx.iosb.Status != STATUS_CANCELLED
    {
        return Err("pending async IRP was not cancelled when its issuing thread exited");
    }
    Ok(1)
}

/// `NtCancelSynchronousIoFile` cancels a synchronous IRP pending on a
/// target thread and wakes the blocked thread with `STATUS_CANCELLED`.
fn cancel_sync_io(opened: u64) -> Result<u32, &'static str> {
    struct SyncCtx {
        handle: u64,
        iosb: IO_STATUS_BLOCK,
        thread_ptr: AtomicUsize,
        result: AtomicI32,
        finished: AtomicBool,
    }
    fn sync_worker(arg: usize) {
        let ctx = arg as *mut SyncCtx;
        // SAFETY: `ctx` outlives this worker thread.
        unsafe {
            (*ctx)
                .thread_ptr
                .store(thread::current_id(), Ordering::Release);
            let st = crate::syscall::nt::NtDeviceIoControlFile(
                nk_ntabi::ob::Handle::from_u64((*ctx).handle),
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut (*ctx).iosb,
                code(HOLD),
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
            );
            (*ctx).result.store(st, Ordering::Release);
            (*ctx).finished.store(true, Ordering::Release);
        }
    }

    let mut ctx = SyncCtx {
        handle: opened,
        iosb: IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0,
        },
        thread_ptr: AtomicUsize::new(0),
        result: AtomicI32::new(-1),
        finished: AtomicBool::new(false),
    };
    let before_threads = thread::count();
    thread::create(
        sync_worker,
        (&raw mut ctx).addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    )
    .map_err(|_| "could not spawn sync-cancel worker")?;
    // Wait until worker is inside the pended HOLD request.
    let mut worker_t = 0usize;
    for _ in 0..200 {
        worker_t = ctx.thread_ptr.load(Ordering::Acquire);
        if worker_t != 0 && !HELD.load(Ordering::Acquire).is_null() {
            break;
        }
        // SAFETY: 1 ms sleep at PASSIVE_LEVEL.
        unsafe { wait::wait(None, Some(-10_000)) };
    }
    if worker_t == 0 {
        return Err("sync-cancel worker never started");
    }
    // Open a kernel handle to the worker thread and invoke NtCancelSynchronousIoFile.
    // SAFETY: `worker_t` is a live thread object kept alive until `NtCancelSynchronousIoFile` wakes it.
    let th_handle = unsafe { object::handle::open(worker_t as *mut u8, 0x001F_FFFF) }
        .map_err(|_| "could not open handle to sync-cancel worker thread")?;
    let mut cancel_iosb = IO_STATUS_BLOCK {
        Status: STATUS_UNSUCCESSFUL,
        Information: 0,
    };
    // SAFETY: kernel-mode call with valid thread handle and local IOSBs.
    let cancel_st = unsafe {
        crate::syscall::nt::NtCancelSynchronousIoFile(
            nk_ntabi::ob::Handle::from_raw(th_handle as *mut c_void),
            (&raw mut ctx.iosb).cast(),
            &raw mut cancel_iosb,
        )
    };
    let _ = object::handle::close(th_handle);
    thread::settle(before_threads);
    if cancel_st != STATUS_SUCCESS || cancel_iosb.Status != STATUS_SUCCESS {
        return Err("NtCancelSynchronousIoFile did not cancel the synchronous IRP");
    }
    if !ctx.finished.load(Ordering::Acquire)
        || ctx.result.load(Ordering::Acquire) != STATUS_CANCELLED
    {
        return Err("sync-cancel worker did not wake with STATUS_CANCELLED");
    }
    Ok(1)
}

/// Contended `acquire_file_lock` / `release_file_lock` must never
/// underflow `FILE_OBJECT.Waiters`, and an alerted `FO_ALERTABLE_IO` waiter
/// must return `STATUS_ALERTED` promptly without corrupting `Waiters`.
fn file_lock_contention(_opened: u64) -> Result<u32, &'static str> {
    struct LockCtx {
        file: *mut FILE_OBJECT,
        handle: u64,
        rounds: u32,
        completed: AtomicU32,
        alert_status: AtomicI32,
        alert_thread: AtomicUsize,
        zw_alert_status: AtomicI32,
        zw_alert_thread: AtomicUsize,
    }
    fn contender(arg: usize) {
        let ctx = arg as *mut LockCtx;
        // SAFETY: `ctx` and `(*ctx).file` outlive all worker threads.
        unsafe {
            for _ in 0..(*ctx).rounds {
                if let Ok(file::FileLockOutcome::Acquired(_lock)) = file::FileObjectLock::acquire(
                    (*ctx).file,
                    crate::syscall::capture::PreviousMode::Kernel,
                ) {
                    time::stall(20);
                    drop(_lock);
                    (*ctx).completed.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }
    fn alertable_waiter(arg: usize) {
        let ctx = arg as *mut LockCtx;
        // SAFETY: `ctx` and `(*ctx).file` outlive this thread.
        unsafe {
            (*ctx)
                .alert_thread
                .store(thread::current_id(), Ordering::Release);
            let st = match file::FileObjectLock::acquire(
                (*ctx).file,
                crate::syscall::capture::PreviousMode::Kernel,
            ) {
                Ok(file::FileLockOutcome::Acquired(_lock)) => STATUS_SUCCESS,
                Ok(file::FileLockOutcome::Interrupted(st)) => st.as_raw(),
                Err(e) => e.as_raw(),
            };
            (*ctx).alert_status.store(st, Ordering::Release);
        }
    }
    fn zw_alertable_waiter(arg: usize) {
        let ctx = arg as *mut LockCtx;
        // SAFETY: `ctx` and `(*ctx).handle` outlive this thread.
        unsafe {
            (*ctx)
                .zw_alert_thread
                .store(thread::current_id(), Ordering::Release);
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let mut buf = [0u8; 4];
            let st = crate::syscall::zw::ZwReadFile(
                nk_ntabi::ob::Handle::from_u64((*ctx).handle),
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut iosb,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                core::ptr::null(),
                core::ptr::null(),
            );
            (*ctx).zw_alert_status.store(st, Ordering::Release);
        }
    }

    let req = OpenRequest {
        create_options: FILE_SYNCHRONOUS_IO_ALERT | FILE_NON_DIRECTORY_FILE,
        ..OpenRequest::new("\\Device\\NkPend")
    };
    let (h, _) = file::open(&req).map_err(|_| "could not open alertable sync file")?;
    // SAFETY: kernel-mode selftest inspecting the file object created above.
    let (fo_ref, _) = file::reference_file_for_io(
        h,
        &unsafe { crate::syscall::capture::Requestor::kernel() },
        file::Needs::All(0),
    )
    .map_err(|_| "file ref")?;
    let fo = fo_ref.as_ptr();

    let mut ctx = LockCtx {
        file: fo,
        handle: h,
        rounds: 40,
        completed: AtomicU32::new(0),
        alert_status: AtomicI32::new(-1),
        alert_thread: AtomicUsize::new(0),
        zw_alert_status: AtomicI32::new(-1),
        zw_alert_thread: AtomicUsize::new(0),
    };

    // Part 1: Alertable waiter returns STATUS_ALERTED while lock is held.
    // SAFETY: `fo_ref` keeps `fo` live.
    let Ok(file::FileLockOutcome::Acquired(parent_lock)) = (unsafe {
        file::FileObjectLock::acquire(fo, crate::syscall::capture::PreviousMode::Kernel)
    }) else {
        let _ = file::close(h);
        return Err("initial FileObjectLock::acquire failed");
    };
    let before_threads = thread::count();
    thread::create(
        alertable_waiter,
        (&raw mut ctx).addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    )
    .map_err(|_| "could not spawn alertable waiter")?;
    for _ in 0..200 {
        let t = ctx.alert_thread.load(Ordering::Acquire);
        // SAFETY: `fo` is live; wait until waiter increments `Waiters`.
        if t != 0 && unsafe { (*fo).Waiters.load(Ordering::Acquire) } > 0 {
            // SAFETY: `t` is the live waiter thread.
            unsafe {
                wait::alert(
                    t as *mut thread::Thread,
                    crate::syscall::capture::PreviousMode::Kernel,
                )
            };
            break;
        }
        // SAFETY: 1 ms delay.
        unsafe { wait::wait(None, Some(-10_000)) };
    }
    thread::settle(before_threads);
    // Part 1b: ZwReadFile through NtResult must preserve STATUS_ALERTED
    // rather than collapsing it via NtError to STATUS_UNSUCCESSFUL.
    let before_threads_zw = thread::count();
    thread::create(
        zw_alertable_waiter,
        (&raw mut ctx).addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    )
    .map_err(|_| "could not spawn zw alertable waiter")?;
    for _ in 0..200 {
        let t = ctx.zw_alert_thread.load(Ordering::Acquire);
        // SAFETY: `fo` is live; wait until waiter increments `Waiters`.
        if t != 0 && unsafe { (*fo).Waiters.load(Ordering::Acquire) } > 0 {
            // SAFETY: `t` is the live waiter thread.
            unsafe {
                wait::alert(
                    t as *mut thread::Thread,
                    crate::syscall::capture::PreviousMode::Kernel,
                )
            };
            break;
        }
        // SAFETY: 1 ms delay.
        unsafe { wait::wait(None, Some(-10_000)) };
    }
    thread::settle(before_threads_zw);
    drop(parent_lock);

    let alert_st = ctx.alert_status.load(Ordering::Acquire);
    let zw_alert_st = ctx.zw_alert_status.load(Ordering::Acquire);
    // SAFETY: `fo` is live.
    let waiters_after_alert = unsafe { (*fo).Waiters.load(Ordering::Acquire) };

    // Part 2: Heavy 2-thread contention to verify `Waiters` stays balanced.
    let before_threads2 = thread::count();
    for _ in 0..2 {
        thread::create(
            contender,
            (&raw mut ctx).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )
        .map_err(|_| "could not spawn contender")?;
    }
    thread::settle(before_threads2);
    // SAFETY: `fo` is live.
    let waiters_after = unsafe { (*fo).Waiters.load(Ordering::Acquire) };
    drop(fo_ref);
    let _ = file::close(h);

    if alert_st != STATUS_ALERTED {
        return Err("alerted FO_ALERTABLE_IO waiter did not return STATUS_ALERTED");
    }
    if zw_alert_st != STATUS_ALERTED {
        return Err("alerted ZwReadFile on FO_ALERTABLE_IO did not return STATUS_ALERTED");
    }
    if waiters_after_alert != 0 || waiters_after != 0 {
        return Err("FILE_OBJECT.Waiters leaked or underflowed under contention/alert");
    }
    if ctx.completed.load(Ordering::Acquire) != ctx.rounds * 2 {
        return Err("contended acquire_file_lock lost acquisitions");
    }
    Ok(ctx.completed.load(Ordering::Acquire))
}

fn run(r: &mut Report, _: &BootInfo) {
    counted(
        r,
        "io.pend-dpc",
        "requests:",
        with_driver(|f| pended(f, BY_DPC, 0)),
    );
    // The timer's 20 ms is the least the requestor can have waited.
    counted(
        r,
        "io.pend-timer",
        "requests:",
        with_driver(|f| pended(f, BY_TIMER, 200_000)),
    );
    counted(
        r,
        "io.pend-work",
        "requests:",
        with_driver(|f| pended(f, BY_WORKER, 0)),
    );
    counted(
        r,
        "io.pend-inline",
        "requests:",
        with_driver(|f| pended(f, BEFORE_RETURN, 0)),
    );
    counted(r, "io.cancel", "cancelled:", with_driver(cancel));
    counted(
        r,
        "io.cancel-race",
        "of 300 came back cancelled:",
        with_driver(cancel_race),
    );
    counted(
        r,
        "io.cancel-async-exit",
        "cancelled:",
        with_driver(cancel_async_on_exit),
    );
    counted(
        r,
        "io.cancel-sync-io",
        "cancelled:",
        with_driver(cancel_sync_io),
    );
    counted(
        r,
        "io.file-lock-contention",
        "acquisitions:",
        with_driver(file_lock_contention),
    );
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP, &OVERSTATED];
